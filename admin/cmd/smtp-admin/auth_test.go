package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSecrets is an in-memory Kubernetes Secrets API with resourceVersions.
type fakeSecrets struct {
	mu       sync.Mutex
	data     map[string]map[string][]byte
	versions map[string]int
	created  map[string]string
	writes   int
}

func newFakeKube(t *testing.T) (*kubeClient, *fakeSecrets) {
	t.Helper()
	store := &fakeSecrets{data: map[string]map[string][]byte{}, versions: map[string]int{}, created: map[string]string{}}
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		store.mu.Lock()
		defer store.mu.Unlock()
		respond := func(status int, body any) (*http.Response, error) {
			encoded, _ := json.Marshal(body)
			return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(encoded))}, nil
		}
		const prefix = "/api/v1/namespaces/smtp/secrets"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			return respond(http.StatusNotFound, map[string]string{})
		}
		name := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, prefix), "/")
		var incoming secretResource
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&incoming)
		}
		switch r.Method {
		case http.MethodGet:
			data, ok := store.data[name]
			if !ok {
				return respond(http.StatusNotFound, map[string]string{})
			}
			return respond(http.StatusOK, secretResource{Metadata: resourceMetadata{Name: name, ResourceVersion: strconv.Itoa(store.versions[name]), CreationTimestamp: store.created[name]}, Data: data})
		case http.MethodPost:
			if _, exists := store.data[incoming.Metadata.Name]; exists {
				return respond(http.StatusConflict, map[string]string{})
			}
			store.data[incoming.Metadata.Name] = incoming.Data
			store.versions[incoming.Metadata.Name] = 1
			store.writes++
			return respond(http.StatusCreated, incoming)
		case http.MethodPut:
			if incoming.Metadata.ResourceVersion != strconv.Itoa(store.versions[name]) {
				return respond(http.StatusConflict, map[string]string{})
			}
			store.data[name] = incoming.Data
			store.versions[name]++
			store.writes++
			return respond(http.StatusOK, incoming)
		}
		return respond(http.StatusMethodNotAllowed, map[string]string{})
	})}
	return &kubeClient{baseURL: "https://kubernetes.test", namespace: "smtp", token: "test-token", client: client}, store
}

// fakeProvider is a minimal OpenID Connect provider that signs RS256 tokens.
type fakeProvider struct {
	server     *httptest.Server
	key        *rsa.PrivateKey
	issuer     string
	mu         sync.Mutex
	codes      map[string]fakeGrant
	userinfo   map[string]any
	tokenCalls int
}

type fakeGrant struct {
	claims    map[string]any
	challenge string
}

func newFakeProvider(t *testing.T) *fakeProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	provider := &fakeProvider{key: key, codes: map[string]fakeGrant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /application/o/smtp/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                provider.issuer,
			"authorization_endpoint":                provider.server.URL + "/application/o/authorize/",
			"token_endpoint":                        provider.server.URL + "/application/o/token/",
			"userinfo_endpoint":                     provider.server.URL + "/application/o/userinfo/",
			"end_session_endpoint":                  provider.server.URL + "/application/o/smtp/end-session/",
			"jwks_uri":                              provider.server.URL + "/application/o/smtp/jwks/",
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported":      []string{"plain", "S256"},
			"scopes_supported":                      []string{"openid", "profile", "email"},
		})
	})
	mux.HandleFunc("GET /application/o/smtp/jwks/", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "test-key", "alg": "RS256", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("POST /application/o/token/", func(w http.ResponseWriter, r *http.Request) {
		provider.mu.Lock()
		defer provider.mu.Unlock()
		provider.tokenCalls++
		_ = r.ParseForm()
		clientID, secret, _ := r.BasicAuth()
		if clientID == "" {
			clientID, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
		}
		grant, ok := provider.codes[r.PostFormValue("code")]
		delete(provider.codes, r.PostFormValue("code"))
		verifier := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if !ok || clientID != "smtp-relay" || secret != "client-secret" || base64.RawURLEncoding.EncodeToString(verifier[:]) != grant.challenge {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access-" + r.PostFormValue("code"), "token_type": "Bearer", "expires_in": 300, "id_token": provider.sign(grant.claims)})
	})
	mux.HandleFunc("GET /application/o/userinfo/", func(w http.ResponseWriter, _ *http.Request) {
		provider.mu.Lock()
		defer provider.mu.Unlock()
		if provider.userinfo == nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(provider.userinfo)
	})
	provider.server = httptest.NewTLSServer(mux)
	provider.issuer = provider.server.URL + "/application/o/smtp/"
	t.Cleanup(provider.server.Close)
	return provider
}

func (p *fakeProvider) sign(claims map[string]any) string {
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "test-key", "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signingInput))
	signature, _ := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, digest[:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// grant registers an authorization code for the sign-in that start began.
func (p *fakeProvider) grant(t *testing.T, authorizeURL string, claims map[string]any) (code, state string) {
	t.Helper()
	parsed, err := url.Parse(authorizeURL)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	if query.Get("code_challenge_method") != "S256" || query.Get("code_challenge") == "" || query.Get("nonce") == "" || query.Get("response_type") != "code" {
		t.Fatalf("authorization request lacks PKCE, nonce, or code flow: %s", authorizeURL)
	}
	if query.Get("redirect_uri") != "https://smtp.example.test/auth/oidc/callback" || query.Get("client_id") != "smtp-relay" {
		t.Fatalf("unexpected redirect URI or client: %s", authorizeURL)
	}
	full := map[string]any{"iss": p.issuer, "aud": "smtp-relay", "exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": query.Get("nonce")}
	for key, value := range claims {
		if value == nil {
			delete(full, key)
			continue
		}
		full[key] = value
	}
	code = "code-" + query.Get("state")[:8]
	p.mu.Lock()
	p.codes[code] = fakeGrant{claims: full, challenge: query.Get("code_challenge")}
	p.mu.Unlock()
	return code, query.Get("state")
}

type authHarness struct {
	app      *app
	provider *fakeProvider
	secrets  *fakeSecrets
}

func newAuthHarness(t *testing.T, enabled bool) *authHarness {
	t.Helper()
	kube, secrets := newFakeKube(t)
	provider := newFakeProvider(t)
	templates, err := template.New("pages").Funcs(templateFuncs()).ParseFS(webFiles, "web/templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	hash, err := hashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	data := map[string][]byte{"ADMIN_PASSWORD_HASH": []byte(hash)}
	oidcSettings{
		Enabled: enabled, DisplayName: "authentik", Issuer: provider.issuer, ClientID: "smtp-relay", ClientSecret: "client-secret",
		Scopes: defaultOIDCScopes, UsernameClaim: defaultUsernameClaim, GroupsClaim: defaultGroupsClaim,
		AdminUsers: "colin", AdminGroups: "SMTP Admins", PublicURL: "https://smtp.example.test", ProviderLogout: true,
	}.apply(data)
	secrets.data["smtp-admin-auth"] = data
	secrets.versions["smtp-admin-auth"] = 1
	return &authHarness{
		app: &app{
			kube: kube, templates: templates, authSecret: "smtp-admin-auth", configSecret: "smtp-runtime-config",
			sessions: newSessionStore(), loginAttempts: newAttemptStore(), oidc: newOIDCManager(provider.server.Client()),
		},
		provider: provider,
		secrets:  secrets,
	}
}

func (h *authHarness) do(t *testing.T, handler http.HandlerFunc, method, target string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	request := httptest.NewRequest(method, target, body)
	request.Host = "smtp.example.test"
	request.RemoteAddr = "192.0.2.10:51000"
	if form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, cookie := range cookies {
		if cookie != nil {
			request.AddCookie(cookie)
		}
	}
	recorder := httptest.NewRecorder()
	handler(recorder, request)
	return recorder
}

func responseCookie(recorder *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == name && cookie.MaxAge >= 0 {
			return cookie
		}
	}
	return nil
}

// begin runs the start endpoint and returns the provider URL and state cookie.
func (h *authHarness) begin(t *testing.T) (string, *http.Cookie) {
	t.Helper()
	start := h.do(t, h.app.oidcStart, http.MethodGet, oidcStartPath, nil)
	if start.Code != http.StatusSeeOther || !strings.HasPrefix(start.Header().Get("Location"), h.provider.server.URL+"/application/o/authorize/") {
		t.Fatalf("start did not redirect to the provider: %d %s %s", start.Code, start.Header().Get("Location"), start.Body.String())
	}
	cookie := responseCookie(start, oidcStateCookie)
	if cookie == nil || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("state cookie is missing or not HttpOnly/Secure/Lax: %#v", cookie)
	}
	return start.Header().Get("Location"), cookie
}

func (h *authHarness) callback(t *testing.T, code, state string, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	return h.do(t, h.app.oidcCallback, http.MethodGet, oidcCallbackPath+"?"+url.Values{"code": {code}, "state": {state}}.Encode(), nil, cookie)
}

func TestOIDCSignInFlow(t *testing.T) {
	h := newAuthHarness(t, true)

	authorizeURL, stateCookie := h.begin(t)
	code, state := h.provider.grant(t, authorizeURL, map[string]any{"sub": "user-1", "preferred_username": "someone", "groups": []string{"SMTP Admins", "Everyone"}})
	result := h.callback(t, code, state, stateCookie)
	if result.Code != http.StatusOK {
		t.Fatalf("callback failed: %d %s", result.Code, result.Body.String())
	}
	sessionCookieValue := responseCookie(result, sessionCookie)
	if sessionCookieValue == nil || sessionCookieValue.SameSite != http.SameSiteStrictMode || !sessionCookieValue.HttpOnly || !sessionCookieValue.Secure {
		t.Fatalf("session cookie missing or weak: %#v", sessionCookieValue)
	}
	if !strings.Contains(result.Body.String(), `<meta http-equiv="refresh" content="0;url=/queue">`) {
		t.Fatalf("callback did not continue to the dashboard from this origin: %s", result.Body.String())
	}
	request := httptest.NewRequest(http.MethodGet, "/queue", nil)
	request.AddCookie(sessionCookieValue)
	current, ok := h.app.sessions.fromRequest(request)
	if !ok || current.Identity.Method != authMethodOIDC || current.Identity.Username != "someone" || current.Identity.Subject != "user-1" || current.Identity.IDToken == "" {
		t.Fatalf("session identity is wrong: %#v", current.Identity)
	}

	// A state can be redeemed once.
	if replay := h.callback(t, code, state, stateCookie); replay.Code != http.StatusBadRequest {
		t.Fatalf("replayed state was accepted: %d", replay.Code)
	}

	// Logging out continues to the provider's end-session endpoint.
	logout := h.do(t, h.app.requireAuth(h.app.logoutPost), http.MethodPost, "/logout", url.Values{"csrf": {current.CSRF}}, sessionCookieValue)
	if logout.Code != http.StatusOK || !strings.Contains(logout.Body.String(), `<meta http-equiv="refresh" content="0;url=`+h.provider.server.URL+"/application/o/smtp/end-session/?client_id=smtp-relay&amp;id_token_hint=") || !strings.Contains(logout.Body.String(), "post_logout_redirect_uri=https%3A%2F%2Fsmtp.example.test%2Flogin") {
		t.Fatalf("logout did not continue to the provider: %d %s", logout.Code, logout.Body.String())
	}
	if _, ok := h.app.sessions.fromRequest(request); ok {
		t.Fatal("logout left the session active")
	}
}

func TestOIDCCallbackRejectsForgedOrUnauthorizedSignIns(t *testing.T) {
	h := newAuthHarness(t, true)
	allowed := map[string]any{"sub": "user-1", "preferred_username": "colin"}

	cases := []struct {
		name   string
		claims map[string]any
		mutate func(code, state string, cookie *http.Cookie) (string, string, *http.Cookie)
		status int
		text   string
	}{
		{name: "missing state cookie", claims: allowed, status: http.StatusBadRequest, mutate: func(code, state string, _ *http.Cookie) (string, string, *http.Cookie) { return code, state, nil }},
		{name: "state from another browser", claims: allowed, status: http.StatusBadRequest, mutate: func(code, state string, cookie *http.Cookie) (string, string, *http.Cookie) {
			return code, state, &http.Cookie{Name: oidcStateCookie, Value: strings.Repeat("0", len(cookie.Value))}
		}},
		{name: "unknown code", claims: allowed, status: http.StatusUnauthorized, mutate: func(_, state string, cookie *http.Cookie) (string, string, *http.Cookie) {
			return "forged", state, cookie
		}},
		{name: "wrong nonce", claims: map[string]any{"sub": "user-1", "preferred_username": "colin", "nonce": "attacker"}, status: http.StatusUnauthorized, text: "could not be verified"},
		{name: "wrong audience", claims: map[string]any{"sub": "user-1", "preferred_username": "colin", "aud": "another-app"}, status: http.StatusUnauthorized, text: "could not be verified"},
		{name: "wrong issuer", claims: map[string]any{"sub": "user-1", "preferred_username": "colin", "iss": "https://evil.example/"}, status: http.StatusUnauthorized, text: "could not be verified"},
		{name: "expired", claims: map[string]any{"sub": "user-1", "preferred_username": "colin", "exp": time.Now().Add(-time.Hour).Unix()}, status: http.StatusUnauthorized, text: "could not be verified"},
		{name: "not an administrator", claims: map[string]any{"sub": "user-2", "preferred_username": "guest", "groups": []string{"Everyone", "smtp admins"}}, status: http.StatusForbidden, text: "not allowed to administer"},
		{name: "unverified email", claims: map[string]any{"sub": "user-3", "preferred_username": "mallory", "email": "colin", "email_verified": false}, status: http.StatusForbidden},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			authorizeURL, cookie := h.begin(t)
			code, state := h.provider.grant(t, authorizeURL, test.claims)
			if test.mutate != nil {
				code, state, cookie = test.mutate(code, state, cookie)
			}
			result := h.callback(t, code, state, cookie)
			if result.Code != test.status || responseCookie(result, sessionCookie) != nil {
				t.Fatalf("got %d (want %d) or a session was created: %s", result.Code, test.status, result.Body.String())
			}
			if test.text != "" && !strings.Contains(result.Body.String(), test.text) {
				t.Fatalf("response omitted %q: %s", test.text, result.Body.String())
			}
			// The local administrator remains offered on every failure.
			if !strings.Contains(result.Body.String(), `name="username"`) {
				t.Fatal("failure page hid the local sign-in form")
			}
		})
	}

	t.Run("tampered signature", func(t *testing.T) {
		authorizeURL, cookie := h.begin(t)
		code, state := h.provider.grant(t, authorizeURL, allowed)
		h.provider.mu.Lock()
		grant := h.provider.codes[code]
		grant.claims["preferred_username"] = "colin"
		h.provider.mu.Unlock()
		other, _ := rsa.GenerateKey(rand.Reader, 2048)
		original := h.provider.key
		h.provider.key = other
		result := h.callback(t, code, state, cookie)
		h.provider.key = original
		if result.Code != http.StatusUnauthorized || responseCookie(result, sessionCookie) != nil {
			t.Fatalf("token signed by another key was accepted: %d", result.Code)
		}
	})

	t.Run("provider error", func(t *testing.T) {
		_, cookie := h.begin(t)
		result := h.do(t, h.app.oidcCallback, http.MethodGet, oidcCallbackPath+"?error=access_denied&state="+cookie.Value, nil, cookie)
		if result.Code != http.StatusUnauthorized || !strings.Contains(result.Body.String(), "access was denied") {
			t.Fatalf("provider error was not reported: %d %s", result.Code, result.Body.String())
		}
	})
}

func TestOIDCGroupsFromUserinfo(t *testing.T) {
	h := newAuthHarness(t, true)
	h.provider.userinfo = map[string]any{"sub": "user-9", "groups": []string{"SMTP Admins"}}
	authorizeURL, cookie := h.begin(t)
	code, state := h.provider.grant(t, authorizeURL, map[string]any{"sub": "user-9", "preferred_username": "nine"})
	if result := h.callback(t, code, state, cookie); result.Code != http.StatusOK {
		t.Fatalf("groups from userinfo were not used: %d %s", result.Code, result.Body.String())
	}

	// Userinfo for a different subject is ignored.
	h.provider.userinfo = map[string]any{"sub": "someone-else", "groups": []string{"SMTP Admins"}}
	authorizeURL, cookie = h.begin(t)
	code, state = h.provider.grant(t, authorizeURL, map[string]any{"sub": "user-10", "preferred_username": "ten"})
	if result := h.callback(t, code, state, cookie); result.Code != http.StatusForbidden {
		t.Fatalf("userinfo for another subject granted access: %d", result.Code)
	}
}

func TestOIDCUnavailableFallsBackToLocalSignIn(t *testing.T) {
	h := newAuthHarness(t, true)
	h.provider.server.Close()
	start := h.do(t, h.app.oidcStart, http.MethodGet, oidcStartPath, nil)
	if start.Code != http.StatusServiceUnavailable || !strings.Contains(start.Body.String(), "unreachable") || !strings.Contains(start.Body.String(), `name="username"`) {
		t.Fatalf("provider outage did not fall back to the local form: %d %s", start.Code, start.Body.String())
	}
	login := h.do(t, h.app.loginPost, http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}})
	if login.Code != http.StatusSeeOther || responseCookie(login, sessionCookie) == nil {
		t.Fatalf("local admin could not sign in during a provider outage: %d", login.Code)
	}
}

func TestOIDCStartLimitsPendingSignInsPerAddress(t *testing.T) {
	h := newAuthHarness(t, true)
	for attempt := 0; attempt < maxPendingPerAddress; attempt++ {
		h.begin(t)
	}
	if blocked := h.do(t, h.app.oidcStart, http.MethodGet, oidcStartPath, nil); blocked.Code != http.StatusTooManyRequests || !strings.Contains(blocked.Body.String(), `name="username"`) {
		t.Fatalf("unfinished sign-ins from one address were not limited: %d", blocked.Code)
	}
}

func TestOIDCStartMovesToThePublicHost(t *testing.T) {
	h := newAuthHarness(t, true)
	request := httptest.NewRequest(http.MethodGet, oidcStartPath, nil)
	request.Host = "10.10.0.33"
	recorder := httptest.NewRecorder()
	h.app.oidcStart(recorder, request)
	if recorder.Code != http.StatusSeeOther || recorder.Header().Get("Location") != "https://smtp.example.test/auth/oidc/start" {
		t.Fatalf("start on another host did not move to the public URL: %d %s", recorder.Code, recorder.Header().Get("Location"))
	}
	if disabled := newAuthHarness(t, false); disabled.do(t, disabled.app.oidcStart, http.MethodGet, oidcStartPath, nil).Header().Get("Location") != "/login" {
		t.Fatal("start worked while single sign-on was off")
	}
}

func TestLocalAdminRequiresUsername(t *testing.T) {
	h := newAuthHarness(t, false)
	for _, attempt := range []url.Values{
		{"username": {"root"}, "password": {"correct horse battery"}},
		{"username": {"admin"}, "password": {"wrong password!!"}},
		{"password": {"correct horse battery"}},
	} {
		if result := h.do(t, h.app.loginPost, http.MethodPost, "/login", attempt); result.Code != http.StatusUnauthorized || responseCookie(result, sessionCookie) != nil || !strings.Contains(result.Body.String(), "Invalid username or password.") {
			t.Fatalf("invalid local sign-in accepted for %v: %d", attempt, result.Code)
		}
	}
	result := h.do(t, h.app.loginPost, http.MethodPost, "/login", url.Values{"username": {" Admin "}, "password": {"correct horse battery"}})
	if result.Code != http.StatusSeeOther || responseCookie(result, sessionCookie) == nil {
		t.Fatalf("local admin could not sign in: %d", result.Code)
	}
}

func TestLoginPageOffersProviderOnlyWhenEnabled(t *testing.T) {
	off := newAuthHarness(t, false).do(t, newAuthHarness(t, false).app.loginGet, http.MethodGet, "/login", nil)
	if strings.Contains(off.Body.String(), "/auth/oidc/start") || !strings.Contains(off.Body.String(), `name="username"`) {
		t.Fatal("login offered single sign-on while it was off, or lost the local form")
	}
	h := newAuthHarness(t, true)
	on := h.do(t, h.app.loginGet, http.MethodGet, "/login", nil)
	if !strings.Contains(on.Body.String(), "Sign in with authentik") || !strings.Contains(on.Body.String(), `name="password"`) {
		t.Fatalf("login did not offer both sign-in routes: %s", on.Body.String())
	}
}

func TestAuthorizeOIDC(t *testing.T) {
	settings := oidcSettings{Enabled: true, Issuer: "https://idp/", ClientID: "c", UsernameClaim: "preferred_username", GroupsClaim: "groups", AdminUsers: "Colin\nops@example.com\nsubject-7", AdminGroups: "SMTP Admins"}
	cases := []struct {
		name   string
		claims map[string]any
		allow  bool
	}{
		{"username, any case", map[string]any{"sub": "1", "preferred_username": "colin"}, true},
		{"verified email", map[string]any{"sub": "2", "email": "OPS@example.com", "email_verified": true}, true},
		{"unverified email", map[string]any{"sub": "3", "email": "ops@example.com", "email_verified": false}, false},
		{"subject", map[string]any{"sub": "subject-7"}, true},
		{"group", map[string]any{"sub": "4", "groups": []any{"Staff", "SMTP Admins"}}, true},
		{"group is case-sensitive", map[string]any{"sub": "5", "groups": []any{"smtp admins"}}, false},
		{"single group string", map[string]any{"sub": "6", "groups": "SMTP Admins"}, true},
		{"nobody", map[string]any{"sub": "8", "preferred_username": "guest"}, false},
		{"no subject", map[string]any{"preferred_username": "colin"}, false},
	}
	for _, test := range cases {
		if _, err := authorizeOIDC(settings, test.claims); (err == nil) != test.allow {
			t.Errorf("%s: allowed=%t, want %t (%v)", test.name, err == nil, test.allow, err)
		}
	}

	nested := settings
	nested.GroupsClaim = "realm_access.roles"
	if _, err := authorizeOIDC(nested, map[string]any{"sub": "9", "realm_access": map[string]any{"roles": []any{"SMTP Admins"}}}); err != nil {
		t.Fatalf("nested group claim was not read: %v", err)
	}
	byEmail := settings
	byEmail.UsernameClaim = "email"
	if _, err := authorizeOIDC(byEmail, map[string]any{"sub": "10", "email": "colin", "email_verified": false}); err == nil {
		t.Fatal("an unverified email used as the username claim granted access")
	}

	id, err := authorizeOIDC(settings, map[string]any{"sub": "1", "preferred_username": "colin"})
	if err != nil {
		t.Fatal(err)
	}
	for name, changed := range map[string]oidcSettings{
		"disabled":       func() oidcSettings { s := settings; s.Enabled = false; return s }(),
		"issuer changed": func() oidcSettings { s := settings; s.Issuer = "https://other/"; return s }(),
		"client changed": func() oidcSettings { s := settings; s.ClientID = "other"; return s }(),
		"user removed":   func() oidcSettings { s := settings; s.AdminUsers = "someone"; return s }(),
	} {
		if changed.allows(id) {
			t.Errorf("%s: session would still be allowed", name)
		}
	}
}

func TestValidateOIDCSettings(t *testing.T) {
	valid := oidcSettings{Enabled: true, Issuer: "https://auth.example.com/application/o/smtp/", ClientID: "smtp", ClientSecret: "s", Scopes: defaultOIDCScopes, UsernameClaim: "preferred_username", GroupsClaim: "groups", AdminGroups: "SMTP Admins", PublicURL: "https://smtp.example.com"}
	if err := validateOIDCSettings(valid); err != nil {
		t.Fatalf("valid settings rejected: %v", err)
	}
	if err := validateOIDCSettings(oidcSettings{Scopes: defaultOIDCScopes, UsernameClaim: "preferred_username", GroupsClaim: "groups"}); err != nil {
		t.Fatalf("empty, disabled settings rejected: %v", err)
	}
	for name, change := range map[string]func(*oidcSettings){
		"http issuer":         func(s *oidcSettings) { s.Issuer = "http://auth.example.com/" },
		"issuer with query":   func(s *oidcSettings) { s.Issuer = "https://auth.example.com/?x=1" },
		"public URL path":     func(s *oidcSettings) { s.PublicURL = "https://smtp.example.com/admin" },
		"no openid scope":     func(s *oidcSettings) { s.Scopes = "profile email" },
		"bad claim":           func(s *oidcSettings) { s.GroupsClaim = "groups claim" },
		"no administrators":   func(s *oidcSettings) { s.AdminGroups = "" },
		"no secret":           func(s *oidcSettings) { s.ClientSecret = "" },
		"no client":           func(s *oidcSettings) { s.ClientID = "" },
		"client with spaces":  func(s *oidcSettings) { s.ClientID = "a b" },
		"too many groups":     func(s *oidcSettings) { s.AdminGroups = manyEntries(51) },
		"control in username": func(s *oidcSettings) { s.AdminUsers = "colin\x00" },
	} {
		settings := valid
		change(&settings)
		if err := validateOIDCSettings(settings); err == nil {
			t.Errorf("%s: invalid settings accepted", name)
		}
	}
	if got := splitEntries(" SMTP Admins , Ops\r\n\nSMTP Admins\n"); strings.Join(got, "|") != "SMTP Admins|Ops" {
		t.Fatalf("entries were not split, trimmed, and de-duplicated: %q", got)
	}
}

func manyEntries(count int) string {
	entries := make([]string, count)
	for index := range entries {
		entries[index] = "group-" + string(rune('a'+index%26)) + string(rune('a'+index/26))
	}
	return strings.Join(entries, "\n")
}

func TestSecuritySettingsAreMergedIntoTheAuthSecret(t *testing.T) {
	h := newAuthHarness(t, false)
	// Sign in locally and save settings; the password hash must survive.
	login := h.do(t, h.app.loginPost, http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}})
	local := responseCookie(login, sessionCookie)
	request := httptest.NewRequest(http.MethodGet, "/security", nil)
	request.AddCookie(local)
	current, _ := h.app.sessions.fromRequest(request)
	hashBefore := string(h.secrets.data["smtp-admin-auth"]["ADMIN_PASSWORD_HASH"])

	form := url.Values{
		"csrf": {current.CSRF}, "oidc_enabled": {"on"}, "oidc_display_name": {"authentik"},
		"oidc_issuer":    {strings.TrimSuffix(h.provider.issuer, "/")}, // missing trailing slash is corrected
		"oidc_client_id": {"smtp-relay"}, "oidc_client_secret": {""}, "oidc_scopes": {"openid  profile email"},
		"oidc_username_claim": {"preferred_username"}, "oidc_groups_claim": {"groups"},
		"oidc_admin_users": {"colin, ops"}, "oidc_admin_groups": {"SMTP Admins"}, "oidc_public_url": {"https://smtp.example.test/"},
	}
	result := h.do(t, h.app.requireAuth(h.app.securityOIDCPost), http.MethodPost, "/security/oidc", form, local)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), "Sign in with authentik") || !strings.Contains(result.Body.String(), "Reachable") {
		t.Fatalf("saving settings failed: %d %s", result.Code, result.Body.String())
	}
	saved := oidcSettingsFromSecret(h.secrets.data["smtp-admin-auth"])
	if saved.Issuer != h.provider.issuer || saved.ClientSecret != "client-secret" || saved.AdminUsers != "colin\nops" || saved.PublicURL != "https://smtp.example.test" || saved.Scopes != "openid profile email" {
		t.Fatalf("settings were not normalized or the secret was lost: %#v", saved)
	}
	if string(h.secrets.data["smtp-admin-auth"]["ADMIN_PASSWORD_HASH"]) != hashBefore {
		t.Fatal("saving single sign-on settings changed the local password hash")
	}
	if strings.Contains(result.Body.String(), "client-secret") {
		t.Fatal("the client secret was rendered back to the page")
	}

	// An unreachable issuer cannot be turned on.
	form.Set("oidc_issuer", "https://127.0.0.1:1/application/o/missing/")
	if failed := h.do(t, h.app.requireAuth(h.app.securityOIDCPost), http.MethodPost, "/security/oidc", form, local); failed.Code != http.StatusBadRequest || !strings.Contains(failed.Body.String(), "was not turned on") {
		t.Fatalf("an unreachable provider was enabled: %d", failed.Code)
	}
	// Without the CSRF token nothing is saved.
	form.Set("csrf", "wrong")
	writes := h.secrets.writes
	if forged := h.do(t, h.app.requireAuth(h.app.securityOIDCPost), http.MethodPost, "/security/oidc", form, local); forged.Code != http.StatusForbidden || h.secrets.writes != writes {
		t.Fatalf("a request without the CSRF token was accepted: %d", forged.Code)
	}
}

func TestSavingSettingsEndsSessionsTheyNoLongerAllow(t *testing.T) {
	h := newAuthHarness(t, true)
	authorizeURL, cookie := h.begin(t)
	code, state := h.provider.grant(t, authorizeURL, map[string]any{"sub": "user-1", "preferred_username": "colin"})
	providerSession := responseCookie(h.callback(t, code, state, cookie), sessionCookie)
	login := h.do(t, h.app.loginPost, http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}})
	local := responseCookie(login, sessionCookie)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(local)
	current, _ := h.app.sessions.fromRequest(request)

	form := url.Values{"csrf": {current.CSRF}, "oidc_display_name": {"authentik"}, "oidc_issuer": {h.provider.issuer}, "oidc_client_id": {"smtp-relay"},
		"oidc_scopes": {defaultOIDCScopes}, "oidc_username_claim": {"preferred_username"}, "oidc_groups_claim": {"groups"}, "oidc_admin_users": {"colin"}, "oidc_public_url": {"https://smtp.example.test"}}
	result := h.do(t, h.app.requireAuth(h.app.securityOIDCPost), http.MethodPost, "/security/oidc", form, local)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), "1 session(s) no longer allowed") {
		t.Fatalf("turning off single sign-on did not end provider sessions: %d %s", result.Code, result.Body.String())
	}
	check := httptest.NewRequest(http.MethodGet, "/", nil)
	check.AddCookie(providerSession)
	if _, ok := h.app.sessions.fromRequest(check); ok {
		t.Fatal("a provider session survived single sign-on being turned off")
	}
	if _, ok := h.app.sessions.fromRequest(request); !ok {
		t.Fatal("the local admin session was ended")
	}
}

func TestLocalPasswordChange(t *testing.T) {
	h := newAuthHarness(t, true)
	login := func() *http.Cookie {
		return responseCookie(h.do(t, h.app.loginPost, http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}}), sessionCookie)
	}
	first, second := login(), login()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(first)
	current, _ := h.app.sessions.fromRequest(request)
	change := h.app.requireAuth(h.app.securityPasswordPost)

	wrong := h.do(t, change, http.MethodPost, "/security/password", url.Values{"csrf": {current.CSRF}, "current_password": {"nope"}, "new_password": {"a new long password"}, "new_password_confirm": {"a new long password"}}, first)
	if wrong.Code != http.StatusBadRequest || !strings.Contains(wrong.Body.String(), "current password is incorrect") {
		t.Fatalf("a local session changed the password without the current one: %d", wrong.Code)
	}
	ok := h.do(t, change, http.MethodPost, "/security/password", url.Values{"csrf": {current.CSRF}, "current_password": {"correct horse battery"}, "new_password": {"a new long password"}, "new_password_confirm": {"a new long password"}}, first)
	if ok.Code != http.StatusSeeOther {
		t.Fatalf("password change failed: %d %s", ok.Code, ok.Body.String())
	}
	if !verifyPassword(string(h.secrets.data["smtp-admin-auth"]["ADMIN_PASSWORD_HASH"]), "a new long password") || h.secrets.data["smtp-admin-auth"]["OIDC_CLIENT_SECRET"] == nil {
		t.Fatal("the new hash was not stored, or the provider settings were lost")
	}
	other := httptest.NewRequest(http.MethodGet, "/", nil)
	other.AddCookie(second)
	if _, still := h.app.sessions.fromRequest(other); still {
		t.Fatal("other local sessions survived the password change")
	}
	if _, still := h.app.sessions.fromRequest(request); !still {
		t.Fatal("the session that changed the password was signed out")
	}

	// An administrator from the provider may reset it without the old one.
	authorizeURL, cookie := h.begin(t)
	code, state := h.provider.grant(t, authorizeURL, map[string]any{"sub": "user-1", "preferred_username": "colin"})
	providerSession := responseCookie(h.callback(t, code, state, cookie), sessionCookie)
	providerRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	providerRequest.AddCookie(providerSession)
	providerCurrent, _ := h.app.sessions.fromRequest(providerRequest)
	page := h.do(t, h.app.requireAuth(h.app.securityGet), http.MethodGet, "/security", nil, providerSession)
	if strings.Contains(page.Body.String(), `name="current_password"`) || !strings.Contains(page.Body.String(), "colin") || !strings.Contains(page.Body.String(), "via authentik") {
		t.Fatalf("security page for a provider session is wrong: %s", page.Body.String())
	}
	reset := h.do(t, change, http.MethodPost, "/security/password", url.Values{"csrf": {providerCurrent.CSRF}, "new_password": {"recovered password"}, "new_password_confirm": {"recovered password"}}, providerSession)
	if reset.Code != http.StatusSeeOther || !verifyPassword(string(h.secrets.data["smtp-admin-auth"]["ADMIN_PASSWORD_HASH"]), "recovered password") {
		t.Fatalf("a provider administrator could not reset the recovery password: %d", reset.Code)
	}
}

func TestUpdateSecretRetriesConflictsAndKeepsKeys(t *testing.T) {
	kube, secrets := newFakeKube(t)
	if err := kube.updateSecret(t.Context(), "example", func(data map[string][]byte) { data["A"] = []byte("1") }); err != nil {
		t.Fatal(err)
	}
	if err := kube.updateSecret(t.Context(), "example", func(data map[string][]byte) {
		// Simulate another writer changing the Secret between read and write.
		if string(data["B"]) == "" && secrets.versions["example"] == 1 {
			secrets.mu.Lock()
			secrets.versions["example"] = 2
			secrets.data["example"]["C"] = []byte("3")
			secrets.mu.Unlock()
		}
		data["B"] = []byte("2")
	}); err != nil {
		t.Fatal(err)
	}
	data := secrets.data["example"]
	if string(data["A"]) != "1" || string(data["B"]) != "2" || string(data["C"]) != "3" {
		t.Fatalf("keys were lost: %q", data)
	}
}
