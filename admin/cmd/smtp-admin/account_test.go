package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// getSessionInfo calls the endpoint and decodes it into a map, so the test
// sees exactly which keys are present and which are null.
func getSessionInfo(t *testing.T, h *authHarness, cookie *http.Cookie, headers map[string]string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, sessionInfoPath, nil)
	request.RemoteAddr = "192.0.2.10:51000"
	for name, value := range headers {
		request.Header.Add(name, value)
	}
	if cookie != nil {
		request.AddCookie(cookie)
	}
	recorder := httptest.NewRecorder()
	h.app.sessionInfo(recorder, request)
	body := map[string]any{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not JSON: %v: %s", err, recorder.Body.String())
	}
	return recorder, body
}

func parseInfoTime(t *testing.T, body map[string]any, key string) time.Time {
	t.Helper()
	value, ok := body[key].(string)
	if !ok {
		t.Fatalf("%s is %#v, want a timestamp", key, body[key])
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		t.Fatalf("%s is not ISO-8601: %v", key, err)
	}
	return parsed
}

func assertNoSecrets(t *testing.T, recorder *httptest.ResponseRecorder, h *authHarness, values ...string) {
	t.Helper()
	text := recorder.Body.String()
	for _, value := range append(values, "client-secret", string(h.secrets.data["smtp-admin-auth"]["ADMIN_PASSWORD_HASH"])) {
		if value != "" && strings.Contains(text, value) {
			t.Fatalf("session details leak a secret value: %s", text)
		}
	}
	for _, key := range []string{"token", "csrf", "session_id", "password", "secret"} {
		if strings.Contains(strings.ToLower(text), `"`+key) {
			t.Fatalf("session details contain a %q field: %s", key, text)
		}
	}
}

func TestSessionInfoForLocalAdmin(t *testing.T) {
	h := newAuthHarness(t, true)
	h.secrets.created["smtp-admin-auth"] = "2026-03-14T15:09:26Z"
	before := time.Now().Truncate(time.Second)
	login := h.do(t, h.app.loginPost, http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}})
	cookie := responseCookie(login, sessionCookie)
	if cookie == nil {
		t.Fatalf("local sign-in failed: %d", login.Code)
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(cookie)
	current, _ := h.app.sessions.fromRequest(request)

	recorder, body := getSessionInfo(t, h, cookie, nil)
	if recorder.Code != http.StatusOK || recorder.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(recorder.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("unexpected response: %d %v", recorder.Code, recorder.Header())
	}
	want := map[string]any{
		"username": "admin", "role": "Administrator", "auth_source": "local", "protected": true,
		"email": nil, "provider_name": nil, "idle_timeout_days": nil, "access_checked_at": nil, "recheck_minutes": nil,
		"client_ip": "192.0.2.10",
	}
	for key, value := range want {
		if body[key] != value {
			t.Errorf("%s = %#v, want %#v", key, body[key], value)
		}
	}
	if groups, ok := body["groups"].([]any); !ok || len(groups) != 0 {
		t.Errorf("groups = %#v, want an empty list", body["groups"])
	}
	if created := parseInfoTime(t, body, "created_at"); !created.Equal(time.Date(2026, 3, 14, 15, 9, 26, 0, time.UTC)) {
		t.Errorf("created_at = %s", created)
	}
	signedIn := parseInfoTime(t, body, "signed_in_at")
	if signedIn.Before(before) || signedIn.After(time.Now()) {
		t.Errorf("signed_in_at = %s, want the sign-in time", signedIn)
	}
	if ends := parseInfoTime(t, body, "session_ends_at"); !ends.Equal(current.Expires.Truncate(time.Second)) || ends.Sub(signedIn) != sessionLifetime {
		t.Errorf("session_ends_at = %s, want the enforced expiry %s", ends, current.Expires)
	}
	assertNoSecrets(t, recorder, h, cookie.Value, current.CSRF)
}

func TestSessionInfoForSingleSignOn(t *testing.T) {
	h := newAuthHarness(t, true)
	h.secrets.created["smtp-admin-auth"] = "2026-03-14T15:09:26Z"
	authorizeURL, stateCookie := h.begin(t)
	code, state := h.provider.grant(t, authorizeURL, map[string]any{
		"sub": "user-1", "preferred_username": "colin", "email": "colin@example.com", "email_verified": true,
		"groups": []string{"SMTP Admins", "Everyone"},
	})
	cookie := responseCookie(h.callback(t, code, state, stateCookie), sessionCookie)
	if cookie == nil {
		t.Fatal("single sign-on failed")
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(cookie)
	current, _ := h.app.sessions.fromRequest(request)
	if current.Identity.IDToken == "" {
		t.Fatal("the harness should keep the ID token for provider logout")
	}

	recorder, body := getSessionInfo(t, h, cookie, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("unexpected status %d", recorder.Code)
	}
	want := map[string]any{
		"username": "colin", "auth_source": "oidc", "provider_name": "authentik", "email": "colin@example.com",
		"protected": false, "created_at": nil, "access_checked_at": nil, "recheck_minutes": nil, "idle_timeout_days": nil,
	}
	for key, value := range want {
		if body[key] != value {
			t.Errorf("%s = %#v, want %#v", key, body[key], value)
		}
	}
	groups, _ := body["groups"].([]any)
	if len(groups) != 2 || groups[0] != "SMTP Admins" || groups[1] != "Everyone" {
		t.Errorf("groups = %#v", body["groups"])
	}
	if parseInfoTime(t, body, "session_ends_at").Sub(parseInfoTime(t, body, "signed_in_at")) != sessionLifetime {
		t.Error("session_ends_at is not the enforced expiry")
	}
	assertNoSecrets(t, recorder, h, cookie.Value, current.CSRF, current.Identity.IDToken, "user-1")
}

func TestSessionInfoWithoutSignInTime(t *testing.T) {
	h := newAuthHarness(t, false)
	expires := time.Now().Add(time.Hour)
	h.app.sessions.sessions["legacy-session"] = session{CSRF: "legacy-csrf", Expires: expires, Identity: localIdentity()}
	recorder, body := getSessionInfo(t, h, &http.Cookie{Name: sessionCookie, Value: "legacy-session"}, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("unexpected status %d", recorder.Code)
	}
	if value, present := body["signed_in_at"]; !present || value != nil {
		t.Errorf("signed_in_at = %#v, want null", value)
	}
	if ends := parseInfoTime(t, body, "session_ends_at"); !ends.Equal(expires.Truncate(time.Second)) {
		t.Errorf("session_ends_at = %s, want %s", ends, expires)
	}
	if body["created_at"] != nil {
		t.Errorf("created_at = %#v, want null when the Secret has no creation time", body["created_at"])
	}
}

func TestSessionInfoRequiresASession(t *testing.T) {
	h := newAuthHarness(t, false)
	for name, cookie := range map[string]*http.Cookie{
		"no cookie":       nil,
		"unknown session": {Name: sessionCookie, Value: "not-a-session"},
	} {
		recorder, body := getSessionInfo(t, h, cookie, nil)
		if recorder.Code != http.StatusUnauthorized || body["error"] != "not signed in" || body["username"] != nil {
			t.Errorf("%s: got %d %s, want 401", name, recorder.Code, recorder.Body.String())
		}
	}
	expired := "expired-session"
	h.app.sessions.sessions[expired] = session{CSRF: "x", SignedIn: time.Now().Add(-9 * time.Hour), Expires: time.Now().Add(-time.Hour), Identity: localIdentity()}
	if recorder, _ := getSessionInfo(t, h, &http.Cookie{Name: sessionCookie, Value: expired}, nil); recorder.Code != http.StatusUnauthorized {
		t.Errorf("expired session: got %d, want 401", recorder.Code)
	}
}

func TestSessionInfoDescribesOnlyTheCallersSession(t *testing.T) {
	h := newAuthHarness(t, true)
	local := responseCookie(h.do(t, h.app.loginPost, http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}}), sessionCookie)
	authorizeURL, stateCookie := h.begin(t)
	code, state := h.provider.grant(t, authorizeURL, map[string]any{"sub": "user-2", "preferred_username": "colin"})
	provider := responseCookie(h.callback(t, code, state, stateCookie), sessionCookie)
	if _, body := getSessionInfo(t, h, local, nil); body["username"] != "admin" {
		t.Errorf("local session described %v", body["username"])
	}
	if _, body := getSessionInfo(t, h, provider, nil); body["username"] != "colin" {
		t.Errorf("provider session described %v", body["username"])
	}
}

func TestSessionInfoClientAddressBehindProxies(t *testing.T) {
	h := newAuthHarness(t, false)
	login := responseCookie(h.do(t, h.app.loginPost, http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {"correct horse battery"}}), sessionCookie)
	previous := trustedProxyHops
	defer func() { trustedProxyHops = previous }()
	spoofed := map[string]string{"X-Forwarded-For": "203.0.113.66, 198.51.100.7"}
	for hops, want := range map[int]string{0: "192.0.2.10", 1: "198.51.100.7", 2: "203.0.113.66"} {
		trustedProxyHops = hops
		if _, body := getSessionInfo(t, h, login, spoofed); body["client_ip"] != want {
			t.Errorf("hops=%d: client_ip = %#v, want %s", hops, body["client_ip"], want)
		}
	}
}

func TestClientAddress(t *testing.T) {
	cases := []struct {
		name      string
		hops      int
		forwarded []string
		want      string
	}{
		{"direct connection", 0, nil, "192.0.2.10"},
		{"header ignored without trusted proxies", 0, []string{"203.0.113.66"}, "192.0.2.10"},
		{"one proxy", 1, []string{"198.51.100.7"}, "198.51.100.7"},
		{"one proxy ignores a spoofed left-most entry", 1, []string{"203.0.113.66, 198.51.100.7"}, "198.51.100.7"},
		{"two proxies", 2, []string{"198.51.100.7, 192.0.2.44"}, "198.51.100.7"},
		{"two proxies ignore a spoofed left-most entry", 2, []string{"203.0.113.66, 198.51.100.7, 192.0.2.44"}, "198.51.100.7"},
		{"two proxies across repeated headers", 2, []string{"203.0.113.66, 198.51.100.7", "192.0.2.44"}, "198.51.100.7"},
		{"proxy expected but no header", 1, nil, "192.0.2.10"},
		{"fewer entries than proxies", 2, []string{"198.51.100.7"}, "192.0.2.10"},
		{"entry with a port", 1, []string{"198.51.100.7:51234"}, "198.51.100.7"},
		{"IPv6 entry with a port", 1, []string{"[2001:db8::1]:443"}, "2001:db8::1"},
		{"IPv6 entry", 1, []string{"2001:DB8::1"}, "2001:db8::1"},
		{"entry that is not an address", 1, []string{"203.0.113.66, unknown"}, "192.0.2.10"},
		{"empty entry", 1, []string{"203.0.113.66, "}, "192.0.2.10"},
	}
	for _, test := range cases {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.RemoteAddr = "192.0.2.10:51000"
		for _, value := range test.forwarded {
			request.Header.Add("X-Forwarded-For", value)
		}
		if got := clientAddress(request, test.hops); got != test.want {
			t.Errorf("%s: got %q, want %q", test.name, got, test.want)
		}
	}
}

func TestParseTrustedProxyHops(t *testing.T) {
	for value, want := range map[string]int{"": 0, " ": 0, "0": 0, "1": 1, " 2 ": 2, "10": 10} {
		if got, err := parseTrustedProxyHops(value); err != nil || got != want {
			t.Errorf("%q: got %d, %v; want %d", value, got, err, want)
		}
	}
	for _, value := range []string{"-1", "11", "one", "1.5"} {
		if got, err := parseTrustedProxyHops(value); err == nil || got != 0 {
			t.Errorf("%q: got %d, %v; want an error and 0", value, got, err)
		}
	}
}

func TestAccountCardAndDialogMarkup(t *testing.T) {
	h := newAuthHarness(t, true)
	render := func(viewer identity) string {
		recorder := httptest.NewRecorder()
		h.app.render(&viewerWriter{ResponseWriter: recorder, viewer: viewer}, "monitoring", pageData{Title: "Monitoring", CSRF: "page-csrf", Authenticated: true}, http.StatusOK)
		return recorder.Body.String()
	}
	local := render(localIdentity())
	for _, want := range []string{
		`aria-label="Account and session for admin"`, `<small>Local account</small>`, `id="account-dialog"`,
		`class="account-pill pill-recovery" title="Local recovery account: always signs in with its password and can't be disabled or deleted"`,
		`href="/security#local-admin"`, `action="/logout"`, `value="page-csrf"`, "Version ",
	} {
		if !strings.Contains(local, want) {
			t.Errorf("local page is missing %s", want)
		}
	}
	if strings.Contains(local, "pill-sso") || strings.Contains(local, `class="link-button"`) {
		t.Error("local page shows the SSO pill or the old sidebar sign-out link")
	}

	sso := render(identity{Method: authMethodOIDC, Username: "jordan", Provider: "authentik", IDToken: "id-token-value"})
	for _, want := range []string{`aria-label="Account and session for jordan"`, `<small>via authentik</small>`, `pill-sso">SSO</span>`, `action="/logout"`} {
		if !strings.Contains(sso, want) {
			t.Errorf("single sign-on page is missing %s", want)
		}
	}
	if strings.Contains(sso, "pill-recovery") || strings.Contains(sso, "#local-admin") || strings.Contains(sso, "id-token-value") {
		t.Error("single sign-on page shows local-only controls or the ID token")
	}

	// Pages without a known viewer keep a plain sign-out button and no dialog.
	recorder := httptest.NewRecorder()
	h.app.render(recorder, "monitoring", pageData{Title: "Monitoring", CSRF: "page-csrf", Authenticated: true}, http.StatusOK)
	if page := recorder.Body.String(); strings.Contains(page, "account-dialog") || !strings.Contains(page, `class="link-button"`) {
		t.Error("a page without a viewer lost its sign-out button or rendered the dialog")
	}
}
