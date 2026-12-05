package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Sign-in has two independent routes. The local administrator ("admin") is
// always available and is the recovery path when the identity provider is
// unreachable. An optional OpenID Connect provider (authentik, Keycloak,
// Microsoft Entra ID, Google, Okta, and so on) can sign in the users and groups
// named on the Security page. Protocol work (discovery, PKCE, token exchange,
// signature, issuer, audience, and expiry checks) uses go-oidc and x/oauth2.
const (
	localAdminUsername   = "admin"
	authMethodLocal      = "local"
	authMethodOIDC       = "oidc"
	oidcStartPath        = "/auth/oidc/start"
	oidcCallbackPath     = "/auth/oidc/callback"
	oidcStateCookie      = "smtp_admin_oidc"
	oidcLoginLifetime    = 10 * time.Minute
	oidcProviderLifetime = time.Hour
	oidcRequestTimeout   = 10 * time.Second
	maxPendingOIDCLogins = 500
	maxPendingPerAddress = 20
	maxAdminEntries      = 50
	defaultOIDCScopes    = "openid profile email"
	defaultUsernameClaim = "preferred_username"
	defaultGroupsClaim   = "groups"
)

var (
	claimNamePattern  = regexp.MustCompile(`^[A-Za-z0-9_:/.-]{1,120}$`)
	scopeTokenPattern = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]{1,100}$`)
	errNotAdmin       = errors.New("not an administrator")
)

// oidcSettings is stored in the admin auth Secret beside the local password
// hash, so the client secret never appears in Helm values or Git.
type oidcSettings struct {
	Enabled        bool
	DisplayName    string
	Issuer         string
	ClientID       string
	ClientSecret   string
	HasSecret      bool
	Scopes         string
	UsernameClaim  string
	GroupsClaim    string
	AdminUsers     string
	AdminGroups    string
	PublicURL      string
	ProviderLogout bool
}

func oidcSettingsFromSecret(data map[string][]byte) oidcSettings {
	settings := oidcSettings{
		Enabled:        string(data["OIDC_ENABLED"]) == "true",
		DisplayName:    string(data["OIDC_DISPLAY_NAME"]),
		Issuer:         string(data["OIDC_ISSUER"]),
		ClientID:       string(data["OIDC_CLIENT_ID"]),
		ClientSecret:   string(data["OIDC_CLIENT_SECRET"]),
		Scopes:         string(data["OIDC_SCOPES"]),
		UsernameClaim:  string(data["OIDC_USERNAME_CLAIM"]),
		GroupsClaim:    string(data["OIDC_GROUPS_CLAIM"]),
		AdminUsers:     string(data["OIDC_ADMIN_USERS"]),
		AdminGroups:    string(data["OIDC_ADMIN_GROUPS"]),
		PublicURL:      string(data["OIDC_PUBLIC_URL"]),
		ProviderLogout: string(data["OIDC_PROVIDER_LOGOUT"]) == "true",
	}
	settings.HasSecret = settings.ClientSecret != ""
	if settings.Scopes == "" {
		settings.Scopes = defaultOIDCScopes
	}
	if settings.UsernameClaim == "" {
		settings.UsernameClaim = defaultUsernameClaim
	}
	if settings.GroupsClaim == "" {
		settings.GroupsClaim = defaultGroupsClaim
	}
	return settings
}

func oidcSettingsFromForm(r *http.Request) oidcSettings {
	return oidcSettings{
		Enabled:        r.FormValue("oidc_enabled") == "on",
		DisplayName:    strings.TrimSpace(r.FormValue("oidc_display_name")),
		Issuer:         strings.TrimSpace(r.FormValue("oidc_issuer")),
		ClientID:       strings.TrimSpace(r.FormValue("oidc_client_id")),
		ClientSecret:   strings.TrimSpace(r.FormValue("oidc_client_secret")),
		Scopes:         strings.Join(strings.Fields(r.FormValue("oidc_scopes")), " "),
		UsernameClaim:  strings.TrimSpace(r.FormValue("oidc_username_claim")),
		GroupsClaim:    strings.TrimSpace(r.FormValue("oidc_groups_claim")),
		AdminUsers:     strings.Join(splitEntries(r.FormValue("oidc_admin_users")), "\n"),
		AdminGroups:    strings.Join(splitEntries(r.FormValue("oidc_admin_groups")), "\n"),
		PublicURL:      strings.TrimSuffix(strings.TrimSpace(r.FormValue("oidc_public_url")), "/"),
		ProviderLogout: r.FormValue("oidc_provider_logout") == "on",
	}
}

func (s oidcSettings) apply(data map[string][]byte) {
	data["OIDC_ENABLED"] = []byte(strconv.FormatBool(s.Enabled))
	data["OIDC_DISPLAY_NAME"] = []byte(s.DisplayName)
	data["OIDC_ISSUER"] = []byte(s.Issuer)
	data["OIDC_CLIENT_ID"] = []byte(s.ClientID)
	data["OIDC_CLIENT_SECRET"] = []byte(s.ClientSecret)
	data["OIDC_SCOPES"] = []byte(s.Scopes)
	data["OIDC_USERNAME_CLAIM"] = []byte(s.UsernameClaim)
	data["OIDC_GROUPS_CLAIM"] = []byte(s.GroupsClaim)
	data["OIDC_ADMIN_USERS"] = []byte(s.AdminUsers)
	data["OIDC_ADMIN_GROUPS"] = []byte(s.AdminGroups)
	data["OIDC_PUBLIC_URL"] = []byte(s.PublicURL)
	data["OIDC_PROVIDER_LOGOUT"] = []byte(strconv.FormatBool(s.ProviderLogout))
}

// Name is the provider label shown on the sign-in button.
func (s oidcSettings) Name() string {
	if s.DisplayName != "" {
		return s.DisplayName
	}
	return "single sign-on"
}

// CallbackURL is the exact redirect URI to register with the provider.
func (s oidcSettings) CallbackURL() string {
	if s.PublicURL == "" {
		return ""
	}
	return s.PublicURL + oidcCallbackPath
}

func (s oidcSettings) AdminUserList() []string  { return splitEntries(s.AdminUsers) }
func (s oidcSettings) AdminGroupList() []string { return splitEntries(s.AdminGroups) }

// splitEntries accepts one entry per line or comma-separated entries. Spaces
// are kept because group names such as "SMTP Admins" commonly contain them.
func splitEntries(value string) []string {
	var entries []string
	for _, line := range strings.FieldsFunc(value, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		entry := strings.TrimSpace(line)
		if entry != "" && !slices.Contains(entries, entry) {
			entries = append(entries, entry)
		}
	}
	return entries
}

func validateOIDCSettings(s oidcSettings) error {
	if len(s.DisplayName) > 40 || strings.ContainsFunc(s.DisplayName, isControl) {
		return errors.New("the provider name must be 40 characters or fewer")
	}
	if s.Issuer != "" {
		if err := validateHTTPSURL("issuer URL", s.Issuer, true); err != nil {
			return err
		}
	}
	if s.PublicURL != "" {
		if err := validateHTTPSURL("admin interface URL", s.PublicURL, false); err != nil {
			return err
		}
	}
	if len(s.ClientID) > 255 || strings.ContainsFunc(s.ClientID, isSpaceOrControl) {
		return errors.New("the client ID cannot contain spaces and must be 255 characters or fewer")
	}
	if len(s.ClientSecret) > 1024 || strings.ContainsFunc(s.ClientSecret, isControl) {
		return errors.New("the client secret is too long or contains control characters")
	}
	scopes := strings.Fields(s.Scopes)
	if !slices.Contains(scopes, oidc.ScopeOpenID) {
		return errors.New("the scopes must include openid")
	}
	for _, scope := range scopes {
		if !scopeTokenPattern.MatchString(scope) {
			return fmt.Errorf("%q is not a valid scope", scope)
		}
	}
	if !claimNamePattern.MatchString(s.UsernameClaim) || !claimNamePattern.MatchString(s.GroupsClaim) {
		return errors.New("claim names may contain letters, numbers, and _ : / . - only")
	}
	for label, entries := range map[string][]string{"administrator users": s.AdminUserList(), "administrator groups": s.AdminGroupList()} {
		if len(entries) > maxAdminEntries {
			return fmt.Errorf("list at most %d %s", maxAdminEntries, label)
		}
		for _, entry := range entries {
			if len(entry) > 256 || strings.ContainsFunc(entry, isControl) {
				return fmt.Errorf("one of the %s is too long or contains control characters", label)
			}
		}
	}
	if !s.Enabled {
		return nil
	}
	switch {
	case s.Issuer == "":
		return errors.New("enter the issuer URL to turn on single sign-on")
	case s.ClientID == "":
		return errors.New("enter the client ID to turn on single sign-on")
	case s.ClientSecret == "":
		return errors.New("enter the client secret to turn on single sign-on")
	case s.PublicURL == "":
		return errors.New("enter this admin interface's URL to turn on single sign-on")
	case len(s.AdminUserList()) == 0 && len(s.AdminGroupList()) == 0:
		return errors.New("name at least one administrator user or group; nobody else can sign in through the provider")
	}
	return nil
}

func validateHTTPSURL(label, value string, allowPath bool) error {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || len(value) > 300 {
		return fmt.Errorf("the %s must be an https:// URL without a query string", label)
	}
	if !allowPath && parsed.Path != "" {
		return fmt.Errorf("the %s must not include a path", label)
	}
	return nil
}

func isControl(r rune) bool        { return r < 0x20 || r == 0x7f }
func isSpaceOrControl(r rune) bool { return r <= 0x20 || r == 0x7f }

// identity describes who owns a session. Sessions from the provider keep the
// claims that authorized them so a settings change can end sessions it no
// longer allows.
type identity struct {
	Method        string
	Username      string
	Provider      string
	Issuer        string
	ClientID      string
	Subject       string
	MatchName     string
	Email         string
	EmailVerified bool
	Groups        []string
	IDToken       string
}

func localIdentity() identity {
	return identity{Method: authMethodLocal, Username: localAdminUsername}
}

// authorizeOIDC maps verified claims to an administrator. Authentication alone
// grants nothing: the subject, the username claim, or a verified email must be
// listed, or the user must belong to a listed group.
func authorizeOIDC(settings oidcSettings, claims map[string]any) (identity, error) {
	subject, _ := claims["sub"].(string)
	if subject == "" {
		return identity{}, errors.New("the ID token has no subject")
	}
	email := claimString(claims, "email")
	emailVerified := claimBool(claims, "email_verified")
	username := claimString(claims, settings.UsernameClaim)
	matchName := username
	if settings.UsernameClaim == "email" && !emailVerified {
		matchName = ""
	}
	id := identity{
		Method:        authMethodOIDC,
		Username:      firstNonEmpty(username, email, subject),
		Provider:      settings.Name(),
		Issuer:        settings.Issuer,
		ClientID:      settings.ClientID,
		Subject:       subject,
		MatchName:     matchName,
		Email:         email,
		EmailVerified: emailVerified,
		Groups:        claimStrings(claims, settings.GroupsClaim),
	}
	if !settings.allows(id) {
		return id, errNotAdmin
	}
	return id, nil
}

func (s oidcSettings) allows(id identity) bool {
	if !s.Enabled || id.Method != authMethodOIDC || id.Issuer != s.Issuer || id.ClientID != s.ClientID {
		return false
	}
	for _, entry := range s.AdminUserList() {
		if entry == id.Subject ||
			(id.MatchName != "" && strings.EqualFold(entry, id.MatchName)) ||
			(id.EmailVerified && id.Email != "" && strings.EqualFold(entry, id.Email)) {
			return true
		}
	}
	for _, group := range s.AdminGroupList() {
		if slices.Contains(id.Groups, group) {
			return true
		}
	}
	return false
}

// claimValue reads a claim by exact name first, so namespaced URL claims keep
// working, then as a dotted path such as realm_access.roles.
func claimValue(claims map[string]any, name string) any {
	if value, ok := claims[name]; ok {
		return value
	}
	var current any = claims
	for _, part := range strings.Split(name, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = object[part]
	}
	return current
}

func claimString(claims map[string]any, name string) string {
	value, _ := claimValue(claims, name).(string)
	return strings.TrimSpace(value)
}

func claimBool(claims map[string]any, name string) bool {
	switch value := claimValue(claims, name).(type) {
	case bool:
		return value
	case string:
		return value == "true"
	}
	return false
}

func claimStrings(claims map[string]any, name string) []string {
	switch value := claimValue(claims, name).(type) {
	case string:
		if value != "" {
			return []string{value}
		}
	case []any:
		values := make([]string, 0, len(value))
		for _, item := range value {
			if text, ok := item.(string); ok && text != "" {
				values = append(values, text)
			}
		}
		return values
	}
	return nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// providerMetadata is the part of the discovery document shown by the
// connection check.
type providerMetadata struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	EndSessionEndpoint    string   `json:"end_session_endpoint"`
	CodeChallengeMethods  []string `json:"code_challenge_methods_supported"`
	SigningAlgorithms     []string `json:"id_token_signing_alg_values_supported"`
	ScopesSupported       []string `json:"scopes_supported"`
}

type cachedProvider struct {
	provider *oidc.Provider
	metadata providerMetadata
	fetched  time.Time
}

type pendingLogin struct {
	Remote   string
	Nonce    string
	Verifier string
	Issuer   string
	ClientID string
	Expires  time.Time
}

type oidcManager struct {
	client    *http.Client
	mu        sync.Mutex
	providers map[string]cachedProvider
	pending   map[string]pendingLogin
}

func newOIDCManager(client *http.Client) *oidcManager {
	if client == nil {
		client = &http.Client{Timeout: oidcRequestTimeout}
	}
	return &oidcManager{client: client, providers: make(map[string]cachedProvider), pending: make(map[string]pendingLogin)}
}

func (m *oidcManager) context(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(parent, oidcRequestTimeout)
	return oidc.ClientContext(ctx, m.client), cancel
}

// provider returns cached discovery for a saved issuer, refreshing it hourly.
// A failed refresh is never cached, so the next sign-in tries again.
func (m *oidcManager) provider(ctx context.Context, issuer string) (*oidc.Provider, providerMetadata, error) {
	m.mu.Lock()
	cached, ok := m.providers[issuer]
	m.mu.Unlock()
	if ok && time.Since(cached.fetched) < oidcProviderLifetime {
		return cached.provider, cached.metadata, nil
	}
	return m.fetch(ctx, issuer)
}

func (m *oidcManager) fetch(parent context.Context, issuer string) (*oidc.Provider, providerMetadata, error) {
	ctx, cancel := m.context(parent)
	defer cancel()
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, providerMetadata{}, err
	}
	var metadata providerMetadata
	if err := provider.Claims(&metadata); err != nil {
		return nil, providerMetadata{}, err
	}
	m.mu.Lock()
	m.providers[issuer] = cachedProvider{provider: provider, metadata: metadata, fetched: time.Now()}
	m.mu.Unlock()
	return provider, metadata, nil
}

// discover resolves what an administrator typed into the exact issuer. It
// accepts the discovery URL itself and tolerates a missing or extra trailing
// slash, which is the most common mismatch (authentik issuers end in "/").
func (m *oidcManager) discover(ctx context.Context, input string) (string, providerMetadata, error) {
	issuer := strings.TrimSuffix(strings.TrimSpace(input), "/.well-known/openid-configuration")
	_, metadata, err := m.fetch(ctx, issuer)
	if err != nil && strings.Contains(err.Error(), "did not match the issuer") {
		alternate := issuer + "/"
		if strings.HasSuffix(issuer, "/") {
			alternate = strings.TrimSuffix(issuer, "/")
		}
		if _, altMetadata, altErr := m.fetch(ctx, alternate); altErr == nil {
			return alternate, altMetadata, nil
		}
	}
	if err != nil {
		return "", providerMetadata{}, err
	}
	return issuer, metadata, nil
}

func (m *oidcManager) addPending(state string, login pendingLogin) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for key, value := range m.pending {
		if value.Expires.Before(now) {
			delete(m.pending, key)
		}
	}
	fromAddress := 0
	for _, value := range m.pending {
		if value.Remote == login.Remote {
			fromAddress++
		}
	}
	if len(m.pending) >= maxPendingOIDCLogins || fromAddress >= maxPendingPerAddress {
		return errors.New("too many sign-ins are in progress; try again in a few minutes, or sign in as the local admin")
	}
	m.pending[state] = login
	return nil
}

// takePending returns a sign-in exactly once.
func (m *oidcManager) takePending(state string) (pendingLogin, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	login, ok := m.pending[state]
	delete(m.pending, state)
	if !ok || login.Expires.Before(time.Now()) {
		return pendingLogin{}, false
	}
	return login, true
}

func oauthConfig(settings oidcSettings, provider *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     settings.ClientID,
		ClientSecret: settings.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  settings.CallbackURL(),
		Scopes:       strings.Fields(settings.Scopes),
	}
}

// oidcCheck is the result of the connection check on the Security page.
type oidcCheck struct {
	Ran      bool
	OK       bool
	Error    string
	Issuer   string
	Metadata providerMetadata
	Notes    []string
}

func checkProviderMetadata(settings oidcSettings, metadata providerMetadata) []string {
	var notes []string
	if !slices.Contains(metadata.CodeChallengeMethods, "S256") {
		notes = append(notes, "The provider does not advertise PKCE S256. Sign-in sends it anyway; providers that ignore it still work.")
	}
	asymmetric := false
	for _, algorithm := range metadata.SigningAlgorithms {
		if !strings.HasPrefix(algorithm, "HS") && algorithm != "none" {
			asymmetric = true
		}
	}
	if len(metadata.SigningAlgorithms) > 0 && !asymmetric {
		notes = append(notes, "ID tokens are signed with a shared secret only. Select an RSA or EC signing key for this provider (in authentik: the provider's Signing Key).")
	}
	if settings.ProviderLogout && metadata.EndSessionEndpoint == "" {
		notes = append(notes, "The provider has no end-session endpoint, so signing out ends only the SMTP Relay session.")
	}
	if len(settings.AdminGroupList()) > 0 && len(metadata.ScopesSupported) > 0 && !slices.Contains(strings.Fields(settings.Scopes), "groups") && slices.Contains(metadata.ScopesSupported, "groups") {
		notes = append(notes, "The provider offers a groups scope. Add groups to the scopes if group membership is missing from sign-ins.")
	}
	return notes
}

func (a *app) loadAuthSecret(ctx context.Context) (map[string][]byte, error) {
	secret, _, err := a.kube.getSecret(ctx, a.authSecret)
	if errors.Is(err, errNotFound) {
		return map[string][]byte{}, nil
	}
	return secret, err
}

func (a *app) loadOIDCSettings(ctx context.Context) (oidcSettings, error) {
	secret, err := a.loadAuthSecret(ctx)
	if err != nil {
		return oidcSettings{}, err
	}
	return oidcSettingsFromSecret(secret), nil
}

func (a *app) renderLogin(w http.ResponseWriter, settings oidcSettings, message string, status int) {
	a.render(w, "login", pageData{Title: "Sign in", Error: message, SSO: ssoView{Enabled: settings.Enabled, Name: settings.Name()}}, status)
}

// oidcStart begins an authorization-code flow with PKCE, a nonce, and a
// single-use state bound to this browser by a short-lived cookie.
func (a *app) oidcStart(w http.ResponseWriter, r *http.Request) {
	settings, err := a.loadOIDCSettings(r.Context())
	if err != nil || !settings.Enabled {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	// The state cookie must be set on the host the provider returns to.
	if public, parseErr := url.Parse(settings.PublicURL); parseErr == nil && !strings.EqualFold(public.Host, requestHost(r)) {
		http.Redirect(w, r, settings.PublicURL+oidcStartPath, http.StatusSeeOther)
		return
	}
	provider, _, err := a.oidc.provider(r.Context(), settings.Issuer)
	if err != nil {
		log.Printf("auth: %s discovery failed: %v", settings.Name(), err)
		a.renderLogin(w, settings, fmt.Sprintf("%s is unreachable right now. Sign in with the local admin account instead.", settings.Name()), http.StatusServiceUnavailable)
		return
	}
	state, stateErr := randomToken(32)
	nonce, nonceErr := randomToken(32)
	if stateErr != nil || nonceErr != nil {
		http.Error(w, "could not start sign-in", http.StatusInternalServerError)
		return
	}
	verifier := oauth2.GenerateVerifier()
	if err := a.oidc.addPending(state, pendingLogin{Remote: remoteHost(r), Nonce: nonce, Verifier: verifier, Issuer: settings.Issuer, ClientID: settings.ClientID, Expires: time.Now().Add(oidcLoginLifetime)}); err != nil {
		a.renderLogin(w, settings, err.Error(), http.StatusTooManyRequests)
		return
	}
	// Lax, not Strict: the provider's redirect back is a cross-site navigation.
	http.SetCookie(w, &http.Cookie{Name: oidcStateCookie, Value: state, Path: "/auth/oidc/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: int(oidcLoginLifetime.Seconds())})
	http.Redirect(w, r, oauthConfig(settings, provider).AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce)), http.StatusSeeOther)
}

func (a *app) oidcCallback(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: oidcStateCookie, Value: "", Path: "/auth/oidc/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	settings, err := a.loadOIDCSettings(r.Context())
	if err != nil {
		a.render(w, "error", pageData{Title: "Unavailable", Error: "Could not read sign-in settings: " + err.Error()}, http.StatusServiceUnavailable)
		return
	}
	fail := func(status int, message string, detail error) {
		if detail != nil {
			log.Printf("auth: %s sign-in from %s failed: %v", settings.Name(), remoteHost(r), detail)
		}
		a.renderLogin(w, settings, message, status)
	}
	query := r.URL.Query()
	state := query.Get("state")
	cookie, cookieErr := r.Cookie(oidcStateCookie)
	if cookieErr != nil || state == "" || len(cookie.Value) != len(state) || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state)) != 1 {
		fail(http.StatusBadRequest, "This sign-in expired or was started in another browser. Start again.", errors.New("state did not match this browser"))
		return
	}
	pending, ok := a.oidc.takePending(state)
	if !ok {
		fail(http.StatusBadRequest, "This sign-in expired or was already used. Start again.", errors.New("unknown or expired state"))
		return
	}
	if providerError := query.Get("error"); providerError != "" {
		fail(http.StatusUnauthorized, fmt.Sprintf("%s did not sign you in (%s).", settings.Name(), describeProviderError(providerError)), fmt.Errorf("provider returned %s: %s", providerError, query.Get("error_description")))
		return
	}
	if !settings.Enabled || settings.Issuer != pending.Issuer || settings.ClientID != pending.ClientID {
		fail(http.StatusBadRequest, "Single sign-on settings changed during sign-in. Start again.", errors.New("settings changed during sign-in"))
		return
	}
	code := query.Get("code")
	if code == "" {
		fail(http.StatusBadRequest, "The provider returned no authorization code.", errors.New("missing code"))
		return
	}
	provider, _, err := a.oidc.provider(r.Context(), settings.Issuer)
	if err != nil {
		fail(http.StatusServiceUnavailable, fmt.Sprintf("%s is unreachable right now. Sign in with the local admin account instead.", settings.Name()), err)
		return
	}
	ctx, cancel := a.oidc.context(r.Context())
	defer cancel()
	token, err := oauthConfig(settings, provider).Exchange(ctx, code, oauth2.VerifierOption(pending.Verifier))
	if err != nil {
		fail(http.StatusUnauthorized, "The provider rejected the sign-in. Check the client ID, client secret, and redirect URI.", err)
		return
	}
	rawIDToken, _ := token.Extra("id_token").(string)
	if rawIDToken == "" {
		fail(http.StatusUnauthorized, "The provider returned no ID token. Make sure the openid scope is allowed.", errors.New("missing id_token"))
		return
	}
	idToken, err := provider.Verifier(&oidc.Config{ClientID: settings.ClientID}).Verify(ctx, rawIDToken)
	if err != nil {
		fail(http.StatusUnauthorized, "The ID token could not be verified.", err)
		return
	}
	if len(idToken.Nonce) != len(pending.Nonce) || subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(pending.Nonce)) != 1 {
		fail(http.StatusUnauthorized, "The ID token could not be verified.", errors.New("nonce mismatch"))
		return
	}
	claims := map[string]any{}
	if err := idToken.Claims(&claims); err != nil {
		fail(http.StatusUnauthorized, "The ID token could not be read.", err)
		return
	}
	// Some providers put groups or email only in userinfo. Signed ID token
	// claims always take precedence, and userinfo must name the same subject.
	if info, infoErr := provider.UserInfo(ctx, oauth2.StaticTokenSource(token)); infoErr == nil && info.Subject == idToken.Subject {
		extra := map[string]any{}
		if info.Claims(&extra) == nil {
			for key, value := range extra {
				if _, exists := claims[key]; !exists {
					claims[key] = value
				}
			}
		}
	}
	id, err := authorizeOIDC(settings, claims)
	if errors.Is(err, errNotAdmin) {
		log.Printf("auth: %s sign-in for %q (subject %s) from %s denied: not a listed administrator user or group", settings.Name(), id.Username, id.Subject, remoteHost(r))
		a.renderLogin(w, settings, fmt.Sprintf("You signed in to %s as %s, but that account is not allowed to administer this relay.", settings.Name(), id.Username), http.StatusForbidden)
		return
	}
	if err != nil {
		fail(http.StatusUnauthorized, "The ID token is missing required claims.", err)
		return
	}
	if settings.ProviderLogout {
		id.IDToken = rawIDToken
	}
	if err := a.startSession(w, id); err != nil {
		http.Error(w, "could not create session", http.StatusInternalServerError)
		return
	}
	log.Printf("auth: %s sign-in succeeded for %q (subject %s) from %s", settings.Name(), id.Username, id.Subject, remoteHost(r))
	// The session cookie is SameSite=Strict, and browsers withhold Strict
	// cookies for the rest of a redirect chain that began on another site.
	// Continuing from a page on this origin makes the next request same-site.
	a.render(w, "continue", pageData{Title: "Signing in", RedirectTo: "/queue", Notice: "Signed in as " + id.Username + "."}, http.StatusOK)
}

func describeProviderError(code string) string {
	switch code {
	case "access_denied":
		return "access was denied"
	case "login_required", "interaction_required", "consent_required":
		return "the provider needs you to sign in again"
	default:
		if claimNamePattern.MatchString(code) {
			return code
		}
		return "an error was returned"
	}
}

func (a *app) startSession(w http.ResponseWriter, id identity) error {
	token, err := a.sessions.create(id)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionLifetime.Seconds()),
	})
	return nil
}

// providerLogoutURL builds the RP-initiated logout redirect, when enabled.
func (a *app) providerLogoutURL(ctx context.Context, current session) string {
	if current.Identity.Method != authMethodOIDC || current.Identity.IDToken == "" {
		return ""
	}
	settings, err := a.loadOIDCSettings(ctx)
	if err != nil || !settings.Enabled || !settings.ProviderLogout {
		return ""
	}
	_, metadata, err := a.oidc.provider(ctx, settings.Issuer)
	if err != nil || metadata.EndSessionEndpoint == "" {
		return ""
	}
	target, err := url.Parse(metadata.EndSessionEndpoint)
	if err != nil || target.Scheme != "https" {
		return ""
	}
	query := target.Query()
	query.Set("id_token_hint", current.Identity.IDToken)
	query.Set("client_id", settings.ClientID)
	query.Set("post_logout_redirect_uri", settings.PublicURL+"/login")
	target.RawQuery = query.Encode()
	return target.String()
}

func requestHost(r *http.Request) string {
	host := r.Host
	if name, port, err := net.SplitHostPort(host); err == nil && port == "443" {
		return name
	}
	return host
}

func defaultPublicURL(r *http.Request) string {
	return "https://" + requestHost(r)
}

// securityView is the Security page.
type securityView struct {
	LocalSession bool
	OIDC         oidcSettings
	Check        oidcCheck
}

func (a *app) renderSecurity(w http.ResponseWriter, r *http.Request, current session, settings oidcSettings, check oidcCheck, message, notice string, status int) {
	if settings.PublicURL == "" {
		settings.PublicURL = defaultPublicURL(r)
	}
	settings.ClientSecret = ""
	a.render(w, "security", pageData{
		Title:         "Security",
		CSRF:          current.CSRF,
		Error:         message,
		Notice:        notice,
		Authenticated: true,
		Security:      securityView{LocalSession: current.Identity.Method == authMethodLocal, OIDC: settings, Check: check},
	}, status)
}

func (a *app) securityGet(w http.ResponseWriter, r *http.Request) {
	current, _ := a.sessions.fromRequest(r)
	settings, err := a.loadOIDCSettings(r.Context())
	if err != nil {
		a.render(w, "error", pageData{Title: "Security", Error: "Could not read sign-in settings: " + err.Error(), CSRF: current.CSRF, Authenticated: true}, http.StatusServiceUnavailable)
		return
	}
	a.renderSecurity(w, r, current, settings, oidcCheck{}, "", r.URL.Query().Get("notice"), http.StatusOK)
}

func (a *app) securityPasswordPost(w http.ResponseWriter, r *http.Request) {
	current, _ := a.sessions.fromRequest(r)
	if err := parseLimitedForm(w, r); err != nil {
		return
	}
	if !validCSRF(r, current) {
		http.Error(w, "invalid request token", http.StatusForbidden)
		return
	}
	secret, err := a.loadAuthSecret(r.Context())
	if err != nil {
		a.render(w, "error", pageData{Title: "Security", Error: err.Error(), CSRF: current.CSRF, Authenticated: true}, http.StatusServiceUnavailable)
		return
	}
	settings := oidcSettingsFromSecret(secret)
	fail := func(status int, message string) {
		a.renderSecurity(w, r, current, settings, oidcCheck{}, message, "", status)
	}
	// Someone already signed in locally proves they still hold the password.
	// An administrator from the provider may reset it, which is how a
	// forgotten recovery password is replaced.
	if current.Identity.Method == authMethodLocal {
		remote := remoteHost(r)
		if wait := a.loginAttempts.retryAfter(remote); wait > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			fail(http.StatusTooManyRequests, "Too many failed attempts. Try again shortly.")
			return
		}
		if !verifyPassword(string(secret["ADMIN_PASSWORD_HASH"]), r.FormValue("current_password")) {
			a.loginAttempts.failed(remote)
			fail(http.StatusBadRequest, "The current password is incorrect.")
			return
		}
		a.loginAttempts.succeeded(remote)
	}
	password := r.FormValue("new_password")
	if password != r.FormValue("new_password_confirm") {
		fail(http.StatusBadRequest, "The new passwords do not match.")
		return
	}
	if err := validatePassword(password); err != nil {
		fail(http.StatusBadRequest, err.Error())
		return
	}
	hash, err := hashPassword(password)
	if err != nil {
		http.Error(w, "could not hash password", http.StatusInternalServerError)
		return
	}
	if err := a.kube.updateSecret(r.Context(), a.authSecret, func(data map[string][]byte) { data["ADMIN_PASSWORD_HASH"] = []byte(hash) }); err != nil {
		fail(http.StatusInternalServerError, "Could not save the password: "+err.Error())
		return
	}
	ended := a.sessions.revoke(sessionToken(r), func(s session) bool { return s.Identity.Method != authMethodLocal })
	log.Printf("auth: local admin password changed by %q from %s; %d other local session(s) signed out", current.Identity.Username, remoteHost(r), ended)
	redirectNotice(w, r, "/security", "The admin password was changed. Other sessions signed in with it were signed out.")
}

func (a *app) securityOIDCPost(w http.ResponseWriter, r *http.Request) {
	current, _ := a.sessions.fromRequest(r)
	if err := parseLimitedForm(w, r); err != nil {
		return
	}
	if !validCSRF(r, current) {
		http.Error(w, "invalid request token", http.StatusForbidden)
		return
	}
	existing, err := a.loadOIDCSettings(r.Context())
	if err != nil {
		a.render(w, "error", pageData{Title: "Security", Error: err.Error(), CSRF: current.CSRF, Authenticated: true}, http.StatusServiceUnavailable)
		return
	}
	settings := oidcSettingsFromForm(r)
	if settings.ClientSecret == "" {
		settings.ClientSecret = existing.ClientSecret
	}
	settings.HasSecret = settings.ClientSecret != ""
	if err := validateOIDCSettings(settings); err != nil {
		a.renderSecurity(w, r, current, settings, oidcCheck{}, err.Error(), "", http.StatusBadRequest)
		return
	}
	check := oidcCheck{}
	if settings.Issuer != "" {
		issuer, metadata, discoverErr := a.oidc.discover(r.Context(), settings.Issuer)
		check = oidcCheck{Ran: true, OK: discoverErr == nil, Error: errorString(discoverErr), Issuer: issuer, Metadata: metadata}
		if discoverErr == nil {
			settings.Issuer = issuer
			check.Notes = checkProviderMetadata(settings, metadata)
		} else if settings.Enabled {
			a.renderSecurity(w, r, current, settings, check, "Single sign-on was not turned on because the provider could not be reached or its issuer did not match. Fix the issuer URL or save with single sign-on off.", "", http.StatusBadRequest)
			return
		}
	}
	if err := a.kube.updateSecret(r.Context(), a.authSecret, settings.apply); err != nil {
		a.renderSecurity(w, r, current, settings, check, "Could not save sign-in settings: "+err.Error(), "", http.StatusInternalServerError)
		return
	}
	// End provider sessions the new settings no longer allow, including the
	// current one when an administrator removes their own access.
	ended := a.sessions.revoke("", func(s session) bool { return s.Identity.Method != authMethodOIDC || settings.allows(s.Identity) })
	log.Printf("auth: single sign-on settings saved by %q from %s (enabled=%t, issuer=%s); %d session(s) no longer allowed were signed out", current.Identity.Username, remoteHost(r), settings.Enabled, settings.Issuer, ended)
	notice := "Single sign-on settings saved. It is off; only the local admin account can sign in."
	if settings.Enabled {
		notice = fmt.Sprintf("Single sign-on settings saved. The sign-in page now offers %s.", settings.Name())
	}
	if ended > 0 {
		notice += fmt.Sprintf(" %d session(s) no longer allowed by these settings were signed out.", ended)
	}
	if _, still := a.sessions.fromRequest(r); !still {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	a.renderSecurity(w, r, current, settings, check, "", notice, http.StatusOK)
}

// securityOIDCTest re-runs discovery for the saved settings without saving.
func (a *app) securityOIDCTest(w http.ResponseWriter, r *http.Request) {
	current, _ := a.sessions.fromRequest(r)
	if err := parseLimitedForm(w, r); err != nil {
		return
	}
	if !validCSRF(r, current) {
		http.Error(w, "invalid request token", http.StatusForbidden)
		return
	}
	settings, err := a.loadOIDCSettings(r.Context())
	if err != nil {
		a.render(w, "error", pageData{Title: "Security", Error: err.Error(), CSRF: current.CSRF, Authenticated: true}, http.StatusServiceUnavailable)
		return
	}
	if settings.Issuer == "" {
		a.renderSecurity(w, r, current, settings, oidcCheck{}, "Save an issuer URL first.", "", http.StatusBadRequest)
		return
	}
	_, metadata, fetchErr := a.oidc.fetch(r.Context(), settings.Issuer)
	check := oidcCheck{Ran: true, OK: fetchErr == nil, Error: errorString(fetchErr), Issuer: settings.Issuer, Metadata: metadata}
	if fetchErr == nil {
		check.Notes = checkProviderMetadata(settings, metadata)
	}
	a.renderSecurity(w, r, current, settings, check, "", "", http.StatusOK)
}
