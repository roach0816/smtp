package main

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	passwordIterations               = 600_000
	sessionLifetime                  = 8 * time.Hour
	sessionCookie                    = "smtp_admin_session"
	commandTimeout                   = 15 * time.Second
	mailLogPath                      = "/var/log/smtp-admin/mail.log"
	certificateName                  = "smtp-relay-admin"
	sesUSEast1OutboundUSDPerThousand = 0.10
)

// version is replaced at build time from the repository's VERSION file.
var version = "dev"

var (
	domainPattern          = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	hostnamePattern        = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	timezonePattern        = regexp.MustCompile(`^[A-Za-z0-9_+./-]{1,80}$`)
	restrictPattern        = regexp.MustCompile(`^[A-Za-z0-9_, ]{1,500}$`)
	postfixDurationPattern = regexp.MustCompile(`^[0-9]+[smhdw]?$`)
	mailLogSuffixPattern   = regexp.MustCompile(`^\.[0-9]+(?:\.gz)?$`)
	queueIDPattern         = regexp.MustCompile(`^[A-Za-z0-9]{5,64}$`)
	resourcePattern        = regexp.MustCompile(`^[a-z0-9](?:[-a-z0-9.]{0,251}[a-z0-9])?$`)
	queueManagerLogPattern = regexp.MustCompile(`(?i)\bpostfix/qmgr\[[0-9]+\]:\s+([a-z0-9]{5,64}):.*\bfrom=<([^>]*)>`)
	deliveryLogPattern     = regexp.MustCompile(`(?i)\bpostfix/(?:smtp|lmtp|error)\[[0-9]+\]:\s+([a-z0-9]{5,64}):.*\bstatus=(sent|deferred|bounced)\b`)
	deliveryDelayPattern   = regexp.MustCompile(`(?i)\bdelay=([0-9]+(?:\.[0-9]+)?)`)
	rejectedLogPattern     = regexp.MustCompile(`(?i)\bpostfix/(?:smtpd|postscreen)\[[0-9]+\]:.*\bNOQUEUE:\s+reject:`)
)

//go:embed web/templates/*.html web/static/*
var webFiles embed.FS

type app struct {
	kube          *kubeClient
	templates     *template.Template
	configSecret  string
	authSecret    string
	tlsSecret     string
	podName       string
	smtpService   string
	setupCSRF     string
	sessions      *sessionStore
	loginAttempts *attemptStore
	monitor       *relayMonitor
	metricsURL    string
	sesHistory    *sesHistory
	oidc          *oidcManager
}

type smtpConfig struct {
	Timezone              string
	Hostname              string
	RelayHost             string
	RelayUsername         string
	RelayPassword         string
	AllowedSenderDomains  string
	MyNetworks            string
	RecipientRestrictions string
	TLSSecurityLevel      string
	LogFormat             string
	MessageSizeLimit      string
	RecipientLimit        string
	ClientConnectionLimit string
	ClientConnectionRate  string
	ClientMessageRate     string
	MaximalQueueLifetime  string
	BounceQueueLifetime   string
	DelayWarningTime      string
	HELORequired          string
	TLSLogLevel           string
}

type pageData struct {
	Title               string
	CSRF                string
	Error               string
	Notice              string
	Config              smtpConfig
	Configured          bool
	Queue               []queueMessage
	QueueError          string
	QueueCount          int
	QueueBytes          int64
	Deferred            int
	Held                int
	OldestQueued        string
	MailStats           mailStatisticsView
	ActivityChart       chartData
	ActivityTable       []activityTableRow
	SESHistory          sesHistoryView
	StatsError          string
	SMTPHostname        string
	SMTPAddress         string
	SMTPPort            int
	EndpointError       string
	Certificate         certificateView
	CertificateError    string
	CertificateConfig   certificateConfig
	IssuerOptions       []issuerOption
	IssuerError         string
	HasReadyIssuer      bool
	CertificateProgress certificateProgressView
	ProgressError       string
	AutoRefresh         bool
	AdminPort           string
	ShowSecrets         bool
	Authenticated       bool
	Health              relayHealthView
	MetricsURL          string
	Metrics             string
	UpdatedAt           string
	SSO                 ssoView
	Security            securityView
	Viewer              identity
	RedirectTo          string
}

// ssoView is what the sign-in page needs to offer the identity provider.
type ssoView struct {
	Enabled bool
	Name    string
}

type certificateProgressView struct {
	Visible    bool
	InProgress bool
	Steps      []certificateProgressStep
}

type certificateProgressStep struct {
	Name       string
	State      string
	Class      string
	Detail     string
	Completion string
}

type certificateConfig struct {
	DNSName    string
	IssuerName string
	IssuerKind string
}

type issuerOption struct {
	Value       string
	Label       string
	Name        string
	Kind        string
	Status      string
	Ready       bool
	Recommended bool
	Selected    bool
}

type certificateView struct {
	State       string
	StateClass  string
	Mode        string
	DNSNames    string
	Issuer      string
	Expires     string
	RenewalTime string
	Reason      string
	Message     string
	Managed     bool
	CanRenew    bool
	CanRemove   bool
}

type queueMessage struct {
	QueueName   string           `json:"queue_name"`
	QueueID     string           `json:"queue_id"`
	ArrivalTime int64            `json:"arrival_time"`
	MessageSize int64            `json:"message_size"`
	Sender      string           `json:"sender"`
	Recipients  []queueRecipient `json:"recipients"`
}

type queueRecipient struct {
	Address     string `json:"address"`
	DelayReason string `json:"delay_reason"`
}

type mailStatistics struct {
	Accepted24h                int
	Delivered1h                int
	Delivered24h               int
	DeliveredPrevious24h       int
	Bounced24h                 int
	Rejected24h                int
	DeferredAttempts24h        int
	P95DeliveryDelay           time.Duration
	DeliveryDelaySamples       int
	DeliveredMonth             int
	SESRecipientsMonth         int
	DeliveredPreviousMonth     int
	SESRecipientsPreviousMonth int
	LastSuccessfulRelay        time.Time
	LatestIssue                mailIssue
	HourlyActivity             []mailActivityBucket
	// MonthlyUsage holds SES handoffs per calendar month ("2006-01") for every
	// month the retained logs reach, and LogsFrom is the oldest logged event.
	MonthlyUsage map[string]monthUsage
	LogsFrom     time.Time
}

type mailIssue struct {
	OccurredAt time.Time
	Category   string
}

type mailStatisticsView struct {
	Accepted24h           int
	Delivered1h           int
	Delivered24h          int
	DeliveredComparison   metricComparisonView
	Bounced24h            int
	Rejected24h           int
	DeferredAttempts24h   int
	P95DeliveryDelay      string
	DeliveredMonth        int
	SESRecipientsMonth    int
	SESMonthLabel         string
	EstimatedSESCostMonth string
	SESCostComparison     metricComparisonView
	LastSuccessfulRelay   string
	LatestIssueCategory   string
	LatestIssueTime       string
	UpdatedAt             string
}

type metricComparisonView struct {
	Change  string
	Context string
	Class   string
}

type queueSummary struct {
	Bytes         int64
	Deferred      int
	Held          int
	OldestMessage string
}

type mailActivityBucket struct {
	Start     time.Time
	Delivered int
	Issues    int
}

func main() {
	logger := log.New(os.Stdout, "smtp-admin: ", log.LstdFlags|log.LUTC)
	kube, err := newInClusterKubeClient()
	if err != nil {
		logger.Fatalf("initialize Kubernetes client: %v", err)
	}

	templates, err := template.New("pages").Funcs(templateFuncs()).ParseFS(webFiles, "web/templates/*.html")
	if err != nil {
		logger.Fatalf("parse templates: %v", err)
	}

	setupCSRF, err := randomToken(24)
	if err != nil {
		logger.Fatalf("create first-run setup token: %v", err)
	}

	a := &app{
		kube:          kube,
		templates:     templates,
		configSecret:  envOr("CONFIG_SECRET", "smtp-runtime-config"),
		authSecret:    envOr("AUTH_SECRET", "smtp-admin-auth"),
		tlsSecret:     envOr("TLS_SECRET", "smtp-admin-tls"),
		podName:       envOr("POD_NAME", "smtp-relay-0"),
		smtpService:   envOr("SMTP_SERVICE", "smtp-relay"),
		setupCSRF:     setupCSRF,
		sessions:      newSessionStore(),
		loginAttempts: newAttemptStore(),
		sesHistory:    newSESHistory(kube, sesHistoryConfigMap),
		oidc:          newOIDCManager(nil),
	}
	go a.recordSESHistoryPeriodically(logger)
	staticFiles, err := fs.Sub(webFiles, "web/static")
	if err != nil {
		logger.Fatalf("load static files: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.health)
	mux.HandleFunc("GET /version", a.version)
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFiles))))
	mux.HandleFunc("GET /", a.home)
	mux.HandleFunc("GET /setup", a.setupGet)
	mux.HandleFunc("POST /setup", a.setupPost)
	mux.HandleFunc("GET /login", a.loginGet)
	mux.HandleFunc("POST /login", a.loginPost)
	mux.HandleFunc("POST /logout", a.requireAuth(a.logoutPost))
	mux.HandleFunc("GET "+sessionInfoPath, a.sessionInfo)
	mux.HandleFunc("GET "+oidcStartPath, a.oidcStart)
	mux.HandleFunc("GET "+oidcCallbackPath, a.oidcCallback)
	mux.HandleFunc("GET /security", a.requireAuth(a.securityGet))
	mux.HandleFunc("POST /security/password", a.requireAuth(a.securityPasswordPost))
	mux.HandleFunc("POST /security/oidc", a.requireAuth(a.securityOIDCPost))
	mux.HandleFunc("POST /security/oidc/test", a.requireAuth(a.securityOIDCTest))
	mux.HandleFunc("GET /config", a.requireAuth(a.configGet))
	mux.HandleFunc("POST /config", a.requireAuth(a.configPost))
	mux.HandleFunc("GET /queue", a.requireAuth(a.queueGet))
	mux.HandleFunc("POST /queue/flush", a.requireAuth(a.queueFlush))
	mux.HandleFunc("POST /queue/action", a.requireAuth(a.queueAction))
	mux.HandleFunc("POST /certificate/renew", a.requireAuth(a.certificateRenew))
	mux.HandleFunc("POST /certificate/remove", a.requireAuth(a.certificateRemove))
	mux.HandleFunc("GET /monitoring", a.requireAuth(a.monitoringGet))
	mux.HandleFunc("GET /monitoring/zabbix/{version}", a.requireAuth(a.zabbixTemplate))
	mux.HandleFunc("GET /certificate", a.requireAuth(a.certificateGet))
	mux.HandleFunc("POST /certificate", a.requireAuth(a.certificatePost))

	server := &http.Server{
		Addr:              envOr("LISTEN_ADDRESS", ":8443"),
		Handler:           securityHeaders(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	fallbackCertificate, err := a.ensureTLSCertificate(context.Background())
	if err != nil {
		logger.Fatalf("initialize HTTPS certificate: %v", err)
	}
	certificateFile := envOr("TLS_CERT_FILE", "/var/run/smtp-admin-tls/tls.crt")
	privateKeyFile := envOr("TLS_KEY_FILE", "/var/run/smtp-admin-tls/tls.key")
	// Kubernetes updates projected Secret volumes atomically. Loading the
	// keypair on each new TLS connection makes certificates created or renewed
	// from the web interface visible without changing deployment values.
	servedCertificate := func() (*tls.Certificate, error) {
		certificate, loadErr := tls.LoadX509KeyPair(certificateFile, privateKeyFile)
		if loadErr == nil {
			return &certificate, nil
		}
		return &fallbackCertificate, nil
	}
	tlsConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return servedCertificate() }
	server.TLSConfig = tlsConfig
	a.monitor = newRelayMonitor(mailLogPath, envOr("SMTP_PROBE_ADDRESS", "127.0.0.1:587"), servedCertificate)
	a.metricsURL = os.Getenv("METRICS_URL")
	hops, hopsErr := parseTrustedProxyHops(os.Getenv("TRUSTED_PROXY_HOPS"))
	if hopsErr != nil {
		logger.Printf("ignoring TRUSTED_PROXY_HOPS: %v; using the connection's address", hopsErr)
	}
	trustedProxyHops = hops

	go func() {
		logger.Printf("listening with HTTPS on %s", server.Addr)
		if err := server.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Fatalf("serve: %v", err)
		}
	}()

	var redirectServer *http.Server
	if redirectAddress := os.Getenv("HTTP_LISTEN_ADDRESS"); redirectAddress != "" {
		redirectServer = &http.Server{
			Addr:              redirectAddress,
			Handler:           httpsRedirectHandler(""),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    8 << 10,
		}
		go func() {
			logger.Printf("redirecting HTTP to HTTPS on %s", redirectServer.Addr)
			if err := redirectServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Fatalf("serve HTTP redirect: %v", err)
			}
		}()
	}

	// Metrics use their own cluster-internal listener so a scraper never needs
	// an administrator session and the admin routes are never exposed here.
	var metricsServer *http.Server
	if metricsAddress := os.Getenv("METRICS_LISTEN_ADDRESS"); metricsAddress != "" {
		metricsServer = &http.Server{
			Addr:              metricsAddress,
			Handler:           metricsHandler(a.monitor),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    8 << 10,
		}
		go func() {
			logger.Printf("serving metrics on %s", metricsServer.Addr)
			if err := metricsServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Fatalf("serve metrics: %v", err)
			}
		}()
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = server.Shutdown(ctx)
	if redirectServer != nil {
		_ = redirectServer.Shutdown(ctx)
	}
	if metricsServer != nil {
		_ = metricsServer.Shutdown(ctx)
	}
}

func templateFuncs() template.FuncMap {
	return template.FuncMap{
		"appVersion": func() string { return version },
		"formatTime": func(epoch int64) string {
			if epoch == 0 {
				return "Unknown"
			}
			return time.Unix(epoch, 0).Local().Format("2006-01-02 15:04:05 MST")
		},
		"formatAge":   func(epoch int64) string { return formatMessageAge(time.Now(), epoch) },
		"formatBytes": formatBytes,
		"recipientList": func(recipients []queueRecipient) string {
			values := make([]string, 0, len(recipients))
			for _, recipient := range recipients {
				values = append(values, recipient.Address)
			}
			return strings.Join(values, ", ")
		},
		"delayReason": func(recipients []queueRecipient) string {
			for _, recipient := range recipients {
				if recipient.DelayReason != "" {
					return recipient.DelayReason
				}
			}
			return ""
		},
	}
}

func httpsRedirectHandler(configuredHostname string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hostname := configuredHostname
		if hostname == "" {
			hostname = r.Host
			if host, _, err := net.SplitHostPort(r.Host); err == nil {
				hostname = host
			}
		}
		target := url.URL{Scheme: "https", Host: hostname, Path: r.URL.Path, RawQuery: r.URL.RawQuery}
		http.Redirect(w, r, target.String(), http.StatusPermanentRedirect)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (a *app) health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok\n")
}

func (a *app) version(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, version+"\n")
}

func (a *app) home(w http.ResponseWriter, r *http.Request) {
	configured, err := a.isConfigured(r.Context())
	if err != nil {
		a.render(w, "error", pageData{Title: "Unavailable", Error: "Could not read configuration: " + err.Error()}, http.StatusServiceUnavailable)
		return
	}
	if !configured {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if _, ok := a.sessions.fromRequest(r); !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/queue", http.StatusSeeOther)
}

func (a *app) setupGet(w http.ResponseWriter, r *http.Request) {
	configured, err := a.isConfigured(r.Context())
	if err != nil {
		a.render(w, "error", pageData{Title: "Unavailable", Error: "Could not check first-run state: " + err.Error()}, http.StatusServiceUnavailable)
		return
	}
	if configured {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	a.render(w, "setup", pageData{Title: "First-run setup", Config: defaultConfig(), CSRF: a.setupCSRF}, http.StatusOK)
}

func (a *app) setupPost(w http.ResponseWriter, r *http.Request) {
	configured, err := a.isConfigured(r.Context())
	if err != nil {
		a.render(w, "error", pageData{Title: "Unavailable", Error: err.Error()}, http.StatusServiceUnavailable)
		return
	}
	if configured {
		http.Error(w, "first-run setup is already complete", http.StatusConflict)
		return
	}
	if err := parseLimitedForm(w, r); err != nil {
		return
	}
	if !validSetupCSRF(r, a.setupCSRF) {
		http.Error(w, "invalid setup request token", http.StatusForbidden)
		return
	}
	config := configFromForm(r)
	password := r.FormValue("admin_password")
	if password != r.FormValue("admin_password_confirm") {
		a.render(w, "setup", pageData{Title: "First-run setup", Config: config, Error: "The administrator passwords do not match.", CSRF: r.FormValue("csrf")}, http.StatusBadRequest)
		return
	}
	if err := validatePassword(password); err != nil {
		a.render(w, "setup", pageData{Title: "First-run setup", Config: config, Error: err.Error(), CSRF: r.FormValue("csrf")}, http.StatusBadRequest)
		return
	}
	if err := validateConfig(config, true); err != nil {
		a.render(w, "setup", pageData{Title: "First-run setup", Config: config, Error: err.Error(), CSRF: r.FormValue("csrf")}, http.StatusBadRequest)
		return
	}

	hash, err := hashPassword(password)
	if err != nil {
		a.render(w, "error", pageData{Title: "Setup failed", Error: err.Error()}, http.StatusInternalServerError)
		return
	}
	if err := a.kube.upsertSecret(r.Context(), a.configSecret, config.secretData(nil)); err != nil {
		a.render(w, "setup", pageData{Title: "First-run setup", Config: config, Error: "Could not save SMTP configuration: " + err.Error(), CSRF: r.FormValue("csrf")}, http.StatusInternalServerError)
		return
	}
	if err := a.kube.updateSecret(r.Context(), a.authSecret, func(data map[string][]byte) { data["ADMIN_PASSWORD_HASH"] = []byte(hash) }); err != nil {
		a.render(w, "setup", pageData{Title: "First-run setup", Config: config, Error: "Could not save administrator password: " + err.Error(), CSRF: r.FormValue("csrf")}, http.StatusInternalServerError)
		return
	}
	a.render(w, "restarting", pageData{Title: "Setup complete", Notice: "Configuration saved. Postfix is restarting with the new settings."}, http.StatusOK)
	a.restartPodSoon()
}

func (a *app) loginGet(w http.ResponseWriter, r *http.Request) {
	configured, err := a.isConfigured(r.Context())
	if err != nil {
		a.render(w, "error", pageData{Title: "Unavailable", Error: err.Error()}, http.StatusServiceUnavailable)
		return
	}
	if !configured {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if _, ok := a.sessions.fromRequest(r); ok {
		http.Redirect(w, r, "/queue", http.StatusSeeOther)
		return
	}
	settings, _ := a.loadOIDCSettings(r.Context())
	a.renderLogin(w, settings, "", http.StatusOK)
}

func (a *app) loginPost(w http.ResponseWriter, r *http.Request) {
	if err := parseLimitedForm(w, r); err != nil {
		return
	}
	remote := remoteHost(r)
	secret, err := a.loadAuthSecret(r.Context())
	settings := oidcSettingsFromSecret(secret)
	if wait := a.loginAttempts.retryAfter(remote); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		a.renderLogin(w, settings, "Too many failed attempts. Try again shortly.", http.StatusTooManyRequests)
		return
	}
	// The password is always checked, even for a wrong username, so both
	// failures take the same time.
	username := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
	validPassword := err == nil && verifyPassword(string(secret["ADMIN_PASSWORD_HASH"]), r.FormValue("password"))
	if !validPassword || username != localAdminUsername {
		a.loginAttempts.failed(remote)
		log.Printf("auth: local sign-in failed from %s", remote)
		time.Sleep(300 * time.Millisecond)
		a.renderLogin(w, settings, "Invalid username or password.", http.StatusUnauthorized)
		return
	}
	a.loginAttempts.succeeded(remote)
	if err := a.startSession(w, localIdentity()); err != nil {
		http.Error(w, "could not create session", http.StatusInternalServerError)
		return
	}
	log.Printf("auth: local sign-in succeeded for %q from %s", localAdminUsername, remote)
	http.Redirect(w, r, "/queue", http.StatusSeeOther)
}

func (a *app) logoutPost(w http.ResponseWriter, r *http.Request) {
	session, ok := a.sessions.fromRequest(r)
	if !ok || !validCSRF(r, session) {
		http.Error(w, "invalid request token", http.StatusForbidden)
		return
	}
	a.sessions.destroy(r)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	// The provider's end-session page is opened from a page, not redirected
	// to, because the form-action CSP would block a cross-origin redirect.
	if target := a.providerLogoutURL(r.Context(), session); target != "" {
		a.render(w, "continue", pageData{Title: "Signing out", RedirectTo: target, Notice: "Signed out of SMTP Relay. Continuing to " + session.Identity.Provider + "."}, http.StatusOK)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (a *app) configGet(w http.ResponseWriter, r *http.Request) {
	session, _ := a.sessions.fromRequest(r)
	secret, _, err := a.kube.getSecret(r.Context(), a.configSecret)
	if err != nil {
		a.render(w, "error", pageData{Title: "Configuration", Error: "Could not read SMTP configuration: " + err.Error(), CSRF: session.CSRF, Authenticated: true}, http.StatusServiceUnavailable)
		return
	}
	a.render(w, "config", pageData{
		Title:         "Configuration",
		CSRF:          session.CSRF,
		Notice:        r.URL.Query().Get("notice"),
		Config:        configFromSecret(secret),
		Configured:    true,
		Authenticated: true,
	}, http.StatusOK)
}

func (a *app) configPost(w http.ResponseWriter, r *http.Request) {
	session, _ := a.sessions.fromRequest(r)
	if err := parseLimitedForm(w, r); err != nil {
		return
	}
	if !validCSRF(r, session) {
		http.Error(w, "invalid request token", http.StatusForbidden)
		return
	}
	existing, _, err := a.kube.getSecret(r.Context(), a.configSecret)
	if err != nil {
		a.render(w, "error", pageData{Title: "Configuration", Error: err.Error(), CSRF: session.CSRF, Authenticated: true}, http.StatusServiceUnavailable)
		return
	}
	config := configFromForm(r)
	if err := validateConfig(config, existing["RELAYHOST_PASSWORD"] == nil); err != nil {
		a.render(w, "config", pageData{Title: "Configuration", Config: config, Error: err.Error(), CSRF: session.CSRF, Configured: true, Authenticated: true}, http.StatusBadRequest)
		return
	}

	if err := a.kube.upsertSecret(r.Context(), a.configSecret, config.secretData(existing)); err != nil {
		a.render(w, "config", pageData{Title: "Configuration", Config: config, Error: "Could not save configuration: " + err.Error(), CSRF: session.CSRF, Configured: true, Authenticated: true}, http.StatusInternalServerError)
		return
	}
	a.render(w, "restarting", pageData{Title: "Configuration saved", Notice: "Postfix is restarting with the updated configuration."}, http.StatusOK)
	a.restartPodSoon()
}

func (a *app) queueGet(w http.ResponseWriter, r *http.Request) {
	session, _ := a.sessions.fromRequest(r)
	now := time.Now()
	messages, err := loadQueue(r.Context())
	statistics, statsErr := collectMailStatistics(now, discoverMailLogs(mailLogPath)...)
	queueStats := summarizeQueue(now, messages)
	smtpAddress, smtpPort, endpointErr := a.kube.getServiceEndpoint(r.Context(), a.smtpService)
	configSecret, _, configErr := a.kube.getSecret(r.Context(), a.configSecret)
	data := pageData{
		Title:         "Dashboard",
		CSRF:          session.CSRF,
		Authenticated: true,
		Notice:        r.URL.Query().Get("notice"),
		Error:         r.URL.Query().Get("error"),
		Queue:         messages,
		QueueCount:    len(messages),
		QueueBytes:    queueStats.Bytes,
		Deferred:      queueStats.Deferred,
		Held:          queueStats.Held,
		OldestQueued:  queueStats.OldestMessage,
		MailStats:     buildMailStatisticsView(now, statistics),
		ActivityChart: buildActivityChart(statistics.HourlyActivity, now),
		ActivityTable: buildActivityTable(statistics.HourlyActivity, now),
		SMTPAddress:   smtpAddress,
		SMTPPort:      smtpPort,
		Health:        buildRelayHealth(a.monitor.snapshot(r.Context())),
	}
	if err != nil {
		data.QueueError = err.Error()
	}
	if statsErr != nil {
		data.StatsError = statsErr.Error()
		data.SESHistory = buildSESHistoryView(now, nil, statistics)
		data.SESHistory.Error = "SES cost history is unavailable while delivery statistics cannot be read."
	} else {
		history, historyErr := a.sesHistory.record(r.Context(), now, statistics)
		data.SESHistory = buildSESHistoryView(now, history, statistics)
		if historyErr != nil {
			data.SESHistory.Error = "Recent months are shown from the logs, but the history could not be saved: " + historyErr.Error()
		}
	}
	if endpointErr != nil {
		data.EndpointError = endpointErr.Error()
	}
	if configErr != nil {
		if data.EndpointError != "" {
			data.EndpointError += "; "
		}
		data.EndpointError += "read configured hostname: " + configErr.Error()
	} else {
		data.SMTPHostname = configFromSecret(configSecret).Hostname
	}
	a.render(w, "queue", data, http.StatusOK)
}

func (a *app) queueFlush(w http.ResponseWriter, r *http.Request) {
	session, _ := a.sessions.fromRequest(r)
	if err := parseLimitedForm(w, r); err != nil {
		return
	}
	if !validCSRF(r, session) {
		http.Error(w, "invalid request token", http.StatusForbidden)
		return
	}
	if output, err := runPostfixCommand(r.Context(), "postqueue", "-f"); err != nil {
		redirectError(w, r, "/queue", "The queue could not be flushed: "+commandError(err, output))
		return
	}
	redirectNotice(w, r, "/queue", "Queue flush requested.")
}

func (a *app) queueAction(w http.ResponseWriter, r *http.Request) {
	session, _ := a.sessions.fromRequest(r)
	if err := parseLimitedForm(w, r); err != nil {
		return
	}
	if !validCSRF(r, session) {
		http.Error(w, "invalid request token", http.StatusForbidden)
		return
	}
	id := r.FormValue("queue_id")
	if !queueIDPattern.MatchString(id) {
		http.Error(w, "invalid queue identifier", http.StatusBadRequest)
		return
	}
	flags := map[string]string{"delete": "-d", "hold": "-h", "release": "-H", "requeue": "-r"}
	action := r.FormValue("action")
	flag, ok := flags[action]
	if !ok {
		http.Error(w, "invalid queue action", http.StatusBadRequest)
		return
	}
	if output, err := runPostfixCommand(r.Context(), "postsuper", flag, id); err != nil {
		redirectError(w, r, "/queue", "The "+action+" action failed for "+id+": "+commandError(err, output))
		return
	}
	redirectNotice(w, r, "/queue", strings.ToUpper(action[:1])+action[1:]+" completed for "+id+".")
}

func (a *app) certificateGet(w http.ResponseWriter, r *http.Request) {
	session, _ := a.sessions.fromRequest(r)
	view, statusErr := a.certificateStatus(r.Context())
	config := certificateConfig{IssuerKind: "ClusterIssuer"}
	resource, resourceErr := a.kube.getCertificate(r.Context(), certificateName)
	if resourceErr == nil {
		if len(resource.Spec.DNSNames) > 0 {
			config.DNSName = resource.Spec.DNSNames[0]
		}
		config.IssuerName = resource.Spec.IssuerRef.Name
		config.IssuerKind = resource.Spec.IssuerRef.Kind
	} else if !errors.Is(resourceErr, errNotFound) && statusErr == nil {
		statusErr = resourceErr
	}
	if config.DNSName == "" {
		if secret, _, err := a.kube.getSecret(r.Context(), a.configSecret); err == nil {
			config.DNSName = configFromSecret(secret).Hostname
		}
	}
	issuers, issuerErr := a.kube.listACMEIssuers(r.Context())
	hasReadyIssuer := selectIssuerOptions(issuers, config)
	progress, progressErr := a.kube.getCertificateProgress(r.Context(), certificateName)
	a.render(w, "certificate", pageData{
		Title:               "HTTPS certificate",
		CSRF:                session.CSRF,
		Notice:              r.URL.Query().Get("notice"),
		Certificate:         view,
		CertificateError:    errorString(statusErr),
		CertificateConfig:   config,
		IssuerOptions:       issuers,
		IssuerError:         errorString(issuerErr),
		HasReadyIssuer:      hasReadyIssuer,
		CertificateProgress: progress,
		ProgressError:       errorString(progressErr),
		AutoRefresh:         progress.InProgress,
		Authenticated:       true,
	}, http.StatusOK)
}

func (a *app) certificatePost(w http.ResponseWriter, r *http.Request) {
	session, _ := a.sessions.fromRequest(r)
	if err := parseLimitedForm(w, r); err != nil {
		return
	}
	if !validCSRF(r, session) {
		http.Error(w, "invalid request token", http.StatusForbidden)
		return
	}
	config := certificateConfig{
		DNSName:    strings.ToLower(strings.TrimSpace(r.FormValue("dns_name"))),
		IssuerKind: "ClusterIssuer",
	}
	issuerKind, issuerName, ok := strings.Cut(r.FormValue("issuer_ref"), "/")
	if ok {
		config.IssuerKind = issuerKind
		config.IssuerName = issuerName
	}
	if err := validateCertificateConfig(config); err != nil {
		a.renderCertificateForm(w, r, session, config, err.Error(), http.StatusBadRequest)
		return
	}
	issuers, issuerErr := a.kube.listACMEIssuers(r.Context())
	if issuerErr != nil {
		a.renderCertificateForm(w, r, session, config, "Could not verify the selected issuer: "+issuerErr.Error(), http.StatusServiceUnavailable)
		return
	}
	if !readyIssuerExists(issuers, config) {
		a.renderCertificateForm(w, r, session, config, "Select a ready ACME Issuer discovered from this cluster.", http.StatusBadRequest)
		return
	}
	if err := a.kube.upsertCertificate(r.Context(), certificateName, a.tlsSecret, config); err != nil {
		a.renderCertificateForm(w, r, session, config, "Could not save certificate configuration: "+err.Error(), http.StatusInternalServerError)
		return
	}
	redirectNotice(w, r, "/certificate", "Certificate configuration saved. cert-manager will issue or update it shortly.")
}

func (a *app) renderCertificateForm(w http.ResponseWriter, r *http.Request, userSession session, config certificateConfig, message string, status int) {
	view, statusErr := a.certificateStatus(r.Context())
	issuers, issuerErr := a.kube.listACMEIssuers(r.Context())
	hasReadyIssuer := selectIssuerOptions(issuers, config)
	progress, progressErr := a.kube.getCertificateProgress(r.Context(), certificateName)
	a.render(w, "certificate", pageData{
		Title:               "HTTPS certificate",
		CSRF:                userSession.CSRF,
		Error:               message,
		Certificate:         view,
		CertificateError:    errorString(statusErr),
		CertificateConfig:   config,
		IssuerOptions:       issuers,
		IssuerError:         errorString(issuerErr),
		HasReadyIssuer:      hasReadyIssuer,
		CertificateProgress: progress,
		ProgressError:       errorString(progressErr),
		Authenticated:       true,
	}, status)
}

func selectIssuerOptions(options []issuerOption, config certificateConfig) bool {
	hasReady := false
	hasSelection := false
	for index := range options {
		option := &options[index]
		option.Selected = option.Name == config.IssuerName && option.Kind == config.IssuerKind
		if option.Selected {
			hasSelection = true
		}
		if option.Ready {
			hasReady = true
		}
	}
	if !hasSelection {
		for index := range options {
			if options[index].Ready {
				options[index].Selected = true
				break
			}
		}
	}
	return hasReady
}

func readyIssuerExists(options []issuerOption, config certificateConfig) bool {
	for _, option := range options {
		if option.Ready && option.Name == config.IssuerName && option.Kind == config.IssuerKind {
			return true
		}
	}
	return false
}

func validateCertificateConfig(config certificateConfig) error {
	if !domainPattern.MatchString(config.DNSName) {
		return errors.New("certificate DNS name must be a fully qualified domain name")
	}
	if len(config.IssuerName) > 253 || !resourcePattern.MatchString(config.IssuerName) {
		return errors.New("issuer name must be a valid lowercase Kubernetes resource name")
	}
	if config.IssuerKind != "ClusterIssuer" && config.IssuerKind != "Issuer" {
		return errors.New("issuer type must be ClusterIssuer or Issuer")
	}
	return nil
}

func (a *app) certificateRenew(w http.ResponseWriter, r *http.Request) {
	session, _ := a.sessions.fromRequest(r)
	if err := parseLimitedForm(w, r); err != nil {
		return
	}
	if !validCSRF(r, session) {
		http.Error(w, "invalid request token", http.StatusForbidden)
		return
	}
	if err := a.kube.renewCertificate(r.Context(), certificateName, time.Now()); err != nil {
		if errors.Is(err, errNotFound) {
			http.Error(w, "cert-manager Certificate is not enabled for this deployment", http.StatusConflict)
			return
		}
		http.Error(w, "certificate renewal failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	redirectNotice(w, r, "/certificate", "Certificate renewal requested. cert-manager will update the status shortly.")
}

func (a *app) certificateRemove(w http.ResponseWriter, r *http.Request) {
	session, _ := a.sessions.fromRequest(r)
	if err := parseLimitedForm(w, r); err != nil {
		return
	}
	if !validCSRF(r, session) {
		http.Error(w, "invalid request token", http.StatusForbidden)
		return
	}
	if err := a.kube.deleteCertificate(r.Context(), certificateName); err != nil && !errors.Is(err, errNotFound) {
		http.Error(w, "could not remove cert-manager Certificate: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if err := a.kube.deleteSecret(r.Context(), a.tlsSecret); err != nil && !errors.Is(err, errNotFound) {
		http.Error(w, "could not remove certificate Secret: "+err.Error(), http.StatusInternalServerError)
		return
	}
	a.render(w, "restarting", pageData{Title: "Certificate removed", Notice: "The issued certificate was removed. The admin interface is restarting with its local self-signed certificate."}, http.StatusOK)
	a.restartPodSoon()
}

func (a *app) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		current, ok := a.sessions.fromRequest(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next(&viewerWriter{ResponseWriter: w, viewer: current.Identity}, r)
	}
}

// viewerWriter carries the signed-in identity to render, so every page can
// show who is signed in without each handler passing it along.
type viewerWriter struct {
	http.ResponseWriter
	viewer identity
}

func (w *viewerWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (a *app) render(w http.ResponseWriter, name string, data pageData, status int) {
	if viewer, ok := w.(*viewerWriter); ok && data.Authenticated {
		data.Viewer = viewer.viewer
		data.Viewer.IDToken = ""
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := a.templates.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

func (a *app) isConfigured(ctx context.Context) (bool, error) {
	secret, _, err := a.kube.getSecret(ctx, a.authSecret)
	if errors.Is(err, errNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return len(secret["ADMIN_PASSWORD_HASH"]) > 0, nil
}

func (a *app) restartPodSoon() {
	go func() {
		time.Sleep(1500 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := a.kube.deletePod(ctx, a.podName); err != nil {
			log.Printf("restart pod: %v", err)
		}
	}()
}

func (a *app) ensureTLSCertificate(ctx context.Context) (tls.Certificate, error) {
	secret, _, err := a.kube.getSecret(ctx, a.tlsSecret)
	if err == nil {
		certificate, parseErr := tls.X509KeyPair(secret["tls.crt"], secret["tls.key"])
		if parseErr == nil {
			return certificate, nil
		}
		return tls.Certificate{}, fmt.Errorf("parse existing %s Secret: %w", a.tlsSecret, parseErr)
	}
	if !errors.Is(err, errNotFound) {
		return tls.Certificate{}, err
	}

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "SMTP Relay Local Admin"},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{
			"smtp-admin.local",
			"smtp-relay-admin",
			"smtp-relay-admin.smtp",
			"smtp-relay-admin.smtp.svc",
			"localhost",
		},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	if hostIP := net.ParseIP(os.Getenv("HOST_IP")); hostIP != nil {
		template.IPAddresses = append(template.IPAddresses, hostIP)
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER})
	if err := a.kube.upsertSecret(ctx, a.tlsSecret, map[string][]byte{"tls.crt": certificatePEM, "tls.key": privateKeyPEM}); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certificatePEM, privateKeyPEM)
}

func (a *app) certificateStatus(ctx context.Context) (certificateView, error) {
	resource, err := a.kube.getCertificate(ctx, certificateName)
	if err == nil {
		view := certificateView{
			State:       "Pending",
			StateClass:  "status-warning",
			Mode:        "Managed by cert-manager",
			DNSNames:    strings.Join(resource.Spec.DNSNames, ", "),
			Issuer:      strings.TrimSpace(resource.Spec.IssuerRef.Kind + " " + resource.Spec.IssuerRef.Name),
			Expires:     formatCertificateTime(resource.Status.NotAfter),
			RenewalTime: formatCertificateTime(resource.Status.RenewalTime),
			Managed:     true,
			CanRenew:    true,
			CanRemove:   true,
		}
		var selected *certificateCondition
		for index := range resource.Status.Conditions {
			condition := &resource.Status.Conditions[index]
			if condition.Type == "Issuing" && condition.Status == "True" {
				view.State = "Issuing"
				view.StateClass = "status-warning"
				selected = condition
				break
			}
			if condition.Type == "Ready" {
				selected = condition
				if condition.Status == "True" {
					view.State = "Ready"
					view.StateClass = "status-ready"
				} else {
					view.State = "Not ready"
					view.StateClass = "status-error"
				}
			}
		}
		if selected != nil {
			view.Reason = selected.Reason
			view.Message = selected.Message
			if selected.Reason == "IncorrectIssuer" {
				view.Reason = "Replacing bootstrap certificate"
				view.Message = "The existing self-signed certificate is being replaced by the selected issuer."
			}
		}
		return view, nil
	}
	if !errors.Is(err, errNotFound) {
		return certificateView{State: "Unavailable", StateClass: "status-error", Mode: "Unknown"}, err
	}

	view := certificateView{State: "Not configured", StateClass: "status-neutral", Mode: "Local certificate"}
	secret, _, secretErr := a.kube.getSecret(ctx, a.tlsSecret)
	if errors.Is(secretErr, errNotFound) {
		return view, nil
	}
	if secretErr != nil {
		return view, secretErr
	}
	certificate, parseErr := parsePEMCertificate(secret["tls.crt"])
	if parseErr != nil {
		view.State = "Invalid"
		view.StateClass = "status-error"
		return view, parseErr
	}
	selfSigned := certificate.Subject.String() == certificate.Issuer.String() && certificate.CheckSignatureFrom(certificate) == nil
	view.State = "Installed"
	view.StateClass = "status-ready"
	view.DNSNames = strings.Join(certificate.DNSNames, ", ")
	view.Issuer = certificate.Issuer.CommonName
	if view.Issuer == "" {
		view.Issuer = certificate.Issuer.String()
	}
	view.Expires = certificate.NotAfter.Local().Format("Jan 2, 2006 at 3:04 PM MST")
	if selfSigned {
		view.State = "Self-signed"
		view.StateClass = "status-warning"
		view.Mode = "Local fallback"
		view.Message = "Enable cert-manager integration in Git to replace this browser-untrusted certificate."
	} else {
		view.Mode = "Unmanaged issued certificate"
		view.CanRemove = true
		view.Message = "This issued certificate is not currently managed by cert-manager and can be replaced from the Certificate page."
	}
	return view, nil
}

func parsePEMCertificate(value []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(value)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("TLS Secret does not contain a PEM certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse TLS certificate: %w", err)
	}
	return certificate, nil
}

func formatCertificateTime(value string) string {
	if value == "" {
		return "Pending"
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return value
	}
	return parsed.Local().Format("Jan 2, 2006 at 3:04 PM MST")
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func waitForTLSCertificate(ctx context.Context, certificateFile, privateKeyFile string) error {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var lastErr error
	for {
		if _, err := tls.LoadX509KeyPair(certificateFile, privateKeyFile); err == nil {
			return nil
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %v", ctx.Err(), lastErr)
		case <-ticker.C:
		}
	}
}

func defaultConfig() smtpConfig {
	return smtpConfig{
		Timezone:              "America/New_York",
		Hostname:              "smtp.roach3s.com",
		RelayHost:             "[email-smtp.us-east-1.amazonaws.com]:587",
		AllowedSenderDomains:  "roach3s.com colinroach.com",
		MyNetworks:            "127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16",
		RecipientRestrictions: "permit_mynetworks,reject_unauth_destination",
		TLSSecurityLevel:      "encrypt",
		LogFormat:             "json",
	}
}

func configFromForm(r *http.Request) smtpConfig {
	return smtpConfig{
		Timezone:              strings.TrimSpace(r.FormValue("timezone")),
		Hostname:              strings.TrimSpace(r.FormValue("hostname")),
		RelayHost:             strings.TrimSpace(r.FormValue("relay_host")),
		RelayUsername:         strings.TrimSpace(r.FormValue("relay_username")),
		RelayPassword:         r.FormValue("relay_password"),
		AllowedSenderDomains:  normalizeList(r.FormValue("allowed_sender_domains")),
		MyNetworks:            normalizeList(r.FormValue("my_networks")),
		RecipientRestrictions: strings.TrimSpace(r.FormValue("recipient_restrictions")),
		TLSSecurityLevel:      strings.TrimSpace(r.FormValue("tls_security_level")),
		LogFormat:             strings.TrimSpace(r.FormValue("log_format")),
		MessageSizeLimit:      strings.TrimSpace(r.FormValue("message_size_limit")),
		RecipientLimit:        strings.TrimSpace(r.FormValue("recipient_limit")),
		ClientConnectionLimit: strings.TrimSpace(r.FormValue("client_connection_limit")),
		ClientConnectionRate:  strings.TrimSpace(r.FormValue("client_connection_rate")),
		ClientMessageRate:     strings.TrimSpace(r.FormValue("client_message_rate")),
		MaximalQueueLifetime:  strings.TrimSpace(r.FormValue("maximal_queue_lifetime")),
		BounceQueueLifetime:   strings.TrimSpace(r.FormValue("bounce_queue_lifetime")),
		DelayWarningTime:      strings.TrimSpace(r.FormValue("delay_warning_time")),
		HELORequired:          strings.TrimSpace(r.FormValue("helo_required")),
		TLSLogLevel:           strings.TrimSpace(r.FormValue("tls_log_level")),
	}
}

func configFromSecret(data map[string][]byte) smtpConfig {
	return smtpConfig{
		Timezone:              string(data["TZ"]),
		Hostname:              string(data["POSTFIX_myhostname"]),
		RelayHost:             string(data["RELAYHOST"]),
		RelayUsername:         string(data["RELAYHOST_USERNAME"]),
		AllowedSenderDomains:  string(data["ALLOWED_SENDER_DOMAINS"]),
		MyNetworks:            string(data["POSTFIX_mynetworks"]),
		RecipientRestrictions: string(data["POSTFIX_smtpd_recipient_restrictions"]),
		TLSSecurityLevel:      string(data["POSTFIX_smtp_tls_security_level"]),
		LogFormat:             string(data["LOG_FORMAT"]),
		MessageSizeLimit:      string(data["POSTFIX_message_size_limit"]),
		RecipientLimit:        string(data["POSTFIX_smtpd_recipient_limit"]),
		ClientConnectionLimit: string(data["POSTFIX_smtpd_client_connection_count_limit"]),
		ClientConnectionRate:  string(data["POSTFIX_smtpd_client_connection_rate_limit"]),
		ClientMessageRate:     string(data["POSTFIX_smtpd_client_message_rate_limit"]),
		MaximalQueueLifetime:  string(data["POSTFIX_maximal_queue_lifetime"]),
		BounceQueueLifetime:   string(data["POSTFIX_bounce_queue_lifetime"]),
		DelayWarningTime:      string(data["POSTFIX_delay_warning_time"]),
		HELORequired:          string(data["POSTFIX_smtpd_helo_required"]),
		TLSLogLevel:           string(data["POSTFIX_smtp_tls_loglevel"]),
	}
}

func (c smtpConfig) secretData(existing map[string][]byte) map[string][]byte {
	password := []byte(c.RelayPassword)
	if len(password) == 0 && existing != nil {
		password = existing["RELAYHOST_PASSWORD"]
	}
	data := map[string][]byte{
		"TZ":                                   []byte(c.Timezone),
		"LOG_FORMAT":                           []byte(c.LogFormat),
		"RELAYHOST":                            []byte(c.RelayHost),
		"RELAYHOST_USERNAME":                   []byte(c.RelayUsername),
		"RELAYHOST_PASSWORD":                   password,
		"ALLOWED_SENDER_DOMAINS":               []byte(c.AllowedSenderDomains),
		"POSTFIX_myhostname":                   []byte(c.Hostname),
		"POSTFIX_mynetworks":                   []byte(c.MyNetworks),
		"POSTFIX_smtpd_recipient_restrictions": []byte(c.RecipientRestrictions),
		"POSTFIX_smtp_tls_security_level":      []byte(c.TLSSecurityLevel),
	}
	optional := map[string]string{
		"POSTFIX_message_size_limit":                  c.MessageSizeLimit,
		"POSTFIX_smtpd_recipient_limit":               c.RecipientLimit,
		"POSTFIX_smtpd_client_connection_count_limit": c.ClientConnectionLimit,
		"POSTFIX_smtpd_client_connection_rate_limit":  c.ClientConnectionRate,
		"POSTFIX_smtpd_client_message_rate_limit":     c.ClientMessageRate,
		"POSTFIX_maximal_queue_lifetime":              c.MaximalQueueLifetime,
		"POSTFIX_bounce_queue_lifetime":               c.BounceQueueLifetime,
		"POSTFIX_delay_warning_time":                  c.DelayWarningTime,
		"POSTFIX_smtpd_helo_required":                 c.HELORequired,
		"POSTFIX_smtp_tls_loglevel":                   c.TLSLogLevel,
	}
	for key, value := range optional {
		if value != "" {
			data[key] = []byte(value)
		}
	}
	return data
}

func validateConfig(c smtpConfig, passwordRequired bool) error {
	if !timezonePattern.MatchString(c.Timezone) {
		return errors.New("enter a valid timezone such as America/New_York")
	}
	if len(c.Hostname) > 253 || !hostnamePattern.MatchString(c.Hostname) {
		return errors.New("enter a valid Postfix hostname")
	}
	if c.RelayHost == "" || len(c.RelayHost) > 255 || strings.ContainsAny(c.RelayHost, "\r\n\t ") {
		return errors.New("enter a relay host without whitespace, such as [email-smtp.us-east-1.amazonaws.com]:587")
	}
	if c.RelayUsername == "" || strings.ContainsAny(c.RelayUsername, "\r\n") {
		return errors.New("enter the SES SMTP username")
	}
	if passwordRequired && c.RelayPassword == "" {
		return errors.New("enter the SES SMTP password")
	}
	if strings.ContainsAny(c.RelayPassword, "\r\n") {
		return errors.New("the SES SMTP password cannot contain a newline")
	}
	domains := strings.Fields(c.AllowedSenderDomains)
	if len(domains) == 0 {
		return errors.New("enter at least one allowed sender domain")
	}
	for _, domain := range domains {
		if !domainPattern.MatchString(domain) {
			return fmt.Errorf("invalid sender domain: %s", domain)
		}
	}
	networks := strings.Fields(c.MyNetworks)
	if len(networks) == 0 {
		return errors.New("enter at least one trusted network")
	}
	for _, value := range networks {
		ip, _, err := net.ParseCIDR(value)
		if err != nil {
			return fmt.Errorf("invalid trusted network: %s", value)
		}
		if !ip.IsPrivate() && !ip.IsLoopback() {
			return fmt.Errorf("trusted network must be private or loopback: %s", value)
		}
	}
	if !restrictPattern.MatchString(c.RecipientRestrictions) {
		return errors.New("recipient restrictions contain unsupported characters")
	}
	if c.TLSSecurityLevel != "encrypt" && c.TLSSecurityLevel != "may" {
		return errors.New("TLS security level must be encrypt or may")
	}
	if c.LogFormat != "json" && c.LogFormat != "plain" {
		return errors.New("log format must be json or plain")
	}
	if err := validateOptionalInteger("message size limit", c.MessageSizeLimit, 0, 1<<40); err != nil {
		return err
	}
	if err := validateOptionalInteger("recipient limit", c.RecipientLimit, 1, 1_000_000); err != nil {
		return err
	}
	if err := validateOptionalInteger("client connection limit", c.ClientConnectionLimit, 0, 1_000_000); err != nil {
		return err
	}
	if err := validateOptionalInteger("client connection rate", c.ClientConnectionRate, 0, 1_000_000); err != nil {
		return err
	}
	if err := validateOptionalInteger("client message rate", c.ClientMessageRate, 0, 1_000_000); err != nil {
		return err
	}
	for label, value := range map[string]string{
		"maximal queue lifetime": c.MaximalQueueLifetime,
		"bounce queue lifetime":  c.BounceQueueLifetime,
		"delay warning time":     c.DelayWarningTime,
	} {
		if value != "" && !postfixDurationPattern.MatchString(value) {
			return fmt.Errorf("%s must be a number optionally followed by s, m, h, d, or w", label)
		}
	}
	if c.HELORequired != "" && c.HELORequired != "yes" && c.HELORequired != "no" {
		return errors.New("HELO requirement must be yes, no, or left blank")
	}
	if err := validateOptionalInteger("TLS log level", c.TLSLogLevel, 0, 4); err != nil {
		return err
	}
	return nil
}

func validateOptionalInteger(label, value string, minimum, maximum int64) error {
	if value == "" {
		return nil
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed < minimum || parsed > maximum {
		return fmt.Errorf("%s must be a whole number from %d to %d", label, minimum, maximum)
	}
	return nil
}

func validatePassword(password string) error {
	if len(password) < 12 {
		return errors.New("the administrator password must be at least 12 characters")
	}
	if len(password) > 256 {
		return errors.New("the administrator password is too long")
	}
	return nil
}

func normalizeList(value string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(value, ",", " ")), " ")
}

func loadQueue(parent context.Context) ([]queueMessage, error) {
	output, err := runPostfixCommand(parent, "postqueue", "-j")
	if err != nil {
		return nil, fmt.Errorf("Postfix queue is not available: %s", commandError(err, output))
	}
	var messages []queueMessage
	decoder := json.NewDecoder(strings.NewReader(string(output)))
	for {
		var message queueMessage
		if err := decoder.Decode(&message); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode Postfix queue: %w", err)
		}
		messages = append(messages, message)
	}
	sort.Slice(messages, func(i, j int) bool { return messages[i].ArrivalTime > messages[j].ArrivalTime })
	return messages, nil
}

// collectMailStatistics makes one streaming pass over the retained Postfix
// logs. Message outcomes are de-duplicated by queue ID, while recipient
// handoffs, retry attempts, and rejection records remain event counts.
func collectMailStatistics(now time.Time, paths ...string) (mailStatistics, error) {
	cutoff24h := now.Add(-24 * time.Hour)
	previous24hStart := now.Add(-48 * time.Hour)
	cutoff1h := now.Add(-time.Hour)
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
	previousMonthStart, previousMonthEnd := previousMonthToDate(now)
	// Reach back far enough to fill the 12-month SES history from whatever the
	// retained logs still cover.
	earliest := monthStart.AddDate(0, -sesHistoryMonths, 0)
	monthMessages := make(map[string]map[string]struct{})
	accepted := make(map[string]struct{})
	delivered24h := make(map[string]struct{})
	deliveredPrevious24h := make(map[string]struct{})
	delivered1h := make(map[string]struct{})
	deliveredMonth := make(map[string]struct{})
	deliveredPreviousMonth := make(map[string]struct{})
	deliveredAt := make(map[string]time.Time)
	bounced := make(map[string]struct{})
	issueTimes := make([]time.Time, 0)
	deliveryDelays := make([]float64, 0)
	statistics := mailStatistics{MonthlyUsage: make(map[string]monthUsage)}
	for _, path := range paths {
		file, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return mailStatistics{}, fmt.Errorf("read delivery statistics: %w", err)
		}

		var reader io.Reader = file
		var compressed *gzip.Reader
		if strings.HasSuffix(path, ".gz") {
			compressed, err = gzip.NewReader(file)
			if err != nil {
				_ = file.Close()
				return mailStatistics{}, fmt.Errorf("read compressed delivery statistics: %w", err)
			}
			reader = compressed
		}

		scanner := bufio.NewScanner(reader)
		scanner.Buffer(make([]byte, 64*1024), 1<<20)
		for scanner.Scan() {
			line := scanner.Text()
			separator := strings.IndexByte(line, ' ')
			if separator < 1 {
				continue
			}
			timestamp, err := time.Parse(time.RFC3339Nano, line[:separator])
			if err != nil || timestamp.After(now) {
				continue
			}
			if statistics.LogsFrom.IsZero() || timestamp.Before(statistics.LogsFrom) {
				statistics.LogsFrom = timestamp
			}
			if timestamp.Before(earliest) {
				continue
			}
			within24h := !timestamp.Before(cutoff24h)
			withinPrevious24h := !timestamp.Before(previous24hStart) && timestamp.Before(cutoff24h)
			withinMonth := !timestamp.Before(monthStart)
			withinPreviousMonth := !timestamp.Before(previousMonthStart) && timestamp.Before(previousMonthEnd)
			message := line[separator+1:]
			if match := queueManagerLogPattern.FindStringSubmatch(message); within24h && len(match) == 3 && match[2] != "" {
				accepted[strings.ToUpper(match[1])] = struct{}{}
			}

			if match := deliveryLogPattern.FindStringSubmatch(message); len(match) == 3 {
				queueID := strings.ToUpper(match[1])
				status := strings.ToLower(match[2])
				if status == "sent" {
					month := timestamp.In(now.Location()).Format(monthKeyLayout)
					if monthMessages[month] == nil {
						monthMessages[month] = make(map[string]struct{})
					}
					monthMessages[month][queueID] = struct{}{}
					usage := statistics.MonthlyUsage[month]
					usage.Recipients++
					statistics.MonthlyUsage[month] = usage
				}
				if status == "sent" && withinMonth {
					deliveredMonth[queueID] = struct{}{}
					statistics.SESRecipientsMonth++
				}
				if status == "sent" && withinPreviousMonth {
					deliveredPreviousMonth[queueID] = struct{}{}
					statistics.SESRecipientsPreviousMonth++
				}
				if status == "sent" && withinPrevious24h {
					deliveredPrevious24h[queueID] = struct{}{}
				}
				if !within24h {
					continue
				}
				switch status {
				case "sent":
					delivered24h[queueID] = struct{}{}
					if existing, ok := deliveredAt[queueID]; !ok || timestamp.Before(existing) {
						deliveredAt[queueID] = timestamp
					}
					if !timestamp.Before(cutoff1h) {
						delivered1h[queueID] = struct{}{}
					}
					if statistics.LastSuccessfulRelay.IsZero() || timestamp.After(statistics.LastSuccessfulRelay) {
						statistics.LastSuccessfulRelay = timestamp
					}
					if delayMatch := deliveryDelayPattern.FindStringSubmatch(message); len(delayMatch) == 2 {
						if seconds, parseErr := strconv.ParseFloat(delayMatch[1], 64); parseErr == nil {
							deliveryDelays = append(deliveryDelays, seconds)
						}
					}
				case "deferred":
					statistics.DeferredAttempts24h++
					issueTimes = append(issueTimes, timestamp)
					statistics.LatestIssue = newerIssue(statistics.LatestIssue, timestamp, classifyMailIssue(message, "deferred"))
				case "bounced":
					bounced[queueID] = struct{}{}
					issueTimes = append(issueTimes, timestamp)
					statistics.LatestIssue = newerIssue(statistics.LatestIssue, timestamp, classifyMailIssue(message, "bounced"))
				}
			}

			if within24h && rejectedLogPattern.MatchString(message) {
				statistics.Rejected24h++
				issueTimes = append(issueTimes, timestamp)
				statistics.LatestIssue = newerIssue(statistics.LatestIssue, timestamp, classifyMailIssue(message, "rejected"))
			}
		}
		scanErr := scanner.Err()
		var compressedCloseErr error
		if compressed != nil {
			compressedCloseErr = compressed.Close()
		}
		closeErr := file.Close()
		if scanErr != nil {
			return mailStatistics{}, fmt.Errorf("scan delivery statistics: %w", scanErr)
		}
		if compressedCloseErr != nil {
			return mailStatistics{}, fmt.Errorf("close compressed delivery statistics: %w", compressedCloseErr)
		}
		if closeErr != nil {
			return mailStatistics{}, fmt.Errorf("close delivery statistics: %w", closeErr)
		}
	}
	statistics.Accepted24h = len(accepted)
	statistics.Delivered1h = len(delivered1h)
	statistics.Delivered24h = len(delivered24h)
	statistics.DeliveredPrevious24h = len(deliveredPrevious24h)
	statistics.DeliveredMonth = len(deliveredMonth)
	statistics.DeliveredPreviousMonth = len(deliveredPreviousMonth)
	statistics.Bounced24h = len(bounced)
	statistics.P95DeliveryDelay = percentile95Duration(deliveryDelays)
	statistics.DeliveryDelaySamples = len(deliveryDelays)
	statistics.HourlyActivity = buildHourlyActivity(now, deliveredAt, issueTimes)
	for month, messages := range monthMessages {
		usage := statistics.MonthlyUsage[month]
		usage.Messages = len(messages)
		statistics.MonthlyUsage[month] = usage
	}
	return statistics, nil
}

func previousMonthToDate(now time.Time) (time.Time, time.Time) {
	currentMonthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
	previousMonthStart := currentMonthStart.AddDate(0, -1, 0)
	lastPreviousMonthDay := currentMonthStart.Add(-time.Nanosecond).Day()
	if now.Day() > lastPreviousMonthDay {
		return previousMonthStart, currentMonthStart
	}
	return previousMonthStart, time.Date(
		previousMonthStart.Year(), previousMonthStart.Month(), now.Day(),
		now.Hour(), now.Minute(), now.Second(), now.Nanosecond(), now.Location(),
	)
}

func discoverMailLogs(base string) []string {
	matches, err := filepath.Glob(base + "*")
	if err != nil {
		return []string{base}
	}
	paths := make([]string, 0, len(matches))
	for _, path := range matches {
		suffix := strings.TrimPrefix(path, base)
		if suffix == "" || mailLogSuffixPattern.MatchString(suffix) {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		return []string{base}
	}
	return paths
}

// buildHourlyActivity groups the last 24 hours into clock-hour buckets. The
// first bucket starts mid-hour at the window's edge and the last one is the
// current, still-running hour, so the buckets add up to the 24-hour totals.
func buildHourlyActivity(now time.Time, deliveredAt map[string]time.Time, issueTimes []time.Time) []mailActivityBucket {
	currentHour := time.Date(now.Year(), now.Month(), now.Day(), now.Hour(), 0, 0, 0, now.Location())
	start := currentHour.Add(-24 * time.Hour)
	buckets := make([]mailActivityBucket, 25)
	for index := range buckets {
		buckets[index].Start = start.Add(time.Duration(index) * time.Hour)
	}
	bucketIndex := func(timestamp time.Time) int {
		if timestamp.Before(start) {
			return -1
		}
		return int(timestamp.Sub(start) / time.Hour)
	}
	for _, timestamp := range deliveredAt {
		if index := bucketIndex(timestamp); index >= 0 && index < len(buckets) {
			buckets[index].Delivered++
		}
	}
	for _, timestamp := range issueTimes {
		if index := bucketIndex(timestamp); index >= 0 && index < len(buckets) {
			buckets[index].Issues++
		}
	}
	return buckets
}

func newerIssue(current mailIssue, occurredAt time.Time, category string) mailIssue {
	if category == "" || (!current.OccurredAt.IsZero() && !occurredAt.After(current.OccurredAt)) {
		return current
	}
	return mailIssue{OccurredAt: occurredAt, Category: category}
}

// classifyMailIssue returns only fixed labels. Raw log content, addresses, IPs,
// hostnames, and credentials are never copied into the dashboard view.
func classifyMailIssue(message, fallback string) string {
	value := strings.ToLower(message)
	switch {
	case strings.Contains(value, "client host rejected"),
		strings.Contains(value, "relay access denied"),
		strings.Contains(value, "not in mynetworks"):
		return "Untrusted SMTP client"
	case strings.Contains(value, "sender address rejected"),
		strings.Contains(value, "sender domain"):
		return "Rejected sender"
	case strings.Contains(value, "authentication failed"),
		strings.Contains(value, "sasl authentication"),
		strings.Contains(value, "authentication unsuccessful"),
		strings.Contains(value, " 535 "):
		return "Upstream authentication failure"
	case strings.Contains(value, "host or domain name not found"),
		strings.Contains(value, "name service error"),
		strings.Contains(value, "temporary lookup failure"),
		strings.Contains(value, "dns lookup"):
		return "DNS resolution failure"
	case strings.Contains(value, "tls"),
		strings.Contains(value, "starttls"),
		strings.Contains(value, "ssl"):
		return "TLS negotiation failure"
	case strings.Contains(value, "timed out"),
		strings.Contains(value, "connection refused"),
		strings.Contains(value, "network is unreachable"),
		strings.Contains(value, "no route to host"):
		return "Upstream connection failure"
	case strings.Contains(value, "recipient address rejected"),
		strings.Contains(value, "mailbox unavailable"),
		strings.Contains(value, "user unknown"),
		strings.Contains(value, " 5.1.1 "):
		return "Upstream recipient rejected"
	}
	switch fallback {
	case "deferred":
		return "Delivery deferred"
	case "bounced":
		return "Message bounced"
	case "rejected":
		return "SMTP submission rejected"
	default:
		return "Mail processing issue"
	}
}

func percentile95Duration(values []float64) time.Duration {
	if len(values) == 0 {
		return 0
	}
	sort.Float64s(values)
	rank := int(math.Ceil(0.95 * float64(len(values))))
	return time.Duration(values[rank-1] * float64(time.Second))
}

func summarizeQueue(now time.Time, messages []queueMessage) queueSummary {
	result := queueSummary{OldestMessage: "None"}
	var oldest time.Time
	for _, message := range messages {
		result.Bytes += message.MessageSize
		if strings.EqualFold(message.QueueName, "deferred") || hasDelay(message.Recipients) {
			result.Deferred++
		}
		if strings.EqualFold(message.QueueName, "hold") || strings.EqualFold(message.QueueName, "held") {
			result.Held++
		}
		if message.ArrivalTime > 0 {
			arrival := time.Unix(message.ArrivalTime, 0)
			if oldest.IsZero() || arrival.Before(oldest) {
				oldest = arrival
			}
		}
	}
	if !oldest.IsZero() {
		age := now.Sub(oldest)
		if age < 0 {
			age = 0
		}
		result.OldestMessage = formatCompactDuration(age)
	}
	return result
}

func buildMailStatisticsView(now time.Time, statistics mailStatistics) mailStatisticsView {
	previousMonthStart, _ := previousMonthToDate(now)
	previousMonthCost := formatEstimatedSESCost(statistics.SESRecipientsPreviousMonth)
	view := mailStatisticsView{
		Accepted24h:           statistics.Accepted24h,
		Delivered1h:           statistics.Delivered1h,
		Delivered24h:          statistics.Delivered24h,
		DeliveredComparison:   buildMetricComparison(statistics.Delivered24h, statistics.DeliveredPrevious24h, fmt.Sprintf("Previous 24h: %d", statistics.DeliveredPrevious24h)),
		Bounced24h:            statistics.Bounced24h,
		Rejected24h:           statistics.Rejected24h,
		DeferredAttempts24h:   statistics.DeferredAttempts24h,
		P95DeliveryDelay:      "No data",
		DeliveredMonth:        statistics.DeliveredMonth,
		SESRecipientsMonth:    statistics.SESRecipientsMonth,
		SESMonthLabel:         now.Format("January"),
		EstimatedSESCostMonth: formatEstimatedSESCost(statistics.SESRecipientsMonth),
		SESCostComparison:     buildMetricComparison(statistics.SESRecipientsMonth, statistics.SESRecipientsPreviousMonth, fmt.Sprintf("Same point in %s: %s", previousMonthStart.Format("January"), previousMonthCost)),
		LastSuccessfulRelay:   "Never",
		LatestIssueCategory:   "No issues observed",
		LatestIssueTime:       "None in the last 24 hours",
		UpdatedAt:             formatDashboardTime(now),
	}
	if statistics.DeliveryDelaySamples > 0 {
		view.P95DeliveryDelay = formatCompactDuration(statistics.P95DeliveryDelay)
	}
	if !statistics.LastSuccessfulRelay.IsZero() {
		view.LastSuccessfulRelay = formatDashboardTime(statistics.LastSuccessfulRelay)
	}
	if statistics.LatestIssue.Category != "" {
		view.LatestIssueCategory = statistics.LatestIssue.Category
		view.LatestIssueTime = formatDashboardTime(statistics.LatestIssue.OccurredAt)
	}
	return view
}

func buildMetricComparison(current, previous int, context string) metricComparisonView {
	view := metricComparisonView{Context: context, Class: "trend-neutral", Change: "No change"}
	if current == previous {
		return view
	}
	if previous == 0 {
		view.Change = "New activity"
		view.Class = "trend-up"
		return view
	}
	change := (float64(current-previous) / float64(previous)) * 100
	if change > 0 {
		view.Change = fmt.Sprintf("↑ %.1f%%", change)
		view.Class = "trend-up"
	} else {
		view.Change = fmt.Sprintf("↓ %.1f%%", math.Abs(change))
		view.Class = "trend-down"
	}
	return view
}

func formatEstimatedSESCost(recipients int) string {
	cost := float64(recipients) * sesUSEast1OutboundUSDPerThousand / 1000
	if cost == 0 || cost >= 0.01 {
		return fmt.Sprintf("$%.2f", cost)
	}
	return fmt.Sprintf("$%.4f", cost)
}

func formatDashboardTime(value time.Time) string {
	return value.Local().Format("2006-01-02 15:04:05 MST")
}

func formatMessageAge(now time.Time, epoch int64) string {
	if epoch == 0 {
		return "Unknown"
	}
	age := now.Sub(time.Unix(epoch, 0))
	switch {
	case age < time.Minute:
		return "Just now"
	case age < time.Hour:
		return fmt.Sprintf("%dm", int(age/time.Minute))
	case age < 24*time.Hour:
		return fmt.Sprintf("%dh %dm", int(age/time.Hour), int(age%time.Hour/time.Minute))
	default:
		return fmt.Sprintf("%dd %dh", int(age/(24*time.Hour)), int(age%(24*time.Hour)/time.Hour))
	}
}

func formatCompactDuration(value time.Duration) string {
	if value < time.Second {
		return fmt.Sprintf("%d ms", value.Round(time.Millisecond).Milliseconds())
	}
	if value < time.Minute {
		return fmt.Sprintf("%.1f s", value.Seconds())
	}
	if value < time.Hour {
		return fmt.Sprintf("%dm %ds", int(value/time.Minute), int(value%time.Minute/time.Second))
	}
	return fmt.Sprintf("%dh %dm", int(value/time.Hour), int(value%time.Hour/time.Minute))
}

func runPostfixCommand(parent context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, commandTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, name, args...)
	command.Env = append(os.Environ(), "LC_ALL=C")
	output, err := command.CombinedOutput()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return output, errors.New("command timed out")
	}
	return output, err
}

func commandError(err error, output []byte) string {
	message := strings.TrimSpace(string(output))
	if message == "" {
		message = err.Error()
	}
	if len(message) > 500 {
		message = message[:500]
	}
	return message
}

func hasDelay(recipients []queueRecipient) bool {
	for _, recipient := range recipients {
		if recipient.DelayReason != "" {
			return true
		}
	}
	return false
}

func formatBytes(value int64) string {
	const unit = 1024
	if value < unit {
		return fmt.Sprintf("%d B", value)
	}
	divisor, exponent := int64(unit), 0
	for n := value / unit; n >= unit; n /= unit {
		divisor *= unit
		exponent++
	}
	return fmt.Sprintf("%.1f %ciB", float64(value)/float64(divisor), "KMGTPE"[exponent])
}

func parseLimitedForm(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return err
	}
	return nil
}

func validCSRF(r *http.Request, session session) bool {
	provided := r.FormValue("csrf")
	return len(provided) == len(session.CSRF) && subtle.ConstantTimeCompare([]byte(provided), []byte(session.CSRF)) == 1
}

func validSetupCSRF(r *http.Request, expected string) bool {
	provided := r.FormValue("csrf")
	return len(provided) == len(expected) && len(provided) >= 32 && subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func redirectNotice(w http.ResponseWriter, r *http.Request, path, notice string) {
	http.Redirect(w, r, path+"?notice="+url.QueryEscape(notice), http.StatusSeeOther)
}

func redirectError(w http.ResponseWriter, r *http.Request, path, message string) {
	http.Redirect(w, r, path+"?error="+url.QueryEscape(message), http.StatusSeeOther)
}

// remoteHost is the client address used for sign-in throttling, audit logs,
// and the Account dialog. See clientAddress for how proxies are handled.
func remoteHost(r *http.Request) string {
	return clientAddress(r, trustedProxyHops)
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

// Password hashes use PBKDF2-HMAC-SHA256 with a per-password random salt. The
// implementation is local to keep the runtime dependency-free.
func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	derived := pbkdf2SHA256([]byte(password), salt, passwordIterations, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", passwordIterations, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(derived)), nil
}

func verifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iterations, err := strconv.Atoi(parts[1])
	if err != nil || iterations < 100_000 || iterations > 2_000_000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 16 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(want) != 32 {
		return false
	}
	got := pbkdf2SHA256([]byte(password), salt, iterations, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func pbkdf2SHA256(password, salt []byte, iterations, keyLength int) []byte {
	result := make([]byte, 0, keyLength)
	var blockIndex uint32 = 1
	for len(result) < keyLength {
		mac := hmac.New(sha256.New, password)
		_, _ = mac.Write(salt)
		var counter [4]byte
		binary.BigEndian.PutUint32(counter[:], blockIndex)
		_, _ = mac.Write(counter[:])
		u := mac.Sum(nil)
		block := append([]byte(nil), u...)
		for i := 1; i < iterations; i++ {
			mac = hmac.New(sha256.New, password)
			_, _ = mac.Write(u)
			u = mac.Sum(nil)
			for j := range block {
				block[j] ^= u[j]
			}
		}
		result = append(result, block...)
		blockIndex++
	}
	return result[:keyLength]
}

type session struct {
	CSRF     string
	SignedIn time.Time
	Expires  time.Time
	Identity identity
}

type sessionStore struct {
	mu       sync.Mutex
	sessions map[string]session
}

func newSessionStore() *sessionStore {
	return &sessionStore{sessions: make(map[string]session)}
}

func (s *sessionStore) create(id identity) (string, error) {
	token, err := randomToken(32)
	if err != nil {
		return "", err
	}
	csrf, err := randomToken(24)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for key, value := range s.sessions {
		if value.Expires.Before(now) {
			delete(s.sessions, key)
		}
	}
	s.sessions[token] = session{CSRF: csrf, SignedIn: now, Expires: now.Add(sessionLifetime), Identity: id}
	return token, nil
}

func (s *sessionStore) fromRequest(r *http.Request) (session, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return session{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	value, ok := s.sessions[cookie.Value]
	if !ok || value.Expires.Before(time.Now()) {
		delete(s.sessions, cookie.Value)
		return session{}, false
	}
	return value, true
}

func (s *sessionStore) destroy(r *http.Request) {
	s.mu.Lock()
	delete(s.sessions, sessionToken(r))
	s.mu.Unlock()
}

// revoke ends every session except the one named by keepToken for which keep
// returns false, and reports how many ended.
func (s *sessionStore) revoke(keepToken string, keep func(session) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	ended := 0
	for token, value := range s.sessions {
		if token != keepToken && !keep(value) {
			delete(s.sessions, token)
			ended++
		}
	}
	return ended
}

func sessionToken(r *http.Request) string {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func randomToken(length int) (string, error) {
	value := make([]byte, length)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

type loginAttempt struct {
	Failures int
	Blocked  time.Time
}

type attemptStore struct {
	mu       sync.Mutex
	attempts map[string]loginAttempt
}

func newAttemptStore() *attemptStore {
	return &attemptStore{attempts: make(map[string]loginAttempt)}
}

func (s *attemptStore) retryAfter(remote string) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	attempt := s.attempts[remote]
	if attempt.Blocked.After(time.Now()) {
		return time.Until(attempt.Blocked)
	}
	return 0
}

func (s *attemptStore) failed(remote string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	attempt := s.attempts[remote]
	attempt.Failures++
	if attempt.Failures >= 5 {
		attempt.Blocked = time.Now().Add(30 * time.Second)
		attempt.Failures = 0
	}
	s.attempts[remote] = attempt
}

func (s *attemptStore) succeeded(remote string) {
	s.mu.Lock()
	delete(s.attempts, remote)
	s.mu.Unlock()
}

var errNotFound = errors.New("not found")

type kubeClient struct {
	baseURL   string
	namespace string
	token     string
	client    *http.Client
}

type secretResource struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   resourceMetadata  `json:"metadata"`
	Data       map[string][]byte `json:"data"`
}

type resourceMetadata struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace,omitempty"`
	ResourceVersion   string            `json:"resourceVersion,omitempty"`
	Generation        int64             `json:"generation,omitempty"`
	CreationTimestamp string            `json:"creationTimestamp,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	OwnerReferences   []ownerReference  `json:"ownerReferences,omitempty"`
}

type ownerReference struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

type certificateResource struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   resourceMetadata  `json:"metadata"`
	Spec       certificateSpec   `json:"spec"`
	Status     certificateStatus `json:"status"`
}

type certificateSpec struct {
	SecretName string               `json:"secretName"`
	DNSNames   []string             `json:"dnsNames"`
	IssuerRef  certificateIssuerRef `json:"issuerRef"`
}

type certificateIssuerRef struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Group string `json:"group"`
}

type certificateStatus struct {
	Conditions  []certificateCondition `json:"conditions"`
	NotBefore   string                 `json:"notBefore"`
	NotAfter    string                 `json:"notAfter"`
	RenewalTime string                 `json:"renewalTime"`
}

type certificateCondition struct {
	Type               string `json:"type"`
	Status             string `json:"status"`
	Reason             string `json:"reason,omitempty"`
	Message            string `json:"message,omitempty"`
	LastTransitionTime string `json:"lastTransitionTime,omitempty"`
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
}

type issuerListResource struct {
	Items []issuerResource `json:"items"`
}

type issuerResource struct {
	Metadata resourceMetadata `json:"metadata"`
	Spec     issuerSpec       `json:"spec"`
	Status   issuerStatus     `json:"status"`
}

type issuerSpec struct {
	ACME *acmeIssuerSpec `json:"acme,omitempty"`
}

type acmeIssuerSpec struct {
	Server string `json:"server"`
}

type issuerStatus struct {
	Conditions []certificateCondition `json:"conditions"`
}

type certificateRequestListResource struct {
	Items []certificateRequestResource `json:"items"`
}

type certificateRequestResource struct {
	Metadata resourceMetadata         `json:"metadata"`
	Status   certificateRequestStatus `json:"status"`
}

type certificateRequestStatus struct {
	Conditions []certificateCondition `json:"conditions"`
}

type orderListResource struct {
	Items []orderResource `json:"items"`
}

type orderResource struct {
	Metadata resourceMetadata `json:"metadata"`
	Status   orderStatus      `json:"status"`
}

type orderStatus struct {
	State  string `json:"state"`
	Reason string `json:"reason"`
}

type challengeListResource struct {
	Items []challengeResource `json:"items"`
}

type challengeResource struct {
	Metadata resourceMetadata `json:"metadata"`
	Status   challengeStatus  `json:"status"`
}

type challengeStatus struct {
	State      string `json:"state"`
	Reason     string `json:"reason"`
	Presented  bool   `json:"presented"`
	Processing bool   `json:"processing"`
}

type serviceResource struct {
	Spec   serviceSpec   `json:"spec"`
	Status serviceStatus `json:"status"`
}

type serviceSpec struct {
	Ports []servicePort `json:"ports"`
}

type servicePort struct {
	Name string `json:"name"`
	Port int    `json:"port"`
}

type serviceStatus struct {
	LoadBalancer loadBalancerStatus `json:"loadBalancer"`
}

type loadBalancerStatus struct {
	Ingress []loadBalancerIngress `json:"ingress"`
}

type loadBalancerIngress struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
}

func newInClusterKubeClient() (*kubeClient, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := envOr("KUBERNETES_SERVICE_PORT_HTTPS", "443")
	namespace := envOr("POD_NAMESPACE", "smtp")
	if host == "" {
		return nil, errors.New("KUBERNETES_SERVICE_HOST is not set")
	}
	tokenBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
	if err != nil {
		return nil, err
	}
	caBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caBytes) {
		return nil, errors.New("could not parse Kubernetes CA certificate")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}
	return &kubeClient{
		baseURL:   "https://" + net.JoinHostPort(host, port),
		namespace: namespace,
		token:     strings.TrimSpace(string(tokenBytes)),
		client:    &http.Client{Transport: transport, Timeout: 10 * time.Second},
	}, nil
}

func (k *kubeClient) getSecret(ctx context.Context, name string) (map[string][]byte, string, error) {
	resource, err := k.getSecretResource(ctx, name)
	if err != nil {
		return nil, "", err
	}
	return resource.Data, resource.Metadata.ResourceVersion, nil
}

func (k *kubeClient) getSecretResource(ctx context.Context, name string) (secretResource, error) {
	var resource secretResource
	status, err := k.request(ctx, http.MethodGet, k.secretURL(name), nil, &resource)
	if status == http.StatusNotFound {
		return secretResource{}, errNotFound
	}
	if err != nil {
		return secretResource{}, err
	}
	return resource, nil
}

func (k *kubeClient) upsertSecret(ctx context.Context, name string, data map[string][]byte) error {
	_, resourceVersion, err := k.getSecret(ctx, name)
	resource := secretResource{
		APIVersion: "v1",
		Kind:       "Secret",
		Metadata:   resourceMetadata{Name: name, Namespace: k.namespace, ResourceVersion: resourceVersion},
		Data:       data,
	}
	if errors.Is(err, errNotFound) {
		_, err = k.request(ctx, http.MethodPost, k.secretCollectionURL(), resource, nil)
		return err
	}
	if err != nil {
		return err
	}
	_, err = k.request(ctx, http.MethodPut, k.secretURL(name), resource, nil)
	return err
}

// updateSecret changes some keys and keeps the rest. The write carries the
// resourceVersion it read, so a concurrent change is retried, not overwritten.
func (k *kubeClient) updateSecret(ctx context.Context, name string, change func(map[string][]byte)) error {
	for attempt := 0; attempt < 3; attempt++ {
		existing, resourceVersion, err := k.getSecret(ctx, name)
		missing := errors.Is(err, errNotFound)
		if err != nil && !missing {
			return err
		}
		data := make(map[string][]byte, len(existing)+1)
		for key, value := range existing {
			data[key] = value
		}
		change(data)
		resource := secretResource{
			APIVersion: "v1",
			Kind:       "Secret",
			Metadata:   resourceMetadata{Name: name, Namespace: k.namespace, ResourceVersion: resourceVersion},
			Data:       data,
		}
		var status int
		if missing {
			status, err = k.request(ctx, http.MethodPost, k.secretCollectionURL(), resource, nil)
		} else {
			status, err = k.request(ctx, http.MethodPut, k.secretURL(name), resource, nil)
		}
		if status == http.StatusConflict {
			continue
		}
		return err
	}
	return errors.New("the Secret kept changing while it was being saved; try again")
}

func (k *kubeClient) deleteSecret(ctx context.Context, name string) error {
	status, err := k.request(ctx, http.MethodDelete, k.secretURL(name), nil, nil)
	if status == http.StatusNotFound {
		return errNotFound
	}
	return err
}

func (k *kubeClient) getCertificate(ctx context.Context, name string) (certificateResource, error) {
	var resource certificateResource
	status, err := k.request(ctx, http.MethodGet, k.certificateURL(name), nil, &resource)
	if status == http.StatusNotFound {
		return certificateResource{}, errNotFound
	}
	if err != nil {
		return certificateResource{}, err
	}
	return resource, nil
}

func (k *kubeClient) upsertCertificate(ctx context.Context, name, secretName string, config certificateConfig) error {
	existing, err := k.getCertificate(ctx, name)
	resource := certificateResource{
		APIVersion: "cert-manager.io/v1",
		Kind:       "Certificate",
		Metadata: resourceMetadata{
			Name:      name,
			Namespace: k.namespace,
		},
		Spec: certificateSpec{
			SecretName: secretName,
			DNSNames:   []string{config.DNSName},
			IssuerRef: certificateIssuerRef{
				Name:  config.IssuerName,
				Kind:  config.IssuerKind,
				Group: "cert-manager.io",
			},
		},
	}
	if errors.Is(err, errNotFound) {
		_, err = k.request(ctx, http.MethodPost, k.certificateCollectionURL(), resource, nil)
		return err
	}
	if err != nil {
		return err
	}
	resource.Metadata.ResourceVersion = existing.Metadata.ResourceVersion
	_, err = k.request(ctx, http.MethodPut, k.certificateURL(name), resource, nil)
	return err
}

func (k *kubeClient) deleteCertificate(ctx context.Context, name string) error {
	status, err := k.request(ctx, http.MethodDelete, k.certificateURL(name), nil, nil)
	if status == http.StatusNotFound {
		return errNotFound
	}
	return err
}

func (k *kubeClient) listACMEIssuers(ctx context.Context) ([]issuerOption, error) {
	requests := []struct {
		kind     string
		endpoint string
	}{
		{kind: "ClusterIssuer", endpoint: k.baseURL + "/apis/cert-manager.io/v1/clusterissuers"},
		{kind: "Issuer", endpoint: fmt.Sprintf("%s/apis/cert-manager.io/v1/namespaces/%s/issuers", k.baseURL, url.PathEscape(k.namespace))},
	}
	var options []issuerOption
	var requestErrors []error
	for _, candidate := range requests {
		var list issuerListResource
		if _, err := k.request(ctx, http.MethodGet, candidate.endpoint, nil, &list); err != nil {
			requestErrors = append(requestErrors, fmt.Errorf("list %ss: %w", candidate.kind, err))
			continue
		}
		for _, issuer := range list.Items {
			if issuer.Spec.ACME == nil {
				continue
			}
			ready, status := issuerReadiness(issuer.Status.Conditions)
			provider := acmeProviderName(issuer.Spec.ACME.Server)
			recommended := isLetsEncryptProduction(issuer.Spec.ACME.Server)
			if recommended {
				provider += " (recommended)"
			}
			options = append(options, issuerOption{
				Value:       candidate.kind + "/" + issuer.Metadata.Name,
				Label:       provider + " — " + candidate.kind + " " + issuer.Metadata.Name,
				Name:        issuer.Metadata.Name,
				Kind:        candidate.kind,
				Status:      status,
				Ready:       ready,
				Recommended: recommended,
			})
		}
	}
	sort.Slice(options, func(left, right int) bool {
		if options[left].Ready != options[right].Ready {
			return options[left].Ready
		}
		if options[left].Recommended != options[right].Recommended {
			return options[left].Recommended
		}
		return options[left].Label < options[right].Label
	})
	return options, errors.Join(requestErrors...)
}

func (k *kubeClient) getCertificateProgress(ctx context.Context, name string) (certificateProgressView, error) {
	certificate, err := k.getCertificate(ctx, name)
	if errors.Is(err, errNotFound) {
		return certificateProgressView{}, nil
	}
	if err != nil {
		return certificateProgressView{}, err
	}

	var requestList certificateRequestListResource
	var orderList orderListResource
	var challengeList challengeListResource
	var requestErrors []error
	endpoints := []struct {
		endpoint    string
		destination any
		label       string
	}{
		{fmt.Sprintf("%s/apis/cert-manager.io/v1/namespaces/%s/certificaterequests", k.baseURL, url.PathEscape(k.namespace)), &requestList, "CertificateRequests"},
		{fmt.Sprintf("%s/apis/acme.cert-manager.io/v1/namespaces/%s/orders", k.baseURL, url.PathEscape(k.namespace)), &orderList, "Orders"},
		{fmt.Sprintf("%s/apis/acme.cert-manager.io/v1/namespaces/%s/challenges", k.baseURL, url.PathEscape(k.namespace)), &challengeList, "Challenges"},
	}
	for _, endpoint := range endpoints {
		if _, err := k.request(ctx, http.MethodGet, endpoint.endpoint, nil, endpoint.destination); err != nil {
			requestErrors = append(requestErrors, fmt.Errorf("list %s: %w", endpoint.label, err))
		}
	}

	request := latestCertificateRequest(requestList.Items, name)
	var order *orderResource
	if request != nil {
		order = latestOrder(orderList.Items, name, request.Metadata.Name)
	}
	var challenge *challengeResource
	if order != nil {
		challenge = latestChallenge(challengeList.Items, order.Metadata.Name)
	}
	return buildCertificateProgress(certificate, request, order, challenge), errors.Join(requestErrors...)
}

func latestCertificateRequest(items []certificateRequestResource, certificateName string) *certificateRequestResource {
	var latest *certificateRequestResource
	for index := range items {
		candidate := &items[index]
		if !ownedBy(candidate.Metadata, "Certificate", certificateName) && candidate.Metadata.Labels["cert-manager.io/certificate-name"] != certificateName {
			continue
		}
		if latest == nil || candidate.Metadata.CreationTimestamp > latest.Metadata.CreationTimestamp {
			latest = candidate
		}
	}
	return latest
}

func latestOrder(items []orderResource, certificateName, requestName string) *orderResource {
	var latest *orderResource
	for index := range items {
		candidate := &items[index]
		if !ownedBy(candidate.Metadata, "CertificateRequest", requestName) && candidate.Metadata.Labels["cert-manager.io/certificate-name"] != certificateName {
			continue
		}
		if latest == nil || candidate.Metadata.CreationTimestamp > latest.Metadata.CreationTimestamp {
			latest = candidate
		}
	}
	return latest
}

func latestChallenge(items []challengeResource, orderName string) *challengeResource {
	var latest *challengeResource
	for index := range items {
		candidate := &items[index]
		if !ownedBy(candidate.Metadata, "Order", orderName) {
			continue
		}
		if latest == nil || candidate.Metadata.CreationTimestamp > latest.Metadata.CreationTimestamp {
			latest = candidate
		}
	}
	return latest
}

func ownedBy(metadata resourceMetadata, kind, name string) bool {
	for _, owner := range metadata.OwnerReferences {
		if owner.Kind == kind && owner.Name == name {
			return true
		}
	}
	return false
}

func buildCertificateProgress(certificate certificateResource, request *certificateRequestResource, order *orderResource, challenge *challengeResource) certificateProgressView {
	steps := []certificateProgressStep{
		{Name: "Certificate configured", State: "Complete", Class: "progress-complete", Detail: "cert-manager accepted the certificate configuration.", Completion: formatCertificateCompletion(certificate.Metadata.CreationTimestamp, false)},
		{Name: "Certificate request", State: "Waiting", Class: "progress-pending", Detail: "Waiting for cert-manager to create a CertificateRequest."},
		{Name: "ACME order", State: "Waiting", Class: "progress-pending", Detail: "Waiting for the certificate request."},
		{Name: "DNS validation", State: "Waiting", Class: "progress-pending", Detail: "Waiting for an ACME DNS-01 challenge."},
		{Name: "Certificate ready", State: "Waiting", Class: "progress-pending", Detail: "The bootstrap self-signed certificate remains active."},
	}

	readyCondition := findCondition(certificate.Status.Conditions, "Ready")
	issuingCondition := findCondition(certificate.Status.Conditions, "Issuing")
	ready := readyCondition != nil && readyCondition.Status == "True"
	readyCompletion := ""
	if ready {
		readyCompletion = formatCertificateCompletion(readyCondition.LastTransitionTime, false)
	}
	requestCompletionTime := ""

	if request != nil {
		steps[1] = certificateProgressStep{Name: "Certificate request", State: "In progress", Class: "progress-current", Detail: "The request is waiting for the selected issuer."}
		if condition := findCondition(request.Status.Conditions, "Approved"); condition != nil && condition.Status == "True" {
			steps[1].Detail = "The request was approved and sent to the selected issuer."
		}
		if condition := findCondition(request.Status.Conditions, "Ready"); condition != nil {
			if condition.Status == "True" {
				requestCompletionTime = condition.LastTransitionTime
				steps[1] = certificateProgressStep{Name: "Certificate request", State: "Complete", Class: "progress-complete", Detail: "The issuer returned a signed certificate.", Completion: formatCertificateCompletion(requestCompletionTime, false)}
			} else if condition.Reason == "Failed" {
				steps[1] = certificateProgressStep{Name: "Certificate request", State: "Problem", Class: "progress-error", Detail: condition.Message}
			}
		}
		if condition := findCondition(request.Status.Conditions, "Denied"); condition != nil && condition.Status == "True" {
			steps[1] = certificateProgressStep{Name: "Certificate request", State: "Denied", Class: "progress-error", Detail: condition.Message}
		}
	}

	if order != nil {
		switch strings.ToLower(order.Status.State) {
		case "valid":
			steps[2] = certificateProgressStep{Name: "ACME order", State: "Complete", Class: "progress-complete", Detail: "The ACME server validated and completed the order."}
		case "invalid", "errored", "expired", "revoked":
			steps[2] = certificateProgressStep{Name: "ACME order", State: "Problem", Class: "progress-error", Detail: fallbackText(order.Status.Reason, "The ACME order failed.")}
		default:
			steps[2] = certificateProgressStep{Name: "ACME order", State: "In progress", Class: "progress-current", Detail: fallbackText(order.Status.Reason, "The ACME server is processing the order.")}
		}
	}

	if challenge != nil {
		switch strings.ToLower(challenge.Status.State) {
		case "valid":
			steps[3] = certificateProgressStep{Name: "DNS validation", State: "Complete", Class: "progress-complete", Detail: "The DNS-01 challenge was validated."}
		case "invalid", "expired", "revoked":
			steps[3] = certificateProgressStep{Name: "DNS validation", State: "Problem", Class: "progress-error", Detail: fallbackText(challenge.Status.Reason, "The DNS-01 challenge failed.")}
		default:
			detail := fallbackText(challenge.Status.Reason, "Waiting for the DNS-01 challenge to propagate.")
			if challenge.Status.Presented && challenge.Status.Reason == "" {
				detail = "The DNS record was presented; waiting for propagation and validation."
			}
			steps[3] = certificateProgressStep{Name: "DNS validation", State: "In progress", Class: "progress-current", Detail: detail}
		}
	} else if order != nil && strings.EqualFold(order.Status.State, "valid") {
		steps[3] = certificateProgressStep{Name: "DNS validation", State: "Complete", Class: "progress-complete", Detail: "ACME validation completed; the Challenge resource has been cleaned up."}
	}

	if ready {
		for index := 0; index < len(steps)-1; index++ {
			if steps[index].Class == "progress-pending" || steps[index].Class == "progress-current" {
				steps[index].State = "Complete"
				steps[index].Class = "progress-complete"
			}
		}
		steps[4] = certificateProgressStep{Name: "Certificate ready", State: "Complete", Class: "progress-complete", Detail: "The issued certificate is active and will renew automatically.", Completion: readyCompletion}
	} else {
		detail := "cert-manager is preparing the certificate."
		if issuingCondition != nil {
			detail = fallbackText(issuingCondition.Message, detail)
			if issuingCondition.Reason == "IncorrectIssuer" {
				detail = "Replacing the bootstrap self-signed certificate with one from the selected issuer."
			}
		}
		steps[4] = certificateProgressStep{Name: "Certificate ready", State: "In progress", Class: "progress-current", Detail: detail}
	}

	handoffTime := requestCompletionTime
	if formatCertificateCompletion(handoffTime, true) == "" && ready {
		handoffTime = readyCondition.LastTransitionTime
	}
	for _, index := range []int{2, 3} {
		if steps[index].Class == "progress-complete" {
			steps[index].Completion = formatCertificateCompletion(handoffTime, true)
		}
	}

	return certificateProgressView{Visible: true, InProgress: !ready, Steps: steps}
}

func formatCertificateCompletion(value string, inferred bool) string {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return ""
	}
	prefix := "Completed"
	if inferred {
		prefix = "Completed by"
	}
	return prefix + " " + parsed.Local().Format("Jan 2, 3:04 PM MST")
}

func findCondition(conditions []certificateCondition, conditionType string) *certificateCondition {
	for index := range conditions {
		if conditions[index].Type == conditionType {
			return &conditions[index]
		}
	}
	return nil
}

func fallbackText(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func issuerReadiness(conditions []certificateCondition) (bool, string) {
	for _, condition := range conditions {
		if condition.Type != "Ready" {
			continue
		}
		if condition.Status == "True" {
			return true, "Ready"
		}
		status := "Not ready"
		if condition.Reason != "" {
			status += ": " + condition.Reason
		}
		return false, status
	}
	return false, "Readiness unknown"
}

func acmeProviderName(server string) string {
	parsed, err := url.Parse(server)
	if err != nil || parsed.Hostname() == "" {
		return "ACME"
	}
	hostname := parsed.Hostname()
	switch {
	case hostname == "acme-v02.api.letsencrypt.org":
		return "Let's Encrypt production"
	case strings.Contains(hostname, "letsencrypt.org") && strings.Contains(hostname, "staging"):
		return "Let's Encrypt staging"
	default:
		return "ACME " + hostname
	}
}

func isLetsEncryptProduction(server string) bool {
	parsed, err := url.Parse(server)
	return err == nil && parsed.Hostname() == "acme-v02.api.letsencrypt.org"
}

// renewCertificate mirrors `cmctl renew`: it adds or replaces the Issuing=True
// condition on the Certificate status subresource. The unstructured object is
// preserved so fields added by newer cert-manager versions are not discarded.
func (k *kubeClient) renewCertificate(ctx context.Context, name string, now time.Time) error {
	var resource map[string]any
	statusCode, err := k.request(ctx, http.MethodGet, k.certificateURL(name), nil, &resource)
	if statusCode == http.StatusNotFound {
		return errNotFound
	}
	if err != nil {
		return err
	}
	metadata, ok := resource["metadata"].(map[string]any)
	if !ok {
		return errors.New("Certificate metadata is missing")
	}
	generation, _ := metadata["generation"].(float64)
	status, _ := resource["status"].(map[string]any)
	if status == nil {
		status = make(map[string]any)
		resource["status"] = status
	}
	conditions, _ := status["conditions"].([]any)
	transitionTime := now.UTC().Format(time.RFC3339)
	updated := map[string]any{
		"type":               "Issuing",
		"status":             "True",
		"reason":             "ManuallyTriggered",
		"message":            "Certificate re-issuance manually triggered",
		"lastTransitionTime": transitionTime,
		"observedGeneration": generation,
	}
	replaced := false
	for index, value := range conditions {
		condition, ok := value.(map[string]any)
		if !ok || condition["type"] != "Issuing" {
			continue
		}
		if condition["status"] == "True" {
			if existing, ok := condition["lastTransitionTime"].(string); ok && existing != "" {
				updated["lastTransitionTime"] = existing
			}
		}
		conditions[index] = updated
		replaced = true
		break
	}
	if !replaced {
		conditions = append(conditions, updated)
	}
	status["conditions"] = conditions
	_, err = k.request(ctx, http.MethodPut, k.certificateURL(name)+"/status", resource, nil)
	return err
}

func (k *kubeClient) deletePod(ctx context.Context, name string) error {
	endpoint := fmt.Sprintf("%s/api/v1/namespaces/%s/pods/%s", k.baseURL, url.PathEscape(k.namespace), url.PathEscape(name))
	_, err := k.request(ctx, http.MethodDelete, endpoint, nil, nil)
	return err
}

func (k *kubeClient) getServiceEndpoint(ctx context.Context, name string) (string, int, error) {
	endpoint := fmt.Sprintf("%s/api/v1/namespaces/%s/services/%s", k.baseURL, url.PathEscape(k.namespace), url.PathEscape(name))
	var service serviceResource
	if _, err := k.request(ctx, http.MethodGet, endpoint, nil, &service); err != nil {
		return "", 0, fmt.Errorf("read SMTP Service: %w", err)
	}
	port := 0
	for _, candidate := range service.Spec.Ports {
		if port == 0 || candidate.Name == "smtp" {
			port = candidate.Port
		}
		if candidate.Name == "smtp" {
			break
		}
	}
	if len(service.Status.LoadBalancer.Ingress) == 0 {
		return "", port, errors.New("SMTP LoadBalancer address has not been assigned")
	}
	ingress := service.Status.LoadBalancer.Ingress[0]
	address := ingress.IP
	if address == "" {
		address = ingress.Hostname
	}
	if address == "" {
		return "", port, errors.New("SMTP LoadBalancer address is empty")
	}
	return address, port, nil
}

func (k *kubeClient) secretURL(name string) string {
	return k.secretCollectionURL() + "/" + url.PathEscape(name)
}

func (k *kubeClient) secretCollectionURL() string {
	return fmt.Sprintf("%s/api/v1/namespaces/%s/secrets", k.baseURL, url.PathEscape(k.namespace))
}

func (k *kubeClient) certificateURL(name string) string {
	return k.certificateCollectionURL() + "/" + url.PathEscape(name)
}

func (k *kubeClient) certificateCollectionURL() string {
	return fmt.Sprintf("%s/apis/cert-manager.io/v1/namespaces/%s/certificates", k.baseURL, url.PathEscape(k.namespace))
}

func (k *kubeClient) request(ctx context.Context, method, endpoint string, body any, destination any) (int, error) {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = strings.NewReader(string(encoded))
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return 0, err
	}
	request.Header.Set("Authorization", "Bearer "+k.token)
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := k.client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return response.StatusCode, err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return response.StatusCode, fmt.Errorf("Kubernetes API returned %s: %s", response.Status, strings.TrimSpace(string(responseBody)))
	}
	if destination != nil && len(responseBody) > 0 {
		if err := json.Unmarshal(responseBody, destination); err != nil {
			return response.StatusCode, err
		}
	}
	return response.StatusCode, nil
}
