package main

import (
	"bytes"
	"context"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	encoded, err := hashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !verifyPassword(encoded, "correct horse battery staple") {
		t.Fatal("valid password was rejected")
	}
	if verifyPassword(encoded, "wrong password") {
		t.Fatal("invalid password was accepted")
	}
}

func TestValidateConfig(t *testing.T) {
	config := defaultConfig()
	config.RelayUsername = "ses-user"
	config.RelayPassword = "ses-password"
	if err := validateConfig(config, true); err != nil {
		t.Fatalf("default config should be valid: %v", err)
	}

	config.MyNetworks = "0.0.0.0/0"
	if err := validateConfig(config, true); err == nil {
		t.Fatal("public trusted network should be rejected")
	}
}

func TestValidateCertificateConfig(t *testing.T) {
	valid := certificateConfig{DNSName: "smtp2.roach3s.com", IssuerName: "letsencrypt-production", IssuerKind: "ClusterIssuer"}
	if err := validateCertificateConfig(valid); err != nil {
		t.Fatalf("valid certificate configuration was rejected: %v", err)
	}
	invalid := valid
	invalid.DNSName = "not-a-domain"
	if err := validateCertificateConfig(invalid); err == nil {
		t.Fatal("invalid certificate DNS name was accepted")
	}
	invalid = valid
	invalid.IssuerName = "Uppercase-Name"
	if err := validateCertificateConfig(invalid); err == nil {
		t.Fatal("invalid Kubernetes issuer name was accepted")
	}
}

func TestSecretDataPreservesPassword(t *testing.T) {
	config := defaultConfig()
	config.RelayUsername = "new-user"
	data := config.secretData(map[string][]byte{"RELAYHOST_PASSWORD": []byte("existing-password")})
	if got := string(data["RELAYHOST_PASSWORD"]); got != "existing-password" {
		t.Fatalf("password = %q, want preserved value", got)
	}
	if got := string(data["POSTFIX_myhostname"]); got != "smtp.roach3s.com" {
		t.Fatalf("hostname = %q", got)
	}
}

func TestValidSetupCSRF(t *testing.T) {
	token := strings.Repeat("a", 48)
	request := func(value string) *http.Request {
		body := url.Values{"csrf": {value}}.Encode()
		r := httptest.NewRequest(http.MethodPost, "/setup", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return r
	}

	if !validSetupCSRF(request(token), token) {
		t.Fatal("matching server-held setup token was rejected")
	}
	if validSetupCSRF(request(strings.Repeat("b", 48)), token) {
		t.Fatal("mismatched setup token was accepted")
	}
	if validSetupCSRF(request("short"), "short") {
		t.Fatal("short setup token was accepted")
	}
}

func TestHTTPSRedirect(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://10.10.0.33/setup?first=true", nil)
	recorder := httptest.NewRecorder()
	httpsRedirectHandler("smtp.roach3s.com").ServeHTTP(recorder, request)

	if recorder.Code != http.StatusPermanentRedirect {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusPermanentRedirect)
	}
	if location := recorder.Header().Get("Location"); location != "https://smtp.roach3s.com/setup?first=true" {
		t.Fatalf("Location = %q", location)
	}
}

func TestCountProcessedMessages(t *testing.T) {
	now := time.Date(2026, time.July, 21, 15, 0, 0, 0, time.UTC)
	line := func(timestamp time.Time, service, queueID, status string) string {
		return timestamp.Format(time.RFC3339Nano) + " smtp postfix/" + service + "[42]: " + queueID + ": to=<recipient@example.com>, status=" + status + "\n"
	}
	directory := t.TempDir()
	current := filepath.Join(directory, "mail.log")
	rotated := current + ".1"
	currentLog := strings.Join([]string{
		line(now.Add(-time.Hour), "smtp", "A31F42C900", "sent"),
		line(now.Add(-30*time.Minute), "smtp", "A31F42C900", "sent"), // second recipient, same message
		line(now.Add(-2*time.Hour), "lmtp", "B84719D122", "sent"),
		line(now.Add(-3*time.Hour), "smtp", "C94719D133", "deferred"),
		"not a structured log line\n",
	}, "")
	rotatedLog := strings.Join([]string{
		line(now.Add(-23*time.Hour), "smtp", "A31F42C900", "sent"), // duplicate across rotation
		line(now.Add(-25*time.Hour), "smtp", "D94719D144", "sent"), // outside the window
	}, "")
	if err := os.WriteFile(current, []byte(currentLog), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rotated, []byte(rotatedLog), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := countProcessedMessages(now, current, rotated, filepath.Join(directory, "missing.log"))
	if err != nil {
		t.Fatal(err)
	}
	if got != 2 {
		t.Fatalf("processed messages = %d, want 2", got)
	}
}

func TestTemplatesRender(t *testing.T) {
	funcs := template.FuncMap{
		"appVersion":    func() string { return "0.8.0-test" },
		"formatTime":    func(int64) string { return "now" },
		"formatBytes":   formatBytes,
		"recipientList": func([]queueRecipient) string { return "recipient@example.com" },
		"delayReason":   func([]queueRecipient) string { return "" },
	}
	templates, err := template.New("pages").Funcs(funcs).ParseFS(webFiles, "web/templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"setup", "login", "config", "certificate", "queue", "restarting", "error"} {
		var output bytes.Buffer
		if err := templates.ExecuteTemplate(&output, name, pageData{Title: name, Config: defaultConfig()}); err != nil {
			t.Fatalf("render %s: %v", name, err)
		}
		if output.Len() == 0 {
			t.Fatalf("render %s produced no output", name)
		}
	}
}

func TestTLSCertificateIsPersistedInSecret(t *testing.T) {
	secrets := make(map[string]secretResource)
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		respond := func(status int, value any) (*http.Response, error) {
			var body bytes.Buffer
			if value != nil {
				_ = json.NewEncoder(&body).Encode(value)
			}
			return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: make(http.Header), Body: io.NopCloser(&body)}, nil
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			return respond(http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		}
		name := "smtp-admin-tls"
		switch r.Method {
		case http.MethodGet:
			resource, ok := secrets[name]
			if !ok {
				return respond(http.StatusNotFound, map[string]string{"kind": "Status", "reason": "NotFound"})
			}
			return respond(http.StatusOK, resource)
		case http.MethodPost, http.MethodPut:
			var resource secretResource
			if err := json.NewDecoder(r.Body).Decode(&resource); err != nil {
				return respond(http.StatusBadRequest, map[string]string{"error": err.Error()})
			}
			resource.Metadata.ResourceVersion = "1"
			secrets[name] = resource
			return respond(http.StatusCreated, resource)
		default:
			return respond(http.StatusMethodNotAllowed, map[string]string{"error": "unsupported"})
		}
	})}

	kube := &kubeClient{baseURL: "https://kubernetes.test", namespace: "smtp", token: "test-token", client: client}
	a := &app{kube: kube, tlsSecret: "smtp-admin-tls"}
	first, err := a.ensureTLSCertificate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := a.ensureTLSCertificate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Certificate) != 1 || len(second.Certificate) != 1 {
		t.Fatal("expected one generated certificate")
	}
	if !bytes.Equal(first.Certificate[0], second.Certificate[0]) {
		t.Fatal("certificate was regenerated instead of read from the Secret")
	}
	if len(secrets["smtp-admin-tls"].Data["tls.key"]) == 0 {
		t.Fatal("TLS private key was not stored")
	}
	directory := t.TempDir()
	certificateFile := filepath.Join(directory, "tls.crt")
	privateKeyFile := filepath.Join(directory, "tls.key")
	if err := os.WriteFile(certificateFile, secrets["smtp-admin-tls"].Data["tls.crt"], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privateKeyFile, secrets["smtp-admin-tls"].Data["tls.key"], 0o600); err != nil {
		t.Fatal(err)
	}
	waitContext, cancelWait := context.WithTimeout(context.Background(), time.Second)
	defer cancelWait()
	if err := waitForTLSCertificate(waitContext, certificateFile, privateKeyFile); err != nil {
		t.Fatalf("managed TLS keypair was not accepted: %v", err)
	}
}

func TestGetServiceEndpoint(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/namespaces/smtp/services/smtp-relay" {
			return &http.Response{StatusCode: http.StatusNotFound, Status: http.StatusText(http.StatusNotFound), Header: make(http.Header), Body: io.NopCloser(strings.NewReader("not found"))}, nil
		}
		var body bytes.Buffer
		_ = json.NewEncoder(&body).Encode(serviceResource{
			Spec:   serviceSpec{Ports: []servicePort{{Name: "smtp", Port: 25}}},
			Status: serviceStatus{LoadBalancer: loadBalancerStatus{Ingress: []loadBalancerIngress{{IP: "10.10.0.33"}}}},
		})
		return &http.Response{StatusCode: http.StatusOK, Status: http.StatusText(http.StatusOK), Header: make(http.Header), Body: io.NopCloser(&body)}, nil
	})}
	kube := &kubeClient{baseURL: "https://kubernetes.test", namespace: "smtp", token: "test-token", client: client}

	address, port, err := kube.getServiceEndpoint(context.Background(), "smtp-relay")
	if err != nil {
		t.Fatal(err)
	}
	if address != "10.10.0.33" || port != 25 {
		t.Fatalf("endpoint = %s:%d, want 10.10.0.33:25", address, port)
	}
}

func TestRenewCertificateMatchesCmctlStatusUpdate(t *testing.T) {
	var renewed map[string]any
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		respond := func(status int, value any) (*http.Response, error) {
			var body bytes.Buffer
			if value != nil {
				_ = json.NewEncoder(&body).Encode(value)
			}
			return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: make(http.Header), Body: io.NopCloser(&body)}, nil
		}
		if r.URL.Path == "/apis/cert-manager.io/v1/namespaces/smtp/certificates/smtp-relay-admin" && r.Method == http.MethodGet {
			return respond(http.StatusOK, map[string]any{
				"apiVersion": "cert-manager.io/v1",
				"kind":       "Certificate",
				"metadata":   map[string]any{"name": "smtp-relay-admin", "namespace": "smtp", "generation": 3},
				"spec":       map[string]any{"secretName": "smtp-admin-tls"},
				"status": map[string]any{
					"revision":   7,
					"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
				},
			})
		}
		if r.URL.Path == "/apis/cert-manager.io/v1/namespaces/smtp/certificates/smtp-relay-admin/status" && r.Method == http.MethodPut {
			if err := json.NewDecoder(r.Body).Decode(&renewed); err != nil {
				return respond(http.StatusBadRequest, nil)
			}
			return respond(http.StatusOK, renewed)
		}
		return respond(http.StatusNotFound, nil)
	})}
	kube := &kubeClient{baseURL: "https://kubernetes.test", namespace: "smtp", token: "test-token", client: client}
	now := time.Date(2026, time.July, 21, 16, 0, 0, 0, time.UTC)
	if err := kube.renewCertificate(context.Background(), "smtp-relay-admin", now); err != nil {
		t.Fatal(err)
	}
	status := renewed["status"].(map[string]any)
	if status["revision"].(float64) != 7 {
		t.Fatal("renewal discarded an unknown cert-manager status field")
	}
	conditions := status["conditions"].([]any)
	if len(conditions) != 2 {
		t.Fatalf("conditions = %d, want 2", len(conditions))
	}
	issuing := conditions[1].(map[string]any)
	if issuing["type"] != "Issuing" || issuing["status"] != "True" || issuing["reason"] != "ManuallyTriggered" {
		t.Fatalf("unexpected Issuing condition: %#v", issuing)
	}
	if issuing["observedGeneration"].(float64) != 3 {
		t.Fatalf("observedGeneration = %#v", issuing["observedGeneration"])
	}
}

func TestUpsertCertificateCreatesWebConfiguration(t *testing.T) {
	var created certificateResource
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		respond := func(status int, value any) (*http.Response, error) {
			var body bytes.Buffer
			if value != nil {
				_ = json.NewEncoder(&body).Encode(value)
			}
			return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: make(http.Header), Body: io.NopCloser(&body)}, nil
		}
		if r.URL.Path != "/apis/cert-manager.io/v1/namespaces/smtp/certificates" && r.URL.Path != "/apis/cert-manager.io/v1/namespaces/smtp/certificates/smtp-relay-admin" {
			return respond(http.StatusNotFound, nil)
		}
		if r.Method == http.MethodGet {
			return respond(http.StatusNotFound, nil)
		}
		if r.Method == http.MethodPost {
			if err := json.NewDecoder(r.Body).Decode(&created); err != nil {
				return respond(http.StatusBadRequest, nil)
			}
			return respond(http.StatusCreated, created)
		}
		return respond(http.StatusMethodNotAllowed, nil)
	})}
	kube := &kubeClient{baseURL: "https://kubernetes.test", namespace: "smtp", token: "test-token", client: client}
	config := certificateConfig{DNSName: "smtp2.roach3s.com", IssuerName: "letsencrypt-production", IssuerKind: "ClusterIssuer"}
	if err := kube.upsertCertificate(context.Background(), certificateName, "smtp-admin-tls", config); err != nil {
		t.Fatal(err)
	}
	if created.Spec.SecretName != "smtp-admin-tls" || created.Spec.DNSNames[0] != "smtp2.roach3s.com" {
		t.Fatalf("unexpected Certificate spec: %#v", created.Spec)
	}
	if created.Spec.IssuerRef.Name != "letsencrypt-production" || created.Spec.IssuerRef.Kind != "ClusterIssuer" {
		t.Fatalf("unexpected issuer reference: %#v", created.Spec.IssuerRef)
	}
}

func TestListACMEIssuers(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		respond := func(value any) (*http.Response, error) {
			var body bytes.Buffer
			_ = json.NewEncoder(&body).Encode(value)
			return &http.Response{StatusCode: http.StatusOK, Status: http.StatusText(http.StatusOK), Header: make(http.Header), Body: io.NopCloser(&body)}, nil
		}
		switch r.URL.Path {
		case "/apis/cert-manager.io/v1/clusterissuers":
			return respond(map[string]any{"items": []any{map[string]any{
				"metadata": map[string]any{"name": "letsencrypt-production"},
				"spec":     map[string]any{"acme": map[string]any{"server": "https://acme-v02.api.letsencrypt.org/directory"}},
				"status":   map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}},
			}}})
		case "/apis/cert-manager.io/v1/namespaces/smtp/issuers":
			return respond(map[string]any{"items": []any{map[string]any{
				"metadata": map[string]any{"name": "local-self-signed"},
				"spec":     map[string]any{"selfSigned": map[string]any{}},
				"status":   map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}},
			}}})
		default:
			return &http.Response{StatusCode: http.StatusNotFound, Status: http.StatusText(http.StatusNotFound), Header: make(http.Header), Body: io.NopCloser(strings.NewReader("not found"))}, nil
		}
	})}
	kube := &kubeClient{baseURL: "https://kubernetes.test", namespace: "smtp", token: "test-token", client: client}
	options, err := kube.listACMEIssuers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(options) != 1 {
		t.Fatalf("ACME issuer options = %d, want 1", len(options))
	}
	option := options[0]
	if !option.Ready || !option.Recommended || option.Value != "ClusterIssuer/letsencrypt-production" || !strings.Contains(option.Label, "Let's Encrypt production") {
		t.Fatalf("unexpected issuer option: %#v", option)
	}
	if !selectIssuerOptions(options, certificateConfig{}) || !options[0].Selected {
		t.Fatal("the only ready production issuer was not selected automatically")
	}
}

func TestCertificateIssuanceProgress(t *testing.T) {
	certificate := certificateResource{Status: certificateStatus{Conditions: []certificateCondition{
		{Type: "Ready", Status: "False", Reason: "IncorrectIssuer"},
		{Type: "Issuing", Status: "True", Reason: "IncorrectIssuer", Message: "Issuing certificate as Secret was previously issued by a different Issuer"},
	}}}
	request := &certificateRequestResource{Status: certificateRequestStatus{Conditions: []certificateCondition{{Type: "Approved", Status: "True"}}}}
	order := &orderResource{Status: orderStatus{State: "pending"}}
	challenge := &challengeResource{Status: challengeStatus{State: "pending", Presented: true, Processing: true, Reason: "Waiting for DNS-01 challenge propagation"}}

	progress := buildCertificateProgress(certificate, request, order, challenge)
	if !progress.Visible || !progress.InProgress || len(progress.Steps) != 5 {
		t.Fatalf("unexpected progress summary: %#v", progress)
	}
	if progress.Steps[1].Class != "progress-current" || !strings.Contains(progress.Steps[1].Detail, "approved") {
		t.Fatalf("unexpected request step: %#v", progress.Steps[1])
	}
	if progress.Steps[3].Class != "progress-current" || !strings.Contains(progress.Steps[3].Detail, "propagation") {
		t.Fatalf("unexpected challenge step: %#v", progress.Steps[3])
	}
	if !strings.Contains(progress.Steps[4].Detail, "bootstrap self-signed") {
		t.Fatalf("IncorrectIssuer was not explained: %#v", progress.Steps[4])
	}
}

func TestCompletedCertificateProgressInfersCleanedChallenge(t *testing.T) {
	certificate := certificateResource{Status: certificateStatus{Conditions: []certificateCondition{{Type: "Ready", Status: "True"}}}}
	request := &certificateRequestResource{Status: certificateRequestStatus{Conditions: []certificateCondition{{Type: "Ready", Status: "True"}}}}
	order := &orderResource{Status: orderStatus{State: "valid"}}

	progress := buildCertificateProgress(certificate, request, order, nil)
	if progress.InProgress {
		t.Fatal("ready certificate should not auto-refresh")
	}
	for _, step := range progress.Steps {
		if step.Class != "progress-complete" {
			t.Fatalf("step was not complete: %#v", step)
		}
	}
	if !strings.Contains(progress.Steps[3].Detail, "cleaned up") {
		t.Fatalf("cleaned Challenge was not explained: %#v", progress.Steps[3])
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

func TestWriteUIPreview(t *testing.T) {
	directory := os.Getenv("SMTP_ADMIN_PREVIEW_DIR")
	if directory == "" {
		t.Skip("SMTP_ADMIN_PREVIEW_DIR is not set")
	}
	funcs := template.FuncMap{
		"appVersion":    func() string { return "0.8.0-preview" },
		"formatTime":    func(int64) string { return "2026-07-21 09:45 EDT" },
		"formatBytes":   formatBytes,
		"recipientList": func(recipients []queueRecipient) string { return recipients[0].Address },
		"delayReason":   func(recipients []queueRecipient) string { return recipients[0].DelayReason },
	}
	templates, err := template.New("pages").Funcs(funcs).ParseFS(webFiles, "web/templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(directory, "static"), 0o755); err != nil {
		t.Fatal(err)
	}
	previewProgress := buildCertificateProgress(
		certificateResource{Status: certificateStatus{Conditions: []certificateCondition{{Type: "Ready", Status: "True"}}}},
		&certificateRequestResource{Status: certificateRequestStatus{Conditions: []certificateCondition{{Type: "Ready", Status: "True"}}}},
		&orderResource{Status: orderStatus{State: "valid"}},
		nil,
	)
	previews := map[string]struct {
		name string
		data pageData
	}{
		"index.html":  {name: "setup", data: pageData{Title: "First-run setup", CSRF: "preview", Config: defaultConfig()}},
		"config.html": {name: "config", data: pageData{Title: "Configuration", CSRF: "preview", Config: defaultConfig(), Configured: true, Authenticated: true}},
		"certificate.html": {name: "certificate", data: pageData{Title: "HTTPS certificate", CSRF: "preview", Authenticated: true,
			Certificate:         certificateView{State: "Ready", StateClass: "status-ready", Mode: "Managed by cert-manager", DNSNames: "smtp2.roach3s.com", Issuer: "ClusterIssuer letsencrypt-production", Expires: "Oct 18, 2026 at 10:00 AM EDT", RenewalTime: "Sep 18, 2026 at 10:00 AM EDT", Managed: true, CanRenew: true, CanRemove: true},
			CertificateConfig:   certificateConfig{DNSName: "smtp2.roach3s.com", IssuerName: "letsencrypt-production", IssuerKind: "ClusterIssuer"},
			IssuerOptions:       []issuerOption{{Value: "ClusterIssuer/letsencrypt-production", Label: "Let's Encrypt production — ClusterIssuer letsencrypt-production", Name: "letsencrypt-production", Kind: "ClusterIssuer", Status: "Ready", Ready: true, Selected: true}},
			HasReadyIssuer:      true,
			CertificateProgress: previewProgress,
		}},
		"queue.html": {name: "queue", data: pageData{
			Title: "Mail queue", CSRF: "preview", Authenticated: true, QueueCount: 2, QueueBytes: 14336, Deferred: 1, Processed24h: 27,
			SMTPHostname: "smtp.roach3s.com", SMTPAddress: "10.10.0.33", SMTPPort: 25,
			Certificate: certificateView{State: "Ready", StateClass: "status-ready", Mode: "Managed by cert-manager", DNSNames: "smtp2.roach3s.com", Issuer: "ClusterIssuer letsencrypt-production", Expires: "Oct 18, 2026 at 10:00 AM EDT", RenewalTime: "Sep 18, 2026 at 10:00 AM EDT", Managed: true, CanRenew: true, CanRemove: true},
			Queue: []queueMessage{
				{QueueName: "active", QueueID: "A31F42C900", ArrivalTime: time.Now().Unix(), MessageSize: 4096, Sender: "alerts@roach3s.com", Recipients: []queueRecipient{{Address: "admin@example.com"}}},
				{QueueName: "deferred", QueueID: "B84719D122", ArrivalTime: time.Now().Add(-20 * time.Minute).Unix(), MessageSize: 10240, Sender: "system@colinroach.com", Recipients: []queueRecipient{{Address: "recipient@example.net", DelayReason: "Connection timed out while contacting the upstream relay."}}},
			},
		}},
	}
	for filename, preview := range previews {
		var output bytes.Buffer
		if err := templates.ExecuteTemplate(&output, preview.name, preview.data); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, filename), output.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, filename := range []string{"style.css", "app.js"} {
		content, err := webFiles.ReadFile("web/static/" + filename)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, "static", filename), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
