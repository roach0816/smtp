package main

import (
	"bytes"
	"compress/gzip"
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

func TestOptionalPostfixSettingsRoundTrip(t *testing.T) {
	form := url.Values{
		"timezone":                {"America/New_York"},
		"hostname":                {"smtp2.roach3s.com"},
		"relay_host":              {"[email-smtp.us-east-1.amazonaws.com]:587"},
		"relay_username":          {"ses-user"},
		"allowed_sender_domains":  {"roach3s.com"},
		"my_networks":             {"10.10.0.0/24"},
		"recipient_restrictions":  {"permit_mynetworks,reject_unauth_destination"},
		"tls_security_level":      {"encrypt"},
		"log_format":              {"json"},
		"message_size_limit":      {"26214400"},
		"recipient_limit":         {"75"},
		"client_connection_limit": {"20"},
		"client_connection_rate":  {"30"},
		"client_message_rate":     {"100"},
		"maximal_queue_lifetime":  {"3d"},
		"bounce_queue_lifetime":   {"2d"},
		"delay_warning_time":      {"4h"},
		"helo_required":           {"yes"},
		"tls_log_level":           {"1"},
	}
	request := httptest.NewRequest(http.MethodPost, "/config", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := request.ParseForm(); err != nil {
		t.Fatal(err)
	}
	config := configFromForm(request)
	if err := validateConfig(config, false); err != nil {
		t.Fatalf("optional settings were rejected: %v", err)
	}
	data := config.secretData(map[string][]byte{"RELAYHOST_PASSWORD": []byte("existing-password")})
	roundTrip := configFromSecret(data)
	if roundTrip.MessageSizeLimit != "26214400" || roundTrip.ClientMessageRate != "100" || roundTrip.MaximalQueueLifetime != "3d" || roundTrip.HELORequired != "yes" || roundTrip.TLSLogLevel != "1" {
		t.Fatalf("optional settings did not round trip: %#v", roundTrip)
	}

	defaults := defaultConfig().secretData(nil)
	for _, key := range []string{"POSTFIX_message_size_limit", "POSTFIX_smtpd_recipient_limit", "POSTFIX_maximal_queue_lifetime", "POSTFIX_smtpd_helo_required", "POSTFIX_smtp_tls_loglevel"} {
		if _, exists := defaults[key]; exists {
			t.Fatalf("unset optional setting %s was written to the Secret", key)
		}
	}
}

func TestValidateOptionalPostfixSettings(t *testing.T) {
	base := defaultConfig()
	base.RelayUsername = "ses-user"
	base.RelayPassword = "ses-password"
	tests := []struct {
		name   string
		mutate func(*smtpConfig)
	}{
		{"message size", func(config *smtpConfig) { config.MessageSizeLimit = "large" }},
		{"recipient limit", func(config *smtpConfig) { config.RecipientLimit = "0" }},
		{"connection limit", func(config *smtpConfig) { config.ClientConnectionLimit = "-1" }},
		{"queue lifetime", func(config *smtpConfig) { config.MaximalQueueLifetime = "five days" }},
		{"helo", func(config *smtpConfig) { config.HELORequired = "sometimes" }},
		{"tls log", func(config *smtpConfig) { config.TLSLogLevel = "5" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := base
			test.mutate(&config)
			if err := validateConfig(config, true); err == nil {
				t.Fatal("invalid optional setting was accepted")
			}
		})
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

func TestCollectMailStatistics(t *testing.T) {
	now := time.Date(2026, time.July, 21, 15, 0, 0, 0, time.UTC)
	line := func(timestamp time.Time, message string) string {
		return timestamp.Format(time.RFC3339Nano) + " smtp " + message + "\n"
	}
	accepted := func(timestamp time.Time, queueID, sender string) string {
		return line(timestamp, "postfix/qmgr[41]: "+queueID+": from=<"+sender+">, size=1234, nrcpt=1 (queue active)")
	}
	delivery := func(timestamp time.Time, queueID, status, delay, reason string) string {
		return line(timestamp, "postfix/smtp[42]: "+queueID+": to=<private@example.com>, relay=email-smtp.example[192.0.2.45]:587, delay="+delay+", dsn=2.0.0, status="+status+" ("+reason+")")
	}
	rejection := func(timestamp time.Time, reason string) string {
		return line(timestamp, "postfix/smtpd[43]: NOQUEUE: reject: RCPT from unknown[192.0.2.45]: 554 5.7.1 "+reason+"; from=<private@example.com>, to=<secret@example.net>")
	}
	directory := t.TempDir()
	current := filepath.Join(directory, "mail.log")
	rotated := current + ".1"
	currentLog := strings.Join([]string{
		accepted(now.Add(-40*time.Minute), "A31F42C900", "alerts@example.com"),
		accepted(now.Add(-3*time.Hour), "B84719D122", "monitor@example.com"),
		accepted(now.Add(-4*time.Hour), "C94719D133", "system@example.com"),
		accepted(now.Add(-5*time.Hour), "D94719D144", "system@example.com"),
		accepted(now.Add(-10*time.Minute), "EMPTY19D155", ""), // Postfix-generated DSN, not a submission
		delivery(now.Add(-30*time.Minute), "A31F42C900", "sent", "0.2", "250 Ok"),
		delivery(now.Add(-20*time.Minute), "A31F42C900", "sent", "0.4", "250 Ok"), // second recipient, same message
		delivery(now.Add(-time.Hour), "D94719D144", "sent", "1.0", "250 Ok"),      // included at 1h boundary
		delivery(now.Add(-2*time.Hour), "B84719D122", "sent", "4.0", "250 Ok"),
		delivery(now.Add(-3*time.Hour), "C94719D133", "bounced", "2.0", "recipient address rejected"),
		delivery(now.Add(-2*time.Hour), "C94719D133", "bounced", "2.2", "second recipient rejected"),
		delivery(now.Add(-90*time.Minute), "E94719D166", "deferred", "3.0", "Connection timed out"),
		delivery(now.Add(-5*time.Minute), "E94719D166", "deferred", "3.5", "SASL authentication failed for secret-user"),
		rejection(now.Add(-2*time.Hour), "Sender address rejected: Access denied"),
		rejection(now.Add(-time.Hour), "Client host rejected: Access denied"),
		"not a structured log line\n",
	}, "")
	rotatedLog := strings.Join([]string{
		accepted(now.Add(-23*time.Hour), "A31F42C900", "alerts@example.com"), // duplicate across rotation
		accepted(now.Add(-24*time.Hour), "F94719D177", "boundary@example.com"),
		delivery(now.Add(-24*time.Hour), "F94719D177", "sent", "8.0", "250 Ok"),
		accepted(now.Add(-25*time.Hour), "G94719D188", "old@example.com"),
		delivery(now.Add(-25*time.Hour), "G94719D188", "sent", "30.0", "outside window"),
	}, "")
	if err := os.WriteFile(current, []byte(currentLog), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rotated, []byte(rotatedLog), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := collectMailStatistics(now, current, rotated, filepath.Join(directory, "missing.log"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Accepted24h != 5 || got.Delivered24h != 4 || got.Delivered1h != 2 || got.DeliveredPrevious24h != 1 {
		t.Fatalf("unexpected accepted/delivered statistics: %#v", got)
	}
	if got.DeliveredMonth != 5 || got.SESRecipientsMonth != 6 {
		t.Fatalf("unexpected monthly SES statistics: %#v", got)
	}
	if got.Bounced24h != 1 || got.DeferredAttempts24h != 2 || got.Rejected24h != 2 {
		t.Fatalf("unexpected failure statistics: %#v", got)
	}
	if got.DeliveryDelaySamples != 5 || got.P95DeliveryDelay != 8*time.Second {
		t.Fatalf("unexpected delivery delay statistics: %#v", got)
	}
	if !got.LastSuccessfulRelay.Equal(now.Add(-20 * time.Minute)) {
		t.Fatalf("last successful relay = %s", got.LastSuccessfulRelay)
	}
	if got.LatestIssue.Category != "Upstream authentication failure" || !got.LatestIssue.OccurredAt.Equal(now.Add(-5*time.Minute)) {
		t.Fatalf("latest issue = %#v", got.LatestIssue)
	}
	if len(got.HourlyActivity) != 25 {
		t.Fatalf("hourly activity buckets = %d, want 25", len(got.HourlyActivity))
	}
	var delivered, issues int
	for _, bucket := range got.HourlyActivity {
		delivered += bucket.Delivered
		issues += bucket.Issues
	}
	if delivered != 4 || issues != 6 {
		t.Fatalf("hourly activity totals = %d delivered, %d issues", delivered, issues)
	}
	if usage := got.MonthlyUsage["2026-07"]; usage.Messages != 5 || usage.Recipients != 6 || !got.LogsFrom.Equal(now.Add(-25*time.Hour)) {
		t.Fatalf("monthly usage = %#v, logs from %s", got.MonthlyUsage, got.LogsFrom)
	}
}

func TestMonthlySESStatisticsUseCurrentLocalMonth(t *testing.T) {
	location := time.FixedZone("EDT", -4*60*60)
	now := time.Date(2026, time.August, 1, 1, 0, 0, 0, location)
	line := func(timestamp time.Time, queueID string) string {
		return timestamp.Format(time.RFC3339Nano) + " smtp postfix/smtp[42]: " + queueID + ": to=<private@example.com>, relay=email-smtp.example:587, delay=0.2, status=sent (250 Ok)\n"
	}
	path := filepath.Join(t.TempDir(), "mail.log")
	contents := line(time.Date(2026, time.July, 31, 23, 59, 0, 0, location), "JULY00001") +
		line(time.Date(2026, time.July, 1, 0, 30, 0, 0, location), "JULYMTD01") +
		line(time.Date(2026, time.August, 1, 0, 1, 0, 0, location), "AUGUST001") +
		line(time.Date(2026, time.August, 1, 0, 2, 0, 0, location), "AUGUST001") +
		line(time.Date(2026, time.August, 1, 0, 3, 0, 0, location), "AUGUST002")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}

	statistics, err := collectMailStatistics(now, path)
	if err != nil {
		t.Fatal(err)
	}
	if statistics.Delivered24h != 3 || statistics.DeliveredMonth != 2 || statistics.SESRecipientsMonth != 3 {
		t.Fatalf("month boundary statistics = %#v", statistics)
	}
	if statistics.DeliveredPreviousMonth != 1 || statistics.SESRecipientsPreviousMonth != 1 {
		t.Fatalf("previous month-to-date statistics = %#v", statistics)
	}
	view := buildMailStatisticsView(now, statistics)
	if view.SESMonthLabel != "August" || view.EstimatedSESCostMonth != "$0.0003" {
		t.Fatalf("monthly SES view = %#v", view)
	}
	if view.SESCostComparison.Change != "↑ 200.0%" || view.SESCostComparison.Context != "Same point in July: $0.0001" {
		t.Fatalf("monthly SES comparison = %#v", view.SESCostComparison)
	}
}

func TestPreviousMonthToDateClampsShorterMonth(t *testing.T) {
	location := time.FixedZone("EST", -5*60*60)
	start, end := previousMonthToDate(time.Date(2027, time.March, 31, 14, 30, 0, 0, location))
	if !start.Equal(time.Date(2027, time.February, 1, 0, 0, 0, 0, location)) || !end.Equal(time.Date(2027, time.March, 1, 0, 0, 0, 0, location)) {
		t.Fatalf("clamped previous month period = %s through %s", start, end)
	}
	start, end = previousMonthToDate(time.Date(2026, time.July, 23, 9, 15, 0, 0, location))
	if !start.Equal(time.Date(2026, time.June, 1, 0, 0, 0, 0, location)) || !end.Equal(time.Date(2026, time.June, 23, 9, 15, 0, 0, location)) {
		t.Fatalf("matched previous month period = %s through %s", start, end)
	}
}

func TestDiscoverAndReadCompressedMonthlyMailLogs(t *testing.T) {
	now := time.Date(2026, time.July, 22, 15, 0, 0, 0, time.UTC)
	base := filepath.Join(t.TempDir(), "mail.log")
	line := func(timestamp time.Time, queueID string) string {
		return timestamp.Format(time.RFC3339Nano) + " smtp postfix/smtp[42]: " + queueID + ": to=<private@example.com>, relay=email-smtp.example:587, delay=0.2, status=sent (250 Ok)\n"
	}
	if err := os.WriteFile(base, []byte(line(now.Add(-time.Hour), "CURRENT01")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+".1", []byte(line(now.Add(-25*time.Hour), "ROTATED01")), 0o600); err != nil {
		t.Fatal(err)
	}
	compressedFile, err := os.Create(base + ".2.gz")
	if err != nil {
		t.Fatal(err)
	}
	compressed := gzip.NewWriter(compressedFile)
	if _, err := compressed.Write([]byte(line(now.Add(-48*time.Hour), "COMPRESS1"))); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressedFile.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+".ignored", []byte("not a rotated log"), 0o600); err != nil {
		t.Fatal(err)
	}

	paths := discoverMailLogs(base)
	if len(paths) != 3 {
		t.Fatalf("discovered logs = %#v, want current and two rotations", paths)
	}
	statistics, err := collectMailStatistics(now, paths...)
	if err != nil {
		t.Fatal(err)
	}
	if statistics.DeliveredMonth != 3 || statistics.SESRecipientsMonth != 3 || statistics.Delivered24h != 1 {
		t.Fatalf("compressed monthly statistics = %#v", statistics)
	}
}

func TestEstimatedSESCostFormatting(t *testing.T) {
	tests := []struct {
		recipients int
		want       string
	}{
		{0, "$0.00"},
		{1, "$0.0001"},
		{99, "$0.0099"},
		{100, "$0.01"},
		{1000, "$0.10"},
		{1_000_000, "$100.00"},
	}
	for _, test := range tests {
		if got := formatEstimatedSESCost(test.recipients); got != test.want {
			t.Errorf("formatEstimatedSESCost(%d) = %q, want %q", test.recipients, got, test.want)
		}
	}
}

func TestMetricComparisonFormatting(t *testing.T) {
	tests := []struct {
		current, previous int
		change, class     string
	}{
		{0, 0, "No change", "trend-neutral"},
		{4, 0, "New activity", "trend-up"},
		{125, 100, "↑ 25.0%", "trend-up"},
		{75, 100, "↓ 25.0%", "trend-down"},
	}
	for _, test := range tests {
		got := buildMetricComparison(test.current, test.previous, "comparison period")
		if got.Change != test.change || got.Class != test.class || got.Context != "comparison period" {
			t.Errorf("comparison %d/%d = %#v", test.current, test.previous, got)
		}
	}
}

func TestMailIssueClassificationIsPrivacySafe(t *testing.T) {
	tests := []struct {
		name     string
		message  string
		fallback string
		want     string
	}{
		{"authentication", "status=deferred (SASL authentication failed for private@example.com)", "deferred", "Upstream authentication failure"},
		{"connection", "status=deferred (connect to 192.0.2.45:587: Connection timed out)", "deferred", "Upstream connection failure"},
		{"dns", "status=deferred (Host or domain name not found for private.example)", "deferred", "DNS resolution failure"},
		{"tls", "status=deferred (TLS handshake failed for private.example)", "deferred", "TLS negotiation failure"},
		{"client", "Client host rejected: Access denied; from=<private@example.com>", "rejected", "Untrusted SMTP client"},
		{"sender", "Sender address rejected: private@example.com is not allowed", "rejected", "Rejected sender"},
		{"recipient", "status=bounced (550 5.1.1 User unknown: private@example.com)", "bounced", "Upstream recipient rejected"},
		{"deferred fallback", "status=deferred (private detail)", "deferred", "Delivery deferred"},
		{"bounced fallback", "status=bounced (private detail)", "bounced", "Message bounced"},
		{"rejected fallback", "NOQUEUE: reject: private detail", "rejected", "SMTP submission rejected"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := classifyMailIssue(test.message, test.fallback)
			if got != test.want {
				t.Fatalf("category = %q, want %q", got, test.want)
			}
			if strings.Contains(got, "private") || strings.Contains(got, "192.0.2.45") || strings.Contains(got, "@") {
				t.Fatalf("category leaked raw log content: %q", got)
			}
		})
	}
}

func TestMissingMailLogsProduceEmptyStatistics(t *testing.T) {
	now := time.Date(2026, time.July, 21, 15, 0, 0, 0, time.UTC)
	statistics, err := collectMailStatistics(now, filepath.Join(t.TempDir(), "missing.log"))
	if err != nil {
		t.Fatal(err)
	}
	if statistics.Accepted24h != 0 || statistics.Delivered24h != 0 || len(statistics.HourlyActivity) != 25 || !statistics.LogsFrom.IsZero() {
		t.Fatalf("missing logs produced unexpected statistics: %#v", statistics)
	}
	view := buildMailStatisticsView(now, statistics)
	if view.P95DeliveryDelay != "No data" || view.LastSuccessfulRelay != "Never" || view.LatestIssueCategory != "No issues observed" {
		t.Fatalf("unexpected empty statistics view: %#v", view)
	}
}

func TestActivityChart(t *testing.T) {
	now := time.Date(2026, time.July, 21, 15, 20, 0, 0, time.UTC)
	activity := buildHourlyActivity(now,
		map[string]time.Time{"A": now.Add(-23*time.Hour - 59*time.Minute), "B": now, "C": now.Add(-25 * time.Hour)},
		[]time.Time{now.Add(-2 * time.Hour), now.Add(-2 * time.Hour)},
	)
	if len(activity) != 25 || !activity[0].Start.Equal(time.Date(2026, time.July, 20, 15, 0, 0, 0, time.UTC)) {
		t.Fatalf("buckets should start on the clock hour 24 hours back: %#v", activity[0])
	}
	if activity[0].Delivered != 1 || activity[24].Delivered != 1 || activity[22].Issues != 2 {
		t.Fatalf("unexpected bucket counts: first=%#v current=%#v issue=%#v", activity[0], activity[24], activity[22])
	}
	chart := buildActivityChart(activity, now)
	if chart.Empty || len(chart.Points) != 25 || len(chart.Series) != 2 {
		t.Fatalf("activity chart = %#v", chart)
	}
	first, current := chart.Points[0], chart.Points[24]
	if first.Title != "Jul 20, 3:20 PM – 4 PM" || first.Partial || first.Note == "" {
		t.Fatalf("first point should be trimmed to the window: %#v", first)
	}
	if current.Title != "Jul 21, 3 PM – now" || !current.Partial || current.Axis != "3 PM" || current.Display[0] != "1" {
		t.Fatalf("current hour point = %#v", current)
	}
	if empty := buildActivityChart(make([]mailActivityBucket, 25), now); !empty.Empty {
		t.Fatalf("empty activity chart = %#v", empty)
	}
	if table := buildActivityTable(activity, now); len(table) != 25 || table[0].Hour != "Jul 21, 3 PM" {
		t.Fatalf("activity table should list the newest hour first: %#v", table[0])
	}
}

func TestMergeSESHistory(t *testing.T) {
	location := time.FixedZone("EST", -5*60*60)
	now := time.Date(2026, time.December, 4, 10, 0, 0, 0, location)
	logsFrom := time.Date(2026, time.September, 20, 8, 0, 0, 0, location)
	observed := map[string]monthUsage{"2026-09": {Messages: 3, Recipients: 4}, "2026-10": {Messages: 10, Recipients: 12}, "2026-12": {Messages: 1, Recipients: 1}}
	stored := map[string]sesMonthRecord{"2024-01": {Messages: 1, Recipients: 1, Complete: true}}
	if !mergeSESHistory(stored, now, observed, logsFrom) {
		t.Fatal("first merge should change the history")
	}
	if _, ok := stored["2024-01"]; ok {
		t.Fatal("months older than the retention window were not pruned")
	}
	if got := stored["2026-09"]; got.Complete || got.From != "2026-09-20" || got.Recipients != 4 {
		t.Fatalf("partly logged month = %#v", got)
	}
	if got := stored["2026-10"]; !got.Complete || got.Recipients != 12 {
		t.Fatalf("fully logged month = %#v", got)
	}
	if got, ok := stored["2026-11"]; !ok || !got.Complete || got.Recipients != 0 {
		t.Fatalf("a fully logged quiet month should be stored as zero: %#v", got)
	}
	if _, ok := stored["2026-12"]; ok || len(stored) != 3 {
		t.Fatalf("only finished months should be stored: %#v", stored)
	}
	if mergeSESHistory(stored, now, observed, logsFrom) {
		t.Fatal("merging the same observation again should not change anything")
	}

	// Rotation drops early October: the complete October total must survive.
	later := time.Date(2027, time.January, 2, 10, 0, 0, 0, location)
	mergeSESHistory(stored, later, map[string]monthUsage{"2026-10": {Messages: 2, Recipients: 2}}, time.Date(2026, time.October, 25, 0, 0, 0, 0, location))
	if got := stored["2026-10"]; got.Recipients != 12 || !got.Complete {
		t.Fatalf("complete month was overwritten by a partial view: %#v", got)
	}
	if got := stored["2026-09"]; got.Recipients != 4 {
		t.Fatalf("partial month shrank after rotation: %#v", got)
	}
	if mergeSESHistory(map[string]sesMonthRecord{}, now, observed, time.Time{}) {
		t.Fatal("no logs should never write history")
	}
}

func TestSESHistoryIsStoredInConfigMap(t *testing.T) {
	var stored *configMapResource
	failReads := true
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		respond := func(status int, value any) (*http.Response, error) {
			var body bytes.Buffer
			if value != nil {
				_ = json.NewEncoder(&body).Encode(value)
			}
			return &http.Response{StatusCode: status, Status: http.StatusText(status), Body: io.NopCloser(&body), Header: make(http.Header)}, nil
		}
		path := "/api/v1/namespaces/smtp/configmaps"
		switch {
		case r.Method == http.MethodGet && r.URL.Path == path+"/"+sesHistoryConfigMap:
			if failReads {
				return respond(http.StatusForbidden, map[string]string{"message": "forbidden"})
			}
			if stored == nil {
				return respond(http.StatusNotFound, nil)
			}
			return respond(http.StatusOK, stored)
		case r.Method == http.MethodPost && r.URL.Path == path, r.Method == http.MethodPut && r.URL.Path == path+"/"+sesHistoryConfigMap:
			var resource configMapResource
			if err := json.NewDecoder(r.Body).Decode(&resource); err != nil {
				t.Fatal(err)
			}
			if r.Method == http.MethodPut && resource.Metadata.ResourceVersion != "1" {
				t.Fatalf("update did not carry the resource version: %#v", resource.Metadata)
			}
			resource.Metadata.ResourceVersion = "1"
			stored = &resource
			return respond(http.StatusOK, resource)
		}
		t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		return nil, nil
	})}
	kube := &kubeClient{baseURL: "https://kubernetes.test", namespace: "smtp", token: "test-token", client: client}
	history := newSESHistory(kube, sesHistoryConfigMap)
	location := time.FixedZone("EST", -5*60*60)
	now := time.Date(2026, time.December, 4, 10, 0, 0, 0, location)
	statistics := mailStatistics{MonthlyUsage: map[string]monthUsage{"2026-11": {Messages: 7, Recipients: 9}}, LogsFrom: time.Date(2026, time.October, 1, 0, 0, 0, 0, location)}

	months, err := history.record(context.Background(), now, statistics)
	if err == nil || stored != nil || months["2026-11"].Recipients != 9 {
		t.Fatalf("an unreadable history must be shown but never overwritten: err=%v stored=%v months=%#v", err, stored, months)
	}
	failReads = false
	if _, err := history.record(context.Background(), now, statistics); err != nil || stored == nil {
		t.Fatalf("history was not created: %v", err)
	}
	if !strings.Contains(stored.Data[sesHistoryKey], `"2026-11":{"messages":7,"recipients":9,"complete":true}`) {
		t.Fatalf("stored history = %s", stored.Data[sesHistoryKey])
	}
	statistics.MonthlyUsage["2026-11"] = monthUsage{Messages: 8, Recipients: 10}
	history = newSESHistory(kube, sesHistoryConfigMap)
	months, err = history.record(context.Background(), now, statistics)
	if err != nil || months["2026-11"].Recipients != 10 || months["2026-10"].Complete != true {
		t.Fatalf("reloaded history = %#v, %v", months, err)
	}
}

func TestBuildSESHistoryView(t *testing.T) {
	location := time.FixedZone("EST", -5*60*60)
	now := time.Date(2026, time.December, 4, 10, 0, 0, 0, location)
	months := map[string]sesMonthRecord{
		"2026-09": {Messages: 3, Recipients: 4, From: "2026-09-20"},
		"2026-10": {Messages: 800, Recipients: 1000, Complete: true},
		"2026-11": {Messages: 9, Recipients: 9, Complete: true},
	}
	view := buildSESHistoryView(now, months, mailStatistics{DeliveredMonth: 2, SESRecipientsMonth: 2, LogsFrom: time.Date(2026, time.September, 20, 0, 0, 0, 0, location)})
	if len(view.Chart.Points) != 12 || view.Chart.Empty || view.Chart.Format != "usd" {
		t.Fatalf("history chart = %#v", view.Chart)
	}
	first, september, october, current := view.Chart.Points[0], view.Chart.Points[8], view.Chart.Points[9], view.Chart.Points[11]
	if first.Axis != "Jan" || !first.Missing || first.Display[0] != "No data" {
		t.Fatalf("untracked month = %#v", first)
	}
	if !september.Partial || september.Note != "Partial month, from Sep 20" {
		t.Fatalf("partial month = %#v", september)
	}
	if october.Display[0] != "$0.10" || october.Details[0] != "800 messages" || october.Details[1] != "1,000 billed recipients" {
		t.Fatalf("complete month = %#v", october)
	}
	if !current.Partial || current.Note != "Month to date" || current.Display[0] != "$0.0002" {
		t.Fatalf("current month = %#v", current)
	}
	if view.Total != "$0.10" || view.TotalLabel != "1,015 billed recipients across 4 tracked months" || view.TrackedSince != "September 20, 2026" {
		t.Fatalf("history totals = %#v", view)
	}
	if len(view.Rows) != 12 || view.Rows[0].Month != "December 2026" || view.Rows[11].Cost != "—" {
		t.Fatalf("history rows should be newest first: %#v", view.Rows)
	}
}

func TestMailStatisticsReportReadFailures(t *testing.T) {
	_, err := collectMailStatistics(time.Now(), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "delivery statistics") {
		t.Fatalf("read failure = %v, want a delivery statistics error", err)
	}
}

func TestMailStatisticsReportCorruptCompressedLogs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mail.log.2.gz")
	if err := os.WriteFile(path, []byte("not gzip data"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := collectMailStatistics(time.Now(), path)
	if err == nil || !strings.Contains(err.Error(), "compressed delivery statistics") {
		t.Fatalf("compressed read failure = %v", err)
	}
}

func TestPercentile95Duration(t *testing.T) {
	values := make([]float64, 20)
	for index := range values {
		values[index] = float64(index + 1)
	}
	if got := percentile95Duration(values); got != 19*time.Second {
		t.Fatalf("p95 = %s, want 19s", got)
	}
	if got := percentile95Duration(nil); got != 0 {
		t.Fatalf("empty p95 = %s, want zero", got)
	}
}

func TestSummarizeQueue(t *testing.T) {
	now := time.Date(2026, time.July, 21, 15, 0, 0, 0, time.UTC)
	messages := []queueMessage{
		{QueueName: "active", ArrivalTime: now.Add(-10 * time.Minute).Unix(), MessageSize: 1024},
		{QueueName: "deferred", ArrivalTime: now.Add(-2 * time.Hour).Unix(), MessageSize: 2048},
		{QueueName: "hold", ArrivalTime: now.Add(-time.Hour).Unix(), MessageSize: 4096},
		{QueueName: "active", ArrivalTime: now.Add(-30 * time.Minute).Unix(), MessageSize: 512, Recipients: []queueRecipient{{DelayReason: "temporary failure"}}},
	}
	got := summarizeQueue(now, messages)
	if got.Bytes != 7680 || got.Deferred != 2 || got.Held != 1 || got.OldestMessage != "2h 0m" {
		t.Fatalf("queue summary = %#v", got)
	}
	if empty := summarizeQueue(now, nil); empty.OldestMessage != "None" || empty.Bytes != 0 || empty.Held != 0 {
		t.Fatalf("empty queue summary = %#v", empty)
	}
}

func TestTemplatesRender(t *testing.T) {
	funcs := template.FuncMap{
		"appVersion":    func() string { return "0.20.0-test" },
		"formatTime":    func(int64) string { return "now" },
		"formatBytes":   formatBytes,
		"formatAge":     func(int64) string { return "20m" },
		"recipientList": func([]queueRecipient) string { return "recipient@example.com" },
		"delayReason":   func([]queueRecipient) string { return "" },
	}
	templates, err := template.New("pages").Funcs(funcs).ParseFS(webFiles, "web/templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"setup", "login", "config", "certificate", "queue", "monitoring", "restarting", "error", "security", "continue"} {
		var output bytes.Buffer
		if err := templates.ExecuteTemplate(&output, name, pageData{Title: name, Config: defaultConfig()}); err != nil {
			t.Fatalf("render %s: %v", name, err)
		}
		if output.Len() == 0 {
			t.Fatalf("render %s produced no output", name)
		}
		if !strings.Contains(output.String(), `/static/favicon.svg`) {
			t.Fatalf("render %s omitted the favicon", name)
		}
	}
	if favicon, err := webFiles.ReadFile("web/static/favicon.svg"); err != nil || !bytes.Contains(favicon, []byte("<svg")) {
		t.Fatalf("embedded favicon is unavailable or invalid: %v", err)
	}
}

func TestDashboardConfigurationAndCertificatePresentation(t *testing.T) {
	funcs := template.FuncMap{
		"appVersion":    func() string { return "0.20.0-test" },
		"formatTime":    func(int64) string { return "now" },
		"formatBytes":   formatBytes,
		"formatAge":     func(int64) string { return "20m" },
		"recipientList": func([]queueRecipient) string { return "recipient@example.com" },
		"delayReason":   func([]queueRecipient) string { return "" },
	}
	templates, err := template.New("pages").Funcs(funcs).ParseFS(webFiles, "web/templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	render := func(name string, data pageData) string {
		t.Helper()
		var output bytes.Buffer
		if err := templates.ExecuteTemplate(&output, name, data); err != nil {
			t.Fatalf("render %s: %v", name, err)
		}
		return output.String()
	}

	dashboard := render("queue", pageData{Title: "Dashboard", ActivityChart: buildActivityChart(make([]mailActivityBucket, 25), time.Now()), MailStats: mailStatisticsView{Delivered24h: 12, DeliveredComparison: metricComparisonView{Change: "↑ 20.0%", Context: "Previous 24h: 10", Class: "trend-up"}, SESMonthLabel: "July", DeliveredMonth: 42, SESRecipientsMonth: 47, EstimatedSESCostMonth: "$0.0047", SESCostComparison: metricComparisonView{Change: "↓ 10.0%", Context: "Same point in June: $0.0052", Class: "trend-down"}}})
	if !strings.Contains(dashboard, "Last 24 hours") || !strings.Contains(dashboard, `data-chart-source="activity-chart-data"`) || !strings.Contains(dashboard, `id="ses-history-dialog"`) || !strings.Contains(dashboard, `<script type="application/json" id="activity-chart-data">{"format":"count"`) || !strings.Contains(dashboard, "Queue information") {
		t.Fatal("dashboard omitted the chart or queue information layout")
	}
	if strings.Contains(dashboard, "HTTPS certificate") || strings.Contains(dashboard, "Certificate status is unavailable") {
		t.Fatal("dashboard still renders certificate status")
	}
	if !strings.Contains(dashboard, "Estimated SES cost · July") || !strings.Contains(dashboard, "$0.0047") || !strings.Contains(dashboard, "42 messages · 47 billed recipients") {
		t.Fatal("dashboard omitted the current-month SES cost estimate")
	}
	if !strings.Contains(dashboard, "Previous 24h: 10") || !strings.Contains(dashboard, "Same point in June: $0.0052") || !strings.Contains(dashboard, "trend-down") {
		t.Fatal("dashboard omitted period comparisons")
	}
	if strings.Contains(dashboard, "no telemetry or external assets") || !strings.Contains(dashboard, "SMTP Relay 0.20.0-test</footer>") {
		t.Fatal("footer was not simplified")
	}

	configuration := render("config", pageData{Title: "Configuration", Config: defaultConfig(), Configured: true})
	if !strings.Contains(configuration, "Queue and retry behavior") || !strings.Contains(configuration, "SMTP protocol and diagnostics") {
		t.Fatal("configuration groups are missing")
	}
	if !strings.Contains(configuration, `name="message_size_limit" value=""`) || !strings.Contains(configuration, `<option value="" selected>Use Postfix default</option>`) {
		t.Fatal("optional Postfix values were unexpectedly pre-filled")
	}
	if strings.Count(configuration, `class="field-label"`) < 20 {
		t.Fatal("configuration controls do not consistently use aligned field labels")
	}
	style, err := webFiles.ReadFile("web/static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(style, []byte("align-items: stretch")) || !bytes.Contains(style, []byte("min-height: 2.5em")) {
		t.Fatal("configuration card or field alignment rules are missing")
	}
	if !bytes.Contains(style, []byte("input, textarea, select { font-size: 16px; }")) {
		t.Fatal("mobile form fields must be at least 16px so iOS does not zoom on focus")
	}
	if !strings.Contains(dashboard, `rel="manifest"`) || !strings.Contains(dashboard, `rel="apple-touch-icon"`) {
		t.Fatal("mobile home-screen metadata is missing")
	}

	idle := render("certificate", pageData{Title: "Certificate", CertificateProgress: certificateProgressView{Visible: true, Steps: []certificateProgressStep{{Name: "Certificate ready", State: "Complete", Class: "progress-complete", Completion: "Completed Jul 22, 10:42 AM EDT"}}}})
	if !strings.Contains(idle, `class="issuance-card" >`) || strings.Contains(idle, `class="issuance-card" open`) || !strings.Contains(idle, "Show details") {
		t.Fatal("idle certificate progress should render collapsed and expandable")
	}
	if !strings.Contains(idle, `<small class="progress-completion">Completed Jul 22, 10:42 AM EDT</small>`) {
		t.Fatal("completed certificate step omitted its timestamp")
	}
	active := render("certificate", pageData{Title: "Certificate", CertificateProgress: certificateProgressView{Visible: true, InProgress: true, Steps: []certificateProgressStep{{Name: "Certificate ready"}}}})
	if !strings.Contains(active, `class="issuance-card" open`) || !strings.Contains(active, "Refreshing every 5 seconds") {
		t.Fatal("active certificate progress should render expanded")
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
	previousLocation := time.Local
	time.Local = time.FixedZone("EDT", -4*60*60)
	defer func() { time.Local = previousLocation }()

	certificate := certificateResource{
		Metadata: resourceMetadata{CreationTimestamp: "2026-07-22T13:00:00Z"},
		Status:   certificateStatus{Conditions: []certificateCondition{{Type: "Ready", Status: "True", LastTransitionTime: "2026-07-22T13:07:00Z"}}},
	}
	request := &certificateRequestResource{Status: certificateRequestStatus{Conditions: []certificateCondition{{Type: "Ready", Status: "True", LastTransitionTime: "2026-07-22T13:06:00Z"}}}}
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
	wantCompletions := []string{
		"Completed Jul 22, 9:00 AM EDT",
		"Completed Jul 22, 9:06 AM EDT",
		"Completed by Jul 22, 9:06 AM EDT",
		"Completed by Jul 22, 9:06 AM EDT",
		"Completed Jul 22, 9:07 AM EDT",
	}
	for index, want := range wantCompletions {
		if progress.Steps[index].Completion != want {
			t.Fatalf("step %d completion = %q, want %q", index, progress.Steps[index].Completion, want)
		}
	}
}

func TestCompletedCertificateProgressFallsBackToReadyTransition(t *testing.T) {
	previousLocation := time.Local
	time.Local = time.UTC
	defer func() { time.Local = previousLocation }()

	certificate := certificateResource{
		Metadata: resourceMetadata{CreationTimestamp: "2026-07-22T13:00:00Z"},
		Status:   certificateStatus{Conditions: []certificateCondition{{Type: "Ready", Status: "True", LastTransitionTime: "2026-07-22T13:07:00Z"}}},
	}
	progress := buildCertificateProgress(certificate, nil, nil, nil)
	if progress.Steps[1].Completion != "" {
		t.Fatalf("missing CertificateRequest received an inferred exact timestamp: %#v", progress.Steps[1])
	}
	for _, index := range []int{2, 3} {
		if progress.Steps[index].Completion != "Completed by Jul 22, 1:07 PM UTC" {
			t.Fatalf("step %d did not fall back to Certificate readiness: %#v", index, progress.Steps[index])
		}
	}
}

func TestCertificateProgressOmitsMalformedAndIncompleteTimestamps(t *testing.T) {
	certificate := certificateResource{
		Metadata: resourceMetadata{CreationTimestamp: "not-a-time"},
		Status: certificateStatus{Conditions: []certificateCondition{
			{Type: "Ready", Status: "False", LastTransitionTime: "2026-07-22T13:00:00Z"},
			{Type: "Issuing", Status: "True"},
		}},
	}
	request := &certificateRequestResource{Status: certificateRequestStatus{Conditions: []certificateCondition{{Type: "Ready", Status: "True", LastTransitionTime: "malformed"}}}}
	progress := buildCertificateProgress(certificate, request, &orderResource{Status: orderStatus{State: "pending"}}, nil)
	for index, step := range progress.Steps {
		if step.Completion != "" {
			t.Fatalf("step %d rendered an invalid or incomplete timestamp: %#v", index, step)
		}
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
		"appVersion":    func() string { return "0.20.0-preview" },
		"formatTime":    func(int64) string { return "2026-07-21 09:45 EDT" },
		"formatBytes":   formatBytes,
		"formatAge":     func(int64) string { return "20m" },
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
		certificateResource{Metadata: resourceMetadata{CreationTimestamp: "2026-07-21T13:37:00-04:00"}, Status: certificateStatus{Conditions: []certificateCondition{{Type: "Ready", Status: "True", LastTransitionTime: "2026-07-21T13:42:00-04:00"}}}},
		&certificateRequestResource{Status: certificateRequestStatus{Conditions: []certificateCondition{{Type: "Ready", Status: "True", LastTransitionTime: "2026-07-21T13:41:00-04:00"}}}},
		&orderResource{Status: orderStatus{State: "valid"}},
		nil,
	)
	previewNow := time.Date(2026, time.July, 21, 9, 45, 0, 0, time.Local)
	previewDelivered := []int{0, 0, 1, 0, 0, 0, 0, 2, 4, 6, 3, 5, 7, 2, 4, 9, 6, 8, 5, 3, 2, 1, 0, 1, 2}
	previewIssues := map[int]int{8: 1, 12: 2, 15: 1}
	previewActivity := make([]mailActivityBucket, len(previewDelivered))
	for index, delivered := range previewDelivered {
		previewActivity[index] = mailActivityBucket{Start: time.Date(2026, time.July, 20, 9, 0, 0, 0, time.Local).Add(time.Duration(index) * time.Hour), Delivered: delivered, Issues: previewIssues[index]}
	}
	previewHistory := map[string]sesMonthRecord{}
	for offset, recipients := range []int{512, 640, 590, 701, 655, 820, 760, 905, 870, 1040, 888} {
		month := time.Date(2026, time.July, 1, 0, 0, 0, 0, time.Local).AddDate(0, offset-11, 0).Format(monthKeyLayout)
		previewHistory[month] = sesMonthRecord{Messages: recipients * 9 / 10, Recipients: recipients, Complete: offset > 0, From: map[bool]string{true: "2025-08-12"}[offset == 0]}
	}
	previews := map[string]struct {
		name string
		data pageData
	}{
		"index.html":     {name: "setup", data: pageData{Title: "First-run setup", CSRF: "preview", Config: defaultConfig()}},
		"login.html":     {name: "login", data: pageData{Title: "Sign in"}},
		"login-sso.html": {name: "login", data: pageData{Title: "Sign in", SSO: ssoView{Enabled: true, Name: "authentik"}}},
		"security.html": {name: "security", data: pageData{Title: "Security", CSRF: "preview", Authenticated: true, Viewer: identity{Method: authMethodOIDC, Username: "colin", Provider: "authentik"},
			Security: securityView{OIDC: oidcSettings{Enabled: true, DisplayName: "authentik", Issuer: "https://auth.roach3s.com/application/o/smtp-relay/", ClientID: "smtp-relay", HasSecret: true, Scopes: defaultOIDCScopes, UsernameClaim: defaultUsernameClaim, GroupsClaim: defaultGroupsClaim, AdminGroups: "SMTP Admins", PublicURL: "https://smtp.roach3s.com"},
				Check: oidcCheck{Ran: true, OK: true, Issuer: "https://auth.roach3s.com/application/o/smtp-relay/", Metadata: providerMetadata{AuthorizationEndpoint: "https://auth.roach3s.com/application/o/authorize/", TokenEndpoint: "https://auth.roach3s.com/application/o/token/", EndSessionEndpoint: "https://auth.roach3s.com/application/o/smtp-relay/end-session/", SigningAlgorithms: []string{"RS256"}}}}}},
		"security-local.html": {name: "security", data: pageData{Title: "Security", CSRF: "preview", Authenticated: true, Viewer: localIdentity(),
			Security: securityView{LocalSession: true, OIDC: oidcSettings{Scopes: defaultOIDCScopes, UsernameClaim: defaultUsernameClaim, GroupsClaim: defaultGroupsClaim, PublicURL: "https://smtp.roach3s.com"}}}},
		// The Account dialog fetches /auth/session; serve these with a mock API.
		"account-local.html": {name: "monitoring", data: pageData{Title: "Monitoring", CSRF: "preview", Authenticated: true, Viewer: localIdentity(),
			Health: buildRelayHealth(healthySnapshot(time.Now())), MetricsURL: "http://smtp-relay-metrics.smtp.svc:9154/metrics", Metrics: formatMetrics(healthySnapshot(time.Now())), UpdatedAt: "2026-07-21 09:45:00 EDT"}},
		"account-sso.html": {name: "monitoring", data: pageData{Title: "Monitoring", CSRF: "preview", Authenticated: true, Viewer: identity{Method: authMethodOIDC, Username: "jordan.lee@example.com", Provider: "authentik"},
			Health: buildRelayHealth(healthySnapshot(time.Now())), MetricsURL: "http://smtp-relay-metrics.smtp.svc:9154/metrics", Metrics: formatMetrics(healthySnapshot(time.Now())), UpdatedAt: "2026-07-21 09:45:00 EDT"}},
		"config.html": {name: "config", data: pageData{Title: "Configuration", CSRF: "preview", Config: func() smtpConfig {
			config := defaultConfig()
			config.MessageSizeLimit = "26214400"
			config.RecipientLimit = "100"
			config.MaximalQueueLifetime = "5d"
			config.HELORequired = "yes"
			return config
		}(), Configured: true, Authenticated: true}},
		"certificate.html": {name: "certificate", data: pageData{Title: "HTTPS certificate", CSRF: "preview", Authenticated: true,
			Certificate:         certificateView{State: "Ready", StateClass: "status-ready", Mode: "Managed by cert-manager", DNSNames: "smtp2.roach3s.com", Issuer: "ClusterIssuer letsencrypt-production", Expires: "Oct 18, 2026 at 10:00 AM EDT", RenewalTime: "Sep 18, 2026 at 10:00 AM EDT", Managed: true, CanRenew: true, CanRemove: true},
			CertificateConfig:   certificateConfig{DNSName: "smtp2.roach3s.com", IssuerName: "letsencrypt-production", IssuerKind: "ClusterIssuer"},
			IssuerOptions:       []issuerOption{{Value: "ClusterIssuer/letsencrypt-production", Label: "Let's Encrypt production — ClusterIssuer letsencrypt-production", Name: "letsencrypt-production", Kind: "ClusterIssuer", Status: "Ready", Ready: true, Selected: true}},
			HasReadyIssuer:      true,
			CertificateProgress: previewProgress,
		}},
		"monitoring.html": {name: "monitoring", data: pageData{Title: "Monitoring", CSRF: "preview", Authenticated: true,
			Health: buildRelayHealth(healthySnapshot(time.Now())), MetricsURL: "http://smtp-relay-metrics.smtp.svc:9154/metrics",
			Metrics: formatMetrics(healthySnapshot(time.Now())), UpdatedAt: "2026-07-21 09:45:00 EDT",
		}},
		"queue.html": {name: "queue", data: pageData{
			Title: "Dashboard", CSRF: "preview", Authenticated: true, QueueCount: 2, QueueBytes: 14336, Deferred: 1, Held: 0, OldestQueued: "20m 0s",
			MailStats:     mailStatisticsView{Accepted24h: 31, Delivered1h: 6, Delivered24h: 27, DeliveredComparison: metricComparisonView{Change: "↑ 17.4%", Context: "Previous 24h: 23", Class: "trend-up"}, Bounced24h: 1, Rejected24h: 2, DeferredAttempts24h: 3, P95DeliveryDelay: "1.8 s", DeliveredMonth: 743, SESRecipientsMonth: 816, SESMonthLabel: "July", EstimatedSESCostMonth: "$0.0816", SESCostComparison: metricComparisonView{Change: "↓ 8.1%", Context: "Same point in June: $0.0888", Class: "trend-down"}, LastSuccessfulRelay: "2026-07-21 09:44:12 EDT", LatestIssueCategory: "Upstream connection failure", LatestIssueTime: "2026-07-21 08:52:03 EDT", UpdatedAt: "2026-07-21 09:45:00 EDT"},
			ActivityChart: buildActivityChart(previewActivity, previewNow),
			ActivityTable: buildActivityTable(previewActivity, previewNow),
			SESHistory:    buildSESHistoryView(previewNow, previewHistory, mailStatistics{DeliveredMonth: 743, SESRecipientsMonth: 816, LogsFrom: previewNow.AddDate(-1, 0, 0)}),
			Health:        buildRelayHealth(healthySnapshot(time.Now())),
			SMTPHostname:  "smtp.roach3s.com", SMTPAddress: "10.10.0.33", SMTPPort: 25,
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
	staticEntries, err := webFiles.ReadDir("web/static")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range staticEntries {
		filename := entry.Name()
		content, err := webFiles.ReadFile("web/static/" + filename)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, "static", filename), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
