package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func healthySnapshot(now time.Time) relaySnapshot {
	return relaySnapshot{
		CollectedAt:       now,
		Queue:             measureQueue(now, nil),
		Windows:           map[string]activityCounts{"15m": {}, "1h": {Delivered: 4}, "24h": {Delivered: 12}},
		LastDelivery:      now.Add(-2 * time.Minute),
		SpoolTotal:        1 << 30,
		SpoolAvailable:    1 << 29,
		CertificateExpiry: now.Add(60 * 24 * time.Hour),
	}
}

func logLine(timestamp time.Time, message string) string {
	return timestamp.Format(time.RFC3339Nano) + " smtp " + message + "\n"
}

func sentLine(timestamp time.Time, id string) string {
	return logLine(timestamp, "postfix/smtp[42]: "+id+": to=<private@example.com>, relay=ses[192.0.2.45]:587, delay=0.5, dsn=2.0.0, status=sent (250 Ok)")
}

func appendLog(t *testing.T, path, content string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.WriteString(content); err != nil {
		t.Fatal(err)
	}
}

func TestActivityTrackerFollowsLogIncrementally(t *testing.T) {
	now := time.Date(2026, time.December, 2, 15, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "mail.log")
	appendLog(t, path+".1", sentLine(now.Add(-20*time.Hour), "ROTATED001")+sentLine(now.Add(-30*time.Hour), "EXPIRED001"))
	appendLog(t, path, strings.Join([]string{
		logLine(now.Add(-40*time.Minute), "postfix/qmgr[41]: AAAAAAAAAA: from=<a@example.com>, size=1, nrcpt=2 (queue active)"),
		logLine(now.Add(-35*time.Minute), "postfix/qmgr[41]: AAAAAAAAAA: from=<a@example.com>, size=1, nrcpt=2 (queue active)"), // retry
		sentLine(now.Add(-30*time.Minute), "AAAAAAAAAA"),
		sentLine(now.Add(-30*time.Minute), "AAAAAAAAAA"), // second recipient
		logLine(now.Add(-10*time.Minute), "postfix/error[44]: BBBBBBBBBB: to=<b@example.com>, relay=none, delay=9, dsn=4.4.1, status=deferred (delivery temporarily suspended: connect to ses: Connection refused)"),
		logLine(now.Add(-5*time.Minute), "postfix/smtpd[43]: NOQUEUE: reject: RCPT from unknown[192.0.2.45]: 554 5.7.1 Client host rejected: Access denied; from=<x@example.com> to=<y@example.com>"),
		"garbage\n",
	}, ""))
	tracker := newActivityTracker(path)
	if err := tracker.update(now); err != nil {
		t.Fatal(err)
	}
	hour, day := tracker.window(now, time.Hour), tracker.window(now, 24*time.Hour)
	if hour.Accepted != 1 || hour.Delivered != 1 || hour.Deferred != 1 || hour.Rejected != 1 || day.Delivered != 2 {
		t.Fatalf("hour = %#v, day = %#v", hour, day)
	}
	if hour.Issues["Upstream connection failure"] != 1 || hour.Issues["Untrusted SMTP client"] != 1 {
		t.Fatalf("issues = %#v", hour.Issues)
	}
	if !tracker.lastDelivery.Equal(now.Add(-30*time.Minute)) || tracker.delayP95() != 500*time.Millisecond {
		t.Fatalf("last delivery = %s, p95 = %s", tracker.lastDelivery, tracker.delayP95())
	}

	// A partial line is left for the next update, and nothing is counted twice.
	line := sentLine(now.Add(time.Minute), "CCCCCCCCCC")
	appendLog(t, path, line[:40])
	if err := tracker.update(now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	appendLog(t, path, line[40:])
	if err := tracker.update(now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := tracker.window(now.Add(time.Minute), time.Hour).Delivered; got != 2 {
		t.Fatalf("delivered after append = %d", got)
	}
}

func TestActivityTrackerRecoversUnreadLinesAcrossRotation(t *testing.T) {
	for _, regrown := range []bool{false, true} {
		t.Run(fmt.Sprintf("regrown=%t", regrown), func(t *testing.T) {
			now := time.Date(2026, time.December, 2, 15, 0, 0, 0, time.UTC)
			path := filepath.Join(t.TempDir(), "mail.log")
			first := sentLine(now.Add(-10*time.Minute), "AAAAAAAAAA")
			appendLog(t, path, first)
			tracker := newActivityTracker(path)
			if err := tracker.update(now); err != nil {
				t.Fatal(err)
			}
			// copytruncate: unread data only survives in the rotated copy.
			if err := os.WriteFile(path+".1", []byte(first+sentLine(now.Add(-5*time.Minute), "BBBBBBBBBB")), 0o644); err != nil {
				t.Fatal(err)
			}
			current, want := sentLine(now.Add(-time.Minute), "CCCCCCCCCC"), 3
			if regrown { // larger than the old offset before the next update
				current += sentLine(now.Add(-time.Minute), "DDDDDDDDDD") + sentLine(now.Add(-time.Minute), "EEEEEEEEEE")
				want = 5
			}
			if err := os.WriteFile(path, []byte(current), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := tracker.update(now); err != nil {
				t.Fatal(err)
			}
			if got := tracker.window(now, time.Hour).Delivered; got != want {
				t.Fatalf("delivered = %d, want %d", got, want)
			}
		})
	}
}

func TestActivityTrackerMemoryStaysBounded(t *testing.T) {
	now := time.Date(2026, time.December, 2, 15, 0, 0, 0, time.UTC)
	tracker := newActivityTracker(filepath.Join(t.TempDir(), "mail.log"))
	for index := 0; index < maxTrackedMessages+10; index++ {
		tracker.firstSeen("accepted", fmt.Sprintf("ID%08d", index), now)
	}
	if len(tracker.seen) > maxTrackedMessages {
		t.Fatalf("tracked messages = %d", len(tracker.seen))
	}
	if err := tracker.update(now); err != nil {
		t.Fatalf("missing log should be empty activity: %v", err)
	}
	tracker.prune(now.Add(25 * time.Hour))
	if len(tracker.seen) != 0 {
		t.Fatalf("expired messages remain: %d", len(tracker.seen))
	}
}

func TestIssueCategoriesCoverClassifier(t *testing.T) {
	known := make(map[string]bool)
	for _, category := range issueCategories {
		known[category] = true
	}
	for _, message := range []string{"client host rejected", "sender address rejected", "sasl authentication", "name service error", "starttls", "timed out", "user unknown", "other"} {
		for _, fallback := range []string{"deferred", "bounced", "rejected", ""} {
			if category := classifyMailIssue(message, fallback); !known[category] {
				t.Fatalf("category %q is not exported", category)
			}
		}
	}
}

func TestMeasureQueueExcludesHeldMessages(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	queue := measureQueue(now, []queueMessage{
		{QueueName: "deferred", ArrivalTime: now.Add(-20 * time.Minute).Unix(), MessageSize: 10},
		{QueueName: "active", ArrivalTime: now.Add(-time.Minute).Unix(), MessageSize: 5},
		{QueueName: "hold", ArrivalTime: now.Add(-48 * time.Hour).Unix(), MessageSize: 1},
	})
	if queue.Waiting != 2 || queue.Bytes != 16 || queue.OldestAge != 20*time.Minute || queue.ByName["hold"] != 1 || queue.ByName["deferred"] != 1 {
		t.Fatalf("queue = %#v", queue)
	}
}

func TestMetricsFormatIsPrivateAndOmitsFailedCollectors(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	snapshot := healthySnapshot(now)
	output := formatMetrics(snapshot)
	for _, want := range []string{
		"smtp_relay_smtp_up 1\n", "smtp_relay_queue_waiting_messages 0\n",
		`smtp_relay_queue_messages{queue="deferred"} 0`, `smtp_relay_messages{outcome="delivered",window="24h"} 12`,
		`smtp_relay_issues{category="Upstream authentication failure"} 0`, "smtp_relay_last_delivery_timestamp_seconds 1799999880\n",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("metrics omitted %q:\n%s", want, output)
		}
	}
	snapshot.SMTPError = errors.New("private@example.com refused 192.0.2.45")
	snapshot.QueueError = snapshot.SMTPError
	snapshot.ActivityError = snapshot.SMTPError
	output = formatMetrics(snapshot)
	if strings.Contains(output, "example.com") || strings.Contains(output, "192.0.2") {
		t.Fatalf("metrics leaked error text:\n%s", output)
	}
	if strings.Contains(output, "smtp_relay_queue_waiting_messages") || strings.Contains(output, "smtp_relay_messages{") || !strings.Contains(output, `smtp_relay_collector_success{collector="queue"} 0`) {
		t.Fatalf("failed collectors were not omitted:\n%s", output)
	}
}

func TestRelayHealth(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cases := []struct {
		name   string
		change func(*relaySnapshot)
		state  string
		detail string
	}{
		{"healthy", func(*relaySnapshot) {}, "Operational", "nothing is waiting"},
		{"idle for hours", func(s *relaySnapshot) { s.LastDelivery = time.Time{} }, "Operational", "nothing is waiting"},
		{"brief wait", func(s *relaySnapshot) { s.Queue.Waiting, s.Queue.OldestAge = 2, time.Minute }, "Operational", "2 messages are waiting"},
		{"aging", func(s *relaySnapshot) { s.Queue.Waiting, s.Queue.OldestAge = 1, 16*time.Minute }, "Needs attention", "Oldest waiting message"},
		{"stalled", func(s *relaySnapshot) {
			s.Queue.Waiting, s.Queue.OldestAge, s.LastDelivery = 1, 16*time.Minute, now.Add(-20*time.Minute)
		}, "Service problem", "stalled"},
		{"depth", func(s *relaySnapshot) { s.Queue.Waiting = 101 }, "Service problem", "101 waiting"},
		{"smtp down", func(s *relaySnapshot) { s.SMTPError = errors.New("down") }, "Service problem", "not responding"},
		{"queue unreadable", func(s *relaySnapshot) { s.QueueError = errors.New("denied") }, "Needs attention", "Queue depth: unavailable"},
		{"certificate", func(s *relaySnapshot) { s.CertificateExpiry = now.Add(time.Hour) }, "Needs attention", "HTTPS certificate"},
		{"disk", func(s *relaySnapshot) { s.SpoolAvailable = 1 }, "Service problem", "Queue volume"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			snapshot := healthySnapshot(now)
			test.change(&snapshot)
			if view := buildRelayHealth(snapshot); view.State != test.state || !strings.Contains(view.Detail, test.detail) {
				t.Fatalf("health = %s: %s", view.State, view.Detail)
			}
		})
	}
}

func TestProbeSMTP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	greetings := []string{"220 ready\r\n", "421 busy\r\n"}
	received := make(chan string, 1)
	go func() {
		for index, greeting := range greetings {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = connection.Write([]byte(greeting))
			line, _ := bufio.NewReader(connection).ReadString('\n')
			if index == 0 {
				received <- line
			}
			_, _ = connection.Write([]byte("221 bye\r\n"))
			_ = connection.Close()
		}
	}()
	if err := probeSMTP(context.Background(), address); err != nil || <-received != "QUIT\r\n" {
		t.Fatalf("healthy probe: %v", err)
	}
	if err := probeSMTP(context.Background(), address); err == nil {
		t.Fatal("421 greeting was treated as healthy")
	}
	_ = listener.Close()
	if err := probeSMTP(context.Background(), address); err == nil {
		t.Fatal("closed port was treated as healthy")
	}
}

func TestMetricsHandlerCachesAndExposesOnlyMetrics(t *testing.T) {
	now, probes := time.Now(), 0
	monitor := &relayMonitor{
		activity:    newActivityTracker(filepath.Join(t.TempDir(), "mail.log")),
		now:         func() time.Time { return now },
		loadQueue:   func(context.Context) ([]queueMessage, error) { return nil, nil },
		probeSMTP:   func(context.Context) error { probes++; return nil },
		spoolUsage:  func() (uint64, uint64, error) { return 100, 50, nil },
		certificate: func() (*tls.Certificate, error) { return nil, errors.New("missing") },
	}
	handler := metricsHandler(monitor)
	get := func(path string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		return recorder
	}
	if response := get("/metrics"); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "smtp_relay_spool_available_bytes 50") {
		t.Fatalf("metrics response = %d %s", response.Code, response.Body.String())
	}
	get("/metrics")
	now = now.Add(metricsCacheLifetime)
	get("/metrics")
	if probes != 2 {
		t.Fatalf("collections = %d, want 2", probes)
	}
	if response := get("/queue"); response.Code != http.StatusNotFound {
		t.Fatalf("metrics listener served /queue: %d", response.Code)
	}
}

func TestZabbixTemplatesMatchExportedMetrics(t *testing.T) {
	service, serviceErr := os.ReadFile("../../../deploy/smtp/templates/metrics-service.yaml")
	uuidPattern := regexp.MustCompile(`uuid: '?([0-9a-f]{32})`)
	uuids := make(map[string]map[string]bool)
	for version, filename := range zabbixTemplates {
		content, err := zabbixFiles.ReadFile("zabbix/" + filename)
		if err != nil {
			t.Fatal(err)
		}
		template := string(content)
		if !regexp.MustCompile(`version: '?` + regexp.QuoteMeta(version)).MatchString(template) {
			t.Errorf("%s does not declare export version %s", filename, version)
		}
		for _, line := range strings.Split(formatMetrics(healthySnapshot(time.Now())), "\n") {
			if name, found := strings.CutPrefix(line, "# TYPE "); found {
				if name = strings.Fields(name)[0]; !strings.Contains(template, name) {
					t.Errorf("%s does not collect %s", filename, name)
				}
			}
		}
		if serviceErr == nil && (!strings.Contains(string(service), "app.kubernetes.io/component: metrics") || !strings.Contains(template, "app.kubernetes.io/name=smtp-relay,app.kubernetes.io/component=metrics")) {
			t.Errorf("%s discovery selector does not match the metrics Service labels", filename)
		}
		uuids[version] = make(map[string]bool)
		for _, match := range uuidPattern.FindAllStringSubmatch(template, -1) {
			uuids[version][match[1]] = true
		}
	}
	// Shared identifiers let an 8.0 import upgrade the 7.0 template in place.
	for uuid := range uuids["7.0"] {
		if !uuids["8.0"][uuid] {
			t.Errorf("8.0 template lost identifier %s", uuid)
		}
	}
}

func TestZabbixTemplateDownload(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /monitoring/zabbix/{version}", (&app{}).zabbixTemplate)
	for version, want := range map[string]int{"7.0": http.StatusOK, "8.0": http.StatusOK, "9.0": http.StatusNotFound} {
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/monitoring/zabbix/" + version}})
		if recorder.Code != want {
			t.Fatalf("version %s returned %d, want %d", version, recorder.Code, want)
		}
		if recorder.Code == http.StatusOK && !strings.Contains(recorder.Header().Get("Content-Disposition"), version+".yaml") {
			t.Fatalf("version %s filename = %q", version, recorder.Header().Get("Content-Disposition"))
		}
	}
}

func TestFormatMessageAgeAndRedirectError(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for age, want := range map[time.Duration]string{10 * time.Second: "Just now", 5 * time.Minute: "5m", 90 * time.Minute: "1h 30m", 50 * time.Hour: "2d 2h"} {
		if got := formatMessageAge(now, now.Add(-age).Unix()); got != want {
			t.Fatalf("age %s = %q, want %q", age, got, want)
		}
	}
	recorder := httptest.NewRecorder()
	redirectError(recorder, httptest.NewRequest(http.MethodPost, "/queue/flush", nil), "/queue", "a & b")
	location, err := url.Parse(recorder.Header().Get("Location"))
	if err != nil || recorder.Code != http.StatusSeeOther || location.Query().Get("error") != "a & b" {
		t.Fatalf("redirect = %d %v %v", recorder.Code, location, err)
	}
}
