package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	metricsPath          = "/metrics"
	metricsCacheLifetime = 10 * time.Second
	smtpProbeTimeout     = 5 * time.Second
	spoolPath            = "/var/spool/postfix"

	// These mirror the default macros in the Zabbix template so the dashboard
	// and Zabbix describe the relay the same way.
	stalledAfter         = 15 * time.Minute
	queueAgeWarning      = 15 * time.Minute
	queueAgeCritical     = time.Hour
	queueWaitingWarning  = 25
	queueWaitingCritical = 100
)

//go:embed zabbix/*.yaml
var zabbixFiles embed.FS

// zabbixTemplates maps the version in the download URL to an embedded file.
var zabbixTemplates = map[string]string{
	"7.0": "smtp-relay-zabbix-7.0.yaml",
	"8.0": "smtp-relay-zabbix-8.0.yaml",
}

var (
	postfixQueueNames = []string{"active", "deferred", "hold", "incoming", "maildrop"}
	activityWindows   = []struct {
		Label    string
		Duration time.Duration
	}{{"15m", 15 * time.Minute}, {"1h", time.Hour}, {"24h", 24 * time.Hour}}
	metricLabelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
)

type queueMeasurement struct {
	ByName    map[string]int
	Waiting   int
	Bytes     int64
	OldestAge time.Duration
}

type relaySnapshot struct {
	CollectedAt       time.Time
	SMTPError         error
	Queue             queueMeasurement
	QueueError        error
	Windows           map[string]activityCounts
	LastDelivery      time.Time
	DeliveryDelayP95  time.Duration
	ActivityError     error
	SpoolTotal        uint64
	SpoolAvailable    uint64
	SpoolError        error
	CertificateExpiry time.Time
	CertificateError  error
}

// relayMonitor gathers one privacy-safe snapshot at a time and shares it
// between Prometheus-format scrapes and the administration pages.
type relayMonitor struct {
	mu          sync.Mutex
	latest      relaySnapshot
	activity    *activityTracker
	now         func() time.Time
	loadQueue   func(context.Context) ([]queueMessage, error)
	probeSMTP   func(context.Context) error
	spoolUsage  func() (uint64, uint64, error)
	certificate func() (*tls.Certificate, error)
}

func newRelayMonitor(logPath, smtpAddress string, certificate func() (*tls.Certificate, error)) *relayMonitor {
	return &relayMonitor{
		activity:    newActivityTracker(logPath),
		now:         time.Now,
		loadQueue:   loadQueue,
		probeSMTP:   func(ctx context.Context) error { return probeSMTP(ctx, smtpAddress) },
		spoolUsage:  func() (uint64, uint64, error) { return filesystemUsage(spoolPath) },
		certificate: certificate,
	}
}

// snapshot deliberately outlives an individual scrape's cancellation: an
// aborted request must not leave a cached false alarm for the next one.
func (m *relayMonitor) snapshot(parent context.Context) relaySnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if !m.latest.CollectedAt.IsZero() && now.Sub(m.latest.CollectedAt) < metricsCacheLifetime {
		return m.latest
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), commandTimeout)
	defer cancel()

	result := relaySnapshot{CollectedAt: now, Windows: make(map[string]activityCounts)}
	result.SMTPError = m.probeSMTP(ctx)
	messages, err := m.loadQueue(ctx)
	if err != nil {
		result.QueueError = err
	} else {
		result.Queue = measureQueue(now, messages)
	}
	result.ActivityError = m.activity.update(now)
	for _, window := range activityWindows {
		result.Windows[window.Label] = m.activity.window(now, window.Duration)
	}
	result.LastDelivery = m.activity.lastDelivery
	result.DeliveryDelayP95 = m.activity.delayP95()
	result.SpoolTotal, result.SpoolAvailable, result.SpoolError = m.spoolUsage()
	if certificate, certificateErr := m.certificate(); certificateErr != nil {
		result.CertificateError = certificateErr
	} else {
		result.CertificateExpiry, result.CertificateError = certificateExpiry(certificate)
	}
	m.latest = result
	return result
}

// measureQueue excludes held messages from delivery pressure because an
// administrator parked them deliberately.
func measureQueue(now time.Time, messages []queueMessage) queueMeasurement {
	result := queueMeasurement{ByName: make(map[string]int)}
	for _, name := range postfixQueueNames {
		result.ByName[name] = 0
	}
	for _, message := range messages {
		name := strings.ToLower(message.QueueName)
		if name == "held" {
			name = "hold"
		}
		result.ByName[name]++
		result.Bytes += message.MessageSize
		if name == "hold" {
			continue
		}
		result.Waiting++
		if message.ArrivalTime > 0 {
			if age := now.Sub(time.Unix(message.ArrivalTime, 0)); age > result.OldestAge {
				result.OldestAge = age
			}
		}
	}
	return result
}

func probeSMTP(ctx context.Context, address string) error {
	ctx, cancel := context.WithTimeout(ctx, smtpProbeTimeout)
	defer cancel()
	connection, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return fmt.Errorf("connect to Postfix: %w", err)
	}
	defer connection.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = connection.SetDeadline(deadline)
	}
	reader := bufio.NewReader(io.LimitReader(connection, 16<<10))
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return fmt.Errorf("read Postfix greeting: %w", err)
		}
		if !strings.HasPrefix(line, "220") {
			return errors.New("Postfix did not return a ready greeting")
		}
		if !strings.HasPrefix(line, "220-") {
			break
		}
	}
	// A clean QUIT keeps the probe out of Postfix's lost-connection warnings.
	if _, err := io.WriteString(connection, "QUIT\r\n"); err == nil {
		_, _ = reader.ReadString('\n')
	}
	return nil
}

func filesystemUsage(path string) (uint64, uint64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, 0, fmt.Errorf("read queue volume usage: %w", err)
	}
	blockSize := uint64(stat.Bsize)
	return uint64(stat.Blocks) * blockSize, uint64(stat.Bavail) * blockSize, nil
}

func certificateExpiry(certificate *tls.Certificate) (time.Time, error) {
	if certificate == nil || len(certificate.Certificate) == 0 {
		return time.Time{}, errors.New("no HTTPS certificate is loaded")
	}
	parsed, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return time.Time{}, fmt.Errorf("parse HTTPS certificate: %w", err)
	}
	return parsed.NotAfter, nil
}

type metricWriter struct {
	strings.Builder
}

func (w *metricWriter) family(name, help string) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
}

func (w *metricWriter) sample(name string, value float64, labels ...string) {
	w.WriteString(name)
	for index := 0; index+1 < len(labels); index += 2 {
		separator := ","
		if index == 0 {
			separator = "{"
		}
		fmt.Fprintf(w, `%s%s="%s"`, separator, labels[index], metricLabelEscaper.Replace(labels[index+1]))
	}
	if len(labels) > 1 {
		w.WriteString("}")
	}
	w.WriteString(" " + strconv.FormatFloat(value, 'f', -1, 64) + "\n")
}

// formatMetrics never emits addresses, domains, queue IDs, or log text. A
// failed collector omits its own values instead of reporting misleading zeros.
func formatMetrics(snapshot relaySnapshot) string {
	w := &metricWriter{}
	success := func(err error) float64 {
		if err != nil {
			return 0
		}
		return 1
	}
	w.family("smtp_relay_build_info", "Release running in the admin sidecar.")
	w.sample("smtp_relay_build_info", 1, "version", version)
	w.family("smtp_relay_smtp_up", "Whether Postfix answers with a ready SMTP greeting.")
	w.sample("smtp_relay_smtp_up", success(snapshot.SMTPError))
	w.family("smtp_relay_collector_success", "Whether each metric collector succeeded.")
	for _, collector := range []struct {
		name string
		err  error
	}{{"activity", snapshot.ActivityError}, {"certificate", snapshot.CertificateError}, {"queue", snapshot.QueueError}, {"spool", snapshot.SpoolError}} {
		w.sample("smtp_relay_collector_success", success(collector.err), "collector", collector.name)
	}

	if snapshot.QueueError == nil {
		w.family("smtp_relay_queue_messages", "Messages in each Postfix queue.")
		names := make([]string, 0, len(snapshot.Queue.ByName))
		for name := range snapshot.Queue.ByName {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			w.sample("smtp_relay_queue_messages", float64(snapshot.Queue.ByName[name]), "queue", name)
		}
		w.family("smtp_relay_queue_waiting_messages", "Messages awaiting delivery, excluding held messages.")
		w.sample("smtp_relay_queue_waiting_messages", float64(snapshot.Queue.Waiting))
		w.family("smtp_relay_queue_size_bytes", "Total size of all queued messages.")
		w.sample("smtp_relay_queue_size_bytes", float64(snapshot.Queue.Bytes))
		w.family("smtp_relay_queue_oldest_message_age_seconds", "Age of the oldest message awaiting delivery, excluding held messages.")
		w.sample("smtp_relay_queue_oldest_message_age_seconds", float64(int64(snapshot.Queue.OldestAge.Seconds())))
	}

	if snapshot.ActivityError == nil {
		w.family("smtp_relay_messages", "Relay outcomes in a trailing window.")
		for _, window := range activityWindows {
			counts := snapshot.Windows[window.Label]
			for _, outcome := range []struct {
				name  string
				value int
			}{{"accepted", counts.Accepted}, {"bounced", counts.Bounced}, {"deferred", counts.Deferred}, {"delivered", counts.Delivered}, {"rejected", counts.Rejected}} {
				w.sample("smtp_relay_messages", float64(outcome.value), "outcome", outcome.name, "window", window.Label)
			}
		}
		w.family("smtp_relay_issues", "Classified issue events in the trailing hour.")
		for _, category := range issueCategories {
			w.sample("smtp_relay_issues", float64(snapshot.Windows["1h"].Issues[category]), "category", category)
		}
		w.family("smtp_relay_delivery_delay_p95_seconds", "95th percentile upstream handoff delay in the trailing hour, or zero without deliveries.")
		w.sample("smtp_relay_delivery_delay_p95_seconds", snapshot.DeliveryDelayP95.Seconds())
		w.family("smtp_relay_last_delivery_timestamp_seconds", "Time of the latest successful upstream handoff, or zero when none was observed.")
		lastDelivery := float64(0)
		if !snapshot.LastDelivery.IsZero() {
			lastDelivery = float64(snapshot.LastDelivery.Unix())
		}
		w.sample("smtp_relay_last_delivery_timestamp_seconds", lastDelivery)
	}

	if snapshot.SpoolError == nil {
		w.family("smtp_relay_spool_size_bytes", "Size of the filesystem holding the Postfix queue.")
		w.sample("smtp_relay_spool_size_bytes", float64(snapshot.SpoolTotal))
		w.family("smtp_relay_spool_available_bytes", "Space available on the filesystem holding the Postfix queue.")
		w.sample("smtp_relay_spool_available_bytes", float64(snapshot.SpoolAvailable))
	}
	if snapshot.CertificateError == nil {
		w.family("smtp_relay_certificate_expiry_timestamp_seconds", "Expiration time of the HTTPS certificate being served.")
		w.sample("smtp_relay_certificate_expiry_timestamp_seconds", float64(snapshot.CertificateExpiry.Unix()))
	}
	return w.String()
}

func metricsHandler(monitor *relayMonitor) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+metricsPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = io.WriteString(w, formatMetrics(monitor.snapshot(r.Context())))
	})
	return mux
}

type relayHealthView struct {
	State  string
	Class  string
	Icon   string
	Detail string
	Checks []relayCheckView
}

type relayCheckView struct {
	Name   string
	Class  string
	State  string
	Value  string
	Detail string
}

// buildRelayHealth applies the same conditions and default thresholds as the
// Zabbix template.
func buildRelayHealth(snapshot relaySnapshot) relayHealthView {
	const ok, warning, critical = "status-ready", "status-warning", "status-error"
	checks := make([]relayCheckView, 0, 6)
	add := func(name, class, value, detail string) {
		state := map[string]string{ok: "OK", warning: "Warning", critical: "Critical"}[class]
		checks = append(checks, relayCheckView{Name: name, Class: class, State: state, Value: value, Detail: detail})
	}

	if snapshot.SMTPError != nil {
		add("SMTP service", critical, "Not responding", "Postfix is not accepting SMTP connections.")
	} else {
		add("SMTP service", ok, "Responding", "Postfix answers with a ready greeting.")
	}

	if snapshot.QueueError != nil {
		add("Queue depth", warning, "Unavailable", "The Postfix queue could not be read.")
	} else {
		queue := snapshot.Queue
		class, detail := ok, fmt.Sprintf("Alerts above %d (warning) or %d (critical) waiting messages.", queueWaitingWarning, queueWaitingCritical)
		if queue.Waiting > queueWaitingCritical {
			class = critical
		} else if queue.Waiting > queueWaitingWarning {
			class = warning
		}
		add("Queue depth", class, fmt.Sprintf("%d waiting", queue.Waiting), detail)

		class, value := ok, "None waiting"
		if queue.Waiting > 0 {
			value = formatCompactDuration(queue.OldestAge)
		}
		if queue.OldestAge > queueAgeCritical {
			class = critical
		} else if queue.OldestAge > queueAgeWarning {
			class = warning
		}
		add("Oldest waiting message", class, value, "Alerts after 15 minutes (warning) or 1 hour (critical). Held messages are excluded.")
	}

	switch {
	case snapshot.ActivityError != nil:
		add("Delivery progress", warning, "Unavailable", "The Postfix delivery log could not be read.")
	case snapshot.QueueError == nil && deliveryStalled(snapshot):
		add("Delivery progress", critical, "Stalled", "Messages are waiting and nothing has been handed to SES for 15 minutes.")
	default:
		value := "No recent deliveries"
		if !snapshot.LastDelivery.IsZero() {
			value = "Last " + formatCompactDuration(snapshot.CollectedAt.Sub(snapshot.LastDelivery)) + " ago"
		}
		add("Delivery progress", ok, value, "Alerts when mail waits 15 minutes without any successful handoff to SES.")
	}

	if snapshot.SpoolError != nil || snapshot.SpoolTotal == 0 {
		add("Queue volume", warning, "Unavailable", "Queue volume usage could not be read.")
	} else {
		free := float64(snapshot.SpoolAvailable) / float64(snapshot.SpoolTotal) * 100
		class := ok
		if free < 5 {
			class = critical
		} else if free < 15 {
			class = warning
		}
		add("Queue volume", class, fmt.Sprintf("%.0f%% free", free), fmt.Sprintf("%s available of %s.", formatBytes(int64(snapshot.SpoolAvailable)), formatBytes(int64(snapshot.SpoolTotal))))
	}

	if snapshot.CertificateError != nil {
		add("HTTPS certificate", warning, "Unavailable", "The served certificate could not be read.")
	} else {
		remaining := snapshot.CertificateExpiry.Sub(snapshot.CollectedAt)
		class, value := ok, fmt.Sprintf("%d days left", int(remaining.Hours()/24))
		if remaining <= 0 {
			class, value = critical, "Expired"
		} else if remaining < 14*24*time.Hour {
			class = warning
		}
		add("HTTPS certificate", class, value, "Expires "+formatDashboardTime(snapshot.CertificateExpiry)+".")
	}

	view := relayHealthView{State: "Operational", Class: ok, Icon: "check", Detail: "Postfix is accepting mail and nothing is waiting for delivery.", Checks: checks}
	if snapshot.Queue.Waiting == 1 {
		view.Detail = "Postfix is accepting mail. 1 message is waiting, within normal limits."
	} else if snapshot.Queue.Waiting > 1 {
		view.Detail = fmt.Sprintf("Postfix is accepting mail. %d messages are waiting, within normal limits.", snapshot.Queue.Waiting)
	}
	for _, severity := range []string{critical, warning} {
		var problems []string
		for _, check := range checks {
			if check.Class == severity {
				problems = append(problems, check.Name+": "+strings.ToLower(check.Value))
			}
		}
		if len(problems) > 0 {
			view.Class, view.Icon, view.State = severity, "alert", "Needs attention"
			if severity == critical {
				view.State = "Service problem"
			}
			view.Detail = strings.Join(problems, " · ")
			break
		}
	}
	return view
}

func deliveryStalled(snapshot relaySnapshot) bool {
	return snapshot.Queue.Waiting > 0 &&
		snapshot.Queue.OldestAge > stalledAfter &&
		snapshot.CollectedAt.Sub(snapshot.LastDelivery) > stalledAfter
}

func (a *app) monitoringGet(w http.ResponseWriter, r *http.Request) {
	session, _ := a.sessions.fromRequest(r)
	snapshot := a.monitor.snapshot(r.Context())
	a.render(w, "monitoring", pageData{
		Title:         "Monitoring",
		CSRF:          session.CSRF,
		Authenticated: true,
		Health:        buildRelayHealth(snapshot),
		MetricsURL:    a.metricsURL,
		Metrics:       formatMetrics(snapshot),
		UpdatedAt:     formatDashboardTime(snapshot.CollectedAt),
	}, http.StatusOK)
}

func (a *app) zabbixTemplate(w http.ResponseWriter, r *http.Request) {
	filename, ok := zabbixTemplates[r.PathValue("version")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	content, err := zabbixFiles.ReadFile("zabbix/" + filename)
	if err != nil {
		http.Error(w, "Zabbix template is unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	_, _ = w.Write(content)
}
