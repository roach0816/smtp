package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"sync"
	"time"
)

const (
	// sesHistoryConfigMap keeps one small record per completed month. Mail logs
	// are retained for about 70 days, so this is what lets the dashboard show a
	// full year of estimated SES cost.
	sesHistoryConfigMap = "smtp-relay-ses-history"
	sesHistoryKey       = "months.json"
	sesHistoryMonths    = 12
	sesHistoryRetention = 24
	monthKeyLayout      = "2006-01"
)

// chartData is rendered into the page as JSON and drawn by app.js at the
// chart's real width, so text and bars stay crisp on any screen.
type chartData struct {
	Format string        `json:"format"`
	Series []chartSeries `json:"series"`
	Points []chartPoint  `json:"points"`
	Empty  bool          `json:"empty"`
}

type chartSeries struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

type chartPoint struct {
	Axis    string    `json:"axis"`
	Title   string    `json:"title"`
	Values  []float64 `json:"values"`
	Display []string  `json:"display"`
	Details []string  `json:"details,omitempty"`
	Note    string    `json:"note,omitempty"`
	Partial bool      `json:"partial,omitempty"`
	Missing bool      `json:"missing,omitempty"`
}

type activityTableRow struct {
	Hour      string
	Delivered int
	Issues    int
}

func buildActivityChart(activity []mailActivityBucket, now time.Time) chartData {
	chart := chartData{
		Format: "count",
		Series: []chartSeries{{Key: "delivered", Label: "Delivered"}, {Key: "issues", Label: "Issues"}},
		Empty:  true,
	}
	windowStart := now.Add(-24 * time.Hour)
	for index, bucket := range activity {
		start := bucket.Start.In(now.Location())
		end := start.Add(time.Hour)
		title := fmt.Sprintf("%s – %s", start.Format("Jan 2, 3 PM"), end.Format("3 PM"))
		note := ""
		if index == 0 && start.Before(windowStart) {
			title = fmt.Sprintf("%s – %s", windowStart.In(now.Location()).Format("Jan 2, 3:04 PM"), end.Format("3 PM"))
			note = "Start of the 24-hour window"
		}
		if index == len(activity)-1 && end.After(now) {
			title = fmt.Sprintf("%s – now", start.Format("Jan 2, 3 PM"))
			note = "Current hour, still counting"
		}
		if bucket.Delivered > 0 || bucket.Issues > 0 {
			chart.Empty = false
		}
		chart.Points = append(chart.Points, chartPoint{
			Axis:    start.Format("3 PM"),
			Title:   title,
			Values:  []float64{float64(bucket.Delivered), float64(bucket.Issues)},
			Display: []string{formatCount(bucket.Delivered), formatCount(bucket.Issues)},
			Note:    note,
			Partial: index == len(activity)-1 && end.After(now),
		})
	}
	return chart
}

func buildActivityTable(activity []mailActivityBucket, now time.Time) []activityTableRow {
	rows := make([]activityTableRow, 0, len(activity))
	for index := len(activity) - 1; index >= 0; index-- {
		bucket := activity[index]
		rows = append(rows, activityTableRow{Hour: bucket.Start.In(now.Location()).Format("Jan 2, 3 PM"), Delivered: bucket.Delivered, Issues: bucket.Issues})
	}
	return rows
}

func formatCount(value int) string {
	text := fmt.Sprintf("%d", value)
	if value < 0 {
		return text
	}
	for index := len(text) - 3; index > 0; index -= 3 {
		text = text[:index] + "," + text[index:]
	}
	return text
}

// sesMonthRecord is one month of observed SES handoffs. Complete is true when
// the retained logs covered the whole month; otherwise From names the first
// day that was observed.
type sesMonthRecord struct {
	Messages   int    `json:"messages"`
	Recipients int    `json:"recipients"`
	Complete   bool   `json:"complete"`
	From       string `json:"from,omitempty"`
}

type monthUsage struct {
	Messages   int
	Recipients int
}

// mergeSESHistory folds the months visible in the retained logs into the
// stored history and reports whether anything changed. A month seen in full
// replaces what was stored. A partly seen month only ever grows, because log
// rotation removes its earliest days and would otherwise shrink the total.
func mergeSESHistory(stored map[string]sesMonthRecord, now time.Time, observed map[string]monthUsage, logsFrom time.Time) bool {
	if logsFrom.IsZero() {
		return false
	}
	changed := false
	currentMonth := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
	for offset := sesHistoryMonths; offset >= 1; offset-- {
		monthStart := currentMonth.AddDate(0, -offset, 0)
		monthEnd := monthStart.AddDate(0, 1, 0)
		if !logsFrom.Before(monthEnd) {
			continue
		}
		key := monthStart.Format(monthKeyLayout)
		usage := observed[key]
		record := sesMonthRecord{Messages: usage.Messages, Recipients: usage.Recipients, Complete: !logsFrom.After(monthStart)}
		if !record.Complete {
			record.From = logsFrom.In(now.Location()).Format("2006-01-02")
		}
		existing, ok := stored[key]
		switch {
		case !ok:
		case record.Complete && existing != record:
		case !record.Complete && !existing.Complete && record.Recipients > existing.Recipients:
		default:
			continue
		}
		stored[key] = record
		changed = true
	}
	oldest := currentMonth.AddDate(0, -sesHistoryRetention, 0).Format(monthKeyLayout)
	for key := range stored {
		if key < oldest {
			delete(stored, key)
			changed = true
		}
	}
	return changed
}

type sesHistory struct {
	mu     sync.Mutex
	kube   *kubeClient
	name   string
	loaded bool
	dirty  bool
	months map[string]sesMonthRecord
}

func newSESHistory(kube *kubeClient, name string) *sesHistory {
	return &sesHistory{kube: kube, name: name, months: make(map[string]sesMonthRecord)}
}

// record merges the latest log statistics and saves the ConfigMap when a
// completed month changed. It returns the history to display even when the
// Kubernetes API is unavailable, together with that error.
func (h *sesHistory) record(ctx context.Context, now time.Time, statistics mailStatistics) (map[string]sesMonthRecord, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.loaded {
		months, err := h.kube.getSESHistory(ctx, h.name)
		if err != nil {
			// Never save before the stored history has been read, or a
			// temporary API failure would overwrite older months.
			preview := make(map[string]sesMonthRecord)
			mergeSESHistory(preview, now, statistics.MonthlyUsage, statistics.LogsFrom)
			return preview, fmt.Errorf("read SES cost history: %w", err)
		}
		h.months = months
		h.loaded = true
	}
	if mergeSESHistory(h.months, now, statistics.MonthlyUsage, statistics.LogsFrom) {
		h.dirty = true
	}
	var saveErr error
	if h.dirty {
		if saveErr = h.kube.putSESHistory(ctx, h.name, h.months); saveErr == nil {
			h.dirty = false
		} else {
			saveErr = fmt.Errorf("save SES cost history: %w", saveErr)
		}
	}
	snapshot := make(map[string]sesMonthRecord, len(h.months))
	for key, record := range h.months {
		snapshot[key] = record
	}
	return snapshot, saveErr
}

// recordSESHistoryPeriodically saves completed months even when nobody opens
// the dashboard, so no month ages out of the logs unrecorded.
func (a *app) recordSESHistoryPeriodically(logger *log.Logger) {
	timer := time.NewTimer(time.Minute)
	for range timer.C {
		now := time.Now()
		statistics, err := collectMailStatistics(now, discoverMailLogs(mailLogPath)...)
		if err != nil {
			logger.Printf("record SES cost history: %v", err)
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			if _, err := a.sesHistory.record(ctx, now, statistics); err != nil {
				logger.Printf("record SES cost history: %v", err)
			}
			cancel()
		}
		timer.Reset(6 * time.Hour)
	}
}

type sesHistoryRow struct {
	Month      string
	Messages   string
	Recipients string
	Cost       string
	Note       string
}

type sesHistoryView struct {
	Chart        chartData
	Rows         []sesHistoryRow
	Total        string
	TotalLabel   string
	TrackedSince string
	Error        string
}

func buildSESHistoryView(now time.Time, months map[string]sesMonthRecord, statistics mailStatistics) sesHistoryView {
	view := sesHistoryView{Chart: chartData{Format: "usd", Series: []chartSeries{{Key: "cost", Label: "Estimated cost"}}, Empty: true}}
	currentMonth := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
	totalRecipients, tracked := 0, 0
	keys := make([]string, 0, len(months))
	for key := range months {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		if first, err := time.ParseInLocation(monthKeyLayout, keys[0], now.Location()); err == nil {
			view.TrackedSince = first.Format("January 2006")
			if record := months[keys[0]]; record.From != "" {
				if from, err := time.ParseInLocation("2006-01-02", record.From, now.Location()); err == nil {
					view.TrackedSince = from.Format("January 2, 2006")
				}
			}
		}
	}
	for offset := sesHistoryMonths - 1; offset >= 0; offset-- {
		monthStart := currentMonth.AddDate(0, -offset, 0)
		key := monthStart.Format(monthKeyLayout)
		point := chartPoint{Axis: monthStart.Format("Jan"), Title: monthStart.Format("January 2006")}
		row := sesHistoryRow{Month: monthStart.Format("January 2006")}
		record, ok := months[key]
		if offset == 0 {
			record = sesMonthRecord{Messages: statistics.DeliveredMonth, Recipients: statistics.SESRecipientsMonth, Complete: true}
			ok = !statistics.LogsFrom.IsZero() || statistics.SESRecipientsMonth > 0
			point.Partial = true
			point.Note = "Month to date"
			if statistics.LogsFrom.After(monthStart) {
				point.Note = "Month to date, from " + statistics.LogsFrom.In(now.Location()).Format("Jan 2")
			}
		} else if ok && !record.Complete {
			point.Partial = true
			point.Note = "Partial month"
			if from, err := time.ParseInLocation("2006-01-02", record.From, now.Location()); err == nil {
				point.Note = "Partial month, from " + from.Format("Jan 2")
			}
		}
		if !ok {
			point.Missing = true
			point.Values = []float64{0}
			point.Display = []string{"No data"}
			point.Note = "Not tracked yet"
			row.Messages, row.Recipients, row.Cost, row.Note = "—", "—", "—", "Not tracked yet"
		} else {
			cost := float64(record.Recipients) * sesUSEast1OutboundUSDPerThousand / 1000
			point.Values = []float64{cost}
			point.Display = []string{formatEstimatedSESCost(record.Recipients)}
			point.Details = []string{formatCount(record.Messages) + " messages", formatCount(record.Recipients) + " billed recipients"}
			row.Messages, row.Recipients, row.Cost, row.Note = formatCount(record.Messages), formatCount(record.Recipients), formatEstimatedSESCost(record.Recipients), point.Note
			totalRecipients += record.Recipients
			tracked++
			if record.Recipients > 0 {
				view.Chart.Empty = false
			}
		}
		view.Chart.Points = append(view.Chart.Points, point)
		view.Rows = append(view.Rows, row)
	}
	// Most recent first reads naturally in the table.
	for left, right := 0, len(view.Rows)-1; left < right; left, right = left+1, right-1 {
		view.Rows[left], view.Rows[right] = view.Rows[right], view.Rows[left]
	}
	view.Total = formatEstimatedSESCost(totalRecipients)
	view.TotalLabel = fmt.Sprintf("%s billed recipients", formatCount(totalRecipients))
	if tracked < sesHistoryMonths {
		view.TotalLabel = fmt.Sprintf("%s billed recipients across %d tracked months", formatCount(totalRecipients), tracked)
	}
	return view
}

type configMapResource struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   resourceMetadata  `json:"metadata"`
	Data       map[string]string `json:"data,omitempty"`
}

func (k *kubeClient) configMapURL(name string) string {
	return fmt.Sprintf("%s/api/v1/namespaces/%s/configmaps/%s", k.baseURL, k.namespace, name)
}

func (k *kubeClient) getConfigMap(ctx context.Context, name string) (configMapResource, error) {
	var resource configMapResource
	status, err := k.request(ctx, http.MethodGet, k.configMapURL(name), nil, &resource)
	if status == http.StatusNotFound {
		return configMapResource{}, errNotFound
	}
	return resource, err
}

func (k *kubeClient) getSESHistory(ctx context.Context, name string) (map[string]sesMonthRecord, error) {
	months := make(map[string]sesMonthRecord)
	resource, err := k.getConfigMap(ctx, name)
	if errors.Is(err, errNotFound) {
		return months, nil
	}
	if err != nil {
		return nil, err
	}
	if encoded := resource.Data[sesHistoryKey]; encoded != "" {
		if err := json.Unmarshal([]byte(encoded), &months); err != nil {
			return nil, fmt.Errorf("decode %s: %w", name, err)
		}
	}
	return months, nil
}

func (k *kubeClient) putSESHistory(ctx context.Context, name string, months map[string]sesMonthRecord) error {
	encoded, err := json.Marshal(months)
	if err != nil {
		return err
	}
	existing, err := k.getConfigMap(ctx, name)
	resource := configMapResource{
		APIVersion: "v1",
		Kind:       "ConfigMap",
		Metadata: resourceMetadata{
			Name:            name,
			Namespace:       k.namespace,
			ResourceVersion: existing.Metadata.ResourceVersion,
			Labels:          map[string]string{"app.kubernetes.io/managed-by": "smtp-admin"},
		},
		Data: map[string]string{sesHistoryKey: string(encoded)},
	}
	if errors.Is(err, errNotFound) {
		_, err = k.request(ctx, http.MethodPost, fmt.Sprintf("%s/api/v1/namespaces/%s/configmaps", k.baseURL, k.namespace), resource, nil)
		return err
	}
	if err != nil {
		return err
	}
	_, err = k.request(ctx, http.MethodPut, k.configMapURL(name), resource, nil)
	return err
}
