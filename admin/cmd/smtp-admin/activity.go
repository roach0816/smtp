package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	activityRetention   = 24 * time.Hour
	activityBucketWidth = time.Minute
	activityFingerprint = 256
	maxDelaySamples     = 5000
	maxTrackedMessages  = 50_000
)

// issueCategories is the closed set returned by classifyMailIssue. Every
// category is always exported, including zeros, so monitoring systems can
// discover them once and never lose the series.
var issueCategories = []string{
	"Untrusted SMTP client",
	"Rejected sender",
	"Upstream authentication failure",
	"DNS resolution failure",
	"TLS negotiation failure",
	"Upstream connection failure",
	"Upstream recipient rejected",
	"Delivery deferred",
	"Message bounced",
	"SMTP submission rejected",
	"Mail processing issue",
}

type activityCounts struct {
	Accepted  int
	Delivered int
	Bounced   int
	Rejected  int
	Deferred  int
	Issues    map[string]int
}

type delaySample struct {
	occurredAt time.Time
	seconds    float64
}

type messageKey struct {
	kind string
	id   string
}

// activityTracker follows the Postfix log incrementally. Only per-minute
// counters and recently seen queue IDs are retained, so memory stays bounded
// even when a client floods the relay with rejected submissions.
type activityTracker struct {
	path         string
	offset       int64
	fingerprint  []byte
	initialized  bool
	buckets      map[int64]*activityCounts
	seen         map[messageKey]time.Time
	delays       []delaySample
	lastDelivery time.Time
}

func newActivityTracker(path string) *activityTracker {
	return &activityTracker{
		path:    path,
		buckets: make(map[int64]*activityCounts),
		seen:    make(map[messageKey]time.Time),
	}
}

// update consumes log lines written since the previous call. logrotate uses
// copytruncate, so a rotation is recognized by a shorter file or a different
// beginning; the unread tail is then recovered from the uncompressed .1 copy.
func (t *activityTracker) update(now time.Time) error {
	defer t.prune(now)
	if !t.initialized {
		if _, err := t.consume(t.path+".1", 0, now); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		t.initialized = true
	}
	head, size, err := readLogHead(t.path)
	if errors.Is(err, os.ErrNotExist) {
		t.offset, t.fingerprint = 0, nil
		return nil
	}
	if err != nil {
		return fmt.Errorf("read mail log: %w", err)
	}
	if t.offset > 0 && (size < t.offset || !sameLogStart(t.fingerprint, head)) {
		if rotatedHead, _, rotatedErr := readLogHead(t.path + ".1"); rotatedErr == nil && sameLogStart(t.fingerprint, rotatedHead) {
			if _, err := t.consume(t.path+".1", t.offset, now); err != nil {
				return err
			}
		}
		t.offset = 0
	}
	offset, err := t.consume(t.path, t.offset, now)
	if err != nil {
		return err
	}
	t.offset, t.fingerprint = offset, head
	return nil
}

func readLogHead(path string) ([]byte, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, 0, err
	}
	head := make([]byte, activityFingerprint)
	count, err := io.ReadFull(file, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, 0, err
	}
	return head[:count], info.Size(), nil
}

// sameLogStart accepts a file that has only grown since it was fingerprinted.
func sameLogStart(previous, current []byte) bool {
	return len(previous) > 0 && bytes.HasPrefix(current, previous)
}

func (t *activityTracker) consume(path string, offset int64, now time.Time) (int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return offset, fmt.Errorf("read mail log: %w", err)
	}
	defer file.Close()
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return offset, fmt.Errorf("seek mail log: %w", err)
	}
	reader := bufio.NewReaderSize(file, 64*1024)
	var line []byte
	oversized := false
	var pending int64
	for {
		fragment, err := reader.ReadSlice('\n')
		pending += int64(len(fragment))
		if !oversized {
			line = append(line, fragment...)
			if len(line) > 1<<20 {
				oversized = true
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			// A partial final line stays unread until rsyslog completes it.
			return offset, nil
		}
		if err != nil {
			return offset, fmt.Errorf("scan mail log: %w", err)
		}
		if !oversized {
			t.record(strings.TrimRight(string(line), "\r\n"), now)
		}
		offset += pending
		pending, line, oversized = 0, line[:0], false
	}
}

func (t *activityTracker) record(line string, now time.Time) {
	// The substring checks keep frequent health-check and connection lines
	// away from the regular expressions.
	hasStatus := strings.Contains(line, "status=")
	hasSender := strings.Contains(line, "from=<")
	if !hasStatus && !hasSender {
		return
	}
	separator := strings.IndexByte(line, ' ')
	if separator < 1 {
		return
	}
	timestamp, err := time.Parse(time.RFC3339Nano, line[:separator])
	if err != nil || timestamp.Before(now.Add(-activityRetention)) || timestamp.After(now.Add(activityBucketWidth)) {
		return
	}
	message := line[separator+1:]
	if hasSender {
		if match := queueManagerLogPattern.FindStringSubmatch(message); len(match) == 3 {
			if match[2] != "" && t.firstSeen("accepted", match[1], timestamp) {
				t.bucket(timestamp).Accepted++
			}
			return
		}
		if rejectedLogPattern.MatchString(message) {
			counts := t.bucket(timestamp)
			counts.Rejected++
			counts.Issues[classifyMailIssue(message, "rejected")]++
			return
		}
	}
	if !hasStatus {
		return
	}
	match := deliveryLogPattern.FindStringSubmatch(message)
	if len(match) != 3 {
		return
	}
	counts := t.bucket(timestamp)
	switch strings.ToLower(match[2]) {
	case "sent":
		if t.firstSeen("delivered", match[1], timestamp) {
			counts.Delivered++
		}
		if timestamp.After(t.lastDelivery) {
			t.lastDelivery = timestamp
		}
		if delay := deliveryDelayPattern.FindStringSubmatch(message); len(delay) == 2 {
			if seconds, parseErr := strconv.ParseFloat(delay[1], 64); parseErr == nil {
				t.delays = append(t.delays, delaySample{occurredAt: timestamp, seconds: seconds})
			}
		}
	case "deferred":
		counts.Deferred++
		counts.Issues[classifyMailIssue(message, "deferred")]++
	case "bounced":
		if t.firstSeen("bounced", match[1], timestamp) {
			counts.Bounced++
		}
		counts.Issues[classifyMailIssue(message, "bounced")]++
	}
}

func (t *activityTracker) firstSeen(kind, id string, timestamp time.Time) bool {
	key := messageKey{kind: kind, id: strings.ToUpper(id)}
	_, exists := t.seen[key]
	if !exists && len(t.seen) >= maxTrackedMessages {
		// Counting a message twice is preferable to unbounded memory growth.
		t.seen = make(map[messageKey]time.Time)
	}
	t.seen[key] = timestamp
	return !exists
}

func (t *activityTracker) bucket(timestamp time.Time) *activityCounts {
	key := timestamp.Truncate(activityBucketWidth).Unix()
	counts := t.buckets[key]
	if counts == nil {
		counts = &activityCounts{Issues: make(map[string]int)}
		t.buckets[key] = counts
	}
	return counts
}

func (t *activityTracker) prune(now time.Time) {
	cutoff := now.Add(-activityRetention)
	for key := range t.buckets {
		if time.Unix(key, 0).Add(activityBucketWidth).Before(cutoff) {
			delete(t.buckets, key)
		}
	}
	for key, timestamp := range t.seen {
		if timestamp.Before(cutoff) {
			delete(t.seen, key)
		}
	}
	delayCutoff := now.Add(-time.Hour)
	kept := t.delays[:0]
	for _, sample := range t.delays {
		if !sample.occurredAt.Before(delayCutoff) {
			kept = append(kept, sample)
		}
	}
	if len(kept) > maxDelaySamples {
		kept = append(kept[:0], kept[len(kept)-maxDelaySamples:]...)
	}
	t.delays = kept
}

// window sums the per-minute buckets inside the trailing duration. Boundaries
// are therefore accurate to one minute.
func (t *activityTracker) window(now time.Time, duration time.Duration) activityCounts {
	total := activityCounts{Issues: make(map[string]int)}
	cutoff := now.Add(-duration)
	for key, counts := range t.buckets {
		if !time.Unix(key, 0).Add(activityBucketWidth).After(cutoff) {
			continue
		}
		total.Accepted += counts.Accepted
		total.Delivered += counts.Delivered
		total.Bounced += counts.Bounced
		total.Rejected += counts.Rejected
		total.Deferred += counts.Deferred
		for category, count := range counts.Issues {
			total.Issues[category] += count
		}
	}
	return total
}

func (t *activityTracker) delayP95() time.Duration {
	values := make([]float64, 0, len(t.delays))
	for _, sample := range t.delays {
		values = append(values, sample.seconds)
	}
	return percentile95Duration(values)
}
