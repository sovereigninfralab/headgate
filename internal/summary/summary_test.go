// SPDX-License-Identifier: Apache-2.0

package summary

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const sample = `192.0.2.10 - - [20/Nov/2026:14:03:05 +0000] "GET /login?next=/a HTTP/1.1" 200 100 "-" "Mozilla/5.0"
192.0.2.10 - - [20/Nov/2026:14:03:30 +0000] "POST /login HTTP/1.1" 302 0 "-" "Mozilla/5.0"
192.0.2.11 - - [20/Nov/2026:14:03:59 +0000] "GET /login?next=/b HTTP/1.1" 200 100 "-" "Mozilla/5.0"
198.51.100.7 - - [20/Nov/2026:14:05:00 +0000] "GET / HTTP/1.1" 404 50 "-" "-"

not a log line
2001:db8:1:2::5 - - [20/Nov/2026:09:06:10 -0500] "\x16\x03\x01" 400 0 "-" "-"
`

func summarize(t *testing.T, opts Options) Report {
	t.Helper()
	s := New(opts)
	s.AddInput("sample.log")
	for i, line := range strings.Split(sample, "\n") {
		s.AddLine("sample.log", i+1, line)
	}
	return s.Report()
}

func TestReport(t *testing.T) {
	r := summarize(t, Options{Top: 2})

	if r.Lines != 6 || r.Requests != 5 || r.UnparsedLines != 1 {
		t.Fatalf("lines/requests/unparsed = %d/%d/%d, want 6/5/1", r.Lines, r.Requests, r.UnparsedLines)
	}
	if len(r.UnparsedExamples) != 1 || r.UnparsedExamples[0].Line != 6 || r.UnparsedExamples[0].Reason != "bad_timestamp" {
		t.Errorf("UnparsedExamples = %+v, want line 6, bad_timestamp", r.UnparsedExamples)
	}
	if len(r.UnparsedReasons) != 1 || r.UnparsedReasons["bad_timestamp"] != 1 {
		t.Errorf("UnparsedReasons = %v, want bad_timestamp 1", r.UnparsedReasons)
	}
	if r.BytesSent != 250 || r.Malformed != 1 {
		t.Errorf("BytesSent, Malformed = %d, %d; want 250, 1", r.BytesSent, r.Malformed)
	}
	wantFirst := time.Date(2026, 11, 20, 14, 3, 5, 0, time.UTC)
	wantLast := time.Date(2026, 11, 20, 14, 6, 10, 0, time.UTC) // -0500 converted to UTC
	if !r.FirstRequest.Equal(wantFirst) || !r.LastRequest.Equal(wantLast) {
		t.Errorf("range = %v .. %v, want %v .. %v", r.FirstRequest, r.LastRequest, wantFirst, wantLast)
	}
	if r.PeakMinute == nil || r.PeakMinute.Requests != 3 || !r.PeakMinute.Start.Equal(time.Date(2026, 11, 20, 14, 3, 0, 0, time.UTC)) {
		t.Errorf("PeakMinute = %+v, want 3 requests at 14:03", r.PeakMinute)
	}
	if r.AveragePerMinute != 1.25 { // 5 requests over 14:03..14:06, 4 minutes
		t.Errorf("AveragePerMinute = %v, want 1.25", r.AveragePerMinute)
	}
	if got := r.StatusClasses; got["2xx"] != 2 || got["3xx"] != 1 || got["4xx"] != 2 || len(got) != 3 {
		t.Errorf("StatusClasses = %v", got)
	}

	// Query strings are dropped, so both /login?next=... requests count as /login.
	if len(r.TopPaths) != 2 || r.TopPaths[0] != (Item{"/login", 3, 0.6}) || r.TopPaths[1] != (Item{"/", 1, 0.2}) {
		t.Errorf("TopPaths = %+v", r.TopPaths)
	}
	// Top is limited to 2; the tie between the last clients is broken by value.
	if len(r.TopClients) != 2 || r.TopClients[0].Value != "192.0.2.10" || r.TopClients[1].Value != "192.0.2.11" {
		t.Errorf("TopClients = %+v", r.TopClients)
	}
	if r.TopUserAgents[0] != (Item{"Mozilla/5.0", 3, 0.6}) || r.TopUserAgents[1] != (Item{NoUserAgent, 2, 0.4}) {
		t.Errorf("TopUserAgents = %+v", r.TopUserAgents)
	}
	if len(r.TopMethods) != 2 || r.TopMethods[0] != (Item{"GET", 3, 0.6}) {
		t.Errorf("TopMethods = %+v (malformed requests have no method)", r.TopMethods)
	}
}

func TestAnonymize(t *testing.T) {
	r := summarize(t, Options{Top: 10, Anonymize: true})
	got := map[string]int{}
	for _, it := range r.TopClients {
		got[it.Value] = it.Requests
	}
	want := map[string]int{"192.0.2.0/24": 3, "198.51.100.0/24": 1, "2001:db8:1::/48": 1}
	if len(got) != len(want) {
		t.Fatalf("TopClients = %v, want %v", got, want)
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("TopClients[%s] = %d, want %d", k, got[k], n)
		}
	}
	if !r.Anonymized {
		t.Error("Anonymized = false")
	}
}

func TestEmpty(t *testing.T) {
	r := New(Options{}).Report()
	if r.Requests != 0 || r.PeakMinute != nil || r.FirstRequest != nil || r.TopClients == nil {
		t.Errorf("empty report = %+v", r)
	}
	var buf bytes.Buffer
	if err := WriteText(&buf, r); err != nil || !strings.Contains(buf.String(), "No requests found") {
		t.Errorf("WriteText(empty) = %q, %v", buf.String(), err)
	}
	buf.Reset()
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back["schema"] != Schema || back["top_clients"] == nil {
		t.Errorf("JSON(empty) = %s", buf.String())
	}
}

func TestFormatting(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567", -1500: "-1,500"} {
		if got := count(n); got != want {
			t.Errorf("count(%d) = %q, want %q", n, got, want)
		}
	}
	for b, want := range map[int64]string{0: "0 B", 999: "999 B", 1000: "1.0 kB", 1500000: "1.5 MB", 2_000_000_000: "2.0 GB"} {
		if got := size(b); got != want {
			t.Errorf("size(%d) = %q, want %q", b, got, want)
		}
	}
}
