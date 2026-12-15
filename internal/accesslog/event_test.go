// SPDX-License-Identifier: Apache-2.0

package accesslog

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sovereigninfralab/headgate/internal/event"
)

func TestCombinedFlag(t *testing.T) {
	for line, want := range map[string]bool{
		`192.0.2.10 - - [20/Nov/2026:14:03:05 +0000] "GET / HTTP/1.1" 200 1 "-" "curl/8.5.0"`: true,
		`192.0.2.10 - - [20/Nov/2026:14:03:05 +0000] "GET / HTTP/1.1" 200 1 "-"`:              true,
		`192.0.2.10 - - [20/Nov/2026:14:03:05 +0000] "GET / HTTP/1.1" 200 1`:                  false,
	} {
		if e, err := Parse(line); err != nil || e.Combined != want {
			t.Errorf("Parse(%q).Combined = %v (%v), want %v", line, e.Combined, err, want)
		}
	}
}

func TestEntryEvent(t *testing.T) {
	e, err := Parse(`::ffff:192.0.2.10 - - [20/Nov/2026:09:03:05 -0500] "GET /a/b?x=1&y=2#frag HTTP/1.1" 200 512 "https://www.example.com/" "curl/8.5.0"`)
	if err != nil {
		t.Fatal(err)
	}
	ev := e.Event(7)
	want := event.Event{
		Time:         time.Date(2026, 11, 20, 14, 3, 5, 0, time.UTC),
		ClientIP:     netip.MustParseAddr("192.0.2.10"),
		ClientKey:    "192.0.2.10",
		ClientPrefix: netip.MustParsePrefix("192.0.2.0/24"),
		Method:       "GET",
		Path:         "/a/b",
		RawQuery:     "x=1&y=2",
		Protocol:     "HTTP/1.1",
		Status:       200,
		BytesSent:    512,
		UserAgent:    "curl/8.5.0",
		Referrer:     "https://www.example.com/",
		SourceFormat: event.FormatCombined,
		SourceLine:   7,
	}
	if ev.Time.Location() != time.UTC || !ev.Time.Equal(want.Time) {
		t.Errorf("Time = %v, want %v in UTC", ev.Time, want.Time)
	}
	ev.Time, want.Time = time.Time{}, time.Time{}
	if ev != want {
		t.Errorf("Event:\n got %+v\nwant %+v", ev, want)
	}

	// A host-name client and the Common Log Format.
	e, _ = Parse(`client.example.com - - [20/Nov/2026:14:03:05 +0000] "-" 408 -`)
	ev = e.Event(1)
	if ev.ClientIP.IsValid() || ev.ClientPrefix.IsValid() || ev.ClientKey != "client.example.com" || ev.SourceFormat != event.FormatCommon || ev.Path != "" {
		t.Errorf("host-name client event: %+v", ev)
	}
	if err := ev.Validate(); err != nil {
		t.Errorf("event is invalid: %v", err)
	}
}
