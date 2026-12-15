// SPDX-License-Identifier: Apache-2.0

package event

import (
	"encoding/json"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite the example files in testdata/schema/")

// examples are written to testdata/schema/ and validated against
// docs/schema/event.v1alpha1.json in CI.
func examples() map[string]Event {
	d := 42 * time.Millisecond
	return map[string]Event{
		"event.combined.json": {
			Time:         time.Date(2026, 11, 20, 13, 47, 0, 250_000_000, time.UTC),
			ClientIP:     netip.MustParseAddr("192.0.2.66"),
			ClientKey:    "192.0.2.66",
			ClientPrefix: netip.MustParsePrefix("192.0.2.0/24"),
			Method:       "POST",
			Host:         "www.example.com",
			Path:         "/login",
			RawQuery:     "next=%2Faccount",
			Protocol:     "HTTP/1.1",
			Status:       401,
			BytesSent:    96,
			Duration:     &d,
			UserAgent:    "python-requests/2.32.3",
			Referrer:     "https://www.example.com/",
			SourceFormat: FormatCombined,
			SourceLine:   612,
		},
		"event.anonymized.json": {
			Time:            time.Date(2026, 11, 20, 14, 2, 9, 0, time.UTC),
			ClientKey:       "h1:7d1c2b6f0e9a4c3b8f5e2d1a0c9b8a7f",
			ClientPrefix:    netip.MustParsePrefix("2001:db8:11::/48"),
			Method:          "GET",
			Path:            "/portal/appointments",
			Protocol:        "HTTP/2.0",
			Status:          200,
			BytesSent:       6600,
			UserAgent:       "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
			NetworkOperator: 64500,
			Country:         "US",
			SourceFormat:    FormatCombined,
			SourceLine:      1,
		},
		// Anonymized with the prefix mode "hash". The tokens are examples.
		"event.hashed-prefix.json": {
			Time:            time.Date(2026, 12, 1, 8, 14, 3, 0, time.UTC),
			ClientKey:       "h1:86cfaec8635532e2d75eaf8c50d6f4f7",
			ClientPrefixKey: "h1:0f3a9c41d27b5e6880c1b2a3d4e5f607",
			Method:          "POST",
			Path:            "/login",
			Protocol:        "HTTP/1.1",
			Status:          401,
			BytesSent:       1024,
			UserAgent:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
			Referrer:        "https://bank.example.com/login",
			SourceFormat:    FormatCombined,
			SourceLine:      2,
		},
	}
}

func TestExamplesGolden(t *testing.T) {
	for file, e := range examples() {
		t.Run(file, func(t *testing.T) {
			if err := e.Validate(); err != nil {
				t.Fatalf("example is not valid: %v", err)
			}
			got, err := json.MarshalIndent(e, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, '\n')
			path := filepath.Join("..", "..", "testdata", "schema", file)
			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(want) {
				t.Errorf("JSON differs from %s; if intended, run: go test ./internal/event -update\n%s", path, got)
			}
		})
	}
}

func TestRoundTrip(t *testing.T) {
	for name, e := range examples() {
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		var back Event
		if err := json.Unmarshal(data, &back); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(e, back) {
			t.Errorf("%s: round trip changed the event\n got %+v\nwant %+v", name, back, e)
		}
	}
}

func TestAnonymizedEventHasNoAddress(t *testing.T) {
	e := examples()["event.anonymized.json"]
	data, _ := json.Marshal(e)
	if strings.Contains(string(data), "client_ip") {
		t.Errorf("anonymized event has a client_ip field: %s", data)
	}
	if strings.Contains(string(data), "duration_ns") {
		t.Errorf("event without a duration has a duration_ns field: %s", data)
	}
}

func TestValidateRejects(t *testing.T) {
	neg := -time.Second
	tests := map[string]func(*Event){
		"no time":         func(e *Event) { e.Time = time.Time{} },
		"time not UTC":    func(e *Event) { e.Time = e.Time.In(time.FixedZone("EST", -5*3600)) },
		"no client key":   func(e *Event) { e.ClientKey = "" },
		"zoned address":   func(e *Event) { e.ClientIP = netip.MustParseAddr("fe80::1%eth0") },
		"status too low":  func(e *Event) { e.Status = 99 },
		"status too high": func(e *Event) { e.Status = 1000 },
		"negative bytes":  func(e *Event) { e.BytesSent = -1 },
		"negative time":   func(e *Event) { e.Duration = &neg },
		"bad country":     func(e *Event) { e.Country = "usa" },
		"no format":       func(e *Event) { e.SourceFormat = "" },
		"bad format":      func(e *Event) { e.SourceFormat = "Combined Log" },
		"line zero":       func(e *Event) { e.SourceLine = 0 },
		"prefix and key":  func(e *Event) { e.ClientPrefixKey = "h1:00" },
	}
	for name, change := range tests {
		e := examples()["event.combined.json"]
		change(&e)
		if err := e.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
