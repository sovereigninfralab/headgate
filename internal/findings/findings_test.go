// SPDX-License-Identifier: Apache-2.0

package findings

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite the example files in testdata/schema/")

var (
	start = time.Date(2026, 11, 20, 13, 47, 0, 0, time.UTC)
	end   = start.Add(time.Minute)
)

// examples are written to testdata/schema/ and validated against
// docs/schema/findings.v1alpha1.json in CI.
func examples() map[string]Finding {
	client := New("HG-CORE-001", 1, SeverityHigh, "Request rate far above this client's usual rate",
		start, end, Subject{SubjectClient, "192.0.2.66"}, "v0.1.0")
	client.Evidence["requests"] = Measure{Observed: 240, Threshold: 60}
	client.Evidence["requests.ratio_to_baseline"] = Measure{Observed: 48, Threshold: 5}
	client.Samples = []LineRef{{Line: 612}, {Line: 613}, {Line: 851}}
	client.SuggestedActions = []string{
		"Check whether 192.0.2.66 belongs to a known partner or monitoring service.",
		"If not, consider a rate limit on POST /login for this client.",
	}

	global := New("HG-CORE-006", 2, SeverityMedium, "Share of 5xx responses above the usual level",
		start, start.Add(5*time.Minute), Subject{SubjectGlobal, ""}, "v0.1.0")
	global.Evidence["status.5xx_share"] = Measure{Observed: 0.31, Threshold: 0.05}
	global.Samples = []LineRef{{Source: "access.log.1", Line: 20}, {Source: "access.log", Line: 3}}

	return map[string]Finding{"finding.client.json": client, "finding.global.json": global}
}

func TestExamplesGolden(t *testing.T) {
	for file, f := range examples() {
		t.Run(file, func(t *testing.T) {
			if err := f.Validate(); err != nil {
				t.Fatalf("example is not valid: %v", err)
			}
			got, err := json.MarshalIndent(f, "", "  ")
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
				t.Errorf("JSON differs from %s; if intended, run: go test ./internal/findings -update\n%s", path, got)
			}
		})
	}
}

func TestRoundTrip(t *testing.T) {
	for name, f := range examples() {
		data, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		var back Finding
		if err := json.Unmarshal(data, &back); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(f, back) {
			t.Errorf("%s: round trip changed the finding\n got %+v\nwant %+v", name, back, f)
		}
		if err := back.Validate(); err != nil {
			t.Errorf("%s: decoded finding is not valid: %v", name, err)
		}
	}
}

// TestIDIsStable pins the ID of one finding. If this test fails, the ID
// scheme changed: every stored finding ID changes with it, so that needs a
// new schema version.
func TestIDIsStable(t *testing.T) {
	subj := Subject{SubjectClient, "192.0.2.66"}
	// Also computed outside Go, as docs/findings-schema.md shows:
	// printf 'headgate.findings/v1alpha1\nHG-CORE-001\n1\nclient\n192.0.2.66\n2026-11-20T13:47:00Z\n2026-11-20T13:48:00Z' | shasum -a 256 | cut -c1-32
	const want = "ae8b3c7e10aad3080cf6a07644f3c1cf"
	if got := ID("HG-CORE-001", 1, subj, start, end); got != want {
		t.Errorf("ID = %s, want %s", got, want)
	}
	// The same instants in another time zone give the same ID.
	est := time.FixedZone("EST", -5*3600)
	if got := ID("HG-CORE-001", 1, subj, start.In(est), end.In(est)); got != want {
		t.Errorf("ID with times in EST = %s, want %s", got, want)
	}
}

func TestIDDependsOnEveryField(t *testing.T) {
	base := ID("HG-CORE-001", 1, Subject{SubjectClient, "192.0.2.66"}, start, end)
	others := map[string]string{
		"rule":          ID("HG-CORE-002", 1, Subject{SubjectClient, "192.0.2.66"}, start, end),
		"version":       ID("HG-CORE-001", 2, Subject{SubjectClient, "192.0.2.66"}, start, end),
		"subject type":  ID("HG-CORE-001", 1, Subject{SubjectPrefix, "192.0.2.66"}, start, end),
		"subject value": ID("HG-CORE-001", 1, Subject{SubjectClient, "192.0.2.67"}, start, end),
		"start":         ID("HG-CORE-001", 1, Subject{SubjectClient, "192.0.2.66"}, start.Add(-time.Second), end),
		"end":           ID("HG-CORE-001", 1, Subject{SubjectClient, "192.0.2.66"}, start, end.Add(time.Nanosecond)),
		// A newline in a value must not let it imitate the next field.
		"newline": ID("HG-CORE-001", 1, Subject{SubjectClient, "192.0.2.66\n" + start.Format(time.RFC3339Nano)}, start, end),
	}
	for name, id := range others {
		if id == base {
			t.Errorf("changing the %s did not change the ID", name)
		}
	}
}

func TestEmptyCollectionsAreJSONObjectsAndArrays(t *testing.T) {
	f := New("HG-CORE-005", 1, SeverityLow, "t", start, end, Subject{SubjectPathGroup, "/api/v1/accounts/{n}"}, "dev")
	data, _ := json.Marshal(f)
	for _, want := range []string{`"evidence":{}`, `"samples":[]`, `"suggested_actions":[]`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("JSON lacks %s: %s", want, data)
		}
	}
}

func TestValidateRejects(t *testing.T) {
	tests := map[string]func(*Finding){
		"schema version":      func(f *Finding) { f.SchemaVersion = "headgate.findings/v1" },
		"id changed":          func(f *Finding) { f.ID = strings.Repeat("0", 32) },
		"id not hex":          func(f *Finding) { f.ID = "not-an-id" },
		"rule id lower case":  func(f *Finding) { f.RuleID = "hg-core-001" },
		"rule version zero":   func(f *Finding) { f.RuleVersion = 0 },
		"severity":            func(f *Finding) { f.Severity = "critical" },
		"title":               func(f *Finding) { f.Title = " " },
		"window reversed":     func(f *Finding) { f.WindowStart, f.WindowEnd = f.WindowEnd, f.WindowStart },
		"window not UTC":      func(f *Finding) { f.WindowEnd = f.WindowEnd.In(time.FixedZone("EST", -5*3600)) },
		"subject type":        func(f *Finding) { f.Subject.Type = "user" },
		"subject value empty": func(f *Finding) { f.Subject.Value = "" },
		"global with value":   func(f *Finding) { f.Subject = Subject{SubjectGlobal, "x"} },
		"metric name":         func(f *Finding) { f.Evidence["Requests Per Minute"] = Measure{} },
		"evidence nil":        func(f *Finding) { f.Evidence = nil },
		"samples nil":         func(f *Finding) { f.Samples = nil },
		"sample line zero":    func(f *Finding) { f.Samples = []LineRef{{Line: 0}} },
		"headgate version":    func(f *Finding) { f.HeadgateVersion = "" },
	}
	for name, change := range tests {
		f := examples()["finding.client.json"]
		change(&f)
		if err := f.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
