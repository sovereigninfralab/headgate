// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sovereigninfralab/headgate/internal/aggregate"
	"github.com/sovereigninfralab/headgate/internal/event"
	"github.com/sovereigninfralab/headgate/internal/findings"
)

var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func ev(at time.Duration, client, method, path string, status int) event.Event {
	addr := netip.MustParseAddr(client)
	p, _ := addr.Prefix(24)
	return event.Event{Time: t0.Add(at), ClientIP: addr, ClientKey: client, ClientPrefix: p,
		Method: method, Path: path, Status: status, BytesSent: 10, UserAgent: "test",
		SourceFormat: event.FormatCombined, SourceLine: int64(at/time.Millisecond) + 1}
}

func rule(t *testing.T, changes map[string]any) *Rule {
	t.Helper()
	r, err := Parse("HG-TEST-001.json", edit(t, changes))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func run(t *testing.T, rs []*Rule, events []event.Event) ([]findings.Finding, Summary) {
	t.Helper()
	e, err := NewEngine(rs, EngineConfig{HeadgateVersion: "test", Aggregate: aggregate.Config{Lateness: -1}})
	if err != nil {
		t.Fatal(err)
	}
	var out []findings.Finding
	for _, x := range events {
		out = append(out, e.Add(x)...)
	}
	out = append(out, e.Flush()...)
	for _, f := range out {
		if err := f.Validate(); err != nil {
			t.Fatalf("invalid finding: %v", err)
		}
	}
	return out, e.Summary()
}

func subjects(fs []findings.Finding) string {
	var s []string
	for _, f := range fs {
		s = append(s, fmt.Sprintf("%s@%s:%s", f.RuleID, f.WindowStart.Format("15:04"), f.Subject.Value))
	}
	return fmt.Sprint(s)
}

// traffic: in minute 0, 192.0.2.1 sends 20 POST /login (half 401) and
// 192.0.2.2 sends 5 GET /accounts/n; in minute 1, 192.0.2.1 sends 20 again.
func traffic() []event.Event {
	var out []event.Event
	for m := 0; m < 2; m++ {
		for i := 0; i < 20; i++ {
			st := 200
			if i%2 == 0 {
				st = 401
			}
			out = append(out, ev(time.Duration(m)*time.Minute+time.Duration(i)*time.Second, "192.0.2.1", "POST", "/login", st))
			if m == 0 && i < 5 {
				out = append(out, ev(time.Duration(i)*time.Second+500*time.Millisecond, "192.0.2.2", "GET", fmt.Sprintf("/accounts/%d", i), 200))
			}
		}
	}
	return out
}

func TestEngineThresholdAndCooldown(t *testing.T) {
	fs, sum := run(t, []*Rule{rule(t, nil)}, traffic())
	if got := subjects(fs); got != "[HG-TEST-001@09:00:192.0.2.1 HG-TEST-001@09:01:192.0.2.1]" {
		t.Errorf("findings %s", got)
	}
	f := fs[0]
	if f.Evidence["requests"] != (findings.Measure{Observed: 20, Threshold: 10}) || len(f.Samples) != aggregate.MaxSamples ||
		f.Samples[0].Line != 1 || f.Severity != findings.SeverityMedium || f.SuggestedActions[0] != "Look." || f.HeadgateVersion != "test" {
		t.Errorf("finding %+v", f)
	}
	if sum.Rules[0].Findings != 2 || sum.Events != 45 || sum.Windows != 2 {
		t.Errorf("summary %+v", sum)
	}

	fs, sum = run(t, []*Rule{rule(t, map[string]any{"cooldown": "5m"})}, traffic())
	if len(fs) != 1 || sum.Rules[0].Suppressed != 1 {
		t.Errorf("cooldown: %s, %+v", subjects(fs), sum.Rules[0])
	}
}

func TestEngineSelectAndMatch(t *testing.T) {
	cases := []struct {
		name    string
		changes map[string]any
		want    string
	}{
		{"path group", map[string]any{"select": map[string]any{"path_groups": []string{"/accounts/*"}},
			"conditions": []any{map[string]any{"metric": "requests", "op": ">=", "value": 5}}}, "[HG-TEST-001@09:00:192.0.2.2]"},
		{"method", map[string]any{"select": map[string]any{"methods": []string{"GET"}},
			"conditions": []any{map[string]any{"metric": "requests", "op": ">", "value": 1}}}, "[HG-TEST-001@09:00:192.0.2.2]"},
		{"status class", map[string]any{"select": map[string]any{"statuses": []string{"4xx"}},
			"conditions": []any{map[string]any{"metric": "requests", "op": ">=", "value": 10}}}, "[HG-TEST-001@09:00:192.0.2.1 HG-TEST-001@09:01:192.0.2.1]"},
		{"status code", map[string]any{"select": map[string]any{"statuses": []string{"404"}}}, "[]"},
		{"all", map[string]any{"conditions": []any{
			map[string]any{"metric": "status_4xx_ratio", "op": ">=", "value": 0.5},
			map[string]any{"metric": "method_get", "op": ">", "value": 0}}}, "[]"},
		{"any", map[string]any{"match": "any", "conditions": []any{
			map[string]any{"metric": "status_4xx_ratio", "op": ">=", "value": 0.5},
			map[string]any{"metric": "method_get", "op": ">", "value": 0}}},
			"[HG-TEST-001@09:00:192.0.2.1 HG-TEST-001@09:00:192.0.2.2 HG-TEST-001@09:01:192.0.2.1]"},
		{"min requests", map[string]any{"min_requests": 6, "conditions": []any{map[string]any{"metric": "distinct_paths", "op": ">=", "value": 1}}},
			"[HG-TEST-001@09:00:192.0.2.1 HG-TEST-001@09:01:192.0.2.1]"},
		{"prefix", map[string]any{"subject": "prefix", "conditions": []any{map[string]any{"metric": "distinct_clients", "op": ">=", "value": 2}}},
			"[HG-TEST-001@09:00:192.0.2.0/24]"},
		{"less than", map[string]any{"conditions": []any{map[string]any{"metric": "requests", "op": "<", "value": 6}}}, "[HG-TEST-001@09:00:192.0.2.2]"},
	}
	for _, c := range cases {
		fs, _ := run(t, []*Rule{rule(t, c.changes)}, traffic())
		if got := subjects(fs); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestEngineEvidenceForAny(t *testing.T) {
	r := rule(t, map[string]any{"match": "any", "conditions": []any{
		map[string]any{"metric": "requests", "op": ">", "value": 10},
		map[string]any{"metric": "requests", "op": ">", "value": 15},
		map[string]any{"metric": "method_get", "op": ">", "value": 0}}})
	fs, _ := run(t, []*Rule{r}, traffic())
	got, _ := json.Marshal(fs[0].Evidence)
	if string(got) != `{"requests":{"observed":20,"threshold":10},"requests.1":{"observed":20,"threshold":15}}` {
		t.Errorf("evidence %s", got)
	}
}

func TestEngineRequiredFields(t *testing.T) {
	r := rule(t, map[string]any{"requires": []string{"duration"},
		"conditions": []any{map[string]any{"metric": "duration_over_1s_ratio", "op": ">", "value": 0.5}}})
	fs, sum := run(t, []*Rule{r, rule(t, nil)}, traffic())
	if len(fs) != 2 || sum.Rules[0].SkippedWindows != 2 || fmt.Sprint(sum.Skipped()[0].Missing) != "[duration]" || len(sum.Skipped()) != 1 {
		t.Errorf("without durations: %s, %+v", subjects(fs), sum)
	}
	events := traffic()
	for i := range events {
		d := 2 * time.Second
		events[i].Duration = &d
	}
	fs, sum = run(t, []*Rule{r}, events)
	if len(fs) != 3 || len(sum.Skipped()) != 0 { // every request took 2 s, so both clients match
		t.Errorf("with durations: %s, %+v", subjects(fs), sum)
	}
}

func TestEngineBaseline(t *testing.T) {
	r := rule(t, map[string]any{"subject": "global", "conditions": []any{
		map[string]any{"metric": "requests", "baseline": map[string]any{"ewma_multiple": 3, "mad_above_median": 3}}}})
	r.Requires = nil
	var events []event.Event
	// 70 minutes of 10 requests, a spike of 100 in minute 70, then quiet again.
	for m := 0; m < 75; m++ {
		n := 10
		if m == 70 || m == 30 {
			n = 100 // the spike at minute 30 comes before the baseline is warm
		}
		for i := 0; i < n; i++ {
			events = append(events, ev(time.Duration(m)*time.Minute+time.Duration(i)*100*time.Millisecond, "192.0.2.1", "GET", "/", 200))
		}
	}
	fs, _ := run(t, []*Rule{r}, events)
	if got := subjects(fs); got != "[HG-TEST-001@10:10:]" {
		t.Fatalf("findings %s", got)
	}
	if m := fs[0].Evidence["requests"]; m.Observed != 100 || m.Threshold < 10 || m.Threshold > 100 {
		t.Errorf("evidence %+v", m)
	}
}

func TestEngineDeterministic(t *testing.T) {
	rs := []*Rule{rule(t, map[string]any{"subject": "path_group", "conditions": []any{map[string]any{"metric": "requests", "op": ">", "value": 0}}}),
		rule(t, map[string]any{"id": "HG-TEST-001", "select": map[string]any{"methods": []string{"POST"}}})}
	rs[1].ID = "HG-TEST-000"
	a, _ := run(t, rs, traffic())
	b, _ := run(t, rs, traffic())
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) || len(a) == 0 {
		t.Fatal("runs differ")
	}
	if a[0].RuleID != "HG-TEST-000" {
		t.Errorf("not sorted by rule within a window: %s", subjects(a))
	}
}

func TestCatalog(t *testing.T) {
	r := rule(t, map[string]any{"cooldown": "10m", "select": map[string]any{"path_groups": []string{"/login"}, "methods": []string{"POST"}},
		"references": []any{map[string]any{"title": "Example", "url": "https://example.com/", "accessed": "2026-12-01"}}})
	got := string(Catalog([]*Rule{r}, "."))
	for _, want := range []string{
		"| [HG-TEST-001](#hg-test-001) | Test rule | test | medium | client |",
		"- Counts: requests with path groups `/login`; methods POST.",
		"- Fires when `requests > 10`, in one window.",
		"- Cooldown: after a finding, the same subject is not reported again for 10m.",
		"- [Example](https://example.com/), accessed 2026-12-01.",
		"- `b`: log `fixtures/b.log`; expects no fire.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("catalog lacks %q:\n%s", want, got)
		}
	}
	if !strings.Contains(string(Catalog(nil, ".")), "There are no rules yet.") {
		t.Error("empty catalog")
	}
}
