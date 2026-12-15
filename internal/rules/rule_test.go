// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// valid is a minimal valid rule; tests change one field at a time.
const valid = `{
  "schema": "headgate.rule/v1alpha1",
  "id": "HG-TEST-001",
  "version": 1,
  "title": "Test rule",
  "description": "A rule for tests.",
  "pack": "test",
  "severity": "medium",
  "subject": "client",
  "conditions": [{"metric": "requests", "op": ">", "value": 10}],
  "suggested_actions": ["Look."],
  "false_positives": ["Busy clients."],
  "tests": [
    {"name": "a", "log": "fixtures/a.log", "expect": "fire"},
    {"name": "b", "log": "fixtures/b.log", "expect": "no_fire"}
  ]
}`

// edit returns valid with fields replaced (or removed, for nil).
func edit(t testing.TB, changes map[string]any) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(valid), &m); err != nil {
		t.Fatal(err)
	}
	for k, v := range changes {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestParseValid(t *testing.T) {
	r, err := Parse("rules/test/HG-TEST-001.json", []byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if r.Match != "all" || r.ID != "HG-TEST-001" {
		t.Errorf("parsed %+v", r)
	}
}

func TestParseErrors(t *testing.T) {
	const file = "rules/test/HG-TEST-001.json"
	cond := func(c map[string]any) map[string]any {
		return map[string]any{"conditions": []any{c}}
	}
	cases := []struct {
		name string
		data []byte
		want string // file: field: problem
	}{
		{"syntax", []byte("{\n  \"id\": \"HG-TEST-001\",\n  oops\n}"), file + ": line 3: invalid JSON"},
		{"empty", []byte(""), file + ": file is empty"},
		{"truncated", []byte(`{"id": "HG`), file + ": invalid JSON: unexpected end of file"},
		{"extra", []byte(valid + "{}"), file + ": extra data after the rule"},
		{"unknown field", edit(t, map[string]any{"threshold": 5}), file + ": threshold: unknown field"},
		{"wrong type", edit(t, map[string]any{"version": "one"}), file + ": version: line 1: must be a number, not JSON string"},
		{"schema", edit(t, map[string]any{"schema": "headgate.rule/v2"}), file + `: schema: is "headgate.rule/v2"`},
		{"id", edit(t, map[string]any{"id": "rule one"}), file + `: id: "rule one" is not of the form HG-CORE-001`},
		{"file name", edit(t, map[string]any{"id": "HG-TEST-002"}), file + `: id: "HG-TEST-002" does not match the file name HG-TEST-001.json`},
		{"version", edit(t, map[string]any{"version": 0}), file + ": version: must be 1 or more"},
		{"title", edit(t, map[string]any{"title": " "}), file + ": title: is missing"},
		{"pack", edit(t, map[string]any{"pack": "Test"}), file + `: pack: "Test" must be lower-case`},
		{"severity", edit(t, map[string]any{"severity": "critical"}), file + `: severity: "critical" must be info, low, medium or high`},
		{"subject", edit(t, map[string]any{"subject": "user_agent"}), file + `: subject: "user_agent" must be client, prefix, path_group or global`},
		{"path group", edit(t, map[string]any{"select": map[string]any{"path_groups": []string{"login"}}}), file + `: select.path_groups[0]: "login" must start with /`},
		{"roles", edit(t, map[string]any{"select": map[string]any{"roles": []string{"login"}}}), file + ": select.roles: path roles are not supported yet"},
		{"method", edit(t, map[string]any{"select": map[string]any{"methods": []string{"post"}}}), file + `: select.methods[0]: "post" must be an upper-case method`},
		{"status", edit(t, map[string]any{"select": map[string]any{"statuses": []string{"4XX"}}}), file + `: select.statuses[0]: "4XX" must be a code`},
		{"match", edit(t, map[string]any{"match": "some"}), file + `: match: "some" must be all or any`},
		{"min requests", edit(t, map[string]any{"min_requests": -1}), file + ": min_requests: must not be negative"},
		{"no conditions", edit(t, map[string]any{"conditions": []any{}}), file + ": conditions: at least one condition is needed"},
		{"metric", edit(t, cond(map[string]any{"metric": "rps", "op": ">", "value": 1})), file + `: conditions[0].metric: unknown metric "rps"`},
		{"op", edit(t, cond(map[string]any{"metric": "requests", "op": "=>", "value": 1})), file + `: conditions[0].op: "=>" must be >, >=, < or <=`},
		{"no value", edit(t, cond(map[string]any{"metric": "requests", "op": ">"})), file + ": conditions[0].value: is missing"},
		{"negative", edit(t, cond(map[string]any{"metric": "requests", "op": ">", "value": -1})), file + ": conditions[0].value: must not be negative"},
		{"ratio", edit(t, cond(map[string]any{"metric": "status_4xx_ratio", "op": ">", "value": 50})), file + ": conditions[0].value: status_4xx_ratio is a share from 0 to 1"},
		{"needs duration", edit(t, cond(map[string]any{"metric": "duration_over_1s_ratio", "op": ">", "value": 0.5})), file + `: conditions[0].metric: duration_over_1s_ratio needs the duration field; add "duration" to requires`},
		{"requires", edit(t, map[string]any{"requires": []string{"latency"}}), file + `: requires[0]: "latency" must be one of duration, referrer, user_agent`},
		{"both", edit(t, cond(map[string]any{"metric": "requests", "op": ">", "value": 1, "baseline": map[string]any{"ewma_multiple": 2}})), file + ": conditions[0]: use either op and value, or baseline, not both"},
		{"baseline metric", edit(t, map[string]any{"subject": "global", "conditions": []any{map[string]any{"metric": "bytes", "baseline": map[string]any{"ewma_multiple": 2}}}}), file + ": conditions[0].baseline: baselines exist only for the requests metric"},
		{"baseline subject", edit(t, cond(map[string]any{"metric": "requests", "baseline": map[string]any{"ewma_multiple": 2}})), file + ": conditions[0].baseline: baselines exist only for the global and path_group subjects"},
		{"baseline empty", edit(t, map[string]any{"subject": "global", "conditions": []any{map[string]any{"metric": "requests", "baseline": map[string]any{}}}}), file + ": conditions[0].baseline: set ewma_multiple, mad_above_median or both"},
		{"cooldown", edit(t, map[string]any{"cooldown": "ten minutes"}), file + `: cooldown: "ten minutes" is not a duration`},
		{"actions", edit(t, map[string]any{"suggested_actions": []string{}}), file + ": suggested_actions: at least one suggested action is needed"},
		{"false positives", edit(t, map[string]any{"false_positives": nil}), file + ": false_positives: describe at least one kind"},
		{"reference url", edit(t, map[string]any{"references": []any{map[string]any{"title": "T", "url": "http://example.com", "accessed": "2026-12-01"}}}), file + `: references[0].url: "http://example.com" must be an https URL`},
		{"reference date", edit(t, map[string]any{"references": []any{map[string]any{"title": "T", "url": "https://example.com", "accessed": "Dec 1"}}}), file + `: references[0].accessed: "Dec 1" must be a date`},
		{"future date", edit(t, map[string]any{"references": []any{map[string]any{"title": "T", "url": "https://example.com", "accessed": "2999-01-01"}}}), file + ": references[0].accessed: 2999-01-01 is in the future"},
		{"tests", edit(t, map[string]any{"tests": []any{map[string]any{"name": "a", "log": "a.log", "expect": "fire"}}}), file + ": tests: at least one test that expects fire and one that expects no_fire"},
		{"test input", edit(t, map[string]any{"tests": []any{map[string]any{"name": "a", "expect": "fire"}}}), file + ": tests[0]: give exactly one of log and synth"},
		{"test path", edit(t, map[string]any{"tests": []any{map[string]any{"name": "a", "log": "../../etc/passwd", "expect": "fire"}}}), file + `: tests[0].log: "../../etc/passwd" must be a relative path inside`},
		{"test expect", edit(t, map[string]any{"tests": []any{map[string]any{"name": "a", "log": "a.log", "expect": "yes"}}}), file + `: tests[0].expect: "yes" must be fire or no_fire`},
		{"test name", edit(t, map[string]any{"tests": []any{map[string]any{"name": "A B", "log": "a.log", "expect": "fire"}}}), file + `: tests[0].name: "A B" must be lower-case`},
		{"synth", edit(t, map[string]any{"tests": []any{map[string]any{"name": "a", "synth": map[string]any{"profile": "shop", "start": "2026-12-01T00:00:00Z", "duration": "1h"}, "expect": "fire"}}}), file + `: tests[0].synth: no built-in profile "shop"`},
		{"synth duration", edit(t, map[string]any{"tests": []any{map[string]any{"name": "a", "synth": map[string]any{"profile": "bank", "start": "2026-12-01T00:00:00Z", "duration": "48h"}, "expect": "fire"}}}), file + `: tests[0].synth: duration "48h" must be from 1s to 24h`},
		{"too big", append([]byte(valid), make([]byte, MaxFileSize)...), file + ": file is larger than"},
	}
	for _, c := range cases {
		_, err := Parse(file, c.data)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s:\n got %v\nwant %s", c.name, err, c.want)
		}
	}
}

func TestParseReportsAllProblems(t *testing.T) {
	_, err := Parse("HG-TEST-001.json", edit(t, map[string]any{"version": 0, "severity": "x", "pack": "X"}))
	if err == nil || strings.Count(err.Error(), "\n") != 2 {
		t.Errorf("want three problems, got %v", err)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a/HG-TEST-001.json", []byte(valid))
	write("a/fixtures/a.log", []byte("not json\n"))
	rs, err := Load(dir)
	if err != nil || len(rs) != 1 {
		t.Fatalf("load: %d rules, %v", len(rs), err)
	}
	write("b/HG-TEST-001.json", []byte(valid))
	write("b/HG-BAD-001.json", []byte("{"))
	_, err = Load(dir)
	if err == nil || !strings.Contains(err.Error(), "id: HG-TEST-001 is also defined in") || !strings.Contains(err.Error(), "HG-BAD-001.json: invalid JSON") {
		t.Errorf("duplicate and bad files: %v", err)
	}
	if _, err := Load(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing path accepted")
	}
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{
		{"/login", "/login", true},
		{"/login", "/login/x", false},
		{"/api/*", "/api/v1/accounts/{n}", true},
		{"*/token", "/oauth/token", true},
		{"/a*b*c", "/aXbYbZc", true},
		{"/a*b*c", "/aXbYc/d", false},
		{"*", "", true},
		{"", "", true},
		{"/x", "", false},
	} {
		if got := glob(c.p, c.s); got != c.want {
			t.Errorf("glob(%q, %q) = %v", c.p, c.s, got)
		}
	}
}

func TestMetricsList(t *testing.T) {
	ms := Metrics()
	if len(ms) < 40 {
		t.Fatalf("%d metrics", len(ms))
	}
	for _, m := range ms {
		if !strings.HasSuffix(m.Name, "_ratio") && m.Ratio {
			t.Errorf("%s is a ratio without _ratio", m.Name)
		}
		if m.Description == "" {
			t.Errorf("%s has no description", m.Name)
		}
	}
	if _, ok := metrics["duration_over_2500ms_ratio"]; !ok {
		t.Error("no duration_over_2500ms_ratio")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(valid))
	f.Add(edit(f, map[string]any{"subject": "global", "conditions": []any{map[string]any{"metric": "requests", "baseline": map[string]any{"ewma_multiple": 2}}}}))
	f.Add([]byte(`{"tests":[{"synth":{"profile":"bank","mix":{"attacks":[]}}}]}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Parse("HG-TEST-001.json", data)
		if err == nil && r == nil {
			t.Fatal("nil rule without error")
		}
		if err != nil && !strings.HasPrefix(err.Error(), "HG-TEST-001.json: ") {
			t.Fatalf("error does not name the file: %v", err)
		}
	})
}
