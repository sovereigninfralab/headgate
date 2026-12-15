// SPDX-License-Identifier: Apache-2.0

package synth

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestBuiltins(t *testing.T) {
	for _, name := range BuiltinProfiles {
		if _, err := BuiltinProfile(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := BuiltinProfile("casino"); err == nil {
		t.Error("unknown profile accepted")
	}
	m := DefaultMix()
	kinds := map[string]bool{}
	for _, a := range m.Attacks {
		kinds[a.Kind] = true
	}
	if len(kinds) != len(Kinds) {
		t.Errorf("default mix covers %d of %d attack kinds", len(kinds), len(Kinds))
	}
}

// edit returns the bank profile as JSON with one change applied.
func edit(t *testing.T, change func(m map[string]any)) string {
	t.Helper()
	data, err := builtin.ReadFile("data/bank.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	change(m)
	out, _ := json.Marshal(m)
	return string(out)
}

func TestProfileErrors(t *testing.T) {
	tests := map[string]func(m map[string]any){
		"unknown field":      func(m map[string]any) { m["colour"] = "blue" },
		"real domain":        func(m map[string]any) { m["base_url"] = "https://bank.example.org" },
		"look-alike domain":  func(m map[string]any) { m["base_url"] = "https://notexample.com" },
		"http":               func(m map[string]any) { m["base_url"] = "http://bank.example.com" },
		"base url with path": func(m map[string]any) { m["base_url"] = "https://bank.example.com/x" },
		"bad name":           func(m map[string]any) { m["name"] = "Bank Two" },
		"no pages":           func(m map[string]any) { m["pages"] = []any{} },
		"only login pages":   func(m map[string]any) { m["pages"] = []any{map[string]any{"path": "/a", "weight": 1, "login": true}} },
		"relative path":      func(m map[string]any) { m["uptime_path"] = "healthz" },
		"path with space":    func(m map[string]any) { m["crawler_paths"] = []any{"/a b"} },
		"path with quote":    func(m map[string]any) { m["enumeration_path"] = `/a"b` },
		"zero weight":        func(m map[string]any) { m["pages"] = []any{map[string]any{"path": "/", "weight": 0}} },
		"bad method":         func(m map[string]any) { m["api"] = []any{map[string]any{"method": "get", "path": "/a", "weight": 1}} },
		"bad id range":       func(m map[string]any) { m["id_range"] = []any{5, 5} },
		"negative rate":      func(m map[string]any) { m["sessions_per_minute"] = -1 },
		"huge rate":          func(m map[string]any) { m["sessions_per_minute"] = 1e9 },
		"ua with newline":    func(m map[string]any) { m["mobile_user_agent"] = "a\nb" },
		"half mfa":           func(m map[string]any) { m["login"].(map[string]any)["mfa_page"] = "" },
		"bad peak start": func(m map[string]any) {
			m["login_peaks"] = []any{map[string]any{"start": "8am", "duration": "1h", "factor": 2}}
		},
		"bad peak day": func(m map[string]any) {
			m["login_peaks"] = []any{map[string]any{"days_of_month": []any{32}, "start": "08:00", "duration": "1h", "factor": 2}}
		},
		"no flood paths": func(m map[string]any) { delete(m, "flood_paths") },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadProfile(strings.NewReader(edit(t, change))); err == nil {
				t.Error("accepted")
			}
		})
	}
	if _, err := LoadProfile(strings.NewReader(edit(t, func(map[string]any) {}))); err != nil {
		t.Errorf("unchanged bank profile: %v", err)
	}
	big := `{"name":"x","description":"` + strings.Repeat("a", MaxConfigSize) + `"}`
	if _, err := LoadProfile(strings.NewReader(big)); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized profile: %v", err)
	}
	if _, err := LoadProfile(strings.NewReader(edit(t, func(map[string]any) {}) + "{}")); err == nil {
		t.Error("trailing data accepted")
	}
}

func TestMixErrors(t *testing.T) {
	for name, js := range map[string]string{
		"unknown kind":  `{"attacks":[{"id":"A","kind":"ddos","start":"0%","duration":"1%"}]}`,
		"duplicate id":  `{"attacks":[{"id":"A","kind":"l7_flood","start":"0%","duration":"1%"},{"id":"A","kind":"scraping","start":"0%","duration":"1%"}]}`,
		"bad id":        `{"attacks":[{"id":"A 1","kind":"l7_flood","start":"0%","duration":"1%"}]}`,
		"zero duration": `{"attacks":[{"id":"A","kind":"l7_flood","start":"0%","duration":"0%"}]}`,
		"over 100%":     `{"attacks":[{"id":"A","kind":"l7_flood","start":"101%","duration":"1%"}]}`,
		"negative":      `{"attacks":[{"id":"A","kind":"l7_flood","start":"-5m","duration":"1m"}]}`,
		"negative rate": `{"attacks":[{"id":"A","kind":"l7_flood","start":"0%","duration":"1%","rate":-1}]}`,
		"many clients":  `{"attacks":[{"id":"A","kind":"l7_flood","start":"0%","duration":"1%","clients":1000000}]}`,
		"bad path":      `{"attacks":[{"id":"A","kind":"l7_flood","start":"0%","duration":"1%","paths":["x"]}]}`,
		"quote in ua":   `{"attacks":[{"id":"A","kind":"l7_flood","start":"0%","duration":"1%","user_agents":["a\"b"]}]}`,
		"unknown field": `{"attacks":[],"extra":1}`,
		"not json":      `attacks: []`,
	} {
		if _, err := LoadMix(strings.NewReader(js)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	m, err := LoadMix(strings.NewReader(`{"attacks":[{"id":"A-1","kind":"api_enumeration","start":"15m","duration":"5m","rate":10,"clients":4}]}`))
	if err != nil || len(m.Attacks) != 1 {
		t.Errorf("good mix: %v", err)
	}
}

// Profiles and mixes are configuration that users write, so loading them
// must never panic, and anything accepted must generate without error.
func FuzzLoadProfile(f *testing.F) {
	for _, name := range BuiltinProfiles {
		data, _ := builtin.ReadFile("data/" + name + ".json")
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := LoadProfile(bytes.NewReader(data))
		if err != nil {
			return
		}
		cfg := Config{Seed: 1, Start: testStart, Duration: 2 * 60e9, Profile: p, Mix: DefaultMix()}
		p.SessionsPerMinute = min(p.SessionsPerMinute, 100)
		p.LoginSessionsPerMinute = min(p.LoginSessionsPerMinute, 100)
		p.MobileSessionsPerMinute = min(p.MobileSessionsPerMinute, 100)
		for i := range cfg.Mix.Attacks {
			cfg.Mix.Attacks[i].Rate = 1
		}
		if _, err := Generate(cfg, discard{}, discard{}); err != nil {
			t.Fatalf("accepted profile fails to generate: %v", err)
		}
	})
}

func FuzzLoadMix(f *testing.F) {
	data, _ := builtin.ReadFile("data/default-mix.json")
	f.Add(data)
	f.Add([]byte(`{"attacks":[{"id":"A","kind":"scanner_probing","start":"1m","duration":"1m","rate":5,"paths":["/x"],"user_agents":["u"]}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := LoadMix(bytes.NewReader(data))
		if err != nil {
			return
		}
		p, _ := BuiltinProfile("bank")
		p.SessionsPerMinute, p.LoginSessionsPerMinute, p.MobileSessionsPerMinute = 1, 1, 1
		for i := range m.Attacks {
			m.Attacks[i].Rate = min(m.Attacks[i].Rate, 5)
		}
		cfg := Config{Seed: 1, Start: testStart, Duration: 10 * 60e9, Profile: p, Mix: m}
		// An attack may start after the range ends; that is an error, not a crash.
		Generate(cfg, discard{}, discard{})
	})
}
