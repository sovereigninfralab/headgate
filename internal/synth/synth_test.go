// SPDX-License-Identifier: Apache-2.0

package synth

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sovereigninfralab/headgate/internal/accesslog"
)

var testStart = time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)

func config(t testing.TB, profile string, seed uint64, d time.Duration) Config {
	t.Helper()
	p, err := BuiltinProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	return Config{Seed: seed, Start: testStart, Duration: d, Profile: p, Mix: DefaultMix()}
}

func generate(t testing.TB, cfg Config) (log, labels []byte, st Stats) {
	t.Helper()
	var lb, bb bytes.Buffer
	st, err := Generate(cfg, &lb, &bb)
	if err != nil {
		t.Fatal(err)
	}
	return lb.Bytes(), bb.Bytes(), st
}

type labelRecord struct {
	Schema    string `json:"schema"`
	FirstLine int64  `json:"first_line"`
	LastLine  int64  `json:"last_line"`
	Label     string `json:"label"`
	Behavior  string `json:"behavior"`
	AttackID  string `json:"attack_id"`
}

// lineLabels expands labels.jsonl to one record per log line, checking that
// the records cover lines 1 to n in order, without gaps or overlaps.
func lineLabels(t *testing.T, labels []byte, n int64) []labelRecord {
	t.Helper()
	out := make([]labelRecord, 0, n)
	sc := bufio.NewScanner(bytes.NewReader(labels))
	var prev labelRecord
	for sc.Scan() {
		var r labelRecord
		dec := json.NewDecoder(strings.NewReader(sc.Text()))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&r); err != nil {
			t.Fatalf("label %q: %v", sc.Text(), err)
		}
		switch {
		case r.Schema != LabelsSchema:
			t.Fatalf("label schema %q", r.Schema)
		case r.FirstLine != int64(len(out))+1 || r.LastLine < r.FirstLine:
			t.Fatalf("label %+v does not start right after line %d", r, len(out))
		case r.Label == "benign" && (r.Behavior != "benign" || r.AttackID != ""):
			t.Fatalf("benign label with behavior or attack: %+v", r)
		case r.Label == "attack" && (r.AttackID == "" || r.Behavior == "benign"):
			t.Fatalf("attack label without attack: %+v", r)
		case r.Label != "benign" && r.Label != "attack":
			t.Fatalf("unknown label %+v", r)
		case r.Behavior == prev.Behavior && r.AttackID == prev.AttackID:
			t.Fatalf("label %+v repeats the previous run", r)
		}
		prev = r
		for i := r.FirstLine; i <= r.LastLine; i++ {
			out = append(out, r)
		}
	}
	if int64(len(out)) != n {
		t.Fatalf("labels cover %d lines, log has %d", len(out), n)
	}
	return out
}

func TestDeterministic(t *testing.T) {
	cfg := config(t, "bank", 42, 30*time.Minute)
	log1, lab1, _ := generate(t, cfg)
	log2, lab2, _ := generate(t, cfg)
	if !bytes.Equal(log1, log2) || !bytes.Equal(lab1, lab2) {
		t.Fatal("the same configuration gave different output")
	}
	cfg.Bytes = 3e6
	log1, lab1, _ = generate(t, cfg)
	log2, lab2, _ = generate(t, cfg)
	if !bytes.Equal(log1, log2) || !bytes.Equal(lab1, lab2) {
		t.Fatal("the same configuration with -bytes gave different output")
	}
	cfg.Seed = 43
	log3, _, _ := generate(t, cfg)
	if bytes.Equal(log1, log3) {
		t.Fatal("different seeds gave the same log")
	}
}

// TestOutput checks every line of a run with all attack kinds: it parses,
// it is in time order inside the range, its address is in the synthetic
// netmap and in a documentation or private range, and its label matches
// the kind of network the address came from (benign and attack traffic use
// separate networks, so this checks the labels independently).
func TestOutput(t *testing.T) {
	for _, profile := range BuiltinProfiles {
		t.Run(profile, func(t *testing.T) {
			cfg := config(t, profile, 1, 2*time.Hour)
			log, labels, st := generate(t, cfg)
			if int64(len(log)) != st.Bytes {
				t.Errorf("Stats.Bytes %d, log is %d bytes", st.Bytes, len(log))
			}
			lines := strings.Split(strings.TrimSuffix(string(log), "\n"), "\n")
			if int64(len(lines)) != st.Lines {
				t.Fatalf("Stats.Lines %d, log has %d lines", st.Lines, len(lines))
			}
			per := lineLabels(t, labels, st.Lines)

			allowed := []netip.Prefix{}
			for _, s := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32",
				"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
				allowed = append(allowed, netip.MustParsePrefix(s))
			}
			nm := SyntheticNetmap()
			benignKinds := map[string]bool{"residential": true, "mobile": true, "search": true, "monitoring": true}
			windows := map[string][2]time.Time{}
			for _, a := range cfg.Mix.Attacks {
				s, e, _ := cfg.window(a)
				windows[a.ID] = [2]time.Time{testStart.Add(time.Duration(s) * time.Millisecond), testStart.Add(time.Duration(e) * time.Millisecond)}
			}
			seen := map[string]int{}
			var last time.Time
			var attackLines int64
			for i, line := range lines {
				e, err := accesslog.Parse(line)
				if err != nil {
					t.Fatalf("line %d %q: %v", i+1, line, err)
				}
				if e.Time.Before(last) || e.Time.Before(testStart) || !e.Time.Before(testStart.Add(cfg.Duration)) {
					t.Fatalf("line %d at %v: out of order or outside the range", i+1, e.Time)
				}
				last = e.Time
				addr, err := netip.ParseAddr(e.Client)
				if err != nil {
					t.Fatalf("line %d: client %q is not an address", i+1, e.Client)
				}
				ok := false
				for _, p := range allowed {
					ok = ok || p.Contains(addr)
				}
				n, inMap := nm.Lookup(addr)
				if !ok || !inMap {
					t.Fatalf("line %d: address %s outside the allowed ranges or the netmap", i+1, addr)
				}
				l := per[i]
				if (l.Label == "benign") != benignKinds[n.Kind] {
					t.Fatalf("line %d labeled %+v comes from a %s network", i+1, l, n.Kind)
				}
				if l.Label == "attack" {
					attackLines++
					seen[l.Behavior]++
					w := windows[l.AttackID]
					if e.Time.Before(w[0].Truncate(time.Second)) || !e.Time.Before(w[1]) {
						t.Fatalf("line %d of attack %s at %v is outside its window %v", i+1, l.AttackID, e.Time, w)
					}
				}
				if strings.Contains(line, "example.") && !strings.Contains(line, "example.com") {
					t.Fatalf("line %d names a host outside example.com", i+1)
				}
			}
			if attackLines != st.AttackLines {
				t.Errorf("Stats.AttackLines %d, labels mark %d", st.AttackLines, attackLines)
			}
			for _, k := range Kinds {
				if seen[k] == 0 {
					t.Errorf("no lines for attack kind %s", k)
				}
			}
		})
	}
}

func TestSizeTarget(t *testing.T) {
	for _, target := range []int64{20e6, 50e6} {
		cfg := config(t, "bank", 3, 6*time.Hour)
		cfg.Bytes = target
		_, _, st := generate(t, cfg)
		if off := float64(st.Bytes-target) / float64(target); off < -0.05 || off > 0.05 {
			t.Errorf("target %d: wrote %d bytes (%.1f%% off)", target, st.Bytes, off*100)
		}
	}
	cfg := config(t, "bank", 3, 6*time.Hour)
	cfg.Bytes = 1000
	if _, err := Generate(cfg, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "alone write") {
		t.Errorf("tiny target: error %v, want one about the fixed traffic", err)
	}
}

// The bank profile's payday peak (08:00 to 10:00 UTC on the 1st) triples
// sign-ins compared with the hours after it.
func TestLoginPeak(t *testing.T) {
	cfg := config(t, "bank", 5, 6*time.Hour)
	cfg.Mix = nil
	log, _, _ := generate(t, cfg)
	byHour := map[int]int{}
	for _, line := range strings.Split(strings.TrimSpace(string(log)), "\n") {
		if e, _ := accesslog.Parse(line); e.Method == "POST" && e.Target == "/login" {
			byHour[e.Time.Hour()]++
		}
	}
	peak, after := byHour[8]+byHour[9], byHour[10]+byHour[11]
	if peak < 2*after {
		t.Errorf("sign-ins 08-10: %d, 10-12: %d; want the peak at least twice as busy", peak, after)
	}
}

func TestBenignOnly(t *testing.T) {
	cfg := config(t, "health", 1, time.Hour)
	cfg.Mix = nil
	_, labels, st := generate(t, cfg)
	if st.AttackLines != 0 || st.LabelRecords != 1 || !bytes.Contains(labels, []byte(`"label":"benign"`)) {
		t.Errorf("benign-only run: %+v, labels %s", st, labels)
	}
}

func TestConfigErrors(t *testing.T) {
	p, _ := BuiltinProfile("bank")
	for name, cfg := range map[string]Config{
		"no profile":      {Start: testStart, Duration: time.Hour},
		"zero duration":   {Start: testStart, Profile: p},
		"too long":        {Start: testStart, Duration: MaxDuration + 1, Profile: p},
		"attack too late": {Start: testStart, Duration: time.Hour, Profile: p, Mix: &Mix{Attacks: []Attack{{ID: "X", Kind: "l7_flood", Start: "2h", Duration: "1m"}}}},
	} {
		if _, err := Generate(cfg, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int64{"1GB": 1e9, "500MB": 5e8, "64KiB": 65536, "1000": 1000, "1.5 GB": 15e8, "2GiB": 2 << 30, "7B": 7} {
		if got, err := ParseSize(in); err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "GB", "-1MB", "1XB", "NaN", "Inf", "20TB"} {
		if _, err := ParseSize(in); err == nil {
			t.Errorf("ParseSize(%q): no error", in)
		}
	}
}

func TestNetmap(t *testing.T) {
	var b bytes.Buffer
	if err := WriteNetmap(&b); err != nil {
		t.Fatal(err)
	}
	var m Netmap
	if err := json.Unmarshal(b.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m.Schema != NetmapSchema || !m.Synthetic || len(m.Networks) != len(networks) {
		t.Fatalf("netmap %+v", m)
	}
	for i, n := range m.Networks {
		if n.ASN < 64496 || n.ASN > 64511 || len(n.Country) != 2 || !strings.HasPrefix(n.Operator, "Example ") {
			t.Errorf("network %+v: want a documentation AS number, a country code and an Example operator", n)
		}
		for _, o := range m.Networks[i+1:] {
			if n.Prefix.Overlaps(o.Prefix) {
				t.Errorf("networks %s and %s overlap", n.Prefix, o.Prefix)
			}
		}
	}
}

func BenchmarkGenerate(b *testing.B) {
	cfg := config(b, "bank", 1, 6*time.Hour)
	b.ReportAllocs()
	var st Stats
	for b.Loop() {
		var err error
		if st, err = Generate(cfg, discard{}, discard{}); err != nil {
			b.Fatal(err)
		}
	}
	b.SetBytes(st.Bytes)
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
