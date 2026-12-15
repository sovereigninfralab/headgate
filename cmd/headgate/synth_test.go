// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSynth(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	args := []string{"-profile", "health", "-seed", "9", "-duration", "20m", "-start", "2026-12-15T12:00:00Z"}
	for _, out := range []string{a, b} {
		stdout, stderr, code := headgate(t, "", append([]string{"synth", "-out", out}, args...)...)
		if code != 0 || !strings.Contains(stdout, "Wrote") {
			t.Fatalf("synth: exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	}
	for _, name := range []string{"access.log", "labels.jsonl", "netmap.json"} {
		x, err1 := os.ReadFile(filepath.Join(a, name))
		y, err2 := os.ReadFile(filepath.Join(b, name))
		if err1 != nil || err2 != nil || len(x) == 0 || !bytes.Equal(x, y) {
			t.Errorf("%s: missing, empty or different between two runs (%v, %v)", name, err1, err2)
		}
	}

	// The generated log summarizes with no unparsed lines.
	out, _, code := headgate(t, "", "summarize", "-format", "json", filepath.Join(a, "access.log"))
	var r struct {
		Requests      int `json:"requests"`
		UnparsedLines int `json:"unparsed_lines"`
	}
	json.Unmarshal([]byte(out), &r)
	if code != 0 || r.Requests == 0 || r.UnparsedLines != 0 {
		t.Errorf("summarize synth output: exit %d, %d unparsed lines", code, r.UnparsedLines)
	}

	// Existing output is never overwritten.
	if _, stderr, code := headgate(t, "", "synth", "-out", a); code != 1 || !strings.Contains(stderr, "exists") {
		t.Errorf("second run into the same directory: exit %d, stderr %q", code, stderr)
	}
}

func TestSynthFiles(t *testing.T) {
	dir := t.TempDir()
	mix := filepath.Join(dir, "mix.json")
	os.WriteFile(mix, []byte(`{"attacks":[{"id":"S1","kind":"scraping","start":"1m","duration":"5m","rate":2}]}`), 0o644)
	out := filepath.Join(dir, "out")
	if _, stderr, code := headgate(t, "", "synth", "-out", out, "-mix", mix, "-duration", "10m"); code != 0 {
		t.Fatalf("custom mix: exit %d, %s", code, stderr)
	}
	labels, _ := os.ReadFile(filepath.Join(out, "labels.jsonl"))
	if !bytes.Contains(labels, []byte(`"attack_id":"S1"`)) || bytes.Contains(labels, []byte(`"attack_id":"A1"`)) {
		t.Errorf("labels do not reflect the custom mix: %s", labels)
	}

	out2 := filepath.Join(dir, "out2")
	if _, stderr, code := headgate(t, "", "synth", "-out", out2, "-mix", "none", "-duration", "10m"); code != 0 || strings.Contains(stderr, "error") {
		t.Fatalf("no mix: exit %d, %s", code, stderr)
	}
	labels, _ = os.ReadFile(filepath.Join(out2, "labels.jsonl"))
	if bytes.Contains(labels, []byte(`"attack"`)) {
		t.Errorf("-mix none still has attacks: %s", labels)
	}
}

func TestSynthErrors(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"name":"x"}`), 0o644)
	tests := []struct {
		args []string
		msg  string
	}{
		{[]string{"synth"}, "-out is required"},
		{[]string{"synth", "-out", dir, "extra"}, "unexpected argument"},
		{[]string{"synth", "-out", dir, "-start", "yesterday"}, "-start"},
		{[]string{"synth", "-out", dir, "-bytes", "lots"}, "-bytes"},
		{[]string{"synth", "-out", dir, "-profile", "casino"}, "casino"},
		{[]string{"synth", "-out", dir, "-profile", bad}, "bad.json"},
		{[]string{"synth", "-out", dir, "-mix", bad}, "bad.json"},
		{[]string{"synth", "-out", dir, "-duration", "0s"}, "duration"},
	}
	for _, tc := range tests {
		_, stderr, code := headgate(t, "", tc.args...)
		if code == 0 || !strings.Contains(stderr, tc.msg) {
			t.Errorf("headgate %v: exit %d, stderr %q; want an error containing %q", tc.args, code, stderr, tc.msg)
		}
	}
	// Failed runs leave no output files behind.
	if left, _ := filepath.Glob(filepath.Join(dir, "*.json*")); len(left) != 1 {
		t.Errorf("files left after failed runs: %v", left)
	}
	if _, err := os.Stat(filepath.Join(dir, "access.log")); err == nil {
		t.Error("access.log left after failed runs")
	}
}
