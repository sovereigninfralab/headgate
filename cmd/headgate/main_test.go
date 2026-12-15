// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sovereigninfralab/headgate/internal/accesslog"
)

var update = flag.Bool("update", false, "rewrite the expected-output files in testdata/")

const sample = "../../testdata/combined-sample.log"

func headgate(t *testing.T, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(args, strings.NewReader(stdin), &out, &errOut)
	return out.String(), errOut.String(), code
}

// TestGolden compares output for the synthetic sample with the files in
// testdata/. After an intended change, run: go test ./cmd/headgate -update
func TestGolden(t *testing.T) {
	cases := map[string][]string{
		"combined-sample.summary.txt":            {"summarize", sample},
		"combined-sample.summary.json":           {"summarize", "-format", "json", sample},
		"combined-sample.summary-anonymized.txt": {"summarize", "-anonymize", "-top", "5", sample},
	}
	for file, args := range cases {
		t.Run(file, func(t *testing.T) {
			out, errOut, code := headgate(t, "", args...)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, errOut)
			}
			path := filepath.Join("../../testdata", file)
			if *update {
				if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if out != string(want) {
				t.Errorf("output differs from %s; if the change is intended, run: go test ./cmd/headgate -update\n--- got ---\n%s", path, out)
			}
		})
	}
}

func TestJSONShape(t *testing.T) {
	out, _, code := headgate(t, "", "summarize", "-format", "json", sample)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	var r struct {
		Schema        string `json:"schema"`
		Requests      int    `json:"requests"`
		UnparsedLines int    `json:"unparsed_lines"`
		Malformed     int    `json:"malformed_requests"`
		PeakMinute    struct {
			Requests int `json:"requests"`
		} `json:"peak_minute"`
		TopClients []struct {
			Value    string `json:"value"`
			Requests int    `json:"requests"`
		} `json:"top_clients"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if r.Schema != "headgate.summary/v1" || r.Requests != 1268 || r.UnparsedLines != 2 || r.Malformed != 2 {
		t.Errorf("schema/requests/unparsed/malformed = %s/%d/%d/%d", r.Schema, r.Requests, r.UnparsedLines, r.Malformed)
	}
	// The sample's login burst: 240 requests from one client in one minute.
	if r.TopClients[0].Value != "192.0.2.66" || r.TopClients[0].Requests != 240 || r.PeakMinute.Requests < 240 {
		t.Errorf("top client %+v, peak minute %d", r.TopClients[0], r.PeakMinute.Requests)
	}
}

func TestStdinAndGzip(t *testing.T) {
	data, err := os.ReadFile(sample)
	if err != nil {
		t.Fatal(err)
	}
	gzPath := filepath.Join(t.TempDir(), "access.log.gz")
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(data)
	zw.Close()
	if err := os.WriteFile(gzPath, gz.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	fromStdin, _, code1 := headgate(t, string(data), "summarize", "-format", "json")
	fromGzip, _, code2 := headgate(t, "", "summarize", "-format", "json", gzPath)
	if code1 != 0 || code2 != 0 {
		t.Fatalf("exit codes %d, %d", code1, code2)
	}
	strip := func(s string) string { // inputs differ by name only
		var m map[string]any
		json.Unmarshal([]byte(s), &m)
		delete(m, "inputs")
		delete(m, "unparsed_examples")
		b, _ := json.Marshal(m)
		return string(b)
	}
	if strip(fromStdin) != strip(fromGzip) {
		t.Error("stdin and gzip input give different summaries")
	}

	// Two inputs are counted together.
	both, _, _ := headgate(t, "", "summarize", "-format", "json", sample, gzPath)
	var r struct{ Requests int }
	json.Unmarshal([]byte(both), &r)
	if r.Requests != 2*1268 {
		t.Errorf("two inputs: requests = %d, want %d", r.Requests, 2*1268)
	}
}

func TestLongLine(t *testing.T) {
	long := strings.Repeat("x", accesslog.DefaultMaxLineLength+10)
	ok := `192.0.2.10 - - [20/Nov/2026:14:03:05 +0000] "GET / HTTP/1.1" 200 1 "-" "-"`
	for _, tc := range []struct {
		args          []string
		requests, bad float64
	}{
		{[]string{"summarize", "-format", "json"}, 1, 1},
		{[]string{"summarize", "-format", "json", "-max-line", "40"}, 0, 2},
	} {
		out, _, code := headgate(t, long+"\n"+ok+"\n", tc.args...)
		if code != 0 {
			t.Fatalf("%v: exit %d", tc.args, code)
		}
		var m map[string]any
		json.Unmarshal([]byte(out), &m)
		reasons, _ := m["unparsed_by_reason"].(map[string]any)
		if m["requests"].(float64) != tc.requests || m["unparsed_lines"].(float64) != tc.bad || reasons["too_long"] != tc.bad {
			t.Errorf("%v: requests %v, unparsed %v %v; want %v, %v too_long", tc.args, m["requests"], m["unparsed_lines"], reasons, tc.requests, tc.bad)
		}
	}
}

// Gzip is detected by content, not by file name, and corrupt gzip stops the run.
func TestGzipDetection(t *testing.T) {
	ok := "192.0.2.10 - - [20/Nov/2026:14:03:05 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"-\"\n"
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(strings.Repeat(ok, 3)))
	zw.Close()

	out, _, code := headgate(t, gz.String(), "summarize", "-format", "json")
	var r struct{ Requests int }
	json.Unmarshal([]byte(out), &r)
	if code != 0 || r.Requests != 3 {
		t.Errorf("gzip on stdin: exit %d, requests %d; want 0, 3", code, r.Requests)
	}

	corrupt := gz.Bytes()[:gz.Len()-12]
	_, errOut, code := headgate(t, string(corrupt), "summarize")
	if code != 1 || !strings.Contains(errOut, "(stdin)") {
		t.Errorf("truncated gzip: exit %d, stderr %q; want exit 1 naming the input", code, errOut)
	}
}

func TestErrors(t *testing.T) {
	tests := []struct {
		args []string
		code int
		msg  string
	}{
		{nil, 2, "Usage:"},
		{[]string{"nope"}, 2, `unknown command "nope"`},
		{[]string{"summarize", "-format", "xml"}, 2, "-format must be text or json"},
		{[]string{"summarize", "-top", "0"}, 2, "-top must be at least 1"},
		{[]string{"summarize", "-max-line", "0"}, 2, "-max-line must be at least 1"},
		{[]string{"summarize", "/does/not/exist.log"}, 1, "/does/not/exist.log"}, // the OS error text differs on Windows
		{[]string{"summarize", "-bogus"}, 2, "flag provided but not defined"},
	}
	for _, tc := range tests {
		_, errOut, code := headgate(t, "", tc.args...)
		if code != tc.code || !strings.Contains(errOut, tc.msg) {
			t.Errorf("headgate %v: exit %d, stderr %q; want exit %d containing %q", tc.args, code, errOut, tc.code, tc.msg)
		}
	}
	if out, _, code := headgate(t, "", "version"); code != 0 || !strings.HasPrefix(out, "headgate ") {
		t.Errorf("version: %q, exit %d", out, code)
	}
}

func TestRulesCommands(t *testing.T) {
	out, errOut, code := headgate(t, "", "rules", "lint", "../../rules")
	if code != 0 || !strings.Contains(out, "rules ok") {
		t.Fatalf("lint: code %d\n%s%s", code, out, errOut)
	}
	out, errOut, code = headgate(t, "", "rules", "test", "../../rules/example/HG-EXAMPLE-001.json")
	if code != 0 || !strings.Contains(out, "ok   HG-EXAMPLE-001 burst: 1 findings for 192.0.2.66") || !strings.Contains(out, "0 failed") {
		t.Fatalf("test: code %d\n%s%s", code, out, errOut)
	}
	out, _, code = headgate(t, "", "rules", "test", "../../rules/core")
	if code != 0 || !strings.Contains(out, "no rule files") {
		t.Errorf("empty dir: code %d, %s", code, out)
	}

	dir := t.TempDir()
	bad := filepath.Join(dir, "HG-BAD-001.json")
	if err := os.WriteFile(bad, []byte(`{"schema": "headgate.rule/v1alpha1", "id": "HG-BAD-001", "severity": "urgent"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, errOut, code = headgate(t, "", "rules", "lint", dir)
	if code != 1 || !strings.Contains(errOut, bad+`: severity: "urgent" must be info, low, medium or high`) {
		t.Errorf("bad rule: code %d, %s", code, errOut)
	}

	failing := filepath.Join(dir, "fail")
	os.MkdirAll(filepath.Join(failing, "fixtures"), 0o755)
	data, _ := os.ReadFile("../../rules/example/HG-EXAMPLE-001.json")
	os.WriteFile(filepath.Join(failing, "HG-EXAMPLE-001.json"), bytes.ReplaceAll(data, []byte(`"value": 300`), []byte(`"value": 30`)), 0o644)
	for _, f := range []string{"burst.log", "ordinary.log"} {
		b, _ := os.ReadFile("../../rules/example/fixtures/" + f)
		os.WriteFile(filepath.Join(failing, "fixtures", f), b, 0o644)
	}
	out, _, code = headgate(t, "", "rules", "test", failing)
	if code != 1 || !strings.Contains(out, "FAIL HG-EXAMPLE-001 ordinary-log: expected no findings") {
		t.Errorf("failing test: code %d\n%s", code, out)
	}

	if _, _, code := headgate(t, "", "rules", "check"); code != 2 {
		t.Errorf("unknown subcommand: code %d", code)
	}
}
