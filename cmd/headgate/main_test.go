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
	long := strings.Repeat("x", maxLine+10)
	ok := `192.0.2.10 - - [20/Nov/2026:14:03:05 +0000] "GET / HTTP/1.1" 200 1 "-" "-"`
	out, _, code := headgate(t, long+"\n"+ok+"\n", "summarize", "-format", "json")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	var m map[string]any
	json.Unmarshal([]byte(out), &m)
	if m["requests"].(float64) != 1 || m["unparsed_lines"].(float64) != 1 {
		t.Errorf("requests %v, unparsed %v; want 1, 1", m["requests"], m["unparsed_lines"])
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
