// SPDX-License-Identifier: Apache-2.0

package accesslog

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"
)

const okLine = `192.0.2.10 - - [20/Nov/2026:14:03:05 +0000] "GET / HTTP/1.1" 200 1 "-" "-"`

// result is what Reader.Next gave for one line: a client address, or the
// line number and reason of an error.
type result struct {
	client string
	line   int64
	reason Reason
}

func readAll(t *testing.T, in io.Reader, maxLine int) ([]result, error) {
	t.Helper()
	r, err := NewReader(in, maxLine)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var out []result
	for {
		e, err := r.Next()
		var pe *ParseError
		switch {
		case err == nil:
			out = append(out, result{client: e.Client, line: r.Line()})
		case errors.As(err, &pe):
			if pe.Line != r.Line() {
				t.Errorf("ParseError line %d, Reader.Line %d", pe.Line, r.Line())
			}
			out = append(out, result{line: pe.Line, reason: pe.Reason})
		case err == io.EOF:
			return out, nil
		default:
			return out, err
		}
	}
}

func gzipped(t *testing.T, parts ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, p := range parts { // one gzip member per part, as with cat a.gz b.gz
		zw := gzip.NewWriter(&b)
		if _, err := zw.Write([]byte(p)); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

func TestReader(t *testing.T) {
	c := "192.0.2.10"
	long := strings.Repeat("y", 200)
	tests := []struct {
		name    string
		input   string
		maxLine int
		want    []result
	}{
		{"empty input", "", 0, nil},
		{"one line without newline", okLine, 0, []result{{client: c, line: 1}}},
		{"blank lines are skipped but counted", "\n" + okLine + "\n\n" + okLine + "\n", 0,
			[]result{{client: c, line: 2}, {client: c, line: 4}}},
		{"crlf line endings", okLine + "\r\n" + okLine + "\r\n", 0,
			[]result{{client: c, line: 1}, {client: c, line: 2}}},
		{"bad line in the middle", okLine + "\nnot a log line\n" + okLine + "\n", 0,
			[]result{{client: c, line: 1}, {line: 2, reason: ReasonBadTimestamp}, {client: c, line: 3}}},
		{"too long, then a good line", long + "\n" + okLine + "\n", 100,
			[]result{{line: 1, reason: ReasonTooLong}, {client: c, line: 2}}},
		{"too long at the end without newline", okLine + "\n" + long, 100,
			[]result{{client: c, line: 1}, {line: 2, reason: ReasonTooLong}}},
		{"exactly the maximum is accepted", okLine + "\r\n", len(okLine), []result{{client: c, line: 1}}},
		{"one byte over the maximum", okLine + "\n", len(okLine) - 1, []result{{line: 1, reason: ReasonTooLong}}},
		{"too long beyond the read buffer", strings.Repeat("z", 300<<10) + "\n" + okLine, 0,
			[]result{{line: 1, reason: ReasonTooLong}, {client: c, line: 2}}},
		{"starts like gzip but is not", "\x1f not gzip\n" + okLine, 0,
			[]result{{line: 1, reason: ReasonMissingFields}, {client: c, line: 2}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readAll(t, strings.NewReader(tc.input), tc.maxLine)
			if err != nil {
				t.Fatal(err)
			}
			if !equal(got, tc.want) {
				t.Errorf("got %+v\nwant %+v", got, tc.want)
			}
			// Reading one byte at a time gives the same result.
			got, err = readAll(t, iotest.OneByteReader(strings.NewReader(tc.input)), tc.maxLine)
			if err != nil || !equal(got, tc.want) {
				t.Errorf("one byte at a time: got %+v, %v", got, err)
			}
		})
	}
}

func equal(a, b []result) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestReaderGzip(t *testing.T) {
	plain := okLine + "\n" + okLine + "\n"
	r, err := NewReader(bytes.NewReader(gzipped(t, plain, plain)), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Gzipped() {
		t.Error("Gzipped() = false for gzip input")
	}
	n := 0
	for {
		_, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		n++
	}
	if n != 4 || r.Line() != 4 {
		t.Errorf("two gzip members: %d entries, %d lines; want 4, 4", n, r.Line())
	}
	if err := r.Close(); err != nil {
		t.Error(err)
	}

	r, _ = NewReader(strings.NewReader(plain), 0)
	if r.Gzipped() {
		t.Error("Gzipped() = true for plain input")
	}
}

func TestReaderErrors(t *testing.T) {
	// A gzip header that is cut short fails at once.
	if _, err := NewReader(bytes.NewReader([]byte{0x1f, 0x8b, 8}), 0); err == nil {
		t.Error("NewReader accepted a truncated gzip header")
	}

	// Corrupt gzip data ends the input with an error that is not a ParseError,
	// and later calls return the same error.
	data := gzipped(t, strings.Repeat(okLine+"\n", 50))
	data = data[:len(data)-8] // drop the CRC and size trailer
	r, err := NewReader(bytes.NewReader(data), 0)
	if err != nil {
		t.Fatal(err)
	}
	var last error
	for i := 0; i < 100; i++ {
		if _, last = r.Next(); last != nil && !errors.As(last, new(*ParseError)) {
			break
		}
	}
	if last == nil || last == io.EOF || errors.As(last, new(*ParseError)) {
		t.Fatalf("truncated gzip: last error %v, want a read error", last)
	}
	if _, again := r.Next(); again != last {
		t.Errorf("Next after a read error = %v, want %v again", again, last)
	}

	// A read error from the source is passed on.
	boom := errors.New("disk on fire")
	r, _ = NewReader(io.MultiReader(strings.NewReader(okLine+"\n"), iotest.ErrReader(boom)), 0)
	if _, err := r.Next(); err != nil {
		t.Fatalf("first line: %v", err)
	}
	if _, err := r.Next(); !errors.Is(err, boom) {
		t.Errorf("Next = %v, want %v", err, boom)
	}
}

func sampleLog(b *testing.B) []byte {
	data, err := os.ReadFile("../../testdata/combined-sample.log")
	if err != nil {
		b.Fatal(err)
	}
	return data
}

// BenchmarkParse parses the lines of the sample log one by one.
func BenchmarkParse(b *testing.B) {
	data := sampleLog(b)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		for _, l := range lines {
			Parse(l)
		}
	}
}

// BenchmarkReader reads the whole sample log, plain and gzip-compressed.
func BenchmarkReader(b *testing.B) {
	data := sampleLog(b)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(data)
	zw.Close()
	for _, bc := range []struct {
		name string
		in   []byte
	}{{"plain", data}, {"gzip", gz.Bytes()}} {
		b.Run(bc.name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				r, err := NewReader(bytes.NewReader(bc.in), 0)
				if err != nil {
					b.Fatal(err)
				}
				for {
					if _, err := r.Next(); err == io.EOF {
						break
					}
				}
			}
		})
	}
}
