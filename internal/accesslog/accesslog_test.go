// SPDX-License-Identifier: Apache-2.0

package accesslog

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseValid(t *testing.T) {
	when := time.Date(2026, 11, 20, 14, 3, 5, 0, time.FixedZone("", -5*3600))
	tests := []struct {
		name string
		line string
		want Entry
	}{
		{
			name: "combined",
			line: `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET /login?next=%2Faccount HTTP/1.1" 200 512 "https://example.com/" "Mozilla/5.0 (X11; Linux x86_64)"`,
			want: Entry{Client: "192.0.2.10", Time: when, Request: "GET /login?next=%2Faccount HTTP/1.1", Method: "GET", Target: "/login?next=%2Faccount", Protocol: "HTTP/1.1", Status: 200, Bytes: 512, Referer: "https://example.com/", UserAgent: "Mozilla/5.0 (X11; Linux x86_64)"},
		},
		{
			name: "common log format, user set, bytes dash",
			line: `198.51.100.7 - alice [20/Nov/2026:14:03:05 -0500] "HEAD / HTTP/1.0" 304 -`,
			want: Entry{Client: "198.51.100.7", Time: when, Request: "HEAD / HTTP/1.0", Method: "HEAD", Target: "/", Protocol: "HTTP/1.0", Status: 304},
		},
		{
			name: "ipv6 client, dash referer and user agent",
			line: `2001:db8::1 - - [20/Nov/2026:14:03:05 -0500] "POST /api/v1/transfers HTTP/2.0" 201 87 "-" "-"`,
			want: Entry{Client: "2001:db8::1", Time: when, Request: "POST /api/v1/transfers HTTP/2.0", Method: "POST", Target: "/api/v1/transfers", Protocol: "HTTP/2.0", Status: 201, Bytes: 87},
		},
		{
			name: "apache escapes",
			line: `203.0.113.5 - - [20/Nov/2026:14:03:05 -0500] "GET /search HTTP/1.1" 200 10 "-" "say \"hi\" \\ bye"`,
			want: Entry{Client: "203.0.113.5", Time: when, Request: "GET /search HTTP/1.1", Method: "GET", Target: "/search", Protocol: "HTTP/1.1", Status: 200, Bytes: 10, UserAgent: `say "hi" \ bye`},
		},
		{
			name: "nginx escapes",
			line: `203.0.113.5 - - [20/Nov/2026:14:03:05 -0500] "GET /search HTTP/1.1" 200 10 "-" "say \x22hi\x22 \x5C bye \xC3\xA9"`,
			want: Entry{Client: "203.0.113.5", Time: when, Request: "GET /search HTTP/1.1", Method: "GET", Target: "/search", Protocol: "HTTP/1.1", Status: 200, Bytes: 10, UserAgent: `say "hi" \ bye \xC3\xA9`},
		},
		{
			name: "extra trailing fields and CRLF",
			line: "192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] \"GET / HTTP/1.1\" 200 1 \"-\" \"curl/8.5.0\" 0.004 \"198.51.100.1\"\r\n",
			want: Entry{Client: "192.0.2.10", Time: when, Request: "GET / HTTP/1.1", Method: "GET", Target: "/", Protocol: "HTTP/1.1", Status: 200, Bytes: 1, UserAgent: "curl/8.5.0"},
		},
		{
			name: "malformed request line from a scanner",
			line: `192.0.2.66 - - [20/Nov/2026:14:03:05 -0500] "\x16\x03\x01\x00\xF1\x01" 400 157 "-" "-"`,
			want: Entry{Client: "192.0.2.66", Time: when, Request: `\x16\x03\x01\x00\xF1\x01`, Status: 400, Bytes: 157},
		},
		{
			name: "empty request line",
			line: `192.0.2.66 - - [20/Nov/2026:14:03:05 -0500] "-" 408 0 "-" "-"`,
			want: Entry{Client: "192.0.2.66", Time: when, Request: "-", Status: 408},
		},
		{
			name: "method with hyphen",
			line: `192.0.2.66 - - [20/Nov/2026:14:03:05 -0500] "M-SEARCH * HTTP/1.1" 405 0 "-" "-"`,
			want: Entry{Client: "192.0.2.66", Time: when, Request: "M-SEARCH * HTTP/1.1", Method: "M-SEARCH", Target: "*", Protocol: "HTTP/1.1", Status: 405},
		},
		{
			name: "positive zone offset with half hour",
			line: `192.0.2.10 - - [20/Nov/2026:14:03:05 +0530] "GET / HTTP/1.1" 200 1 "-" "-"`,
			want: Entry{Client: "192.0.2.10", Time: time.Date(2026, 11, 20, 14, 3, 5, 0, time.FixedZone("", 5*3600+1800)), Request: "GET / HTTP/1.1", Method: "GET", Target: "/", Protocol: "HTTP/1.1", Status: 200, Bytes: 1},
		},
		{
			name: "apache documentation example",
			line: `192.0.2.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)"`,
			want: Entry{Client: "192.0.2.1", Time: time.Date(2000, 10, 10, 13, 55, 36, 0, time.FixedZone("", -7*3600)), Request: "GET /apache_pb.gif HTTP/1.0", Method: "GET", Target: "/apache_pb.gif", Protocol: "HTTP/1.0", Status: 200, Bytes: 2326, Referer: "http://www.example.com/start.html", UserAgent: "Mozilla/4.08 [en] (Win98; I ;Nav)"},
		},
		{
			name: "full ipv6 client",
			line: `2001:0db8:0000:0000:0000:ff00:0042:8329 - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 200 1 "-" "-"`,
			want: Entry{Client: "2001:0db8:0000:0000:0000:ff00:0042:8329", Time: when, Request: "GET / HTTP/1.1", Method: "GET", Target: "/", Protocol: "HTTP/1.1", Status: 200, Bytes: 1},
		},
		{
			name: "ipv4-mapped ipv6 client",
			line: `::ffff:192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 200 1`,
			want: Entry{Client: "::ffff:192.0.2.10", Time: when, Request: "GET / HTTP/1.1", Method: "GET", Target: "/", Protocol: "HTTP/1.1", Status: 200, Bytes: 1},
		},
		{
			name: "host name client",
			line: `client.example.com - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 200 1`,
			want: Entry{Client: "client.example.com", Time: when, Request: "GET / HTTP/1.1", Method: "GET", Target: "/", Protocol: "HTTP/1.1", Status: 200, Bytes: 1},
		},
		{
			name: "referer present, user agent missing",
			line: `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 200 1 "https://example.com/"`,
			want: Entry{Client: "192.0.2.10", Time: when, Request: "GET / HTTP/1.1", Method: "GET", Target: "/", Protocol: "HTTP/1.1", Status: 200, Bytes: 1, Referer: "https://example.com/"},
		},
		{
			name: "empty quoted referer and user agent",
			line: `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 200 1 "" ""`,
			want: Entry{Client: "192.0.2.10", Time: when, Request: "GET / HTTP/1.1", Method: "GET", Target: "/", Protocol: "HTTP/1.1", Status: 200, Bytes: 1},
		},
		{
			name: "escaped quote in request line",
			line: `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET /q=\"x\" HTTP/1.1" 400 1 "-" "-"`,
			want: Entry{Client: "192.0.2.10", Time: when, Request: `GET /q="x" HTTP/1.1`, Method: "GET", Target: `/q="x"`, Protocol: "HTTP/1.1", Status: 400, Bytes: 1},
		},
		{
			name: "nginx escape in request line, lower-case hex",
			line: `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET /a\x5cb HTTP/1.1" 400 1 "-" "-"`,
			want: Entry{Client: "192.0.2.10", Time: when, Request: `GET /a\b HTTP/1.1`, Method: "GET", Target: `/a\b`, Protocol: "HTTP/1.1", Status: 400, Bytes: 1},
		},
		{
			name: "user name with brackets is ignored",
			line: `192.0.2.10 - bob@example.com [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 200 1`,
			want: Entry{Client: "192.0.2.10", Time: when, Request: "GET / HTTP/1.1", Method: "GET", Target: "/", Protocol: "HTTP/1.1", Status: 200, Bytes: 1},
		},
		{
			name: "double spaces between fields",
			line: `192.0.2.10  -  -  [20/Nov/2026:14:03:05 -0500]  "GET / HTTP/1.1"  200  1  "-"  "-"`,
			want: Entry{Client: "192.0.2.10", Time: when, Request: "GET / HTTP/1.1", Method: "GET", Target: "/", Protocol: "HTTP/1.1", Status: 200, Bytes: 1},
		},
		{
			name: "lower-case method is malformed but counted",
			line: `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "get / HTTP/1.1" 400 1`,
			want: Entry{Client: "192.0.2.10", Time: when, Request: "get / HTTP/1.1", Status: 400, Bytes: 1},
		},
		{
			name: "HTTP/0.9 style request without protocol",
			line: `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET /" 400 1`,
			want: Entry{Client: "192.0.2.10", Time: when, Request: "GET /", Status: 400, Bytes: 1},
		},
		{
			name: "status 999 and large byte count",
			line: `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 999 9223372036854775807`,
			want: Entry{Client: "192.0.2.10", Time: when, Request: "GET / HTTP/1.1", Method: "GET", Target: "/", Protocol: "HTTP/1.1", Status: 999, Bytes: 9223372036854775807},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.line)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if !got.Time.Equal(tc.want.Time) {
				t.Errorf("Time = %v, want %v", got.Time, tc.want.Time)
			}
			got.Time, tc.want.Time = time.Time{}, time.Time{}
			got.Combined = false // checked in TestCombinedFlag
			if got != tc.want {
				t.Errorf("Parse(%q)\n got %+v\nwant %+v", tc.line, got, tc.want)
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	const ts = `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500]`
	tests := []struct {
		name   string
		line   string
		reason Reason
	}{
		{"truncated after client", `192.0.2.10`, ReasonMissingFields},
		{"truncated after ident", `192.0.2.10 -`, ReasonMissingFields},
		{"truncated after user", `192.0.2.10 - -`, ReasonMissingFields},
		{"no timestamp", `192.0.2.10 - - "GET / HTTP/1.1" 200 1`, ReasonBadTimestamp},
		{"iso timestamp", `192.0.2.10 - - [2026-11-20T14:03:05Z] "GET / HTTP/1.1" 200 1`, ReasonBadTimestamp},
		{"unterminated timestamp", `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500 "GET / HTTP/1.1" 200 1`, ReasonBadTimestamp},
		{"timestamp without zone", `192.0.2.10 - - [20/Nov/2026:14:03:05] "GET / HTTP/1.1" 200 1`, ReasonBadTimestamp},
		{"unknown month", `192.0.2.10 - - [20/Foo/2026:14:03:05 -0500] "GET / HTTP/1.1" 200 1`, ReasonBadTimestamp},
		{"day 32", `192.0.2.10 - - [32/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 200 1`, ReasonBadTimestamp},
		{"hour 25", `192.0.2.10 - - [20/Nov/2026:25:03:05 -0500] "GET / HTTP/1.1" 200 1`, ReasonBadTimestamp},
		{"one digit day", `192.0.2.10 - - [1/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 200 1`, ReasonBadTimestamp},
		{"no request", ts + ` 200 1`, ReasonBadRequestLine},
		{"open request", ts + ` "GET / HTTP/1.1 200 1`, ReasonBadRequestLine},
		{"open request after escaped quote", ts + ` "GET /\" 200 1`, ReasonBadRequestLine},
		{"no status", ts + ` "GET / HTTP/1.1"`, ReasonBadStatus},
		{"word status", ts + ` "GET / HTTP/1.1" OK 1`, ReasonBadStatus},
		{"two digit status", ts + ` "GET / HTTP/1.1" 20 1`, ReasonBadStatus},
		{"four digit status", ts + ` "GET / HTTP/1.1" 2000 1`, ReasonBadStatus},
		{"status below 100", ts + ` "GET / HTTP/1.1" 099 1`, ReasonBadStatus},
		{"signed status", ts + ` "GET / HTTP/1.1" +20 1`, ReasonBadStatus},
		{"no bytes", ts + ` "GET / HTTP/1.1" 200`, ReasonBadBytes},
		{"word bytes", ts + ` "GET / HTTP/1.1" 200 many`, ReasonBadBytes},
		{"negative bytes", ts + ` "GET / HTTP/1.1" 200 -5`, ReasonBadBytes},
		{"signed bytes", ts + ` "GET / HTTP/1.1" 200 +5`, ReasonBadBytes},
		{"bytes overflow", ts + ` "GET / HTTP/1.1" 200 99999999999999999999`, ReasonBadBytes},
		{"open referer", ts + ` "GET / HTTP/1.1" 200 1 "https://example.com/`, ReasonBadReferer},
		{"unquoted referer", ts + ` "GET / HTTP/1.1" 200 1 https://example.com/ "curl/8.5.0"`, ReasonBadReferer},
		{"open user agent", ts + ` "GET / HTTP/1.1" 200 1 "-" "Mozilla`, ReasonBadUserAgent},
		{"unquoted user agent", ts + ` "GET / HTTP/1.1" 200 1 "-" curl/8.5.0`, ReasonBadUserAgent},
		{"json line", `{"remote_addr":"192.0.2.10","status":200}`, ReasonMissingFields},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e, err := Parse(tc.line)
			var pe *ParseError
			if !errors.As(err, &pe) {
				t.Fatalf("Parse(%q) = %+v, %v; want a *ParseError", tc.line, e, err)
			}
			if pe.Reason != tc.reason {
				t.Errorf("Parse(%q) reason %q (%v), want %q", tc.line, pe.Reason, err, tc.reason)
			}
		})
	}
	for _, line := range []string{"", "   \n", "\r\n", "\t"} {
		if _, err := Parse(line); !errors.Is(err, ErrEmpty) {
			t.Errorf("Parse(%q) error = %v, want ErrEmpty", line, err)
		}
	}
}

// Error messages quote at most a short piece of the log line.
func TestParseErrorDetailIsShort(t *testing.T) {
	line := `192.0.2.10 - - [` + strings.Repeat("9", 5000) + `] "GET / HTTP/1.1" 200 1`
	_, err := Parse(line)
	if err == nil || len(err.Error()) > 80 {
		t.Errorf("error %q is %d bytes, want an error of at most 80", err, len(err.Error()))
	}
}

func TestPath(t *testing.T) {
	for target, want := range map[string]string{
		"/":                        "/",
		"/login?next=/account":     "/login",
		"/a/b#frag":                "/a/b",
		"/statements?id=1&token=x": "/statements",
		"http://example.com/p?q=1": "http://example.com/p",
		"":                         "",
	} {
		if got := (Entry{Target: target}).Path(); got != want {
			t.Errorf("Path(%q) = %q, want %q", target, got, want)
		}
	}
}

func FuzzParseCombined(f *testing.F) {
	// More seeds are in testdata/fuzz/FuzzParseCombined.
	f.Add(`192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 200 1 "-" "curl/8.5.0"`)
	f.Add(`2001:db8::1 - u [20/Nov/2026:14:03:05 +0000] "-" 400 - "\x22" "\\"`)
	f.Fuzz(func(t *testing.T, line string) {
		e, err := Parse(line)
		if err != nil {
			var pe *ParseError
			if !errors.Is(err, ErrEmpty) && (!errors.As(err, &pe) || pe.Reason == "") {
				t.Fatalf("Parse(%q) error %v has no reason", line, err)
			}
			return
		}
		if e.Status < 100 || e.Status > 999 || e.Bytes < 0 {
			t.Fatalf("Parse(%q) accepted out-of-range values: %+v", line, e)
		}
		if e.Client == "" || strings.ContainsAny(e.Client, " ") {
			t.Fatalf("Parse(%q) gave client %q", line, e.Client)
		}
		if e.Malformed() != (e.Target == "" && e.Protocol == "") {
			t.Fatalf("Parse(%q): method %q, target %q, protocol %q", line, e.Method, e.Target, e.Protocol)
		}
		// Parsing the same line again gives the same result.
		// Compare times with Equal: each call makes its own fixed zone.
		e2, _ := Parse(line)
		same := e2.Time.Equal(e.Time)
		e2.Time, e.Time = time.Time{}, time.Time{}
		if !same || e2 != e {
			t.Fatalf("Parse(%q) is not deterministic", line)
		}
	})
}
