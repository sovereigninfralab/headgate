// SPDX-License-Identifier: Apache-2.0

package accesslog

import (
	"errors"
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
			if got != tc.want {
				t.Errorf("Parse(%q)\n got %+v\nwant %+v", tc.line, got, tc.want)
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	tests := map[string]string{
		"empty":             "",
		"blank":             "   \n",
		"truncated":         `192.0.2.10 - -`,
		"no timestamp":      `192.0.2.10 - - "GET / HTTP/1.1" 200 1`,
		"bad timestamp":     `192.0.2.10 - - [2026-11-20T14:03:05Z] "GET / HTTP/1.1" 200 1`,
		"unterminated time": `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500 "GET / HTTP/1.1" 200 1`,
		"no request":        `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] 200 1`,
		"open request":      `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1 200 1`,
		"no status":         `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1"`,
		"bad status":        `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" OK 1`,
		"two digit status":  `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 20 1`,
		"no bytes":          `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 200`,
		"bad bytes":         `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 200 many`,
		"negative bytes":    `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 200 -5`,
		"open referer":      `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 200 1 "https://example.com/`,
		"open user agent":   `192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 200 1 "-" "Mozilla`,
		"json line":         `{"remote_addr":"192.0.2.10","status":200}`,
	}
	for name, line := range tests {
		t.Run(name, func(t *testing.T) {
			if e, err := Parse(line); err == nil {
				t.Fatalf("Parse(%q) = %+v, want an error", line, e)
			}
		})
	}
	if _, err := Parse(""); !errors.Is(err, ErrEmpty) {
		t.Errorf("Parse(\"\") error = %v, want ErrEmpty", err)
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

func FuzzParse(f *testing.F) {
	f.Add(`192.0.2.10 - - [20/Nov/2026:14:03:05 -0500] "GET / HTTP/1.1" 200 1 "-" "curl/8.5.0"`)
	f.Add(`2001:db8::1 - u [20/Nov/2026:14:03:05 +0000] "-" 400 - "\x22" "\\"`)
	f.Fuzz(func(t *testing.T, line string) {
		e, err := Parse(line)
		if err == nil && (e.Status < 100 || e.Status > 999 || e.Bytes < 0) {
			t.Fatalf("Parse(%q) accepted out-of-range values: %+v", line, e)
		}
	})
}
