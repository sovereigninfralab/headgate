// SPDX-License-Identifier: Apache-2.0

// Package accesslog parses web server access log lines in the NCSA Common Log
// Format and the Combined Log Format, as written by Apache httpd ("common" and
// "combined" LogFormat) and NGINX (the default "combined" log_format).
//
// A combined line looks like:
//
//	192.0.2.10 - - [20/Nov/2026:14:03:05 +0000] "GET /login HTTP/1.1" 200 512 "https://example.com/" "Mozilla/5.0"
//
// The referer and user-agent fields are optional (Common Log Format). Anything
// after the user-agent field, such as extra fields added to a custom NGINX
// log_format, is ignored.
//
// Parse handles one line. Reader reads a whole log as a stream, decompresses
// gzip input, and skips lines that are too long.
package accesslog

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// TimeLayout is the layout of the bracketed timestamp field.
const TimeLayout = "02/Jan/2006:15:04:05 -0700"

// Entry is one parsed access log line. Its strings may share memory with the
// line it was parsed from.
type Entry struct {
	Client    string    // remote host (%h, $remote_addr): an IP address, or a host name if lookups are on
	Time      time.Time // time the request was received
	Request   string    // the request line as logged, unescaped
	Method    string    // request method; empty if the request line is malformed
	Target    string    // request target (path and query); empty if malformed
	Protocol  string    // protocol, such as HTTP/1.1; empty if malformed
	Status    int       // response status code
	Bytes     int64     // response body bytes; 0 when logged as "-"
	Referer   string    // Referer header; empty when logged as "-" or absent
	UserAgent string    // User-Agent header; empty when logged as "-" or absent
	Combined  bool      // the line has the referer and user-agent fields of the Combined Log Format
}

// Malformed reports whether the request line could not be split into a
// method, a target and a protocol. Such lines usually come from scanners, or
// from clients speaking TLS or another protocol to a plain-HTTP port.
func (e Entry) Malformed() bool { return e.Method == "" }

// Path returns the request target without its query string or fragment.
// Query strings often carry session tokens or personal data, so reports use
// the path only.
func (e Entry) Path() string {
	t := e.Target
	if i := strings.IndexAny(t, "?#"); i >= 0 {
		t = t[:i]
	}
	return t
}

// Reason says why a line could not be parsed. Reasons are short snake_case
// codes, stable across releases, so reports can count lines by reason.
type Reason string

// The reasons a line is rejected, in field order.
const (
	ReasonMissingFields  Reason = "missing_fields"   // the line ends before the timestamp
	ReasonBadTimestamp   Reason = "bad_timestamp"    // [timestamp] missing, unterminated or invalid
	ReasonBadRequestLine Reason = "bad_request_line" // "request" field missing or unterminated
	ReasonBadStatus      Reason = "bad_status"       // status missing or not a 3-digit code from 100
	ReasonBadBytes       Reason = "bad_bytes"        // bytes missing, or not "-" or a whole number
	ReasonBadReferer     Reason = "bad_referer"      // "referer" field present but malformed
	ReasonBadUserAgent   Reason = "bad_user_agent"   // "user-agent" field present but malformed
	ReasonTooLong        Reason = "too_long"         // longer than the reader's maximum; set by Reader
)

// ParseError describes a line that could not be parsed.
type ParseError struct {
	Line   int64  // 1-based line number; 0 when the error comes from Parse
	Reason Reason // why the line was rejected
	Detail string // a short human-readable message
}

func (e *ParseError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Detail)
	}
	return e.Detail
}

// ErrEmpty is returned for an empty or blank line.
var ErrEmpty = errors.New("empty line")

// maxDetail caps how much of a log field is copied into an error message.
const maxDetail = 40

func fail(r Reason, detail string) error { return &ParseError{Reason: r, Detail: detail} }

func failValue(r Reason, what, value string) error {
	if len(value) > maxDetail {
		value = value[:maxDetail] + "..."
	}
	return &ParseError{Reason: r, Detail: fmt.Sprintf("%s %q", what, value)}
}

// Parse parses one log line. It returns ErrEmpty for a blank line and a
// *ParseError for any other line it cannot parse.
func Parse(line string) (Entry, error) {
	var e Entry
	s := strings.TrimRight(line, "\r\n")
	if strings.TrimSpace(s) == "" {
		return e, ErrEmpty
	}

	var ok bool
	if e.Client, s, ok = word(s); !ok {
		return e, fail(ReasonMissingFields, "missing client address")
	}
	if _, s, ok = word(s); !ok { // ident (%l), almost always "-"
		return e, fail(ReasonMissingFields, "missing ident field")
	}
	if _, s, ok = word(s); !ok { // authenticated user (%u); not kept
		return e, fail(ReasonMissingFields, "missing user field")
	}

	s = strings.TrimLeft(s, " ")
	if s == "" {
		return e, fail(ReasonMissingFields, "missing [timestamp]")
	}
	if !strings.HasPrefix(s, "[") {
		return e, fail(ReasonBadTimestamp, "missing [timestamp]")
	}
	end := strings.IndexByte(s, ']')
	if end < 0 {
		return e, fail(ReasonBadTimestamp, "unterminated [timestamp]")
	}
	t, err := time.Parse(TimeLayout, s[1:end])
	if err != nil {
		return e, failValue(ReasonBadTimestamp, "bad timestamp", s[1:end])
	}
	e.Time = t
	s = strings.TrimLeft(s[end+1:], " ")

	if e.Request, s, ok = quoted(s); !ok {
		return e, fail(ReasonBadRequestLine, "missing or unterminated \"request\" field")
	}
	if parts := strings.Fields(e.Request); len(parts) == 3 && isToken(parts[0]) && strings.HasPrefix(parts[2], "HTTP/") {
		e.Method, e.Target, e.Protocol = parts[0], parts[1], parts[2]
	}

	var f string
	if f, s, ok = word(s); !ok {
		return e, fail(ReasonBadStatus, "missing status")
	}
	if len(f) != 3 || !digits(f) || f[0] == '0' {
		return e, failValue(ReasonBadStatus, "bad status", f)
	}
	e.Status, _ = strconv.Atoi(f)

	if f, s, ok = word(s); !ok {
		return e, fail(ReasonBadBytes, "missing bytes")
	}
	if f != "-" {
		if !digits(f) {
			return e, failValue(ReasonBadBytes, "bad bytes", f)
		}
		if e.Bytes, err = strconv.ParseInt(f, 10, 64); err != nil {
			return e, failValue(ReasonBadBytes, "bad bytes", f)
		}
	}

	// Common Log Format ends here.
	if strings.TrimSpace(s) == "" {
		return e, nil
	}
	e.Combined = true
	if e.Referer, s, ok = quoted(s); !ok {
		return e, fail(ReasonBadReferer, "malformed \"referer\" field")
	}
	if strings.TrimSpace(s) != "" {
		if e.UserAgent, _, ok = quoted(s); !ok {
			return e, fail(ReasonBadUserAgent, "malformed \"user-agent\" field")
		}
	}
	if e.Referer == "-" {
		e.Referer = ""
	}
	if e.UserAgent == "-" {
		e.UserAgent = ""
	}
	return e, nil
}

// word returns the next space-separated field and the rest of s.
func word(s string) (field, rest string, ok bool) {
	s = strings.TrimLeft(s, " ")
	if s == "" {
		return "", "", false
	}
	i := strings.IndexByte(s, ' ')
	if i < 0 {
		return s, "", true
	}
	return s[:i], s[i+1:], true
}

// quoted returns the content of the next double-quoted field and the rest of
// s. Inside the quotes, Apache escapes " and \ with a backslash; NGINX writes
// them as \x22 and \x5C. Both are decoded; other escapes, such as NGINX's
// \xHH for control and non-ASCII bytes, are kept as written so that reports
// never print raw control characters.
func quoted(s string) (field, rest string, ok bool) {
	s = strings.TrimLeft(s, " ")
	if !strings.HasPrefix(s, `"`) {
		return "", "", false
	}
	// Fast path: no backslash before the closing quote, so no copy is needed.
	for i := 1; i < len(s); i++ {
		if s[i] == '"' {
			return s[1:i], s[i+1:], true
		}
		if s[i] == '\\' {
			break
		}
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			return b.String(), s[i+1:], true
		case c == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\'):
			b.WriteByte(s[i+1])
			i++
		case c == '\\' && i+3 < len(s) && s[i+1] == 'x' && (s[i+2:i+4] == "22" || strings.EqualFold(s[i+2:i+4], "5c")):
			if s[i+2:i+4] == "22" {
				b.WriteByte('"')
			} else {
				b.WriteByte('\\')
			}
			i += 3
		default:
			b.WriteByte(c)
		}
	}
	return "", "", false
}

// digits reports whether s is a non-empty run of ASCII digits.
func digits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// isToken reports whether s looks like an HTTP method: upper-case letters,
// hyphens and underscores, as in every method in the IANA registry.
func isToken(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'A' || c > 'Z') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}
