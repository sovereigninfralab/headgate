// SPDX-License-Identifier: Apache-2.0

// Package summary aggregates parsed access log lines into a traffic summary:
// volumes, status codes, methods, and the top clients, paths and user agents.
package summary

import (
	"errors"
	"math"
	"sort"
	"strconv"
	"time"

	"github.com/sovereigninfralab/headgate/internal/accesslog"
	"github.com/sovereigninfralab/headgate/internal/anonymize"
)

// Schema identifies the JSON report format. It changes only when a field is
// removed or changes meaning; new fields may be added within a version.
const Schema = "headgate.summary/v1"

// MaxExamples is how many unparsed lines are listed by input and line number.
const MaxExamples = 5

// NoUserAgent labels requests that sent no User-Agent header.
const NoUserAgent = "(none)"

// Options control what the summary contains.
type Options struct {
	Top       int  // entries kept in each top list; values below 1 mean 10
	Anonymize bool // shorten client addresses (see package anonymize)
}

// Summarizer accumulates log lines. The zero value is not usable; call New.
type Summarizer struct {
	opts      Options
	inputs    []string
	lines     int
	requests  int
	unparsed  int
	reasons   map[string]int
	examples  []LineRef
	first     time.Time
	last      time.Time
	bytes     int64
	malformed int
	classes   map[string]int
	status    map[string]int
	methods   map[string]int
	clients   map[string]int
	paths     map[string]int
	agents    map[string]int
	minutes   map[int64]int // requests per minute, keyed by Unix minute
}

// New returns an empty Summarizer.
func New(opts Options) *Summarizer {
	if opts.Top < 1 {
		opts.Top = 10
	}
	return &Summarizer{
		opts:    opts,
		reasons: map[string]int{},
		classes: map[string]int{},
		status:  map[string]int{},
		methods: map[string]int{},
		clients: map[string]int{},
		paths:   map[string]int{},
		agents:  map[string]int{},
		minutes: map[int64]int{},
	}
}

// AddInput records the name of an input, in the order inputs are read.
func (s *Summarizer) AddInput(name string) { s.inputs = append(s.inputs, name) }

// AddLine parses and counts one line. input and lineNo identify the line in
// the report if it cannot be parsed. Blank lines are ignored.
func (s *Summarizer) AddLine(input string, lineNo int, line string) {
	e, err := accesslog.Parse(line)
	if errors.Is(err, accesslog.ErrEmpty) {
		return
	}
	var pe *accesslog.ParseError
	if errors.As(err, &pe) {
		s.AddUnparsed(input, lineNo, string(pe.Reason), pe.Detail)
		return
	}
	if err != nil {
		s.AddUnparsed(input, lineNo, "other", err.Error())
		return
	}
	s.AddEntry(e)
}

// AddEntry counts one parsed line.
func (s *Summarizer) AddEntry(e accesslog.Entry) {
	s.lines++
	s.Add(e)
}

// AddUnparsed counts a line that could not be read or parsed. reason is a
// short code such as "bad_timestamp" (see accesslog.Reason); msg says more.
func (s *Summarizer) AddUnparsed(input string, lineNo int, reason, msg string) {
	s.lines++
	s.unparsed++
	s.reasons[reason]++
	if len(s.examples) < MaxExamples {
		s.examples = append(s.examples, LineRef{Input: input, Line: lineNo, Reason: reason, Error: msg})
	}
}

// Add counts one parsed entry.
func (s *Summarizer) Add(e accesslog.Entry) {
	s.requests++
	t := e.Time.UTC()
	if s.first.IsZero() || t.Before(s.first) {
		s.first = t
	}
	if t.After(s.last) {
		s.last = t
	}
	s.minutes[t.Unix()/60]++
	s.bytes += e.Bytes

	s.classes[statusClass(e.Status)]++
	s.status[strconv.Itoa(e.Status)]++

	client := e.Client
	if s.opts.Anonymize {
		client = anonymize.Client(client)
	}
	s.clients[client]++

	ua := e.UserAgent
	if ua == "" {
		ua = NoUserAgent
	}
	s.agents[ua]++

	if e.Malformed() {
		s.malformed++
		return
	}
	s.methods[e.Method]++
	s.paths[e.Path()]++
}

func statusClass(code int) string {
	if code >= 100 && code < 600 {
		return strconv.Itoa(code/100) + "xx"
	}
	return "other"
}

// LineRef points to a line that could not be parsed.
type LineRef struct {
	Input  string `json:"input"`
	Line   int    `json:"line"`
	Error  string `json:"error"`
	Reason string `json:"reason"`
}

// Item is one entry of a top list.
type Item struct {
	Value    string  `json:"value"`
	Requests int     `json:"requests"`
	Share    float64 `json:"share"` // fraction of all requests, rounded to 4 decimal places
}

// Minute is a one-minute interval and its request count.
type Minute struct {
	Start    time.Time `json:"start"`
	Requests int       `json:"requests"`
}

// Report is the result of a summary. Its JSON form is the documented output
// of "headgate summarize -format json".
type Report struct {
	Schema           string         `json:"schema"`
	Inputs           []string       `json:"inputs"`
	Lines            int            `json:"lines"`
	Requests         int            `json:"requests"`
	UnparsedLines    int            `json:"unparsed_lines"`
	UnparsedExamples []LineRef      `json:"unparsed_examples"`
	UnparsedReasons  map[string]int `json:"unparsed_by_reason"`
	FirstRequest     *time.Time     `json:"first_request"`
	LastRequest      *time.Time     `json:"last_request"`
	BytesSent        int64          `json:"bytes_sent"`
	Malformed        int            `json:"malformed_requests"`
	Anonymized       bool           `json:"anonymized"`
	PeakMinute       *Minute        `json:"peak_minute"`
	AveragePerMinute float64        `json:"average_requests_per_minute"`
	StatusClasses    map[string]int `json:"status_classes"`
	TopStatus        []Item         `json:"top_status"`
	TopMethods       []Item         `json:"top_methods"`
	TopClients       []Item         `json:"top_clients"`
	TopPaths         []Item         `json:"top_paths"`
	TopUserAgents    []Item         `json:"top_user_agents"`
}

// Report returns the summary of everything added so far.
func (s *Summarizer) Report() Report {
	r := Report{
		Schema:           Schema,
		Inputs:           append([]string{}, s.inputs...),
		Lines:            s.lines,
		Requests:         s.requests,
		UnparsedLines:    s.unparsed,
		UnparsedExamples: append([]LineRef{}, s.examples...),
		UnparsedReasons:  map[string]int{},
		BytesSent:        s.bytes,
		Malformed:        s.malformed,
		Anonymized:       s.opts.Anonymize,
		StatusClasses:    map[string]int{},
		TopStatus:        s.top(s.status),
		TopMethods:       s.top(s.methods),
		TopClients:       s.top(s.clients),
		TopPaths:         s.top(s.paths),
		TopUserAgents:    s.top(s.agents),
	}
	for k, v := range s.reasons {
		r.UnparsedReasons[k] = v
	}
	for k, v := range s.classes {
		r.StatusClasses[k] = v
	}
	if s.requests == 0 {
		return r
	}
	first, last := s.first, s.last
	r.FirstRequest, r.LastRequest = &first, &last

	var peak Minute
	for m, n := range s.minutes {
		start := time.Unix(m*60, 0).UTC()
		if n > peak.Requests || (n == peak.Requests && start.Before(peak.Start)) {
			peak = Minute{Start: start, Requests: n}
		}
	}
	r.PeakMinute = &peak
	span := s.last.Unix()/60 - s.first.Unix()/60 + 1
	r.AveragePerMinute = round(float64(s.requests)/float64(span), 2)
	return r
}

// top returns the Options.Top most frequent keys, most frequent first, ties
// broken by key so output is stable.
func (s *Summarizer) top(counts map[string]int) []Item {
	items := make([]Item, 0, len(counts))
	for k, n := range counts {
		items = append(items, Item{Value: k, Requests: n})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Requests != items[j].Requests {
			return items[i].Requests > items[j].Requests
		}
		return items[i].Value < items[j].Value
	})
	if len(items) > s.opts.Top {
		items = items[:s.opts.Top]
	}
	for i := range items {
		items[i].Share = round(float64(items[i].Requests)/float64(s.requests), 4)
	}
	return items
}

func round(x float64, places int) float64 {
	p := math.Pow(10, float64(places))
	return math.Round(x*p) / p
}
