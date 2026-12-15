// SPDX-License-Identifier: Apache-2.0

package aggregate

import (
	"math"
	"time"

	"github.com/sovereigninfralab/headgate/internal/event"
)

// Methods counted by name; any other method counts as OTHER.
var Methods = []string{"GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS", "OTHER"}

func methodIndex(m string) int {
	for i, n := range Methods[:len(Methods)-1] {
		if m == n {
			return i
		}
	}
	return len(Methods) - 1
}

// StatusClasses are the labels of Metrics.Status: 1xx to 5xx, then other.
var StatusClasses = []string{"1xx", "2xx", "3xx", "4xx", "5xx", "other"}

func statusIndex(code int) int {
	if code >= 100 && code < 600 {
		return code/100 - 1
	}
	return 5
}

// DurationBounds are the upper bounds of the duration histogram buckets.
// A last bucket counts everything above the highest bound.
var DurationBounds = []time.Duration{
	10 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 250 * time.Millisecond,
	500 * time.Millisecond, time.Second, 2500 * time.Millisecond, 5 * time.Second, 10 * time.Second,
}

// MaxSamples is how many source line numbers a Metrics keeps.
const MaxSamples = 5

// Metrics are the counts for one key in one window.
type Metrics struct {
	Requests   int64
	Status     [6]int64 // by StatusClasses
	Methods    [8]int64 // by Methods
	Bytes      int64
	Static     int64 // requests for static assets
	Malformed  int64 // requests whose request line could not be parsed
	Paths      Distinct
	PathGroups Distinct
	Clients    Distinct // distinct client keys; not counted for client keys themselves

	// Samples are the source line numbers of the first requests counted.
	Samples  [MaxSamples]int64
	NSamples int

	// Time between requests, from the first and last request time and, for
	// the spread, the gaps between requests in the order they were read.
	first, last time.Time
	prev        time.Time
	gapN        int64
	gapMean     float64 // Welford running mean of gaps, seconds
	gapM2       float64

	// Durations, when the log has them.
	DurationCount int64
	Durations     [10]int64 // by DurationBounds, then one more bucket
}

func (m *Metrics) add(e *event.Event, kind KeyKind, group string, static bool, exact int) {
	t, status, method, bytes, path, d := e.Time, e.Status, e.Method, e.BytesSent, e.Path, e.Duration
	m.Requests++
	if m.NSamples < MaxSamples && e.SourceLine > 0 {
		m.Samples[m.NSamples] = e.SourceLine
		m.NSamples++
	}
	if kind != KindClient {
		m.Clients.Add(e.ClientKey, exact)
	}
	m.Status[statusIndex(status)]++
	if method == "" {
		m.Malformed++
	} else {
		m.Methods[methodIndex(method)]++
	}
	m.Bytes += bytes
	if static {
		m.Static++
	}
	if path != "" {
		m.Paths.Add(path, exact)
	}
	m.PathGroups.Add(group, exact)

	if m.Requests == 1 {
		m.first, m.last = t, t
	} else {
		if t.Before(m.first) {
			m.first = t
		}
		if t.After(m.last) {
			m.last = t
		}
		gap := t.Sub(m.prev).Seconds()
		if gap < 0 { // read out of order: the gap is not known, so count it as zero
			gap = 0
		}
		m.gapN++
		delta := gap - m.gapMean
		m.gapMean += delta / float64(m.gapN)
		m.gapM2 += delta * (gap - m.gapMean)
	}
	m.prev = t

	if d != nil {
		m.DurationCount++
		i := len(DurationBounds)
		for j, b := range DurationBounds {
			if *d <= b {
				i = j
				break
			}
		}
		m.Durations[i]++
	}
}

// StaticRatio is the share of requests for static assets, from 0 to 1.
func (m *Metrics) StaticRatio() float64 {
	if m.Requests == 0 {
		return 0
	}
	return float64(m.Static) / float64(m.Requests)
}

// MeanGap is the mean time between requests: the span from the first to the
// last request divided by the number of gaps. It does not depend on the
// order requests were read in. Zero for fewer than two requests.
func (m *Metrics) MeanGap() time.Duration {
	if m.Requests < 2 {
		return 0
	}
	return m.last.Sub(m.first) / time.Duration(m.Requests-1)
}

// GapSpread is the standard deviation of the time between requests, taken
// over the gaps in the order requests were read; a gap from a request read
// out of time order counts as zero. Zero for fewer than three requests.
func (m *Metrics) GapSpread() time.Duration {
	if m.gapN < 2 {
		return 0
	}
	return time.Duration(math.Sqrt(m.gapM2/float64(m.gapN-1)) * float64(time.Second))
}
