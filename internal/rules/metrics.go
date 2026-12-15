// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sovereigninfralab/headgate/internal/aggregate"
)

// Metric is a value a condition can test, computed from one key's metrics
// in one window.
type Metric struct {
	Name        string
	Description string
	Ratio       bool   // a share from 0 to 1
	Needs       string // a field the input must have, such as "duration"
	value       func(m *aggregate.Metrics, w *aggregate.Window) float64
}

var metrics = map[string]Metric{}

func ratio(n, d int64) float64 {
	if d == 0 {
		return 0
	}
	return float64(n) / float64(d)
}

func addMetric(m Metric) { metrics[m.Name] = m }

func durationName(d time.Duration) string {
	if d%time.Second == 0 {
		return fmt.Sprintf("%ds", d/time.Second)
	}
	return fmt.Sprintf("%dms", d/time.Millisecond)
}

func init() {
	type M = aggregate.Metrics
	type W = aggregate.Window
	addMetric(Metric{Name: "requests", Description: "Requests in the window.",
		value: func(m *M, _ *W) float64 { return float64(m.Requests) }})
	addMetric(Metric{Name: "requests_per_second", Description: "Requests divided by the window length in seconds.",
		value: func(m *M, w *W) float64 { return float64(m.Requests) / w.End.Sub(w.Start).Seconds() }})
	addMetric(Metric{Name: "bytes", Description: "Response body bytes.",
		value: func(m *M, _ *W) float64 { return float64(m.Bytes) }})
	addMetric(Metric{Name: "malformed", Description: "Requests whose request line could not be parsed.",
		value: func(m *M, _ *W) float64 { return float64(m.Malformed) }})
	addMetric(Metric{Name: "malformed_ratio", Ratio: true, Description: "Share of requests whose request line could not be parsed.",
		value: func(m *M, _ *W) float64 { return ratio(m.Malformed, m.Requests) }})
	addMetric(Metric{Name: "static_ratio", Ratio: true, Description: "Share of requests for static assets.",
		value: func(m *M, _ *W) float64 { return m.StaticRatio() }})
	addMetric(Metric{Name: "distinct_paths", Description: "Distinct paths (estimated above 64).",
		value: func(m *M, _ *W) float64 { return float64(m.Paths.Count()) }})
	addMetric(Metric{Name: "distinct_path_groups", Description: "Distinct path groups (estimated above 64).",
		value: func(m *M, _ *W) float64 { return float64(m.PathGroups.Count()) }})
	addMetric(Metric{Name: "distinct_clients", Description: "Distinct clients (estimated above 64). Always 0 for the client subject.",
		value: func(m *M, _ *W) float64 { return float64(m.Clients.Count()) }})
	addMetric(Metric{Name: "mean_gap_seconds", Description: "Mean time between requests, in seconds.",
		value: func(m *M, _ *W) float64 { return m.MeanGap().Seconds() }})
	addMetric(Metric{Name: "gap_spread_seconds", Description: "Standard deviation of the time between requests, in seconds.",
		value: func(m *M, _ *W) float64 { return m.GapSpread().Seconds() }})
	for i, c := range aggregate.StatusClasses {
		what := "status " + c
		if c == "other" {
			what = "a status outside 100 to 599"
		}
		addMetric(Metric{Name: "status_" + c, Description: fmt.Sprintf("Responses with %s.", what),
			value: func(m *M, _ *W) float64 { return float64(m.Status[i]) }})
		addMetric(Metric{Name: "status_" + c + "_ratio", Ratio: true, Description: fmt.Sprintf("Share of responses with %s.", what),
			value: func(m *M, _ *W) float64 { return ratio(m.Status[i], m.Requests) }})
	}
	for i, meth := range aggregate.Methods {
		n := strings.ToLower(meth)
		what := "method " + meth
		if meth == "OTHER" {
			what = "any other method"
		}
		addMetric(Metric{Name: "method_" + n, Description: fmt.Sprintf("Requests with %s.", what),
			value: func(m *M, _ *W) float64 { return float64(m.Methods[i]) }})
		addMetric(Metric{Name: "method_" + n + "_ratio", Ratio: true, Description: fmt.Sprintf("Share of requests with %s.", what),
			value: func(m *M, _ *W) float64 { return ratio(m.Methods[i], m.Requests) }})
	}
	addMetric(Metric{Name: "duration_count", Needs: FieldDuration, Description: "Requests with a recorded duration.",
		value: func(m *M, _ *W) float64 { return float64(m.DurationCount) }})
	for j, b := range aggregate.DurationBounds {
		addMetric(Metric{Name: "duration_over_" + durationName(b) + "_ratio", Ratio: true, Needs: FieldDuration,
			Description: fmt.Sprintf("Share of requests with a recorded duration that took longer than %v.", b),
			value: func(m *M, _ *W) float64 {
				var n int64
				for _, c := range m.Durations[j+1:] {
					n += c
				}
				return ratio(n, m.DurationCount)
			}})
	}
}

// Metrics returns the metrics conditions can test, sorted by name.
func Metrics() []Metric {
	out := make([]Metric, 0, len(metrics))
	for _, m := range metrics {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
