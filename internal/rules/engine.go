// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/sovereigninfralab/headgate/internal/aggregate"
	"github.com/sovereigninfralab/headgate/internal/event"
	"github.com/sovereigninfralab/headgate/internal/findings"
)

// EngineConfig controls an Engine.
type EngineConfig struct {
	Aggregate       aggregate.Config
	HeadgateVersion string
}

// RuleStats sum up one rule over a run.
type RuleStats struct {
	ID       string
	Version  int
	Findings int64
	// Suppressed counts matches not reported because the same subject
	// matched within the rule's cooldown.
	Suppressed int64
	// SkippedWindows counts windows the rule was not evaluated in because a
	// field it requires had not been seen in the input yet.
	SkippedWindows int64
	// Missing lists required fields never seen in the input. A rule with
	// missing fields was skipped for the whole run.
	Missing []string
}

// Summary sums up a run.
type Summary struct {
	Rules    []RuleStats // in the order the rules were given
	Events   int64
	Late     int64
	Windows  int64
	Overflow map[aggregate.KeyKind]int64 // events not counted under a key, by kind, over all rule groups
}

// Skipped returns the rules that were not evaluated because the input
// lacked fields they require.
func (s Summary) Skipped() []RuleStats {
	var out []RuleStats
	for _, r := range s.Rules {
		if len(r.Missing) > 0 {
			out = append(out, r)
		}
	}
	return out
}

// group is the rules that count the same requests, with their aggregator.
type group struct {
	sel   selector
	agg   *aggregate.Aggregator
	rules []int
}

// maxCooldownSubjects bounds the cooldown table of each rule; past it,
// expired entries are removed.
const maxCooldownSubjects = 100_000

// Engine evaluates rules on a stream of events. It is not safe for
// concurrent use.
type Engine struct {
	cfg      EngineConfig
	rules    []*Rule
	groups   []*group
	grouper  *aggregate.Grouper
	fields   map[string]bool
	stats    []RuleStats
	until    []map[findings.Subject]time.Time // cooldown end per rule and subject
	events   int64
	groupBuf map[string]string
}

// NewEngine returns an Engine for rules. The rules must have come from
// Parse or Load.
func NewEngine(rules []*Rule, cfg EngineConfig) (*Engine, error) {
	if cfg.HeadgateVersion == "" {
		cfg.HeadgateVersion = "dev"
	}
	e := &Engine{cfg: cfg, rules: rules, fields: map[string]bool{}}
	g, err := aggregate.NewGrouper(cfg.Aggregate.PathPatterns)
	if err != nil {
		return nil, err
	}
	e.grouper = g
	byKey := map[string]*group{}
	for i, r := range rules {
		gr, ok := byKey[r.sel.key]
		if !ok {
			agg, err := aggregate.New(cfg.Aggregate)
			if err != nil {
				return nil, err
			}
			gr = &group{sel: r.sel, agg: agg}
			byKey[r.sel.key] = gr
			e.groups = append(e.groups, gr)
		}
		gr.rules = append(gr.rules, i)
		e.stats = append(e.stats, RuleStats{ID: r.ID, Version: r.Version})
		e.until = append(e.until, map[findings.Subject]time.Time{})
	}
	return e, nil
}

// Add counts ev and returns the findings from windows that closed because
// of it, sorted by window, rule ID and subject.
func (e *Engine) Add(ev event.Event) []findings.Finding {
	e.events++
	if ev.Duration != nil {
		e.fields[FieldDuration] = true
	}
	if ev.SourceFormat == event.FormatCombined {
		e.fields[FieldUserAgent] = true
		e.fields[FieldReferrer] = true
	}
	var pg string
	grouped := false
	var out []findings.Finding
	for _, g := range e.groups {
		var closed []*aggregate.Window
		match := g.sel.all()
		if !match {
			if !grouped && len(g.sel.groups) > 0 {
				pg, grouped = e.grouper.Group(ev.Path), true
			}
			match = g.sel.match(&ev, pg)
		}
		if match {
			closed = g.agg.Add(ev)
		} else {
			closed = g.agg.Advance(ev.Time)
		}
		for _, w := range closed {
			out = e.evaluate(g, w, out)
		}
	}
	sortFindings(out)
	return out
}

// Flush closes all windows and returns the remaining findings.
func (e *Engine) Flush() []findings.Finding {
	var out []findings.Finding
	for _, g := range e.groups {
		for _, w := range g.agg.Flush() {
			out = e.evaluate(g, w, out)
		}
	}
	sortFindings(out)
	return out
}

// Summary returns the counts so far.
func (e *Engine) Summary() Summary {
	s := Summary{Events: e.events, Overflow: map[aggregate.KeyKind]int64{}}
	for i, g := range e.groups {
		st := g.agg.Stats()
		if i == 0 {
			s.Late, s.Windows = st.Late, st.Windows
		}
		for k, v := range st.Overflow {
			s.Overflow[k] += v
		}
	}
	for i, r := range e.rules {
		rs := e.stats[i]
		rs.Missing = nil
		for _, f := range r.Requires {
			if !e.fields[f] {
				rs.Missing = append(rs.Missing, f)
			}
		}
		s.Rules = append(s.Rules, rs)
	}
	return s
}

func sortFindings(fs []findings.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if !a.WindowStart.Equal(b.WindowStart) {
			return a.WindowStart.Before(b.WindowStart)
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Subject.Type != b.Subject.Type {
			return a.Subject.Type < b.Subject.Type
		}
		return a.Subject.Value < b.Subject.Value
	})
}

var kindOf = map[findings.SubjectType]aggregate.KeyKind{
	findings.SubjectClient:    aggregate.KindClient,
	findings.SubjectPrefix:    aggregate.KindPrefix,
	findings.SubjectPathGroup: aggregate.KindPathGroup,
	findings.SubjectGlobal:    aggregate.KindGlobal,
}

func (e *Engine) evaluate(g *group, w *aggregate.Window, out []findings.Finding) []findings.Finding {
	var keys []aggregate.Key
	for _, ri := range g.rules {
		r := e.rules[ri]
		ready := true
		for _, f := range r.Requires {
			ready = ready && e.fields[f]
		}
		if !ready {
			e.stats[ri].SkippedWindows++
			continue
		}
		if keys == nil {
			keys = w.Keys()
		}
		kind := kindOf[r.Subject]
		for _, k := range keys {
			if k.Kind != kind {
				continue
			}
			m := w.Metrics[k]
			if m.Requests < r.MinRequests {
				continue
			}
			b, haveBaseline := w.Baselines[k]
			ev, ok := r.test(m, w, b, haveBaseline)
			if !ok {
				continue
			}
			subj := findings.Subject{Type: r.Subject, Value: k.Value}
			if until, ok := e.until[ri][subj]; ok && w.Start.Before(until) {
				e.stats[ri].Suppressed++
				continue
			}
			if r.cooldown > 0 {
				if len(e.until[ri]) >= maxCooldownSubjects {
					for s, t := range e.until[ri] {
						if !w.Start.Before(t) {
							delete(e.until[ri], s)
						}
					}
				}
				e.until[ri][subj] = w.End.Add(r.cooldown)
			}
			f := findings.New(r.ID, r.Version, r.Severity, r.Title, w.Start, w.End, subj, e.cfg.HeadgateVersion)
			f.Evidence = ev
			for _, line := range m.Samples[:m.NSamples] {
				f.Samples = append(f.Samples, findings.LineRef{Line: line})
			}
			f.SuggestedActions = append(f.SuggestedActions, r.SuggestedActions...)
			e.stats[ri].Findings++
			out = append(out, f)
		}
	}
	return out
}

// test evaluates r's conditions on m. It returns the evidence: for each
// condition, the observed value and the threshold it was compared with.
func (r *Rule) test(m *aggregate.Metrics, w *aggregate.Window, b aggregate.Baseline, haveBaseline bool) (map[string]findings.Measure, bool) {
	ev := map[string]findings.Measure{}
	matched := false
	for i, c := range r.Conditions {
		obs := metrics[c.Metric].value(m, w)
		var thr float64
		var ok bool
		if c.Baseline != nil {
			if !haveBaseline || !b.Warm {
				ok = false
				thr = math.NaN()
			} else {
				thr, ok = 0, true
				if c.Baseline.EWMAMultiple > 0 {
					t := b.EWMA * c.Baseline.EWMAMultiple
					thr = math.Max(thr, t)
					ok = ok && obs > t
				}
				if c.Baseline.MADAboveMedian > 0 {
					t := b.Median + c.Baseline.MADAboveMedian*b.MAD
					thr = math.Max(thr, t)
					ok = ok && obs > t
				}
			}
		} else {
			thr = *c.Value
			switch c.Op {
			case ">":
				ok = obs > thr
			case ">=":
				ok = obs >= thr
			case "<":
				ok = obs < thr
			case "<=":
				ok = obs <= thr
			}
		}
		if r.Match == "all" && !ok {
			return nil, false
		}
		if ok {
			matched = true
			name := c.Metric
			if _, dup := ev[name]; dup {
				name = fmt.Sprintf("%s.%d", c.Metric, i)
			}
			ev[name] = findings.Measure{Observed: round(obs), Threshold: round(thr)}
		}
	}
	return ev, matched
}

// round keeps evidence readable and stable: 6 significant decimals.
func round(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*1e6) / 1e6
}
