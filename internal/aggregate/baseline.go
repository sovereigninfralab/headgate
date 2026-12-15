// SPDX-License-Identifier: Apache-2.0

package aggregate

import (
	"math"
	"sort"
)

// Baseline describes the usual request count per window of a key, from the
// windows before the current one.
type Baseline struct {
	EWMA    float64 // exponentially weighted moving average of requests per window
	Median  float64 // median of requests per window over the last N windows
	MAD     float64 // median absolute deviation from Median over the same windows
	Samples int     // windows seen, at most N for Median and MAD
	Warm    bool    // N windows have been seen; until then, do not trust the baseline
}

// RequestsPerSecond converts the EWMA to requests per second.
func (b Baseline) RequestsPerSecond(cfg Config) float64 {
	return b.EWMA / cfg.Window.Seconds()
}

type series struct {
	ewma  float64
	ring  []float64 // last N values
	pos   int
	count int // windows seen in total
}

func (s *series) push(v, alpha float64) {
	if s.count == 0 {
		s.ewma = v
	} else {
		s.ewma = alpha*v + (1-alpha)*s.ewma
	}
	if len(s.ring) < cap(s.ring) {
		s.ring = append(s.ring, v)
	} else {
		s.ring[s.pos] = v
		s.pos = (s.pos + 1) % len(s.ring)
	}
	s.count++
}

func (s *series) baseline(n int, scratch *[]float64) Baseline {
	if s.count == 0 {
		return Baseline{}
	}
	vals := append((*scratch)[:0], s.ring...)
	*scratch = vals
	sort.Float64s(vals)
	med := median(vals)
	for i, v := range vals {
		vals[i] = math.Abs(v - med)
	}
	sort.Float64s(vals)
	return Baseline{EWMA: s.ewma, Median: med, MAD: median(vals), Samples: len(s.ring), Warm: s.count >= n}
}

func median(sorted []float64) float64 {
	n := len(sorted)
	if n%2 == 1 {
		return sorted[n/2]
	}
	return (sorted[n/2-1] + sorted[n/2]) / 2
}

// baselines keeps a series for the global key and for up to MaxBaselineKeys
// path groups. Path groups are added as they first appear; once the limit
// is reached, new ones get no baseline. A tracked path group that is absent
// from a window counts 0 requests for it.
type baselines struct {
	n, max  int
	alpha   float64
	series  map[Key]*series
	order   []Key // tracked keys in the order they were added, for determinism
	scratch []float64
	dropped int64 // path groups not tracked because of the limit
}

func newBaselines(cfg Config) *baselines {
	return &baselines{n: cfg.BaselineWindows, max: cfg.MaxBaselineKeys, alpha: cfg.EWMAAlpha, series: map[Key]*series{}}
}

func (b *baselines) track(k Key) *series {
	s, ok := b.series[k]
	if !ok {
		s = &series{ring: make([]float64, 0, b.n)}
		b.series[k] = s
		b.order = append(b.order, k)
	}
	return s
}

// observe attaches the current baselines to w, then adds w's counts.
func (b *baselines) observe(w *Window) {
	w.Baselines = map[Key]Baseline{}
	global := Key{Kind: KindGlobal}
	b.track(global)
	for _, k := range w.Keys() {
		if k.Kind != KindPathGroup {
			continue
		}
		if _, ok := b.series[k]; !ok {
			if len(b.series)-1 >= b.max {
				b.dropped++
				continue
			}
			b.track(k)
		}
	}
	for _, k := range b.order {
		s := b.series[k]
		if s.count > 0 {
			w.Baselines[k] = s.baseline(b.n, &b.scratch)
		}
		v := 0.0
		if m := w.Metrics[k]; m != nil {
			v = float64(m.Requests)
		}
		s.push(v, b.alpha)
	}
}
