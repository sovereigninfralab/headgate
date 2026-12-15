// SPDX-License-Identifier: Apache-2.0

// Package aggregate turns events into per-window metrics and baselines that
// rules test. Windows are tumbling (fixed, back to back) and aligned to the
// Unix epoch. Memory is bounded: each window holds at most MaxKeys keys, and
// events for keys past the cap are counted as overflow.
package aggregate

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/sovereigninfralab/headgate/internal/event"
)

// KeyKind is what a key groups requests by.
type KeyKind string

// The key kinds, in the order windows list them.
const (
	KindGlobal    KeyKind = "global"     // all requests; Value is empty
	KindClient    KeyKind = "client"     // event client_key
	KindPrefix    KeyKind = "prefix"     // client_prefix, or client_prefix_key when hashed
	KindUserAgent KeyKind = "user_agent" // the User-Agent header; "" when absent
	KindPathGroup KeyKind = "path_group" // the path group, such as /accounts/{n}
)

// Kinds lists the key kinds in order.
var Kinds = []KeyKind{KindGlobal, KindClient, KindPrefix, KindUserAgent, KindPathGroup}

// Key identifies what a Metrics counts.
type Key struct {
	Kind  KeyKind
	Value string
}

// maxUserAgent is the longest user agent kept in a key.
const maxUserAgent = 1024

// Config controls an Aggregator. Zero values take the defaults.
type Config struct {
	Window          time.Duration // window length; default 60s
	Lateness        int           // windows an event may arrive late; default 2, -1 for none
	MaxKeys         int           // keys per window, all kinds together; default 1,000,000
	DistinctExact   int           // distinct values counted exactly; default 64
	PathPatterns    []Pattern     // tried before DefaultPatterns
	StaticExt       []string      // default StaticExtensions
	BaselineWindows int           // N for medians and warm-up; default 60
	EWMAAlpha       float64       // default 2/(N+1)
	MaxBaselineKeys int           // path groups with a baseline; default 10,000
}

// Defaults.
const (
	DefaultWindow          = 60 * time.Second
	DefaultLateness        = 2
	DefaultMaxKeys         = 1_000_000
	DefaultBaselineWindows = 60
	DefaultMaxBaselineKeys = 10_000
)

// Window is one closed window.
type Window struct {
	Start, End time.Time
	Metrics    map[Key]*Metrics
	// Overflow counts, by kind, the events whose key could not be added
	// because the window already held MaxKeys keys.
	Overflow map[KeyKind]int64
	// Baselines holds, for the global key and each path group with a
	// baseline, the baseline from the windows before this one.
	Baselines map[Key]Baseline
}

// Global returns the window's global metrics.
func (w *Window) Global() *Metrics { return w.Metrics[Key{Kind: KindGlobal}] }

// Keys returns the window's keys sorted by kind (in Kinds order), then value.
func (w *Window) Keys() []Key {
	keys := make([]Key, 0, len(w.Metrics))
	for k := range w.Metrics {
		keys = append(keys, k)
	}
	rank := map[KeyKind]int{}
	for i, k := range Kinds {
		rank[k] = i
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Kind != keys[j].Kind {
			return rank[keys[i].Kind] < rank[keys[j].Kind]
		}
		return keys[i].Value < keys[j].Value
	})
	return keys
}

// Stats sum up a run.
type Stats struct {
	Events   int64             // events added
	Late     int64             // events dropped because their window had closed
	Overflow map[KeyKind]int64 // events not counted under a key, by kind, over all windows
	Windows  int64             // windows closed, including empty ones
	// BaselineDropped counts path groups seen after MaxBaselineKeys were
	// already tracked, once per window; they get no baseline.
	BaselineDropped int64
}

// Aggregator assigns events to windows. It is not safe for concurrent use.
type Aggregator struct {
	cfg       Config
	grouper   *Grouper
	open      map[int64]*Window // by window index (start / window length)
	keys      map[int64]int     // keys per open window
	next      int64             // index of the oldest window not yet closed
	started   bool
	watermark int64 // highest window index seen
	stats     Stats
	baselines *baselines
	groups    map[string]string // cache of path groups, cleared when full
}

// maxGroupCache bounds the path-group cache.
const maxGroupCache = 1 << 16

// New returns an Aggregator.
func New(cfg Config) (*Aggregator, error) {
	if cfg.Window == 0 {
		cfg.Window = DefaultWindow
	}
	if cfg.Window < time.Second || cfg.Window > 24*time.Hour || cfg.Window%time.Second != 0 {
		return nil, fmt.Errorf("window %v must be whole seconds from 1s to 24h", cfg.Window)
	}
	switch {
	case cfg.Lateness == 0:
		cfg.Lateness = DefaultLateness
	case cfg.Lateness < 0:
		cfg.Lateness = 0
	case cfg.Lateness > 100:
		return nil, errors.New("lateness must be at most 100 windows")
	}
	if cfg.MaxKeys == 0 {
		cfg.MaxKeys = DefaultMaxKeys
	}
	if cfg.MaxKeys < 1 {
		return nil, errors.New("max keys must be positive")
	}
	if cfg.DistinctExact == 0 {
		cfg.DistinctExact = DefaultDistinctExact
	}
	if cfg.StaticExt == nil {
		cfg.StaticExt = StaticExtensions
	}
	if cfg.BaselineWindows == 0 {
		cfg.BaselineWindows = DefaultBaselineWindows
	}
	if cfg.BaselineWindows < 2 || cfg.BaselineWindows > 10000 {
		return nil, errors.New("baseline windows must be from 2 to 10,000")
	}
	if cfg.EWMAAlpha == 0 {
		cfg.EWMAAlpha = 2 / float64(cfg.BaselineWindows+1)
	}
	if !(cfg.EWMAAlpha > 0 && cfg.EWMAAlpha <= 1) {
		return nil, errors.New("EWMA alpha must be above 0 and at most 1")
	}
	if cfg.MaxBaselineKeys == 0 {
		cfg.MaxBaselineKeys = DefaultMaxBaselineKeys
	}
	g, err := NewGrouper(cfg.PathPatterns)
	if err != nil {
		return nil, err
	}
	return &Aggregator{
		cfg:       cfg,
		grouper:   g,
		open:      map[int64]*Window{},
		keys:      map[int64]int{},
		stats:     Stats{Overflow: map[KeyKind]int64{}},
		baselines: newBaselines(cfg),
		groups:    map[string]string{},
	}, nil
}

// Config returns the configuration in use, with defaults filled in.
func (a *Aggregator) Config() Config { return a.cfg }

// Grouper returns the path grouper in use.
func (a *Aggregator) Grouper() *Grouper { return a.grouper }

// Stats returns the counts so far.
func (a *Aggregator) Stats() Stats {
	s := a.stats
	s.BaselineDropped = a.baselines.dropped
	s.Overflow = map[KeyKind]int64{}
	for k, v := range a.stats.Overflow {
		s.Overflow[k] = v
	}
	return s
}

func (a *Aggregator) index(t time.Time) int64 {
	w := int64(a.cfg.Window / time.Second)
	u := t.Unix()
	i := u / w
	if u < 0 && u%w != 0 {
		i--
	}
	return i
}

func (a *Aggregator) window(i int64) *Window {
	if w, ok := a.open[i]; ok {
		return w
	}
	start := time.Unix(i*int64(a.cfg.Window/time.Second), 0).UTC()
	w := &Window{Start: start, End: start.Add(a.cfg.Window), Metrics: map[Key]*Metrics{}, Overflow: map[KeyKind]int64{}}
	w.Metrics[Key{Kind: KindGlobal}] = &Metrics{}
	a.open[i] = w
	a.keys[i] = 1
	return w
}

// Add counts e and returns the windows that closed because of it, oldest
// first. A window closes once an event arrives more than Lateness windows
// after it. Events for windows that have closed are dropped and counted in
// Stats.Late.
func (a *Aggregator) Add(e event.Event) []*Window {
	i := a.index(e.Time)
	if !a.started {
		a.started, a.next, a.watermark = true, i, i
	}
	if i < a.next {
		a.stats.Late++
		return nil
	}
	a.stats.Events++
	w := a.window(i)

	group, ok := a.groups[e.Path]
	if !ok {
		group = a.grouper.Group(e.Path)
		if len(a.groups) >= maxGroupCache {
			clear(a.groups)
		}
		a.groups[e.Path] = group
	}
	static := e.Path != "" && isStatic(e.Path, a.cfg.StaticExt)
	ua := e.UserAgent
	if len(ua) > maxUserAgent {
		ua = ua[:maxUserAgent]
	}
	prefix := e.ClientPrefixKey
	if e.ClientPrefix.IsValid() {
		prefix = e.ClientPrefix.String()
	}
	for _, k := range []Key{{KindGlobal, ""}, {KindClient, e.ClientKey}, {KindPrefix, prefix}, {KindUserAgent, ua}, {KindPathGroup, group}} {
		if k.Kind == KindPrefix && k.Value == "" {
			continue // no prefix known
		}
		m, ok := w.Metrics[k]
		if !ok {
			if a.keys[i] >= a.cfg.MaxKeys {
				w.Overflow[k.Kind]++
				a.stats.Overflow[k.Kind]++
				continue
			}
			m = &Metrics{}
			w.Metrics[k] = m
			a.keys[i]++
		}
		m.add(&e, k.Kind, group, static, a.cfg.DistinctExact)
	}

	if i <= a.watermark {
		return nil
	}
	a.watermark = i
	return a.closeBefore(i - int64(a.cfg.Lateness))
}

// Advance moves time forward to t as if an event at t had arrived, without
// counting anything, and returns the windows that closed. It lets several
// Aggregators that each see part of a stream close windows together.
func (a *Aggregator) Advance(t time.Time) []*Window {
	i := a.index(t)
	if !a.started {
		a.started, a.next, a.watermark = true, i, i
		return nil
	}
	if i <= a.watermark {
		return nil
	}
	a.watermark = i
	return a.closeBefore(i - int64(a.cfg.Lateness))
}

// closeBefore closes every window with an index below limit, including
// empty windows in gaps, so baselines see the quiet periods too.
func (a *Aggregator) closeBefore(limit int64) []*Window {
	var out []*Window
	for ; a.next < limit; a.next++ {
		w := a.window(a.next)
		delete(a.open, a.next)
		delete(a.keys, a.next)
		a.baselines.observe(w)
		a.stats.Windows++
		out = append(out, w)
	}
	return out
}

// Flush closes all open windows and returns them, oldest first. The
// Aggregator can be used again afterwards; later events start a new run of
// windows but keep the baselines.
func (a *Aggregator) Flush() []*Window {
	if !a.started {
		return nil
	}
	out := a.closeBefore(a.watermark + 1)
	a.started = false
	return out
}
