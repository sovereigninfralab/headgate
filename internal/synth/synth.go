// SPDX-License-Identifier: Apache-2.0

// Package synth generates synthetic, labeled access logs for tests,
// evaluation and demos. Nothing in its output comes from real traffic: sites
// are under example.com, addresses come from documentation and private
// ranges, and network operators are fictional (see netmap.go).
//
// Output is a pure function of the configuration: the same seed, profile,
// attack mix, time range and size give byte-identical files.
//
// Traffic is produced by actors (a browsing session, a crawler, an attack)
// that each act at increasing times. A heap runs them in time order, so the
// log is written in order as a stream, whatever its size.
package synth

import (
	"bufio"
	"container/heap"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"strconv"
	"time"
)

// LabelsSchema identifies the format of labels.jsonl records.
const LabelsSchema = "headgate.labels/v1alpha1"

// Config controls one run.
type Config struct {
	Seed     uint64
	Start    time.Time     // first possible request; converted to UTC
	Duration time.Duration // length of the time range
	Profile  *Profile
	Mix      *Mix  // nil or empty: benign traffic only
	Bytes    int64 // target log size; 0 uses the profile's rates as written
}

// MaxDuration is the longest time range accepted.
const MaxDuration = 31 * 24 * time.Hour

// Stats describes what Generate wrote.
type Stats struct {
	Lines        int64 // log lines
	Bytes        int64 // log bytes
	AttackLines  int64 // lines labeled as an attack
	LabelRecords int64 // records in labels.jsonl
	Scale        float64
}

// Generate writes the log to logw and its labels to labelw, as JSON lines.
// When cfg.Bytes is set, benign session rates are scaled so the log comes
// out close to that size (within a few percent at sizes over a few MB); the
// scale is found by a first, discarded run.
func Generate(cfg Config, logw, labelw io.Writer) (Stats, error) {
	if err := cfg.Validate(); err != nil {
		return Stats{}, err
	}
	scale := 1.0
	if cfg.Bytes > 0 {
		var err error
		if scale, err = calibrate(cfg); err != nil {
			return Stats{}, err
		}
	}
	return run(cfg, scale, logw, labelw)
}

// WriteNetmap writes the synthetic network map as JSON.
func WriteNetmap(w io.Writer) error { return writeNetmap(w) }

// Validate reports whether cfg can be generated.
func (cfg *Config) Validate() error {
	if cfg.Profile == nil {
		return errors.New("no profile")
	}
	if cfg.Duration <= 0 || cfg.Duration > MaxDuration {
		return fmt.Errorf("duration must be more than 0 and at most %v", MaxDuration)
	}
	if cfg.Start.Year() < 1970 || cfg.Start.Year() > 9999 {
		return errors.New("start must be between 1970 and 9999")
	}
	if cfg.Bytes < 0 {
		return errors.New("bytes must not be negative")
	}
	if cfg.Mix != nil {
		for _, a := range cfg.Mix.Attacks {
			if _, _, err := cfg.window(a); err != nil {
				return err
			}
		}
	}
	return nil
}

// window returns an attack's start and end in milliseconds from cfg.Start.
func (cfg *Config) window(a Attack) (start, end int64, err error) {
	total := cfg.Duration.Milliseconds()
	at := func(s string, zeroOK bool) (int64, error) {
		frac, d, err := parseOffset(s, zeroOK)
		if err != nil {
			return 0, err
		}
		if d > 0 {
			return d.Milliseconds(), nil
		}
		return int64(frac * float64(total)), nil
	}
	if start, err = at(a.Start, true); err != nil {
		return 0, 0, fmt.Errorf("attack %s: start: %w", a.ID, err)
	}
	length, err := at(a.Duration, false)
	if err != nil {
		return 0, 0, fmt.Errorf("attack %s: duration: %w", a.ID, err)
	}
	if start >= total {
		return 0, 0, fmt.Errorf("attack %s starts at or after the end of the %v time range", a.ID, cfg.Duration)
	}
	return start, min(start+max(length, 1), total), nil
}

// calibrate finds the benign scale that brings the log close to cfg.Bytes.
// Log size is close to linear in the scale, so two short trial runs fix the
// fixed part (attacks, crawler, uptime) and the per-scale part.
func calibrate(cfg Config) (float64, error) {
	const probe = 1.0
	fixed, err := run(cfg, 0, io.Discard, io.Discard)
	if err != nil {
		return 0, err
	}
	full, err := run(cfg, probe, io.Discard, io.Discard)
	if err != nil {
		return 0, err
	}
	perScale := float64(full.Bytes-fixed.Bytes) / probe
	need := float64(cfg.Bytes - fixed.Bytes)
	switch {
	case need <= 0:
		return 0, fmt.Errorf("the attack mix, crawler and uptime checks alone write %d bytes, more than the %d asked for; use a larger size or a shorter time range", fixed.Bytes, cfg.Bytes)
	case perScale <= 0:
		return 0, errors.New("the profile has no benign session rates to scale")
	}
	s := need / perScale
	if s > 1e6 {
		return 0, fmt.Errorf("size %d is too large for this time range; use a longer one", cfg.Bytes)
	}
	return s, nil
}

// label identifies the behavior behind a log line.
type label struct {
	behavior string // "benign" or an attack kind
	attackID string
}

var benign = label{behavior: "benign"}

// actor makes requests over time. act runs at time t (milliseconds from the
// start); it may emit requests and spawn actors, and returns the next time it
// wants to run, or -1 when it is done.
type actor interface {
	act(g *gen, t int64) int64
}

type item struct {
	t   int64
	seq uint64
	a   actor
}

type agenda []item

func (h agenda) Len() int { return len(h) }
func (h agenda) Less(i, j int) bool {
	if h[i].t != h[j].t {
		return h[i].t < h[j].t
	}
	return h[i].seq < h[j].seq
}
func (h agenda) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *agenda) Push(x any)   { *h = append(*h, x.(item)) }
func (h *agenda) Pop() any {
	old := *h
	it := old[len(old)-1]
	*h = old[:len(old)-1]
	return it
}

type gen struct {
	cfg    *Config
	p      *Profile
	scale  float64
	rng    *rand.Rand // for spawning; actors get their own
	start  time.Time
	end    int64
	agenda agenda
	seq    uint64

	log, labels *bufio.Writer
	buf         []byte
	run         label
	runFirst    int64
	stats       Stats
	err         error
}

func run(cfg Config, scale float64, logw, labelw io.Writer) (Stats, error) {
	g := &gen{
		cfg:    &cfg,
		p:      cfg.Profile,
		scale:  scale,
		rng:    rand.New(rand.NewPCG(cfg.Seed, 0x5eed_4ead_6a7e)),
		start:  cfg.Start.UTC().Truncate(time.Second),
		end:    cfg.Duration.Milliseconds(),
		log:    bufio.NewWriterSize(logw, 1<<20),
		labels: bufio.NewWriterSize(labelw, 1<<16),
		buf:    make([]byte, 0, 1024),
	}
	g.stats.Scale = scale
	g.startBenign()
	if cfg.Mix != nil {
		for _, a := range cfg.Mix.Attacks {
			g.startAttack(a)
		}
	}
	for len(g.agenda) > 0 && g.err == nil {
		it := heap.Pop(&g.agenda).(item)
		if next := it.a.act(g, it.t); next >= 0 {
			g.schedule(next, it.a)
		}
	}
	g.flushRun()
	if g.err == nil {
		g.err = g.log.Flush()
	}
	if g.err == nil {
		g.err = g.labels.Flush()
	}
	return g.stats, g.err
}

// schedule adds a to the agenda at time t, if t is inside the range.
func (g *gen) schedule(t int64, a actor) {
	if t < 0 || t >= g.end {
		return
	}
	g.seq++
	heap.Push(&g.agenda, item{t, g.seq, a})
}

// child returns a new random source for an actor, drawn from the spawning
// source, so each actor's choices do not depend on how actors interleave.
func child(rng *rand.Rand) *rand.Rand { return rand.New(rand.NewPCG(rng.Uint64(), rng.Uint64())) }

// expMillis returns an exponential wait, in milliseconds, for a mean of mean
// milliseconds; at least 1.
func expMillis(rng *rand.Rand, mean float64) int64 {
	return max(1, int64(rng.ExpFloat64()*mean))
}

// req is one request to write.
type req struct {
	client  string
	method  string
	target  string
	raw     string // request line as logged, instead of method and target
	status  int
	bytes   int
	referer string // "" is written as "-"
	ua      string // "" is written as "-"
}

// emit writes r at time t with label l.
func (g *gen) emit(t int64, l label, r req) {
	if g.err != nil {
		return
	}
	if l != g.run || g.runFirst == 0 {
		g.flushRun()
		g.run, g.runFirst = l, g.stats.Lines+1
	}
	g.stats.Lines++
	if l != benign {
		g.stats.AttackLines++
	}
	b := g.buf[:0]
	b = append(b, r.client...)
	b = append(b, " - - ["...)
	b = g.start.Add(time.Duration(t)*time.Millisecond).AppendFormat(b, "02/Jan/2006:15:04:05 -0700")
	b = append(b, `] "`...)
	if r.raw != "" {
		b = append(b, r.raw...)
	} else {
		b = append(b, r.method...)
		b = append(b, ' ')
		b = append(b, r.target...)
		b = append(b, " HTTP/1.1"...)
	}
	b = append(b, `" `...)
	b = strconv.AppendInt(b, int64(r.status), 10)
	b = append(b, ' ')
	if r.bytes > 0 {
		b = strconv.AppendInt(b, int64(r.bytes), 10)
	} else {
		b = append(b, '-')
	}
	b = append(b, ` "`...)
	b = appendOrDash(b, r.referer)
	b = append(b, `" "`...)
	b = appendOrDash(b, r.ua)
	b = append(b, "\"\n"...)
	g.buf = b
	n, err := g.log.Write(b)
	g.stats.Bytes += int64(n)
	g.err = err
}

func appendOrDash(b []byte, s string) []byte {
	if s == "" {
		return append(b, '-')
	}
	return append(b, s...)
}

// flushRun writes the label record for the current run of lines.
func (g *gen) flushRun() {
	if g.err != nil || g.runFirst == 0 {
		return
	}
	kind := "attack"
	if g.run == benign {
		kind = "benign"
	}
	b := g.buf[:0]
	b = append(b, `{"schema":"`+LabelsSchema+`","first_line":`...)
	b = strconv.AppendInt(b, g.runFirst, 10)
	b = append(b, `,"last_line":`...)
	b = strconv.AppendInt(b, g.stats.Lines, 10)
	b = append(b, `,"label":"`...)
	b = append(b, kind...)
	b = append(b, `","behavior":"`...)
	b = append(b, g.run.behavior...)
	b = append(b, '"')
	if g.run.attackID != "" {
		b = append(b, `,"attack_id":"`...)
		b = append(b, g.run.attackID...)
		b = append(b, '"')
	}
	b = append(b, "}\n"...)
	g.buf = b
	g.stats.LabelRecords++
	_, g.err = g.labels.Write(b)
	g.runFirst = 0
}

// fill replaces {id} in a path with id.
func fill(path string, id int) string {
	for i := 0; i+4 <= len(path); i++ {
		if path[i:i+4] == "{id}" {
			return path[:i] + strconv.Itoa(id) + fill(path[i+4:], id)
		}
	}
	return path
}

// randomID returns an ID from the profile's id_range.
func (g *gen) randomID(rng *rand.Rand) int {
	lo, hi := g.p.IDRange[0], g.p.IDRange[1]
	return lo + rng.IntN(hi-lo+1)
}

// at returns the wall-clock time of t.
func (g *gen) at(t int64) time.Time { return g.start.Add(time.Duration(t) * time.Millisecond) }

// minuteRate converts a per-minute rate to a mean gap in milliseconds.
func minuteRate(perMinute float64) float64 {
	if perMinute <= 0 {
		return math.Inf(1)
	}
	return 60000 / perMinute
}
