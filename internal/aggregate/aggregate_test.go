// SPDX-License-Identifier: Apache-2.0

package aggregate

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/sovereigninfralab/headgate/internal/accesslog"
	"github.com/sovereigninfralab/headgate/internal/event"
	"github.com/sovereigninfralab/headgate/internal/synth"
)

var t0 = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

func ev(at time.Duration, client, path string) event.Event {
	addr := netip.MustParseAddr(client)
	p, _ := addr.Prefix(24)
	if addr.Is6() {
		p, _ = addr.Prefix(48)
	}
	return event.Event{Time: t0.Add(at), ClientIP: addr, ClientKey: client, ClientPrefix: p,
		Method: "GET", Path: path, Status: 200, BytesSent: 100, UserAgent: "test/1.0",
		SourceFormat: event.FormatCombined, SourceLine: 1}
}

func newAgg(t testing.TB, cfg Config) *Aggregator {
	t.Helper()
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestPathGroup(t *testing.T) {
	g, err := NewGrouper([]Pattern{{"{sku}", regexp.MustCompile(`^SKU-[0-9]+$`)}})
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		"/":                      "/",
		"/accounts/123456":       "/accounts/{n}",
		"/accounts/123/activity": "/accounts/{n}/activity",
		"/fhir/Patient/12345":    "/fhir/Patient/{n}",
		"/o/3f2504e0-4f89-11d3-9a0c-0305e82c3301": "/o/{uuid}",
		"/s/9F86D081884C7D659A2FEAA0C55AD015":     "/s/{hex}",
		"/s/abc123":                               "/s/abc123",
		"/items/SKU-991":                          "/items/{sku}",
		"/u/h1:86cfaec8635532e2d75eaf8c50d6f4f7":  "/u/{token}",
		"/a//b/":                                  "/a//b/",
		"":                                        MalformedGroup,
		"/v2026":                                  "/v2026",
	} {
		if got := g.Group(in); got != want {
			t.Errorf("Group(%q) = %q, want %q", in, got, want)
		}
	}
	long := ""
	for i := 0; i < 100; i++ {
		long += "/seg"
	}
	if got := g.Group(long); len(got) > maxGroupBytes+4 || got[len(got)-3:] != "..." {
		t.Errorf("long path grouped as %q", got)
	}
	if got := g.Group("/" + string(bytes.Repeat([]byte("x"), 1000))); len(got) > maxGroupBytes+4 {
		t.Errorf("long segment grouped as %d bytes", len(got))
	}
	if _, err := NewGrouper([]Pattern{{"sku", regexp.MustCompile(`x`)}}); err == nil {
		t.Error("bad pattern name accepted")
	}
}

func TestDistinct(t *testing.T) {
	var d Distinct
	for i := 0; i < 3; i++ {
		d.Add("a", 64)
	}
	if d.Count() != 1 || d.Estimated() {
		t.Fatalf("one value: %d", d.Count())
	}
	for i := 0; i < 64; i++ {
		d.Add(strconv.Itoa(i), 64)
	}
	if d.Count() != 65 && !d.Estimated() {
		t.Fatalf("65 values: %d, estimated %v", d.Count(), d.Estimated())
	}
	for _, n := range []int{1000, 10000, 200000} {
		var d Distinct
		for i := 0; i < n; i++ {
			d.Add("/p/"+strconv.Itoa(i), 64)
			d.Add("/p/"+strconv.Itoa(i), 64) // duplicates do not count
		}
		if !d.Estimated() {
			t.Fatalf("%d values still exact", n)
		}
		if err := math.Abs(float64(d.Count()-int64(n))) / float64(n); err > 0.05 {
			t.Errorf("%d values estimated as %d (%.1f%% off)", n, d.Count(), err*100)
		}
	}
	var small Distinct
	for i := 0; i < 64; i++ {
		small.Add(strconv.Itoa(i), 64)
	}
	if small.Count() != 64 || small.Estimated() {
		t.Errorf("64 values at cap 64: %d, estimated %v", small.Count(), small.Estimated())
	}
}

func TestMetrics(t *testing.T) {
	a := newAgg(t, Config{})
	d := func(ms int) *time.Duration { x := time.Duration(ms) * time.Millisecond; return &x }
	base := ev(0, "192.0.2.10", "/accounts/1")
	events := []func(e *event.Event){
		func(e *event.Event) { e.Duration = d(5) },
		func(e *event.Event) {
			e.Time = t0.Add(time.Second)
			e.Path = "/accounts/2"
			e.Status = 404
			e.Duration = d(300)
		},
		func(e *event.Event) {
			e.Time = t0.Add(4 * time.Second)
			e.Path = "/static/app.js"
			e.Method = "POST"
			e.BytesSent = 5000
		},
		func(e *event.Event) {
			e.Time = t0.Add(4 * time.Second)
			e.Path = "/static/app.css"
			e.Method = "BREW"
			e.Status = 503
			e.Duration = d(20000)
		},
		func(e *event.Event) { e.Time = t0.Add(2 * time.Second); e.Method = ""; e.Path = ""; e.Status = 400 }, // out of order, malformed
	}
	for _, f := range events {
		e := base
		f(&e)
		a.Add(e)
	}
	ws := a.Flush()
	if len(ws) != 1 {
		t.Fatalf("%d windows", len(ws))
	}
	m := ws[0].Metrics[Key{KindClient, "192.0.2.10"}]
	if m == nil {
		t.Fatal("no client metrics")
	}
	check := func(name string, got, want any) {
		t.Helper()
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	check("requests", m.Requests, 5)
	check("status", m.Status, [6]int64{0, 2, 0, 2, 1, 0})
	check("methods", m.Methods, [8]int64{2, 1, 0, 0, 0, 0, 0, 1})
	check("malformed", m.Malformed, 1)
	check("bytes", m.Bytes, 5400)
	check("static ratio", m.StaticRatio(), 0.4)
	check("distinct paths", m.Paths.Count(), 4)
	check("distinct groups", m.PathGroups.Count(), 4) // /accounts/{n}, two static files, (none)
	check("mean gap", m.MeanGap(), time.Second)       // 4 s span over 4 gaps, whatever the order
	// Gaps in read order: 1, 3, 0, -2 counted as 0: mean 1, sample variance 2.
	check("gap spread", m.GapSpread(), time.Duration(math.Sqrt(2)*float64(time.Second)))
	check("durations", m.Durations, [10]int64{1, 0, 0, 0, 1, 0, 0, 0, 0, 1})
	check("duration count", m.DurationCount, 3)

	g := ws[0].Metrics[Key{KindPathGroup, "/accounts/{n}"}]
	check("path group requests", g.Requests, 2)
	check("path group distinct paths", g.Paths.Count(), 2)
	check("global requests", ws[0].Global().Requests, 5)
	check("global distinct clients", ws[0].Global().Clients.Count(), 1)
	check("client distinct clients (not counted)", m.Clients.Count(), 0)
	check("samples", fmt.Sprint(m.Samples[:m.NSamples]), "[1 1 1 1 1]")

	var empty Metrics
	check("empty static ratio", empty.StaticRatio(), 0)
	check("empty gaps", fmt.Sprint(empty.MeanGap(), empty.GapSpread()), "0s 0s")
}

func TestKeys(t *testing.T) {
	a := newAgg(t, Config{})
	long := string(bytes.Repeat([]byte("u"), 2000))
	e1 := ev(0, "192.0.2.10", "/a/1")
	e1.UserAgent = long
	e2 := ev(time.Second, "2001:db8:1:2::5", "/a/2")
	e3 := e2 // anonymized with a hashed prefix
	e3.ClientIP, e3.ClientKey, e3.ClientPrefix, e3.ClientPrefixKey = netip.Addr{}, "h1:aa", netip.Prefix{}, "h1:bb"
	e4 := e2 // a host-name client: no prefix
	e4.ClientIP, e4.ClientKey, e4.ClientPrefix, e4.UserAgent = netip.Addr{}, "client.example.com", netip.Prefix{}, ""
	for _, e := range []event.Event{e1, e2, e3, e4} {
		a.Add(e)
	}
	w := a.Flush()[0]
	var got []string
	for _, k := range w.Keys() {
		v := k.Value
		if len(v) > 20 {
			v = fmt.Sprintf("%d bytes", len(v))
		}
		got = append(got, fmt.Sprintf("%s=%s:%d", k.Kind, v, w.Metrics[k].Requests))
	}
	want := "[global=:4 client=192.0.2.10:1 client=2001:db8:1:2::5:1 client=client.example.com:1 client=h1:aa:1 " +
		"prefix=192.0.2.0/24:1 prefix=2001:db8:1::/48:1 prefix=h1:bb:1 user_agent=:1 user_agent=test/1.0:2 user_agent=1024 bytes:1 path_group=/a/{n}:4]"
	if fmt.Sprint(got) != want {
		t.Errorf("keys:\n got %v\nwant %s", got, want)
	}
}

func TestWindowsAndLateness(t *testing.T) {
	a := newAgg(t, Config{Window: time.Minute}) // lateness 2
	var closed []*Window
	add := func(at time.Duration) { closed = append(closed, a.Add(ev(at, "192.0.2.10", "/"))...) }

	add(30 * time.Second)  // window 0
	add(90 * time.Second)  // window 1
	add(150 * time.Second) // window 2: nothing closes yet (lateness 2)
	if len(closed) != 0 {
		t.Fatalf("closed %d windows too early", len(closed))
	}
	add(10 * time.Second)  // late but within tolerance: window 0
	add(200 * time.Second) // window 3: closes window 0
	if len(closed) != 1 || closed[0].Global().Requests != 2 || !closed[0].Start.Equal(t0) {
		t.Fatalf("after window 3: %d closed, first has %d requests", len(closed), closed[0].Global().Requests)
	}
	add(5 * time.Second) // window 0 is closed: dropped
	if s := a.Stats(); s.Late != 1 || s.Events != 5 {
		t.Errorf("stats %+v, want 1 late of 6", s)
	}
	add(10 * time.Minute) // window 10: closes 1 to 7, with empty windows in the gap
	if len(closed) != 8 {
		t.Fatalf("after window 10: %d closed, want 8", len(closed))
	}
	for i, w := range closed {
		if !w.Start.Equal(t0.Add(time.Duration(i)*time.Minute)) || w.End.Sub(w.Start) != time.Minute {
			t.Errorf("window %d: %v to %v", i, w.Start, w.End)
		}
	}
	if closed[4].Global().Requests != 0 || len(closed[4].Metrics) != 1 {
		t.Errorf("gap window not empty: %+v", closed[4].Metrics)
	}
	rest := a.Flush()
	if len(rest) != 3 || rest[2].Global().Requests != 1 || a.Stats().Windows != 11 {
		t.Errorf("flush: %d windows, stats %+v", len(rest), a.Stats())
	}
	if a.Flush() != nil {
		t.Error("second flush returned windows")
	}

	// With no lateness, every new window closes the one before.
	b := newAgg(t, Config{Window: 10 * time.Second, Lateness: -1})
	b.Add(ev(0, "192.0.2.10", "/"))
	if ws := b.Add(ev(10*time.Second, "192.0.2.10", "/")); len(ws) != 1 {
		t.Errorf("lateness 0: %d windows closed", len(ws))
	}
	if b.Add(ev(5*time.Second, "192.0.2.10", "/")); b.Stats().Late != 1 {
		t.Error("lateness 0 accepted a late event")
	}

	// Windows align to the epoch, also before 1970.
	c := newAgg(t, Config{Window: time.Minute})
	e := ev(0, "192.0.2.10", "/")
	e.Time = time.Date(1969, 12, 31, 23, 59, 30, 0, time.UTC)
	c.Add(e)
	if w := c.Flush()[0]; !w.Start.Equal(time.Date(1969, 12, 31, 23, 59, 0, 0, time.UTC)) {
		t.Errorf("pre-1970 window starts %v", w.Start)
	}
}

func TestAdvance(t *testing.T) {
	a := newAgg(t, Config{Window: time.Minute, Lateness: -1})
	b := newAgg(t, Config{Window: time.Minute, Lateness: -1})
	times := []time.Duration{0, 30 * time.Second, 70 * time.Second, 3 * time.Minute}
	var na, nb int
	for i, at := range times {
		na += len(a.Add(ev(at, "192.0.2.10", "/")))
		if i%2 == 0 {
			nb += len(b.Add(ev(at, "192.0.2.10", "/")))
		} else {
			nb += len(b.Advance(t0.Add(at)))
		}
	}
	if na != 3 || nb != 3 {
		t.Errorf("closed %d and %d windows, want 3 each", na, nb)
	}
	if got := b.Advance(t0); got != nil || b.Stats().Late != 0 {
		t.Error("advancing backwards closed windows or counted late events")
	}
	c := newAgg(t, Config{})
	c.Advance(t0)
	if ws := c.Flush(); len(ws) != 1 || ws[0].Global().Requests != 0 {
		t.Errorf("flush after advance only: %d windows", len(ws))
	}
}

func TestKeyCap(t *testing.T) {
	a := newAgg(t, Config{MaxKeys: 100})
	for i := 0; i < 1000; i++ {
		a.Add(ev(time.Duration(i)*time.Millisecond, fmt.Sprintf("10.0.%d.%d", i/256, i%256), "/"))
	}
	w := a.Flush()[0]
	if len(w.Metrics) > 100 {
		t.Errorf("%d keys, cap 100", len(w.Metrics))
	}
	if w.Global().Requests != 1000 {
		t.Errorf("global counts %d of 1000 requests", w.Global().Requests)
	}
	st := a.Stats()
	if w.Overflow[KindClient] == 0 || st.Overflow[KindClient] != w.Overflow[KindClient] {
		t.Errorf("overflow: window %v, stats %v", w.Overflow, st.Overflow)
	}
	counted := w.Overflow[KindClient]
	for k, m := range w.Metrics {
		if k.Kind == KindClient {
			counted += m.Requests
		}
	}
	if counted != 1000 {
		t.Errorf("client requests counted %d plus overflow, want 1000", counted)
	}
}

// TestFiveMillionClients puts 5 million distinct clients into one window
// with the default key cap. It needs about 1 GB of memory, so it is skipped
// under the race detector, which multiplies memory use; CI runs it in the
// Windows test job, which does not use the race detector.
func TestFiveMillionClients(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("needs about 1 GB; skipped with -short and under the race detector")
	}
	a := newAgg(t, Config{Window: time.Hour})
	e := ev(0, "10.0.0.1", "/")
	for i := 0; i < 5_000_000; i++ {
		e.ClientKey = "10." + strconv.Itoa(i>>16&255) + "." + strconv.Itoa(i>>8&255) + "." + strconv.Itoa(i&255) + "/" + strconv.Itoa(i>>24)
		a.Add(e)
	}
	w := a.Flush()[0]
	if len(w.Metrics) > DefaultMaxKeys {
		t.Fatalf("%d keys, cap %d", len(w.Metrics), DefaultMaxKeys)
	}
	if w.Global().Requests != 5_000_000 {
		t.Errorf("global %d", w.Global().Requests)
	}
	if want := int64(5_000_000 - (DefaultMaxKeys - 4)); w.Overflow[KindClient] != want {
		t.Errorf("client overflow %d, want %d", w.Overflow[KindClient], want)
	}
	t.Logf("keys %d, overflow %v", len(w.Metrics), w.Overflow)
}

func TestBaselines(t *testing.T) {
	const n = 5
	a := newAgg(t, Config{Window: time.Minute, Lateness: -1, BaselineWindows: n})
	var ws []*Window
	// Windows 0-9: 10 requests to /a each; /b only in window 3; window 10: 100 to /a.
	for win := 0; win <= 11; win++ {
		count := 10
		if win == 10 {
			count = 100
		}
		for i := 0; i < count; i++ {
			ws = append(ws, a.Add(ev(time.Duration(win)*time.Minute+time.Duration(i)*100*time.Millisecond, "192.0.2.10", "/a"))...)
		}
		if win == 3 {
			ws = append(ws, a.Add(ev(time.Duration(win)*time.Minute, "192.0.2.10", "/b"))...)
		}
	}
	ws = append(ws, a.Flush()...)
	ka, kb := Key{KindPathGroup, "/a"}, Key{KindPathGroup, "/b"}

	if _, ok := ws[0].Baselines[ka]; ok {
		t.Error("first window has a baseline")
	}
	b4 := ws[4].Baselines[ka] // from windows 0-3
	if b4.Warm || b4.Samples != 4 || b4.Median != 10 || b4.MAD != 0 || b4.EWMA != 10 {
		t.Errorf("window 4 baseline %+v", b4)
	}
	b10 := ws[10].Baselines[ka] // from windows 5-9, before the spike
	if !b10.Warm || b10.Samples != n || b10.Median != 10 || b10.EWMA != 10 {
		t.Errorf("window 10 baseline %+v; the spike must not be in its own baseline", b10)
	}
	b11 := ws[11].Baselines[ka] // includes the spike
	alpha := 2.0 / (n + 1)
	if b11.Median != 10 || math.Abs(b11.EWMA-(alpha*100+(1-alpha)*10)) > 1e-9 {
		t.Errorf("window 11 baseline %+v", b11)
	}
	// /b appeared once; the windows after count 0 for it.
	bb := ws[9].Baselines[kb] // from windows 3-8: 1 0 0 0 0, ring of 5: 1,0,0,0,0
	if bb.Median != 0 || bb.Samples != 5 || bb.Warm != true {
		t.Errorf("/b baseline %+v", bb)
	}
	g := ws[10].Baselines[Key{Kind: KindGlobal}]
	if g.Median != 10 {
		t.Errorf("global baseline %+v", g)
	}

	// MAD on uneven counts: 2 4 4 6 9 → median 4, deviations 2 0 0 2 5 → MAD 2.
	var s series
	s.ring = make([]float64, 0, 5)
	for _, v := range []float64{2, 4, 4, 6, 9} {
		s.push(v, 0.5)
	}
	var scratch []float64
	if b := s.baseline(5, &scratch); b.Median != 4 || b.MAD != 2 || !b.Warm {
		t.Errorf("baseline of 2 4 4 6 9: %+v", b)
	}
}

func TestBaselineKeyLimit(t *testing.T) {
	a := newAgg(t, Config{MaxBaselineKeys: 3, Lateness: -1})
	for i := 0; i < 10; i++ {
		a.Add(ev(0, "192.0.2.10", "/p"+strconv.Itoa(i)))
	}
	ws := a.Add(ev(time.Minute, "192.0.2.10", "/x"))
	ws = append(ws, a.Flush()...)
	if len(ws[1].Baselines) != 4 || a.Stats().BaselineDropped != 7+1 {
		t.Errorf("baselines %d (want global + 3), dropped %d", len(ws[1].Baselines), a.Stats().BaselineDropped)
	}
}

func TestConfigErrors(t *testing.T) {
	for name, cfg := range map[string]Config{
		"sub-second window": {Window: 500 * time.Millisecond},
		"fractional window": {Window: 1500 * time.Millisecond},
		"huge window":       {Window: 48 * time.Hour},
		"lateness":          {Lateness: 1000},
		"max keys":          {MaxKeys: -1},
		"baseline windows":  {BaselineWindows: 1},
		"alpha":             {EWMAAlpha: 1.5},
		"pattern":           {PathPatterns: []Pattern{{Name: "{x}"}}},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// synthEvents parses a synthetic bank log into events.
func synthEvents(t testing.TB, d time.Duration) []event.Event {
	t.Helper()
	p, err := synth.BuiltinProfile("bank")
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	cfg := synth.Config{Seed: 11, Start: time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC), Duration: d, Profile: p, Mix: synth.DefaultMix()}
	if _, err := synth.Generate(cfg, &log, io.Discard); err != nil {
		t.Fatal(err)
	}
	r, _ := accesslog.NewReader(&log, 0)
	var out []event.Event
	for {
		e, err := r.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e.Event(r.Line()))
	}
}

// digest summarizes windows in a fixed text form.
func digest(ws []*Window) string {
	h := sha256.New()
	for _, w := range ws {
		fmt.Fprintln(h, w.Start, w.Overflow)
		for _, k := range w.Keys() {
			m := w.Metrics[k]
			fmt.Fprintln(h, k, m.Requests, m.Status, m.Methods, m.Bytes, m.Static, m.Paths.Count(), m.PathGroups.Count(), m.MeanGap(), m.GapSpread(), m.Durations)
			if b, ok := w.Baselines[k]; ok {
				fmt.Fprintln(h, b)
			}
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func TestDeterministicOnSynth(t *testing.T) {
	events := synthEvents(t, 2*time.Hour)
	run := func() (string, Stats) {
		a := newAgg(t, Config{})
		var ws []*Window
		for _, e := range events {
			ws = append(ws, a.Add(e)...)
		}
		ws = append(ws, a.Flush()...)
		return digest(ws), a.Stats()
	}
	d1, s1 := run()
	d2, _ := run()
	if d1 != d2 {
		t.Fatal("two runs over the same events differ")
	}
	if s1.Windows != 120 || s1.Events != int64(len(events)) || s1.Late != 0 {
		t.Errorf("stats %+v for %d events over 2 hours", s1, len(events))
	}
}

func BenchmarkAggregate(b *testing.B) {
	events := synthEvents(b, 6*time.Hour)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		a, _ := New(Config{})
		for _, e := range events {
			a.Add(e)
		}
		a.Flush()
	}
	b.ReportMetric(float64(len(events))*float64(b.N)/b.Elapsed().Seconds(), "events/s")
}
