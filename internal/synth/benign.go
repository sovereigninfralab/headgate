// SPDX-License-Identifier: Apache-2.0

package synth

import (
	"math/rand/v2"
	"sort"
)

var browserUAs = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
	"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
	"Mozilla/5.0 (Linux; Android 15; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
}

const (
	crawlerUA = "ExampleBot/2.1 (+https://search.example.com/bot)"
	uptimeUA  = "ExampleUptime/1.0 (+https://status.example.com)"
	searchRef = "https://search.example.com/"
)

// diurnal is the relative rate of human traffic by UTC hour.
var diurnal = [24]float64{0.25, 0.2, 0.15, 0.15, 0.2, 0.35, 0.6, 0.9, 1.1, 1.2, 1.2, 1.25,
	1.3, 1.25, 1.2, 1.15, 1.15, 1.2, 1.3, 1.3, 1.1, 0.8, 0.55, 0.35}

const maxDiurnal = 1.3

func (g *gen) startBenign() {
	p := g.p
	g.schedule(0, &spawner{kind: spawnBrowse, perMinute: p.SessionsPerMinute * g.scale, rng: child(g.rng)})
	g.schedule(0, &spawner{kind: spawnLogin, perMinute: p.LoginSessionsPerMinute * g.scale, rng: child(g.rng), peaks: true})
	g.schedule(0, &spawner{kind: spawnMobile, perMinute: p.MobileSessionsPerMinute * g.scale, rng: child(g.rng)})

	crng := child(g.rng)
	g.schedule(crng.Int64N(30000), &crawler{rng: crng, clients: []string{address(crng, poolSearch), address(crng, poolSearch)}})
	for i := 0; i < 3; i++ {
		urng := child(g.rng)
		g.schedule(urng.Int64N(60000), &uptime{client: address(urng, poolMonitor)})
	}
}

type spawnKind int

const (
	spawnBrowse spawnKind = iota
	spawnLogin
	spawnMobile
)

// spawner starts sessions at a rate that follows the time of day and, for
// sign-in sessions, the profile's login peaks. It uses thinning: candidates
// arrive at the maximum rate and are kept in proportion to the rate at
// their time.
type spawner struct {
	kind      spawnKind
	perMinute float64
	peaks     bool
	rng       *rand.Rand
	started   bool
}

func (s *spawner) maxFactor(g *gen) float64 {
	f := maxDiurnal
	if s.peaks {
		peak := 1.0
		for _, pk := range g.p.LoginPeaks {
			peak = max(peak, pk.Factor)
		}
		f *= peak
	}
	return f
}

func (s *spawner) factor(g *gen, t int64) float64 {
	w := g.at(t)
	f := diurnal[w.Hour()]
	if s.peaks {
		ms := int64(w.Hour()*3600+w.Minute()*60+w.Second())*1000 + int64(w.Nanosecond()/1e6)
		for _, pk := range g.p.LoginPeaks {
			if !onDay(pk, w.Day()) {
				continue
			}
			if in := (ms - pk.start + 86400000) % 86400000; in < pk.length {
				f *= pk.Factor
				break
			}
		}
	}
	return f
}

func onDay(pk Peak, day int) bool {
	if len(pk.DaysOfMonth) == 0 {
		return true
	}
	for _, d := range pk.DaysOfMonth {
		if d == day {
			return true
		}
	}
	return false
}

func (s *spawner) act(g *gen, t int64) int64 {
	if s.perMinute <= 0 {
		return -1
	}
	maxF := s.maxFactor(g)
	if s.started && s.rng.Float64()*maxF < s.factor(g, t) {
		var a actor
		switch s.kind {
		case spawnBrowse:
			a = newBrowse(g, child(s.rng), t, false)
		case spawnLogin:
			a = newBrowse(g, child(s.rng), t, true)
		case spawnMobile:
			a = newMobile(g, child(s.rng), t)
		}
		g.schedule(t, a)
	}
	s.started = true
	return t + expMillis(s.rng, minuteRate(s.perMinute*maxF))
}

// planned is an actor that replays a list of requests made up in advance.
type planned struct {
	reqs  []timed
	next  int
	label label
}

type timed struct {
	t int64
	r req
}

func (p *planned) act(g *gen, t int64) int64 {
	g.emit(t, p.label, p.reqs[p.next].r)
	p.next++
	if p.next == len(p.reqs) {
		return -1
	}
	return p.reqs[p.next].t
}

// sorted puts the plan in time order and returns it as an actor. The first
// request is at the session's start time.
func (p *planned) sorted() actor {
	sort.SliceStable(p.reqs, func(i, j int) bool { return p.reqs[i].t < p.reqs[j].t })
	return p
}

func jitter(rng *rand.Rand, n int) int {
	if n <= 0 {
		return 0
	}
	return n * (90 + rng.IntN(21)) / 100
}

func pickPage(rng *rand.Rand, pages []Page, loggedIn bool) Page {
	total := 0
	for _, pg := range pages {
		if loggedIn || !pg.Login {
			total += pg.Weight
		}
	}
	n := rng.IntN(total)
	for _, pg := range pages {
		if loggedIn || !pg.Login {
			if n < pg.Weight {
				return pg
			}
			n -= pg.Weight
		}
	}
	panic("unreachable")
}

// newBrowse plans a browser session: a landing page with its assets, an
// optional sign-in (with MFA if the profile has it), then a few pages with
// pauses to read them.
func newBrowse(g *gen, rng *rand.Rand, t int64, signIn bool) actor {
	p := g.p
	client, ua := address(rng, poolHome), browserUAs[rng.IntN(len(browserUAs))]
	s := &planned{label: benign}
	add := func(at int64, method, path string, status, bytes int, ref string) {
		s.reqs = append(s.reqs, timed{at, req{client: client, method: method, target: path, status: status, bytes: bytes, referer: ref, ua: ua}})
	}
	assetsFetched := false
	view := func(at int64, path string, bytes int, ref string) int64 {
		add(at, "GET", path, 200, jitter(rng, bytes), ref)
		if !assetsFetched {
			for _, a := range p.Assets {
				add(at+50+rng.Int64N(450), "GET", a.Path, 200, a.Bytes, p.BaseURL+path)
			}
			assetsFetched = true
		}
		return at
	}
	think := func() int64 { return min(expMillis(rng, 20000), 300000) }

	ref := ""
	if rng.IntN(2) == 0 {
		ref = searchRef
	}
	now := t
	prev := ""
	if !signIn || rng.IntN(2) == 0 {
		pg := pickPage(rng, p.Pages, false)
		path := fill(pg.Path, g.randomID(rng))
		view(now, path, pg.Bytes, ref)
		ref, prev = p.BaseURL+path, path
		now += think()
	}
	loggedIn := false
	if signIn {
		l := p.Login
		view(now, l.Page, 4096, ref)
		for tries := 0; tries < 3; tries++ {
			now += 4000 + rng.Int64N(12000)
			if rng.IntN(100) < 6 && tries < 2 { // mistyped password
				add(now, "POST", l.Submit, 401, 1024, p.BaseURL+l.Page)
				continue
			}
			add(now, "POST", l.Submit, 302, 0, p.BaseURL+l.Page)
			loggedIn = true
			break
		}
		if loggedIn && l.MFAPage != "" {
			now += 200 + rng.Int64N(400)
			add(now, "GET", l.MFAPage, 200, jitter(rng, 3072), p.BaseURL+l.Page)
			now += 8000 + rng.Int64N(30000)
			add(now, "POST", l.MFASubmit, 302, 0, p.BaseURL+l.MFAPage)
		}
		if loggedIn {
			now += 150 + rng.Int64N(300)
			add(now, "GET", l.Landing, 200, jitter(rng, 20000), p.BaseURL+l.Page)
			prev = l.Landing
			now += think()
		}
	}
	for n := 1 + int(rng.ExpFloat64()*3); n > 0; n-- {
		pg := pickPage(rng, p.Pages, loggedIn)
		path := fill(pg.Path, g.randomID(rng))
		ref := ""
		if prev != "" {
			ref = p.BaseURL + prev
		}
		view(now, path, pg.Bytes, ref)
		prev = path
		now += think()
	}
	return s.sorted()
}

// newMobile plans a mobile-app session: a few API calls about the user's own
// records, so the {id} stays the same.
func newMobile(g *gen, rng *rand.Rand, t int64) actor {
	p := g.p
	client := address(rng, poolMobile)
	id := g.randomID(rng)
	total := 0
	for _, e := range p.API {
		total += e.Weight
	}
	s := &planned{label: benign}
	now := t
	for n := 1 + int(rng.ExpFloat64()*6); n > 0; n-- {
		k := rng.IntN(total)
		var e Endpoint
		for _, e = range p.API {
			if k < e.Weight {
				break
			}
			k -= e.Weight
		}
		status := e.Status
		if status == 0 {
			status = 200
		}
		s.reqs = append(s.reqs, timed{now, req{client: client, method: e.Method, target: fill(e.Path, id), status: status, bytes: jitter(rng, e.Bytes), ua: p.MobileUserAgent}})
		now += expMillis(rng, 4000)
	}
	return s.sorted()
}

// crawler is a declared search crawler that walks the public pages at a
// steady pace from two addresses.
type crawler struct {
	rng     *rand.Rand
	clients []string
	i       int
}

func (c *crawler) act(g *gen, t int64) int64 {
	p := g.p
	path := fill(p.CrawlerPaths[c.i%len(p.CrawlerPaths)], g.randomID(c.rng))
	bytes := 8192
	for _, pg := range p.Pages {
		if pg.Path == path {
			bytes = pg.Bytes
		}
	}
	g.emit(t, benign, req{client: c.clients[c.i%len(c.clients)], method: "GET", target: path, status: 200, bytes: jitter(c.rng, bytes), ua: crawlerUA})
	c.i++
	return t + 25000 + c.rng.Int64N(10000)
}

// uptime is an uptime monitor that checks the health path once a minute.
type uptime struct{ client string }

func (u *uptime) act(g *gen, t int64) int64 {
	g.emit(t, benign, req{client: u.client, method: "GET", target: g.p.UptimePath, status: 200, bytes: 2, ua: uptimeUA})
	return t + 60000
}
