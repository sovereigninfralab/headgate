// SPDX-License-Identifier: Apache-2.0

package synth

import "math/rand/v2"

// kindDefaults are the parameters an attack gets when its mix entry leaves
// them out.
var kindDefaults = map[string]struct {
	rate    float64 // requests per second
	clients int
	pool    pool
	uas     []string
}{
	"l7_flood":                        {60, 40, poolHosting, browserUAs},
	"credential_stuffing_distributed": {4, 400, poolProxy, browserUAs},
	"scraping":                        {1.5, 3, poolHosting, browserUAs},
	"api_enumeration":                 {3, 2, poolVPS, nil}, // the profile's mobile app user agent
	"automation_ua": {0.8, 6, poolHosting, []string{
		"python-requests/2.32.3",
		"curl/8.5.0",
		"Go-http-client/1.1",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36",
		"Scrapy/2.12.0 (+https://scrapy.org)",
	}},
	"slow_requests":   {0.3, 3, poolVPS, nil},
	"scanner_probing": {0.5, 2, poolVPS, []string{"Mozilla/5.0 zgrab/0.x"}},
}

var probePaths = []string{"/.env", "/wp-login.php", "/.git/config", "/phpmyadmin/", "/admin/config.php",
	"/server-status", "/actuator/env", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/cgi-bin/luci", "/.aws/credentials"}

// tlsHello is how a web server logs a TLS handshake sent to a plain-HTTP port.
const tlsHello = `\x16\x03\x01\x00\xf1\x01\x00\x00\xed\x03\x03`

type attacker struct {
	a        Attack
	label    label
	end      int64
	meanGap  float64
	rng      *rand.Rand
	clients  []string
	uas      []string // one per client, or rotated per request
	rotateUA bool
	paths    []string
	next     []int // per client: next ID or path index
}

func (g *gen) startAttack(a Attack) {
	start, end, err := g.cfg.window(a)
	if err != nil {
		g.err = err
		return
	}
	d := kindDefaults[a.Kind]
	rng := child(g.rng)
	rate, n := a.Rate, a.Clients
	if rate == 0 {
		rate = d.rate
	}
	if n == 0 {
		n = d.clients
	}
	at := &attacker{a: a, label: label{a.Kind, a.ID}, end: end, meanGap: 1000 / rate, rng: rng}
	if rate <= 0 {
		return
	}
	uas := a.UserAgents
	if len(uas) == 0 {
		uas = d.uas
	}
	if len(uas) == 0 && a.Kind == "api_enumeration" {
		uas = []string{g.p.MobileUserAgent}
	}
	at.rotateUA = a.Kind == "l7_flood" || a.Kind == "credential_stuffing_distributed"
	for i := 0; i < n; i++ {
		at.clients = append(at.clients, address(rng, d.pool))
		if len(uas) > 0 {
			at.uas = append(at.uas, uas[rng.IntN(len(uas))])
		}
		at.next = append(at.next, g.randomID(rng))
	}
	if at.rotateUA {
		at.uas = uas
	}
	at.paths = a.Paths
	if len(at.paths) == 0 {
		switch a.Kind {
		case "l7_flood":
			at.paths = g.p.FloodPaths
		case "credential_stuffing_distributed":
			at.paths = []string{g.p.Login.Submit}
		case "scraping":
			at.paths = g.p.ScrapePaths
		case "api_enumeration":
			at.paths = []string{g.p.EnumerationPath}
		case "scanner_probing":
			at.paths = probePaths
		default: // automation_ua, slow_requests
			for _, pg := range g.p.Pages {
				if !pg.Login {
					at.paths = append(at.paths, pg.Path)
				}
			}
		}
	}
	if a.Kind == "scanner_probing" {
		for i := range at.next {
			at.next[i] = rng.IntN(len(at.paths))
		}
	}
	g.schedule(start+expMillis(rng, at.meanGap), at)
}

func (at *attacker) pageBytes(g *gen, path string) int {
	for _, pg := range g.p.Pages {
		if pg.Path == path {
			return jitter(at.rng, pg.Bytes)
		}
	}
	return jitter(at.rng, 6144)
}

func (at *attacker) act(g *gen, t int64) int64 {
	if t >= at.end {
		return -1
	}
	rng := at.rng
	c := rng.IntN(len(at.clients))
	r := req{client: at.clients[c], method: "GET"}
	if at.rotateUA {
		r.ua = at.uas[rng.IntN(len(at.uas))]
	} else if len(at.uas) > 0 {
		r.ua = at.uas[c]
	}
	path := at.paths[rng.IntN(len(at.paths))]
	switch at.a.Kind {
	case "l7_flood":
		r.target, r.status, r.bytes = fill(path, g.randomID(rng)), 200, at.pageBytes(g, path)
		if rng.IntN(100) < 15 {
			r.status, r.bytes = 503, 190
		}
	case "credential_stuffing_distributed":
		r.method, r.target, r.referer = "POST", path, g.p.BaseURL+g.p.Login.Page
		r.status, r.bytes = 401, 1024
		if rng.IntN(100) < 3 {
			r.status, r.bytes = 302, 0
		}
	case "scraping", "api_enumeration":
		r.target = fill(path, at.next[c])
		at.next[c]++
		if at.a.Kind == "scraping" {
			r.status, r.bytes = 200, at.pageBytes(g, path)
			if rng.IntN(100) < 7 {
				r.status, r.bytes = 404, 512
			}
		} else {
			switch n := rng.IntN(100); {
			case n < 75:
				r.status, r.bytes = 404, 96
			case n < 95:
				r.status, r.bytes = 403, 84
			default:
				r.status, r.bytes = 200, jitter(rng, 920)
			}
		}
	case "automation_ua":
		r.target, r.status, r.bytes = fill(path, g.randomID(rng)), 200, at.pageBytes(g, path)
	case "slow_requests":
		r.raw, r.status = "-", 408
	case "scanner_probing":
		if rng.IntN(100) < 5 {
			r.raw, r.status, r.bytes, r.ua = tlsHello, 400, 157, ""
		} else {
			r.target, r.status, r.bytes = at.paths[at.next[c]%len(at.paths)], 404, 162
			at.next[c]++
		}
	}
	g.emit(t, at.label, r)
	return t + expMillis(rng, at.meanGap)
}
