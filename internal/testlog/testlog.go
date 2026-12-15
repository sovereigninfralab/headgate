// SPDX-License-Identifier: Apache-2.0

// Package testlog generates the synthetic access log used by Headgate's tests
// and examples (testdata/combined-sample.log).
//
// Every address is from the ranges reserved for documentation (RFC 5737:
// 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24; RFC 3849: 2001:db8::/32)
// and every host name is under example.com, so the file contains no real
// visitor, institution or employer data. Output is fully determined by the
// fixed seed, so anyone can regenerate the file and check it:
//
//	go run ./tools/genlog > testdata/combined-sample.log
package testlog

import (
	"fmt"
	"io"
	"math/rand/v2"
	"sort"
	"time"
)

// Start is the time of the first generated request.
var Start = time.Date(2026, 11, 20, 13, 0, 0, 0, time.UTC)

// Duration is the period the generated traffic covers.
const Duration = 2 * time.Hour

var browsers = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
	"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
}

type page struct {
	method, target string
	status         int
	bytes          int
}

var pages = []page{
	{"GET", "/", 200, 5120},
	{"GET", "/login", 200, 2048},
	{"POST", "/login", 302, 0},
	{"GET", "/account/summary", 200, 7340},
	{"GET", "/account/statements?period=2026-10&format=pdf", 200, 48211},
	{"GET", "/api/v1/balance", 200, 312},
	{"POST", "/api/v1/transfers", 201, 128},
	{"GET", "/portal/appointments", 200, 6600},
	{"GET", "/static/app.css", 200, 18000},
	{"GET", "/static/app.js", 200, 92000},
	{"GET", "/favicon.ico", 304, 0},
	{"GET", "/account/summary", 401, 120},
	{"GET", "/does-not-exist", 404, 512},
	{"GET", "/api/v1/balance", 503, 64},
}

type line struct {
	t    time.Time
	text string
}

// Generate writes the sample log to w.
func Generate(w io.Writer) error {
	rng := rand.New(rand.NewPCG(2026, 1120))
	var lines []line
	add := func(t time.Time, client string, p page, referer, ua string) {
		bytes := "-"
		if p.bytes > 0 {
			bytes = fmt.Sprint(p.bytes)
		}
		lines = append(lines, line{t, fmt.Sprintf(`%s - - [%s] "%s %s HTTP/1.1" %d %s "%s" "%s"`,
			client, t.Format("02/Jan/2006:15:04:05 -0700"), p.method, p.target, p.status, bytes, referer, ua)})
	}
	at := func(offset time.Duration) time.Time { return Start.Add(offset).Truncate(time.Second) }
	anyTime := func() time.Time { return at(time.Duration(rng.Int64N(int64(Duration)))) }

	// Ordinary visitors: 30 clients, each with a browser, a few hundred page views in total.
	clients := make([]string, 0, 30)
	for i := 0; i < 12; i++ {
		clients = append(clients, fmt.Sprintf("198.51.100.%d", 20+i*7))
	}
	for i := 0; i < 12; i++ {
		clients = append(clients, fmt.Sprintf("203.0.113.%d", 11+i*9))
	}
	for i := 0; i < 6; i++ {
		clients = append(clients, fmt.Sprintf("2001:db8:%x::%x", 0x10+i, 0x100+i))
	}
	for i := 0; i < 900; i++ {
		c := rng.IntN(len(clients))
		p := pages[rng.IntN(len(pages))]
		referer := "-"
		if rng.IntN(3) > 0 {
			referer = "https://www.example.com/"
		}
		add(anyTime(), clients[c], p, referer, browsers[c%len(browsers)])
	}

	// A crawler that names itself, fetching public pages at a steady rate.
	crawler := "ExampleBot/2.1 (+https://bot.example.com/about)"
	for i := 0; i < 120; i++ {
		add(at(time.Duration(i)*time.Minute), "192.0.2.50", pages[[]int{0, 1, 8, 9, 10}[i%5]], "-", crawler)
	}

	// A credential-stuffing burst: one client, 240 login attempts in one minute.
	burst := 47 * time.Minute
	for i := 0; i < 240; i++ {
		add(at(burst+time.Duration(i)*250*time.Millisecond), "192.0.2.66",
			page{"POST", "/login", 401, 96}, "-", "python-requests/2.32.3")
	}

	// A scanner probing for files that do not exist.
	for i, target := range []string{"/.env", "/wp-login.php", "/phpmyadmin/", "/.git/config", "/admin/config.php", "/server-status"} {
		add(at(90*time.Minute+time.Duration(i)*3*time.Second), "192.0.2.99", page{"GET", target, 404, 162}, "-", "Mozilla/5.0 zgrab/0.x")
	}

	// Request lines that are not HTTP: a TLS handshake sent to a plain-HTTP
	// port, and a connection closed before any request (logged as "-").
	t := at(95 * time.Minute)
	lines = append(lines,
		line{t, fmt.Sprintf(`192.0.2.99 - - [%s] "\x16\x03\x01\x00\xf1\x01\x00\x00\xed\x03\x03" 400 157 "-" "-"`, t.Format("02/Jan/2006:15:04:05 -0700"))},
		line{t.Add(time.Second), fmt.Sprintf(`203.0.113.200 - - [%s] "-" 408 0 "-" "-"`, t.Add(time.Second).Format("02/Jan/2006:15:04:05 -0700"))},
	)

	sort.SliceStable(lines, func(i, j int) bool { return lines[i].t.Before(lines[j].t) })

	// Lines a parser must survive: cut off mid-write, and a line in another format.
	lines = append(lines[:500], append([]line{{text: `198.51.100.20 - - [20/Nov/2026:13:4`}}, lines[500:]...)...)
	lines = append(lines[:1000], append([]line{{text: `{"remote_addr":"198.51.100.27","status":200}`}}, lines[1000:]...)...)

	for _, l := range lines {
		if _, err := fmt.Fprintln(w, l.text); err != nil {
			return err
		}
	}
	return nil
}
