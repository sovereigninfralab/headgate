// SPDX-License-Identifier: Apache-2.0

package synth

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

//go:embed data/*.json
var builtin embed.FS

// MaxConfigSize is the largest profile or attack-mix file accepted.
const MaxConfigSize = 1 << 20

// Limits on configuration values, so that a bad file fails clearly instead of
// exhausting memory or running for days.
const (
	maxItems   = 1000   // pages, assets, API endpoints, paths, attacks
	maxRate    = 1e5    // requests or sessions per second or minute
	maxClients = 100000 // addresses in one attack
	maxText    = 512    // bytes in a path or user agent
)

// Profile describes a synthetic site: its pages, login flow, API and the
// rates of benign traffic. See docs/synth.md.
type Profile struct {
	Name                    string     `json:"name"`
	Description             string     `json:"description"`
	BaseURL                 string     `json:"base_url"`
	Pages                   []Page     `json:"pages"`
	Assets                  []Asset    `json:"assets"`
	Login                   Login      `json:"login"`
	API                     []Endpoint `json:"api"`
	IDRange                 [2]int     `json:"id_range"`
	MobileUserAgent         string     `json:"mobile_user_agent"`
	UptimePath              string     `json:"uptime_path"`
	CrawlerPaths            []string   `json:"crawler_paths"`
	FloodPaths              []string   `json:"flood_paths"`
	ScrapePaths             []string   `json:"scrape_paths"`
	EnumerationPath         string     `json:"enumeration_path"`
	SessionsPerMinute       float64    `json:"sessions_per_minute"`
	LoginSessionsPerMinute  float64    `json:"login_sessions_per_minute"`
	MobileSessionsPerMinute float64    `json:"mobile_sessions_per_minute"`
	LoginPeaks              []Peak     `json:"login_peaks"`
}

// Page is an HTML page. Login pages are visited only after signing in.
type Page struct {
	Path   string `json:"path"`
	Weight int    `json:"weight"`
	Bytes  int    `json:"bytes"`
	Login  bool   `json:"login"`
}

// Asset is a static file fetched with the first page of a session.
type Asset struct {
	Path  string `json:"path"`
	Bytes int    `json:"bytes"`
}

// Login is the sign-in flow. The MFA steps are optional.
type Login struct {
	Page      string `json:"page"`
	Submit    string `json:"submit"`
	MFAPage   string `json:"mfa_page"`
	MFASubmit string `json:"mfa_submit"`
	Landing   string `json:"landing"`
}

// Endpoint is an API call made by the mobile app.
type Endpoint struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Weight int    `json:"weight"`
	Status int    `json:"status"`
	Bytes  int    `json:"bytes"`
}

// Peak multiplies the rate of sign-in sessions for a daily window, on the
// listed days of the month (every day if none are listed), like the login
// rush on paydays.
type Peak struct {
	DaysOfMonth []int   `json:"days_of_month"`
	Start       string  `json:"start"`    // "08:00", UTC
	Duration    string  `json:"duration"` // Go duration, such as "2h"
	Factor      float64 `json:"factor"`

	start, length int64 // milliseconds after midnight
}

// Mix is a list of attacks to add to the benign traffic.
type Mix struct {
	Attacks []Attack `json:"attacks"`
}

// Attack is one attack in a mix. Zero values take the kind's defaults.
type Attack struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"`
	Start      string   `json:"start"`    // offset from the start of the range: "30m" or "25%"
	Duration   string   `json:"duration"` // "10m" or "5%"
	Rate       float64  `json:"rate"`     // requests per second, over all clients
	Clients    int      `json:"clients"`  // source addresses
	Paths      []string `json:"paths"`
	UserAgents []string `json:"user_agents"`
}

// Kinds lists the attack kinds, in the order they are documented.
var Kinds = []string{"l7_flood", "credential_stuffing_distributed", "scraping", "api_enumeration", "automation_ua", "slow_requests", "scanner_probing"}

// BuiltinProfiles lists the names LoadProfile accepts besides file contents.
var BuiltinProfiles = []string{"bank", "health"}

// BuiltinProfile returns a built-in profile by name.
func BuiltinProfile(name string) (*Profile, error) {
	for _, n := range BuiltinProfiles {
		if n == name {
			data, err := builtin.ReadFile("data/" + name + ".json")
			if err != nil {
				return nil, err
			}
			return LoadProfile(bytes.NewReader(data))
		}
	}
	return nil, fmt.Errorf("no built-in profile %q (have %s)", name, strings.Join(BuiltinProfiles, ", "))
}

// DefaultMix returns the built-in attack mix.
func DefaultMix() *Mix {
	data, err := builtin.ReadFile("data/default-mix.json")
	if err != nil {
		panic(err)
	}
	m, err := LoadMix(bytes.NewReader(data))
	if err != nil {
		panic(err)
	}
	return m
}

func decode(r io.Reader, v any) error {
	data, err := io.ReadAll(io.LimitReader(r, MaxConfigSize+1))
	if err != nil {
		return err
	}
	if len(data) > MaxConfigSize {
		return fmt.Errorf("file larger than %d bytes", MaxConfigSize)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("extra data after the JSON value")
	}
	return nil
}

// LoadProfile reads and checks a profile in JSON.
func LoadProfile(r io.Reader) (*Profile, error) {
	var p Profile
	if err := decode(r, &p); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("profile %q: %w", p.Name, err)
	}
	return &p, nil
}

// LoadMix reads and checks an attack mix in JSON.
func LoadMix(r io.Reader) (*Mix, error) {
	var m Mix
	if err := decode(r, &m); err != nil {
		return nil, fmt.Errorf("attack mix: %w", err)
	}
	if err := m.validate(); err != nil {
		return nil, fmt.Errorf("attack mix: %w", err)
	}
	return &m, nil
}

var (
	nameRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	idRE   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
	methRE = regexp.MustCompile(`^[A-Z]{1,16}$`)
)

// checkPath accepts an absolute request target with no spaces, quotes,
// backslashes or control characters, so generated lines always parse.
func checkPath(what, p string, optional bool) error {
	if p == "" && optional {
		return nil
	}
	if !strings.HasPrefix(p, "/") || len(p) > maxText {
		return fmt.Errorf("%s %q must start with / and be at most %d bytes", what, p, maxText)
	}
	if !printable(p) || strings.ContainsAny(p, " ") {
		return fmt.Errorf("%s %q has a space, quote, backslash or control character", what, p)
	}
	return nil
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

func checkUA(ua string) error {
	if ua == "" || len(ua) > maxText || !printable(ua) {
		return fmt.Errorf("user agent %q must be 1 to %d printable ASCII bytes without quotes or backslashes", ua, maxText)
	}
	return nil
}

func checkRate(what string, v float64) error {
	if !(v >= 0 && v <= maxRate) { // also rejects NaN
		return fmt.Errorf("%s must be between 0 and %g", what, float64(maxRate))
	}
	return nil
}

func (p *Profile) validate() error {
	if !nameRE.MatchString(p.Name) {
		return errors.New("name must be lower-case letters, digits, - or _, at most 32 bytes")
	}
	u, err := url.Parse(p.BaseURL)
	if err != nil || u.Scheme != "https" || u.Path != "" || u.RawQuery != "" || u.User != nil ||
		!(u.Host == "example.com" || strings.HasSuffix(u.Host, ".example.com")) || !printable(p.BaseURL) {
		return fmt.Errorf("base_url %q must be https://example.com or a host under it, with no path", p.BaseURL)
	}
	if len(p.Pages) == 0 || len(p.Pages) > maxItems || len(p.Assets) > maxItems || len(p.API) > maxItems {
		return fmt.Errorf("need 1 to %d pages and at most %d assets and API endpoints", maxItems, maxItems)
	}
	public := false
	for _, pg := range p.Pages {
		if err := checkPath("page", pg.Path, false); err != nil {
			return err
		}
		if pg.Weight < 1 || pg.Weight > 1e6 || pg.Bytes < 0 || pg.Bytes > 1e9 {
			return fmt.Errorf("page %q: weight must be 1 to 1000000 and bytes 0 to 1e9", pg.Path)
		}
		public = public || !pg.Login
	}
	if !public {
		return errors.New("at least one page must not need login")
	}
	for _, a := range p.Assets {
		if err := checkPath("asset", a.Path, false); err != nil {
			return err
		}
		if a.Bytes < 0 || a.Bytes > 1e9 {
			return fmt.Errorf("asset %q: bytes must be 0 to 1e9", a.Path)
		}
	}
	for _, e := range p.API {
		if err := checkPath("API path", e.Path, false); err != nil {
			return err
		}
		if !methRE.MatchString(e.Method) || e.Weight < 1 || e.Weight > 1e6 || e.Bytes < 0 || e.Bytes > 1e9 || (e.Status != 0 && (e.Status < 100 || e.Status > 599)) {
			return fmt.Errorf("API endpoint %q: bad method, weight, status or bytes", e.Path)
		}
	}
	l := p.Login
	for _, c := range []struct {
		what, path string
		optional   bool
	}{{"login.page", l.Page, false}, {"login.submit", l.Submit, false}, {"login.landing", l.Landing, false},
		{"login.mfa_page", l.MFAPage, true}, {"login.mfa_submit", l.MFASubmit, true},
		{"uptime_path", p.UptimePath, false}, {"enumeration_path", p.EnumerationPath, false}} {
		if err := checkPath(c.what, c.path, c.optional); err != nil {
			return err
		}
	}
	if (l.MFAPage == "") != (l.MFASubmit == "") {
		return errors.New("login.mfa_page and login.mfa_submit must both be set or both be empty")
	}
	for what, paths := range map[string][]string{"crawler_paths": p.CrawlerPaths, "flood_paths": p.FloodPaths, "scrape_paths": p.ScrapePaths} {
		if len(paths) == 0 || len(paths) > maxItems {
			return fmt.Errorf("%s needs 1 to %d paths", what, maxItems)
		}
		for _, s := range paths {
			if err := checkPath(what, s, false); err != nil {
				return err
			}
		}
	}
	if len(p.API) == 0 && p.MobileSessionsPerMinute > 0 {
		return errors.New("mobile_sessions_per_minute needs at least one API endpoint")
	}
	if p.IDRange[0] < 0 || p.IDRange[1] <= p.IDRange[0] {
		return errors.New("id_range must be [low, high] with 0 <= low < high")
	}
	if err := checkUA(p.MobileUserAgent); err != nil {
		return fmt.Errorf("mobile_user_agent: %w", err)
	}
	for what, v := range map[string]float64{"sessions_per_minute": p.SessionsPerMinute,
		"login_sessions_per_minute": p.LoginSessionsPerMinute, "mobile_sessions_per_minute": p.MobileSessionsPerMinute} {
		if err := checkRate(what, v); err != nil {
			return err
		}
	}
	if len(p.LoginPeaks) > maxItems {
		return fmt.Errorf("at most %d login peaks", maxItems)
	}
	for i := range p.LoginPeaks {
		pk := &p.LoginPeaks[i]
		at, err := time.Parse("15:04", pk.Start)
		if err != nil {
			return fmt.Errorf("login peak start %q must be HH:MM", pk.Start)
		}
		d, err := time.ParseDuration(pk.Duration)
		if err != nil || d <= 0 || d > 24*time.Hour {
			return fmt.Errorf("login peak duration %q must be between 0 and 24h", pk.Duration)
		}
		if !(pk.Factor >= 0 && pk.Factor <= 100) {
			return errors.New("login peak factor must be between 0 and 100")
		}
		if len(pk.DaysOfMonth) > 31 {
			return errors.New("login peak lists more than 31 days")
		}
		for _, day := range pk.DaysOfMonth {
			if day < 1 || day > 31 {
				return fmt.Errorf("login peak day %d must be 1 to 31", day)
			}
		}
		pk.start = int64(at.Hour()*3600+at.Minute()*60) * 1000
		pk.length = d.Milliseconds()
	}
	return nil
}

func (m *Mix) validate() error {
	if len(m.Attacks) > maxItems {
		return fmt.Errorf("at most %d attacks", maxItems)
	}
	seen := map[string]bool{}
	for _, a := range m.Attacks {
		if !idRE.MatchString(a.ID) {
			return fmt.Errorf("attack id %q must be 1 to 32 letters, digits, - or _", a.ID)
		}
		if seen[a.ID] {
			return fmt.Errorf("attack id %q is used twice", a.ID)
		}
		seen[a.ID] = true
		known := false
		for _, k := range Kinds {
			known = known || k == a.Kind
		}
		if !known {
			return fmt.Errorf("attack %s: unknown kind %q (have %s)", a.ID, a.Kind, strings.Join(Kinds, ", "))
		}
		if _, _, err := parseOffset(a.Start, true); err != nil {
			return fmt.Errorf("attack %s: start: %w", a.ID, err)
		}
		if _, _, err := parseOffset(a.Duration, false); err != nil {
			return fmt.Errorf("attack %s: duration: %w", a.ID, err)
		}
		if err := checkRate("rate", a.Rate); err != nil {
			return fmt.Errorf("attack %s: %w", a.ID, err)
		}
		if a.Clients < 0 || a.Clients > maxClients {
			return fmt.Errorf("attack %s: clients must be 0 to %d", a.ID, maxClients)
		}
		if len(a.Paths) > maxItems || len(a.UserAgents) > maxItems {
			return fmt.Errorf("attack %s: at most %d paths and user agents", a.ID, maxItems)
		}
		for _, p := range a.Paths {
			if err := checkPath("path", p, false); err != nil {
				return fmt.Errorf("attack %s: %w", a.ID, err)
			}
		}
		for _, ua := range a.UserAgents {
			if err := checkUA(ua); err != nil {
				return fmt.Errorf("attack %s: %w", a.ID, err)
			}
		}
	}
	return nil
}

// parseOffset reads "25%" (a share of the time range, as a fraction) or a Go
// duration such as "30m". zeroOK allows a zero value.
func parseOffset(s string, zeroOK bool) (frac float64, d time.Duration, err error) {
	if pct, ok := strings.CutSuffix(s, "%"); ok {
		f, err := strconv.ParseFloat(pct, 64)
		if err != nil || !(f >= 0 && f <= 100) || (f == 0 && !zeroOK) {
			return 0, 0, fmt.Errorf("%q must be a percentage from 0 to 100", s)
		}
		return f / 100, 0, nil
	}
	d, err = time.ParseDuration(s)
	if err != nil || d < 0 || (d == 0 && !zeroOK) || d > 366*24*time.Hour {
		return 0, 0, fmt.Errorf("%q must be a duration such as 30m, or a percentage such as 25%%", s)
	}
	return 0, d, nil
}

// ParseSize reads a byte count such as 1GB, 500MB, 64KiB or 1000. KB, MB, GB
// and TB are powers of 1000; KiB, MiB, GiB and TiB are powers of 1024.
func ParseSize(s string) (int64, error) {
	units := []struct {
		suffix string
		mult   float64
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"TiB", 1 << 40},
		{"KB", 1e3}, {"MB", 1e6}, {"GB", 1e9}, {"TB", 1e12}, {"B", 1}}
	mult := 1.0
	num := strings.TrimSpace(s)
	for _, u := range units {
		if n, ok := strings.CutSuffix(num, u.suffix); ok {
			num, mult = strings.TrimSpace(n), u.mult
			break
		}
	}
	f, err := strconv.ParseFloat(num, 64)
	if err != nil || !(f >= 0) || f*mult > 1e13 {
		return 0, fmt.Errorf("size %q must be a number of bytes up to 10TB, such as 1GB or 500MB", s)
	}
	return int64(f * mult), nil
}
