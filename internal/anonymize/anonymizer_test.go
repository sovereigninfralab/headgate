// SPDX-License-Identifier: Apache-2.0

package anonymize

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sovereigninfralab/headgate/internal/event"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, KeySize) }

func newAnon(t testing.TB, o Options) *Anonymizer {
	t.Helper()
	if o.Key == nil {
		o.Key = key(1)
	}
	a, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestToken(t *testing.T) {
	a1, a1again, a2 := newAnon(t, Options{Key: key(1)}), newAnon(t, Options{Key: key(1)}), newAnon(t, Options{Key: key(2)})
	ip := netip.MustParseAddr("192.0.2.10")
	tok := a1.Token(ip)
	if !strings.HasPrefix(tok, TokenPrefix) || len(tok) != len(TokenPrefix)+32 {
		t.Fatalf("token %q: want %s and 32 hex digits", tok, TokenPrefix)
	}
	if a1again.Token(ip) != tok {
		t.Error("the same key gave different tokens")
	}
	if a2.Token(ip) == tok {
		t.Error("different keys gave the same token")
	}
	if a1.Token(netip.MustParseAddr("192.0.2.11")) == tok {
		t.Error("different addresses gave the same token")
	}
	for _, form := range []string{"::ffff:192.0.2.10", "::ffff:c000:20a"} {
		if a1.Token(netip.MustParseAddr(form)) != tok {
			t.Errorf("%s: token differs from 192.0.2.10", form)
		}
	}
	v6 := netip.MustParseAddr("2001:db8::1")
	if a1.Token(netip.MustParseAddr("2001:0DB8:0000::0001%eth0")) != a1.Token(v6) {
		t.Error("IPv6 forms of one address gave different tokens")
	}
	// Address, prefix and name tokens never collide for the same bytes.
	p := netip.MustParsePrefix("192.0.2.0/24")
	if a1.PrefixToken(p) == a1.Token(netip.MustParseAddr("192.0.2.0")) || a1.NameToken("192.0.2.10") == tok {
		t.Error("token domains are not separated")
	}
	// A fixed vector, so the token format cannot change without notice:
	// HMAC-SHA256(32 bytes of 0x01, "ip" 0x00 c0 00 02 0a), first 16 bytes.
	// Computed independently with:
	//   printf 'ip\x00\xc0\x00\x02\x0a' | openssl dgst -sha256 -mac HMAC -macopt hexkey:0101...01
	if want := "h1:86cfaec8635532e2d75eaf8c50d6f4f7"; tok != want {
		t.Errorf("token for 192.0.2.10 = %s, want %s", tok, want)
	}
}

func TestNewErrors(t *testing.T) {
	for name, o := range map[string]Options{
		"short key":    {Key: make([]byte, KeySize-1)},
		"bad mode":     {Key: key(1), Prefix: "blur"},
		"empty param":  {Key: key(1), KeepQuery: []string{""}},
		"param with =": {Key: key(1), KeepQuery: []string{"a=b"}},
	} {
		if _, err := New(o); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func base() event.Event {
	return event.Event{
		Time:         time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC),
		ClientIP:     netip.MustParseAddr("192.0.2.10"),
		ClientKey:    "192.0.2.10",
		Method:       "GET",
		Host:         "bank.example.com",
		Path:         "/accounts/42",
		RawQuery:     "page=2&session=abc&utm_source=mail",
		Protocol:     "HTTP/1.1",
		Status:       200,
		UserAgent:    "Mozilla/5.0",
		Referrer:     "https://user:pw@www.example.com/search?q=balance#top",
		SourceFormat: event.FormatCombined,
		SourceLine:   1,
	}
}

func TestEvent(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.10")
	tests := []struct {
		name string
		opts Options
		in   func(*event.Event)
		want func(a *Anonymizer, e *event.Event)
	}{
		{"keep prefix, drop query", Options{}, func(*event.Event) {}, func(a *Anonymizer, e *event.Event) {
			e.ClientIP, e.ClientKey = netip.Addr{}, a.Token(ip)
			e.ClientPrefix = netip.MustParsePrefix("192.0.2.0/24")
			e.RawQuery = ""
			e.Referrer = "https://www.example.com/search"
		}},
		{"hash prefix, keep two params", Options{Prefix: PrefixHash, KeepQuery: []string{"page", "utm_source"}}, func(*event.Event) {}, func(a *Anonymizer, e *event.Event) {
			e.ClientIP, e.ClientKey = netip.Addr{}, a.Token(ip)
			e.ClientPrefixKey = a.PrefixToken(netip.MustParsePrefix("192.0.2.0/24"))
			e.RawQuery = "page=2&utm_source=mail"
			e.Referrer = "https://www.example.com/search"
		}},
		{"drop prefix", Options{Prefix: PrefixDrop}, func(*event.Event) {}, func(a *Anonymizer, e *event.Event) {
			e.ClientIP, e.ClientKey, e.RawQuery = netip.Addr{}, a.Token(ip), ""
			e.Referrer = "https://www.example.com/search"
		}},
		{"ipv6 client, wider prefix given", Options{}, func(e *event.Event) {
			e.ClientIP, e.ClientKey = netip.MustParseAddr("2001:db8:1:2::5"), "2001:db8:1:2::5"
			e.ClientPrefix = netip.MustParsePrefix("2001:db8:1:2::/64")
			e.Referrer = ""
		}, func(a *Anonymizer, e *event.Event) {
			e.ClientIP, e.ClientKey, e.RawQuery = netip.Addr{}, a.Token(netip.MustParseAddr("2001:db8:1:2::5")), ""
			e.ClientPrefix = netip.MustParsePrefix("2001:db8:1::/48")
		}},
		{"host name client", Options{}, func(e *event.Event) {
			e.ClientIP, e.ClientKey, e.Referrer = netip.Addr{}, "Client.Example.com", ""
		}, func(a *Anonymizer, e *event.Event) {
			e.ClientKey, e.RawQuery = a.NameToken("client.example.com"), ""
		}},
		{"client key only, address in referrer host and path", Options{}, func(e *event.Event) {
			e.ClientIP = netip.Addr{}
			e.Path = "/ip/192.0.2.10/x"
			e.Referrer = "http://[2001:db8::99]:8080/admin?token=1"
		}, func(a *Anonymizer, e *event.Event) {
			e.ClientKey, e.RawQuery = a.Token(ip), ""
			e.ClientPrefix = netip.MustParsePrefix("192.0.2.0/24")
			e.Path = "/ip/" + a.Token(ip) + "/x"
			e.Referrer = "http://" + a.Token(netip.MustParseAddr("2001:db8::99")) + ":8080/admin"
		}},
		{"already anonymized", Options{}, func(e *event.Event) {
			e.ClientIP, e.ClientKey, e.Referrer, e.RawQuery = netip.Addr{}, "h1:00112233445566778899aabbccddeeff", "", ""
		}, func(a *Anonymizer, e *event.Event) {}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := newAnon(t, tc.opts)
			in := base()
			tc.in(&in)
			want := in
			tc.want(a, &want)
			got := a.Event(in)
			if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
				t.Errorf("Event:\n got %+v\nwant %+v", got, want)
			}
			if err := got.Validate(); err != nil {
				t.Errorf("anonymized event is invalid: %v", err)
			}
			// Idempotent: anonymizing again changes nothing.
			if again := a.Event(got); fmt.Sprintf("%+v", again) != fmt.Sprintf("%+v", got) {
				t.Errorf("second pass changed the event:\n%+v\n%+v", got, again)
			}
		})
	}
}

// forms returns textual forms of addr as they might appear in a log field.
func forms(rng *rand.Rand, addr netip.Addr) []string {
	var out []string
	if addr.Is4() {
		b := addr.As4()
		out = append(out,
			addr.String(),
			fmt.Sprintf("%03d.%03d.%03d.%03d", b[0], b[1], b[2], b[3]),
			fmt.Sprintf("%d.%02d.%d.%03d", b[0], b[1], b[2], b[3]),
			"::ffff:"+addr.String(),
			"::FFFF:"+addr.String(),
			netip.AddrFrom16(addr.As16()).StringExpanded(),
			fmt.Sprintf("::ffff:%x:%x", uint16(b[0])<<8|uint16(b[1]), uint16(b[2])<<8|uint16(b[3])),
			addr.String()+":8443",
			"["+"::ffff:"+addr.String()+"]:443",
		)
	} else {
		s := addr.String()
		out = append(out,
			s,
			strings.ToUpper(s),
			addr.StringExpanded(),
			strings.ToUpper(addr.StringExpanded()),
			s+"%eth0",
			"["+s+"]:8080",
			s+":443",
			strings.ReplaceAll(s, ":", "%3A"),
			strings.ReplaceAll(addr.StringExpanded(), ":", "%3a"),
		)
		// Leading zeros dropped from some groups only.
		g := strings.Split(addr.StringExpanded(), ":")
		for i := range g {
			if rng.IntN(2) == 0 {
				g[i] = strings.TrimLeft(g[i], "0")
				if g[i] == "" {
					g[i] = "0"
				}
			}
		}
		out = append(out, strings.Join(g, ":"))
	}
	return out
}

func randomAddr(rng *rand.Rand) netip.Addr {
	switch rng.IntN(4) {
	case 0:
		return netip.AddrFrom4([4]byte{192, 0, 2, byte(rng.IntN(256))})
	case 1:
		return netip.AddrFrom4([4]byte{10, byte(rng.IntN(256)), byte(rng.IntN(256)), byte(rng.IntN(256))})
	default:
		var b [16]byte
		copy(b[:], []byte{0x20, 0x01, 0x0d, 0xb8})
		for i := 4; i < 16; i++ {
			if rng.IntN(3) > 0 { // leave zero runs, so :: forms appear
				b[i] = byte(rng.IntN(256))
			}
		}
		return netip.AddrFrom16(b)
	}
}

// TestNoAddressInOutput is the property test: for many generated events
// with the client address placed, in any textual form, in every text field,
// the anonymized JSON contains no form of the address.
func TestNoAddressInOutput(t *testing.T) {
	rng := rand.New(rand.NewPCG(2026, 1215))
	for _, mode := range []PrefixMode{PrefixKeep, PrefixHash, PrefixDrop} {
		a := newAnon(t, Options{Prefix: mode, KeepQuery: []string{"ip", "next"}})
		for i := 0; i < 2000; i++ {
			addr := randomAddr(rng)
			fs := forms(rng, addr)
			pick := func() string { return fs[rng.IntN(len(fs))] }
			e := base()
			e.ClientIP = netip.Addr{}
			if rng.IntN(2) == 0 {
				e.ClientIP = addr
			}
			e.ClientKey = pick()
			e.Host = pick()
			e.Path = "/u/" + pick() + "/p"
			e.RawQuery = "ip=" + pick() + "&next=/x/" + pick() + "&other=" + pick()
			e.UserAgent = "Agent/1.0 (from " + pick() + "; build 131.0.0.0)"
			e.Referrer = []string{
				"http://" + pick() + "/r?ip=" + pick(),
				"https://www.example.com/" + pick() + "#" + pick(),
				"not a url " + pick() + "?q",
			}[rng.IntN(3)]
			if strings.Contains(e.ClientKey, "%") || strings.Contains(e.ClientKey, ":4") || strings.Contains(e.ClientKey, ":8") || strings.HasPrefix(e.ClientKey, "[") {
				e.ClientKey = addr.String() // client fields hold a bare address
			}

			out := a.Event(e)
			// The kept prefix is the client's network, by design; it is
			// checked for its length here and left out of the text check,
			// since an address such as 192.0.2.0 is its own network address.
			if p := out.ClientPrefix; p.IsValid() && p.Bits() != map[bool]int{true: IPv4Bits, false: IPv6Bits}[p.Addr().Is4()] {
				t.Fatalf("kept prefix %s is not /%d or /%d", p, IPv4Bits, IPv6Bits)
			}
			check := out
			check.ClientPrefix = netip.Prefix{}
			js, err := json.Marshal(check)
			if err != nil {
				t.Fatal(err)
			}
			text := strings.ToLower(string(js))
			for _, f := range append(fs, addr.String(), addr.StringExpanded()) {
				if strings.Contains(text, strings.ToLower(f)) {
					t.Fatalf("mode %s: form %q of %s survives in %s\ninput %+v", mode, f, addr, js, e)
				}
			}
			// Independent check: no substring of any field parses as the address.
			for _, field := range []string{out.ClientKey, out.Host, out.Path, out.RawQuery, out.UserAgent, out.Referrer} {
				for _, alts := range candidates(field) {
					for _, m := range alts {
						if ip, ok := parseLenient(field[m[0]:m[1]]); ok && ip.Unmap() == addr.Unmap() {
							t.Fatalf("mode %s: %s found in %q", mode, addr, field)
						}
					}
				}
			}
			if out.ClientIP.IsValid() {
				t.Fatalf("ClientIP %v kept", out.ClientIP)
			}
			// UA version numbers that are not the client address stay as they are.
			if !strings.Contains(out.UserAgent, "build 131.0.0.0") {
				t.Fatalf("user agent damaged: %q", out.UserAgent)
			}
		}
	}
}

func TestScrubLeavesOtherText(t *testing.T) {
	a := newAnon(t, Options{})
	ip := netip.MustParseAddr("192.0.2.10")
	for _, s := range []string{
		"Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36",
		"192.0.2.100 and 192.0.2.1 and 10.192.0.2",
		"2001:db8::10 and 13:55:36",
		"/cafe/beef::/",
		"",
	} {
		if got := a.scrub(s, ip); got != s {
			t.Errorf("scrub(%q) = %q, want it unchanged", s, got)
		}
	}
	tok := a.Token(ip)
	for in, want := range map[string]string{
		"x192.0.2.10y":            "x" + tok + "y",
		"ab192.0.2.10":            "ab" + tok,
		"192.0.2.10.":             tok + ".",
		"(192.0.2.10:443)":        "(" + tok + ":443)",
		"a,192.0.2.10,192.0.2.10": "a," + tok + "," + tok,
		"/p%2F192%2E0%2E2%2E10":   "/p%2F" + tok,
	} {
		if got := a.scrub(in, ip); got != want {
			t.Errorf("scrub(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLoadOrCreateKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "headgate.key")
	k1, created, err := LoadOrCreateKey(path)
	if err != nil || !created || len(k1) != KeySize {
		t.Fatalf("create: %d bytes, created %v, %v", len(k1), created, err)
	}
	k2, created, err := LoadOrCreateKey(path)
	if err != nil || created || !bytes.Equal(k1, k2) {
		t.Fatalf("load: created %v, same key %v, %v", created, bytes.Equal(k1, k2), err)
	}
	data, _ := os.ReadFile(path)
	if strings.TrimSpace(string(data)) != hex.EncodeToString(k1) {
		t.Errorf("key file holds %q, want the key in hex", data)
	}
	other := filepath.Join(dir, "other.key")
	k3, _, _ := LoadOrCreateKey(other)
	if bytes.Equal(k1, k3) {
		t.Error("two new keys are equal")
	}

	for name, content := range map[string]string{
		"short.key":  hex.EncodeToString(make([]byte, KeySize-1)),
		"nothex.key": strings.Repeat("zz", KeySize),
		"big.key":    strings.Repeat("00", maxKeyFile),
	} {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(content), 0o600)
		if _, _, err := LoadOrCreateKey(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, _, err := LoadOrCreateKey(dir); err == nil {
		t.Error("a directory was accepted as a key file")
	}
	if _, _, err := LoadOrCreateKey(filepath.Join(dir, "missing", "x.key")); err == nil {
		t.Error("a key was created in a missing directory")
	}
}

// TestKeyFilePermissions runs on Unix only. On Windows, file access is
// controlled by ACLs that Go's mode bits do not show, so the check is not
// made there (see perm_windows.go and docs/anonymization.md).
func TestKeyFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows uses ACLs, which file mode bits do not reflect; the key file check is Unix-only")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "headgate.key")
	if _, _, err := LoadOrCreateKey(path); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("new key file has mode %v, want 0600", perm)
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o602, 0o644, 0o666} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadOrCreateKey(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("mode %v: error %v, want a refusal", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o600, 0o400} {
		os.Chmod(path, mode)
		if _, _, err := LoadOrCreateKey(path); err != nil {
			t.Errorf("mode %v refused: %v", mode, err)
		}
	}
}

func FuzzScrub(f *testing.F) {
	f.Add("/u/192.0.2.10/x", "192.0.2.10")
	f.Add("http://[2001:db8::1]:80/?a=1", "2001:db8::1")
	f.Add("::ffff:c000:20a 192.000.002.010%3A", "192.0.2.10")
	a := newAnon(f, Options{})
	f.Fuzz(func(t *testing.T, s, ipText string) {
		ip, err := netip.ParseAddr(ipText)
		if err != nil {
			return
		}
		ip = ip.Unmap().WithZone("")
		out := a.scrub(s, ip)
		for _, alts := range candidates(out) {
			for _, m := range alts {
				if got, ok := parseLenient(out[m[0]:m[1]]); ok && got.Unmap() == ip {
					t.Fatalf("scrub(%q, %s) = %q still has the address", s, ip, out)
				}
			}
		}
	})
}
