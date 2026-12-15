// SPDX-License-Identifier: Apache-2.0

package anonymize

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net/netip"
	"net/url"
	"strings"

	"github.com/sovereigninfralab/headgate/internal/event"
)

// TokenPrefix starts every token. The 1 is the token version: a change to
// how tokens are made gets a new prefix, so old and new tokens never mix.
const TokenPrefix = "h1:"

// KeySize is the size of a generated key, and the smallest key accepted.
const KeySize = 32

// PrefixMode says what happens to the client's network prefix.
type PrefixMode string

const (
	PrefixKeep PrefixMode = "keep" // keep the truncated prefix, such as 192.0.2.0/24
	PrefixHash PrefixMode = "hash" // replace it with a token, so networks can be told apart but not named
	PrefixDrop PrefixMode = "drop" // remove it
)

// ParsePrefixMode reads keep, hash or drop.
func ParsePrefixMode(s string) (PrefixMode, error) {
	switch m := PrefixMode(s); m {
	case PrefixKeep, PrefixHash, PrefixDrop:
		return m, nil
	}
	return "", fmt.Errorf("prefix mode %q must be keep, hash or drop", s)
}

// Options configure an Anonymizer.
type Options struct {
	Key       []byte     // secret key, at least KeySize bytes; see LoadOrCreateKey
	Prefix    PrefixMode // default PrefixKeep
	KeepQuery []string   // query parameter names to keep; all others are dropped
}

// Anonymizer removes client addresses and query data from events. It is
// safe for use by one goroutine at a time.
type Anonymizer struct {
	mac       hash.Hash
	prefix    PrefixMode
	keepQuery map[string]bool
	sum       []byte
}

// New returns an Anonymizer. The key is copied.
func New(o Options) (*Anonymizer, error) {
	if len(o.Key) < KeySize {
		return nil, fmt.Errorf("anonymization key must be at least %d bytes, not %d", KeySize, len(o.Key))
	}
	if o.Prefix == "" {
		o.Prefix = PrefixKeep
	}
	if _, err := ParsePrefixMode(string(o.Prefix)); err != nil {
		return nil, err
	}
	a := &Anonymizer{
		mac:       hmac.New(sha256.New, append([]byte(nil), o.Key...)),
		prefix:    o.Prefix,
		keepQuery: map[string]bool{},
	}
	for _, name := range o.KeepQuery {
		if name == "" || strings.ContainsAny(name, "&=") {
			return nil, fmt.Errorf("query parameter name %q is empty or has & or =", name)
		}
		a.keepQuery[name] = true
	}
	return a, nil
}

// token returns TokenPrefix and the first 16 bytes of
// HMAC-SHA256(key, domain || 0x00 || data), in lower-case hex. The domain
// keeps address, prefix and host-name tokens apart.
func (a *Anonymizer) token(domain string, data []byte) string {
	a.mac.Reset()
	a.mac.Write([]byte(domain))
	a.mac.Write([]byte{0})
	a.mac.Write(data)
	a.sum = a.mac.Sum(a.sum[:0])
	return TokenPrefix + hex.EncodeToString(a.sum[:16])
}

// Token returns the token for an address. Every textual form of the same
// address gives the same token: IPv4-mapped IPv6 addresses count as IPv4,
// and zones are ignored.
func (a *Anonymizer) Token(addr netip.Addr) string {
	addr = addr.Unmap().WithZone("")
	return a.token("ip", addr.AsSlice())
}

// PrefixToken returns the token for a network prefix.
func (a *Anonymizer) PrefixToken(p netip.Prefix) string {
	p = p.Masked()
	b := append(p.Addr().AsSlice(), byte(p.Bits()))
	return a.token("prefix", b)
}

// NameToken returns the token for a client field that is not an address,
// such as a host name logged when the server does reverse lookups.
func (a *Anonymizer) NameToken(name string) string {
	return a.token("name", []byte(strings.ToLower(name)))
}

// ClientPrefix returns the default network of addr: /24 for IPv4 (including
// IPv4-mapped IPv6) and /48 for IPv6.
func ClientPrefix(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap().WithZone("")
	bits := IPv6Bits
	if addr.Is4() {
		bits = IPv4Bits
	}
	p, _ := addr.Prefix(bits)
	return p
}

// Event returns e with the client address replaced by a token and query
// data removed:
//
//   - ClientIP is cleared and ClientKey becomes the address's token.
//   - ClientPrefix is truncated to /24 or /48, replaced by a token in
//     ClientPrefixKey, or dropped, as configured.
//   - RawQuery keeps only the parameters in Options.KeepQuery.
//   - Referrer loses its user name, password, query and fragment.
//   - The client address, in any textual form, is replaced by its token in
//     Path, RawQuery, Host, UserAgent and Referrer, and so is any address
//     used as the referrer's host.
func (a *Anonymizer) Event(e event.Event) event.Event {
	addr := e.ClientIP
	if !addr.IsValid() {
		addr, _ = parseLenient(e.ClientKey)
	}
	switch {
	case addr.IsValid():
		addr = addr.Unmap().WithZone("")
		e.ClientKey = a.Token(addr)
		if !e.ClientPrefix.IsValid() {
			e.ClientPrefix = ClientPrefix(addr)
		}
	case strings.HasPrefix(e.ClientKey, TokenPrefix):
		// Already anonymized.
	case e.ClientKey != "":
		e.ClientKey = a.NameToken(e.ClientKey)
	}
	e.ClientIP = netip.Addr{}

	if p := e.ClientPrefix; p.IsValid() {
		p = shorten(p)
		e.ClientPrefix = netip.Prefix{}
		switch a.prefix {
		case PrefixKeep:
			e.ClientPrefix = p
		case PrefixHash:
			e.ClientPrefixKey = a.PrefixToken(p)
		}
	}

	scrub := func(s string) string { return a.scrub(s, addr) }
	e.Path = scrub(e.Path)
	e.RawQuery = scrub(a.filterQuery(e.RawQuery))
	e.Host = scrub(e.Host)
	e.UserAgent = scrub(e.UserAgent)
	e.Referrer = a.referrer(e.Referrer, addr)
	return e
}

// shorten truncates p to at most /24 or /48.
func shorten(p netip.Prefix) netip.Prefix {
	addr := p.Addr().Unmap().WithZone("")
	bits := p.Bits()
	if p.Addr().Is4In6() {
		bits -= 96
	}
	limit := IPv6Bits
	if addr.Is4() {
		limit = IPv4Bits
	}
	out, _ := addr.Prefix(max(0, min(bits, limit)))
	return out
}

// filterQuery keeps the parameters named in KeepQuery, in their order, as
// logged. Names are compared after percent-decoding.
func (a *Anonymizer) filterQuery(q string) string {
	if q == "" || len(a.keepQuery) == 0 {
		return ""
	}
	var kept []string
	for _, part := range strings.Split(q, "&") {
		name, _, _ := strings.Cut(part, "=")
		if n, err := url.QueryUnescape(name); err == nil && a.keepQuery[n] {
			kept = append(kept, part)
		}
	}
	return strings.Join(kept, "&")
}

// referrer keeps the scheme, host and path of a referrer, without user
// information, query or fragment. An address used as the host becomes a
// token. Text that is not a URL is cut at the first ? or #.
func (a *Anonymizer) referrer(s string, addr netip.Addr) string {
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" {
		s, _, _ = strings.Cut(s, "?")
		s, _, _ = strings.Cut(s, "#")
		return a.scrub(s, addr)
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	if p := a.scrub(u.Path, addr); p != u.Path {
		u.Path, u.RawPath = p, ""
	}
	if host := u.Hostname(); host != "" {
		if ip, ok := parseLenient(host); ok {
			tok := a.Token(ip)
			if port := u.Port(); port != "" {
				tok += ":" + port
			}
			u.Host = tok
		}
	}
	return a.scrub(u.String(), addr)
}

// scrub replaces every textual form of addr in s with its token. Forms
// include IPv4 with leading zeros, IPv6 in any case, with or without
// leading zeros and ::, IPv4-mapped IPv6 in dotted or hex form, and colons
// or dots written as %3A or %2E.
func (a *Anonymizer) scrub(s string, addr netip.Addr) string {
	if s == "" || !addr.IsValid() {
		return s
	}
	if strings.Contains(s, "%") {
		if d := decodeIPChars(s); d != s {
			if r := a.replace(d, addr); r != d {
				s = r // the decoded text had the address; keep the scrubbed, decoded form
			}
		}
	}
	// One run of text can hold the address more than once ("::1::1"), and
	// a pass replaces one match per run, so repeat until nothing changes.
	// Each token breaks the run it lands in, so this ends; the limit is a
	// guard, after which the whole field is replaced.
	for pass := 0; pass < maxPasses; pass++ {
		r := a.replace(s, addr)
		if r == s {
			return s
		}
		s = r
	}
	return a.Token(addr)
}

// maxPasses bounds the replacement passes in scrub.
const maxPasses = 64

func (a *Anonymizer) replace(s string, addr netip.Addr) string {
	var b strings.Builder
	last := 0
	tok := ""
	for _, alts := range candidates(s) {
		for _, m := range alts {
			ip, ok := parseLenient(s[m[0]:m[1]])
			if !ok || ip.Unmap().WithZone("") != addr {
				continue
			}
			if tok == "" {
				tok = a.Token(addr)
			}
			b.WriteString(s[last:m[0]])
			b.WriteString(tok)
			last = m[1]
			break
		}
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// decodeIPChars decodes %3A and %2E (in either case), the escapes that can
// hide an address in a URL.
func decodeIPChars(s string) string {
	r := strings.NewReplacer("%3A", ":", "%3a", ":", "%2E", ".", "%2e", ".")
	return r.Replace(s)
}

// maxGlue is how many leading characters of a run are skipped, at most, to
// find an address glued to other hex digits.
const maxGlue = 128

func isIPChar(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == ':' || c == '.'
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// candidates returns the spans of s that might be addresses, in order and
// without overlaps between groups. Each group lists alternative spans for
// one piece of text, best first: a run of hex digits, colons and dots as a
// whole, then without a trailing :port. Dotted quads inside a longer run,
// such as "ab192.0.2.10", are groups of their own.
func candidates(s string) [][][2]int {
	var out [][][2]int
	for i := 0; i < len(s); {
		if !isIPChar(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isIPChar(s[j]) {
			j++
		}
		out = append(out, runCandidates(s, i, j)...)
		i = j
	}
	return out
}

func runCandidates(s string, i, j int) [][][2]int {
	run := strings.Trim(s[i:j], ".")
	if run == "" {
		return nil
	}
	start := i + strings.Index(s[i:j], run)
	end := start + len(run)
	// Whole run, then without :port; then the same from later start
	// offsets, for addresses glued to hex digits before them, as in
	// "%202001:db8::1" once a space is percent-encoded.
	var whole [][2]int
	for off := 0; off < len(run) && off <= maxGlue; off++ {
		if off > 0 && !strings.Contains(run[off:], ":") {
			break // only IPv6 can be glued; dotted quads are found below
		}
		r := run[off:]
		if _, ok := parseLenient(r); ok {
			whole = append(whole, [2]int{start + off, end})
		}
		if k := strings.LastIndexByte(r, ':'); k > 0 && digits(r[k+1:]) {
			if _, ok := parseLenient(r[:k]); ok {
				whole = append(whole, [2]int{start + off, start + off + k})
			}
		}
	}
	if len(whole) > 0 {
		return [][][2]int{whole}
	}
	var out [][][2]int
	for k := start; k < end; {
		if !isDigit(s[k]) || (k > start && isDigit(s[k-1])) {
			k++
			continue
		}
		if q := quadEnd(s, k, end); q > 0 {
			out = append(out, [][2]int{{k, q}})
			k = q
			continue
		}
		k++
	}
	return out
}

// quadEnd returns the end of a dotted quad of 1-3 digit numbers starting at
// k, or 0.
func quadEnd(s string, k, end int) int {
	for part := 0; part < 4; part++ {
		n := 0
		for k < end && isDigit(s[k]) && n < 3 {
			k++
			n++
		}
		if n == 0 || (k < end && isDigit(s[k])) {
			return 0
		}
		if part < 3 {
			if k >= end || s[k] != '.' {
				return 0
			}
			k++
		}
	}
	return k
}

func digits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

// parseLenient parses an IPv4 or IPv6 address, also accepting IPv4 parts
// with leading zeros (192.000.002.010), brackets ([2001:db8::1]) and zones.
// Leading zeros are read as decimal, as most log readers would show them.
func parseLenient(s string) (netip.Addr, bool) {
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if a, err := netip.ParseAddr(s); err == nil {
		return a, true
	}
	if i := strings.IndexByte(s, '%'); i > 0 {
		if a, err := netip.ParseAddr(s[:i]); err == nil {
			return a, true
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return netip.Addr{}, false
	}
	var b [4]byte
	for i, p := range parts {
		if len(p) == 0 || len(p) > 3 || !digits(p) {
			return netip.Addr{}, false
		}
		n := 0
		for _, c := range []byte(p) {
			n = n*10 + int(c-'0')
		}
		if n > 255 {
			return netip.Addr{}, false
		}
		b[i] = byte(n)
	}
	return netip.AddrFrom4(b), true
}

// errKeyPerm is returned for key files that others can read or write.
var errKeyPerm = errors.New("key file is readable or writable by group or others; run chmod 600 on it")
