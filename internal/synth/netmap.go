// SPDX-License-Identifier: Apache-2.0

package synth

import (
	"encoding/json"
	"io"
	"math/rand/v2"
	"net/netip"
)

// NetmapSchema identifies the format of netmap.json.
const NetmapSchema = "headgate.netmap/v1alpha1"

// Network is one entry of the synthetic map from addresses to network
// operators and countries. Operators are fictional and use AS numbers
// reserved for documentation (RFC 5398: 64496-64511).
type Network struct {
	Prefix   netip.Prefix `json:"prefix"`
	ASN      uint32       `json:"asn"`
	Operator string       `json:"operator"`
	Country  string       `json:"country"`
	Kind     string       `json:"kind"` // residential, mobile, hosting, proxy, search, monitoring
}

// Netmap is the content of netmap.json.
type Netmap struct {
	Schema    string    `json:"schema"`
	Synthetic bool      `json:"synthetic"`
	Note      string    `json:"note"`
	Networks  []Network `json:"networks"`
}

// pool names the networks that one kind of client draws addresses from.
type pool string

const (
	poolHome    pool = "home"    // browsing sessions
	poolMobile  pool = "mobile"  // mobile-app clients
	poolSearch  pool = "search"  // the declared crawler
	poolMonitor pool = "monitor" // uptime checks
	poolHosting pool = "hosting" // floods, scraping, automation
	poolProxy   pool = "proxy"   // distributed credential stuffing
	poolVPS     pool = "vps"     // scanners, enumeration, slow requests
)

type network struct {
	Network
	pool pool
}

// networks uses only documentation ranges (RFC 5737, RFC 3849) and private
// ranges (RFC 1918, RFC 4193).
var networks = []network{
	{Network{netip.MustParsePrefix("10.10.0.0/16"), 64496, "Example Residential Broadband", "US", "residential"}, poolHome},
	{Network{netip.MustParsePrefix("203.0.113.0/25"), 64496, "Example Residential Broadband", "US", "residential"}, poolHome},
	{Network{netip.MustParsePrefix("10.11.0.0/16"), 64497, "Example Cable Canada", "CA", "residential"}, poolHome},
	{Network{netip.MustParsePrefix("2001:db8:10::/48"), 64496, "Example Residential Broadband", "US", "residential"}, poolHome},
	{Network{netip.MustParsePrefix("10.20.0.0/16"), 64498, "Example Mobile Wireless", "US", "mobile"}, poolMobile},
	{Network{netip.MustParsePrefix("2001:db8:20::/48"), 64498, "Example Mobile Wireless", "US", "mobile"}, poolMobile},
	{Network{netip.MustParsePrefix("192.0.2.0/27"), 64499, "Example Search", "US", "search"}, poolSearch},
	{Network{netip.MustParsePrefix("192.0.2.32/27"), 64500, "Example Uptime Monitoring", "US", "monitoring"}, poolMonitor},
	{Network{netip.MustParsePrefix("198.51.100.0/24"), 64501, "Example Cloud Hosting", "NL", "hosting"}, poolHosting},
	{Network{netip.MustParsePrefix("172.16.0.0/16"), 64502, "Example Compute", "DE", "hosting"}, poolHosting},
	{Network{netip.MustParsePrefix("2001:db8:30::/48"), 64502, "Example Compute", "DE", "hosting"}, poolHosting},
	{Network{netip.MustParsePrefix("10.40.0.0/16"), 64503, "Example Residential Proxy Network", "BR", "proxy"}, poolProxy},
	{Network{netip.MustParsePrefix("10.41.0.0/16"), 64503, "Example Residential Proxy Network", "US", "proxy"}, poolProxy},
	{Network{netip.MustParsePrefix("192.0.2.128/25"), 64504, "Example Virtual Servers", "SG", "hosting"}, poolVPS},
	{Network{netip.MustParsePrefix("203.0.113.128/25"), 64505, "Example Budget Hosting", "US", "hosting"}, poolVPS},
}

// SyntheticNetmap returns the map written as netmap.json.
func SyntheticNetmap() Netmap {
	m := Netmap{Schema: NetmapSchema, Synthetic: true,
		Note: "Fictional operators for Headgate's synthetic logs. Addresses are documentation or private ranges; AS numbers are reserved for documentation (RFC 5398)."}
	for _, n := range networks {
		m.Networks = append(m.Networks, n.Network)
	}
	return m
}

// Lookup returns the network that contains a, if any.
func (m Netmap) Lookup(a netip.Addr) (Network, bool) {
	for _, n := range m.Networks {
		if n.Prefix.Contains(a) {
			return n, true
		}
	}
	return Network{}, false
}

func writeNetmap(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(SyntheticNetmap())
}

// address returns a random host address from one of the pool's networks,
// never the first or last address of an IPv4 network.
func address(rng *rand.Rand, p pool) string {
	var cand []netip.Prefix
	for _, n := range networks {
		if n.pool == p {
			cand = append(cand, n.Prefix)
		}
	}
	pfx := cand[rng.IntN(len(cand))]
	b := pfx.Addr().AsSlice()
	hostBits := len(b)*8 - pfx.Bits()
	for {
		for i := len(b) - 1; i >= 0; i-- {
			bitsHere := min(8, max(0, hostBits-(len(b)-1-i)*8))
			if bitsHere == 0 {
				break
			}
			mask := byte(1<<bitsHere - 1)
			b[i] = b[i]&^mask | byte(rng.UintN(256))&mask
		}
		a, _ := netip.AddrFromSlice(b)
		if a.Is6() || (a != pfx.Masked().Addr() && !isLast(a, pfx)) {
			return a.String()
		}
	}
}

func isLast(a netip.Addr, p netip.Prefix) bool {
	n := a.Next()
	return !n.IsValid() || !p.Contains(n)
}
