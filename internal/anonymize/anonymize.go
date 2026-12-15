// SPDX-License-Identifier: Apache-2.0

// Package anonymize shortens client addresses before they appear in a report,
// so a summary can be shared without identifying individual visitors.
package anonymize

import "net/netip"

// IPv4Bits and IPv6Bits are the prefix lengths kept: the /24 network for IPv4
// and the /48 site prefix for IPv6. The rest of the address is set to zero.
const (
	IPv4Bits = 24
	IPv6Bits = 48
)

// Redacted replaces a client field that is not an IP address, such as a host
// name written when the web server does reverse DNS lookups.
const Redacted = "(redacted)"

// Client returns the anonymized form of a logged client address:
// "192.0.2.0/24" for 192.0.2.10 and "2001:db8:1::/48" for 2001:db8:1:2::5.
// IPv4-mapped IPv6 addresses are treated as IPv4. Anything that is not an IP
// address becomes Redacted.
func Client(s string) string {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return Redacted
	}
	addr = addr.Unmap().WithZone("")
	bits := IPv6Bits
	if addr.Is4() {
		bits = IPv4Bits
	}
	prefix, err := addr.Prefix(bits)
	if err != nil {
		return Redacted
	}
	return prefix.String()
}
