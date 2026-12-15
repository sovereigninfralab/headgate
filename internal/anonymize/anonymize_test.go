// SPDX-License-Identifier: Apache-2.0

package anonymize

import "testing"

func TestClient(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.10":         "192.0.2.0/24",
		"198.51.100.255":     "198.51.100.0/24",
		"2001:db8:1:2::5":    "2001:db8:1::/48",
		"2001:db8::1":        "2001:db8::/48",
		"::ffff:203.0.113.9": "203.0.113.0/24",
		"fe80::1%eth0":       "fe80::/48",
		"client.example.com": Redacted,
		"":                   Redacted,
		"-":                  Redacted,
		"192.0.2.10:443":     Redacted,
	} {
		if got := Client(in); got != want {
			t.Errorf("Client(%q) = %q, want %q", in, got, want)
		}
	}
}
