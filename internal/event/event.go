// SPDX-License-Identifier: Apache-2.0

// Package event defines Event, the normalized form of one request that every
// log format is parsed into. Aggregation and rules work on events only, so
// they never depend on the format a log was written in.
//
// The JSON form of an Event is described by docs/schema/event.v1alpha1.json.
package event

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"time"
)

// SchemaVersion identifies the JSON form of Event.
const SchemaVersion = "headgate.event/v1alpha1"

// Source formats an Event can come from.
const (
	FormatCombined = "combined" // NCSA Combined Log Format (Apache, NGINX)
	FormatCommon   = "common"   // NCSA Common Log Format
)

// Event is one request, normalized from any supported log format.
//
// When anonymization is on, ClientIP is the zero netip.Addr, ClientKey is an
// anonymized token, and ClientPrefix is truncated, hashed or dropped as
// configured (a hashed prefix goes in ClientPrefixKey). Code that needs to tell clients apart uses ClientKey, never
// ClientIP, so it works the same either way.
type Event struct {
	Time            time.Time      `json:"time"`                        // when the request was received, in UTC
	ClientIP        netip.Addr     `json:"client_ip,omitzero"`          // zero when anonymized
	ClientKey       string         `json:"client_key"`                  // the IP address as text, or an anonymized token
	ClientPrefix    netip.Prefix   `json:"client_prefix,omitzero"`      // network of the client, such as 192.0.2.0/24
	ClientPrefixKey string         `json:"client_prefix_key,omitempty"` // token for the network, when anonymization hashes prefixes
	Method          string         `json:"method,omitempty"`            // empty when the request line was malformed
	Host            string         `json:"host,omitempty"`              // Host header or virtual host, when logged
	Path            string         `json:"path,omitempty"`              // request path, without the query string
	RawQuery        string         `json:"raw_query,omitempty"`         // query string as logged; removed when anonymized
	Protocol        string         `json:"protocol,omitempty"`          // such as HTTP/1.1
	Status          int            `json:"status"`                      // response status code
	BytesSent       int64          `json:"bytes_sent"`                  // response body bytes
	Duration        *time.Duration `json:"duration_ns,omitempty"`       // request time in nanoseconds, when logged
	UserAgent       string         `json:"user_agent,omitempty"`        // User-Agent header
	Referrer        string         `json:"referrer,omitempty"`          // Referer header
	NetworkOperator uint32         `json:"network_operator,omitempty"`  // autonomous system number, when a map file is given
	Country         string         `json:"country,omitempty"`           // ISO 3166-1 alpha-2 code, when a map file is given
	SourceFormat    string         `json:"source_format"`               // FormatCombined, FormatCommon, ...
	SourceLine      int64          `json:"source_line"`                 // line number in the input, from 1
}

// Validate reports the first way e breaks the rules of the event schema.
func (e Event) Validate() error {
	switch {
	case e.Time.IsZero():
		return errors.New("time is missing")
	case e.Time.Location() != time.UTC:
		return fmt.Errorf("time %s is not in UTC", e.Time)
	case e.ClientKey == "":
		return errors.New("client_key is missing")
	case e.ClientIP.IsValid() && e.ClientIP.Zone() != "":
		return fmt.Errorf("client_ip %s has a zone", e.ClientIP)
	case e.ClientPrefix.IsValid() && e.ClientPrefixKey != "":
		return errors.New("client_prefix and client_prefix_key are both set")
	case e.Status < 100 || e.Status > 999:
		return fmt.Errorf("status %d is not a three-digit code", e.Status)
	case e.BytesSent < 0:
		return fmt.Errorf("bytes_sent %d is negative", e.BytesSent)
	case e.Duration != nil && *e.Duration < 0:
		return fmt.Errorf("duration %s is negative", *e.Duration)
	case e.Country != "" && !isCountryCode(e.Country):
		return fmt.Errorf("country %q is not a two-letter upper-case code", e.Country)
	case !formatRE.MatchString(e.SourceFormat):
		return fmt.Errorf("source_format %q is not a lower-case name such as combined", e.SourceFormat)
	case e.SourceLine < 1:
		return fmt.Errorf("source_line %d is not positive", e.SourceLine)
	}
	return nil
}

var formatRE = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

func isCountryCode(s string) bool {
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}
