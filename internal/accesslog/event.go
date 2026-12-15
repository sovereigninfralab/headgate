// SPDX-License-Identifier: Apache-2.0

package accesslog

import (
	"net/netip"
	"strings"

	"github.com/sovereigninfralab/headgate/internal/anonymize"
	"github.com/sovereigninfralab/headgate/internal/event"
)

// Event converts e, read from the given line number, to the normalized
// event form. The client prefix is the /24 or /48 network of the client
// address; a client that is not an address (a host name) has none. The
// query string goes to RawQuery and the fragment is dropped.
func (e Entry) Event(line int64) event.Event {
	ev := event.Event{
		Time:         e.Time.UTC(),
		ClientKey:    e.Client,
		Method:       e.Method,
		Protocol:     e.Protocol,
		Status:       e.Status,
		BytesSent:    e.Bytes,
		UserAgent:    e.UserAgent,
		Referrer:     e.Referer,
		SourceFormat: event.FormatCommon,
		SourceLine:   line,
	}
	if e.Combined {
		ev.SourceFormat = event.FormatCombined
	}
	if addr, err := netip.ParseAddr(e.Client); err == nil {
		addr = addr.Unmap().WithZone("")
		ev.ClientIP, ev.ClientKey = addr, addr.String()
		ev.ClientPrefix = anonymize.ClientPrefix(addr)
	}
	t, _, _ := strings.Cut(e.Target, "#")
	ev.Path, ev.RawQuery, _ = strings.Cut(t, "?")
	return ev
}
