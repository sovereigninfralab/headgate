// SPDX-License-Identifier: Apache-2.0

package summary

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

// WriteJSON writes r as indented JSON followed by a newline.
func WriteJSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

// WriteText writes r as a plain-text report for a terminal.
func WriteText(w io.Writer, r Report) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	p := func(format string, args ...any) { fmt.Fprintf(tw, format, args...) }

	p("Headgate traffic summary\n\n")
	p("Inputs:\t%s\n", strings.Join(r.Inputs, ", "))
	p("Lines read:\t%s\n", count(r.Lines))
	p("Requests:\t%s\n", count(r.Requests))
	if r.UnparsedLines > 0 {
		p("Unparsed lines:\t%s (not in the counts below)\n", count(r.UnparsedLines))
		reasons := make([]string, 0, len(r.UnparsedReasons))
		for k := range r.UnparsedReasons {
			reasons = append(reasons, k)
		}
		sort.Strings(reasons)
		for i, k := range reasons {
			reasons[i] = k + " " + count(r.UnparsedReasons[k])
		}
		p("  by reason:\t%s\n", strings.Join(reasons, ", "))
		for _, ex := range r.UnparsedExamples {
			p("\t  %s line %d: %s\n", ex.Input, ex.Line, ex.Error)
		}
	}
	if r.Requests == 0 {
		p("\nNo requests found. Headgate reads the Common and Combined log formats.\n")
		return tw.Flush()
	}
	p("First request:\t%s\n", stamp(*r.FirstRequest))
	p("Last request:\t%s\n", stamp(*r.LastRequest))
	p("Peak minute:\t%s, %s (average %s per minute)\n",
		r.PeakMinute.Start.Format("2006-01-02 15:04 UTC"), requests(r.PeakMinute.Requests),
		strconv.FormatFloat(r.AveragePerMinute, 'f', -1, 64))
	p("Data sent:\t%s\n", size(r.BytesSent))
	p("Malformed request lines:\t%s\n", count(r.Malformed))
	if r.Anonymized {
		p("Client addresses:\tanonymized (IPv4 /24, IPv6 /48)\n")
	}

	p("\nStatus classes\n")
	classes := make([]string, 0, len(r.StatusClasses))
	for k := range r.StatusClasses {
		classes = append(classes, k)
	}
	sort.Strings(classes)
	for _, k := range classes {
		n := r.StatusClasses[k]
		p("  %s\t%s\t%s\n", k, count(n), percent(float64(n)/float64(r.Requests)))
	}

	section := func(title string, items []Item) {
		if len(items) == 0 {
			return
		}
		p("\n%s\n", title)
		for _, it := range items {
			p("  %s\t%s\t%s\n", count(it.Requests), percent(it.Share), it.Value)
		}
	}
	section("Top status codes", r.TopStatus)
	section("Top methods", r.TopMethods)
	section("Top clients", r.TopClients)
	section("Top paths (query strings removed)", r.TopPaths)
	section("Top user agents", r.TopUserAgents)
	return tw.Flush()
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") }

func requests(n int) string {
	if n == 1 {
		return "1 request"
	}
	return count(n) + " requests"
}

func percent(f float64) string { return strconv.FormatFloat(f*100, 'f', 1, 64) + "%" }

// count formats n with thousands separators: 1234567 -> "1,234,567".
func count(n int) string {
	if n < 0 {
		return "-" + count(-n)
	}
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// size formats a byte count in decimal units: 1500000 -> "1.5 MB".
func size(b int64) string {
	const unit = 1000
	if b < unit {
		return strconv.FormatInt(b, 10) + " B"
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return strconv.FormatFloat(float64(b)/float64(div), 'f', 1, 64) + " " + string("kMGTPE"[exp]) + "B"
}
