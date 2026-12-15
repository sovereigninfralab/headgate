// SPDX-License-Identifier: Apache-2.0

package aggregate

import (
	"fmt"
	"regexp"
	"strings"
)

// Pattern replaces a whole path segment that matches Match with Name.
type Pattern struct {
	Name  string         // such as "{n}"
	Match *regexp.Regexp // matched against the whole segment
}

// DefaultPatterns group the segments that vary between requests for the
// same kind of resource. They are tried in order, after any custom patterns.
var DefaultPatterns = []Pattern{
	{"{n}", regexp.MustCompile(`^[0-9]+$`)},
	{"{uuid}", regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)},
	{"{hex}", regexp.MustCompile(`^[0-9A-Fa-f]{16,}$`)},
	{"{token}", regexp.MustCompile(`^h1:[0-9a-f]{32}$`)}, // anonymization tokens
}

// Limits on a path group, so a hostile path cannot make a huge key.
const (
	maxGroupSegments = 32
	maxGroupBytes    = 256
)

// Grouper maps request paths to path groups such as /api/v1/accounts/{n}.
type Grouper struct {
	patterns []Pattern
}

// NewGrouper returns a Grouper that tries custom patterns first, then
// DefaultPatterns. A pattern name must look like {name}.
func NewGrouper(custom []Pattern) (*Grouper, error) {
	nameRE := regexp.MustCompile(`^\{[a-z][a-z0-9_]{0,31}\}$`)
	for _, p := range custom {
		if !nameRE.MatchString(p.Name) || p.Match == nil {
			return nil, fmt.Errorf("path pattern %q: name must be like {name} and match must be set", p.Name)
		}
	}
	return &Grouper{patterns: append(append([]Pattern(nil), custom...), DefaultPatterns...)}, nil
}

// MalformedGroup is the path group of requests with no path, such as those
// whose request line could not be parsed.
const MalformedGroup = "(none)"

// Group returns the path group of path. Paths are split on "/"; each
// segment that matches a pattern is replaced by the pattern's name. Paths
// with more than 32 segments or longer than 256 bytes are cut, and the cut
// is marked with "/...".
func (g *Grouper) Group(path string) string {
	if path == "" {
		return MalformedGroup
	}
	var b strings.Builder
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if i > 0 {
			b.WriteByte('/')
		}
		if i >= maxGroupSegments {
			b.WriteString("...")
			break
		}
		for _, p := range g.patterns {
			if s != "" && p.Match.MatchString(s) {
				s = p.Name
				break
			}
		}
		if b.Len()+len(s) > maxGroupBytes {
			b.WriteString("...")
			break
		}
		b.WriteString(s)
	}
	return b.String()
}

// StaticExtensions are the file extensions counted as static assets.
var StaticExtensions = []string{".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif", ".woff", ".woff2", ".ttf", ".otf"}

func isStatic(path string, exts []string) bool {
	last := path[strings.LastIndexByte(path, '/')+1:]
	dot := strings.LastIndexByte(last, '.')
	if dot < 0 {
		return false
	}
	ext := strings.ToLower(last[dot:])
	for _, e := range exts {
		if ext == e {
			return true
		}
	}
	return false
}
