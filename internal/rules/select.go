// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"slices"
	"strconv"
	"strings"

	"github.com/sovereigninfralab/headgate/internal/event"
)

// selector decides which events a rule counts.
type selector struct {
	groups  []string
	methods []string
	codes   []int
	classes []int // 1 for 1xx, ...
	key     string
}

func newSelector(s Select) selector {
	var sel selector
	sel.groups = slices.Clone(s.PathGroups)
	sel.methods = slices.Clone(s.Methods)
	for _, st := range s.Statuses {
		if strings.HasSuffix(st, "xx") {
			sel.classes = append(sel.classes, int(st[0]-'0'))
		} else if n, err := strconv.Atoi(st); err == nil {
			sel.codes = append(sel.codes, n)
		}
	}
	slices.Sort(sel.groups)
	sel.groups = slices.Compact(sel.groups)
	slices.Sort(sel.methods)
	sel.methods = slices.Compact(sel.methods)
	slices.Sort(sel.codes)
	sel.codes = slices.Compact(sel.codes)
	slices.Sort(sel.classes)
	sel.classes = slices.Compact(sel.classes)
	sel.key = strings.Join(sel.groups, "\x00") + "\x01" + strings.Join(sel.methods, ",") + "\x01" + itoa(sel.codes) + "|" + itoa(sel.classes)
	return sel
}

func itoa(ns []int) string {
	var b strings.Builder
	for _, n := range ns {
		b.WriteString(strconv.Itoa(n))
		b.WriteByte(',')
	}
	return b.String()
}

func (s *selector) all() bool {
	return len(s.groups) == 0 && len(s.methods) == 0 && len(s.codes) == 0 && len(s.classes) == 0
}

func (s *selector) match(e *event.Event, group string) bool {
	if len(s.methods) > 0 && !slices.Contains(s.methods, e.Method) {
		return false
	}
	if len(s.codes)+len(s.classes) > 0 && !slices.Contains(s.codes, e.Status) && !slices.Contains(s.classes, e.Status/100) {
		return false
	}
	if len(s.groups) == 0 {
		return true
	}
	for _, g := range s.groups {
		if glob(g, group) {
			return true
		}
	}
	return false
}

// glob reports whether s matches pattern, where '*' matches any run of
// characters, including '/', and every other character matches itself.
func glob(pattern, s string) bool {
	p, i := 0, 0
	star, mark := -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case p < len(pattern) && pattern[p] == s[i]:
			p++
			i++
		case star >= 0:
			p = star + 1
			mark++
			i = mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
