// SPDX-License-Identifier: Apache-2.0

// Package rules reads detection rules from JSON files, checks them, and
// evaluates them on window aggregates to produce findings. The file format
// is described in docs/rule-format.md.
package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sovereigninfralab/headgate/internal/findings"
)

// SchemaVersion identifies the rule file format.
const SchemaVersion = "headgate.rule/v1alpha1"

// MaxFileSize is the largest rule file accepted.
const MaxFileSize = 1 << 20

// Fields a rule can require from the input.
const (
	FieldDuration  = "duration"   // request time is logged
	FieldUserAgent = "user_agent" // the User-Agent header is logged (Combined format)
	FieldReferrer  = "referrer"   // the Referer header is logged (Combined format)
)

var knownFields = []string{FieldDuration, FieldReferrer, FieldUserAgent}

// Rule is one detection rule.
type Rule struct {
	Schema           string               `json:"schema"`
	ID               string               `json:"id"`
	Version          int                  `json:"version"`
	Title            string               `json:"title"`
	Description      string               `json:"description"`
	Pack             string               `json:"pack"`
	Severity         findings.Severity    `json:"severity"`
	Subject          findings.SubjectType `json:"subject"`
	Select           Select               `json:"select"`
	Match            string               `json:"match,omitempty"` // "all" (default) or "any"
	MinRequests      int64                `json:"min_requests"`
	Conditions       []Condition          `json:"conditions"`
	Cooldown         string               `json:"cooldown,omitempty"` // such as "10m"
	Requires         []string             `json:"requires,omitempty"`
	SuggestedActions []string             `json:"suggested_actions"`
	FalsePositives   []string             `json:"false_positives"`
	References       []Reference          `json:"references,omitempty"`
	Tests            []Test               `json:"tests"`

	// File is the path the rule was read from.
	File string `json:"-"`

	cooldown time.Duration
	sel      selector
}

// Select limits the requests a rule counts. Empty lists select everything.
type Select struct {
	PathGroups []string `json:"path_groups,omitempty"` // path groups; '*' matches any characters
	Roles      []string `json:"roles,omitempty"`       // reserved for path roles; not supported yet
	Methods    []string `json:"methods,omitempty"`     // such as POST
	Statuses   []string `json:"statuses,omitempty"`    // codes such as 404, or classes such as 4xx
}

// Condition tests one metric: against a fixed value, or against the
// subject's baseline.
type Condition struct {
	Metric   string    `json:"metric"`
	Op       string    `json:"op,omitempty"` // >, >=, < or <=, with Value
	Value    *float64  `json:"value,omitempty"`
	Baseline *Baseline `json:"baseline,omitempty"`
}

// Baseline is a condition relative to the subject's usual request count.
// The observed value must be above every threshold that is set, and the
// baseline must be warm.
type Baseline struct {
	EWMAMultiple   float64 `json:"ewma_multiple,omitempty"`    // above this many times the moving average
	MADAboveMedian float64 `json:"mad_above_median,omitempty"` // more than this many MADs above the median
}

// Reference is a source for a rule, with the date it was checked.
type Reference struct {
	Title    string `json:"title"`
	URL      string `json:"url"`
	Accessed string `json:"accessed"` // YYYY-MM-DD
}

// Test is a fixture a rule must pass.
type Test struct {
	Name    string      `json:"name"`
	Log     string      `json:"log,omitempty"`   // access log, relative to the rule file
	Synth   *SynthInput `json:"synth,omitempty"` // or a synthetic log made at test time
	Expect  string      `json:"expect"`          // "fire" or "no_fire"
	Subject string      `json:"subject,omitempty"`
}

// SynthInput describes a synthetic log for a test.
type SynthInput struct {
	Profile  string          `json:"profile"` // bank or health
	Seed     uint64          `json:"seed"`
	Start    string          `json:"start"`    // RFC 3339
	Duration string          `json:"duration"` // such as "30m"; at most 24h
	Mix      json.RawMessage `json:"mix,omitempty"`
}

// Error is a problem with a rule file.
type Error struct {
	File  string
	Field string // such as conditions[1].metric; empty for the whole file
	Msg   string
}

func (e *Error) Error() string {
	if e.Field == "" {
		return e.File + ": " + e.Msg
	}
	return e.File + ": " + e.Field + ": " + e.Msg
}

var (
	idRE     = regexp.MustCompile(`^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$`)
	packRE   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	methodRE = regexp.MustCompile(`^[A-Z]{1,16}$`)
	statusRE = regexp.MustCompile(`^([1-5][0-9][0-9]|[1-5]xx)$`)
	nameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	dateRE   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	groupRE  = regexp.MustCompile(`^(/[^\s]*|\(none\))$`)
)

// Parse reads one rule. name is used in errors and to check that the file
// is named after the rule ID. All problems found are returned, joined.
func Parse(name string, data []byte) (*Rule, error) {
	if len(data) > MaxFileSize {
		return nil, &Error{File: name, Msg: fmt.Sprintf("file is larger than %d bytes", MaxFileSize)}
	}
	var r Rule
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, decodeError(name, data, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, &Error{File: name, Msg: "extra data after the rule"}
	}
	r.File = name
	if errs := r.check(time.Now()); len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return &r, nil
}

func lineOf(data []byte, off int64) int {
	if off > int64(len(data)) {
		off = int64(len(data))
	}
	return bytes.Count(data[:off], []byte("\n")) + 1
}

func decodeError(name string, data []byte, err error) error {
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syn):
		return &Error{File: name, Msg: fmt.Sprintf("line %d: invalid JSON: %v", lineOf(data, syn.Offset), syn)}
	case errors.As(err, &typ):
		return &Error{File: name, Field: typ.Field, Msg: fmt.Sprintf("line %d: must be %s, not JSON %s", lineOf(data, typ.Offset), jsonType(typ.Type.Kind().String()), typ.Value)}
	case errors.Is(err, io.EOF):
		return &Error{File: name, Msg: "file is empty"}
	case errors.Is(err, io.ErrUnexpectedEOF):
		return &Error{File: name, Msg: "invalid JSON: unexpected end of file"}
	}
	if f, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
		f, _ = strconv.Unquote(f)
		return &Error{File: name, Field: f, Msg: "unknown field"}
	}
	return &Error{File: name, Msg: err.Error()}
}

func jsonType(kind string) string {
	switch kind {
	case "int", "int64", "uint64", "float64":
		return "a number"
	case "string":
		return "a string"
	case "slice":
		return "a list"
	case "struct", "ptr", "map":
		return "an object"
	}
	return kind
}

// check returns every problem with r. now bounds reference access dates.
func (r *Rule) check(now time.Time) []error {
	var errs []error
	bad := func(field, format string, a ...any) {
		errs = append(errs, &Error{File: r.File, Field: field, Msg: fmt.Sprintf(format, a...)})
	}
	if r.Schema != SchemaVersion {
		bad("schema", "is %q, want %q", r.Schema, SchemaVersion)
	}
	if !idRE.MatchString(r.ID) {
		bad("id", "%q is not of the form HG-CORE-001", r.ID)
	} else if base := filepath.Base(r.File); base != r.ID+".json" && r.File != "" {
		bad("id", "%q does not match the file name %s; name the file %s.json", r.ID, base, r.ID)
	}
	if r.Version < 1 {
		bad("version", "must be 1 or more")
	}
	text := func(field, s string, max int) {
		switch {
		case strings.TrimSpace(s) == "":
			bad(field, "is missing")
		case len(s) > max:
			bad(field, "is longer than %d bytes", max)
		case strings.ContainsAny(s, "\r\n\t") && field == "title":
			bad(field, "must be one line")
		}
	}
	text("title", r.Title, 120)
	text("description", r.Description, 4000)
	if !packRE.MatchString(r.Pack) {
		bad("pack", "%q must be lower-case letters, digits and '-', starting with a letter", r.Pack)
	}
	switch r.Severity {
	case findings.SeverityInfo, findings.SeverityLow, findings.SeverityMedium, findings.SeverityHigh:
	default:
		bad("severity", "%q must be info, low, medium or high", r.Severity)
	}
	switch r.Subject {
	case findings.SubjectClient, findings.SubjectPrefix, findings.SubjectPathGroup, findings.SubjectGlobal:
	default:
		bad("subject", "%q must be client, prefix, path_group or global", r.Subject)
	}

	for i, g := range r.Select.PathGroups {
		if !groupRE.MatchString(g) || len(g) > 256 {
			bad(fmt.Sprintf("select.path_groups[%d]", i), "%q must start with / (or be (none)), with no spaces, at most 256 bytes", g)
		}
	}
	if len(r.Select.Roles) > 0 {
		bad("select.roles", "path roles are not supported yet; use path_groups")
	}
	for i, m := range r.Select.Methods {
		if !methodRE.MatchString(m) {
			bad(fmt.Sprintf("select.methods[%d]", i), "%q must be an upper-case method such as POST", m)
		}
	}
	for i, s := range r.Select.Statuses {
		if !statusRE.MatchString(s) {
			bad(fmt.Sprintf("select.statuses[%d]", i), "%q must be a code from 100 to 599 or a class such as 4xx", s)
		}
	}
	r.sel = newSelector(r.Select)

	switch r.Match {
	case "":
		r.Match = "all"
	case "all", "any":
	default:
		bad("match", "%q must be all or any", r.Match)
	}
	if r.MinRequests < 0 {
		bad("min_requests", "must not be negative")
	}
	if len(r.Conditions) == 0 {
		bad("conditions", "at least one condition is needed")
	}
	if len(r.Conditions) > 32 {
		bad("conditions", "at most 32 conditions are allowed")
	}
	requires := map[string]bool{}
	for i, f := range r.Requires {
		known := false
		for _, k := range knownFields {
			known = known || f == k
		}
		if !known {
			bad(fmt.Sprintf("requires[%d]", i), "%q must be one of %s", f, strings.Join(knownFields, ", "))
		}
		requires[f] = true
	}
	for i, c := range r.Conditions {
		field := fmt.Sprintf("conditions[%d]", i)
		m, ok := metrics[c.Metric]
		if !ok {
			bad(field+".metric", "unknown metric %q; docs/rules.md lists the metrics", c.Metric)
			continue
		}
		if m.Needs != "" && !requires[m.Needs] {
			bad(field+".metric", "%s needs the %s field; add %q to requires", c.Metric, m.Needs, m.Needs)
		}
		switch {
		case c.Baseline != nil && (c.Value != nil || c.Op != ""):
			bad(field, "use either op and value, or baseline, not both")
		case c.Baseline != nil:
			b := c.Baseline
			if c.Metric != "requests" {
				bad(field+".baseline", "baselines exist only for the requests metric")
			}
			if r.Subject != findings.SubjectGlobal && r.Subject != findings.SubjectPathGroup {
				bad(field+".baseline", "baselines exist only for the global and path_group subjects")
			}
			if b.EWMAMultiple == 0 && b.MADAboveMedian == 0 {
				bad(field+".baseline", "set ewma_multiple, mad_above_median or both")
			}
			if b.EWMAMultiple < 0 || b.EWMAMultiple > 1000 {
				bad(field+".baseline.ewma_multiple", "must be from 0 to 1000")
			}
			if b.MADAboveMedian < 0 || b.MADAboveMedian > 1000 {
				bad(field+".baseline.mad_above_median", "must be from 0 to 1000")
			}
		default:
			switch c.Op {
			case ">", ">=", "<", "<=":
			default:
				bad(field+".op", "%q must be >, >=, < or <=", c.Op)
			}
			if c.Value == nil {
				bad(field+".value", "is missing")
				continue
			}
			v := *c.Value
			if v < 0 {
				bad(field+".value", "must not be negative")
			}
			if m.Ratio && v > 1 {
				bad(field+".value", "%s is a share from 0 to 1, so %v can never be exceeded", c.Metric, v)
			}
		}
	}
	if r.Cooldown != "" {
		d, err := time.ParseDuration(r.Cooldown)
		switch {
		case err != nil:
			bad("cooldown", "%q is not a duration such as 10m", r.Cooldown)
		case d < 0 || d > 7*24*time.Hour:
			bad("cooldown", "must be from 0 to 168h")
		}
		r.cooldown = d
	}
	if len(r.SuggestedActions) == 0 {
		bad("suggested_actions", "at least one suggested action is needed")
	}
	for i, a := range r.SuggestedActions {
		if strings.TrimSpace(a) == "" || len(a) > 500 {
			bad(fmt.Sprintf("suggested_actions[%d]", i), "must be text of at most 500 bytes")
		}
	}
	if len(r.FalsePositives) == 0 {
		bad("false_positives", "describe at least one kind of legitimate traffic that can match")
	}
	for i, a := range r.FalsePositives {
		if strings.TrimSpace(a) == "" || len(a) > 1000 {
			bad(fmt.Sprintf("false_positives[%d]", i), "must be text of at most 1000 bytes")
		}
	}
	for i, ref := range r.References {
		field := fmt.Sprintf("references[%d]", i)
		if strings.TrimSpace(ref.Title) == "" {
			bad(field+".title", "is missing")
		}
		if !strings.HasPrefix(ref.URL, "https://") || strings.ContainsAny(ref.URL, " \"<>") {
			bad(field+".url", "%q must be an https URL", ref.URL)
		}
		d, err := time.Parse(time.DateOnly, ref.Accessed)
		switch {
		case !dateRE.MatchString(ref.Accessed) || err != nil:
			bad(field+".accessed", "%q must be a date such as 2026-12-15", ref.Accessed)
		case d.After(now):
			bad(field+".accessed", "%s is in the future", ref.Accessed)
		}
	}
	fire, noFire := false, false
	names := map[string]bool{}
	for i, t := range r.Tests {
		field := fmt.Sprintf("tests[%d]", i)
		if !nameRE.MatchString(t.Name) {
			bad(field+".name", "%q must be lower-case letters, digits, '_' and '-'", t.Name)
		} else if names[t.Name] {
			bad(field+".name", "%q is used twice", t.Name)
		}
		names[t.Name] = true
		switch t.Expect {
		case "fire":
			fire = true
		case "no_fire":
			noFire = true
		default:
			bad(field+".expect", "%q must be fire or no_fire", t.Expect)
		}
		switch {
		case (t.Log == "") == (t.Synth == nil):
			bad(field, "give exactly one of log and synth")
		case t.Log != "" && !filepath.IsLocal(filepath.FromSlash(t.Log)):
			bad(field+".log", "%q must be a relative path inside the rule's directory", t.Log)
		case t.Synth != nil:
			if _, err := t.Synth.config(); err != nil {
				bad(field+".synth", "%v", err)
			}
		}
	}
	if !fire || !noFire {
		bad("tests", "at least one test that expects fire and one that expects no_fire are needed")
	}
	return errs
}

// Load reads rule files: each argument is a .json file or a directory,
// searched recursively for .json files. Rule IDs must be unique. All
// problems are returned, joined.
func Load(paths ...string) ([]*Rule, error) {
	var files []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			files = append(files, p)
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.HasSuffix(path, ".json") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(files)
	var out []*Rule
	var errs []error
	seen := map[string]string{}
	for _, f := range files {
		data, err := readLimited(f, MaxFileSize)
		if err != nil {
			errs = append(errs, &Error{File: f, Msg: err.Error()})
			continue
		}
		r, err := Parse(f, data)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if prev, ok := seen[r.ID]; ok {
			errs = append(errs, &Error{File: f, Field: "id", Msg: fmt.Sprintf("%s is also defined in %s", r.ID, prev)})
			continue
		}
		seen[r.ID] = f
		out = append(out, r)
	}
	return out, errors.Join(errs...)
}

func readLimited(name string, max int64) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("file is larger than %d bytes", max)
	}
	return data, nil
}
