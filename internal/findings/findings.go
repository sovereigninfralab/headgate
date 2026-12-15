// SPDX-License-Identifier: Apache-2.0

// Package findings defines Finding, the versioned record of one rule matching
// one subject in one time window. Every Headgate output that reports
// detections, in text or JSON, is built from findings.
//
// The JSON form of a Finding is described by
// docs/schema/findings.v1alpha1.json and docs/findings-schema.md.
package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// SchemaVersion identifies the JSON form of Finding. It is carried in every
// finding. While it ends in alpha, fields may still change.
const SchemaVersion = "headgate.findings/v1alpha1"

// Severity says how much attention a finding needs.
type Severity string

// Severities, from least to most urgent.
const (
	SeverityInfo   Severity = "info"
	SeverityLow    Severity = "low"
	SeverityMedium Severity = "medium"
	SeverityHigh   Severity = "high"
)

// SubjectType says what a finding is about.
type SubjectType string

// Subject types.
const (
	SubjectClient    SubjectType = "client"     // one client key (an IP address or anonymized token)
	SubjectPrefix    SubjectType = "prefix"     // one network, such as 192.0.2.0/24
	SubjectPathGroup SubjectType = "path_group" // one group of paths, such as /api/v1/accounts/{n}
	SubjectGlobal    SubjectType = "global"     // all traffic; Value is empty
)

// Subject is what a finding is about.
type Subject struct {
	Type  SubjectType `json:"type"`
	Value string      `json:"value"`
}

// Measure is one metric a rule tested: the value seen in the window and the
// threshold it was compared with.
type Measure struct {
	Observed  float64 `json:"observed"`
	Threshold float64 `json:"threshold"`
}

// LineRef points to a log line that contributed to a finding. Findings never
// carry log content, only where to find it.
type LineRef struct {
	Source string `json:"source,omitempty"` // input name, when there is more than one
	Line   int64  `json:"line"`
}

// Finding is one rule matching one subject in one time window.
type Finding struct {
	SchemaVersion    string             `json:"schema_version"`
	ID               string             `json:"id"`
	RuleID           string             `json:"rule_id"`
	RuleVersion      int                `json:"rule_version"`
	Severity         Severity           `json:"severity"`
	Title            string             `json:"title"`
	WindowStart      time.Time          `json:"window_start"`
	WindowEnd        time.Time          `json:"window_end"`
	Subject          Subject            `json:"subject"`
	Evidence         map[string]Measure `json:"evidence"`
	Samples          []LineRef          `json:"samples"`
	SuggestedActions []string           `json:"suggested_actions"`
	HeadgateVersion  string             `json:"headgate_version"`
}

// New returns a finding with SchemaVersion and ID filled in and the window
// in UTC. Evidence, Samples and SuggestedActions are empty, not nil, so they
// appear in JSON as {} and [].
func New(ruleID string, ruleVersion int, sev Severity, title string, start, end time.Time, subj Subject, headgateVersion string) Finding {
	f := Finding{
		SchemaVersion:    SchemaVersion,
		RuleID:           ruleID,
		RuleVersion:      ruleVersion,
		Severity:         sev,
		Title:            title,
		WindowStart:      start.UTC(),
		WindowEnd:        end.UTC(),
		Subject:          subj,
		Evidence:         map[string]Measure{},
		Samples:          []LineRef{},
		SuggestedActions: []string{},
		HeadgateVersion:  headgateVersion,
	}
	f.ID = ID(ruleID, ruleVersion, subj, f.WindowStart, f.WindowEnd)
	return f
}

// ID returns the deterministic ID of a finding: the first 16 bytes of
// SHA-256, in lower-case hex, over these fields joined by newlines:
//
//	headgate.findings/v1alpha1
//	<rule ID>
//	<rule version, decimal>
//	<subject type>
//	<subject value>
//	<window start, RFC 3339 in UTC with nanoseconds>
//	<window end, same format>
//
// The same rule, subject and window always give the same ID, across runs and
// machines, so findings can be compared and deduplicated. Rule IDs, subject
// types and times can't contain a newline, so the fields can't run together.
// A subject value is escaped with strconv.Quote if it contains one.
func ID(ruleID string, ruleVersion int, subj Subject, start, end time.Time) string {
	value := subj.Value
	if strings.ContainsAny(value, "\n\r") {
		value = strconv.Quote(value)
	}
	parts := []string{
		SchemaVersion,
		ruleID,
		strconv.Itoa(ruleVersion),
		string(subj.Type),
		value,
		start.UTC().Format(time.RFC3339Nano),
		end.UTC().Format(time.RFC3339Nano),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:16])
}

var (
	ruleIDRE = regexp.MustCompile(`^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$`) // such as HG-CORE-001
	idRE     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	metricRE = regexp.MustCompile(`^[a-z][a-z0-9_.]*$`)
)

// Validate reports the first way f breaks the rules of the findings schema,
// including an ID that does not match its rule, subject and window.
func (f Finding) Validate() error {
	switch {
	case f.SchemaVersion != SchemaVersion:
		return fmt.Errorf("schema_version is %q, want %q", f.SchemaVersion, SchemaVersion)
	case !idRE.MatchString(f.ID):
		return fmt.Errorf("id %q is not 32 lower-case hex digits", f.ID)
	case !ruleIDRE.MatchString(f.RuleID):
		return fmt.Errorf("rule_id %q is not of the form HG-CORE-001", f.RuleID)
	case f.RuleVersion < 1:
		return fmt.Errorf("rule_version %d is not positive", f.RuleVersion)
	case !validSeverity(f.Severity):
		return fmt.Errorf("severity %q is not info, low, medium or high", f.Severity)
	case strings.TrimSpace(f.Title) == "":
		return errors.New("title is missing")
	case f.WindowStart.IsZero() || f.WindowEnd.IsZero():
		return errors.New("window_start or window_end is missing")
	case f.WindowStart.Location() != time.UTC || f.WindowEnd.Location() != time.UTC:
		return errors.New("window_start and window_end must be in UTC")
	case !f.WindowEnd.After(f.WindowStart):
		return fmt.Errorf("window_end %s is not after window_start %s", f.WindowEnd, f.WindowStart)
	case !validSubject(f.Subject):
		return fmt.Errorf("subject %+v: type must be client, prefix, path_group or global, with a value except for global", f.Subject)
	case f.Evidence == nil || f.Samples == nil || f.SuggestedActions == nil:
		return errors.New("evidence, samples and suggested_actions must be present, even if empty")
	case f.HeadgateVersion == "":
		return errors.New("headgate_version is missing")
	}
	for metric := range f.Evidence {
		if !metricRE.MatchString(metric) {
			return fmt.Errorf("evidence metric %q is not lower-case letters, digits, '_' and '.'", metric)
		}
	}
	for _, s := range f.Samples {
		if s.Line < 1 {
			return fmt.Errorf("sample line %d is not positive", s.Line)
		}
	}
	if want := ID(f.RuleID, f.RuleVersion, f.Subject, f.WindowStart, f.WindowEnd); f.ID != want {
		return fmt.Errorf("id %s does not match rule, subject and window (want %s)", f.ID, want)
	}
	return nil
}

func validSeverity(s Severity) bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh:
		return true
	}
	return false
}

func validSubject(s Subject) bool {
	switch s.Type {
	case SubjectGlobal:
		return s.Value == ""
	case SubjectClient, SubjectPrefix, SubjectPathGroup:
		return s.Value != ""
	}
	return false
}
