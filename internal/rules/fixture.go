// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/sovereigninfralab/headgate/internal/accesslog"
	"github.com/sovereigninfralab/headgate/internal/event"
	"github.com/sovereigninfralab/headgate/internal/findings"
	"github.com/sovereigninfralab/headgate/internal/synth"
)

// maxSynthDuration bounds synthetic test inputs.
const maxSynthDuration = 24 * time.Hour

func (s *SynthInput) config() (synth.Config, error) {
	var cfg synth.Config
	p, err := synth.BuiltinProfile(s.Profile)
	if err != nil {
		return cfg, err
	}
	start, err := time.Parse(time.RFC3339, s.Start)
	if err != nil {
		return cfg, fmt.Errorf("start %q is not an RFC 3339 time", s.Start)
	}
	d, err := time.ParseDuration(s.Duration)
	if err != nil || d <= 0 || d > maxSynthDuration {
		return cfg, fmt.Errorf("duration %q must be from 1s to 24h", s.Duration)
	}
	cfg = synth.Config{Seed: s.Seed, Start: start, Duration: d, Profile: p}
	if len(s.Mix) > 0 {
		m, err := synth.LoadMix(bytes.NewReader(s.Mix))
		if err != nil {
			return cfg, err
		}
		cfg.Mix = m
	}
	return cfg, cfg.Validate()
}

// TestResult is the outcome of one rule test.
type TestResult struct {
	Rule     string
	Test     string
	Pass     bool
	Findings int    // findings of the rule in the test input
	Detail   string // why it failed, or what it found
}

// RunTests runs every test of every rule, each rule on its own, with the
// default engine settings and window patterns from cfg.
func RunTests(rules []*Rule, cfg EngineConfig) []TestResult {
	var out []TestResult
	for _, r := range rules {
		for _, t := range r.Tests {
			out = append(out, runTest(r, t, cfg))
		}
	}
	return out
}

func runTest(r *Rule, t Test, cfg EngineConfig) TestResult {
	res := TestResult{Rule: r.ID, Test: t.Name}
	e, err := NewEngine([]*Rule{r}, cfg)
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	var fs []findings.Finding
	add := func(ev event.Event) { fs = append(fs, e.Add(ev)...) }
	if t.Log != "" {
		err = readLog(filepath.Join(filepath.Dir(r.File), filepath.FromSlash(t.Log)), add)
	} else {
		err = readSynth(t.Synth, add)
	}
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	fs = append(fs, e.Flush()...)
	if m := e.Summary().Rules[0].Missing; len(m) > 0 {
		res.Detail = fmt.Sprintf("the input lacks required fields %v", m)
		return res
	}
	n := 0
	for _, f := range fs {
		if t.Subject == "" || f.Subject.Value == t.Subject {
			n++
		}
	}
	res.Findings = n
	who := "any subject"
	if t.Subject != "" {
		who = t.Subject
	}
	switch {
	case t.Expect == "fire" && n == 0:
		res.Detail = fmt.Sprintf("expected findings for %s, got none", who)
	case t.Expect == "no_fire" && n > 0:
		first := fs[0]
		for _, f := range fs {
			if t.Subject == "" || f.Subject.Value == t.Subject {
				first = f
				break
			}
		}
		res.Detail = fmt.Sprintf("expected no findings for %s, got %d; first: %s %s in window %s", who, n, first.Subject.Type, first.Subject.Value, first.WindowStart.Format(time.RFC3339))
	default:
		res.Pass = true
		res.Detail = fmt.Sprintf("%d findings for %s", n, who)
	}
	return res
}

func readLog(name string, add func(event.Event)) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	return readEvents(f, add)
}

func readEvents(r io.Reader, add func(event.Event)) error {
	lr, err := accesslog.NewReader(r, 0)
	if err != nil {
		return err
	}
	defer lr.Close()
	for {
		ent, err := lr.Next()
		var pe *accesslog.ParseError
		switch {
		case err == io.EOF:
			return nil
		case errors.As(err, &pe):
			continue // fixtures may contain damaged lines on purpose
		case err != nil:
			return err
		}
		add(ent.Event(lr.Line()))
	}
}

func readSynth(s *SynthInput, add func(event.Event)) error {
	cfg, err := s.config()
	if err != nil {
		return err
	}
	pr, pw := io.Pipe()
	go func() {
		_, err := synth.Generate(cfg, pw, io.Discard)
		pw.CloseWithError(err)
	}()
	err = readEvents(pr, add)
	pr.Close()
	return err
}
