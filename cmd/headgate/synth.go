// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/sovereigninfralab/headgate/internal/synth"
)

// Defaults for headgate synth. The start is fixed, not the current time, so
// that runs without flags are reproducible. December 1 is a payday in the
// bank profile's login peaks.
const (
	synthStart    = "2026-12-01T06:00:00Z"
	synthDuration = 6 * time.Hour
)

func runSynth(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("synth", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "output `directory`; created if missing, and must not already hold the output files")
	profile := fs.String("profile", "bank", "site profile: bank, health, or a JSON `file`")
	mix := fs.String("mix", "default", "attack mix: default, none, or a JSON `file`")
	seed := fs.Uint64("seed", 1, "random seed; the same seed and flags give identical output")
	start := fs.String("start", synthStart, "start of the time range, RFC 3339")
	duration := fs.Duration("duration", synthDuration, "length of the time range")
	size := fs.String("bytes", "", "approximate log `size`, such as 100MB or 1GB; empty uses the profile's rates")
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage: headgate synth -out DIR [flags]

Write a synthetic access log (Combined Log Format) with labels, for tests,
evaluation and demos. Nothing comes from real traffic: sites are under
example.com, addresses are from documentation and private ranges, and
network operators are fictional. Files written in DIR:

  access.log     the log
  labels.jsonl   which lines are benign and which belong to which attack
  netmap.json    the synthetic map of addresses to operators and countries

See docs/synth.md.

Flags:
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	fail := func(code int, format string, a ...any) int {
		fmt.Fprintf(stderr, "headgate synth: "+format+"\n", a...)
		return code
	}
	if fs.NArg() > 0 {
		return fail(2, "unexpected argument %q", fs.Arg(0))
	}
	if *out == "" {
		return fail(2, "-out is required")
	}
	cfg := synth.Config{Seed: *seed, Duration: *duration}
	var err error
	if cfg.Start, err = time.Parse(time.RFC3339, *start); err != nil {
		return fail(2, "-start: %v", err)
	}
	if *size != "" {
		if cfg.Bytes, err = synth.ParseSize(*size); err != nil {
			return fail(2, "-bytes: %v", err)
		}
	}
	if cfg.Profile, err = loadProfile(*profile); err != nil {
		return fail(2, "%v", err)
	}
	switch *mix {
	case "default":
		cfg.Mix = synth.DefaultMix()
	case "none":
	default:
		f, err := os.Open(*mix)
		if err != nil {
			return fail(2, "%v", err)
		}
		cfg.Mix, err = synth.LoadMix(f)
		f.Close()
		if err != nil {
			return fail(2, "%s: %v", *mix, err)
		}
	}

	if err := cfg.Validate(); err != nil {
		return fail(2, "%v", err)
	}
	began := time.Now()
	st, err := writeSynth(*out, cfg)
	if err != nil {
		return fail(1, "%v", err)
	}
	fmt.Fprintf(stdout, "Wrote %s: %d lines, %d bytes (%d attack lines), %d label records, in %s.\n",
		filepath.Join(*out, "access.log"), st.Lines, st.Bytes, st.AttackLines, st.LabelRecords,
		time.Since(began).Round(time.Millisecond))
	return 0
}

func loadProfile(name string) (*synth.Profile, error) {
	for _, b := range synth.BuiltinProfiles {
		if name == b {
			return synth.BuiltinProfile(name)
		}
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	p, err := synth.LoadProfile(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return p, nil
}

// writeSynth writes the three output files. It refuses to overwrite files,
// so a run never silently replaces earlier output, and removes what it
// created if the run fails.
func writeSynth(dir string, cfg synth.Config) (st synth.Stats, err error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return synth.Stats{}, err
	}
	var files []*os.File
	defer func() {
		for _, f := range files {
			f.Close()
			if err != nil {
				os.Remove(f.Name())
			}
		}
	}()
	create := func(name string) (*os.File, error) {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err == nil {
			files = append(files, f)
		}
		return f, err
	}
	logf, err := create("access.log")
	if err != nil {
		return synth.Stats{}, err
	}
	labelf, err := create("labels.jsonl")
	if err != nil {
		return synth.Stats{}, err
	}
	netf, err := create("netmap.json")
	if err != nil {
		return synth.Stats{}, err
	}
	if st, err = synth.Generate(cfg, logf, labelf); err != nil {
		return st, err
	}
	if err = synth.WriteNetmap(netf); err != nil {
		return st, err
	}
	for _, f := range files {
		if err = f.Close(); err != nil {
			return st, err
		}
	}
	files = nil
	return st, nil
}
