// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/sovereigninfralab/headgate/internal/rules"
)

const rulesUsage = `Usage:
  headgate rules lint [dir|file ...]   check rule files; default dir: rules
  headgate rules test [dir|file ...]   check rule files and run their tests
`

func runRules(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, rulesUsage)
		return 2
	}
	cmd := args[0]
	if cmd != "lint" && cmd != "test" {
		if cmd == "-h" || cmd == "-help" || cmd == "--help" || cmd == "help" {
			fmt.Fprint(stdout, rulesUsage)
			return 0
		}
		fmt.Fprintf(stderr, "headgate rules: unknown command %q\n%s", cmd, rulesUsage)
		return 2
	}
	fs := flag.NewFlagSet("rules "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"rules"}
	}
	rs, err := rules.Load(paths...)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if len(rs) == 0 {
		fmt.Fprintf(stdout, "no rule files in %v\n", paths)
		return 0
	}
	if cmd == "lint" {
		fmt.Fprintf(stdout, "%d rules ok\n", len(rs))
		return 0
	}
	failed := 0
	results := rules.RunTests(rs, rules.EngineConfig{HeadgateVersion: buildVersion()})
	for _, r := range results {
		status := "ok  "
		if !r.Pass {
			status = "FAIL"
			failed++
		}
		fmt.Fprintf(stdout, "%s %s %s: %s\n", status, r.Rule, r.Test, r.Detail)
	}
	fmt.Fprintf(stdout, "%d rules, %d tests, %d failed\n", len(rs), len(results), failed)
	if failed > 0 {
		return 1
	}
	return 0
}
