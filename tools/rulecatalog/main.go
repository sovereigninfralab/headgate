// SPDX-License-Identifier: Apache-2.0

// Command rulecatalog writes docs/rules.md from the rule files in rules/.
// With -check it writes nothing and fails if docs/rules.md is out of date.
// Run it from the repository root.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"

	"github.com/sovereigninfralab/headgate/internal/rules"
)

func main() {
	check := flag.Bool("check", false, "fail if the catalog is out of date instead of writing it")
	dir := flag.String("rules", "rules", "rule directory")
	out := flag.String("out", "docs/rules.md", "catalog file")
	flag.Parse()
	rs, err := rules.Load(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	want := rules.Catalog(rs, ".")
	if *check {
		got, err := os.ReadFile(*out)
		if err != nil || !bytes.Equal(got, want) {
			fmt.Fprintf(os.Stderr, "%s is out of date; run: go run ./tools/rulecatalog\n", *out)
			os.Exit(1)
		}
		return
	}
	if err := os.WriteFile(*out, want, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
