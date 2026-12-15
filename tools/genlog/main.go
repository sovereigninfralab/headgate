// SPDX-License-Identifier: Apache-2.0

// Command genlog writes Headgate's synthetic sample access log to standard
// output. See package internal/testlog.
//
//	go run ./tools/genlog > testdata/combined-sample.log
package main

import (
	"bufio"
	"fmt"
	"os"

	"github.com/sovereigninfralab/headgate/internal/testlog"
)

func main() {
	w := bufio.NewWriter(os.Stdout)
	err := testlog.Generate(w)
	if err == nil {
		err = w.Flush()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "genlog:", err)
		os.Exit(1)
	}
}
