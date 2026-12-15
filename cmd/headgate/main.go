// SPDX-License-Identifier: Apache-2.0

// Command headgate reads web server access logs and reports on the traffic
// in them. It runs entirely on the local machine and makes no network
// connections.
//
// Usage:
//
//	headgate summarize [-format text|json] [-top N] [-anonymize] [file ...]
//	headgate version
//
// Files ending in .gz are decompressed. With no file, or with "-", headgate
// reads standard input.
package main

import (
	"bufio"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"

	"github.com/sovereigninfralab/headgate/internal/summary"
)

// version is set at release build time with -ldflags "-X main.version=v0.1.0".
var version = "dev"

// maxLine is the longest log line accepted. Longer lines are counted as
// unparsed rather than stopping the run.
const maxLine = 1 << 20

const usage = `Headgate reads web server access logs and reports on the traffic in them.

Usage:
  headgate summarize [flags] [file ...]   summarize requests, status codes, clients, paths, user agents
  headgate version                        print the version

Run "headgate summarize -h" for the summarize flags.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "summarize":
		return runSummarize(args[1:], stdin, stdout, stderr)
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, "headgate", buildVersion())
		return 0
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "headgate: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func runSummarize(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("summarize", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text or json")
	top := fs.Int("top", 10, "number of entries in each top list")
	anon := fs.Bool("anonymize", false, "shorten client addresses to their IPv4 /24 or IPv6 /48 network")
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage: headgate summarize [flags] [file ...]

Summarize access logs in the Common or Combined Log Format (Apache httpd,
NGINX). Files ending in .gz are decompressed. With no file, or "-", read
standard input. Query strings are removed from paths, and logged user names
are never reported.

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
	if *format != "text" && *format != "json" {
		fmt.Fprintf(stderr, "headgate summarize: -format must be text or json, not %q\n", *format)
		return 2
	}
	if *top < 1 {
		fmt.Fprintln(stderr, "headgate summarize: -top must be at least 1")
		return 2
	}

	s := summary.New(summary.Options{Top: *top, Anonymize: *anon})
	files := fs.Args()
	if len(files) == 0 {
		files = []string{"-"}
	}
	for _, name := range files {
		if err := readInput(s, name, stdin); err != nil {
			fmt.Fprintf(stderr, "headgate summarize: %v\n", err)
			return 1
		}
	}

	r := s.Report()
	var err error
	if *format == "json" {
		err = summary.WriteJSON(stdout, r)
	} else {
		err = summary.WriteText(stdout, r)
	}
	if err != nil {
		fmt.Fprintf(stderr, "headgate summarize: %v\n", err)
		return 1
	}
	return 0
}

// readInput feeds every line of one input to s.
func readInput(s *summary.Summarizer, name string, stdin io.Reader) error {
	label := name
	var r io.Reader = stdin
	if name == "-" {
		label = "(stdin)"
	} else {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
		if strings.HasSuffix(name, ".gz") {
			gz, err := gzip.NewReader(f)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			defer gz.Close()
			r = gz
		}
	}
	s.AddInput(label)

	br := bufio.NewReaderSize(r, 64*1024)
	for lineNo := 1; ; lineNo++ {
		line, tooLong, err := readLine(br)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if tooLong {
			s.AddUnparsed(label, lineNo, "line longer than 1 MiB")
			continue
		}
		s.AddLine(label, lineNo, line)
	}
}

// readLine reads one line without its newline. A line longer than maxLine is
// consumed and reported with tooLong set. Like bufio.Reader.ReadLine, it
// returns either a line or an error, and io.EOF only once the input is done.
func readLine(br *bufio.Reader) (line string, tooLong bool, err error) {
	var b strings.Builder
	for {
		chunk, isPrefix, err := br.ReadLine()
		if b.Len()+len(chunk) > maxLine {
			tooLong = true
		} else {
			b.Write(chunk)
		}
		if err != nil || !isPrefix {
			if tooLong {
				return "", true, err
			}
			return b.String(), false, err
		}
	}
}

func buildVersion() string {
	v := version
	if info, ok := debug.ReadBuildInfo(); ok {
		if v == "dev" && info.Main.Version != "" && info.Main.Version != "(devel)" {
			return info.Main.Version // module version, e.g. from "go install ...@v0.1.0"
		}
		for _, kv := range info.Settings {
			if kv.Key == "vcs.revision" && len(kv.Value) >= 12 {
				v += " (" + kv.Value[:12] + ")"
			}
		}
	}
	return v
}
