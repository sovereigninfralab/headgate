# Headgate

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sovereigninfralab/headgate/badge)](https://scorecard.dev/viewer/?uri=github.com/sovereigninfralab/headgate)

Headgate is an open-source command-line tool for traffic analytics and bot detection on the internet-facing services of financial-services and healthcare organizations. It reads the access logs that web servers and load balancers already write. It reports who is sending traffic, to what, how fast, and with what result.

A headgate is the gate at the head of a canal that controls what enters it. This tool looks at the same point for a website or API: the traffic coming in.

## Status

Pre-release. The first command, `summarize`, is in place. Version 0.1.0 has not been tagged yet; it is planned to add:

- rules kept as data files in [`rules/core/`](rules/core/) that one engine evaluates over time windows;
- `flag`: report the clients, networks and paths that match a rule, with the evidence for each finding.

The release process is in place: each version tag builds archives for Linux, macOS and Windows with checksums, a CycloneDX software bill of materials, build-provenance attestations and a Sigstore signature, as a draft release that a maintainer publishes.

The event and findings formats that rules and outputs use are defined: see [Events and findings](docs/findings-schema.md). Events can be anonymized at the source with keyed tokens: see [Anonymization](docs/anonymization.md). Events are counted in time windows with baselines that rules will test: see [Windows, metrics and baselines](docs/aggregation.md). Detections are rules written as JSON files and checked with `headgate rules lint` and `headgate rules test`: see [Rule format](docs/rule-format.md) and the [rule catalog](docs/rules.md). Other reference documentation will go in [`docs/`](docs/).

Releases are recorded in [CHANGELOG.md](CHANGELOG.md).

## What it reads

Access logs in the Common Log Format or the Combined Log Format: Apache httpd's `common` and `combined` formats, and NGINX's default `combined` format. Extra fields after the user agent, as in many custom NGINX formats, are ignored. IPv6 clients, `-` for empty fields, a missing referrer or user agent, and both Apache (`\"`) and NGINX (`\x22`) quote escaping are handled.

Input is read as a stream, so large logs do not need to fit in memory. Gzip-compressed input is detected by its first bytes, whatever the file name, on standard input too; concatenated gzip files are read in turn. Lines longer than 64 KiB (change with `-max-line`) are skipped. Lines that cannot be parsed are counted by reason (`missing_fields`, `bad_timestamp`, `bad_request_line`, `bad_status`, `bad_bytes`, `bad_referer`, `bad_user_agent`, `too_long`) and the first few are listed by line number, so nothing is dropped silently. Corrupt gzip data stops the run with an error.

## Synthetic logs

`headgate synth` writes a synthetic, labeled access log for tests, evaluation and demos. It comes with bank and health site profiles and seven attack kinds. It also writes a synthetic map of addresses to network operators. Its output contains no real traffic data, and the same seed gives byte-identical output. See [Synthetic logs](docs/synth.md).

```sh
headgate synth -out ./synth -profile bank -bytes 100MB
headgate summarize ./synth/access.log
```

## Install

Headgate is a single program with no dependencies outside the Go standard library.

From a release: download the archive for your system from the [releases page](https://github.com/sovereigninfralab/headgate/releases), check it as described in [Verifying a Headgate release](docs/verifying-releases.md), and unpack it. No release has been published yet.

With Go 1.27.5 or later:

```sh
go install github.com/sovereigninfralab/headgate/cmd/headgate@latest
```

Or build from a clone:

```sh
go build ./cmd/headgate
```

## Use

```sh
headgate summarize /var/log/nginx/access.log
headgate summarize -format json access.log access.log.1 access.log.2.gz > summary.json
zcat access.log.*.gz | headgate summarize -anonymize -top 20
```

| Flag | Meaning |
|---|---|
| `-format text` or `-format json` | Plain-text report (default) or JSON. |
| `-top N` | Entries in each top list (default 10). |
| `-anonymize` | Shorten client addresses to their network: IPv4 /24, IPv6 /48. Host names become `(redacted)`. |
| `-max-line BYTES` | Longest line parsed, without the line ending (default 65536). Longer lines are counted as `too_long`. |

The report gives the number of requests and unreadable lines, the time range, the busiest minute and the average rate, data sent, request lines that are not valid HTTP (often scanners, or TLS sent to a plain-HTTP port), status classes, and the top status codes, methods, clients, paths and user agents.

The JSON output is versioned by its `schema` field (`headgate.summary/v1`). Within a schema version, fields may be added but are not removed or changed in meaning. See [testdata/combined-sample.summary.json](testdata/combined-sample.summary.json) for a full example.

## Privacy

Access logs from banks, credit unions and health systems can contain personal data, so Headgate is built to keep it contained:

- It runs only on your machine and makes no network connections.
- Query strings are removed from paths before counting, because they often carry tokens, account numbers or search terms.
- Logged user names (the `%u` / `$remote_user` field) are never reported.
- `-anonymize` shortens client addresses, so a summary can be shared, for example with a vendor or an examiner, without identifying individual visitors.

User-agent strings and paths are reported as logged; review a report before sharing it outside your organization.

## Test data

All tests use [testdata/combined-sample.log](testdata/combined-sample.log), a synthetic two-hour log of 1,270 lines. It contains ordinary visitors, a crawler that names itself, a burst of 240 login attempts from one address in one minute, a scanner, non-HTTP request lines and two damaged lines. Every address in it is from the ranges reserved for documentation (RFC 5737 and RFC 3849) and every host name is under `example.com`. No real visitor, institution or employer data is used anywhere in this repository. The file is produced by a fixed-seed generator, and a test checks that it matches:

```sh
go run ./tools/genlog > testdata/combined-sample.log
```

## Development

```sh
gofmt -l .                 # must print nothing
go vet ./...
go test -race ./...
go test ./cmd/headgate -update   # rewrite expected outputs after an intended change
```

Headgate builds with the latest stable Go release, set by the `go` line in `go.mod`. Every Go file starts with an SPDX license line (`// SPDX-License-Identifier: Apache-2.0`).

Continuous integration runs on Linux, macOS and Windows. It checks formatting, `go vet`, that `go list -m all` lists only Headgate itself, the SPDX lines, and that every action is pinned to a full commit hash. It builds, runs the tests (with the race detector on Linux and macOS), fuzzes the log parser for 30 seconds, and runs `govulncheck`. CodeQL scans the Go code through GitHub's code scanning. Workflows run with read-only permissions. Dependabot proposes updates after a seven-day waiting period.

## Contributing

Issues and pull requests are welcome. See the organization's [contributing guide](https://github.com/sovereigninfralab/.github/blob/main/CONTRIBUTING.md); commits need a Developer Certificate of Origin sign-off (`git commit -s`). Do not include real log data in issues, tests or examples. Report security problems privately as described in the [security policy](https://github.com/sovereigninfralab/.github/blob/main/SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).

Maintained by Sovereign Infrastructure Software Lab, LLC, Ashburn, Virginia.
