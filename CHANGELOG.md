# Changelog

All notable changes to this repository are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Repository created (November 2026).
- `headgate summarize` (November 28, 2026): reads Common and Combined Log Format access logs (Apache httpd, NGINX) from files, `.gz` files or standard input. Reports requests, unreadable lines with their line numbers, time range, busiest minute, average rate, data sent, malformed request lines, status classes, and the top status codes, methods, clients, paths and user agents. Text or JSON output (`headgate.summary/v1`). Query strings are removed from paths and user names are never reported; `-anonymize` shortens client addresses to IPv4 /24 or IPv6 /48.
- Synthetic sample log with a fixed-seed generator (`tools/genlog`), using only documentation address ranges and `example.com` names.
- Tests, including expected-output files, a fuzz test for the parser, and gzip and standard-input cases.
- Continuous integration on the two supported Go releases (formatting, `go vet`, tests with the race detector, parser fuzzing, `govulncheck`), with actions pinned to commit hashes and read-only permissions. Dependabot for actions and Go modules with a seven-day cooldown.

### Changed

- Repository renamed from `traffic-analytics-toolkit` to `headgate` (November 28, 2026).
