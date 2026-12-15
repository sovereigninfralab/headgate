# Changelog

All notable changes to this repository are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Repository created (November 2026).
- `headgate summarize` (November 28, 2026): reads Common and Combined Log Format access logs (Apache httpd, NGINX) from files, `.gz` files or standard input. Reports requests, unreadable lines with their line numbers, time range, busiest minute, average rate, data sent, malformed request lines, status classes, and the top status codes, methods, clients, paths and user agents. Text or JSON output (`headgate.summary/v1`). Query strings are removed from paths and user names are never reported; `-anonymize` shortens client addresses to IPv4 /24 or IPv6 /48.
- Synthetic sample log with a fixed-seed generator (`tools/genlog`), using only documentation address ranges and `example.com` names.
- Tests, including expected-output files, a fuzz test for the parser, and gzip and standard-input cases.
- Continuous integration on the two supported Go releases (formatting, `go vet`, tests with the race detector, parser fuzzing, `govulncheck`), with actions pinned to commit hashes and read-only permissions. Dependabot for actions and Go modules with a seven-day cooldown.

- Release workflow (December 14, 2026): each `v*` tag builds reproducible archives for linux/amd64, linux/arm64, darwin/amd64, darwin/arm64 and windows/amd64. The release also gets a CycloneDX SBOM per platform, `SHA256SUMS`, build-provenance and SBOM attestations, and a keyless Sigstore signature of `SHA256SUMS`, and is created as a draft for a maintainer to publish. Pull requests that change the release process run a dry-run build. See `docs/verifying-releases.md`.
- Event and findings schemas (December 14, 2026): Go types and JSON Schemas for the normalized request event (`headgate.event/v1alpha1`) and for findings (`headgate.findings/v1alpha1`), with deterministic finding IDs, example files checked in CI against the schemas, and `docs/findings-schema.md`.
- Log parser (December 14, 2026): a streaming reader with a maximum line length (default 64 KiB, `-max-line`), gzip detection by magic bytes instead of the `.gz` suffix, and a reason code for every unparsed line. `headgate summarize` reports unparsed lines by reason (`unparsed_by_reason`, and `reason` on each example; both added within `headgate.summary/v1`). The fuzz test is now `FuzzParseCombined` with a committed seed corpus, and parser and reader benchmarks are included.
- `headgate synth` (December 15, 2026): writes a synthetic Combined Log Format access log with `labels.jsonl` (each run of lines marked benign or by attack kind and ID) and `netmap.json` (fictional operators on documentation and private address ranges, with documentation AS numbers). Bank and health site profiles; browsing, sign-in with payday peaks, mobile-app, uptime and declared-crawler traffic; seven attack kinds with parameters (`l7_flood`, `credential_stuffing_distributed`, `scraping`, `api_enumeration`, `automation_ua`, `slow_requests`, `scanner_probing`). Output is byte-identical for the same seed and flags; `-bytes` sets an approximate size. See `docs/synth.md`.
- Anonymizer (December 15, 2026): `internal/anonymize` replaces client addresses in events with `h1:` tokens (HMAC-SHA256 with a per-installation key), keeps, hashes or drops the client prefix (/24 or /48), drops query strings except listed parameters, strips referrer user information, queries and fragments, and replaces every textual form of the client address in text fields. Key files are created with 32 random bytes and mode 0600; on Unix, key files open to group or others are refused. The event schema gains the optional `client_prefix_key` field. See `docs/anonymization.md`. The command-line flags arrive with HG-010.
- OpenSSF Scorecard workflow (weekly and on pushes to `main`, results published) and README badge.

### Changed

- Log parser (December 14, 2026): the default maximum line length is now 64 KiB (was 1 MiB); extra spaces before the timestamp are accepted; a leading `+` in the status or bytes field is rejected.
- Build and CI setup (December 14, 2026): Go 1.27.5 pinned by the `go` line in `go.mod`; CI now builds and tests on Linux, macOS and Windows and checks that there are no module dependencies, that every Go file has an SPDX license line, and that every action is pinned to a commit hash; `.gitattributes` keeps LF line endings so expected-output tests pass on Windows; `rules/core/` and `docs/` directories added.
- Repository renamed from `traffic-analytics-toolkit` to `headgate` (November 28, 2026).
