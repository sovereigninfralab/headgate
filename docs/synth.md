# Synthetic logs: `headgate synth`

`headgate synth` writes a synthetic access log with labels. Use it for tests, for checking how well rules find attacks, and for demos. Nothing in its output comes from real traffic:

- every site is under `example.com`;
- every address is in a range reserved for documentation or private use (see [Addresses and networks](#addresses-and-networks));
- network operators are fictional and use AS numbers reserved for documentation.

The output depends only on the flags. The same seed and flags give byte-identical files on every run and every platform.

## Use

```sh
headgate synth -out ./synth                                  # bank profile, default attack mix, 6 hours
headgate synth -out ./big -bytes 1GB                         # about 1 GB of log over the same 6 hours
headgate synth -out ./health -profile health -seed 7 -mix none
headgate synth -out ./custom -profile my-site.json -mix my-attacks.json \
  -start 2026-12-15T00:00:00Z -duration 24h
```

| Flag | Default | Meaning |
|---|---|---|
| `-out DIR` | (required) | Output directory. It is created if missing. Existing output files are never overwritten. |
| `-profile` | `bank` | Site profile: `bank`, `health`, or a JSON file. |
| `-mix` | `default` | Attack mix: `default`, `none`, or a JSON file. |
| `-seed` | `1` | Random seed. |
| `-start` | `2026-12-01T06:00:00Z` | Start of the time range, in RFC 3339 format. The default is fixed, not the current time, so runs without flags are reproducible. |
| `-duration` | `6h` | Length of the time range, at most 31 days. |
| `-bytes` | (empty) | Approximate log size, such as `100MB` or `1GB`. KB, MB, GB and TB are powers of 1000; KiB, MiB, GiB and TiB are powers of 1024. If empty, the profile's session rates are used as written. |

`-bytes` scales the rates of benign sessions. The attack mix, crawler and uptime checks stay as configured. Headgate runs the generator twice without writing anything to find the scale, then writes the files. The result is usually within a few percent of the target. If the attacks alone are larger than the target, the run stops with an error.

## Output files

### `access.log`

The log is in Combined Log Format, ordered by time, with timestamps in UTC:

```
10.10.123.54 - - [01/Dec/2026:06:00:01 +0000] "GET / HTTP/1.1" 200 17510 "https://search.example.com/" "Mozilla/5.0 (...)"
```

Other formats are planned for HG-012.

### `labels.jsonl`

Each line of `labels.jsonl` is one JSON record. A record covers a run of consecutive log lines that have the same behavior. The records cover every log line exactly once, in order.

```json
{"schema":"headgate.labels/v1alpha1","first_line":1,"last_line":8386,"label":"benign","behavior":"benign"}
{"schema":"headgate.labels/v1alpha1","first_line":8387,"last_line":8387,"label":"attack","behavior":"scanner_probing","attack_id":"A1"}
```

| Field | Meaning |
|---|---|
| `first_line`, `last_line` | 1-based line numbers in `access.log`, inclusive. |
| `label` | `benign` or `attack`. |
| `behavior` | `benign`, or the attack kind. |
| `attack_id` | The attack's `id` from the mix. Present only for attacks. |

### `netmap.json`

`netmap.json` is the synthetic map from address prefixes to network operators and countries (`headgate.netmap/v1alpha1`). Each entry has:

- `prefix`;
- `asn`;
- `operator`;
- `country`: a two-letter country code;
- `kind`: `residential`, `mobile`, `search`, `monitoring`, `hosting` or `proxy`.

Benign traffic comes from residential, mobile, search and monitoring networks. Attacks come from hosting and proxy networks. The two groups never share a prefix, so a test can check each label against the network its address came from.

## Profiles

A profile describes a site. There are two built-in profiles: [bank](../internal/synth/data/bank.json) and [health](../internal/synth/data/health.json). Copy one to make your own.

| Field | Meaning |
|---|---|
| `name` | Lower-case letters, digits, `-` and `_`, at most 32 bytes. |
| `base_url` | `https://example.com` or a host under it. It is used in referers. |
| `pages` | HTML pages: `path`, `weight` (how often it is chosen), `bytes`, and `login` (true if the page is shown only after signing in). `{id}` in a path is replaced with a number from `id_range`. |
| `assets` | Static files that browsers fetch with the first page of a session: `path`, `bytes`. |
| `login` | The sign-in flow: `page`, `submit` and `landing`, with optional `mfa_page` and `mfa_submit`. |
| `api` | Mobile-app API calls: `method`, `path`, `weight`, `status` (default 200), `bytes`. |
| `id_range` | `[low, high]` for `{id}`. |
| `mobile_user_agent` | The app's user agent. |
| `uptime_path` | The path that uptime monitors check. |
| `crawler_paths` | The pages the declared search crawler fetches, in turn. |
| `flood_paths`, `scrape_paths`, `enumeration_path` | Default targets for those attacks. |
| `sessions_per_minute` | Browsing sessions without sign-in. |
| `login_sessions_per_minute` | Sessions that sign in. |
| `mobile_sessions_per_minute` | Mobile-app sessions. |
| `login_peaks` | Daily windows that multiply the sign-in rate, like logins on paydays: `days_of_month` (empty means every day), `start` (`HH:MM`, UTC), `duration`, `factor`. |

All three session rates also follow a fixed time-of-day curve: low at night, highest around midday and early evening, by UTC hour.

The loader checks profiles and mixes strictly, because they are input a user writes:
- files are limited to 1 MiB;
- unknown fields are rejected;
- paths must start with `/` and contain no spaces, quotes, backslashes or control characters;
- rates and counts have upper limits.

## Benign behaviors

- **Browsing sessions.** A session gets a landing page and its assets, then a few more pages, with reading pauses of about 20 seconds on average. Referers follow the session's path through the site.
- **Sign-in sessions.** A session loads the login page, then submits the form. About 6% of first tries fail with 401 and are retried. MFA follows if the profile has it, then the landing page and more pages. The rate rises during `login_peaks`.
- **Mobile-app clients.** A session makes a few API calls with the app's user agent, about one call every 4 seconds. The `{id}` is the same in every call, because it is the user's own record.
- **Uptime checks.** Three monitors each fetch `uptime_path` once a minute.
- **Declared search crawler.** `ExampleBot` fetches `crawler_paths` in turn, one request every 25 to 35 seconds, from two addresses.

## Attacks

A mix is a JSON file with a list of attacks:

```json
{"attacks": [
  {"id": "A4", "kind": "credential_stuffing_distributed", "start": "40%", "duration": "10%"},
  {"id": "X1", "kind": "api_enumeration", "start": "2h", "duration": "15m", "rate": 10, "clients": 4}
]}
```

| Field | Meaning |
|---|---|
| `id` | Unique, 1 to 32 letters, digits, `-` or `_`. It is written to `labels.jsonl`. |
| `kind` | One of the kinds below. |
| `start`, `duration` | A Go duration (`30m`) or a share of the time range (`25%`). An attack that would start after the range ends is an error. An attack that would run past the end is cut off. |
| `rate` | Requests per second over all clients. Optional. |
| `clients` | Number of source addresses. Optional. |
| `paths` | Request targets. Optional. |
| `user_agents` | User agents. Optional. |

[The default mix](../internal/synth/data/default-mix.json) has one attack of each kind, spread over the time range.

| Kind | Default rate (req/s) | Default clients | What it looks like |
|---|---|---|---|
| `l7_flood` | 60 | 40 | GET on `flood_paths` with browser user agents. About 15% of responses are 503. |
| `credential_stuffing_distributed` | 4 | 400 | POST to the login form from many residential-proxy addresses, a few tries each. About 97% are 401 and about 3% succeed (302). |
| `scraping` | 1.5 | 3 | Each client walks `scrape_paths` by increasing `{id}`, with an ordinary browser user agent. |
| `api_enumeration` | 3 | 2 | Increasing `{id}` on `enumeration_path`, with the app's user agent. Responses are mostly 404 and 403. |
| `automation_ua` | 0.8 | 6 | Public pages fetched by scripts that name themselves, such as `python-requests`, `curl` or HeadlessChrome. |
| `slow_requests` | 0.3 | 3 | Connections that send no complete request. They are logged as `"-"` with status 408. |
| `scanner_probing` | 0.5 | 2 | 404 probes for common sensitive files. About 5% are TLS handshakes sent to the plain-HTTP port, logged with status 400. |

## Addresses and networks

Addresses come only from ranges reserved for documentation or private use. Operator numbers come only from the AS numbers reserved for documentation. Sources were checked on 2026-12-15:

- IPv4 documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24: [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) (January 2010).
- IPv6 documentation prefix 2001:db8::/32: [RFC 3849](https://www.rfc-editor.org/rfc/rfc3849) (July 2004, updated by RFC 9637).
- Private IPv4 ranges 10.0.0.0/8 and 172.16.0.0/12: [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918) (February 1996).
- AS numbers 64496 to 64511, reserved for documentation: [RFC 5398](https://www.rfc-editor.org/rfc/rfc5398) (December 2008).

Country codes in the map are assigned for variety only. They say nothing about real traffic from those countries.

## Performance

On an Apple M3, `-bytes 1GB` writes 1,003,560,750 bytes (4,465,549 lines) in about 2.6 seconds, including the two sizing runs, with a peak memory of about 29 MB. Memory does not grow with the log size, because lines are written as they are made.
