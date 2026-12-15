# Events and findings

Headgate works in two steps:

1. It turns each log line into an **event**: one request in a normalized form, the same for every log format.
2. Rules test aggregates of events over time windows. Each match is a **finding**: one rule, one subject, one window, with the evidence for it.

Both have versioned JSON forms, described by JSON Schema (draft 2020-12) files in [`docs/schema/`](schema/):

| Form | Version | Schema | Examples |
|---|---|---|---|
| Event | `headgate.event/v1alpha1` | [`event.v1alpha1.json`](schema/event.v1alpha1.json) | [`event.combined.json`](../testdata/schema/event.combined.json), [`event.anonymized.json`](../testdata/schema/event.anonymized.json), [`event.hashed-prefix.json`](../testdata/schema/event.hashed-prefix.json) |
| Finding | `headgate.findings/v1alpha1` | [`findings.v1alpha1.json`](schema/findings.v1alpha1.json) | [`finding.client.json`](../testdata/schema/finding.client.json), [`finding.global.json`](../testdata/schema/finding.global.json) |

Both versions end in `alpha1`: fields may still change before Headgate 1.0. A change that removes a field or changes its meaning gets a new version.

CI checks every example against its schema. Tests check that the Go types produce exactly these examples.

## Event

| Field | Type | Meaning |
|---|---|---|
| `time` | string, date-time in UTC | When the request was received |
| `client_ip` | string, IP address | The client's address. **Absent when anonymized.** |
| `client_key` | string | The client's address as text, or an anonymized token. Headgate tells clients apart by this field. |
| `client_prefix` | string, CIDR | The client's network, such as `192.0.2.0/24`. When anonymized, at most /24 or /48, or absent. |
| `client_prefix_key` | string | A token for the client's network, when anonymization hashes prefixes. Never set together with `client_prefix`. See [Anonymization](anonymization.md). |
| `method`, `protocol` | string | From the request line; absent when the request line was malformed |
| `host` | string | Host header or virtual host, when logged |
| `path` | string | Request path without the query string |
| `raw_query` | string | Query string as logged. When anonymized, only the parameters on the keep list remain. |
| `status` | integer | Response status code |
| `bytes_sent` | integer | Response body bytes |
| `duration_ns` | integer | Request time in nanoseconds, when the log records it |
| `user_agent`, `referrer` | string | Request headers, when logged |
| `network_operator` | integer | Autonomous system number, from a map file you supply |
| `country` | string | ISO 3166-1 alpha-2 code, from a map file you supply |
| `source_format` | string | Log format the line was parsed from, such as `combined` |
| `source_line` | integer | Line number in the input, from 1 |

Fields with no value are left out.

## Finding

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | Always `headgate.findings/v1alpha1` |
| `id` | string, 32 hex digits | Deterministic ID; see below |
| `rule_id`, `rule_version` | string, integer | The rule that matched, such as `HG-CORE-001` version 1 |
| `severity` | string | `info`, `low`, `medium` or `high` |
| `title` | string | One line saying what was seen |
| `window_start`, `window_end` | string, date-time in UTC | The window the rule tested. Start is included, end is not. |
| `subject` | object | What the finding is about: `type` is `client`, `prefix`, `path_group` or `global`, and `value` is the client key, network or path group (empty for `global`) |
| `evidence` | object | For each metric the rule tested: the `observed` value and the `threshold` it was compared with |
| `samples` | array | Log lines that contributed, as `line` numbers with an optional `source` input name. **Findings never carry log content.** |
| `suggested_actions` | array of strings | What a person reviewing the finding might do next |
| `headgate_version` | string | The Headgate version that produced the finding |

`evidence`, `samples` and `suggested_actions` are always present, even when empty.

A finding is a lead for a person to review. Headgate does not block traffic or change anything.

### Finding IDs

The same rule, subject and window always get the same ID, across runs and machines. This means findings from different runs can be compared and deduplicated. The ID is the first 16 bytes of SHA-256, in lower-case hex, over these seven lines joined by newlines (no newline at the end):

```
headgate.findings/v1alpha1
<rule_id>
<rule_version>
<subject type>
<subject value>
<window_start>
<window_end>
```

Times are written in RFC 3339 format in UTC (`Z`). Fractional seconds appear only when not zero, without trailing zeros, as in `13:47:00.25Z`. A subject value that contains a line break is first written as a Go-quoted string.

To check an ID by hand, for example the one in [`finding.client.json`](../testdata/schema/finding.client.json):

```sh
printf 'headgate.findings/v1alpha1\nHG-CORE-001\n1\nclient\n192.0.2.66\n2026-11-20T13:47:00Z\n2026-11-20T13:48:00Z' \
  | shasum -a 256 | cut -c1-32
# ae8b3c7e10aad3080cf6a07644f3c1cf
```

## Validating

To check Headgate JSON output against a schema, use any JSON Schema draft 2020-12 validator. CI uses [`jv`](https://github.com/santhosh-tekuri/jsonschema) from santhosh-tekuri/jsonschema, version `cmd/jv/v0.7.0`, with format checks turned on:

```sh
go run github.com/santhosh-tekuri/jsonschema/cmd/jv@v0.7.0 -f docs/schema/findings.v1alpha1.json testdata/schema/finding.client.json
```
