# Rule format

Headgate's detections are rules written as data. Each rule is a JSON file that anyone can read, test and change, and one engine evaluates all of them. This page describes the format, `headgate.rule/v1alpha1`. While the version ends in `alpha`, fields may still change.

The [rule catalog](rules.md) lists every rule and every metric a rule can test. It is generated from the rule files.

## Where rules live

- **One file per rule.** The file is named after the rule ID, such as `rules/core/HG-CORE-001.json`.
- **Rule packs.** A directory holds a pack of rules.
- **Test fixtures.** Logs used by tests sit next to the rules, for example in `fixtures/`.

## Example

```json
{
  "schema": "headgate.rule/v1alpha1",
  "id": "HG-EXAMPLE-001",
  "version": 1,
  "title": "Request burst from one client",
  "description": "Reports a client that sends more than 300 requests in one 60-second window.",
  "pack": "example",
  "severity": "low",
  "subject": "client",
  "conditions": [
    {"metric": "requests", "op": ">", "value": 300}
  ],
  "cooldown": "10m",
  "suggested_actions": ["Look at the paths and user agent in the sample lines."],
  "false_positives": ["Office or carrier NAT, where many people share one address."],
  "tests": [
    {"name": "burst", "log": "fixtures/burst.log", "expect": "fire", "subject": "192.0.2.66"},
    {"name": "benign-bank-hour", "synth": {"profile": "bank", "seed": 3, "start": "2026-12-01T08:00:00Z", "duration": "1h"}, "expect": "no_fire"}
  ]
}
```

## Fields

| Field | Required | Meaning |
|---|---|---|
| `schema` | yes | `headgate.rule/v1alpha1`. |
| `id` | yes | Such as `HG-CORE-001`: upper-case letters and digits in parts joined by `-`. It must match the file name. |
| `version` | yes | 1 or more. Raise it when the rule's meaning changes. Finding IDs include it. |
| `title` | yes | One line, at most 120 bytes. Findings carry it. |
| `description` | yes | What the rule looks for and why. |
| `pack` | yes | Lower-case name of the rule's pack, such as `core`. |
| `severity` | yes | `info`, `low`, `medium` or `high`. |
| `subject` | yes | What a finding is about: `client`, `prefix` (a network), `path_group` or `global` (all traffic). |
| `select` | no | Which requests the rule counts. See below. If left out, the rule counts all requests. |
| `match` | no | `all` (the default): every condition must hold. `any`: at least one must hold. |
| `min_requests` | no | The subject needs at least this many selected requests in the window. Use it to avoid findings on tiny samples. |
| `conditions` | yes | 1 to 32 conditions. See below. |
| `cooldown` | no | Such as `10m`, at most `168h`. After a finding, the same rule does not report the same subject again until this long after the end of that window. Matches it suppresses are counted. |
| `requires` | no | Input fields the rule needs: `duration`, `user_agent` or `referrer`. See [Required fields](#required-fields). |
| `suggested_actions` | yes | What a person should look at next. Findings carry these. |
| `false_positives` | yes | Kinds of legitimate traffic that can match, such as marketing spikes, office NAT, declared crawlers or uptime checks. |
| `references` | no | Sources, each with `title`, an https `url`, and `accessed`, the date the source was checked (YYYY-MM-DD, not in the future). |
| `tests` | yes | At least one test that expects `fire` and one that expects `no_fire`. See below. |

Unknown fields are errors, so a misspelled field cannot be ignored without notice.

### Selecting requests

Each list selects requests that match any of its entries. The lists combine with "and". An empty or missing list selects everything.

| Field | Entries |
|---|---|
| `path_groups` | Path groups, as described in [Windows, metrics and baselines](aggregation.md). `*` matches any characters, including `/`. Examples: `/login`, `/api/*`, `*/token`. |
| `methods` | Upper-case methods, such as `POST`. |
| `statuses` | Status codes, such as `401`, or classes, such as `4xx`. |
| `roles` | Reserved for path roles, such as "login". These are not supported yet, so any entry is an error. |

A rule with a selection counts only the selected requests. It does this in its own set of windows, which close at the same time as everyone else's. So a client rule that selects `POST /login` sees each client's login posts, not all of its requests.

### Conditions

A condition tests one [metric](rules.md#metrics) of the subject in one window. It does so in one of two ways:

- **Fixed value:** `{"metric": "status_4xx_ratio", "op": ">=", "value": 0.5}`.
  - `op` is one of `>`, `>=`, `<` and `<=`.
  - A metric whose name ends in `_ratio` is a share from 0 to 1, so its value can't be above 1.
- **Baseline:** `{"metric": "requests", "baseline": {"ewma_multiple": 5, "mad_above_median": 3}}`.
  - It holds when the request count is above every threshold that is set: above `ewma_multiple` times the moving average, and more than `mad_above_median` median absolute deviations above the median.
  - Baselines exist only for the `requests` metric, and only for the `global` and `path_group` subjects.
  - The baseline must be warm: it has seen 60 windows (one hour at the default window length). Until then the condition does not hold.
  - Each window is compared with the windows before it, never with itself.

  See [Windows, metrics and baselines](aggregation.md#baselines).

## Findings

When a rule fires, it produces one finding in the [findings format](findings-schema.md) for each subject and window.

- **Evidence:** for every condition that held, the observed value and the threshold. A baseline condition reports the higher of its two thresholds. If two conditions test the same metric, the second one's evidence is named `metric.N`, where N is its position in the list.
- **Samples:** the line numbers of the subject's first five selected requests in the window. No log content is copied.
- **Order:** findings are sorted by window, then rule ID, then subject. The same input and rules always give the same findings.

## Required fields

Some metrics need fields that not every log has:

- `duration` needs a logged request time.
- `user_agent` and `referrer` need the Combined format.

A rule that uses such a metric must list the field in `requires`, and lint enforces this.

While the input has not shown a required field, the rule is not evaluated. The run's summary lists each rule that was skipped and the fields it was missing.

## Tests

Each test names its input and the expected result:

| Field | Meaning |
|---|---|
| `name` | Lower-case letters, digits, `_` and `-`. Unique within the rule. |
| `log` | An access log, in Common or Combined format and optionally gzip-compressed, given by a path relative to the rule file. The path must stay inside the rule's directory. Damaged lines are skipped. |
| `synth` | Or a synthetic log, made at test time by the [generator](synth.md). It takes `profile` (`bank` or `health`), `seed`, `start` (RFC 3339), `duration` (at most `24h`) and an optional `mix` in the attack-mix format. Without a mix, the traffic is benign only. |
| `expect` | `fire`: the rule must report at least one finding. `no_fire`: it must report none. |
| `subject` | Optional. Count only findings for this subject value, such as `192.0.2.66`. |

Each rule is tested on its own, with the default window settings.

## Commands

```bash
headgate rules lint rules
```

```bash
headgate rules test rules/example
```

- `lint` checks structure and meaning. It reads each `.json` file under the given files and directories, which default to `rules`. It reports every problem with the file, the field and what is wrong, for example:

  ```
  rules/core/HG-CORE-001.json: conditions[0].value: status_4xx_ratio is a share from 0 to 1, so 50 can never be exceeded
  ```

  Rule IDs must be unique across all files read. Rule files over 1 MiB are rejected.
- `test` checks the rules the same way, then runs every test. It exits with status 1 if any test fails.

CI runs `headgate rules test` for every directory in `rules/`. It also checks that [docs/rules.md](rules.md) matches the rule files. After changing a rule, regenerate the catalog:

```bash
go run ./tools/rulecatalog
```
