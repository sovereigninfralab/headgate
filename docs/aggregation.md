# Windows, metrics and baselines

Rules do not look at single requests. They look at counts over time. `internal/aggregate` turns events into per-window metrics, plus a baseline of what is usual, and it does so in bounded memory. This page describes what it computes.

## Windows

- **Tumbling windows.** Windows are fixed and back to back: [08:00:00, 08:01:00), then [08:01:00, 08:02:00), and so on. They are aligned to the Unix epoch, so the same request always falls in the same window. The default length is 60 seconds. Any whole number of seconds from 1 s to 24 h is allowed.
- **Late events.** An event may arrive up to two windows late (configurable) and still be counted in its own window. This covers logs written by several workers, or merged from several files.
  - A window closes once an event arrives that is more than two windows after it.
  - An event for a window that has already closed is dropped and counted as late.
- **Empty windows.** Windows with no requests are still produced, so baselines see quiet periods as zeros.

## Keys

Each event is counted under five keys in its window:

| Key | Value |
|---|---|
| `global` | All requests. |
| `client` | The event's `client_key`: an address, or a token when anonymized. |
| `prefix` | `client_prefix` (such as `192.0.2.0/24`), or `client_prefix_key` when prefixes are hashed. There is no prefix key when neither is known. |
| `user_agent` | The User-Agent header, cut to 1,024 bytes. If absent, it is empty. |
| `path_group` | The path group (see below). |

### Path groups

A path group puts together requests for the same kind of resource: `/accounts/123/activity` and `/accounts/456/activity` both become `/accounts/{n}/activity`. Each path segment is matched against these patterns, in order:

| Pattern | Segment |
|---|---|
| Custom patterns | Tried first, in the order given. |
| `{n}` | Digits only. |
| `{uuid}` | A UUID such as `3f2504e0-4f89-11d3-9a0c-0305e82c3301`. |
| `{hex}` | 16 or more hex digits. |
| `{token}` | An anonymization token, `h1:` and 32 hex digits. |

Paths are cut after 32 segments or 256 bytes, and the cut is marked with `/...`. A request with no path, such as one whose request line could not be parsed, is in the group `(none)`.

## Metrics

For each key in each window:

| Metric | Meaning |
|---|---|
| Requests | Number of requests. |
| Status classes | Requests by 1xx, 2xx, 3xx, 4xx, 5xx and other. |
| Methods | Requests by GET, POST, HEAD, PUT, DELETE, PATCH, OPTIONS and OTHER. Malformed requests are counted separately. |
| Bytes | Response body bytes. |
| Distinct clients | Counted like distinct paths. Not counted for the `client` key itself. |
| Sample lines | The source line numbers of the first five requests. |
| Distinct paths, distinct path groups | Counted exactly up to 64 values, then estimated with a HyperLogLog sketch of 4,096 registers (4 KiB). Tests check that estimates stay within 5% at up to 200,000 values. The hash is fixed, so estimates are the same on every run. |
| Static-asset ratio | Share of requests for files ending in `.css`, `.js`, `.mjs`, `.map`, `.png`, `.jpg`, `.jpeg`, `.gif`, `.svg`, `.ico`, `.webp`, `.avif`, `.woff`, `.woff2`, `.ttf` or `.otf`. |
| Mean time between requests | The span from the first to the last request, divided by the number of gaps. The order in which requests were read does not matter. |
| Spread of time between requests | Standard deviation of the gaps, taken in the order the requests were read. A gap to a request that was read out of time order counts as zero. Regular, machine-like timing gives a small spread. |
| Duration histogram | When the log records request time: buckets up to 10 ms, 50 ms, 100 ms, 250 ms, 500 ms, 1 s, 2.5 s, 5 s, 10 s, and above 10 s. |

Access logs record time to the second, so gaps between requests in the same second are zero.

## Memory limits

| Limit | Default | When it is reached |
|---|---|---|
| Keys per window, all kinds together | 1,000,000 | New keys are not added. Their events are counted as overflow, by key kind, per window and in total. The `global` key always counts every event. |
| Path groups with a baseline | 10,000 | Further path groups get no baseline, and are counted. |
| Path-group cache | 65,536 paths | The cache is cleared and refilled. |

A test puts 5 million distinct clients into one window. The window keeps exactly 1,000,000 keys and reports the rest as overflow. On an Apple M3 this took about 2.4 seconds and 920 MB of memory (measured December 15, 2026).

## Baselines

A baseline describes the usual number of requests per window. Baselines are kept for the `global` key and for each path group. For each, Headgate keeps:

- **EWMA:** an exponentially weighted moving average. The weight of the newest window is `alpha`, by default 2/(N+1).
- **Median and MAD:** the median of the last N windows, and the median absolute deviation from that median, which is robust to the spikes it is meant to find. N defaults to 60, which is one hour of 60-second windows.
- **Warm:** false until N windows have been seen. Rules should not rely on a cold baseline.

Each window carries the baseline as it stood *before* that window. A spike is therefore compared with the windows before it, and is not part of its own baseline. A tracked path group that is missing from a window counts as 0 requests for that window.

## Performance

On an Apple M3 with Go 1.27.5, `BenchmarkAggregate` aggregates 455,351 events from six hours of synthetic bank traffic under all five keys, including the empty-window and baseline work. It measured about 0.32 seconds, or 1.4 million events per second (December 15, 2026). Timings depend on the machine and its load.

The output is the same on every run, and a test compares two runs over synthetic data.
