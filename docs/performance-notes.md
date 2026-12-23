# Fastman performance notes

## SQLite migration

Keep JSON storage until profiling shows that whole-project reads or writes still dominate after loading the active project first and reducing checksum work. On one disk-backed Btrfs benchmark, a 10,000-request project averaged 25 ms to load and 37 ms to save. A separate 1,000-request desktop benchmark returned from queueing a save in 0.63 ms p95, so commit latency alone does not measure UI impact.

Compare first project-ready time, small edits in large projects, and concurrent desktop/CLI saves on the same fixtures. If SQLite wins, migrate through `ProjectStore` so desktop and CLI use the same path. Import validated JSON transactionally, preserve IDs, ordering, and secret references, and activate the database only after verification. Keep the source JSON as a backup. Test interruption, retry, and cross-process conflicts; provide a JSON export for rollback after new writes.

## GPUI dependency cuts

The shipped Windows x64 executables were 33.25 MiB for Fastman `v0.4.1` and 18.09 MiB for Rustman `v0.4.0-dev.52`, both uncompressed. Fastman's build graph includes `gpui-fast`, `gpui-pre`, and AVIF codecs. Dependency presence does not establish linked size.

Use `cargo tree --locked -p fastman-desktop --target x86_64-pc-windows-msvc -e features` to trace what enables each dependency. Compare link maps and stripped release builds with one feature change at a time, using the same target and release profile. Try disabling unused codecs through upstream features first. Check startup, rendering, clipboard, dialogs, and desktop tests before adopting a smaller build.

## Response capture and preview

Measured on Fedora 45 x86_64 (Linux 7.3.8, Rust 1.100.0), using the workspace's
optimized test profile. Baseline used the prior HTTP and Desktop response capture
implementation. Both runs used the same localhost
[fixture](../tools/response-fixture.py) and Desktop test harness.

| Fixture | Peak RSS before → after | Worker preparation before → after | GPUI draw p95 before → after |
|---|---:|---:|---:|
| Small UTF-8, `café ✓` | 27,960 → 27,956 KiB | 73 → 42 µs | 55 → 43 µs |
| 900,013-byte JSON | 30,752 → 28,464 KiB | 906 → 204 µs | 1.84 → 0.51 ms |
| 32 MiB text | 33,396 → 29,116 KiB | 1.95 → 0.30 ms | 1.80 → 0.50 ms |

One process per case, with peak RSS from GNU `time`. Python serves the response
from a separate process, emitting the 32 MiB body in 64 KiB chunks. The test
uses the Desktop send worker's HTTP and response-cache paths, then forces 30
GPUI draws of the virtual viewer at 900 × 650. Worker preparation excludes
network transfer. Draw p95 is a headless render cost, not interactive frame or
input latency. The new send reads beyond the capture cap to count the body, so
request-to-preview time can increase for large transfers.

To reproduce on Linux with Python 3 and GNU `time`:

```sh
binary=$(cargo test --locked -p fastman-desktop --no-run --message-format=json |
  jq -r 'select(.target.name == "fastman-desktop" and .profile.test and .executable).executable')
for case in small json large; do
  FASTMAN_RESPONSE_FIXTURE=$case /usr/bin/time -f 'Peak RSS: %M KiB' \
    "$binary" localhost_response_preview_performance --ignored --nocapture
done
```

Linux verification covered the GPUI send and simulated save picker, and CLI
Ctrl-C after a partial write. Manual checks pending: native save picker and
system clipboard, interactive scrolling and search in a real Desktop window,
and download cancellation on Windows and macOS. See
[Response previews and downloads](../RESPONSES.md) for limits and file behavior.

## Reproducible baseline

Raw machine-readable results: [baseline-e76d858.json](performance/baseline-e76d858.json)
(schema v1). Regenerate on a Linux host with one command:

```sh
python3 tools/performance-harness.py --build-release --baseline-ref 8717873
```

`--skip-desktop` skips the GPUI scenarios. Output defaults to
`docs/performance/baseline-<short-sha>.json`. The harness runs the existing
opt-in ignored tests (`performance.rs`, `scale.rs`, desktop explorer and
response-preview baselines) plus binary-size and CLI process-start
measurements; nothing here runs in normal CI and no default-suite test
asserts on timing.

Provenance for the recorded run (full detail in the JSON): commit
`e76d858`, Fedora 45, kernel 7.3.10, Intel i7-10750H (12 threads), governor
`performance`, AC 100%, `rustc 1.100.0`, release profile (strip, thin LTO).
Localhost fixture server only; no external network.

### Binary size

| Binary | `e76d858` | Prior `8717873` | Delta |
|---|---:|---:|---:|
| `fastman-cli` | 9.700 MiB | 8.652 MiB | +1.048 MiB (+12.1%) |
| `fastman-desktop` | 52.337 MiB | not built | unsupported (see below) |

CLI growth covers portable export and WebSocket/SSE streaming (`tokio-tungstenite`/`rustls`)
in the CLI dependency graph. The `<30 MiB` provisional target holds for the CLI and
not for the desktop binary. Prior desktop delta was not measured:
a from-scratch GPUI build at the old revision was skipped on purpose, so no
delta is claimed.

### Startup (process-start only)

`fastman-cli --version`: first run 6.20 ms, warm median 0.73 ms, p95
0.79 ms (n=21). This is process start of a CLI that prints a version and
exits. It is **not** desktop cold/warm startup or first interactive frame;
the `<500 ms` target is recorded as unsupported in this headless harness.

### Storage and portable export scale (release, mean of 3)

| Requests | On disk | Load/op | Save/op | List/op | Portable export/op |
|---:|---:|---:|---:|---:|---:|
| 100 | 36,472 B | 282 µs | 392 µs | 284 µs | 120 µs (39,184 B) |
| 1,000 | 364,072 B | 2.46 ms | 3.39 ms | 2.16 ms | 1.03 ms (390,184 B) |
| 10,000 | 3,658,072 B | 23.2 ms | 33.2 ms | 23.5 ms | 10.3 ms (3,918,184 B) |

A generated 100,000-request project serializes to ~36 MiB and save is
rejected: `Serialized project exceeds maximum size (16777216 bytes)`. The
16 MiB cap bounds stored projects (and portable export, same limit) well
below 100k generated requests; 100k explorer scale below is in-memory only.

### Localhost HTTP overhead (20 warmup + 100 samples, p50)

| Payload | HttpEngine p50 / p95 | Raw TcpStream p50 / p95 |
|---|---:|---:|
| 0 B | 26.1 µs / 41.1 µs | 9.2 µs / 9.5 µs |
| 1 KiB | 32.2 µs / 61.8 µs | 14.1 µs / 15.1 µs |
| 100 KiB | 51.7 µs / 89.4 µs | 32.5 µs / 34.6 µs |
| 2 MiB − 1 | 443.5 µs / 504.9 µs | 360.1 µs / 431.3 µs |
| 1 MiB binary (0xFF) | 262.5 µs / 319.9 µs | not measured |

One pooled connection reused (1 new connection total). Raw client is a
minimal keep-alive TCP/HTTP reader on the same fixture: no TLS, pooling,
redirects, or decoding, so the gap is Fastman's transport+parse overhead
(~17 µs at 0 B, ~23% at 2 MiB), not a product comparison. Slow response
(2 s server delay, n=5): p50 2.002 s, i.e. delay-dominated as expected.
GUI open-request latency (`<10 ms` target) is unsupported headless; the
transport proxy above is ≤0.51 ms p95 at 2 MiB on localhost.

### Chains, cancellation, repeated runs

| Scenario | p50 | p95 | n |
|---|---:|---:|---:|
| Chain, 10 steps | 1.895 ms | 1.984 ms | 20 |
| Chain, 100 steps | 4.962 ms | 5.037 ms | 10 |
| Cancel at 50 ms (2 s slow response) | 51.1 ms | 52.0 ms | 20 |

Cancel returns ~1–2 ms after the cancel signal itself (target <100 ms
local: met). Test-process RSS across 20×10-step runs: 11,860 → 11,888 KiB
(+28 KiB; allocator retention is indistinguishable here, so this is not a
leak claim).

### Explorer scale (headless GPUI TestAppContext, not interactive frames)

| Requests | Filter scan (1 sample) | Row metadata (mean of 3) | 40 visible rows render (mean of 3) |
|---:|---:|---:|---:|
| 1,000 | 39.0 µs (100 hits) | 132 µs | 302 µs |
| 10,000 | 529 µs (1,000 hits) | 1.70 ms | 1.49 ms |
| 100,000 | 5.92 ms (10,000 hits) | 18.9 ms | 15.1 ms |

At 10k, headless preparation+visible-row cost sits well inside a 16.7 ms
60 Hz budget; at 100k, full row-metadata preparation (18.9 ms mean,
headless) exceeds one frame budget. These are headless draw/preparation
costs, not measured interactive scroll/frame p95 or dropped frames.

### Response preview rerun (same fixture and method)

| Case | Peak RSS | Worker prepare | Headless draw p95 |
|---|---:|---:|---:|
| Small UTF-8 | 22,400 KiB | 28.3 µs | 25.6 µs |
| 900,013-byte JSON | 23,576 KiB | 131 µs | 275.6 µs |
| 32 MiB text | 23,836 KiB | 320 µs | 307.7 µs |

Consistent with the post-change response capture column above; draw remains a
headless render cost, not interactive latency.

### Unsupported scenarios (recorded, not estimated)

- Desktop startup to first interactive frame, idle CPU/RSS/private memory,
  GUI open-request latency, interactive explorer scroll/frame p95: require
  an interactive GUI session; this harness is headless and launches none.
- Competitor runtime comparisons: no pinned competitor revision/binary is
  benchmarked in this environment. No competitor runtime numbers are claimed
  in this baseline.
- Desktop binary-size delta vs `8717873`: not built (see Binary size).
- Idle CPU normalization definition for future runs: percent of one core
  over a 60 s idle window on AC power, governor recorded in the JSON.

Targets above are provisional engineering goals, measured-vs-target
with variance in the raw JSON; they are not guarantees, and no regression
gate is wired into CI from them.

