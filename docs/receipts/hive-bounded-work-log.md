# Bounded local queue transition log (not active)

The current `Local` pilot serializes and atomically replaces the entire queue
checkpoint on every accepted claim/result. At 1,024 records that is 284,724
logical bytes per write. A new experimental `LocalLog` records each transition
in one **278-byte** versioned frame instead. It reuses `Book` admission, FIFO,
lease epochs/expiry, deduplication and `checkpoint`/`restore`; it does not change
kernel execution, inference, signed network admission or install behavior.

A frame binds sequence, predecessor SHA-256, coordinator-observed time, fixed
policy digest, event and canonical zero padding. Replay checks exact framing,
chain, policy and recomputed claim/submit outcome; optional trusted sequence,
tick and exact head reject rollback against those bounds. A hash chain alone
cannot authenticate an attacker with write access. The log is a fixed-policy,
single-owner local segment. Policy changes require a new explicitly validated
segment. It is capped at 16,384 records and fails closed when full; no automatic
compaction/truncation, multi-coordinator, or public/remote access is enabled.

`LocalLog` uses a caller-owned private directory and safe basename, exclusive
file creation, bounded no-follow reopen, exact size check, positional append,
and file sync before in-memory adoption/acknowledgement. A write/sync failure
poisons the handle; an unexpected partial tail is never automatically deleted.
A complete but unacknowledged frame may replay on recovery, rather than claiming
exactly-once external effects. Opening appends a synced restart fence before
returning a coordinator; previously completed result identity survives. No
power-loss or storage hardware guarantee (including directory-entry sync),
non-cooperating writer safety, actual remote resource attestation, or malicious
log rewrite guarantee is asserted. No weights, prompts or code payloads in logs.
The request/result authentication adapters are intentionally not wired to this
separate prototype; integration after independent review is future work.

## Real local write-cost benchmark

Mac Studio M4 Max, Zig 0.17.0 ReleaseSafe. Six paired AB/BA rounds at each
queue length, with 8 claim/submit pairs (16 measured successful transitions),
prebuilt catalogue and explicit restart excluded from timing. Both implementations
sync every measured transition; old snapshots additionally perform atomic rename.
All leases and final canonical checkpoints match exactly. Background CPU varied
(load around 9); no concurrent Rattled timing. Wall time from local monotonic
clock, not physical SSD bytes, network latency, inference tokens/s or fleet
throughput. Raw rows in `hive-work-log-bench.csv`.

| Queued work | Snapshot median ms | Log median ms | Median of paired speed ratios | Logical write reduction |
|---:|---:|---:|---:|---:|
| 16 | 2.476 | 0.391 | 5.97× | 72,000 → 4,448 bytes (16.19×) |
| 256 | 3.358 | 0.515 | 6.51× | 1,139,520 → 4,448 bytes (256.19×) |
| 1,024 | 6.125 | 0.744 | 8.81× | 4,555,584 → 4,448 bytes (1,024.19×) |

18/18 paired wins; largest queue paired ratios range 6.98–9.04×. This tests
local durable transition costs, not the whole work execution. Replay and
initial catalogue setup are excluded; growing logs and explicit segment rotation
still need cost/recovery evaluation. Run `zig test -O ReleaseSafe
src/core/hive_work_log_bench.zig` to reproduce on a disposable directory.

## Verification

Focused log/replay and local storage suites: 3+3 Debug and ReleaseSafe tests.
Exact independent queue checkpoint/lease comparisons, restart fencing, stale
lease/duplicate, per-record byte corruption, every partial tail cut, wrong policy,
wrong chain/sequence, fabricated transition, high-water/head, actual failed write,
and unexpected partial tail refusal are covered. Four planted compiled mutants
(sequence check omitted, transition outcome check omitted, restart fence omitted,
file-size check omitted) each failed actual tests. Synthetic work/temporary files
only; neither the prototype nor benchmark activates remote machines or uploads.
