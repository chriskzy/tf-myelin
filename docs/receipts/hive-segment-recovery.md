# Local Hive: authenticated-anchor recovery prototype (not an active network)

## What changes
A bounded event log may be rotated into a fresh exclusive file. The immutable,
canonical segment anchor contains the current global sequence, previous event
hash, fixed policy digest and exact bounded queue checkpoint. Its separate
domain hash must be independently trusted by the caller; a self-supplied hash
does **not** authenticate a peer or prevent rollback. No original record is
deleted. Existing unsegmented files and ordinary restart semantics are unchanged.

In-process rotation syncs the new file, then freezes further allocations and
acknowledgements until the caller confirms a separately persisted manifest
identity. Activation checks the actual file's framing and anchor again. A
successful rotation preserves outstanding lease identity; reopening a segment
replays the exact suffix, validates trusted sequence/tick/head and syncs an
explicit restart to fence all outstanding leases. Global sequence stays
monotone across segment boundaries; the record cap applies to each suffix.
Wrong anchor, changed policy, sequence overflow, truncated suffix, existing
destination and unexpected file length fail closed. The old file is retained.

Boundary: the caller owns a private single-writer directory and must persist
its manifest before activation. This prototype does not implement the
manifest transaction, directory-sync/power-loss guarantees, multi-writer
locking, policy migration, automatic reclamation or remote enrollment.
Rotate before the suffix cap; a full suffix refuses even the restart append,
so no automatic recovery at that boundary is claimed. Hash integrity alone
is not authentication. No weights or executable payloads are shared.

## Correctness
Debug/ReleaseSafe focused tests: exact final queue/lease identity across two
rotations; normal restart fence, deduplicated result identity, every anchor
byte mutated, wrong trusted hash/policy/head, old global sequence rollback,
missing/reordered record/partial suffix, overflow, actual read-only write
failure, corruption after prepare before activate, original bytes retained.
Five planted source mutants (trust comparison, live lease preservation,
global sequence, pending acknowledgement freeze, activation verification)
failed their expected tests rather than failing to compile. Existing default
log tests still pass.

## Matched local benchmark
Run `zig test src/core/hive_work_segment_bench.zig -O ReleaseSafe` on the
Apple Silicon Mac. Six paired alternating-order runs at each of four synthetic
catalogues; history includes paused/no-work polls, plus a separate mixed
256-job history with 128 actual claims/submissions and duplicate receipt
events. Both arms prewrite and sync their exact files (setup excluded), open
with the same trusted final sequence/tick/head, validate/replay and sync a
restart before timing stops. Segment suffix is 64 records. Each pair checks
canonical final queue bytes; all 24 pairs passed. Raw: hive-segment-recovery.csv.

| Queue | History | Full median ms | Segment median ms | Median paired speedup |
|---|---:|---:|---:|---:|
| 16 | 256 polls | 0.3141 | 0.1231 | 2.55x |
| 256 | 4096 polls | 25.5093 | 0.7080 | 35.90x |
| 1024 | 8192 polls | 179.6951 | 3.0538 | 59.11x |
| 256 | mixed | 23.0362 | 0.6349 | 36.05x |

The largest file reads 2,579,840 versus 302,636 logical bytes (8.52x less
to reopen); all old files remain, so this is not a disk capacity saving.
First separate poll-only run was 57.49x at 1024. The final run was on a shared
development machine with other background work; alternating arms and the large
effect help, but this is not a fleet, network, model-training or tokens/s result.
