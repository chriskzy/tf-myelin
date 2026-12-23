# Local Hive lease preflight: removing whole-book copies

Scope: the local durable log on the exact prior commit `971909587ef9d40029443751245d881394a77a28`.
No public workers, transport, inference, training, or changes to authentication,
manifest health, log append/sync, or duplicate acceptance authority.

The old local log copied the complete bounded Book for read-only selection
of an expected claim or submission. The new Book plans the exact selection
immutably; its ordinary claim/submit methods apply that same validated plan.
Public direct Book methods still advance their clock before subsequent
validation as before. The local log plans first and still persists any valid
new observed tick, even for no work or repeated receipts. A same-tick no-op
does not append, and errors do not advance the durable tick. The existing
event replay and manifest paths remain the applying authority, not the plan.

## Matched microbenchmark

Apple M4 Max, current pinned Zig 0.17, ReleaseSafe. Two independent
12-pair alternating repeats per cohort: 128/768 admitted descriptors and
4096 no-work polls or provably duplicate receipt attempts, exact same tick.
Across each repeated call rotate 16 distinct nonmatching local model permits
or 16 previously submitted tasks evenly distributed through the catalogue.
Both arms must preserve exact file size, log head, checkpoint bytes and result.
Setup and actual writes intentionally excluded from the timed no-effect loop.

| Catalogue, workload | Paired median speedup (two runs) | Paired wins |
|---|---:|---:|
| 128 no work | 12.87x / 14.13x | 24/24 |
| 128 duplicate submit | 114.99x / 136.28x | 24/24 |
| 768 no work | 2.65x / 2.77x | 24/24 |
| 768 duplicate submit | 43.05x / 46.72x | 24/24 |

Raw receipts are the two adjacent log files. All 96 pairs passed exact
outcome, same-state and checkpoint assertions; these are in-process
`LocalLog` calls, **not** end-to-end owner/manifest/authenticated transport
or tokens/sec. The removed copies dominate particularly cheap duplicate
lookups; unavoidable catalogue scanning reduces the no-work gains at
768 entries. The stronger rotated inputs avoid repeating a single task.
Initial identical-input studies are not included in these figures.

Replay:
```sh
python3 docs/benchmarks/run-hive-lease-preflight.py --zig /path/to/zig
```

The runner obtains the prior dependency graph from the exact committed
revision and stages current files separately; no artificial weakened
baseline. Both execute within one test executable.

## Qualification

- New read-only state/clock test failed to compile before the API was added.
  ReleaseSafe protocol 10/10, durable log 9/9, manifest 9/9 passed.
- Exact full standalone ReleaseSafe build: 61/61 steps succeeded, 51/51
  executed tests passed (unchanged cached targets retained).
- Three isolated compiled source mutations rejected by real tests:
  bypass live lease expiry guard (wrong second lease), accept any result as
  a duplicate (conflicting duplicate should refuse), omit tick persistence
  for duplicate submit (checkpoint mismatch). No mutation in final source.
- Existing signed receipt, manifest, queue binding, restart fences, failure
  and rollback cases still pass. No network, inference or training changes.
