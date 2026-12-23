# Read-only work admission preflight

Previous local owner admission cloned the complete bounded book and applied an
add to the clone only to decide whether the descriptor was new. The exact
canonical transition subsequently applied the same add again. Replace the
preflight with one read-only plan, shared by the actual book mutation and
local single/batch admission. It still validates the work before duplicate
detection, compares the complete SHA-256 key, refuses a full queue for new
work, and returns the same key for duplicates even when the queue is full.
The subsequent canonical log transition revalidates and applies the add;
the durable write/sync, manifest publication, readback and failure handling
are unchanged. No network, training, model upload, or new trust mechanism.

## Actual paired local benchmark

Exact prior source commit `58497a4998a731c4642b347cfd369f14dfc3127e`, matched
candidate in the same ReleaseSafe binary, Apple Silicon. Both arms use the
real owner and a 1,024-record-capacity book. Preload and setup excluded;
16 alternating paired rounds each, two independent runs. Every pair returns
identical task keys, manifest head, and full canonical checkpoint bytes;
all-duplicate batches leave the sequence unchanged. Ratios are medians of
paired old/new elapsed-time ratios, not ratios of medians.

| Existing / incoming jobs | Prior elapsed median (ms) run1 / run2 | Candidate elapsed median (ms) run1 / run2 | Paired throughput ratio run1 / run2 |
|---|---|---|---|
| 128 / 1 new | 0.2278 / 0.2301 | 0.2281 / 0.2249 | 1.000× / 1.030× |
| 128 / 64 new | 1.3999 / 1.2975 | 1.0414 / 0.9339 | 1.349× / 1.393× |
| 768 / 64 new | 1.4935 / 1.3751 | 1.1038 / 1.0540 | 1.348× / 1.320× |
| 768 / 64 duplicates | 0.3984 / 0.3981 | 0.0388 / 0.0396 | 10.376× / 10.011× |

New 64-job batches improve in all 64 pairs, all-duplicate batches in all 32
pairs. Single-job effect is not consistently significant. Deterministic
bootstrap median 95% intervals for the 128/64 new workload 1.324–1.371 and
1.351–1.407; 768/64 new 1.316–1.360 and 1.290–1.329; duplicate 10.072–10.600
and 9.845–10.141. Only local catalogue admission measured, not inference
tokens/s. By construction the duplicate path performs no new durable
acknowledgement work in either arm; it is a repeated-key lookup improvement.

Raw 128 exact pairs in `hive-admission-preflight.csv`. Replay with:
```sh
python3 docs/benchmarks/run-hive-admission-preflight.py --zig /path/to/zig
```

The read-only preflight test checks unchanged checkpoint bytes, correct new and
duplicate plans at full capacity, and validation-before-duplicate precedence.
Existing real local manifest tests cover invalid suffix, duplicate/no-effect
batch, exact serial log bytes, queue full, restart fence, and fail-closed
unacknowledged log-ahead recovery.

Final standalone `zig build test -Doptimize=ReleaseSafe -j1 --summary all` passed 61/61 steps, 49/49 newly executed tests (unchanged exact cached targets reused). Focused ReleaseSafe protocol and local manifest tests each passed 9/9.

Three isolated source mutants compiled and executed; all failed the intended
tests: missing validation accepted a now-disallowed duplicate
(`TestExpectedError`), misclassifying new work as existing failed the
non-mutating plan test (`TestUnexpectedResult`), and writing duplicate
frames instead of skipping them changed canonical sequence 3→4
(`TestExpectedEqual`). No production file was mutated during these runs.
