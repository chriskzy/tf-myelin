# Derived full-digest index: local scheduler hot path

The append-only `Book` kept a linear scan of all work records for duplicate
admission, work/result lookups and submission preflight. Use a derived
open-addressed table with twice the record capacity (minimum one slot).
The first eight bytes choose a bucket; identity always requires full SHA-256
equality. Probe stops at a never-inserted slot, and restore reconstructs the
derived index from validated work records. Selection order, checkpoint wire,
event log, fence/expiry and signed-result policy are unchanged. The fixed table
adds two machine words per allowed record; work claims still scan by admission
order. A deliberately concentrated adversarial digest distribution can still
degrade lookup, and the index is not an admission/security shortcut.

## Paired measurement

Pinned Zig 0.17.0, arm64 Mac, ReleaseSafe, previous exact
`388b77ddc952d8a5503afea3f6ba69404e68b170` versus candidate. One benchmark
rotates old/new execution order across 12 rounds at each size, two independent
invocations. Each timed arm repeats 4,096 same-tick local no-effect calls
over 16 selected tasks, with setup excluded. Every old/new pair has identical
checkpoint bytes, event-log head digest and unchanged journal length.

| Preloaded | Operation | Old median ms (runs 1/2) | New median ms (runs 1/2) | Paired median throughput |
|---:|---|---:|---:|---:|
| 128 | Duplicate submission | .173/.175 | .137/.137 | 1.262x/1.280x |
| 768 | Duplicate submission | .548/.543 | .149/.149 | 3.672x/3.638x |
| 128 | No-match claim | 1.723/1.723 | 1.732/1.728 | .996x/.992x |
| 768 | No-match claim | 12.420/12.277 | 12.434/12.260 | .999x/1.002x |

All 48 paired duplicate rounds improved; no-match claim costs essentially
unchanged in this test. No claim about networked throughput, GPU execution,
model tokens/sec, new submission costs, high contention, or universally
constant-time probing. Re-run:
`python3 docs/benchmarks/run-hive-digest-index.py --zig /path/to/zig`.

## Verification scope

The real Zig tests exercise all 4,096 sequences of four initial buckets
in an eight-slot table, with full lookup, absent-key refusal, FIFO leasing,
submission and duplicate behavior, and byte-for-byte checkpoint restoration.
A rehashed malformed checkpoint carrying duplicate work is rejected. The
scratch runtime mutants for prefix-only identity, omitted rebuild, and omitted
collision probing are rejected. Re-run:
`ZIG=/path/to/zig python3 tests/verification/hive-digest-index/check.py`.
The existing signed receipt and independent quorum verification checks apply
to the changed lookups. This is bounded exhaustive real-code testing, not an
unbounded proof, distributed fault tolerance, or production qualification.

Both complete standalone Debug and ReleaseSafe runs: 61/61 build steps, 53 executed tests each; unchanged exact targets cached. All 12 protocol tests and 3 planted digest-index mutants, signed-result (3 tests + 2 mutants), quorum (3 tests + 2 mutants) pass.
