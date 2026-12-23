# Bounded local batch admission (prototype)

One owner often creates many public/synthetic kernel-search work descriptors
at once. The previous owner committed and read back the log and manifest
for every descriptor. Batch admission validates all descriptors and builds
the same canonical chain in scratch state, then writes a contiguous bounded
frame sequence and synchronizes the log once. It publishes the exact final
manifest once before returning the complete set of descriptor digests.

The input is at most 64 descriptors for this local API, not a network/fleet
or model limit. The queue capacity, work identity, local policy, record
sequence and receipt budgets still apply. Duplicates return the same digest
without adding a record. Invalid suffix, full queue and oversized calls
return before writing any new frame. Empty/no-new calls leave the exact
manifest unchanged. A complete but unacknowledged log-ahead batch is refused
on restart against the previous trusted head; a write/sync/publish failure
poisons the handle rather than acknowledging a partial batch. Existing
records are not deleted. This preserves the single trusted private-owner
scope; no multiwriter, remote transport, directory-fsync or power-loss
recovery claim. No weights, prompts, training or model upload.

## Matched local measurements

Apple Silicon, Zig ReleaseSafe. Both arms start with the same 128 preloaded
jobs, create exactly the same new unique descriptors and canonical log
frames, sync before acknowledgement, publish and read back the manifest,
and return identical keys and canonical state. The previous arm uses one
owner.add per item; the candidate uses one owner.addBatch. Setup excluded;
eight alternating pairs per size, repeated independently. The two arms
have equal local correctness/acknowledgement semantics for successful whole
batches; individually acknowledged prefix progress is intentionally not
exposed by a batch. A failed batch may leave a refused log-ahead condition.

| Jobs per call | Serial median ms run1 / run2 | Batch median ms run1 / run2 | Median paired throughput ratio run1 / run2 |
|---:|---:|---:|---:|
| 1 | 0.2466 / 0.2325 | 0.2555 / 0.2385 | 0.962× / 0.989× |
| 8 | 1.7899 / 1.8047 | 0.4021 / 0.4109 | 4.461× / 4.496× |
| 32 | 7.6551 / 7.2407 | 0.9245 / 0.9296 | 8.050× / 7.665× |
| 64 | 14.5915 / 14.3033 | 1.6175 / 1.5889 | 8.983× / 9.086× |

Every pair at 8, 32, 64 improved (48/48); one-item latency is effectively
parity/slightly slower, so leave single-add unchanged. Exact comparisons
passed in all 64 timed pairs. These are local catalogue admission results,
not distributed inference, worker training or tok/s. Raw pairs in
`hive-batch-admission.csv`; replay with
`zig test src/core/hive_batch_admission_bench.zig -O ReleaseSafe`.

Focused Debug/ReleaseSafe coverage includes duplicate keys and matching
serial log bytes, invalid private suffix, queue-full and oversized refusal,
empty tail zeroed, prior manifest/records retained, exact restart fence and
complete log-ahead refusal. Existing previous owner signed work, rotation,
manifest mutation and post-write poison tests all retained. No public
activation.

Three planted source mutants were compiled and executed, not just text
checked: skipping the manifest commit failed exact sequence (expected 3,
found 0), publishing each prefix before complete validation failed the
unchanged state assertion (expected 3, found 4), and adding a duplicate
frame failed exact sequence (expected 3, found 4). Restored source passes
Debug/ReleaseSafe 9/9 and standalone build 61/61 steps, 28/28 changed tests
(other exact cached tests reused). No transport or new trust semantics.
