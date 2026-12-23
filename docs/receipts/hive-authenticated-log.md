# Authenticated local Hive event-log admission (prototype)

The signed pull verifier can now issue leases through the synced event log
without rewriting the whole queue. The same single-use challenge is consumed
before any claim, even on storage refusal or pending rotation. Existing
snapshot API behavior is unchanged. The new route conservatively refuses a
compatible legacy task that cannot carry a v2 authenticated result, so it
never allocates work whose result is unreturnable under the signed budget.

## Queue-bound signed result
The old signed result envelope specifies task, peer, epoch, expiry, artifact
and evidence but does not bind a logical coordinator. Two independent
queues can issue genuinely identical lease tuples. This prototype requires a
new domain-separated ML-DSA-65 signature covering a unique logical queue
identity plus the existing canonical receipt (3,486 bytes, 32 more than v1).
The trusted coordinator manifest must bind queue identity, challenge issuer,
current segment and retained receipt prefix, and must use a distinct
identity on queue recreation. The adapter does not accept v1 as fallback.
Relabeling a signed envelope, reusing a cross-queue receipt, wrong worker,
ambiguous key pin, revoked pin, undersized budget or stale lease refuses.

Result admission preflights the actual queue before touching local storage;
a pending/corrupt log cannot acknowledge or retain a new result. A canonical
retained signature is written first, then the event log is synced before
recorded_unverified acknowledgement. Interrupted receipt-first writes
require the same result to retry; conflicting evidence and missing retained
duplicate receipt refuse. Retention is namespaced by queue identity and stable
across segment rotations. No model, executable, private data or raw prompt
is accepted. This is not a correctness or promotion decision: existing
quorum must still independently validate result evidence. It does not yet
consume v2 directly, so this prototype cannot promote/install a result.
No transport, challenge endpoint, worker enrollment, manifest transaction,
multiwriter support or power-loss guarantee is activated.

## Local correctness
Debug and ReleaseSafe three focused tests passed, including two independent
identical lease tuples and cross-queue replay, attempted queue relabeling,
wrong or revoked/ambiguous signer, legacy refusal, mixed-version receipt
budget refusal, pending rotation before receipt write, same result retry
after interrupted receipt write, and stable retained receipt across rotation.
Five planted changes (queue validation, signature verification, pending
state, required retained duplicate, receipt-budget floor) caused actual
test failures. All 59 standalone build steps succeeded; 36 tests ran on the
final changed modules and exact unchanged tests were cached.

## Matched local server-side cost
`zig test src/core/hive_authenticated_log_bench.zig -O ReleaseSafe`
on Apple Silicon. Six paired, alternating orders per catalogue, four
claim+submit pairs each. Both arms verify the signed pull and signed result,
retain the signed receipt and sync the queue before acknowledging. Same
work and lease/result outputs; snapshots byte-identical at the end of all
18 pairs. Legacy snapshot uses v1 receipt; new log v2 includes queue ID and
receipt floor checks. Worker signing, setup and initial catalogue excluded.

| Jobs | Snapshot median ms | Event log median ms | Median paired speedup |
|---|---:|---:|---:|
| 16 | 2.9544 | 1.8099 | 1.63x |
| 256 | 3.3843 | 1.8965 | 1.84x |
| 1024 | 4.9934 | 2.1667 | 2.31x |

Raw paired results in hive-authenticated-log.csv. All pairs were faster,
with the largest catalogue ranging 1.70–2.40x. This is local server admission
and durability, not network or tokens/s, and tests ran alongside development
work. It is not a direct measurement of full independent proof/quorum
overhead or of actual public distributed participation.
