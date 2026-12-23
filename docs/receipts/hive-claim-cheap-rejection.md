# Cheap local permit mismatch rejection

Before scanning, evaluate the global local-permit flags once, strictly after
the original clock/TTL/overflow checks. For each eligible record compare
the exact full model and environment digests before expensive pure work
validation. Validation failures were already skipped; no error precedence,
queue selection, lease transition, signed receipt gating, or wire format has
changed. Receipt-floor validation uses the same ordering but retains the
minimum transfer-budget check before global eligibility. No new index or
allocation. Matching work is still validated against current policy.

Pinned Zig 0.17.0, Apple arm64, ReleaseSafe, exact #15 base
64b89bbc55546d732b5402f2ac6b5cc0ad5ecc04. Existing actual local log
same-tick benchmark, two runs, 12 alternating old/new pairs per stratum,
4096 calls per arm. Setup untimed, identical checkpoint bytes, event head,
monotonic clock and unchanged journal length across all 96 paired rounds.

| Preloaded | Operation | Old median ms (runs 1/2) | New median ms (runs 1/2) | Median paired throughput |
|---|---|---:|---:|---:|
| 128 | No matching model | 1.775/1.758 | .594/.587 | 2.991x/2.996x |
| 768 | No matching model | 12.591/12.466 | 7.209/7.122 | 1.748x/1.776x |
| 128 | Duplicate submission control | .140/.139 | .141/.141 | .995x/.987x |
| 768 | Duplicate submission control | .151/.152 | .152/.154 | .999x/.986x |

All 48 no-match paired rounds improved; duplicate control within roughly
1.5% (not a claim of a gain). Matching-case costs not characterized by this
test. No network inference throughput, tokens/s, or installation claim.
Reproduce with `python3 docs/benchmarks/run-hive-claim-cheap-rejection.py --zig /path/to/zig`.

Verification: 61/61 build steps and 54 executed tests each Debug/ReleaseSafe
(unchanged exact targets cached); 13 protocol tests, exact cheap-reject
policy order/expiry/overflow/permit/receipt tests, three actual runtime
mutants rejected (identity bypass, work-budget bypass, early denial before
overflow). Existing digest-index (4,096 bucket sequences and 3 mutants),
signed-result and independent quorum tests and their 4 mutants passed.
Bounded real-code checks, not an unbounded proof or remote security audit.
`ZIG=/path/to/zig python3 tests/verification/hive-claim-cheap-rejection/check.py`.
