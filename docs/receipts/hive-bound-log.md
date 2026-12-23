# Durable logical queue identity for local authenticated Hive logs

The previous adapter required the trusted caller to bind queue identity to
the event log. A misrouted but correctly signed request could otherwise be
handed the wrong local handle by a coordinator programming error.

A new explicit bound log format stores an exact queue header and starts the
event chain from domain-separated queue-specific genesis. The first record
and all following record chains therefore bind to that queue. A rotated
file retains the header and its externally trusted anchor digest now
commits the queue ID as well as the exact anchor bytes. Reopening a bound
initial or rotated file requires the trusted exact final event head (not
optional), plus minimum sequence/tick and, for a segment, expected
queue-bound anchor. A header relabel alone cannot make another queue's
chain or anchor valid. Before signed pull, result admission or quorum
planning, the adapter requires the expected ID and reads the actual
durable header. Appending to a live bound log with a corrupted header
poisons the handle without acknowledgement. Legacy unbound local files
remain usable by the old local-only storage APIs but are refused by the
v2 signed workflows; no implicit migration or compatibility fallback.

Scope: a trusted single owner must actually persist the independent
manifest/head/high-water outside untrusted file input. The existing
prepare-then-activate rotation handshake still requires that owner
transaction before acknowledgements resume. A root-level malicious writer
with control of both the entire log and trusted manifest cannot be caught
by a plain hash. No new power-loss guarantee, queue/manifest key generation,
network, peer enrollment, data/model upload, install or promotion. Old
segments remain untouched. The existing explicit restart fence remains
mandatory and unverified results stay unverified.

## Correctness
Debug and ReleaseSafe exact source tests cover queue-specific genesis,
header relabel, externally expected wrong head, rotated anchor relabel,
changed live header poison, wrong coordinator on pull/result/quorum even
with genuinely identical lease tuples and valid signatures for the other
queue, legacy unbound refusal, rotation/recovery and all prior log/receipt
regressions. Seven actual planted source mutants (genesis, bound anchor,
expected ID, header validation, missing pull/result/quorum gate) failed
tests. Standalone final 59/59 build steps, 24/24 newly exercised tests;
unchanged exact cache results reused.

## Scoped local cost
`zig test src/core/hive_authenticated_log_bench.zig -O ReleaseSafe`
on Apple Silicon. Same previous signed server-side paired design, both
verify pull/result, retain signed receipt and sync queue before returning;
v2 also checks durable identity and validator budget. Six alternating
pairs per catalogue, four claim+submit pairs per run. All18 final canonical
queue states match; signing, setup, full validator evaluation, networking
and training excluded. Legacy v1 snapshot control has weaker identity
semantics, so this is a matched operation cost comparison, not an equal
security claim.

| Jobs | Snapshot median ms | Bound log median ms | Median paired speedup |
|---|---:|---:|---:|
| 16 | 2.4682 | 1.6210 | 1.53x |
| 256 | 2.8860 | 1.6401 | 1.75x |
| 1024 | 4.1928 | 1.8195 | 2.30x |

Largest range2.16–2.34x, all pairs faster. Raw hive-bound-log.csv.
No direct inference, network or real distributed training speed claim;
other development activity on machine.
