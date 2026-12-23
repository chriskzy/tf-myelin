# Local durable Hive manifest owner (prototype)

The bound log now has an explicit local owner adapter which publishes a
canonical 282-byte manifest containing logical queue, active segment name,
optional queue-bound anchor, exact global sequence/tick and event head.
It uses the existing private file sync and same-directory atomic replacement
primitive, then reads the exact new manifest back before acknowledging.

- Creating refuses an existing manifest and colliding manifest/segment names.
- Prior manifest bytes and live exact head must match before mutation.
- Signed pull/result/add returns only after both event and manifest commit;
  the result remains recorded_unverified. Independent quorum remains required.
- Rotation first syncs the new segment, then atomically publishes its manifest,
  then activates the pending segment. Old files are not removed.
- Reopening requires an externally trusted exact head, minimum sequence/tick,
  and pinned queue. It syncs the existing restart fence, then saves the new
  manifest before exposing the owner.
- A complete log-ahead record without an acknowledgement, changed manifest,
  lost previous manifest or publication failure refuses/poisons the owner;
  no silent tail repair, trim, replay, or adoption of an orphan segment.
- A process crash before manifest rotation publication can reopen old segment;
  after publication and before in-process activation it can reopen exact new
  segment, subject to matching trusted head. Both old files remain.

Scope: private single owner, trusted independently recorded head. A plain
digest is not authentication against a malicious party able to rewrite both
manifest and trusted checkpoint. File sync and atomic replacement are used;
directory fsync and power-loss/multiwriter recovery are not established.
Ambiguous crash-ahead records require explicit recovery, not automatic
rollback/ack. No transport, public participation, install, model upload or
training activated. The wrapper is the acknowledgement boundary; a caller
must not bypass it by calling the underlying log directly.

Verification: Debug/ReleaseSafe focused seven tests including exact
canonical bytes/all-byte mutation/rehashed padding, signed pull/result plus
independent plan, actual rotation and restart, complete unacknowledged
log-ahead refusal, changed manifest before operation, post-log commit
failure poison, and both rotation crash boundaries. Five actual planted
source changes (acknowledge without manifest, external head check, rotation
publication, pre-operation validation, file-name collision) failed tests.
Standalone final 61/61 steps, seven newly run tests, unchanged exact
cached tests reused.

## Matched local operation cost

`zig test src/core/hive_manifest_bench.zig -O ReleaseSafe` on Apple Silicon.
Same signed work/leases/results, legacy v1 snapshot vs v2 event log + bound
manifest. Both verify signatures, retain signed result and sync before
acknowledgement. New owner also reads and fsyncs the canonical manifest.
Six alternating pairs at each catalogue size, four claim+submit pairs per
run, all18 end-state snapshots byte-identical. Worker signing/setup and
full quorum not measured. Legacy snapshot uses weaker queue identity
semantics, so this is the cost of matched operations, not equal security.

| Jobs | Legacy snapshot median ms | Manifest-owner median ms | Median paired throughput ratio |
|---|---:|---:|---:|
| 16 | 2.5651 | 3.2430 | 0.792x |
| 256 | 2.9144 | 3.2061 | 0.912x |
| 1024 | 6.1551 | 3.4980 | 1.761x |

The extra checkpoint costs time on small catalogues. At1024, all six pairs
were 1.51–2.62x faster than legacy snapshot. This is local acknowledgement
cost, not network, model inference, training, or fleet throughput. Raw
hive-manifest-owner.csv. Prior bound-log result without manifest is separate
and not directly combined with this experiment.
