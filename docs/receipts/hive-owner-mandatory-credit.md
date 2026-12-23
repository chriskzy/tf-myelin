# Mandatory signed owner admission configuration

The signed counted-claim owner previously allowed its v1 pull route to
fall back to the uncapped direct-local log helper whenever trusted producer
credit was null, including when an owner was reopened. Both wire versions
now refuse `ClaimCreditNotConfigured` before authenticating/consuming a
challenge or appending a claim frame if startup configuration is missing.

Migration and scope:

- On every `Owner.create` and `Owner.open`, a trusted local startup caller
  must explicitly install concrete positive `max_live` and
  `max_receipt_bytes` limits with `configureProducerCredit` before admitting
  either signed pull version. No configuration value is accepted from the
  worker envelope. Invalid configuration does not enable the owner; one
  valid configuration cannot be changed on that live owner handle.
- Configuration is **not durable**. The existing 282-byte manifest, log
  frames, queue identity and recovery/rotation format remain unchanged.
  Reopen still requires the independently trusted exact head and performs
  the already-required synced restart fence; missing startup configuration
  afterward is a closed admission gate, not an implicit unlimited policy.
  A trusted operator must supply the intended configuration on each start.
- Existing low-level `LocalLog.claim` and `Challenges.claimLog` remain
  trusted local APIs for legacy/internal operations and authorized tests,
  fixture creation, and replay. They are not network claim endpoints.
  The owner-facing `claimLogWithCredit` primitive takes a concrete,
  non-optional credit parameter and has no uncapped branch. The two owner
  entrypoints call the same mandatory configuration guard.
- Current server routes do not expose signed work-claim endpoints. Any
  future transport must dispatch authenticated producer claims exclusively
  through `Owner.claim` /`Owner.claimBatch` and reply only after their
  manifest acknowledgement. It must not accept a caller-selected log
  handle or invoke the legacy primitives. Zig structs and trusted local
  code are not a security sandbox: this change does not make the underlying
  log inaccessible to arbitrary in-process code, nor implement an
  authenticated/signed response or rate-limited transport.
- Logical producer credit counts actual unexpired claims for that peer
  across both wire versions and all models/environments. A lower configured
  cap than existing acknowledged live grants refuses additional work
  until expiry or valid submission; it does not silently cancel or skip
  any existing lease. Atomic all-or-nothing batch semantics remain.
- No physical device resource reservation, validator credit, fleet
  enrollment, installation, GPU/model execution, or throughput claim.

Regression coverage is in `src/core/hive_local_manifest_test.zig` and the
internal tests of `src/core/hive_local_manifest.zig`. The matched local
manifest benchmark explicitly configures one live grant during setup;
historical benchmark receipts are not represented as measurements of
this new policy.

Reproduction with the pinned official Zig 0.17.0 toolchain:

```
zig test src/core/hive_local_manifest_test.zig -lc -O Debug
zig test src/core/hive_local_manifest_test.zig -lc -O ReleaseSafe
zig test src/core/hive_pull_auth_test.zig -lc -O Debug
zig test src/core/hive_pull_auth_test.zig -lc -O ReleaseSafe
zig build test -j1
```
