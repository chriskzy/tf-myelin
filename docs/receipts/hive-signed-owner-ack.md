# Signed local owner counted-claim acknowledgement

This follow-up to mandatory owner credit adds a **transport-free v2 counted
pull success receipt**, not a network endpoint or an assurance that a remote
party actually synced storage. The trusted serialized owner alone should
call the signed route and confirms its actual exact local manifest before
signing. The requester verifies an owner signature and exact commitment;
arbitrary in-process code holding the signing key is outside this trust
boundary. Previous local v1 and unsigned BatchAck APIs remain unchanged;
they are not alternate owner transport endpoints.

## Wire and binding

One exact-size response, distinct ML-DSA-65 domain
`myelin.hive.owner-counted-ack.v1\0`, using the existing canonical crypto
adapter. Signature 3,309 bytes, payload 700 bytes, total **4,009 bytes**;
the existing default policy remains 4,096 bytes. A smaller configured
transfer budget refuses before worker nonce/auth/claim, no silent fallback.
No file paths, keys, model weights, prompts, executable code, training data
or results are transmitted.

Payload byte ranges (half-open, little-endian integers):

| Bytes | Meaning |
| --- | --- |
| 0–1 | response version 1 |
| 1–171 | exact canonical signed v2 request payload (queue, nonce, peer, env/model, ttl, count) |
| 171–203 | locally pinned signing key ID |
| 203–235 | SHA-256 of actual authenticated signed request envelope under distinct request domain |
| 235–243 | acknowledged manifest sequence |
| 243–251 | acknowledged manifest tick |
| 251–283 | acknowledged log head |
| 283–315 | acknowledged manifest's existing domain-separated self-digest |
| 315–316 | actual grant count, within requested count (0–8) |
| 316–700 | eight 48B slots: task digest, epoch u64, expiry u64; peer implied by exact request; unused slots all zero |

Receipt decode checks exact length/version, request schema, nonzero
identities, count, nonzero epochs, exact checked expiry = acknowledged
tick + signed ttl, no duplicate tasks, and all inactive bytes zero.
Signature authenticates every field. The acknowledged manifest remains the
existing 282-byte format; paths and other private manifest details are not
sent, only its digest. This is an owner attestation to that commitment, not
a proof to a worker that a remote file was fsync'd independently. Only
opaque task IDs are acknowledged: a future worker still has to independently
resolve and validate their exact authorized declarative descriptors before
performing any work. No descriptor execution is enabled by this receipt.

## Owner and worker admission

Only `Owner.claimBatchSigned` performs this integrated signed local ACK.
It requires the same positive configured producer credit as both existing
owner claim routes, preflights fixed response budget and pinned owner
public/secret key consistency before consuming the worker's challenge.
The signer is re-derived and must sign/verify a distinct fixed preflight
message against its canonical public-key bytes: a matching fingerprint
alone does not establish consistency of every ML-DSA-65 secret component.
This costs one extra sign/verify per claim because this API receives a
key pair by value; a future immutable provisioned signer may amortize the
check, but no performance claim or cached private-key lifecycle is added.
It uses the same configured local claim, synced frame batch and manifest
publication/readback as `claimBatch`. It rechecks the exact manifest,
including no-work/same-head success, before signing. The trusted owner
selects the signing identity/key, never a peer-supplied handle. It does not
persist owner key or policy.

If claiming fails before durable acknowledgement, existing poison/recovery
rules apply; there is no signed success reply. If local acknowledgement
succeeds but exact final readback or signing then fails, return
`PostCommitReplyUnknown`: a logical grant may be durably assigned. Never
rollback, trim the log, reissue under the consumed nonce, fabricate a
negative receipt, or automatically retry a committed request. A dropped
success reply is the same ambiguity for the worker. The existing exact
log/manifest and lease credit remain authoritative; reconcile via trusted
owner evidence, or wait until expiry/restart fencing and make an explicit
fresh-challenge request. No physical ACK-held credit or retransmission
protocol is implemented.

Worker reference `Verifier(capacity)` is process-local, serialized and
bounded (1–1,024 seen ticket slots, one outstanding live reply per verifier).
The caller supplies a pinned owner public key/ID, queue, worker ID, policy
and optionally independently trusted previous manifest stamp, exact locally
sent signed request bytes plus its legitimate issued challenge, and
monotonic *coordinator-domain* decision ticks. No claim that ordinary remote
wall clocks already have a trusted mapping; this and challenge/transport
authentication are required before deployment. Each begun live nonce takes
one slot until expiry; no eviction of a live nonce to fit another request.
Reject wrong/untrusted owner, request digest/scope/nonce, malformed/unsigned
reply, stale or future stamp, expired challenge/lease, rewind, replay and
capacity exhaustion without changing pending ticket, high-water or seen
ticket on a rejected reply (trusted monotonic current time may advance).
Consume the pending ticket and advance exact high-water only after a valid
pinned signature and all checks. At equal manifest sequence demand exact
prior tick/head/manifest digest and no additional grants; a same-sequence
rotation is conservatively unavailable until acknowledged sequence advances.
A valid signed owner may legitimately skip intermediate sequences owing to
other work, so require monotonic high-water, not consecutive seq.
Client replay state is **not durable**: on lost state a trusted caller must
not resurrect consumed tickets; establish fresh authorized challenge and
independently retain high-water if rollback resistance is required.

No network endpoints, signing-key enrollment, durable response store,
authenticated error response, time synchronization, physical reservation,
validator credit, result installation, fleet participation, telemetry or
throughput claim. Existing mandatory owner startup configuration and explicit
legacy local-only helpers remain. Secure transport must dispatch only through
the signed owner boundary, not raw local storage or sign helper.

## Reproduction
Official Zig 0.17.0:
```
zig test src/core/hive_owner_ack_test.zig -lc -O Debug
zig test src/core/hive_owner_ack_test.zig -lc -O ReleaseSafe
zig test src/core/hive_local_manifest_test.zig -lc -O Debug
zig test src/core/hive_local_manifest_test.zig -lc -O ReleaseSafe
zig build test -j1
```
No benchmark timings; all tests use synthetic fixture keys and task descriptors.
