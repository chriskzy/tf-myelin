# Local authenticated pull boundary (no transport activated)

This implements a bounded local challenge/response admission component for the
existing durable single-writer queue. It is not network federation or a public
registry. A request is exactly 3,478 bytes (169-byte canonical versioned fields
plus 3,309-byte ML-DSA-65 signature). It binds coordinator, challenge, approved
worker, local environment/model digest and bounded lease TTL. No path, URL,
private prompt, model bytes or executable payload can be encoded.

- The coordinator uses `randomSecure` (no entropy fallback) for a fresh per-boot
  secret; HMAC-SHA256 domain + peer + coordinator + monotonically checked
  sequence forms single-use challenges. At most one live challenge per approved
  worker and at most 1,024 slots. Expired, consumed, cross-boot and wrong
  coordinator responses fail closed. Deterministic constructors are test-only.
- Re-check exact current worker allowlist and key ID, signature, byte budget,
  request/permit identities, lease bounds and locally supplied consent/resource
  policy. The coordinator-observed time cannot rewind on a refused request.
- Consume the challenge before calling existing durable `Local.claim`. No work
  and disk failure also consume it; retry requires fresh authorization. The
  queue commits before returning a lease, not before local admission. No result
  correctness or installation follows from authentication.
- This is single-owner/single-process and transport-free. The future pull
  endpoint must authenticate challenge issuance, use pinned authenticated
  transport/channel binding, rate-limit known peers, supply truly observed
  local permit (remote claimed flags are not observations), and handle crash
  fencing via existing durable lease restore. No unauthenticated challenge
  endpoint, SSL bypass, background worker, shared registry or external machine
  has been activated. This does not solve malicious authorized workers,
  collusion, real distributed resource accounting or multi-coordinator storage.

Verification: `zig test src/core/hive_pull_auth_test.zig` and ReleaseSafe.
Tests exercise fixed wire size, all payload-byte mutants and truncations, sampled
signature mutants, worker/key mismatch and revoked allowlist, duplicate pins,
wrong coordinator/permit, policy/budget/TTL refusal, expiry/replay/boot rotation,
queue no-work, secure initialization and durable write failure with unchanged
checkpoint. Tests use synthetic keys and temporary files only. No inference
throughput, network latency, or public participant claim.

Three deliberately weakened actual implementations were separately compiled
and rejected by the same signed-pull regression: omitted challenge consumption
(replay claimed a second lease), omitted local-identity permit match (wrong model
request returned a normal poll), and omitted challenge expiry (expired request
was accepted). Debug and ReleaseSafe each passed all four focused cases. This
checks the bounded local admission path, not production remote authentication.
