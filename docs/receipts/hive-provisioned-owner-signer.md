# Provisioned owner signer, opt-in trusted local path

This is an optimization of the signed counted ACK, not a protocol version,
transport endpoint, remote key enrollment or model/inference acceleration.
The original per-call signed route retains its canonical signer preflight.

A serialized owner may provision once per handle using a trusted local key
pair and independently specified owner ID. Provisioning canonicalizes the
encoded public/secret key, validates a reconstructed pair with the existing
full sign/verify preflight and saves only the canonical key encodings in
memory. It separately pins a domain-separated SHA-256 of queue, owner ID and
the entire encoded key transcript. It refuses replacement on a live handle.
Every provisioned claim checks mandatory producer credit, response budget,
the expected owner and queue, the separate full key-integrity pin, canonical
public fingerprint and decodes the exact known key encodings before any nonce
consumption or log append. No arbitrary per-call key struct is accepted by
this route. Both routes share the exact same claim/manifest/signing path
and wire, including post-commit unknown; never silently downgrade or retry a
consumed nonce. Reconcile trusted owner evidence or await expiry/fencing.

This catches corruption or substitution against independently retained
trusted in-memory state. It cannot protect against arbitrary code which
changes all trusted process memory or the expected caller-supplied owner ID.
There is no persistent key, secret digest or credential logging and no new
secret management service. Stored encodings and pin are zeroed at owner
close and temporary key objects at operation boundaries where held by this
code; no guarantee of secure erasure of all language/compiler stack copies.
Every reopened owner must explicitly provision a new key and reinstall credit.
Direct APIs remain trusted local adapters, not alternative transport routes.

The opt-in host test checks each byte of both encodings by mutation, actual
owner wrong/corrupt/missing pin and key swap before claim, exact no-side-effect
and original nonce/FIFO success, replay/restart and injected postcommit
signer failure. Run:
`zig test src/core/hive_owner_ack_test.zig -lc -O Debug` and ReleaseSafe.
Benchmark is explicit opt-in:
`zig test src/core/hive_owner_signer_bench.zig -lc -O ReleaseSafe`.
Candidate and baseline use the same deterministic key, signed request,
separate identical durable fixture/log, exact ACK bytes and verifier.
Counterbalanced 16 paired rounds at 0/1/8 grants plus same-tick empty,
isolated eight-sign samples per pair; provision setup separately observed.
## Host benchmark result, scoped to synthetic fixture

Actual one-core Linux x86_64 AMD EPYC 9V74, Zig 0.17.0 ReleaseSafe,
16 paired round roots per condition. First wall-only run and repeat with
same-thread CPU timing instrumented only in benchmark; output envelopes,
decoded receipts, manifest stamps and log file lengths match in every
pair (96 claim and 384 isolated signer pairs per run). Worker verifier
checks owner signature, exact requests and grant fields outside timing.
The original signer performs per-call full canonical preflight; the new
route includes full encoded key hash and canonical decoding in timing.

Repeat isolated signer paired median CPU ratios new/original by initial
grant count 0/1/8: 0.757, 0.629, 0.685 (24.3%, 37.1%, 31.5% lower CPU).
Descriptive 95% bootstrap intervals resampling the 16 paired round roots
per cell: [0.599,0.942], [0.536,0.709], [0.581,0.782].
Independent first-run isolated wall ratios 0.645, 0.573, 0.720.
Repeat durable first-claim wall ratios 0.946, 0.746, 0.993; first/last
intervals include parity. Same-tick no-work wall ratios 0.759, 0.883,
0.756, with borderline intervals. I/O/scheduler variance is material:
no blanket durable latency improvement claim. Repeat first-claim
thread CPU ratios 0.725/0.577/0.831, last interval includes parity.
Provision setup CPU medians 1.237/1.384/1.342 ms; including one setup,
isolated signer median normalized cost remains slower for 1–2 calls,
but below baseline by 4 calls at all tested sizes. At 4 calls ratios
0.937/0.872/0.845; at 16 calls 0.812/0.697/0.717. This is descriptive
lifetime amortization in this fixture, not a service workload forecast.
No transport/inference/throughput, Apple, production or network claim.
See archived raw per-round outputs and analysis script for full paired
ranges, bootstrap intervals and setup-amortization sensitivity.
