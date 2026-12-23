# Bind quorum validation to the exact producer receipt

The first local quorum gate verified the retained producer receipt when creating
its plan, but each validator signed only task/artifact/expected-result context.
A new lease for the same task, even with the same artifact, could therefore
reuse an old independent vote. Bind the canonical producer receipt digest,
including the fenced epoch, owner, expiry and result/evidence digest, into the
validator payload. Version 2 rejects older envelopes; this prototype has no
deployed transport or migration dependency. The 237-byte payload and one
ML-DSA-65 signature total 3,546 bytes, under the default 4,096-byte budget.

A deterministic transcript commits to the exact plan, producer receipt,
locally pinned producer fault domain, trial and transfer bound, and sorted
unique authenticated evidence leaves (payload plus locally pinned validation
fault domain). It intentionally ignores signature randomness and duplicate
delivery, but includes conflicting authorized statements. It is invariant to
input ordering and duplicates, not to changing an authenticated statement,
fault domain or receipt. The commitment is an evidence identifier, not a proof
of independent honesty or authorization to install. Retain and verify the
original signed envelopes and trusted plan to reproduce the verdict.

The current contract compares only the same approved environment profile;
cross-hardware training reduction, registry transport, and installation are
not part of this change.
