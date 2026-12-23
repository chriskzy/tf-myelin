---
name: myelin-verify-digest-index
description: Verify the derived work digest index preserves full identity, order, durable replay and duplicate behavior.
---
Coverage: src/core/hive_work_protocol.zig (Book.locate, appendRecord, planAdd, lookupWork, lookupRecorded, planSubmit, restoreImpl). Confirmed against the implementation containing this skill. The index is non-wire derived state; admitted work stays append-only and the coordinator is single-writer.

Run in the repository with Zig 0.17.0: `ZIG=zig python3 tests/verification/hive-digest-index/check.py`. The real Zig tests enumerate all 4,096 sequences of four initial buckets in an eight-slot table, full-digest lookups, absent keys, ordered lease/duplicate submissions, checkpoint roundtrip, malicious rehashed duplicate entries and explicit wrapping. Three runtime mutants must fail (wrong identity, no rebuild, no collision probe). This is exhaustive for the stated bucket sequences, not an unbounded implementation proof or adversarial performance guarantee. Re-run the signed-result and independent-quorum verification skills as well when these lookup functions change.
