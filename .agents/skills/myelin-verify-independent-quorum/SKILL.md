---
name: myelin-verify-independent-quorum
description: Verify independent-result qualification, local pinned fault-domain policy, and quarantine on conflicting evidence.
---
Scope: `src/core/hive_result_quorum.zig` (`Evidence.decode`, `planFromLocal`, `evaluate`), `src/core/hive_work_protocol.zig` (`lookupRecorded`), and the signed-result/durable adapter supplying retained producer evidence. Locally approved keys, oracle and artifact digests and fault-domain assignments are trusted inputs. No remote enrollment, malicious filesystem-owner defense, or physical independence proof.

Run `ZIG=zig sh tests/verification/hive-quorum/check.sh` with Zig 0.17.0. Actual implementation tests enumerate all 32 subsets and reverse orders of five signed receipts, all 205 payload-byte mutations and all 3,514 truncated lengths, production-bound plan construction, pinned identity/independence and duplicate/mismatch behavior. Two intentionally broken variants must fail the named real test assertions. No claim of unbounded proof or production quorum correctness. Keep a candidate `qualified_for_review` only, never installed or published.
