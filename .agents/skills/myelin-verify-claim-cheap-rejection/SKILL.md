---
name: myelin-verify-claim-cheap-rejection
description: Verify the read-only claim and receipt-floor cheap rejection preserves policy, identity, lease fencing, and error precedence.
---
Coverage: src/core/hive_work_protocol.zig (LocalPermit.ready/matches/allows, Book.planClaim, requireReceiptFloor). Sync is this change. Since work validation is pure and its failure is skipped, identity rejection can precede work validation. The clock/TTL errors must precede global eligibility rejection; receipt budget error must precede receipt-floor early return.

Run at repository root with Zig 0.17.0: `ZIG=zig python3 tests/verification/hive-claim-cheap-rejection/check.py`. Real policy/expiry/identity cases and three deliberate runtime variants must reject. Re-run existing digest-index, signed-result, quorum and whole standalone tests. The scope is single-coordinator local state, not remote authorization or general distributed correctness.
