const std = @import("std");
const t = std.testing;
const w = @import("hive_work_protocol.zig");
const q = @import("hive_result_quorum.zig");
const c = @import("hive_crypto.zig");
const policy: w.Policy = .{ .enabled = true };
const work: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = 4096 };
fn validator(k: c.MLDSA65.KeyPair, domain: u8) q.Validator {
    return .{ .worker = .{ .id = c.keyIdFromPublicKey(k.public_key), .public_key = c.publicKeyB64(k.public_key) }, .fault_domain = @splat(domain), .env = work.env };
}
fn evidence(v: q.Validator) q.Evidence {
    return .{ .task = work.digest(), .artifact = @splat(5), .validator = v.worker.id, .observed_output = @splat(6), .oracle = work.oracle, .env = work.env, .trials = 10, .elapsed_ns = 1000, .producer_receipt = @splat(9) };
}
test "distinct approved domains, same-domain and repeat do not count, any mismatch quarantines" {
    const k0 = try c.generateDeterministic(@splat(1));
    const k1 = try c.generateDeterministic(@splat(2));
    const k2 = try c.generateDeterministic(@splat(3));
    const k3 = try c.generateDeterministic(@splat(4));
    const k4 = try c.generateDeterministic(@splat(5));
    const vs = [_]q.Validator{ validator(k0, 1), validator(k1, 2), validator(k2, 2), validator(k3, 3), validator(k4, 1) };
    const plan: q.Plan = .{ .work = work, .artifact = @splat(5), .expected_output = @splat(6), .producer_id = vs[0].worker.id, .producer_receipt = @splat(9) };
    const a = try q.encodeSigned(evidence(vs[1]), k1);
    const b = try q.encodeSigned(evidence(vs[2]), k2);
    const good = try q.encodeSigned(evidence(vs[3]), k3);
    const related = try q.encodeSigned(evidence(vs[4]), k4);
    try t.expectEqual(q.Verdict.waiting, (try q.evaluate(plan, policy, &vs, &.{ &a, &a, &b })).verdict);
    try t.expectEqual(@as(usize, 1), (try q.evaluate(plan, policy, &vs, &.{ &a, &a, &b })).distinct_domains);
    try t.expectEqual(q.Verdict.qualified_for_review, (try q.evaluate(plan, policy, &vs, &.{ &a, &good })).verdict);
    try t.expectError(error.NotIndependent, q.evaluate(plan, policy, &vs, &.{ &a, &related }));
    var changed = evidence(vs[3]);
    changed.observed_output = @splat(8);
    const bad = try q.encodeSigned(changed, k3);
    try t.expectEqual(q.Verdict.quarantined, (try q.evaluate(plan, policy, &vs, &.{ &good, &a, &bad })).verdict);
    try t.expectEqual(q.Verdict.quarantined, (try q.evaluate(plan, policy, &vs, &.{ &bad, &good, &a })).verdict);
    changed = evidence(vs[1]);
    changed.elapsed_ns = 2000;
    const equiv = try q.encodeSigned(changed, k1);
    try t.expectEqual(q.Verdict.quarantined, (try q.evaluate(plan, policy, &vs, &.{ &a, &equiv, &good })).verdict);
    var forged = good;
    forged[124] ^= 1;
    try t.expectError(error.InvalidSignature, q.evaluate(plan, policy, &vs, &.{ &a, &forged }));
    try t.expectEqual(@as(usize, 3546), good.len);
    for (0..q.payload_bytes) |i| {
        var changed_byte = good;
        changed_byte[i] ^= 1;
        if (q.evaluate(plan, policy, &vs, &.{ &a, &changed_byte })) |_| return error.MutantAccepted else |_| {}
    }
    for (0..good.len) |n| try t.expectError(error.InvalidEvidenceLength, q.evaluate(plan, policy, &vs, &.{good[0..n]}));

    try t.expectError(error.InvalidEvidenceLength, q.evaluate(plan, policy, &vs, &.{good[0 .. good.len - 1]}));
    try t.expectError(error.NotAllowed, q.evaluate(plan, .{}, &vs, &.{ &a, &good }));
    // Every subset and reverse order of the five signed candidates: exact
    // repeated-key and locally shared fault-domain semantics, no ambiguous vote.
    const receipts = [_][]const u8{ &a, &b, &good, &bad, &equiv };
    for (0..32) |mask| {
        var selected: [5][]const u8 = undefined;
        var count: usize = 0;
        for (receipts, 0..) |r, i| if (mask & (@as(usize, 1) << @intCast(i)) != 0) {
            selected[count] = r;
            count += 1;
        };
        const same_domain = (mask & 0b10011) != 0;
        const other_domain = (mask & 0b01100) != 0;
        const nd = @as(usize, @intFromBool(same_domain)) + @intFromBool(other_domain);
        const mismatch = (mask & 0b01000) != 0 or (mask & 0b10001) == 0b10001;
        const expected: q.Verdict = if (mismatch) .quarantined else if (nd == 2) .qualified_for_review else .waiting;
        const out = try q.evaluate(plan, policy, &vs, selected[0..count]);
        try t.expectEqual(expected, out.verdict);
        try t.expectEqual(nd, out.distinct_domains);
        std.mem.reverse([]const u8, selected[0..count]);
        try t.expectEqual(out, try q.evaluate(plan, policy, &vs, selected[0..count]));
    }
    const ab = try q.evaluate(plan, policy, &vs, &.{ &a, &good });
    try t.expectEqual(ab, try q.evaluate(plan, policy, &vs, &.{ &good, &a, &a }));
    try t.expect(!std.mem.eql(u8, &ab.transcript, &(try q.evaluate(plan, policy, &vs, &.{ &a, &good, &bad })).transcript));
    var moved = vs;
    moved[3].fault_domain = @splat(9);
    const changed_domain = try q.evaluate(plan, policy, &moved, &.{ &a, &good });
    try t.expectEqual(ab.verdict, changed_domain.verdict);
    try t.expect(!std.mem.eql(u8, &ab.transcript, &changed_domain.transcript));
    var stale = plan;
    stale.producer_receipt = @splat(10);
    try t.expectError(error.WrongEvidence, q.evaluate(stale, policy, &vs, &.{ &a, &good }));
    const dup = vs ++ [_]q.Validator{vs[1]};
    try t.expectError(error.AmbiguousValidator, q.evaluate(plan, policy, &dup, &.{ &a, &good }));
}

test "plan can only come from local acknowledged signed producer and pinned expected artifact" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(t.io, ".", a);
    defer a.free(dir);
    const path = try std.fs.path.join(a, &.{ dir, "queue" });
    defer a.free(path);
    const k = try c.generateDeterministic(@splat(1));
    const v = validator(k, 1);
    const d = @import("hive_work_durable.zig");
    const r = @import("hive_result_receipt.zig");
    var local: d.Local(1) = .{ .a = a, .io = t.io, .path = path };
    _ = try local.add(work, policy);
    try t.expectError(error.NotSubmitted, q.planFromLocal(1, &local, policy, &.{v}, work.digest(), @splat(5), @splat(6), 2));
    const l = (try local.claim(policy, .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .local_model = work.model, .env = work.env, .peer = v.worker.id }, 0, 20)).?;
    const signed = try r.encodeSigned(.{ .lease = l, .result = .{ .artifact = @splat(5), .evidence = @splat(7) } }, k);
    _ = try r.submitLocal(1, &local, policy, &.{v.worker}, &signed, 1);
    const plan = try q.planFromLocal(1, &local, policy, &.{v}, work.digest(), @splat(5), @splat(6), 2);
    try t.expectEqual(v.worker.id, plan.producer_id);
    const old = r.Receipt{ .lease = l, .result = .{ .artifact = @splat(5), .evidence = @splat(7) } };
    try t.expectEqual(q.producerCommitment(old), plan.producer_receipt);
    var retry = old;
    retry.lease.epoch += 1;
    try t.expect(!std.mem.eql(u8, &q.producerCommitment(retry), &plan.producer_receipt));
    retry = old;
    retry.result.evidence = @splat(8);
    try t.expect(!std.mem.eql(u8, &q.producerCommitment(retry), &plan.producer_receipt));
    try t.expectError(error.WrongEvidence, q.planFromLocal(1, &local, policy, &.{v}, work.digest(), @splat(9), @splat(6), 2));
    const retained = try r.retainedPath(a, path, l);
    defer a.free(retained);
    try tmp.dir.deleteFile(t.io, std.fs.path.basename(retained));
    try t.expectError(error.FileNotFound, q.planFromLocal(1, &local, policy, &.{v}, work.digest(), @splat(5), @splat(6), 2));
}

test "queue-bound producer commitments cannot share independent evidence across identical leases" {
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(dir);
    const prefix = try std.fs.path.join(alloc, &.{ dir, "queue-receipts" });
    defer alloc.free(prefix);
    const log = @import("hive_work_log_local.zig");
    const signed_result = @import("hive_authenticated_log.zig");
    const k0 = try c.generateDeterministic(@splat(1));
    const k1 = try c.generateDeterministic(@splat(2));
    const k2 = try c.generateDeterministic(@splat(3));
    const k3 = try c.generateDeterministic(@splat(4));
    const vs = [_]q.Validator{ validator(k0, 1), validator(k1, 2), validator(k2, 3), validator(k3, 1) };
    const queue1: w.Digest = @splat(20);
    const queue2: w.Digest = @splat(21);
    var left = try log.LocalLog(1).createBound(alloc, t.io, tmp.dir, "one.bin", policy, queue1);
    var left_open = true;
    defer if (left_open) left.close();
    var right = try log.LocalLog(1).createBound(alloc, t.io, tmp.dir, "two.bin", policy, queue2);
    defer right.close();
    _ = try left.add(work);
    _ = try right.add(work);
    const permit: w.LocalPermit = .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .peer = vs[0].worker.id, .env = work.env, .local_model = work.model };
    try t.expectError(error.NotSubmitted, q.planFromLog(1, &left, queue1, prefix, &vs, work.digest(), @splat(5), @splat(6), 2));
    const l1 = (try left.claim(permit, 1, 20)).?;
    const l2 = (try right.claim(permit, 1, 20)).?;
    try t.expectEqual(l1, l2);
    const value: w.Result = .{ .artifact = @splat(5), .evidence = @splat(7) };
    const one: signed_result.Receipt = .{ .queue = queue1, .inner = .{ .lease = l1, .result = value } };
    const two: signed_result.Receipt = .{ .queue = queue2, .inner = .{ .lease = l2, .result = value } };
    const a = try signed_result.sign(one, k0);
    const b = try signed_result.sign(two, k0);
    try t.expectEqual(w.Submission.recorded_unverified, try signed_result.submit(1, &left, queue1, prefix, &.{vs[0].worker}, &a, 2));
    try t.expectEqual(w.Submission.recorded_unverified, try signed_result.submit(1, &right, queue2, prefix, &.{vs[0].worker}, &b, 2));
    const p1 = try q.planFromLog(1, &left, queue1, prefix, &vs, work.digest(), @splat(5), @splat(6), 2);
    const p2 = try q.planFromLog(1, &right, queue2, prefix, &vs, work.digest(), @splat(5), @splat(6), 2);
    try t.expectError(error.WrongCoordinator, q.planFromLog(1, &left, queue2, prefix, &vs, work.digest(), @splat(5), @splat(6), 2));
    try t.expect(!std.mem.eql(u8, &p1.producer_receipt, &p2.producer_receipt));
    try t.expect(!std.mem.eql(u8, &p1.producer_receipt, &q.producerCommitment(one.inner)));
    try t.expectEqual(q.logProducerCommitment(one), p1.producer_receipt);
    var v1 = evidence(vs[1]);
    v1.producer_receipt = p1.producer_receipt;
    var v2 = evidence(vs[2]);
    v2.producer_receipt = p1.producer_receipt;
    const sig1 = try q.encodeSigned(v1, k1);
    const sig2 = try q.encodeSigned(v2, k2);
    const qualified = try q.evaluate(p1, policy, &vs, &.{ &sig1, &sig2 });
    try t.expectEqual(q.Verdict.qualified_for_review, qualified.verdict);
    try t.expectError(error.WrongEvidence, q.evaluate(p2, policy, &vs, &.{ &sig1, &sig2 }));
    try t.expectEqual(q.Verdict.waiting, (try q.evaluate(p1, policy, &vs, &.{ &sig1, &sig1 })).verdict);
    v2.observed_output = @splat(9);
    const mismatch = try q.encodeSigned(v2, k2);
    try t.expectEqual(q.Verdict.quarantined, (try q.evaluate(p1, policy, &vs, &.{ &sig1, &sig2, &mismatch })).verdict);
    var related = evidence(vs[3]);
    related.producer_receipt = p1.producer_receipt;
    const shared = try q.encodeSigned(related, k3);
    try t.expectError(error.NotIndependent, q.evaluate(p1, policy, &vs, &.{ &sig1, &shared }));
    const trust = try left.prepareRotation(tmp.dir, "three.bin");
    try t.expectError(error.RotationPending, q.planFromLog(1, &left, queue1, prefix, &vs, work.digest(), @splat(5), @splat(6), 2));
    try left.activatePrepared(trust);
    const resumed = try q.planFromLog(1, &left, queue1, prefix, &vs, work.digest(), @splat(5), @splat(6), 2);
    try t.expectEqual(p1, resumed);
    try t.expectEqual(qualified, try q.evaluate(resumed, policy, &vs, &.{ &sig2, &sig1 }));
    const saved_state = left.state;
    left.close();
    left_open = false;
    left = try log.LocalLog(1).openBoundSegment(alloc, t.io, tmp.dir, "three.bin", policy, queue1, trust, saved_state.seq, saved_state.book.last_tick, saved_state.last_hash);
    left_open = true;
    const recovered = try q.planFromLog(1, &left, queue1, prefix, &vs, work.digest(), @splat(5), @splat(6), 2);
    try t.expectEqual(p1, recovered);
    try t.expectEqual(qualified, try q.evaluate(recovered, policy, &vs, &.{ &sig2, &sig1 }));
    try t.expectError(error.WrongEvidence, q.planFromLog(1, &left, queue1, prefix, &vs, work.digest(), @splat(4), @splat(6), 2));
    const retained = try signed_result.retainedPath(alloc, prefix, queue1, l1);
    defer alloc.free(retained);
    const journal = @import("hive_journal.zig");
    var changed_receipt = one;
    changed_receipt.inner.result.evidence = @splat(15);
    const altered = try signed_result.sign(changed_receipt, k0);
    try journal.writePrivateCheckpoint(t.io, retained, &altered);
    try t.expectError(error.WrongEvidence, q.planFromLog(1, &left, queue1, prefix, &vs, work.digest(), @splat(5), @splat(6), 2));
    try journal.writePrivateCheckpoint(t.io, retained, &b);
    try t.expectError(error.WrongCoordinator, q.planFromLog(1, &left, queue1, prefix, &vs, work.digest(), @splat(5), @splat(6), 2));
    try tmp.dir.deleteFile(t.io, std.fs.path.basename(retained));
    try t.expectError(error.FileNotFound, q.planFromLog(1, &left, queue1, prefix, &vs, work.digest(), @splat(5), @splat(6), 2));
}
