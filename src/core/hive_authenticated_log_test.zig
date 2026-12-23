const std = @import("std");
const w = @import("hive_work_protocol.zig");
const c = @import("hive_crypto.zig");
const r = @import("hive_result_receipt.zig");
const h = @import("hive_pull_auth.zig");
const s = @import("hive_work_log_local.zig");
const j = @import("hive_journal.zig");
const a = @import("hive_authenticated_log.zig");
const q = @import("hive_result_quorum.zig");
const t = std.testing;
const policy: w.Policy = .{ .enabled = true };
const queue1: w.Digest = @splat(8);
const queue2: w.Digest = @splat(9);
const work: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = q.envelope_bytes };
const result: w.Result = .{ .artifact = @splat(11), .evidence = @splat(12) };
fn pin(k: c.MLDSA65.KeyPair) r.Worker {
    return .{ .id = c.keyIdFromPublicKey(k.public_key), .public_key = c.publicKeyB64(k.public_key) };
}
fn permit(id: w.Digest) w.LocalPermit {
    return .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .env = work.env, .local_model = work.model, .peer = id };
}
fn signedPull(challenge: h.Challenge, pair: c.MLDSA65.KeyPair) ![h.envelope_bytes]u8 {
    return h.signPull(.{ .coordinator = challenge.coordinator, .nonce = challenge.nonce, .peer = challenge.peer, .env = work.env, .model = work.model, .ttl = 20 }, pair);
}

test "signed log pulls and queue-bound receipts survive exact rotation without cross-coordinator replay" {
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const prefix = try std.fs.path.join(alloc, &.{ root, "receipts" });
    defer alloc.free(prefix);
    const k = try c.generateDeterministic(@splat(1));
    const k2 = try c.generateDeterministic(@splat(2));
    const pins = [_]r.Worker{pin(k)};
    var left = try s.LocalLog(4).createBound(alloc, t.io, tmp.dir, "a.bin", policy, queue1);
    defer left.close();
    var right = try s.LocalLog(4).createBound(alloc, t.io, tmp.dir, "b.bin", policy, queue2);
    defer right.close();
    _ = try left.add(work);
    _ = try right.add(work);
    var challenges1 = try h.Challenges(2).initForTesting(queue1, @splat(21));
    defer challenges1.deinit();
    var challenges2 = try h.Challenges(2).initForTesting(queue2, @splat(22));
    defer challenges2.deinit();
    const req1 = try signedPull(try challenges1.issue(policy, &pins, pins[0].id, 1, 10), k);
    const req2 = try signedPull(try challenges2.issue(policy, &pins, pins[0].id, 1, 10), k);
    try t.expectError(error.WrongCoordinator, challenges2.claimLog(4, &right, permit(pins[0].id), &pins, &req1, 2));
    // Even a real q2 authorization must not mutate the q1 log.
    try t.expectError(error.WrongCoordinator, challenges2.claimLog(4, &left, permit(pins[0].id), &pins, &req2, 2));
    const lease1 = (try challenges1.claimLog(4, &left, permit(pins[0].id), &pins, &req1, 2)).?;
    const lease2 = (try challenges2.claimLog(4, &right, permit(pins[0].id), &pins, &req2, 2)).?;
    try t.expectEqual(lease1, lease2); // independently identical epoch/expiry
    try t.expectError(error.StaleChallenge, challenges1.claimLog(4, &left, permit(pins[0].id), &pins, &req1, 2));
    const receipt: a.Receipt = .{ .queue = queue1, .inner = .{ .lease = lease1, .result = result } };
    const signed = try a.sign(receipt, k);
    try t.expectEqual(@as(usize, 3486), signed.len);
    try t.expectError(error.WrongWorker, a.sign(receipt, k2));
    const legacy = try r.encodeSigned(receipt.inner, k);
    try t.expectError(error.InvalidReceiptLength, a.submit(4, &left, queue1, prefix, &pins, &legacy, 3));
    try t.expectError(error.WrongCoordinator, a.submit(4, &right, queue2, prefix, &pins, &signed, 3));
    try t.expectError(error.WrongCoordinator, a.submit(4, &left, queue2, prefix, &pins, &signed, 3));
    var valid_other_queue = receipt;
    valid_other_queue.queue = queue2;
    const other_signed = try a.sign(valid_other_queue, k);
    try t.expectError(error.WrongCoordinator, a.submit(4, &left, queue2, prefix, &pins, &other_signed, 3));

    var unbound = try s.LocalLog(4).create(alloc, t.io, tmp.dir, "legacy-unbound.bin", policy);
    defer unbound.close();
    try t.expectError(error.MissingQueueBinding, a.submit(4, &unbound, queue1, prefix, &pins, &signed, 3));

    // Re-label a valid queue-bound receipt as another coordinator: the signature
    // must fail even though the task and lease bytes are exactly identical.
    var relabelled = signed;
    @memcpy(relabelled[0..32], &queue2);
    if (a.submit(4, &right, queue2, prefix, &pins, &relabelled, 3)) |_| return error.ExpectedSignatureRefusal else |_| {}
    try t.expectError(error.UntrustedWorker, a.submit(4, &left, queue1, prefix, &.{}, &signed, 3));
    var smaller = work;
    smaller.receipt_bytes = r.envelope_bytes;
    try t.expectError(error.TransferBudget, a.admit(queue1, smaller, policy, &pins, &signed));
    try t.expectError(error.AmbiguousWorker, a.submit(4, &left, queue1, prefix, &.{ pins[0], pins[0] }, &signed, 3));
    var corrupt = signed;
    corrupt[corrupt.len - 1] ^= 1;
    if (a.submit(4, &left, queue1, prefix, &pins, &corrupt, 3)) |_| return error.ExpectedSignatureRefusal else |_| {}
    try t.expectEqual(@as(u64, 2), left.state.seq);
    try t.expectEqual(@as(u64, 2), right.state.seq);
    const path = try a.retainedPath(alloc, prefix, queue1, lease1);
    defer alloc.free(path);
    try t.expectError(error.FileNotFound, j.readPrivateCheckpoint(alloc, t.io, path));
    // Rotation freezes acknowledged changes, including retained receipt writes.
    const anchor = try left.prepareRotation(tmp.dir, "a2.bin");
    try t.expectError(error.RotationPending, a.submit(4, &left, queue1, prefix, &pins, &signed, 3));
    try t.expectError(error.FileNotFound, j.readPrivateCheckpoint(alloc, t.io, path));
    try left.activatePrepared(anchor);
    try t.expectEqual(w.Submission.recorded_unverified, try a.submit(4, &left, queue1, prefix, &pins, &signed, 3));
    const retained = try j.readPrivateCheckpoint(alloc, t.io, path);
    defer alloc.free(retained);
    try t.expectEqualSlices(u8, &signed, retained);
    const rightpath = try a.retainedPath(alloc, prefix, queue2, lease2);
    defer alloc.free(rightpath);
    try t.expectError(error.FileNotFound, j.readPrivateCheckpoint(alloc, t.io, rightpath));
    const next_anchor = try left.prepareRotation(tmp.dir, "a3.bin");
    try left.activatePrepared(next_anchor);
    try t.expectEqual(w.Submission.duplicate, try a.submit(4, &left, queue1, prefix, &pins, &signed, 4));
    try t.expectEqual(@as(u64, 4), left.state.seq);
    try t.expectEqual(@as(u64, 2), right.state.seq);
}

test "interrupted receipt-first storage refuses equivocation and pull failure consumes authorization" {
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const prefix = try std.fs.path.join(alloc, &.{ root, "receipts" });
    defer alloc.free(prefix);
    const k = try c.generateDeterministic(@splat(1));
    const pins = [_]r.Worker{pin(k)};
    var log = try s.LocalLog(4).createBound(alloc, t.io, tmp.dir, "a.bin", policy, queue1);
    defer log.close();
    _ = try log.add(work);
    var challenges = try h.Challenges(1).initForTesting(queue1, @splat(21));
    defer challenges.deinit();
    const issued = try signedPull(try challenges.issue(policy, &pins, pins[0].id, 1, 10), k);
    const anchor = try log.prepareRotation(tmp.dir, "b.bin");
    try t.expectError(error.RotationPending, challenges.claimLog(4, &log, permit(pins[0].id), &pins, &issued, 2));
    try log.activatePrepared(anchor);
    try t.expectError(error.StaleChallenge, challenges.claimLog(4, &log, permit(pins[0].id), &pins, &issued, 2));
    const issued2 = try signedPull(try challenges.issue(policy, &pins, pins[0].id, 2, 10), k);
    const lease = (try challenges.claimLog(4, &log, permit(pins[0].id), &pins, &issued2, 3)).?;
    const receipt: a.Receipt = .{ .queue = queue1, .inner = .{ .lease = lease, .result = result } };
    const signed = try a.sign(receipt, k);
    const path = try a.retainedPath(alloc, prefix, queue1, lease);
    defer alloc.free(path);
    // Simulate an interrupted acknowledgement after durable receipt write.
    try j.writePrivateCheckpoint(t.io, path, &signed);
    var different = receipt;
    different.inner.result.artifact = @splat(13);
    const conflict = try a.sign(different, k);
    try t.expectError(error.ConflictingRetainedReceipt, a.submit(4, &log, queue1, prefix, &pins, &conflict, 4));
    try t.expectEqual(@as(u64, 2), log.state.seq);
    try t.expectEqual(w.Submission.recorded_unverified, try a.submit(4, &log, queue1, prefix, &pins, &signed, 4));
    try t.expectEqual(@as(u64, 3), log.state.seq);
    // Legitimate duplicate needs its retained authenticated receipt.
    try std.Io.Dir.cwd().deleteFile(t.io, path);
    try t.expectError(error.MissingRetainedReceipt, a.submit(4, &log, queue1, prefix, &pins, &signed, 5));
    try t.expectEqual(@as(u64, 3), log.state.seq);
}

test "signed log pull refuses incompatible legacy receipt budgets before claiming" {
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const k = try c.generateDeterministic(@splat(1));
    const pins = [_]r.Worker{pin(k)};
    var log = try s.LocalLog(4).createBound(alloc, t.io, tmp.dir, "legacy.bin", policy, queue1);
    defer log.close();
    var older = work;
    older.receipt_bytes = r.envelope_bytes;
    _ = try log.add(older);
    var challenges = try h.Challenges(1).initForTesting(queue1, @splat(21));
    defer challenges.deinit();
    const request = try signedPull(try challenges.issue(policy, &pins, pins[0].id, 1, 10), k);
    try t.expectError(error.TransferBudget, challenges.claimLog(4, &log, permit(pins[0].id), &pins, &request, 2));
    try t.expectEqual(@as(u64, 1), log.state.seq);
    try t.expectError(error.StaleChallenge, challenges.claimLog(4, &log, permit(pins[0].id), &pins, &request, 2));
    // A v2 producer receipt fits, but an independent review receipt does not.
    // This distinct queue must also remain unleased, not unreviewable.
    var result_only = try s.LocalLog(4).createBound(alloc, t.io, tmp.dir, "result-only.bin", policy, queue1);
    defer result_only.close();
    var unreviewable = work;
    unreviewable.receipt_bytes = a.envelope_bytes;
    _ = try result_only.add(unreviewable);
    const req2 = try signedPull(try challenges.issue(policy, &pins, pins[0].id, 2, 10), k);
    try t.expectError(error.TransferBudget, challenges.claimLog(4, &result_only, permit(pins[0].id), &pins, &req2, 3));
    try t.expectEqual(@as(u64, 1), result_only.state.seq);
}
