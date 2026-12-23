const std = @import("std");
const w = @import("hive_work_protocol.zig");
const r = @import("hive_result_receipt.zig");
const crypto = @import("hive_crypto.zig");
const d = @import("hive_work_durable.zig");
const t = std.testing;
const policy: w.Policy = .{ .enabled = true };
const work: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = r.envelope_bytes };
fn worker(k: crypto.MLDSA65.KeyPair) r.Worker {
    return .{ .id = crypto.keyIdFromPublicKey(k.public_key), .public_key = crypto.publicKeyB64(k.public_key) };
}
fn permit(id: w.Digest) w.LocalPermit {
    return .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .local_model = work.model, .env = work.env, .peer = id };
}
fn result(lease: w.Lease) r.Receipt {
    return .{ .lease = lease, .result = .{ .artifact = @splat(7), .evidence = @splat(8) } };
}
test "canonical signed result fits transfer budget, identity and signature bound" {
    const k = try crypto.generateDeterministic(@splat(1));
    const k2 = try crypto.generateDeterministic(@splat(2));
    const pin = worker(k);
    const receipt = result(.{ .task = work.digest(), .peer = pin.id, .epoch = 2, .expires = 100 });
    const signed = try r.encodeSigned(receipt, k);
    try t.expectEqual(@as(usize, 3454), signed.len);
    try t.expectEqual(receipt, try r.admit(work, policy, &.{pin}, &signed));
    try t.expectError(error.WrongWorker, r.encodeSigned(receipt, k2));
    try t.expectError(error.UntrustedWorker, r.admit(work, policy, &.{worker(k2)}, &signed));
    var malformed_pin = pin;
    malformed_pin.public_key = worker(k2).public_key;
    try t.expectError(error.UntrustedWorker, r.admit(work, policy, &.{malformed_pin}, &signed));
    var forged = signed;
    forged[100] ^= 1;
    try t.expectError(error.InvalidSignature, r.admit(work, policy, &.{pin}, &forged));
    forged = signed;
    forged[0] = 0;
    try t.expectError(error.InvalidReceiptVersion, r.admit(work, policy, &.{pin}, &forged));
    try t.expectError(error.InvalidReceiptLength, r.admit(work, policy, &.{pin}, signed[0 .. signed.len - 1]));
    try t.expectError(error.InvalidReceiptLength, r.admit(work, policy, &.{pin}, &(signed ++ [_]u8{0})));
    try t.expectError(error.NotAllowed, r.admit(work, .{}, &.{pin}, &signed));
    var other = work;
    other.seed += 1;
    try t.expectError(error.WrongWork, r.admit(other, policy, &.{pin}, &signed));
    other = work;
    other.receipt_bytes -= 1;
    try t.expectError(error.TransferBudget, r.admit(other, policy, &.{pin}, &signed));
    try t.expectError(error.InvalidReceiptLength, r.admit(work, policy, &.{pin}, "GGUF"));
    // Exact bounded mutation sweep: every payload byte is authenticated,
    // including lease fields and both digests. Reject all truncated envelopes.
    for (0..r.payload_bytes) |i| {
        var mutation = signed;
        mutation[i] ^= 1;
        if (r.admit(work, policy, &.{pin}, &mutation)) |_| return error.MutantAccepted else |_| {}
    }
    for (0..signed.len) |n| try t.expectError(error.InvalidReceiptLength, r.admit(work, policy, &.{pin}, signed[0..n]));
    var j: usize = r.payload_bytes;
    while (j < signed.len) : (j += 103) {
        var mutation = signed;
        mutation[j] ^= 1;
        if (r.admit(work, policy, &.{pin}, &mutation)) |_| return error.MutantAccepted else |_| {}
    }
}
test "durable authenticated submit fences stale owners and preserves checkpoint on refusal" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", a);
    defer a.free(root);
    const path = try std.fs.path.join(a, &.{ root, "signed-results.bin" });
    defer a.free(path);
    const k1 = try crypto.generateDeterministic(@splat(1));
    const k2 = try crypto.generateDeterministic(@splat(2));
    const pins = [_]r.Worker{ worker(k1), worker(k2) };
    var local: d.Local(1) = .{ .a = a, .io = t.io, .path = path };
    _ = try local.add(work, policy);
    const old = (try local.claim(policy, permit(pins[0].id), 0, 10)).?;
    const live = (try local.claim(policy, permit(pins[1].id), 10, 20)).?;
    const old_signed = try r.encodeSigned(result(old), k1);
    const live_signed = try r.encodeSigned(result(live), k2);
    const before = try w.checkpoint(1, &local.state, a);
    defer a.free(before);
    try t.expectError(error.StaleLease, r.submitLocal(1, &local, policy, &pins, &old_signed, 11));
    var tamper = live_signed;
    tamper[132] ^= 1;
    try t.expectError(error.InvalidSignature, r.submitLocal(1, &local, policy, &pins, &tamper, 11));
    const after = try w.checkpoint(1, &local.state, a);
    defer a.free(after);
    try t.expectEqualSlices(u8, before, after);
    try t.expectEqual(w.Submission.recorded_unverified, try r.submitLocal(1, &local, policy, &pins, &live_signed, 12));
    const retained = try r.retainedPath(a, path, live);
    defer a.free(retained);
    const journal = @import("hive_journal.zig");
    const contents = try journal.readPrivateCheckpoint(a, t.io, retained);
    defer a.free(contents);
    try t.expectEqualSlices(u8, &live_signed, contents);
    var restored = try d.Local(1).open(a, t.io, path, policy, 12);
    try t.expectEqual(w.Submission.duplicate, try r.submitLocal(1, &restored, policy, &pins, &live_signed, 13));
    var conflict = result(live);
    conflict.result.artifact = @splat(9);
    const conflicting = try r.encodeSigned(conflict, k2);
    try t.expectError(error.ConflictingDuplicate, r.submitLocal(1, &restored, policy, &pins, &conflicting, 14));
    // A corrupted retained envelope cannot be acknowledged merely because its digest pair is in the checkpoint.
    try journal.writePrivateCheckpoint(t.io, retained, &tamper);
    try t.expectError(error.InvalidSignature, r.submitLocal(1, &restored, policy, &pins, &live_signed, 15));
    try tmp.dir.deleteFile(t.io, std.fs.path.basename(retained));
    try t.expectError(error.MissingRetainedReceipt, r.submitLocal(1, &restored, policy, &pins, &live_signed, 16));
}

test "interrupted checkpoint may leave one authenticated envelope, never acknowledge equivocation" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(t.io, ".", a);
    defer a.free(dir);
    const path = try std.fs.path.join(a, &.{ dir, "pending.bin" });
    defer a.free(path);
    const k = try crypto.generateDeterministic(@splat(3));
    const pin = worker(k);
    var local: d.Local(1) = .{ .a = a, .io = t.io, .path = path };
    _ = try local.add(work, policy);
    const lease = (try local.claim(policy, permit(pin.id), 0, 20)).?;
    const signed = try r.encodeSigned(result(lease), k);
    const retained = try r.retainedPath(a, path, lease);
    defer a.free(retained);
    try @import("hive_journal.zig").writePrivateCheckpoint(t.io, retained, &signed);
    // Simulate interruption after receipt write but before the state checkpoint.
    var different = result(lease);
    different.result.evidence = @splat(9);
    const alternate = try r.encodeSigned(different, k);
    try t.expectError(error.ConflictingRetainedReceipt, r.submitLocal(1, &local, policy, &.{pin}, &alternate, 1));
    try t.expectEqual(w.Submission.recorded_unverified, try r.submitLocal(1, &local, policy, &.{pin}, &signed, 2));
}
