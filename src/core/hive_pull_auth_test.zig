const std = @import("std");
const w = @import("hive_work_protocol.zig");
const r = @import("hive_result_receipt.zig");
const h = @import("hive_pull_auth.zig");
const c = @import("hive_crypto.zig");
const d = @import("hive_work_durable.zig");
const t = std.testing;
const policy: w.Policy = .{ .enabled = true };
const coordinator: w.Digest = @splat(9);
const work: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = r.envelope_bytes };
fn worker(k: c.MLDSA65.KeyPair) r.Worker {
    return .{ .id = c.keyIdFromPublicKey(k.public_key), .public_key = c.publicKeyB64(k.public_key) };
}
fn permit(id: w.Digest) w.LocalPermit {
    return .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .local_model = work.model, .env = work.env, .peer = id };
}
fn pull(challenge: h.Challenge, ttl: u64) h.Pull {
    return .{ .coordinator = challenge.coordinator, .nonce = challenge.nonce, .peer = challenge.peer, .env = work.env, .model = work.model, .ttl = ttl };
}

test "challenge capacity, expiry, identity and fresh boot" {
    const k = try c.generateDeterministic(@splat(1));
    const k2 = try c.generateDeterministic(@splat(2));
    const pins = [_]r.Worker{ worker(k), worker(k2) };
    var book = try h.Challenges(1).initForTesting(coordinator, @splat(42));
    try t.expectError(error.MissingIdentity, h.Challenges(1).initForTesting(coordinator, @splat(0)));
    try t.expectError(error.NotAllowed, book.issue(.{}, &pins, pins[0].id, 1, 5));
    try t.expectError(error.UntrustedWorker, book.issue(policy, &pins, @splat(10), 1, 5));
    try t.expectError(error.AmbiguousWorker, book.issue(policy, &.{ pins[0], pins[0] }, pins[0].id, 1, 5));
    const one = try book.issue(policy, &pins, pins[0].id, 1, 5);
    try t.expectError(error.ChallengeOutstanding, book.issue(policy, &pins, pins[0].id, 2, 5));
    try t.expectError(error.ChallengeBookFull, book.issue(policy, &pins, pins[1].id, 2, 5));
    try t.expectError(error.ClockRewind, book.issue(policy, &pins, pins[0].id, 0, 5));
    const two = try book.issue(policy, &pins, pins[1].id, 6, 5);
    try t.expect(!std.mem.eql(u8, &one.nonce, &two.nonce));
    var restarted = try h.Challenges(1).initForTesting(coordinator, @splat(43));
    const three = try restarted.issue(policy, &pins, pins[0].id, 1, 5);
    try t.expect(!std.mem.eql(u8, &one.nonce, &three.nonce));
    try t.expectError(error.ClockOverflow, restarted.issue(policy, &pins, pins[0].id, std.math.maxInt(u64), 5));
}

test "signed pull rejects arbitrary bytes tampering and replay before durable lease" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", a);
    defer a.free(root);
    const path = try std.fs.path.join(a, &.{ root, "pull.bin" });
    defer a.free(path);
    const k = try c.generateDeterministic(@splat(1));
    const k2 = try c.generateDeterministic(@splat(2));
    const pin = worker(k);
    const pins = [_]r.Worker{ pin, worker(k2) };
    var local: d.Local(2) = .{ .a = a, .io = t.io, .path = path };
    _ = try local.add(work, policy);
    var other = work;
    other.seed = 2;
    _ = try local.add(other, policy);
    var book = try h.Challenges(2).initForTesting(coordinator, @splat(42));
    const challenge = try book.issue(policy, &pins, pin.id, 1, 10);
    const p = pull(challenge, 9);
    const signed = try h.signPull(p, k);
    try t.expectEqual(@as(usize, 3478), signed.len);
    try t.expectError(error.WrongWorker, h.signPull(p, k2));
    const before = try w.checkpoint(2, &local.state, a);
    defer a.free(before);
    var unavailable = permit(pin.id);
    unavailable.foreground_busy = true;
    try t.expectError(error.NotAllowed, book.claimLocal(2, &local, policy, unavailable, &pins, &signed, 2));
    unavailable = permit(pin.id);
    unavailable.local_model = @splat(7);
    try t.expectError(error.WrongLocalPermit, book.claimLocal(2, &local, policy, unavailable, &pins, &signed, 2));
    try t.expectError(error.NotAllowed, book.claimLocal(2, &local, .{}, permit(pin.id), &pins, &signed, 2));
    var wrong = p;
    wrong.coordinator = @splat(8);
    const wrong_coordinator = try h.signPull(wrong, k);
    try t.expectError(error.WrongCoordinator, book.claimLocal(2, &local, policy, permit(pin.id), &pins, &wrong_coordinator, 2));
    wrong = p;
    wrong.ttl = policy.max_lease_ticks + 1;
    const oversized = try h.signPull(wrong, k);
    try t.expectError(error.NotAllowed, book.claimLocal(2, &local, policy, permit(pin.id), &pins, &oversized, 2));
    try t.expectError(error.UntrustedWorker, book.claimLocal(2, &local, policy, permit(pin.id), &.{pins[1]}, &signed, 2));

    var small = policy;
    small.max_receipt_bytes = 1024;
    try t.expectError(error.TransferBudget, book.claimLocal(2, &local, small, permit(pin.id), &pins, &signed, 2));
    try t.expectError(error.InvalidPullLength, book.claimLocal(2, &local, policy, permit(pin.id), &pins, "GGUF", 2));
    for (0..h.payload_bytes) |i| {
        var mutant = signed;
        mutant[i] ^= 1;
        if (book.claimLocal(2, &local, policy, permit(pin.id), &pins, &mutant, 2)) |_| return error.MutantAccepted else |_| {}
    }
    for (0..signed.len) |i| try t.expectError(error.InvalidPullLength, book.claimLocal(2, &local, policy, permit(pin.id), &pins, signed[0..i], 2));
    var i: usize = h.payload_bytes;
    while (i < signed.len) : (i += 103) {
        var mutant = signed;
        mutant[i] ^= 1;
        try t.expectError(error.InvalidSignature, book.claimLocal(2, &local, policy, permit(pin.id), &pins, &mutant, 2));
    }
    const after = try w.checkpoint(2, &local.state, a);
    defer a.free(after);
    try t.expectEqualSlices(u8, before, after);
    const lease = (try book.claimLocal(2, &local, policy, permit(pin.id), &pins, &signed, 2)).?;
    try t.expectEqual(work.digest(), lease.task);
    try t.expectEqual(pin.id, lease.peer);
    try t.expectEqual(@as(u64, 11), lease.expires);
    try t.expectError(error.StaleChallenge, book.claimLocal(2, &local, policy, permit(pin.id), &pins, &signed, 3));
    const new_challenge = try book.issue(policy, &pins, pin.id, 3, 10);
    const new_signed = try h.signPull(pull(new_challenge, 9), k);
    const second = (try book.claimLocal(2, &local, policy, permit(pin.id), &pins, &new_signed, 3)).?;
    try t.expectEqual(other.digest(), second.task);
    try t.expectError(error.StaleChallenge, book.claimLocal(2, &local, policy, permit(pin.id), &pins, &new_signed, 4));
    const empty = try book.issue(policy, &pins, pin.id, 4, 10);
    const empty_signed = try h.signPull(pull(empty, 9), k);
    try t.expectEqual(@as(?w.Lease, null), try book.claimLocal(2, &local, policy, permit(pin.id), &pins, &empty_signed, 4));
    try t.expectError(error.StaleChallenge, book.claimLocal(2, &local, policy, permit(pin.id), &pins, &empty_signed, 4));
    const expired = try book.issue(policy, &pins, pin.id, 5, 2);
    const expired_signed = try h.signPull(pull(expired, 9), k);
    try t.expectError(error.StaleChallenge, book.claimLocal(2, &local, policy, permit(pin.id), &pins, &expired_signed, 7));
    try t.expectError(error.ClockRewind, book.claimLocal(2, &local, policy, permit(pin.id), &pins, &expired_signed, 6));
    var restarted = try h.Challenges(2).initForTesting(coordinator, @splat(43));
    _ = try restarted.issue(policy, &pins, pin.id, 8, 10);
    try t.expectError(error.StaleChallenge, restarted.claimLocal(2, &local, policy, permit(pin.id), &pins, &expired_signed, 8));
}

test "failed durable claim consumes challenge and does not publish lease" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", a);
    defer a.free(root);
    const path = try std.fs.path.join(a, &.{ root, "valid.bin" });
    defer a.free(path);
    const impossible = try std.fs.path.join(a, &.{ root, "nonexistent", "bad.bin" });
    defer a.free(impossible);
    const k = try c.generateDeterministic(@splat(1));
    const pin = worker(k);
    var local: d.Local(1) = .{ .a = a, .io = t.io, .path = path };
    _ = try local.add(work, policy);
    var book = try h.Challenges(1).initForTesting(coordinator, @splat(42));
    const challenge = try book.issue(policy, &.{pin}, pin.id, 1, 10);
    const signed = try h.signPull(pull(challenge, 9), k);
    const before = try w.checkpoint(1, &local.state, a);
    defer a.free(before);
    local.path = impossible;
    if (book.claimLocal(1, &local, policy, permit(pin.id), &.{pin}, &signed, 2)) |_| return error.ExpectedDiskFailure else |_| {}
    const after = try w.checkpoint(1, &local.state, a);
    defer a.free(after);
    try t.expectEqualSlices(u8, before, after);
    local.path = path;
    try t.expectError(error.StaleChallenge, book.claimLocal(1, &local, policy, permit(pin.id), &.{pin}, &signed, 3));
    const fresh = try book.issue(policy, &.{pin}, pin.id, 3, 10);
    const fresh_signed = try h.signPull(pull(fresh, 9), k);
    try t.expect((try book.claimLocal(1, &local, policy, permit(pin.id), &.{pin}, &fresh_signed, 3)) != null);
}

test "secure initializer produces fresh boot challenges and deinit refuses reuse" {
    const pin = worker(try c.generateDeterministic(@splat(1)));
    var one = try h.Challenges(1).init(t.io, coordinator);
    var two = try h.Challenges(1).init(t.io, coordinator);
    defer two.deinit();
    const first = try one.issue(policy, &.{pin}, pin.id, 1, 5);
    const second = try two.issue(policy, &.{pin}, pin.id, 1, 5);
    try t.expect(!std.mem.eql(u8, &first.nonce, &second.nonce));
    one.deinit();
    try t.expectError(error.NotAllowed, one.issue(policy, &.{pin}, pin.id, 2, 5));
}
