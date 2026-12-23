const std = @import("std");
const w = @import("hive_work_protocol.zig");
const t = std.testing;
const ids = struct {
    fn id(i: u8) w.Digest {
        return @splat(i);
    }
};
fn work() w.Work {
    return .{ .env = ids.id(1), .model = ids.id(2), .kernel_abi = ids.id(3), .oracle = ids.id(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = 64 };
}
fn permit(peer: u8) w.LocalPermit {
    return .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .local_model = ids.id(2), .env = ids.id(1), .peer = ids.id(peer) };
}
test "local consent, foreground, thermal, memory, local model and environment gate" {
    var p: w.Policy = .{};
    var b: w.Book(4) = .{};
    _ = try b.add(work(), p);
    try t.expectError(error.NotAllowed, b.claim(p, permit(5), 0, 20));
    p.enabled = true;
    var permit2 = permit(5);
    permit2.foreground_busy = true;
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit2, 0, 20));
    permit2 = permit(5);
    permit2.thermal_ok = false;
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit2, 0, 20));
    permit2 = permit(5);
    permit2.memory_fit = false;
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit2, 0, 20));
    permit2 = permit(5);
    permit2.local_model = ids.id(6);
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit2, 0, 20));
    permit2 = permit(5);
    permit2.env = ids.id(6);
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit2, 0, 20));
    permit2 = permit(5);
    permit2.consent = false;
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit2, 0, 20));
    try t.expect((try b.claim(p, permit(5), 0, 20)) != null);
}
test "canonical identity, immutable bounded schema, no training/inference/private or oversized receipt" {
    const p: w.Policy = .{};
    var a = work();
    try a.validate(p);
    const before = a.digest();
    a.seed += 1;
    try t.expect(!std.mem.eql(u8, &before, &a.digest()));
    a = work();
    a.model = ids.id(9);
    try t.expect(!std.mem.eql(u8, &before, &a.digest()));
    a = work();
    a.env = ids.id(9);
    try t.expect(!std.mem.eql(u8, &before, &a.digest()));
    a = work();
    a.kind = .training;
    try t.expectError(error.UnsupportedTrack, a.validate(p));
    a.kind = .inference;
    try t.expectError(error.UnsupportedTrack, a.validate(p));
    a = work();
    a.data_class = .private;
    try t.expectError(error.UnsupportedTrack, a.validate(p));
    a = work();
    a.receipt_bytes = 4097;
    try t.expectError(error.TransferBudget, a.validate(p));
    a = work();
    a.unroll = 9;
    try t.expectError(error.InvalidShape, a.validate(p));
    a = work();
    a.shape = .{ std.math.maxInt(u32), std.math.maxInt(u32), std.math.maxInt(u32), std.math.maxInt(u32) };
    a.rank = 4;
    try t.expectError(error.WorkBudget, a.validate(p));
    a = work();
    a.shape[3] = 1;
    try t.expectError(error.InvalidShape, a.validate(p));
    a = work();
    a.oracle = @splat(0);
    try t.expectError(error.MissingIdentity, a.validate(p));
}
test "single live lease, epoch fencing, expiry, duplicate receipt but not conflicting output" {
    var p: w.Policy = .{ .enabled = true };
    _ = &p;
    var b: w.Book(2) = .{};
    const id = try b.add(work(), p);
    const same = try b.add(work(), p);
    try t.expectEqual(id, same);
    try t.expectEqual(@as(usize, 1), b.len);
    const first = (try b.claim(p, permit(5), 10, 10)).?;
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit(6), 19, 10));
    const next = (try b.claim(p, permit(6), 20, 10)).?;
    try t.expectEqual(first.epoch + 1, next.epoch);
    const result: w.Result = .{ .artifact = ids.id(7), .evidence = ids.id(8) };
    try t.expectError(error.StaleLease, b.submit(first, result, 20));
    var forged = next;
    forged.peer = ids.id(9);
    try t.expectError(error.StaleLease, b.submit(forged, result, 21));
    try t.expectEqual(w.Submission.recorded_unverified, try b.submit(next, result, 22));
    try t.expectEqual(w.Submission.duplicate, try b.submit(next, result, 100));
    try t.expectError(error.ConflictingDuplicate, b.submit(next, .{ .artifact = ids.id(9), .evidence = ids.id(8) }, 101));
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit(6), 102, 10));
    try t.expectError(error.ClockRewind, b.claim(p, permit(6), 101, 10));
}
test "expiry, queue bound and clock overflow" {
    const p: w.Policy = .{ .enabled = true };
    var b: w.Book(1) = .{};
    _ = try b.add(work(), p);
    var second = work();
    second.seed = 2;
    try t.expectError(error.QueueFull, b.add(second, p));
    const lease = (try b.claim(p, permit(5), 10, 1)).?;
    try t.expectError(error.StaleLease, b.submit(lease, .{ .artifact = ids.id(7), .evidence = ids.id(8) }, 11));
    try t.expectError(error.ClockOverflow, b.claim(p, permit(6), std.math.maxInt(u64), 1));
}

test "tightened local policy refuses queued work originally admitted at larger budget" {
    var p: w.Policy = .{ .enabled = true };
    var b: w.Book(1) = .{};
    _ = try b.add(work(), p);
    p.max_elements = 128;
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit(5), 0, 10));
    p.max_elements = 16 * 1024 * 1024;
    try t.expect((try b.claim(p, permit(5), 0, 10)) != null);
}

test "checkpoint compact deterministic, restores results, fences active lease and rejects stale rollback/corruption" {
    const p: w.Policy = .{ .enabled = true };
    var b: w.Book(4) = .{};
    _ = try b.add(work(), p);
    var w2 = work();
    w2.seed = 2;
    _ = try b.add(w2, p);
    const done = (try b.claim(p, permit(5), 1, 20)).?;
    const result: w.Result = .{ .artifact = ids.id(7), .evidence = ids.id(8) };
    _ = try b.submit(done, result, 2);
    const pending = (try b.claim(p, permit(6), 3, 20)).?;
    const a = t.allocator;
    const data = try w.checkpoint(4, &b, a);
    defer a.free(data);
    const again = try w.checkpoint(4, &b, a);
    defer a.free(again);
    try t.expectEqualSlices(u8, data, again);
    try t.expect(data.len < 1024);
    try t.expectError(error.CheckpointRollback, w.restore(4, data, p, 4));
    var restored = try w.restore(4, data, p, 3);
    try t.expectEqual(@as(usize, 2), restored.len);
    try t.expectEqual(w.Submission.duplicate, try restored.submit(done, result, 4));
    try t.expectError(error.StaleLease, restored.submit(pending, result, 4));
    const next = (try restored.claim(p, permit(7), 4, 20)).?;
    try t.expectEqual(pending.epoch + 1, next.epoch);
    try t.expectEqual(pending.task, next.task);
    const damaged = try a.dupe(u8, data);
    defer a.free(damaged);
    damaged[5] ^= 1;
    try t.expectError(error.CorruptCheckpoint, w.restore(4, damaged, p, 0));
    try t.expectError(error.CorruptCheckpoint, w.restore(4, data[0 .. data.len - 1], p, 0));
}

test "durable local acknowledgement, restart fences pending work, failed write leaves in-memory unchanged" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", a);
    defer a.free(root);
    const path = try std.fs.path.join(a, &.{ root, "work.checkpoint" });
    defer a.free(path);
    const d = @import("hive_work_durable.zig");
    const p: w.Policy = .{ .enabled = true };
    var local: d.Local(2) = .{ .a = a, .io = t.io, .path = path };
    _ = try local.add(work(), p);
    const first = (try local.claim(p, permit(5), 1, 10)).?;
    var resumed = try d.Local(2).open(a, t.io, path, p, 1);
    try t.expectError(error.StaleLease, resumed.submit(first, .{ .artifact = ids.id(7), .evidence = ids.id(8) }, 2));
    const next = (try resumed.claim(p, permit(6), 2, 10)).?;
    try t.expectEqual(first.epoch + 1, next.epoch);
    const result: w.Result = .{ .artifact = ids.id(7), .evidence = ids.id(8) };
    _ = try resumed.submit(next, result, 3);
    var after = try d.Local(2).open(a, t.io, path, p, 3);
    try t.expectEqual(w.Submission.duplicate, try after.submit(next, result, 4));
    // Existing directory must not be replaced as a checkpoint file.
    const before = after.state.len;
    after.path = root;
    var another = work();
    another.seed = 55;
    try t.expectError(error.UnsafePath, after.add(another, p));
    try t.expectEqual(before, after.state.len);
}

test "no-effect durable polls keep in-process monotonic clock without rewriting checkpoint" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", a);
    defer a.free(root);
    const path = try std.fs.path.join(a, &.{ root, "clock.checkpoint" });
    defer a.free(path);
    const d = @import("hive_work_durable.zig");
    const p: w.Policy = .{ .enabled = true };
    var local: d.Local(1) = .{ .a = a, .io = t.io, .path = path };
    _ = try local.add(work(), p);
    const first = (try local.claim(p, permit(5), 10, 100)).?;
    try t.expectEqual(@as(?w.Lease, null), try local.claim(p, permit(6), 50, 10));
    try t.expectError(error.ClockRewind, local.submit(first, .{ .artifact = ids.id(7), .evidence = ids.id(8) }, 49));
    const result: w.Result = .{ .artifact = ids.id(7), .evidence = ids.id(8) };
    _ = try local.submit(first, result, 55);
    _ = try local.submit(first, result, 70);
    try t.expectError(error.ClockRewind, local.submit(first, result, 69));
}

test "read-only add plan matches exact canonical mutation and error precedence" {
    const p: w.Policy = .{ .enabled = true };
    var book: w.Book(2) = .{};
    const before = try w.checkpoint(2, &book, t.allocator);
    defer t.allocator.free(before);
    const first = try book.planAdd(work(), p);
    try t.expect(first.is_new);
    try t.expectEqual(work().digest(), first.key);
    const after_plan = try w.checkpoint(2, &book, t.allocator);
    defer t.allocator.free(after_plan);
    try t.expectEqualSlices(u8, before, after_plan);
    try t.expectEqual(first.key, try book.add(work(), p));
    var second = work();
    second.seed = 2;
    try t.expect((try book.planAdd(second, p)).is_new);
    _ = try book.add(second, p);
    try t.expectEqual(@as(usize, 2), book.len);
    const duplicate = try book.planAdd(work(), p);
    try t.expect(!duplicate.is_new);
    try t.expectEqual(first.key, duplicate.key);
    var third = work();
    third.seed = 3;
    try t.expectError(error.QueueFull, book.planAdd(third, p));
    var stricter = p;
    stricter.max_lanes = 1;
    try t.expectError(error.InvalidShape, book.planAdd(work(), stricter));
    try t.expectEqual(@as(usize, 2), book.len);
}

test "lease and submission preflight is read-only and preserves exact transition" {
    const policy: w.Policy = .{ .enabled = true };
    var book: w.Book(1024) = .{};
    const key = try book.add(work(), policy);
    const good = permit(5);
    const plan = (try book.planClaim(policy, good, 10, 20)).?;
    try t.expectEqual(@as(u64, 0), book.last_tick);
    try t.expectEqual(key, plan.lease.task);
    try t.expectEqual(@as(u64, 1), plan.lease.epoch);
    try t.expectEqual(@as(u64, 30), plan.lease.expires);
    try t.expectEqual(plan.lease, (try book.claim(policy, good, 10, 20)).?);
    try t.expectEqual(@as(?w.Book(1024).ClaimPlan, null), try book.planClaim(policy, good, 11, 20));
    try t.expectEqual(@as(u64, 10), book.last_tick);
    const result: w.Result = .{ .artifact = ids.id(8), .evidence = ids.id(9) };
    try t.expectEqual(w.Submission.recorded_unverified, (try book.planSubmit(plan.lease, result, 12)).submission);
    try t.expect(book.lookupRecorded(key) == null);
    try t.expectEqual(@as(u64, 10), book.last_tick);
    try t.expectEqual(w.Submission.recorded_unverified, try book.submit(plan.lease, result, 12));
    try t.expectEqual(w.Submission.duplicate, (try book.planSubmit(plan.lease, result, 40)).submission);
    try t.expectEqual(@as(u64, 12), book.last_tick);
    try t.expectError(error.ConflictingDuplicate, book.planSubmit(plan.lease, .{ .artifact = ids.id(6), .evidence = ids.id(9) }, 40));
    try t.expectError(error.ClockRewind, book.planClaim(policy, good, 11, 20));
    try t.expectError(error.ClockRewind, book.planSubmit(plan.lease, result, 11));
    try t.expectEqual(@as(u64, 12), book.last_tick);
    // The public applying methods historically advance observed tick before
    // validation. Keep that distinct from read-only preflight.
    try t.expectError(error.NotAllowed, book.claim(policy, good, 50, 0));
    try t.expectEqual(@as(u64, 50), book.last_tick);
}
