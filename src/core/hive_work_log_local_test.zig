const std = @import("std");
const w = @import("hive_work_protocol.zig");
const l = @import("hive_work_log.zig");
const d = @import("hive_work_durable.zig");
const s = @import("hive_work_log_local.zig");
const t = std.testing;
const policy: w.Policy = .{ .enabled = true };
const work0: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = 3454 };
fn permit(peer: w.Digest) w.LocalPermit {
    return .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .peer = peer, .env = work0.env, .local_model = work0.model };
}
fn expectBook(actual: *const w.Book(4), expected: *const w.Book(4)) !void {
    const a = t.allocator;
    const one = try w.checkpoint(4, actual, a);
    defer a.free(one);
    const two = try w.checkpoint(4, expected, a);
    defer a.free(two);
    try t.expectEqualSlices(u8, one, two);
}

test "synced log matches snapshot queue and explicit restart fences old leases" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", a);
    defer a.free(root);
    const path = try std.fs.path.join(a, &.{ root, "snapshot.bin" });
    defer a.free(path);
    var ref: d.Local(4) = .{ .a = a, .io = t.io, .path = path };
    var log = try s.LocalLog(4).create(a, t.io, tmp.dir, "events.bin", policy);
    var log_open = true;
    defer if (log_open) log.close();
    try t.expectError(error.UnsafePath, s.LocalLog(4).create(a, t.io, tmp.dir, "../no", policy));
    var work1 = work0;
    work1.seed = 2;
    try t.expectEqual(try ref.add(work0, policy), try log.add(work0));
    try t.expectEqual(try ref.add(work1, policy), try log.add(work1));
    try t.expectEqual(try ref.add(work0, policy), try log.add(work0));
    try t.expectEqual(@as(u64, 2), log.state.seq);
    try expectBook(&log.state.book, &ref.state);
    const first = try ref.claim(policy, permit(@splat(5)), 1, 20);
    try t.expectEqual(first, try log.claim(permit(@splat(5)), 1, 20));
    const second = try ref.claim(policy, permit(@splat(6)), 2, 20);
    try t.expectEqual(second, try log.claim(permit(@splat(6)), 2, 20));
    try t.expectEqual(@as(?w.Lease, null), try log.claim(permit(@splat(6)), 2, 20));
    try t.expectEqual(@as(u64, 4), log.state.seq);
    const result: w.Result = .{ .artifact = @splat(8), .evidence = @splat(9) };
    try t.expectEqual(try ref.submit(second.?, result, 3), try log.submit(second.?, result, 3));
    try expectBook(&log.state.book, &ref.state);
    const prior_seq = log.state.seq;
    const prior_hash = log.state.last_hash;
    log.close();
    log_open = false;
    // Wrong high-water/head must not append a restart or modify bytes.
    try t.expectError(error.LogHeadMismatch, s.LocalLog(4).open(a, t.io, tmp.dir, "events.bin", policy, prior_seq, 3, @splat(3)));
    var restored = try s.LocalLog(4).open(a, t.io, tmp.dir, "events.bin", policy, prior_seq, 3, prior_hash);
    defer restored.close();
    try t.expectEqual(prior_seq + 1, restored.state.seq);
    var restored_ref = try d.Local(4).open(a, t.io, path, policy, 3);
    try expectBook(&restored.state.book, &restored_ref.state);
    try t.expectError(error.StaleLease, restored.submit(first.?, result, 4));
    const new = try restored_ref.claim(policy, permit(@splat(7)), 4, 10);
    try t.expectEqual(new, try restored.claim(permit(@splat(7)), 4, 10));
    try t.expectEqual(first.?.epoch + 1, new.?.epoch);
    try t.expectEqual(try restored_ref.submit(second.?, result, 5), try restored.submit(second.?, result, 5));
    try expectBook(&restored.state.book, &restored_ref.state);
    const st = try tmp.dir.statFile(t.io, "events.bin", .{});
    try t.expectEqual(restored.state.seq * l.record_bytes, st.size);
}

test "unexpected partial storage tail stops handle and is never acknowledged or repaired" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var log = try s.LocalLog(4).create(a, t.io, tmp.dir, "events.bin", policy);
    _ = try log.add(work0);
    const before = try w.checkpoint(4, &log.state.book, a);
    defer a.free(before);
    // Inject a torn append as if an interrupted owner left one incomplete byte.
    try log.file.writePositionalAll(t.io, &.{0xaa}, l.record_bytes);
    try t.expectError(error.LogSizeChanged, log.claim(permit(@splat(4)), 1, 10));
    try t.expectError(error.PoisonedLog, log.claim(permit(@splat(4)), 2, 10));
    const after = try w.checkpoint(4, &log.state.book, a);
    defer a.free(after);
    try t.expectEqualSlices(u8, before, after);
    log.close();
    try t.expectError(error.CorruptLogTail, s.LocalLog(4).open(a, t.io, tmp.dir, "events.bin", policy, 1, 0, null));
    try t.expectEqual(@as(u64, l.record_bytes + 1), (try tmp.dir.statFile(t.io, "events.bin", .{})).size);
}

test "failed write poisons handle and leaves state and log bytes unchanged" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var log = try s.LocalLog(4).create(a, t.io, tmp.dir, "events.bin", policy);
    defer log.close();
    _ = try log.add(work0);
    const before = try w.checkpoint(4, &log.state.book, a);
    defer a.free(before);
    log.file.close(t.io);
    // Force a real write error after the expected-size check, not a mock.
    log.file = try tmp.dir.openFile(t.io, "events.bin", .{ .mode = .read_only, .follow_symlinks = false });
    if (log.claim(permit(@splat(4)), 1, 10)) |_| return error.ExpectedWriteFailure else |_| {}
    try t.expectError(error.PoisonedLog, log.claim(permit(@splat(4)), 2, 10));
    const after = try w.checkpoint(4, &log.state.book, a);
    defer a.free(after);
    try t.expectEqualSlices(u8, before, after);
    try t.expectEqual(@as(u64, l.record_bytes), (try tmp.dir.statFile(t.io, "events.bin", .{})).size);
}
