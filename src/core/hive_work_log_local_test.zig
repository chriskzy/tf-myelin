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

test "synced rotation holds acknowledgements until manifest activation and reopens exactly" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var log = try s.LocalLog(4).create(a, t.io, tmp.dir, "first.bin", policy);
    var live = true;
    defer if (live) log.close();
    _ = try log.add(work0);
    var work1 = work0;
    work1.seed += 1;
    _ = try log.add(work1);
    const first = try log.claim(permit(@splat(5)), 1, 20);
    const old_seq = log.state.seq;
    const ref = log.state.book;
    try t.expectError(error.UnsafePath, log.prepareRotation(tmp.dir, "../bad"));
    const trust = try log.prepareRotation(tmp.dir, "next.bin");
    try t.expectEqual(old_seq, log.state.base_seq);
    try expectBook(&log.state.book, &ref);
    try t.expectEqual(old_seq * l.record_bytes, (try tmp.dir.statFile(t.io, "first.bin", .{})).size);
    const result: w.Result = .{ .artifact = @splat(8), .evidence = @splat(9) };
    try t.expectError(error.RotationPending, log.submit(first.?, result, 2));
    try t.expectError(error.AnchorMismatch, log.activatePrepared(@splat(0)));
    try t.expectError(error.RotationPending, log.claim(permit(@splat(6)), 2, 20));
    try log.activatePrepared(trust);
    // Live coordinator rotation retains the first lease.
    try t.expectEqual(w.Submission.recorded_unverified, try log.submit(first.?, result, 2));
    const second = try log.claim(permit(@splat(6)), 3, 20);
    const before_reopen = log.state;
    const size = (try tmp.dir.statFile(t.io, "next.bin", .{})).size;
    try t.expectEqual(log.data_offset + 2 * l.record_bytes, size);
    log.close();
    live = false;
    try t.expectError(error.AnchorMismatch, s.LocalLog(4).openSegment(a, t.io, tmp.dir, "next.bin", policy, @splat(0), before_reopen.seq, 3, before_reopen.last_hash));
    try t.expectEqual(size, (try tmp.dir.statFile(t.io, "next.bin", .{})).size);
    var reopened = try s.LocalLog(4).openSegment(a, t.io, tmp.dir, "next.bin", policy, trust, before_reopen.seq, 3, before_reopen.last_hash);
    defer reopened.close();
    try t.expectEqual(before_reopen.seq + 1, reopened.state.seq);
    try t.expectError(error.StaleLease, reopened.submit(second.?, result, 4));
    try t.expectEqual(w.Submission.duplicate, try reopened.submit(first.?, result, 4));
    const new = try reopened.claim(permit(@splat(7)), 4, 20);
    try t.expectEqual(second.?.epoch + 1, new.?.epoch);
    try t.expectEqual(second.?.task, new.?.task);
    // A second rotation retains the monotonic global sequence and old file.
    const trust2 = try reopened.prepareRotation(tmp.dir, "third.bin");
    try t.expectEqual(reopened.state.seq, reopened.state.base_seq);
    try t.expectError(error.RotationPending, reopened.submit(new.?, result, 5));
    try reopened.activatePrepared(trust2);
    try t.expectEqual(w.Submission.recorded_unverified, try reopened.submit(new.?, result, 5));
}

test "rotation creation and malformed suffix fail closed without deleting old segment" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var log = try s.LocalLog(4).create(a, t.io, tmp.dir, "first.bin", policy);
    var live = true;
    defer if (live) log.close();
    _ = try log.add(work0);
    try t.expectError(error.PathAlreadyExists, log.prepareRotation(tmp.dir, "first.bin"));
    try t.expectEqual(@as(u64, 1), log.state.seq);
    const trust = try log.prepareRotation(tmp.dir, "next.bin");
    try log.activatePrepared(trust);
    const at = log.data_offset;
    try log.file.writePositionalAll(t.io, &.{0xaa}, at);
    try t.expectError(error.LogSizeChanged, log.claim(permit(@splat(4)), 1, 10));
    log.close();
    live = false;
    try t.expectError(error.CorruptLogTail, s.LocalLog(4).openSegment(a, t.io, tmp.dir, "next.bin", policy, trust, 1, 0, null));
    try t.expectEqual(@as(u64, l.record_bytes), (try tmp.dir.statFile(t.io, "first.bin", .{})).size);
    try t.expectEqual(at + 1, (try tmp.dir.statFile(t.io, "next.bin", .{})).size);
}

test "prepared rotation refuses corruption before thawing" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var log = try s.LocalLog(4).create(a, t.io, tmp.dir, "first.bin", policy);
    defer log.close();
    _ = try log.add(work0);
    const trust = try log.prepareRotation(tmp.dir, "next.bin");
    // Change a byte inside the prepared anchor without changing file size.
    try log.file.writePositionalAll(t.io, &.{0xff}, 24);
    try t.expectError(error.AnchorMismatch, log.activatePrepared(trust));
    try t.expectError(error.RotationPending, log.claim(permit(@splat(4)), 1, 10));
    try t.expectEqual(@as(u64, l.record_bytes), (try tmp.dir.statFile(t.io, "first.bin", .{})).size);
}

test "bound genesis commits exact queue identity to first event and rejects relabelled raw files" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const q1: w.Digest = @splat(21);
    const q2: w.Digest = @splat(22);
    try t.expectError(error.MissingQueueBinding, s.LocalLog(4).createBound(a, t.io, tmp.dir, "zero.bin", policy, @splat(0)));
    var unbound = try s.LocalLog(4).create(a, t.io, tmp.dir, "legacy.bin", policy);
    defer unbound.close();
    try t.expectError(error.MissingQueueBinding, unbound.requireQueue(q1));
    var left = try s.LocalLog(4).createBound(a, t.io, tmp.dir, "one.bin", policy, q1);
    var live = true;
    defer if (live) left.close();
    var right = try s.LocalLog(4).createBound(a, t.io, tmp.dir, "two.bin", policy, q2);
    defer right.close();
    try t.expect(!std.mem.eql(u8, &left.state.last_hash, &right.state.last_hash));
    _ = try left.add(work0);
    _ = try right.add(work0);
    try expectBook(&left.state.book, &right.state.book);
    try t.expect(!std.mem.eql(u8, &left.state.last_hash, &right.state.last_hash));
    try t.expectError(error.WrongCoordinator, left.requireQueue(q2));
    const old_head = left.state.last_hash;
    left.close();
    live = false;
    try t.expectError(error.WrongCoordinator, s.LocalLog(4).openBound(a, t.io, tmp.dir, "one.bin", policy, q2, 1, 0, old_head));
    {
        const f = try tmp.dir.openFile(t.io, "one.bin", .{ .mode = .read_write, .follow_symlinks = false });
        defer f.close(t.io);
        try f.writePositionalAll(t.io, &try s.boundHeader(q2), 0);
        try f.sync(t.io);
    }
    // Relabeled header alone cannot make a q1 hash-chain become q2.
    try t.expectError(error.LogSequence, s.LocalLog(4).openBound(a, t.io, tmp.dir, "one.bin", policy, q2, 1, 0, old_head));
    {
        const f = try tmp.dir.openFile(t.io, "one.bin", .{ .mode = .read_write, .follow_symlinks = false });
        defer f.close(t.io);
        try f.writePositionalAll(t.io, &try s.boundHeader(q1), 0);
        try f.sync(t.io);
    }
    try t.expectError(error.LogHeadMismatch, s.LocalLog(4).openBound(a, t.io, tmp.dir, "one.bin", policy, q1, 1, 0, @splat(0)));
    left = try s.LocalLog(4).openBound(a, t.io, tmp.dir, "one.bin", policy, q1, 1, 0, old_head);
    live = true;
    try left.requireQueue(q1);
    try t.expectEqual(@as(u64, 2), left.state.seq);
    // Live header corruption detected before a new append, with state intact.
    try left.file.writePositionalAll(t.io, &try s.boundHeader(q2), 0);
    try t.expectError(error.WrongCoordinator, left.claim(permit(@splat(5)), 1, 10));
    try t.expectEqual(@as(u64, 2), left.state.seq);
    try t.expect(left.poisoned);
}

test "bound segment trust digest commits queue identity across rotation and recovery" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const q1: w.Digest = @splat(21);
    const q2: w.Digest = @splat(22);
    var log = try s.LocalLog(4).createBound(a, t.io, tmp.dir, "one.bin", policy, q1);
    var live = true;
    defer if (live) log.close();
    _ = try log.add(work0);
    const first = try log.claim(permit(@splat(5)), 1, 10);
    const trust = try log.prepareRotation(tmp.dir, "two.bin");
    try log.activatePrepared(trust);
    const result: w.Result = .{ .artifact = @splat(8), .evidence = @splat(9) };
    try t.expectEqual(w.Submission.recorded_unverified, try log.submit(first.?, result, 2));
    const before = log.state;
    const size = (try tmp.dir.statFile(t.io, "two.bin", .{})).size;
    log.close();
    live = false;
    try t.expectError(error.WrongCoordinator, s.LocalLog(4).openBoundSegment(a, t.io, tmp.dir, "two.bin", policy, q2, trust, before.seq, 2, before.last_hash));
    {
        const f = try tmp.dir.openFile(t.io, "two.bin", .{ .mode = .read_write, .follow_symlinks = false });
        defer f.close(t.io);
        try f.writePositionalAll(t.io, &try s.boundHeader(q2), 0);
        try f.sync(t.io);
    }
    // Even after forged header relabeling, the independently trusted anchor
    // digest remains q1-specific. No restart frame is appended on refusal.
    try t.expectError(error.AnchorMismatch, s.LocalLog(4).openBoundSegment(a, t.io, tmp.dir, "two.bin", policy, q2, trust, before.seq, 2, before.last_hash));
    try t.expectEqual(size, (try tmp.dir.statFile(t.io, "two.bin", .{})).size);
    {
        const f = try tmp.dir.openFile(t.io, "two.bin", .{ .mode = .read_write, .follow_symlinks = false });
        defer f.close(t.io);
        try f.writePositionalAll(t.io, &try s.boundHeader(q1), 0);
        try f.sync(t.io);
    }
    try t.expectError(error.LogHeadMismatch, s.LocalLog(4).openBoundSegment(a, t.io, tmp.dir, "two.bin", policy, q1, trust, before.seq, 2, @splat(0)));
    log = try s.LocalLog(4).openBoundSegment(a, t.io, tmp.dir, "two.bin", policy, q1, trust, before.seq, 2, before.last_hash);
    live = true;
    try log.requireQueue(q1);
    try t.expectEqual(before.seq + 1, log.state.seq);
    try t.expectEqual(w.Submission.duplicate, try log.submit(first.?, result, 3));
    try t.expectError(error.WrongCoordinator, log.requireQueue(q2));
}

test "read-only claim and duplicate preflight preserve exact durable tick and bytes" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var log = try s.LocalLog(1024).create(a, t.io, tmp.dir, "polls.bin", policy);
    defer log.close();
    _ = try log.add(work0);
    const lease = (try log.claim(permit(@splat(5)), 10, 20)).?;
    const result: w.Result = .{ .artifact = @splat(8), .evidence = @splat(9) };
    try t.expectEqual(w.Submission.recorded_unverified, try log.submit(lease, result, 11));
    const prior_seq = log.state.seq;
    const prior_head = log.state.last_hash;
    const size = (try tmp.dir.statFile(t.io, "polls.bin", .{})).size;
    try t.expectEqual(@as(?w.Lease, null), try log.claim(permit(@splat(5)), 11, 20));
    try t.expectEqual(w.Submission.duplicate, try log.submit(lease, result, 11));
    try t.expectError(error.NotAllowed, log.claim(permit(@splat(5)), 12, 0));
    try t.expectError(error.ConflictingDuplicate, log.submit(lease, .{ .artifact = @splat(7), .evidence = @splat(9) }, 12));
    try t.expectEqual(@as(u64, 11), log.state.book.last_tick);
    try t.expectEqual(prior_seq, log.state.seq);
    try t.expectEqual(prior_head, log.state.last_hash);
    try t.expectEqual(size, (try tmp.dir.statFile(t.io, "polls.bin", .{})).size);
    try t.expectEqual(@as(?w.Lease, null), try log.claim(permit(@splat(5)), 12, 20));
    try t.expectEqual(prior_seq + 1, log.state.seq);
    try t.expectEqual(w.Submission.duplicate, try log.submit(lease, result, 13));
    try t.expectEqual(prior_seq + 2, log.state.seq);
    try t.expectError(error.ClockRewind, log.submit(lease, result, 12));
    try t.expectEqual(@as(u64, 13), log.state.book.last_tick);
}


test "bounded producer batch shares live credit and produces ordinary exact log frames" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const queue: w.Digest = @splat(17);
    var serial = try s.LocalLog(4).createBound(a, t.io, tmp.dir, "serial-credit.bin", policy, queue);
    defer serial.close();
    var batch = try s.LocalLog(4).createBound(a, t.io, tmp.dir, "batch-credit.bin", policy, queue);
    defer batch.close();
    for (0..4) |i| {
        var item = work0;
        item.seed = i + 1;
        _ = try serial.add(item);
        _ = try batch.add(item);
    }
    const p = permit(@splat(5));
    // Ordinary legacy lease precedes the opt-in credit mode.
    try t.expectEqual(try serial.claim(p, 1, 10), try batch.claim(p, 1, 10));
    const before_seq = batch.state.seq;
    const before_hash = batch.state.last_hash;
    const before_size = (try batch.file.stat(t.io)).size;
    const limit: w.ClaimCredit = .{ .max_live = 3, .max_receipt_bytes = 3 * work0.receipt_bytes };
    try t.expectError(error.InvalidClaimBatch, batch.claimBatchWithCredit(p, 2, 10, 0, limit));
    try t.expectError(error.InvalidClaimBatch, batch.claimBatchWithCredit(p, 2, 10, s.max_claim_batch + 1, limit));
    // The first two scratch claims fit, the third does not. No prefix ACK/write.
    try t.expectError(error.ClaimCreditExhausted, batch.claimBatchWithCredit(p, 2, 10, 3, limit));
    try t.expectEqual(before_seq, batch.state.seq);
    try t.expectEqual(before_hash, batch.state.last_hash);
    try t.expectEqual(before_size, (try batch.file.stat(t.io)).size);
    try expectBook(&batch.state.book, &serial.state.book);
    const pair = try batch.claimBatchWithCredit(p, 2, 10, 2, limit);
    try t.expectEqual(@as(usize, 2), pair.len);
    for (pair.leases[0..2]) |lease| try t.expectEqual(lease, try serial.claim(p, 2, 10));
    try t.expectEqual(@as(?w.Lease, null), pair.leases[2]);
    try t.expectError(error.ClaimCreditExhausted, batch.claimWithCredit(p, 2, 10, limit));
    try t.expectError(error.ClaimCreditExhausted, serial.claimWithCredit(p, 2, 10, limit));
    // Use a different worker for the last available lease; no-work at same
    // tick returns exactly the same null/no added bytes as serial polling.
    const other = permit(@splat(6));
    const tail = try batch.claimBatchWithCredit(other, 2, 10, 4, limit);
    try t.expectEqual(@as(usize, 1), tail.len);
    try t.expectEqual(tail.leases[0], try serial.claim(other, 2, 10));
    for (0..3) |_| try t.expectEqual(@as(?w.Lease, null), try serial.claim(other, 2, 10));
    const empty = try batch.claimBatchWithCredit(other, 3, 10, 2, limit);
    try t.expectEqual(@as(usize, 0), empty.len);
    for (0..2) |_| try t.expectEqual(@as(?w.Lease, null), try serial.claim(other, 3, 10));
    try t.expectEqual(serial.state.seq, batch.state.seq);
    try t.expectEqual(serial.state.last_hash, batch.state.last_hash);
    try expectBook(&batch.state.book, &serial.state.book);
    const n = (try batch.file.stat(t.io)).size;
    try t.expectEqual(n, (try serial.file.stat(t.io)).size);
    const actual = try a.alloc(u8, @intCast(n));
    defer a.free(actual);
    const expected = try a.alloc(u8, @intCast(n));
    defer a.free(expected);
    try t.expectEqual(n, @as(u64, @intCast(try batch.file.readPositionalAll(t.io, actual, 0))));
    try t.expectEqual(n, @as(u64, @intCast(try serial.file.readPositionalAll(t.io, expected, 0))));
    try t.expectEqualSlices(u8, expected, actual);
}
