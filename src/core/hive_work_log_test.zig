const std = @import("std");
const w = @import("hive_work_protocol.zig");
const l = @import("hive_work_log.zig");
const t = std.testing;
const policy: w.Policy = .{ .enabled = true };
const work0: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = 3454 };
const R = l.Replay(4);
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
fn apply(log: *std.ArrayList(u8), state: *R, now: u64, ev: l.Event, expected: *const w.Book(4)) !void {
    const a = t.allocator;
    const bytes = try l.encode(state.seq + 1, state.last_hash, now, policy, ev);
    state.* = try state.applied(a, policy, &bytes);
    try log.appendSlice(a, &bytes);
    const replay = try R.replay(a, policy, log.items, state.seq, expected.last_tick, state.last_hash);
    try expectBook(&replay.book, expected);
    try expectBook(&state.book, expected);
}

test "delta log replay equals independent queue state through expiry, restart, dedup and poll" {
    const a = t.allocator;
    var log: std.ArrayList(u8) = .empty;
    defer log.deinit(a);
    var ref: w.Book(4) = .{};
    var state: R = .{};
    var work1 = work0;
    work1.seed = 2;
    _ = try ref.add(work0, policy);
    try apply(&log, &state, 0, .{ .add = work0 }, &ref);
    _ = try ref.add(work1, policy);
    try apply(&log, &state, 0, .{ .add = work1 }, &ref);
    _ = try ref.add(work0, policy);
    try apply(&log, &state, 0, .{ .add = work0 }, &ref);
    const first = try ref.claim(policy, permit(@splat(5)), 1, 10);
    try apply(&log, &state, 1, .{ .claim = .{ .permit = permit(@splat(5)), .ttl = 10, .expected = first } }, &ref);
    const second = try ref.claim(policy, permit(@splat(6)), 2, 8);
    try apply(&log, &state, 2, .{ .claim = .{ .permit = permit(@splat(6)), .ttl = 8, .expected = second } }, &ref);
    const none = try ref.claim(policy, permit(@splat(5)), 3, 5);
    try t.expectEqual(@as(?w.Lease, null), none);
    try apply(&log, &state, 3, .{ .claim = .{ .permit = permit(@splat(5)), .ttl = 5, .expected = none } }, &ref);
    const retry = try ref.claim(policy, permit(@splat(7)), 10, 5);
    try t.expectEqual(second.?.task, retry.?.task);
    try t.expectEqual(second.?.epoch + 1, retry.?.epoch);
    try apply(&log, &state, 10, .{ .claim = .{ .permit = permit(@splat(7)), .ttl = 5, .expected = retry } }, &ref);
    const res: w.Result = .{ .artifact = @splat(8), .evidence = @splat(9) };
    const accepted = try ref.submit(retry.?, res, 10);
    try apply(&log, &state, 10, .{ .submit = .{ .lease = retry.?, .result = res, .expected = accepted } }, &ref);
    // Restart fences outstanding first lease but retains accepted-result identity.
    const checkpoint = try w.checkpoint(4, &ref, a);
    defer a.free(checkpoint);
    ref = try w.restore(4, checkpoint, policy, 10);
    try apply(&log, &state, 10, .{ .restart = {} }, &ref);
    try t.expectError(error.StaleLease, state.applied(a, policy, &try l.encode(state.seq + 1, state.last_hash, 11, policy, .{ .submit = .{ .lease = first.?, .result = res, .expected = .recorded_unverified } })));
    const new_first = try ref.claim(policy, permit(@splat(7)), 11, 9);
    try t.expectEqual(first.?.task, new_first.?.task);
    try t.expectEqual(first.?.epoch + 1, new_first.?.epoch);
    try apply(&log, &state, 11, .{ .claim = .{ .permit = permit(@splat(7)), .ttl = 9, .expected = new_first } }, &ref);
    const duplicate = try ref.submit(retry.?, res, 12);
    try t.expectEqual(w.Submission.duplicate, duplicate);
    try apply(&log, &state, 12, .{ .submit = .{ .lease = retry.?, .result = res, .expected = duplicate } }, &ref);
    try t.expectEqual(@as(usize, 278), l.record_bytes);
    try t.expectError(error.LogRollback, R.replay(a, policy, log.items[0 .. log.items.len - l.record_bytes], state.seq, 0, null));
    try t.expectError(error.LogHeadMismatch, R.replay(a, policy, log.items, 0, 0, @splat(3)));
    var tightened = policy;
    tightened.max_tile = 128;
    try t.expectError(error.LogPolicyMismatch, R.replay(a, tightened, log.items, 0, 0, null));
}

test "log refuses malformed framing, tampered transitions, wrong sequence and rollback" {
    const a = t.allocator;
    const state: R = .{};
    const add = try l.encode(1, state.last_hash, 0, policy, .{ .add = work0 });
    const next = try state.applied(a, policy, &add);
    for (0..add.len) |i| {
        var bad = add;
        bad[i] ^= 1;
        if (state.applied(a, policy, &bad)) |_| return error.MutantAccepted else |_| {}
    }
    for (1..add.len) |i| try t.expectError(error.CorruptLogTail, R.replay(a, policy, add[0..i], 0, 0, null));
    try t.expectError(error.LogSequence, next.applied(a, policy, &add));
    const wrong = try l.encode(2, @splat(9), 0, policy, .{ .add = work0 });
    try t.expectError(error.LogSequence, next.applied(a, policy, &wrong));
    const gap = try l.encode(3, next.last_hash, 0, policy, .{ .add = work0 });
    try t.expectError(error.LogSequence, next.applied(a, policy, &gap));
    const invented = try l.encode(2, next.last_hash, 1, policy, .{ .claim = .{ .permit = permit(@splat(5)), .ttl = 10, .expected = null } });
    try t.expectError(error.LogTransition, next.applied(a, policy, &invented));
    // A forged but internally hash-consistent transition is still checked.
    try t.expectError(error.InvalidLogRecord, next.applied(a, policy, &try l.encode(2, next.last_hash, 1, policy, .{ .add = work0 })));
    try t.expectError(error.LogTransition, l.encode(2, next.last_hash, 1, policy, .{ .claim = .{ .permit = permit(@splat(5)), .ttl = 10, .expected = .{ .task = work0.digest(), .peer = @splat(6), .epoch = 1, .expires = 11 } } }));
    const one = try w.checkpoint(4, &next.book, a);
    defer a.free(one);
    try t.expectEqual(@as(usize, 1), next.book.len);
}

test "full catalogue wire bytes per transition stay constant" {
    const a = t.allocator;
    var book: w.Book(1024) = .{};
    for (0..1024) |i| {
        var work = work0;
        work.seed = i + 1;
        _ = try book.add(work, policy);
    }
    const snapshot = try w.checkpoint(1024, &book, a);
    defer a.free(snapshot);
    try t.expectEqual(@as(usize, 284724), snapshot.len);
    try t.expect(snapshot.len / l.record_bytes > 1023);
}

test "trusted segment anchor preserves live queue, sequence and exact replay" {
    const a = t.allocator;
    var ref: w.Book(4) = .{};
    var whole: R = .{};
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(a);
    _ = try ref.add(work0, policy);
    try apply(&bytes, &whole, 0, .{ .add = work0 }, &ref);
    var work1 = work0;
    work1.seed += 1;
    _ = try ref.add(work1, policy);
    try apply(&bytes, &whole, 0, .{ .add = work1 }, &ref);
    const first = try ref.claim(policy, permit(@splat(5)), 1, 20);
    try apply(&bytes, &whole, 1, .{ .claim = .{ .permit = permit(@splat(5)), .ttl = 20, .expected = first } }, &ref);
    const anchor = try whole.anchor(a, policy);
    defer a.free(anchor);
    const trust = anchor[anchor.len - 32 ..][0..32].*;
    var rotated = try R.fromAnchor(policy, anchor, trust);
    try t.expectEqual(whole.seq, rotated.base_seq);
    try expectBook(&rotated.book, &whole.book);
    const result: w.Result = .{ .artifact = @splat(8), .evidence = @splat(9) };
    // A checkpoint rotation in the same coordinator preserves live leases.
    const status = try ref.submit(first.?, result, 2);
    const f1 = try l.encode(whole.seq + 1, whole.last_hash, 2, policy, .{ .submit = .{ .lease = first.?, .result = result, .expected = status } });
    try apply(&bytes, &whole, 2, .{ .submit = .{ .lease = first.?, .result = result, .expected = status } }, &ref);
    rotated = try rotated.applied(a, policy, &f1);
    const second = try ref.claim(policy, permit(@splat(6)), 3, 30);
    const f2 = try l.encode(whole.seq + 1, whole.last_hash, 3, policy, .{ .claim = .{ .permit = permit(@splat(6)), .ttl = 30, .expected = second } });
    try apply(&bytes, &whole, 3, .{ .claim = .{ .permit = permit(@splat(6)), .ttl = 30, .expected = second } }, &ref);
    rotated = try rotated.applied(a, policy, &f2);
    const tail = f1 ++ f2;
    const replayed = try R.replaySegment(a, policy, anchor, trust, &tail, whole.seq, 3, whole.last_hash);
    try expectBook(&replayed.book, &whole.book);
    try expectBook(&rotated.book, &whole.book);
    try t.expectEqual(whole.last_hash, replayed.last_hash);
    // Reopening with explicit restart must still fence the live second lease.
    const restart = try l.encode(rotated.seq + 1, rotated.last_hash, 3, policy, .{ .restart = {} });
    rotated = try rotated.applied(a, policy, &restart);
    try t.expectError(error.StaleLease, rotated.applied(a, policy, &try l.encode(rotated.seq + 1, rotated.last_hash, 4, policy, .{ .submit = .{ .lease = second.?, .result = result, .expected = .recorded_unverified } })));
    try t.expectError(error.LogRollback, R.replaySegment(a, policy, anchor, trust, &f1, whole.seq, 0, null));
    try t.expectError(error.LogHeadMismatch, R.replaySegment(a, policy, anchor, trust, &tail, 0, 0, @splat(1)));
    try t.expectError(error.LogSequence, R.replaySegment(a, policy, anchor, trust, &f2, 0, 0, null));
    try t.expectError(error.CorruptLogTail, R.replaySegment(a, policy, anchor, trust, tail[0 .. tail.len - 1], 0, 0, null));
    var other_policy = policy;
    other_policy.max_tile += 1;
    try t.expectError(error.LogPolicyMismatch, R.fromAnchor(other_policy, anchor, trust));
    try t.expectError(error.LogPolicyMismatch, rotated.anchor(a, other_policy));
    const policy_change = try l.encode(rotated.seq + 1, rotated.last_hash, 0, other_policy, .{ .add = work0 });
    try t.expectError(error.LogPolicyMismatch, rotated.applied(a, other_policy, &policy_change));
    try t.expectError(error.AnchorMismatch, R.fromAnchor(policy, anchor, @splat(0)));
    for (anchor, 0..) |byte, i| {
        anchor[i] = byte ^ 1;
        if (R.fromAnchor(policy, anchor, trust)) |_| return error.MutantAccepted else |_| {}
        anchor[i] = byte;
    }
}

test "new segment bounds by local records without resetting the global sequence" {
    const a = t.allocator;
    var state: R = .{};
    const first = try l.encode(1, state.last_hash, 0, policy, .{ .add = work0 });
    state = try state.applied(a, policy, &first);
    state.seq = l.max_records;
    state.last_hash = @splat(3);
    const next = try l.encode(state.seq + 1, state.last_hash, 0, policy, .{ .add = work0 });
    try t.expectError(error.LogSequence, state.applied(a, policy, &next));
    const anchor = try state.anchor(a, policy);
    defer a.free(anchor);
    const trust = anchor[anchor.len - 32 ..][0..32].*;
    const start = try R.fromAnchor(policy, anchor, trust);
    const advanced = try start.applied(a, policy, &next);
    try t.expectEqual(l.max_records + 1, advanced.seq);
    try t.expectEqual(l.max_records, advanced.base_seq);
    var overflow = advanced;
    overflow.seq = std.math.maxInt(u64);
    try t.expectError(error.LogSequence, overflow.applied(a, policy, &next));
}
