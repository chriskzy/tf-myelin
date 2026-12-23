//! Opt-in local file recovery benchmark. Both arms validate exact head,
//! reconstruct the same queue, and sync an explicit restart fence.
const std = @import("std");
const w = @import("hive_work_protocol.zig");
const l = @import("hive_work_log.zig");
const s = @import("hive_work_log_local.zig");
const t = std.testing;
const policy: w.Policy = .{ .enabled = true };
const work0: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = 3454 };
const paused: w.LocalPermit = .{ .peer = @splat(5), .env = work0.env, .local_model = work0.model, .foreground_busy = true };
fn nanos() i96 {
    return std.Io.Clock.awake.now(t.io).toNanoseconds();
}
fn writeFile(dir: std.Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(t.io, name, .{ .exclusive = true, .truncate = false });
    defer file.close(t.io);
    try file.writeStreamingAll(t.io, bytes);
    try file.sync(t.io);
}
fn run(comptime capacity: usize, history: usize, mixed: bool) !void {
    const a = t.allocator;
    var state: l.Replay(capacity) = .{};
    var full: std.ArrayList(u8) = .empty;
    defer full.deinit(a);
    for (0..capacity) |i| {
        var work = work0;
        work.seed = i + 1;
        const frame = try l.encode(state.seq + 1, state.last_hash, 0, policy, .{ .add = work });
        state = try state.applied(a, policy, &frame);
        try full.appendSlice(a, &frame);
    }
    var now: u64 = 0;
    const result: w.Result = .{ .artifact = @splat(8), .evidence = @splat(9) };
    var claims: [capacity]w.Lease = undefined;
    if (mixed) {
        var active = paused;
        active.consent = true;
        active.foreground_busy = false;
        active.thermal_ok = true;
        active.memory_fit = true;
        for (0..capacity / 2) |i| {
            now += 1;
            var proposed = state.book;
            claims[i] = (try proposed.claim(policy, active, now, 20)).?;
            const claim = try l.encode(state.seq + 1, state.last_hash, now, policy, .{ .claim = .{ .permit = active, .ttl = 20, .expected = claims[i] } });
            state = try state.applied(a, policy, &claim);
            try full.appendSlice(a, &claim);
            now += 1;
            const submission = try l.encode(state.seq + 1, state.last_hash, now, policy, .{ .submit = .{ .lease = claims[i], .result = result, .expected = .recorded_unverified } });
            state = try state.applied(a, policy, &submission);
            try full.appendSlice(a, &submission);
        }
    }
    for (0..history) |i| {
        now += 1;
        const event: l.Event = if (mixed and i % 4 == 0) .{ .submit = .{ .lease = claims[i % (capacity / 2)], .result = result, .expected = .duplicate } } else .{ .claim = .{ .permit = paused, .ttl = 20, .expected = null } };
        const frame = try l.encode(state.seq + 1, state.last_hash, now, policy, event);
        state = try state.applied(a, policy, &frame);
        try full.appendSlice(a, &frame);
    }
    const anchor = try state.anchor(a, policy);
    defer a.free(anchor);
    const trusted = anchor[anchor.len - 32 ..][0..32].*;
    const prefix_len = full.items.len;
    for (0..64) |i| {
        now += 1;
        const event: l.Event = if (mixed and i % 4 == 0) .{ .submit = .{ .lease = claims[i % (capacity / 2)], .result = result, .expected = .duplicate } } else .{ .claim = .{ .permit = paused, .ttl = 20, .expected = null } };
        const frame = try l.encode(state.seq + 1, state.last_hash, now, policy, event);
        state = try state.applied(a, policy, &frame);
        try full.appendSlice(a, &frame);
    }
    const rotated = try a.alloc(u8, 8 + anchor.len + full.items.len - prefix_len);
    defer a.free(rotated);
    std.mem.writeInt(u64, rotated[0..8], anchor.len, .little);
    @memcpy(rotated[8..][0..anchor.len], anchor);
    @memcpy(rotated[8 + anchor.len ..], full.items[prefix_len..]);
    for (0..6) |round| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try writeFile(tmp.dir, "full.bin", full.items);
        try writeFile(tmp.dir, "segment.bin", rotated);
        var timings: [2]i96 = undefined;
        var snapshots: [2][]u8 = undefined;
        for (0..2) |arm| {
            const i = (arm + round) % 2;
            const start = nanos();
            var open = if (i == 0)
                try s.LocalLog(capacity).open(a, t.io, tmp.dir, "full.bin", policy, state.seq, state.book.last_tick, state.last_hash)
            else
                try s.LocalLog(capacity).openSegment(a, t.io, tmp.dir, "segment.bin", policy, trusted, state.seq, state.book.last_tick, state.last_hash);
            timings[i] = nanos() - start;
            defer open.close();
            try t.expectEqual(state.seq + 1, open.state.seq);
            snapshots[i] = try w.checkpoint(capacity, &open.state.book, a);
        }
        defer a.free(snapshots[0]);
        defer a.free(snapshots[1]);
        try t.expectEqualSlices(u8, snapshots[0], snapshots[1]);
        std.debug.print("jobs={d},history={d},mixed={},round={d},full_ns={d},segment_ns={d},full_bytes={d},segment_bytes={d}\n", .{ capacity, history, mixed, round, timings[0], timings[1], full.items.len, rotated.len });
    }
}
test "matched full-history versus anchored segment open" {
    try run(16, 256, false);
    try run(256, 4096, false);
    try run(1024, 8192, false);
    try run(256, 4096, true);
}
