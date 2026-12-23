// Exact paired LocalLog no-effect polling and duplicate lookup vs previous committed source.
const std = @import("std");
const old = @import("before/hive_work_log_local.zig");
const new = @import("after/hive_work_log_local.zig");
const ow = @import("before/hive_work_protocol.zig");
const nw = @import("after/hive_work_protocol.zig");
const t = std.testing;
const queue: [32]u8 = @splat(8);
const Result = struct { digest: [32]u8, checkpoint: []u8, duration: i96 };
const repeats = 4096;
fn job(comptime w: type, seed: u64) w.Work {
    return .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = seed, .receipt_bytes = 4096 };
}
fn arm(comptime m: type, comptime w: type, count: usize, duplicate: bool) !Result {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const policy: w.Policy = .{ .enabled = true };
    var log = try m.LocalLog(1024).createBound(a, t.io, tmp.dir, "events.bin", policy, queue);
    defer log.close();
    var batch: [64]w.Work = undefined;
    var i: usize = 0;
    while (i < count) : (i += 64) {
        const n = @min(count - i, 64);
        for (batch[0..n], 0..) |*work, j| {
            work.* = job(w, @intCast(i + j));
            if ((i + j) % (count / 16) == 0) work.model = @splat(@intCast(16 + (i + j) / (count / 16)));
        }
        _ = try log.addBatch(batch[0..n]);
    }
    const p: w.LocalPermit = .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .local_model = @splat(2), .env = @splat(1), .peer = @splat(5) };
    var leases: [16]w.Lease = undefined;
    for (&leases, 0..) |*lease, k| {
        var p2 = p;
        p2.local_model = @splat(@intCast(16 + k));
        lease.* = (try log.claim(p2, 1, 20)).?;
    }
    const result: w.Result = .{ .artifact = @splat(6), .evidence = @splat(7) };
    for (leases) |lease| try t.expectEqual(w.Submission.recorded_unverified, try log.submit(lease, result, 2));
    const seq = log.state.seq;
    const head = log.state.last_hash;
    const size = (try tmp.dir.statFile(t.io, "events.bin", .{})).size;
    const start = std.Io.Clock.awake.now(t.io).toNanoseconds();
    for (0..repeats) |k| {
        const selected = (k *% 13) % leases.len;
        if (duplicate) {
            try t.expectEqual(w.Submission.duplicate, try log.submit(leases[selected], result, 2));
        } else {
            var no_match = p;
            no_match.local_model = @splat(@intCast(90 + selected));
            try t.expectEqual(@as(?w.Lease, null), try log.claim(no_match, 2, 20));
        }
    }
    const duration = std.Io.Clock.awake.now(t.io).toNanoseconds() - start;
    try t.expectEqual(seq, log.state.seq);
    try t.expectEqual(head, log.state.last_hash);
    try t.expectEqual(size, (try tmp.dir.statFile(t.io, "events.bin", .{})).size);
    return .{ .digest = log.state.last_hash, .checkpoint = try w.checkpoint(1024, &log.state.book, a), .duration = duration };
}
fn paired(count: usize, duplicate: bool) !void {
    for (0..12) |round| {
        var a: Result = undefined;
        var b: Result = undefined;
        if (round % 2 == 0) {
            a = try arm(old, ow, count, duplicate);
            b = try arm(new, nw, count, duplicate);
        } else {
            b = try arm(new, nw, count, duplicate);
            a = try arm(old, ow, count, duplicate);
        }
        defer t.allocator.free(a.checkpoint);
        defer t.allocator.free(b.checkpoint);
        try t.expectEqual(a.digest, b.digest);
        try t.expectEqualSlices(u8, a.checkpoint, b.checkpoint);
        std.debug.print("preloaded={d},duplicate={any},round={d},calls={d},old_ns={d},new_ns={d}\n", .{ count, duplicate, round, repeats, a.duration, b.duration });
    }
}
test "exact same tick local log digest index" {
    try paired(128, false);
    try paired(128, true);
    try paired(768, false);
    try paired(768, true);
}
