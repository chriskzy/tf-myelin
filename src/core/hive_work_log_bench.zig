//! Opt-in local disk benchmark; not a default test or fleet throughput claim.
//! Both arms call sync for each measured transition; prefixes are prebuilt.
const std = @import("std");
const w = @import("hive_work_protocol.zig");
const l = @import("hive_work_log.zig");
const s = @import("hive_work_log_local.zig");
const d = @import("hive_work_durable.zig");
const jr = @import("hive_journal.zig");
const t = std.testing;
const policy: w.Policy = .{ .enabled = true };
const work0: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = 3454 };
const permit: w.LocalPermit = .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .peer = @splat(5), .env = work0.env, .local_model = work0.model };
const pairs = 8;
const rounds = 6;
fn nanos() i96 {
    return std.Io.Clock.awake.now(t.io).toNanoseconds();
}
fn run(comptime capacity: usize, n: usize) !void {
    const a = t.allocator;
    var initial: w.Book(capacity) = .{};
    var replay: l.Replay(capacity) = .{};
    var prefix: std.ArrayList(u8) = .empty;
    defer prefix.deinit(a);
    for (0..n) |i| {
        var work = work0;
        work.seed = i + 1;
        _ = try initial.add(work, policy);
        const frame = try l.encode(replay.seq + 1, replay.last_hash, 0, policy, .{ .add = work });
        replay = try replay.applied(a, policy, &frame);
        try prefix.appendSlice(a, &frame);
    }
    const cp = try w.checkpoint(capacity, &initial, a);
    defer a.free(cp);
    var result_ref: [rounds]i96 = undefined;
    var result_log: [rounds]i96 = undefined;
    for (0..rounds) |round| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const root = try tmp.dir.realPathFileAlloc(t.io, ".", a);
        defer a.free(root);
        const path = try std.fs.path.join(a, &.{ root, "snapshot.bin" });
        defer a.free(path);
        try jr.writePrivateCheckpoint(t.io, path, cp);
        {
            const file = try tmp.dir.createFile(t.io, "events.bin", .{ .exclusive = true, .truncate = false });
            defer file.close(t.io);
            try file.writeStreamingAll(t.io, prefix.items);
            try file.sync(t.io);
        }
        var ref = try d.Local(capacity).open(a, t.io, path, policy, 0);
        var log = try s.LocalLog(capacity).open(a, t.io, tmp.dir, "events.bin", policy, replay.seq, 0, replay.last_hash);
        defer log.close();
        var ref_leases: [pairs]w.Lease = undefined;
        var log_leases: [pairs]w.Lease = undefined;
        for (0..2) |arm| {
            const run_log = (arm + round) % 2 == 1;
            const start = nanos();
            for (0..pairs) |i| {
                const tick: u64 = 1 + @as(u64, @intCast(i)) * 2;
                const result: w.Result = .{ .artifact = @splat(8), .evidence = @splat(9) };
                if (run_log) {
                    const lease = (try log.claim(permit, tick, 20)).?;
                    log_leases[i] = lease;
                    try t.expectEqual(w.Submission.recorded_unverified, try log.submit(lease, result, tick + 1));
                } else {
                    const lease = (try ref.claim(policy, permit, tick, 20)).?;
                    ref_leases[i] = lease;
                    try t.expectEqual(w.Submission.recorded_unverified, try ref.submit(lease, result, tick + 1));
                }
            }
            const elapsed = nanos() - start;
            if (run_log) result_log[round] = elapsed else result_ref[round] = elapsed;
        }
        try t.expectEqual(ref_leases, log_leases);
        const final_ref = try w.checkpoint(capacity, &ref.state, a);
        defer a.free(final_ref);
        const final_log = try w.checkpoint(capacity, &log.state.book, a);
        defer a.free(final_log);
        try t.expectEqualSlices(u8, final_ref, final_log);
        const expected_seq = replay.seq + 1 + 2 * pairs;
        try t.expectEqual(expected_seq, log.state.seq);
        std.debug.print("queue={d},round={d},snapshot_ns={d},log_ns={d},snapshot_write_bytes={d},log_write_bytes={d}\n", .{ n, round, result_ref[round], result_log[round], cp.len * 2 * pairs, l.record_bytes * 2 * pairs });
    }
}
test "paired real synced transition benchmark" {
    try run(16, 16);
    try run(256, 256);
    try run(1024, 1024);
}
