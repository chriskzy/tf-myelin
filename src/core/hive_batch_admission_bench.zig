//! Matched local synced log+manifest catalogue admission. Both arms produce
//! identical canonical frames and commit the exact manifest before returning.
const std = @import("std");
const w = @import("hive_work_protocol.zig");
const m = @import("hive_local_manifest.zig");
const t = std.testing;
const policy: w.Policy = .{ .enabled = true };
const queue: w.Digest = @splat(8);
const work0: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 0, .receipt_bytes = 4096 };
fn jobs(comptime count: usize, start: usize) [count]w.Work {
    var out: [count]w.Work = @splat(work0);
    for (&out, 0..) |*job, i| job.seed = @intCast(start + i);
    return out;
}
fn run(comptime count: usize) !void {
    const alloc = t.allocator;
    const initial_a = jobs(64, 0);
    const initial_b = jobs(64, 64);
    const incoming = jobs(count, 128);
    for (0..8) |round| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
        defer alloc.free(root);
        const path_a = try std.fs.path.join(alloc, &.{ root, "serial.manifest" });
        defer alloc.free(path_a);
        const path_b = try std.fs.path.join(alloc, &.{ root, "batch.manifest" });
        defer alloc.free(path_b);
        var serial = try m.Owner(1024).create(alloc, t.io, tmp.dir, path_a, "serial.bin", policy, queue);
        defer serial.close();
        var batch = try m.Owner(1024).create(alloc, t.io, tmp.dir, path_b, "batch.bin", policy, queue);
        defer batch.close();
        for ([_]*m.Owner(1024){ &serial, &batch }) |owner| {
            _ = try owner.addBatch(&initial_a);
            _ = try owner.addBatch(&initial_b);
        }
        var duration: [2]i96 = @splat(0);
        var a: [count]w.Digest = undefined;
        var b: [count]w.Digest = undefined;
        for (0..2) |arm| {
            const index = (round + arm) % 2;
            const start = std.Io.Clock.awake.now(t.io).toNanoseconds();
            if (index == 0) {
                for (incoming, 0..) |job, i| a[i] = try serial.add(job);
            } else {
                const got = try batch.addBatch(&incoming);
                try t.expectEqual(@as(usize, count), got.len);
                b = got.keys[0..count].*;
            }
            duration[index] = std.Io.Clock.awake.now(t.io).toNanoseconds() - start;
        }
        try t.expectEqualSlices(w.Digest, &a, &b);
        try t.expectEqual(serial.manifest.head, batch.manifest.head);
        try t.expectEqual(serial.manifest.seq, batch.manifest.seq);
        const left = try w.checkpoint(1024, &serial.log.state.book, alloc);
        defer alloc.free(left);
        const right = try w.checkpoint(1024, &batch.log.state.book, alloc);
        defer alloc.free(right);
        try t.expectEqualSlices(u8, left, right);
        std.debug.print("count={d},round={d},serial_ns={d},batch_ns={d}\n", .{ count, round, duration[0], duration[1] });
    }
}
test "bounded matched batch admission" {
    try run(1);
    try run(8);
    try run(32);
    try run(64);
}
