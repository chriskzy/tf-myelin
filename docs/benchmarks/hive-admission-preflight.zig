// Staged by run-hive-admission-preflight.py with exact old and candidate modules.
const std = @import("std");
const old = @import("before/hive_local_manifest.zig");
const new = @import("after/hive_local_manifest.zig");
const ow = @import("before/hive_work_protocol.zig");
const nw = @import("after/hive_work_protocol.zig");
const t = std.testing;
const queue: [32]u8 = @splat(8);
const rounds = 16;
const Result = struct { digest: [32]u8, key_hash: [32]u8, checkpoint: []u8, duration: i96 };
fn work(comptime w: type, seed: u64) w.Work {
    return .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32,4096,0,0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = seed, .receipt_bytes = 4096 };
}
fn fill(comptime w: type, buf: []w.Work, start: usize) void {
    for (buf, 0..) |*job, i| job.* = work(w, @intCast(start+i));
}
fn arm(comptime m: type, comptime w: type, initial: usize, count: usize, duplicate: bool, round: usize) !Result {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", a);
    defer a.free(root);
    const path = try std.fs.path.join(a, &.{ root, "owner.manifest" });
    defer a.free(path);
    const policy: w.Policy = .{ .enabled = true };
    var owner = try m.Owner(1024).create(a, t.io, tmp.dir, path, "events.bin", policy, queue);
    defer owner.close();
    var batch: [64]w.Work = undefined;
    var i: usize = 0;
    while (i < initial) : (i += 64) {
        const n = @min(initial-i,64);
        fill(w, batch[0..n], i);
        _ = try owner.addBatch(batch[0..n]);
    }
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    fill(w, batch[0..count], if (duplicate) (round*7) % (initial-count+1) else initial);
    const start = std.Io.Clock.awake.now(t.io).toNanoseconds();
    // Both implementations perform exactly the same old/new lookup and durable
    // acknowledgement; all-duplicate calls must leave the manifest untouched.
    const out = try owner.addBatch(batch[0..count]);
    const duration = std.Io.Clock.awake.now(t.io).toNanoseconds() - start;
    try t.expectEqual(count, out.len);
    for (out.keys[0..count],batch[0..count]) |key,job| {
        try t.expectEqual(job.digest(),key);
        hash.update(&key);
    }
    try t.expectEqual(initial + if (duplicate) @as(usize,0) else count, @as(usize,@intCast(owner.manifest.seq)));
    const checkpoint = try w.checkpoint(1024, &owner.log.state.book, a);
    return .{ .digest=owner.manifest.head,.checkpoint=checkpoint,.key_hash=hash.finalResult(),.duration=duration };
}
fn paired(initial: usize, count: usize, duplicate: bool) !void {
    for (0..rounds) |round| {
        var a: Result = undefined;
        var b: Result = undefined;
        if (round%2 == 0) {
            a = try arm(old,ow,initial,count,duplicate,round);
            b = try arm(new,nw,initial,count,duplicate,round);
        } else {
            b = try arm(new,nw,initial,count,duplicate,round);
            a = try arm(old,ow,initial,count,duplicate,round);
        }
        defer t.allocator.free(a.checkpoint);
        defer t.allocator.free(b.checkpoint);
        try t.expectEqual(a.digest,b.digest);
        try t.expectEqual(a.key_hash,b.key_hash);
        try t.expectEqualSlices(u8,a.checkpoint,b.checkpoint);
        std.debug.print("preloaded={d},count={d},duplicate={any},round={d},old_ns={d},new_ns={d}\n", .{initial,count,duplicate,round,a.duration,b.duration});
    }
}
test "exact local durable preflight benchmark" {
    try paired(128,1,false);
    try paired(128,64,false);
    try paired(768,64,false);
    try paired(768,64,true);
}
