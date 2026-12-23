//! Opt-in matched server-side authentication with exact durable manifest.
//! Both arms verify a signed pull and signed result, retain the signed result,
//! New owner also syncs and checks the manifest before returning. Signing/setup excluded.
const std = @import("std");
const w = @import("hive_work_protocol.zig");
const c = @import("hive_crypto.zig");
const r = @import("hive_result_receipt.zig");
const h = @import("hive_pull_auth.zig");
const l = @import("hive_work_log.zig");
const s = @import("hive_work_log_local.zig");
const d = @import("hive_work_durable.zig");
const a = @import("hive_authenticated_log.zig");
const m = @import("hive_local_manifest.zig");
const q = @import("hive_result_quorum.zig");
const j = @import("hive_journal.zig");
const t = std.testing;
const policy: w.Policy = .{ .enabled = true };
const queue: w.Digest = @splat(8);
const work0: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = q.envelope_bytes };
const result: w.Result = .{ .artifact = @splat(11), .evidence = @splat(12) };
fn nanos() i96 {
    return std.Io.Clock.awake.now(t.io).toNanoseconds();
}
fn run(comptime cap: usize) !void {
    const alloc = t.allocator;
    const key = try c.generateDeterministic(@splat(1));
    const worker: r.Worker = .{ .id = c.keyIdFromPublicKey(key.public_key), .public_key = c.publicKeyB64(key.public_key) };
    const pins = [_]r.Worker{worker};
    const permit: w.LocalPermit = .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .peer = worker.id, .env = work0.env, .local_model = work0.model };
    var state: l.Replay(cap) = .{ .last_hash = try l.boundGenesis(queue) };
    var event_bytes: std.ArrayList(u8) = .empty;
    defer event_bytes.deinit(alloc);
    for (0..cap) |i| {
        var work = work0;
        work.seed = i + 1;
        const frame = try l.encode(state.seq + 1, state.last_hash, 0, policy, .{ .add = work });
        state = try state.applied(alloc, policy, &frame);
        try event_bytes.appendSlice(alloc, &frame);
    }
    const snapshot = try w.checkpoint(cap, &state.book, alloc);
    defer alloc.free(snapshot);
    for (0..6) |round| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
        defer alloc.free(root);
        const path = try std.fs.path.join(alloc, &.{ root, "snapshot.bin" });
        defer alloc.free(path);
        const prefix = try std.fs.path.join(alloc, &.{ root, "log-receipts" });
        defer alloc.free(prefix);
        try j.writePrivateCheckpoint(t.io, path, snapshot);
        {
            const f = try tmp.dir.createFile(t.io, "log.bin", .{ .exclusive = true, .truncate = false });
            defer f.close(t.io);
            try f.writeStreamingAll(t.io, &try s.boundHeader(queue));
            try f.writeStreamingAll(t.io, event_bytes.items);
            try f.sync(t.io);
        }
        var old = try d.Local(cap).open(alloc, t.io, path, policy, 0);
        const manifest_path = try std.fs.path.join(alloc, &.{ root, "manifest.bin" });
        defer alloc.free(manifest_path);
        const manifest = try m.Manifest.init(queue, @splat(0), state.seq, state.book.last_tick, state.last_hash, "log.bin");
        try j.writePrivateCheckpoint(t.io, manifest_path, &manifest.encode());
        var new = try m.Owner(cap).open(alloc, t.io, tmp.dir, manifest_path, policy, queue, state.seq, 0, state.last_hash);
        defer new.close();
        // One live assignment is sufficient for the matched claim/submit
        // loop. Configuration is setup, never included in its timed arm.
        try new.configureProducerCredit(.{ .max_live = 1, .max_receipt_bytes = work0.receipt_bytes });
        var challenges = [2]h.Challenges(1){
            try h.Challenges(1).initForTesting(queue, @splat(20)),
            try h.Challenges(1).initForTesting(queue, @splat(21)),
        };
        defer for (&challenges) |*book| book.deinit();
        var durations: [2]i96 = @splat(0);
        for (0..4) |pair| {
            const now: u64 = @as(u64, @intCast(pair)) * 3 + 1;
            var obtained: [2]w.Lease = undefined;
            for (0..2) |arm| {
                const idx = (arm + round + pair) % 2;
                const challenge = try challenges[idx].issue(policy, &pins, worker.id, now, 25);
                const pull = try h.signPull(.{ .coordinator = queue, .nonce = challenge.nonce, .peer = worker.id, .env = work0.env, .model = work0.model, .ttl = 20 }, key);
                var start = nanos();
                const lease = if (idx == 0)
                    (try challenges[idx].claimLocal(cap, &old, policy, permit, &pins, &pull, now)).?
                else
                    (try new.claim(1, &challenges[idx], permit, &pins, &pull, now)).?;
                durations[idx] += nanos() - start;
                obtained[idx] = lease;
                if (idx == 0) {
                    const signed = try r.encodeSigned(.{ .lease = lease, .result = result }, key);
                    start = nanos();
                    try t.expectEqual(w.Submission.recorded_unverified, try r.submitLocal(cap, &old, policy, &pins, &signed, now + 1));
                } else {
                    const signed = try a.sign(.{ .queue = queue, .inner = .{ .lease = lease, .result = result } }, key);
                    start = nanos();
                    try t.expectEqual(w.Submission.recorded_unverified, try new.submit(prefix, &pins, &signed, now + 1));
                }
                durations[idx] += nanos() - start;
            }
            try t.expectEqual(obtained[0], obtained[1]);
        }
        const one = try w.checkpoint(cap, &old.state, alloc);
        defer alloc.free(one);
        const two = try w.checkpoint(cap, &new.log.state.book, alloc);
        defer alloc.free(two);
        try t.expectEqualSlices(u8, one, two);
        std.debug.print("queue={d},round={d},snapshot_signed_ns={d},manifest_signed_ns={d}\n", .{ cap, round, durations[0], durations[1] });
    }
}
test "matched signed local admission and explicit manifest acknowledgement" {
    try run(16);
    try run(256);
    try run(1024);
}
