//! Opt-in matched host signer + actual owner claim latency comparison.
//! No weights/network/production load or inference throughput measurements.
const std = @import("std");
const w = @import("hive_work_protocol.zig");
const h = @import("hive_pull_auth.zig");
const c = @import("hive_crypto.zig");
const r = @import("hive_result_receipt.zig");
const q = @import("hive_result_quorum.zig");
const m = @import("hive_local_manifest.zig");
const a = @import("hive_owner_ack.zig");
const t = std.testing;
const queue: w.Digest = @splat(11);
const policy: w.Policy = .{ .enabled = true };
const work: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = q.envelope_bytes };

fn nanos() i96 {
    return std.Io.Clock.awake.now(t.io).toNanoseconds();
}
fn cpuNanos() !i96 {
    var stamp: std.c.timespec = undefined;
    if (std.c.clock_gettime(.THREAD_CPUTIME_ID, &stamp) != 0) return error.CpuClockUnavailable;
    return @as(i96, stamp.sec) * 1_000_000_000 + @as(i96, stamp.nsec);
}
fn runPair(grants: usize, round: usize) !void {
    const alloc = t.allocator;
    var tmp_a = t.tmpDir(.{});
    defer tmp_a.cleanup();
    var tmp_b = t.tmpDir(.{});
    defer tmp_b.cleanup();
    const root_a = try tmp_a.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root_a);
    const root_b = try tmp_b.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root_b);
    const path_a = try std.fs.path.join(alloc, &.{ root_a, "owner.manifest" });
    defer alloc.free(path_a);
    const path_b = try std.fs.path.join(alloc, &.{ root_b, "owner.manifest" });
    defer alloc.free(path_b);
    const key = try c.generateDeterministic(@splat(@as(u8, @intCast(round + 21))));
    const id = c.keyIdFromPublicKey(key.public_key);
    const pin: a.OwnerPin = .{ .id = id, .public_key = c.publicKeyB64(key.public_key) };
    const worker = try c.generateDeterministic(@splat(33));
    const peer = c.keyIdFromPublicKey(worker.public_key);
    const pins = [_]r.Worker{.{ .id = peer, .public_key = c.publicKeyB64(worker.public_key) }};
    const permit: w.LocalPermit = .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .peer = peer, .env = work.env, .local_model = work.model };
    var owners = [2]m.Owner(8){
        try m.Owner(8).create(alloc, t.io, tmp_a.dir, path_a, "events.bin", policy, queue),
        try m.Owner(8).create(alloc, t.io, tmp_b.dir, path_b, "events.bin", policy, queue),
    };
    defer for (&owners) |*owner| owner.close();
    for (0..grants) |i| {
        var job = work;
        job.seed = i + 1;
        try t.expectEqual(try owners[0].add(job), try owners[1].add(job));
    }
    for (&owners) |*owner| try owner.configureProducerCredit(.{ .max_live = 8, .max_receipt_bytes = 8 * work.receipt_bytes });
    const setup_start = nanos();
    const setup_cpu_start = try cpuNanos();
    try owners[1].provisionSigner(id, key);
    const provisioning_cpu_ns = (try cpuNanos()) - setup_cpu_start;
    const provisioning_ns = nanos() - setup_start;
    var challenges = [2]h.Challenges(1){
        try h.Challenges(1).initForTesting(queue, @splat(44)),
        try h.Challenges(1).initForTesting(queue, @splat(44)),
    };
    defer for (&challenges) |*book| book.deinit();
    var verifier = [2]a.Verifier(2){
        try a.Verifier(2).init(pin, queue, peer, policy, null),
        try a.Verifier(2).init(pin, queue, peer, policy, null),
    };
    for (0..2) |step| {
        var outputs: [2][a.envelope_bytes]u8 = undefined;
        var durations: [2]i96 = undefined;
        var cpu_durations: [2]i96 = undefined;
        var decoded: [2]a.Receipt = undefined;
        // Counterbalanced order across rounds, grants and same-tick phases.
        for (0..2) |arm| {
            const idx = (round + step + arm) % 2;
            const issue_tick: u64 = if (step == 0) 1 else 2;
            const ch = try challenges[idx].issue(policy, &pins, peer, issue_tick, 10);
            const req: h.BatchPull = .{ .pull = .{ .coordinator = queue, .nonce = ch.nonce, .peer = peer, .env = work.env, .model = work.model, .ttl = 20 }, .count = 8 };
            const signed = try h.signBatchPull(req, worker);
            try verifier[idx].begin(ch, &signed, issue_tick);
            const start = nanos();
            const cpu_start = try cpuNanos();
            outputs[idx] = if (idx == 0)
                try owners[idx].claimBatchSigned(1, &challenges[idx], permit, &pins, &signed, 2, id, key)
            else
                try owners[idx].claimBatchProvisioned(1, &challenges[idx], permit, &pins, &signed, 2, id);
            cpu_durations[idx] = (try cpuNanos()) - cpu_start;
            durations[idx] = nanos() - start;
            decoded[idx] = try verifier[idx].verify(&outputs[idx], 2);
            try t.expectEqual(if (step == 0) grants else 0, decoded[idx].claimed.len);
        }
        try t.expectEqual(decoded[0], decoded[1]);
        try t.expectEqualSlices(u8, &outputs[0], &outputs[1]);
        try t.expectEqual(owners[0].manifest, owners[1].manifest);
        try t.expectEqual((try owners[0].log.file.stat(t.io)).size, (try owners[1].log.file.stat(t.io)).size);
        std.debug.print("claim,{d},{d},{d},{d},{d},{d},{d},{d},{d}\n", .{ grants, round, step, durations[0], durations[1], provisioning_ns, cpu_durations[0], cpu_durations[1], provisioning_cpu_ns });
        if (step == 0) {
            // Isolate same receipt actual sign path; exact output and pinned
            // signature verified outside measured section via prior result.
            var prepared = try a.ProvisionedSigner.prepare(queue, id, key);
            defer prepared.credential.clear();
            var signer_duration: [2]i96 = @splat(0);
            var signer_cpu: [2]i96 = @splat(0);
            for (0..8) |sample| {
                for (0..2) |arm| {
                    const idx = (round + sample + arm) % 2;
                    const start = nanos();
                    const cpu_start = try cpuNanos();
                    var pair = if (idx == 0)
                        try a.validateSigner(id, key)
                    else
                        try prepared.credential.checkedPair(prepared.pin, queue, id);
                    const ack = try a.signTrusted(decoded[0], pair);
                    std.crypto.secureZero(u8, std.mem.asBytes(&pair));
                    signer_cpu[idx] += (try cpuNanos()) - cpu_start;
                    signer_duration[idx] += nanos() - start;
                    try t.expectEqualSlices(u8, &outputs[0], &ack);
                }
            }
            std.debug.print("signer,{d},{d},{d},{d},{d},{d},{d},{d},{d}\n", .{ grants, round, 8, signer_duration[0], signer_duration[1], provisioning_ns, signer_cpu[0], signer_cpu[1], provisioning_cpu_ns });
        }
    }
}

test "matched provisioned and per-call signer actual host ACK latency" {
    std.debug.print("kind,grants,round,step_or_samples,original_ns,provisioned_ns,setup_ns,original_thread_cpu_ns,provisioned_thread_cpu_ns,setup_thread_cpu_ns\n", .{});
    for (0..16) |round| {
        for ([_]usize{ 0, 1, 8 }) |count| try runPair(count, round);
    }
}
