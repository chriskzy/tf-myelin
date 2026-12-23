const std = @import("std");
const w = @import("hive_work_protocol.zig");
const c = @import("hive_crypto.zig");
const r = @import("hive_result_receipt.zig");
const h = @import("hive_pull_auth.zig");
const a = @import("hive_authenticated_log.zig");
const q = @import("hive_result_quorum.zig");
const l = @import("hive_work_log_local.zig");
const j = @import("hive_journal.zig");
const m = @import("hive_local_manifest.zig");
const t = std.testing;
const policy: w.Policy = .{ .enabled = true };
const queue: w.Digest = @splat(21);
const work: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = q.envelope_bytes };
fn pin(key: c.MLDSA65.KeyPair) r.Worker {
    return .{ .id = c.keyIdFromPublicKey(key.public_key), .public_key = c.publicKeyB64(key.public_key) };
}
fn permit(id: w.Digest) w.LocalPermit {
    return .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .peer = id, .env = work.env, .local_model = work.model };
}
test "canonical small manifest rejects every mutated byte and unsafe names" {
    const genesis = try @import("hive_work_log.zig").boundGenesis(queue);
    const x = try m.Manifest.init(queue, @splat(0), 0, 0, genesis, "segment-1.bin");
    var bytes = x.encode();
    try t.expectEqual(@as(usize, 282), bytes.len);
    try t.expectEqual(x, try m.Manifest.decode(&bytes));
    for (0..bytes.len) |i| {
        bytes[i] ^= 1;
        if (m.Manifest.decode(&bytes)) |_| return error.MutantAccepted else |_| {}
        bytes[i] ^= 1;
    }
    for (1..bytes.len) |n| try t.expectError(error.InvalidManifest, m.Manifest.decode(bytes[0..n]));
    try t.expectError(error.UnsafePath, m.Manifest.init(queue, @splat(0), 0, 0, genesis, "../bad"));
    try t.expectError(error.InvalidManifest, m.Manifest.init(queue, @splat(4), 0, 0, genesis, "x"));
}

test "manifest owner durably acknowledges signed work and rotates/reopens under exact trusted head" {
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const manifest_path = try std.fs.path.join(alloc, &.{ root, "manifest.bin" });
    defer alloc.free(manifest_path);
    const prefix = try std.fs.path.join(alloc, &.{ root, "receipts" });
    defer alloc.free(prefix);
    try t.expectError(error.UnsafePath, m.Owner(2).create(alloc, t.io, tmp.dir, manifest_path, "manifest.bin", policy, queue));
    try t.expectError(error.FileNotFound, tmp.dir.statFile(t.io, "manifest.bin", .{}));
    var owner = try m.Owner(2).create(alloc, t.io, tmp.dir, manifest_path, "one.bin", policy, queue);
    var live = true;
    defer if (live) owner.close();
    try t.expectError(error.ManifestExists, m.Owner(2).create(alloc, t.io, tmp.dir, manifest_path, "duplicate.bin", policy, queue));
    _ = try owner.add(work);
    try t.expectEqual(@as(u64, 1), owner.manifest.seq);
    const key = try c.generateDeterministic(@splat(1));
    const pins = [_]r.Worker{pin(key)};
    var challenges = try h.Challenges(1).initForTesting(queue, @splat(5));
    defer challenges.deinit();
    const challenge = try challenges.issue(policy, &pins, pins[0].id, 1, 10);
    const pull = try h.signPull(.{ .coordinator = queue, .nonce = challenge.nonce, .peer = pins[0].id, .env = work.env, .model = work.model, .ttl = 20 }, key);
    const lease = (try owner.claim(1, &challenges, permit(pins[0].id), &pins, &pull, 2)).?;
    try t.expectEqual(@as(u64, 2), owner.manifest.seq);
    const signed = try a.sign(.{ .queue = queue, .inner = .{ .lease = lease, .result = .{ .artifact = @splat(8), .evidence = @splat(9) } } }, key);
    try t.expectEqual(w.Submission.recorded_unverified, try owner.submit(prefix, &pins, &signed, 3));
    try t.expectEqual(@as(u64, 3), owner.manifest.seq);
    const old = try j.readPrivateCheckpoint(alloc, t.io, manifest_path);
    defer alloc.free(old);
    try t.expectEqual(owner.manifest, try m.Manifest.decode(old));
    // A manifest cannot overwrite its own active segment path.
    try t.expectError(error.UnsafePath, owner.rotate("manifest.bin"));
    // Atomic rotation commits a new manifest before thawing the log.
    try owner.rotate("two.bin");
    try t.expectEqual(@as(u64, 3), owner.manifest.seq);
    try t.expectEqualStrings("two.bin", owner.manifest.name());
    try t.expect(owner.log.pending_anchor == null);
    try t.expectEqual(w.Submission.duplicate, try owner.submit(prefix, &pins, &signed, 4));
    const before = owner.manifest;
    owner.close();
    live = false;
    try t.expectError(error.ManifestHeadMismatch, m.Owner(2).open(alloc, t.io, tmp.dir, manifest_path, policy, queue, before.seq, 4, @splat(0)));
    try t.expectError(error.WrongCoordinator, m.Owner(2).open(alloc, t.io, tmp.dir, manifest_path, policy, @splat(22), before.seq, 4, before.head));
    owner = try m.Owner(2).open(alloc, t.io, tmp.dir, manifest_path, policy, queue, before.seq, 4, before.head);
    live = true;
    try t.expectEqual(before.seq + 1, owner.manifest.seq); // synced restart fence
    const recovered = try j.readPrivateCheckpoint(alloc, t.io, manifest_path);
    defer alloc.free(recovered);
    try t.expectEqual(owner.manifest, try m.Manifest.decode(recovered));
    try t.expectEqual(w.Submission.duplicate, try owner.submit(prefix, &pins, &signed, 5));
    const plan = try owner.planForReview(prefix, &.{.{ .worker = pins[0], .fault_domain = @splat(11), .env = work.env }}, work.digest(), @splat(8), @splat(12), 2);
    try t.expectEqual(pins[0].id, plan.producer_id);
}

test "complete log ahead of acknowledged manifest refuses rather than replaying unseen work" {
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const path = try std.fs.path.join(alloc, &.{ root, "manifest.bin" });
    defer alloc.free(path);
    var owner = try m.Owner(2).create(alloc, t.io, tmp.dir, path, "one.bin", policy, queue);
    _ = try owner.add(work);
    const saved = owner.manifest;
    var other = work;
    other.seed = 2;
    // Simulate process interruption after a full synced log frame and before
    // wrapper manifest acknowledgement. This bypass exists only in the test.
    _ = try owner.log.add(other);
    const size = (try tmp.dir.statFile(t.io, "one.bin", .{})).size;
    owner.close();
    try t.expectError(error.LogHeadMismatch, m.Owner(2).open(alloc, t.io, tmp.dir, path, policy, queue, saved.seq, saved.tick, saved.head));
    try t.expectEqual(size, (try tmp.dir.statFile(t.io, "one.bin", .{})).size);
    const current = try j.readPrivateCheckpoint(alloc, t.io, path);
    defer alloc.free(current);
    try t.expectEqual(saved, try m.Manifest.decode(current));
}

test "manifest changed before operation poisons owner and cannot acknowledge" {
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const path = try std.fs.path.join(alloc, &.{ root, "manifest.bin" });
    defer alloc.free(path);
    var owner = try m.Owner(2).create(alloc, t.io, tmp.dir, path, "one.bin", policy, queue);
    defer owner.close();
    const before = (try tmp.dir.statFile(t.io, "one.bin", .{})).size;
    try j.writePrivateCheckpoint(t.io, path, &.{0xab});
    try t.expectError(error.ManifestChanged, owner.add(work));
    try t.expectError(error.PoisonedLog, owner.add(work));
    try t.expectEqual(before, (try tmp.dir.statFile(t.io, "one.bin", .{})).size);
}

test "rotation crash boundaries keep either exact old or verified new manifest, never untrusted auto adoption" {
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const path = try std.fs.path.join(alloc, &.{ root, "manifest.bin" });
    defer alloc.free(path);
    var owner = try m.Owner(2).create(alloc, t.io, tmp.dir, path, "one.bin", policy, queue);
    var live = true;
    defer if (live) owner.close();
    _ = try owner.add(work);
    const old = owner.manifest;
    _ = try owner.log.prepareRotation(tmp.dir, "orphan.bin"); // pre-publication interruption
    owner.close();
    live = false;
    owner = try m.Owner(2).open(alloc, t.io, tmp.dir, path, policy, queue, old.seq, old.tick, old.head);
    live = true;
    try t.expectEqualStrings("one.bin", owner.manifest.name());
    try t.expectEqual(old.seq + 1, owner.manifest.seq);
    _ = try tmp.dir.statFile(t.io, "orphan.bin", .{}); // no deletion
    const anchor = try owner.log.prepareRotation(tmp.dir, "two.bin");
    const next = try m.Manifest.init(queue, anchor, owner.log.state.seq, owner.log.state.book.last_tick, owner.log.state.last_hash, "two.bin");
    // Emulate process interruption after synced manifest publication but
    // before in-process activation. The exact rotated file is recoverable.
    try j.writePrivateCheckpoint(t.io, path, &next.encode());
    owner.close();
    live = false;
    owner = try m.Owner(2).open(alloc, t.io, tmp.dir, path, policy, queue, next.seq, next.tick, next.head);
    live = true;
    try t.expectEqualStrings("two.bin", owner.manifest.name());
    try t.expectEqual(next.seq + 1, owner.manifest.seq);
    try t.expect(owner.log.pending_anchor == null);
}
