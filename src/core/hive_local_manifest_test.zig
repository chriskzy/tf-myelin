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
    try owner.configureProducerCredit(.{ .max_live = 1, .max_receipt_bytes = work.receipt_bytes });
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
    try t.expect(owner.producer_credit != null);
    try t.expectEqual(w.ClaimCredit{ .max_live = 1, .max_receipt_bytes = work.receipt_bytes }, owner.producer_credit.?);
    try t.expectError(error.ClaimCreditAlreadyConfigured, owner.configureProducerCredit(.{ .max_live = 2, .max_receipt_bytes = 2 * work.receipt_bytes }));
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

test "bounded batch add is byte-identical to sequential, including duplicates, and rejects invalid suffix before mutation" {
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const path_a = try std.fs.path.join(alloc, &.{ root, "one.manifest" });
    defer alloc.free(path_a);
    const path_b = try std.fs.path.join(alloc, &.{ root, "two.manifest" });
    defer alloc.free(path_b);
    var serial = try m.Owner(4).create(alloc, t.io, tmp.dir, path_a, "serial.bin", policy, queue);
    defer serial.close();
    var batch = try m.Owner(4).create(alloc, t.io, tmp.dir, path_b, "batch.bin", policy, queue);
    defer batch.close();
    var other = work;
    other.seed = 2;
    var third = work;
    third.seed = 3;
    const jobs = [_]w.Work{ work, other, work, third };
    var expected: [jobs.len]w.Digest = undefined;
    for (jobs, 0..) |job, i| expected[i] = try serial.add(job);
    const result = try batch.addBatch(&jobs);
    try t.expectEqualSlices(w.Digest, &expected, result.keys[0..result.len]);
    try t.expectEqual(serial.manifest.seq, batch.manifest.seq);
    try t.expectEqual(serial.manifest.head, batch.manifest.head);
    try t.expectEqual(@as(u64, 3), batch.manifest.seq);
    const serial_path = try std.fs.path.join(alloc, &.{ root, "serial.bin" });
    defer alloc.free(serial_path);
    const serial_bytes = try j.readPrivateCheckpoint(alloc, t.io, serial_path);
    defer alloc.free(serial_bytes);
    const batch_path = try std.fs.path.join(alloc, &.{ root, "batch.bin" });
    defer alloc.free(batch_path);
    const batch_bytes = try j.readPrivateCheckpoint(alloc, t.io, batch_path);
    defer alloc.free(batch_bytes);
    try t.expectEqualSlices(u8, serial_bytes, batch_bytes);
    const saved = batch.manifest;
    var fourth = work;
    fourth.seed = 4;
    var fifth = work;
    fifth.seed = 5;
    try t.expectError(error.QueueFull, batch.addBatch(&.{ fourth, fifth }));
    try t.expectEqual(saved, batch.manifest);
    try t.expectEqual(@as(usize, 3), batch.log.state.book.len);
    const current = try j.readPrivateCheckpoint(alloc, t.io, path_b);
    defer alloc.free(current);
    try t.expectEqual(saved, try m.Manifest.decode(current));
    const no_change = try batch.addBatch(&.{ work, work });
    try t.expectEqual(@as(usize, 2), no_change.len);
    for (no_change.keys[no_change.len..]) |key| try t.expectEqual(@as(w.Digest, @splat(0)), key);
    try t.expectEqual(saved, batch.manifest);
    const oversized: [65]w.Work = @splat(work);
    try t.expectError(error.BatchTooLarge, batch.addBatch(&oversized));
    try t.expectEqual(saved, batch.manifest);
}

test "batch acknowledgement has exact restart fence and incomplete manifest refuses all synced new records" {
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const path = try std.fs.path.join(alloc, &.{ root, "manifest.bin" });
    defer alloc.free(path);
    var owner = try m.Owner(8).create(alloc, t.io, tmp.dir, path, "one.bin", policy, queue);
    var live = true;
    defer if (live) owner.close();
    var other = work;
    other.seed = 2;
    _ = try owner.addBatch(&.{ work, other });
    const acknowledged = owner.manifest;
    try t.expectEqual(@as(u64, 2), acknowledged.seq);
    owner.close();
    live = false;
    owner = try m.Owner(8).open(alloc, t.io, tmp.dir, path, policy, queue, acknowledged.seq, acknowledged.tick, acknowledged.head);
    live = true;
    try t.expectEqual(acknowledged.seq + 1, owner.manifest.seq);
    try t.expectEqual(@as(usize, 2), owner.log.state.book.len);
    const before = owner.manifest;
    var third = work;
    third.seed = 3;
    var fourth = work;
    fourth.seed = 4;
    // Full synced batch, but process stops before owner publishes manifest.
    _ = try owner.log.addBatch(&.{ third, fourth });
    try t.expectEqual(before.seq + 2, owner.log.state.seq);
    const size = (try tmp.dir.statFile(t.io, "one.bin", .{})).size;
    owner.close();
    live = false;
    try t.expectError(error.LogHeadMismatch, m.Owner(8).open(alloc, t.io, tmp.dir, path, policy, queue, before.seq, before.tick, before.head));
    try t.expectEqual(size, (try tmp.dir.statFile(t.io, "one.bin", .{})).size);
    const stored = try j.readPrivateCheckpoint(alloc, t.io, path);
    defer alloc.free(stored);
    try t.expectEqual(before, try m.Manifest.decode(stored));
}

test "mandatory owner v1 and signed v2 count share producer credit and manifest acknowledgement" {
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const path = try std.fs.path.join(alloc, &.{ root, "credit-manifest.bin" });
    defer alloc.free(path);
    const prefix = try std.fs.path.join(alloc, &.{ root, "credit-receipts" });
    defer alloc.free(prefix);
    var owner = try m.Owner(6).create(alloc, t.io, tmp.dir, path, "credit-log.bin", policy, queue);
    var live = true;
    defer if (live) owner.close();
    var ids: [6]w.Digest = undefined;
    for (0..6) |i| {
        var item = work;
        item.seed = i + 1;
        ids[i] = try owner.add(item);
    }
    const key = try c.generateDeterministic(@splat(1));
    const pins = [_]r.Worker{pin(key)};
    const p = permit(pins[0].id);
    var challenges = try h.Challenges(1).initForTesting(queue, @splat(48));
    defer challenges.deinit();
    const first = try challenges.issue(policy, &pins, p.peer, 1, 10);
    var request: h.Pull = .{ .coordinator = queue, .nonce = first.nonce, .peer = p.peer, .env = p.env, .model = p.local_model, .ttl = 20 };
    const first_pull = try h.signPull(request, key);
    const first_batch = try h.signBatchPull(.{ .pull = request, .count = 1 }, key);
    const unconfigured_manifest = owner.manifest;
    const unconfigured_size = (try owner.log.file.stat(t.io)).size;
    try t.expectError(error.ClaimCreditNotConfigured, owner.claim(1, &challenges, p, &pins, &first_pull, 1));
    try t.expectError(error.ClaimCreditNotConfigured, owner.claimBatch(1, &challenges, p, &pins, &first_batch, 1));
    try t.expectEqual(unconfigured_manifest, owner.manifest);
    try t.expectEqual(unconfigured_size, (try owner.log.file.stat(t.io)).size);
    const unconfigured_bytes = try j.readPrivateCheckpoint(alloc, t.io, path);
    defer alloc.free(unconfigured_bytes);
    try t.expectEqualSlices(u8, &unconfigured_manifest.encode(), unconfigured_bytes);
    try t.expectError(error.InvalidClaimCredit, owner.configureProducerCredit(.{ .max_live = 0, .max_receipt_bytes = work.receipt_bytes }));
    try t.expectError(error.InvalidClaimCredit, owner.configureProducerCredit(.{ .max_live = 1, .max_receipt_bytes = 0 }));
    try owner.configureProducerCredit(.{ .max_live = 3, .max_receipt_bytes = 3 * work.receipt_bytes });
    // No-configuration refusals did not consume the same signed nonce.
    const legacy = (try owner.claim(1, &challenges, p, &pins, &first_pull, 1)).?;
    try t.expectEqual(ids[0], legacy.task);
    const second = try challenges.issue(policy, &pins, p.peer, 2, 10);
    request.nonce = second.nonce;
    const triple: h.BatchPull = .{ .pull = request, .count = 3 };
    const signed_triple = try h.signBatchPull(triple, key);
    try t.expectEqual(@as(usize, 3479), signed_triple.len);
    try t.expectError(error.ClaimCreditAlreadyConfigured, owner.configureProducerCredit(.{ .max_live = 4, .max_receipt_bytes = 4 * work.receipt_bytes }));
    var bad = signed_triple;
    bad[h.payload_bytes] = 2;
    try t.expectError(error.InvalidSignature, owner.claimBatch(1, &challenges, p, &pins, &bad, 2));
    bad[h.payload_bytes] = 0;
    try t.expectError(error.InvalidClaimBatch, owner.claimBatch(1, &challenges, p, &pins, &bad, 2));
    bad[h.payload_bytes] = 9;
    try t.expectError(error.InvalidClaimBatch, owner.claimBatch(1, &challenges, p, &pins, &bad, 2));
    try t.expectError(error.InvalidPullLength, owner.claim(1, &challenges, p, &pins, &signed_triple, 2));
    try t.expectError(error.InvalidPullLength, owner.claimBatch(1, &challenges, p, &pins, &try h.signPull(request, key), 2));
    var denied = p;
    denied.foreground_busy = true;
    try t.expectError(error.NotAllowed, owner.claimBatch(1, &challenges, denied, &pins, &signed_triple, 2));
    const before = owner.manifest;
    const before_size = (try owner.log.file.stat(t.io)).size;
    // The old v1 outstanding lease counts: third scratch grant fails whole prefix.
    try t.expectError(error.ClaimCreditExhausted, owner.claimBatch(1, &challenges, p, &pins, &signed_triple, 2));
    try t.expectEqual(before, owner.manifest);
    try t.expectEqual(before_size, (try owner.log.file.stat(t.io)).size);
    try t.expectError(error.StaleChallenge, owner.claimBatch(1, &challenges, p, &pins, &signed_triple, 2));
    try t.expectError(error.StaleChallenge, owner.claim(1, &challenges, p, &pins, &try h.signPull(request, key), 2));
    const third = try challenges.issue(policy, &pins, p.peer, 3, 10);
    request.nonce = third.nonce;
    const pair: h.BatchPull = .{ .pull = request, .count = 2 };
    const signed_pair = try h.signBatchPull(pair, key);
    const ack = try owner.claimBatch(1, &challenges, p, &pins, &signed_pair, 3);
    try t.expectEqual(pair, ack.request);
    try t.expectEqual(@as(usize, 2), ack.claimed.len);
    try t.expectEqual(ids[1], ack.claimed.leases[0].?.task);
    try t.expectEqual(ids[2], ack.claimed.leases[1].?.task);
    try t.expectEqual(@as(?w.Lease, null), ack.claimed.leases[2]);
    try t.expectEqual(before.seq + 2, ack.seq);
    try t.expectEqual(ack.head, owner.manifest.head);
    const observed = try j.readPrivateCheckpoint(alloc, t.io, path);
    defer alloc.free(observed);
    try t.expectEqual(owner.manifest, try m.Manifest.decode(observed));
    try t.expectError(error.StaleChallenge, owner.claimBatch(1, &challenges, p, &pins, &signed_pair, 3));
    const fourth = try challenges.issue(policy, &pins, p.peer, 4, 10);
    request.nonce = fourth.nonce;
    const one = try h.signPull(request, key);
    // v1 after v2 uses the exact same active grant authority, no bypass.
    try t.expectError(error.ClaimCreditExhausted, owner.claim(1, &challenges, p, &pins, &one, 4));
    try t.expectError(error.StaleChallenge, owner.claim(1, &challenges, p, &pins, &one, 4));
    try t.expectError(error.StaleChallenge, owner.claimBatch(1, &challenges, p, &pins, &try h.signBatchPull(.{ .pull = request, .count = 1 }, key), 4));
    const result = try a.sign(.{ .queue = queue, .inner = .{ .lease = legacy, .result = .{ .artifact = @splat(8), .evidence = @splat(9) } } }, key);
    try t.expectEqual(w.Submission.recorded_unverified, try owner.submit(prefix, &pins, &result, 5));
    const fifth = try challenges.issue(policy, &pins, p.peer, 5, 10);
    request.nonce = fifth.nonce;
    const next = (try owner.claim(1, &challenges, p, &pins, &try h.signPull(request, key), 5)).?;
    try t.expectEqual(ids[3], next.task);
    const prior = owner.manifest;
    owner.close();
    live = false;
    owner = try m.Owner(6).open(alloc, t.io, tmp.dir, path, policy, queue, prior.seq, 5, prior.head);
    live = true;
    try t.expectEqual(prior.seq + 1, owner.manifest.seq);
    try t.expect(owner.producer_credit == null);
    // Restart fences previous grants. Fresh challenge still cannot admit
    // either wire version without a trusted startup configuration.
    const before_reconfigure = owner.manifest;
    const before_reconfigure_size = (try owner.log.file.stat(t.io)).size;
    const sixth = try challenges.issue(policy, &pins, p.peer, 6, 10);
    request.nonce = sixth.nonce;
    const after_restart_pull = try h.signPull(request, key);
    const after_restart_pair = try h.signBatchPull(.{ .pull = request, .count = 2 }, key);
    try t.expectError(error.ClaimCreditNotConfigured, owner.claim(1, &challenges, p, &pins, &after_restart_pull, 6));
    try t.expectError(error.ClaimCreditNotConfigured, owner.claimBatch(1, &challenges, p, &pins, &after_restart_pair, 6));
    try t.expectEqual(before_reconfigure, owner.manifest);
    try t.expectEqual(before_reconfigure_size, (try owner.log.file.stat(t.io)).size);
    const reopened_bytes = try j.readPrivateCheckpoint(alloc, t.io, path);
    defer alloc.free(reopened_bytes);
    try t.expectEqualSlices(u8, &before_reconfigure.encode(), reopened_bytes);
    try owner.configureProducerCredit(.{ .max_live = 1, .max_receipt_bytes = work.receipt_bytes });
    try t.expectEqual(w.CreditUse{}, try owner.log.state.book.liveClaimCredit(p.peer, 6));
    // Lower trusted cap refuses the whole two-grant prefix, after restart.
    // The repeated configuration-refusal nonce remained live.
    try t.expectError(error.ClaimCreditExhausted, owner.claimBatch(1, &challenges, p, &pins, &after_restart_pair, 6));
    try t.expectEqual(before_reconfigure, owner.manifest);
    try t.expectEqual(before_reconfigure_size, (try owner.log.file.stat(t.io)).size);
    try t.expectError(error.StaleChallenge, owner.claim(1, &challenges, p, &pins, &after_restart_pull, 6));
    const seventh = try challenges.issue(policy, &pins, p.peer, 7, 10);
    request.nonce = seventh.nonce;
    const ack_after_restart = try owner.claimBatch(1, &challenges, p, &pins, &try h.signBatchPull(.{ .pull = request, .count = 1 }, key), 7);
    try t.expectEqual(@as(usize, 1), ack_after_restart.claimed.len);
    try t.expectEqual(before_reconfigure.seq + 1, ack_after_restart.seq);
    try t.expectEqual(ack_after_restart.head, owner.manifest.head);
}

test "synced producer batch without owner manifest acknowledgement refuses old trusted head" {
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const path = try std.fs.path.join(alloc, &.{ root, "crash-credit-manifest.bin" });
    defer alloc.free(path);
    var owner = try m.Owner(2).create(alloc, t.io, tmp.dir, path, "crash-credit-log.bin", policy, queue);
    var live = true;
    defer if (live) owner.close();
    var other = work;
    other.seed = 2;
    _ = try owner.add(work);
    _ = try owner.add(other);
    const credit: w.ClaimCredit = .{ .max_live = 2, .max_receipt_bytes = 2 * work.receipt_bytes };
    try owner.configureProducerCredit(credit);
    const key = try c.generateDeterministic(@splat(1));
    const pins = [_]r.Worker{pin(key)};
    const p = permit(pins[0].id);
    var challenges = try h.Challenges(1).initForTesting(queue, @splat(49));
    defer challenges.deinit();
    const ch = try challenges.issue(policy, &pins, p.peer, 1, 10);
    const request: h.BatchPull = .{ .pull = .{ .coordinator = queue, .nonce = ch.nonce, .peer = p.peer, .env = p.env, .model = p.local_model, .ttl = 20 }, .count = 2 };
    const signed = try h.signBatchPull(request, key);
    const old = owner.manifest;
    // Simulate interruption precisely between synced batch frames and owner
    // manifest acknowledgement. No Owner.BatchAck is ever produced.
    const synced = try challenges.claimBatchLog(2, &owner.log, p, &pins, &signed, 1, credit);
    try t.expectEqual(@as(usize, 2), synced.claimed.len);
    try t.expectEqual(old.seq + 2, owner.log.state.seq);
    try t.expectEqual(old, owner.manifest);
    try t.expectError(error.ManifestHeadMismatch, owner.claimBatch(1, &challenges, p, &pins, &signed, 1));
    try t.expect(owner.log.poisoned);
    owner.close();
    live = false;
    try t.expectError(error.LogHeadMismatch, m.Owner(2).open(alloc, t.io, tmp.dir, path, policy, queue, old.seq, old.tick, old.head));
}
