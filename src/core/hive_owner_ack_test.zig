const std = @import("std");
const w = @import("hive_work_protocol.zig");
const h = @import("hive_pull_auth.zig");
const c = @import("hive_crypto.zig");
const r = @import("hive_result_receipt.zig");
const q = @import("hive_result_quorum.zig");
const m = @import("hive_local_manifest.zig");
const a = @import("hive_owner_ack.zig");
const j = @import("hive_journal.zig");
const t = std.testing;
const queue: w.Digest = @splat(11);
const policy: w.Policy = .{ .enabled = true };
const work: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = q.envelope_bytes };

fn ownerPin(pair: c.MLDSA65.KeyPair) a.OwnerPin {
    return .{ .id = c.keyIdFromPublicKey(pair.public_key), .public_key = c.publicKeyB64(pair.public_key) };
}
fn workerPin(pair: c.MLDSA65.KeyPair) r.Worker {
    return .{ .id = c.keyIdFromPublicKey(pair.public_key), .public_key = c.publicKeyB64(pair.public_key) };
}
fn permit(peer: w.Digest) w.LocalPermit {
    return .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .peer = peer, .env = work.env, .local_model = work.model };
}
fn request(peer: w.Digest, nonce: w.Digest, ttl: u64, count: u8) h.BatchPull {
    return .{ .pull = .{ .coordinator = queue, .nonce = nonce, .peer = peer, .env = work.env, .model = work.model, .ttl = ttl }, .count = count };
}
fn fixtureReceipt(owner: w.Digest, req: h.BatchPull, signed: []const u8, tick: u64, seq: u64, count: usize) a.Receipt {
    var result: a.Receipt = .{
        .request = req,
        .owner = owner,
        .request_digest = a.requestCommitment(signed),
        .stamp = .{ .seq = seq, .tick = tick, .head = @splat(80), .manifest_digest = @splat(81) },
        .claimed = .{},
    };
    result.claimed.len = count;
    for (0..count) |i| result.claimed.leases[i] = .{ .task = @splat(@as(u8, @intCast(i + 10))), .peer = req.pull.peer, .epoch = i + 1, .expires = tick + req.pull.ttl };
    return result;
}

test "canonical bounded owner ACK payload rejects malformed counts leases and padding" {
    const key = try c.generateDeterministic(@splat(21));
    const peer = c.keyIdFromPublicKey((try c.generateDeterministic(@splat(22))).public_key);
    const req = request(peer, @splat(51), 20, 8);
    const signed = try h.signBatchPull(req, try c.generateDeterministic(@splat(22)));
    const receipt = fixtureReceipt(ownerPin(key).id, req, &signed, 10, 30, 2);
    const canonical = try receipt.encode();
    try t.expectEqual(@as(usize, 700), canonical.len);
    try t.expectEqual(receipt, try a.Receipt.decode(&canonical));
    for (0..canonical.len) |n| try t.expectError(error.InvalidAckLength, a.Receipt.decode(canonical[0..n]));
    try t.expectError(error.InvalidAckLength, a.Receipt.decode(&(canonical ++ [1]u8{0})));
    var bad = canonical;
    bad[0] = 2;
    try t.expectError(error.InvalidAckVersion, a.Receipt.decode(&bad));
    bad = canonical;
    bad[315] = 9;
    try t.expectError(error.InvalidAckCount, a.Receipt.decode(&bad));
    bad = canonical;
    bad[316 + 2 * 48] = 1;
    try t.expectError(error.NonCanonicalAck, a.Receipt.decode(&bad));
    bad = canonical;
    @memcpy(bad[316 + 48 ..][0..32], bad[316..][0..32]);
    try t.expectError(error.DuplicateAckTask, a.Receipt.decode(&bad));
    bad = canonical;
    @memset(bad[316 + 32 ..][0..8], 0);
    try t.expectError(error.InvalidAckLease, a.Receipt.decode(&bad));
    bad = canonical;
    bad[316 + 40] ^= 1;
    try t.expectError(error.InvalidAckLease, a.Receipt.decode(&bad));
    bad = canonical;
    @memset(bad[171..203], 0);
    try t.expectError(error.MissingIdentity, a.Receipt.decode(&bad));
    bad = canonical;
    @memset(bad[283..315], 0);
    try t.expectError(error.InvalidManifestStamp, a.Receipt.decode(&bad));
    var invalid = receipt;
    invalid.claimed.leases[0].?.peer = @splat(91);
    try t.expectError(error.InvalidAckLease, invalid.encode());
    invalid = receipt;
    invalid.stamp.tick = std.math.maxInt(u64);
    try t.expectError(error.InvalidAckLease, invalid.encode());
}

test "maximum eight-lease signed ACK fits default transfer budget and verifies exact request" {
    const key = try c.generateDeterministic(@splat(21));
    const worker = try c.generateDeterministic(@splat(22));
    const peer = c.keyIdFromPublicKey(worker.public_key);
    const req = request(peer, @splat(52), 20, 8);
    const signed = try h.signBatchPull(req, worker);
    const receipt = fixtureReceipt(ownerPin(key).id, req, &signed, 101, 50, 8);
    const envelope = try a.signTrusted(receipt, key);
    try t.expectEqual(@as(usize, 4009), envelope.len);
    try t.expect(envelope.len <= policy.max_receipt_bytes);
    var verifier = try a.Verifier(2).init(ownerPin(key), queue, peer, policy, null);
    try verifier.begin(.{ .coordinator = queue, .peer = peer, .nonce = req.pull.nonce, .expires = 110 }, &signed, 100);
    try t.expectEqual(receipt, try verifier.verify(&envelope, 102));
    try t.expectEqual(receipt.stamp, verifier.high_water.?);
    try t.expect(verifier.pending == null);
    try t.expectError(error.NoPendingReply, verifier.verify(&envelope, 102));
}

test "wrong signer request and tamper refuse without advancing ticket or high-water" {
    const key = try c.generateDeterministic(@splat(21));
    const rogue = try c.generateDeterministic(@splat(23));
    const worker = try c.generateDeterministic(@splat(22));
    const peer = c.keyIdFromPublicKey(worker.public_key);
    const req = request(peer, @splat(53), 20, 1);
    const signed = try h.signBatchPull(req, worker);
    const receipt = fixtureReceipt(ownerPin(key).id, req, &signed, 10, 30, 1);
    const envelope = try a.signTrusted(receipt, key);
    const challenge: h.Challenge = .{ .coordinator = queue, .peer = peer, .nonce = req.pull.nonce, .expires = 25 };
    var incorrect_pin = ownerPin(key);
    incorrect_pin.public_key = ownerPin(rogue).public_key;
    try t.expectError(error.UntrustedOwner, a.Verifier(2).init(incorrect_pin, queue, peer, policy, null));
    var inconsistent = key;
    inconsistent.secret_key = rogue.secret_key;
    try t.expectError(error.WrongOwner, a.validateSigner(ownerPin(key).id, inconsistent));
    var verifier = try a.Verifier(2).init(ownerPin(key), queue, peer, policy, null);
    try verifier.begin(challenge, &signed, 10);
    const pending = verifier.pending;
    const seen = verifier.seen;
    const floor = verifier.high_water;
    var tampered = envelope;
    tampered[tampered.len - 1] ^= 1;
    try t.expectError(error.InvalidSignature, verifier.verify(&tampered, 11));
    var different = receipt;
    different.request_digest = @splat(77);
    try t.expectError(error.WrongRequest, verifier.verify(&try a.signTrusted(different, key), 11));
    different = receipt;
    different.request.pull.model = @splat(71);
    try t.expectError(error.WrongRequest, verifier.verify(&try a.signTrusted(different, key), 11));
    different = receipt;
    different.owner = ownerPin(rogue).id;
    try t.expectError(error.UntrustedOwner, verifier.verify(&try a.signTrusted(different, rogue), 11));
    different = receipt;
    different.stamp.tick = 12;
    different.claimed.leases[0].?.expires = 32;
    const different_envelope = try a.signTrusted(different, key);
    try t.expectError(error.ClockRewind, verifier.verify(&different_envelope, 10));
    try t.expectError(error.StaleReply, verifier.verify(&different_envelope, 11));
    // A failed comparison never consumes or changes the pending ticket or
    // recorded nonce. The monotonic local clock may advance.
    try t.expectEqual(pending, verifier.pending);
    try t.expectEqual(seen, verifier.seen);
    try t.expectEqual(floor, verifier.high_water);
    try t.expectEqual(receipt, try verifier.verify(&envelope, 11));

    // Same canonical request payload but one different exact signature
    // byte retained locally is not the same acknowledged request.
    var changed_request_bytes = signed;
    changed_request_bytes[changed_request_bytes.len - 1] ^= 1;
    var separate = try a.Verifier(2).init(ownerPin(key), queue, peer, policy, null);
    try separate.begin(challenge, &changed_request_bytes, 10);
    try t.expectError(error.WrongRequest, separate.verify(&envelope, 11));
}

test "replay book refuses live nonce reuse and capacity exhaustion without eviction" {
    const key = try c.generateDeterministic(@splat(21));
    const worker = try c.generateDeterministic(@splat(22));
    const peer = c.keyIdFromPublicKey(worker.public_key);
    const req = request(peer, @splat(54), 20, 1);
    const signed = try h.signBatchPull(req, worker);
    const challenge: h.Challenge = .{ .coordinator = queue, .peer = peer, .nonce = req.pull.nonce, .expires = 25 };
    const receipt = fixtureReceipt(ownerPin(key).id, req, &signed, 10, 30, 1);
    const envelope = try a.signTrusted(receipt, key);
    var verifier = try a.Verifier(1).init(ownerPin(key), queue, peer, policy, null);
    try verifier.begin(challenge, &signed, 10);
    _ = try verifier.verify(&envelope, 11);
    try t.expectError(error.NoPendingReply, verifier.verify(&envelope, 11));
    try t.expectError(error.ReplayedRequest, verifier.begin(challenge, &signed, 11));
    const next = request(peer, @splat(55), 20, 1);
    const next_signed = try h.signBatchPull(next, worker);
    const next_challenge: h.Challenge = .{ .coordinator = queue, .peer = peer, .nonce = next.pull.nonce, .expires = 40 };
    const seen = verifier.seen;
    try t.expectError(error.ReplyBookFull, verifier.begin(next_challenge, &next_signed, 12));
    try t.expectEqual(seen, verifier.seen);
    try t.expect(verifier.pending == null);
    try verifier.begin(next_challenge, &next_signed, 25);
    const pending = verifier.pending;
    const floor = verifier.high_water;
    try t.expectError(error.WrongRequest, verifier.verify(&envelope, 25));
    try t.expectEqual(pending, verifier.pending);
    try t.expectEqual(floor, verifier.high_water);
    const next_receipt = fixtureReceipt(ownerPin(key).id, next, &next_signed, 26, 31, 1);
    try t.expectEqual(next_receipt, try verifier.verify(&try a.signTrusted(next_receipt, key), 27));
}

test "expired challenge expired lease and stale signed manifest refuse without state change" {
    const key = try c.generateDeterministic(@splat(21));
    const worker = try c.generateDeterministic(@splat(22));
    const peer = c.keyIdFromPublicKey(worker.public_key);
    const req = request(peer, @splat(56), 2, 1);
    const signed = try h.signBatchPull(req, worker);
    const receipt = fixtureReceipt(ownerPin(key).id, req, &signed, 10, 30, 1);
    const envelope = try a.signTrusted(receipt, key);
    var verifier = try a.Verifier(2).init(ownerPin(key), queue, peer, policy, null);
    const challenge: h.Challenge = .{ .coordinator = queue, .peer = peer, .nonce = req.pull.nonce, .expires = 20 };
    try verifier.begin(challenge, &signed, 10);
    const pending = verifier.pending;
    const seen = verifier.seen;
    try t.expectError(error.StaleReply, verifier.verify(&envelope, 12)); // exact expiry
    try t.expectError(error.StaleReply, verifier.verify(&envelope, 20));
    try t.expectEqual(pending, verifier.pending);
    try t.expectEqual(seen, verifier.seen);
    try t.expect(verifier.high_water == null);

    // Even a no-work response cannot be accepted after its original
    // challenge expires (there is no lease expiry to catch it).
    var empty_verifier = try a.Verifier(2).init(ownerPin(key), queue, peer, policy, null);
    try empty_verifier.begin(challenge, &signed, 10);
    const empty_receipt = fixtureReceipt(ownerPin(key).id, req, &signed, 10, 30, 0);
    try t.expectError(error.StaleReply, empty_verifier.verify(&try a.signTrusted(empty_receipt, key), 20));
    try t.expect(empty_verifier.high_water == null);
    try t.expect(empty_verifier.pending != null);

    const prior: a.ManifestStamp = .{ .seq = 40, .tick = 10, .head = @splat(80), .manifest_digest = @splat(81) };
    verifier = try a.Verifier(2).init(ownerPin(key), queue, peer, policy, prior);
    try verifier.begin(challenge, &signed, 10);
    const stale_pending = verifier.pending;
    const stale_seen = verifier.seen;
    var older = fixtureReceipt(ownerPin(key).id, req, &signed, 10, 39, 0);
    try t.expectError(error.StaleManifest, verifier.verify(&try a.signTrusted(older, key), 11));
    older.stamp.seq = 40;
    older.stamp.manifest_digest = @splat(90);
    try t.expectError(error.ManifestConflict, verifier.verify(&try a.signTrusted(older, key), 11));
    const cannot_fit = fixtureReceipt(ownerPin(key).id, req, &signed, 10, 40, 1);
    try t.expectError(error.StaleManifest, verifier.verify(&try a.signTrusted(cannot_fit, key), 11));
    try t.expectEqual(prior, verifier.high_water.?);
    try t.expectEqual(stale_pending, verifier.pending);
    try t.expectEqual(stale_seen, verifier.seen);
    older.stamp = prior;
    try t.expectEqual(older, try verifier.verify(&try a.signTrusted(older, key), 11));
}

test "actual owner signed counted ACK binds durable manifest and exact partial/empty claims" {
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const path = try std.fs.path.join(alloc, &.{ root, "owner.manifest" });
    defer alloc.free(path);
    var owner = try m.Owner(4).create(alloc, t.io, tmp.dir, path, "events.bin", policy, queue);
    defer owner.close();
    const id1 = try owner.add(work);
    var other = work;
    other.seed = 2;
    const id2 = try owner.add(other);
    const key = try c.generateDeterministic(@splat(21));
    const rogue = try c.generateDeterministic(@splat(23));
    const worker = try c.generateDeterministic(@splat(22));
    const pins = [_]r.Worker{workerPin(worker)};
    const p = permit(pins[0].id);
    var challenges = try h.Challenges(1).initForTesting(queue, @splat(67));
    defer challenges.deinit();
    const ch = try challenges.issue(policy, &pins, p.peer, 1, 10);
    const req = request(p.peer, ch.nonce, 20, 8);
    const signed = try h.signBatchPull(req, worker);
    var verifier = try a.Verifier(3).init(ownerPin(key), queue, p.peer, policy, null);
    try verifier.begin(ch, &signed, 1);
    const before = owner.manifest;
    const before_size = (try owner.log.file.stat(t.io)).size;
    try t.expectError(error.ClaimCreditNotConfigured, owner.claimBatchSigned(1, &challenges, p, &pins, &signed, 2, ownerPin(key).id, key));
    try owner.configureProducerCredit(.{ .max_live = 8, .max_receipt_bytes = 8 * work.receipt_bytes });
    try t.expectError(error.WrongOwner, owner.claimBatchSigned(1, &challenges, p, &pins, &signed, 2, ownerPin(rogue).id, key));
    var inconsistent = key;
    inconsistent.secret_key = rogue.secret_key;
    try t.expectError(error.WrongOwner, owner.claimBatchSigned(1, &challenges, p, &pins, &signed, 2, ownerPin(key).id, inconsistent));
    // Derived public t1 and thus key ID are unchanged by corrupting tr.
    // A canonical signing preflight must still refuse before the worker
    // nonce, FIFO, manifest, or the actual log is touched.
    var corrupt = key;
    corrupt.secret_key.tr[0] ^= 1;
    const corrupt_derived = try c.MLDSA65.KeyPair.fromSecretKey(corrupt.secret_key);
    try t.expectEqual(ownerPin(key).id, c.keyIdFromPublicKey(corrupt_derived.public_key));
    try t.expectError(error.WrongOwner, owner.claimBatchSigned(1, &challenges, p, &pins, &signed, 2, ownerPin(key).id, corrupt));
    try t.expectEqual(before, owner.manifest);
    try t.expectEqual(before_size, (try owner.log.file.stat(t.io)).size);
    const envelope = try owner.claimBatchSigned(1, &challenges, p, &pins, &signed, 2, ownerPin(key).id, key);
    try t.expectEqual(@as(usize, 4009), envelope.len);
    const receipt = try verifier.verify(&envelope, 3);
    try t.expectEqual(req, receipt.request);
    try t.expectEqual(a.requestCommitment(&signed), receipt.request_digest);
    try t.expectEqual(@as(usize, 2), receipt.claimed.len);
    try t.expectEqual(id1, receipt.claimed.leases[0].?.task);
    try t.expectEqual(id2, receipt.claimed.leases[1].?.task);
    try t.expectEqual(@as(u64, 1), receipt.claimed.leases[0].?.epoch);
    try t.expectEqual(@as(u64, 22), receipt.claimed.leases[1].?.expires);
    try t.expectEqual(@as(?w.Lease, null), receipt.claimed.leases[2]);
    const stored = try j.readPrivateCheckpoint(alloc, t.io, path);
    defer alloc.free(stored);
    const manifest = try m.Manifest.decode(stored);
    try t.expectEqual(owner.manifest, manifest);
    try t.expectEqual(manifest.seq, receipt.stamp.seq);
    try t.expectEqual(manifest.tick, receipt.stamp.tick);
    try t.expectEqual(manifest.head, receipt.stamp.head);
    try t.expectEqual(stored[stored.len - 32 ..][0..32].*, receipt.stamp.manifest_digest);
    try t.expectEqual(before.seq + 2, manifest.seq);
    try t.expectEqual(w.CreditUse{ .live = 2, .receipt_bytes = 2 * work.receipt_bytes }, try owner.log.state.book.liveClaimCredit(p.peer, 3));
    try t.expectError(error.StaleChallenge, owner.claimBatchSigned(1, &challenges, p, &pins, &signed, 3, ownerPin(key).id, key));
    // No work still has a signed exact manifest commit, even though the
    // requested batch count is nonzero. No bogus placeholder lease.
    const next = try challenges.issue(policy, &pins, p.peer, 4, 10);
    const next_request = request(p.peer, next.nonce, 20, 3);
    const next_signed = try h.signBatchPull(next_request, worker);
    try verifier.begin(next, &next_signed, 4);
    const empty = try owner.claimBatchSigned(1, &challenges, p, &pins, &next_signed, 4, ownerPin(key).id, key);
    const empty_receipt = try verifier.verify(&empty, 4);
    try t.expectEqual(@as(usize, 0), empty_receipt.claimed.len);
    try t.expectEqual(manifest.seq + 1, empty_receipt.stamp.seq);
    try t.expectEqual(owner.manifest.head, empty_receipt.stamp.head);
    // Actual same-tick empty acknowledgement preserves exact stamp/file.
    const empty_size = (try owner.log.file.stat(t.io)).size;
    const same_tick = try challenges.issue(policy, &pins, p.peer, 4, 10);
    const same_request = request(p.peer, same_tick.nonce, 20, 1);
    const same_signed = try h.signBatchPull(same_request, worker);
    try verifier.begin(same_tick, &same_signed, 4);
    const same_ack = try owner.claimBatchSigned(1, &challenges, p, &pins, &same_signed, 4, ownerPin(key).id, key);
    const same_receipt = try verifier.verify(&same_ack, 4);
    try t.expectEqual(@as(usize, 0), same_receipt.claimed.len);
    try t.expectEqual(empty_receipt.stamp, same_receipt.stamp);
    try t.expectEqual(empty_size, (try owner.log.file.stat(t.io)).size);
}

test "signed response transfer budget refuses before consuming original v2 nonce" {
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const path = try std.fs.path.join(alloc, &.{ root, "owner.manifest" });
    defer alloc.free(path);
    var tight = policy;
    tight.max_receipt_bytes = a.envelope_bytes - 1;
    var owner = try m.Owner(2).create(alloc, t.io, tmp.dir, path, "events.bin", tight, queue);
    defer owner.close();
    _ = try owner.add(work);
    try owner.configureProducerCredit(.{ .max_live = 1, .max_receipt_bytes = work.receipt_bytes });
    const key = try c.generateDeterministic(@splat(21));
    const worker = try c.generateDeterministic(@splat(22));
    const pins = [_]r.Worker{workerPin(worker)};
    const p = permit(pins[0].id);
    var challenges = try h.Challenges(1).initForTesting(queue, @splat(68));
    defer challenges.deinit();
    const ch = try challenges.issue(tight, &pins, p.peer, 1, 10);
    const signed = try h.signBatchPull(request(p.peer, ch.nonce, 20, 1), worker);
    const before = owner.manifest;
    const size = (try owner.log.file.stat(t.io)).size;
    try t.expectError(error.TransferBudget, owner.claimBatchSigned(1, &challenges, p, &pins, &signed, 2, ownerPin(key).id, key));
    try owner.provisionSigner(ownerPin(key).id, key);
    try t.expectError(error.TransferBudget, owner.claimBatchProvisioned(1, &challenges, p, &pins, &signed, 2, ownerPin(key).id));
    try t.expectEqual(before, owner.manifest);
    try t.expectEqual(size, (try owner.log.file.stat(t.io)).size);
    try t.expectError(error.TransferBudget, a.Verifier(2).init(ownerPin(key), queue, p.peer, tight, null));
    // Trusted local compatibility path proves that the exact challenge was
    // never consumed; not an automatic transport fallback.
    const local = try owner.claimBatch(1, &challenges, p, &pins, &signed, 2);
    try t.expectEqual(@as(usize, 1), local.claimed.len);
}

test "changed manifest prevents signed ACK before nonce or log mutation" {
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const path = try std.fs.path.join(alloc, &.{ root, "owner.manifest" });
    defer alloc.free(path);
    var owner = try m.Owner(2).create(alloc, t.io, tmp.dir, path, "events.bin", policy, queue);
    defer owner.close();
    _ = try owner.add(work);
    try owner.configureProducerCredit(.{ .max_live = 1, .max_receipt_bytes = work.receipt_bytes });
    const key = try c.generateDeterministic(@splat(21));
    const worker = try c.generateDeterministic(@splat(22));
    const pins = [_]r.Worker{workerPin(worker)};
    const p = permit(pins[0].id);
    var challenges = try h.Challenges(1).initForTesting(queue, @splat(69));
    defer challenges.deinit();
    const ch = try challenges.issue(policy, &pins, p.peer, 1, 10);
    const signed = try h.signBatchPull(request(p.peer, ch.nonce, 20, 1), worker);
    const before = owner.manifest;
    const size = (try owner.log.file.stat(t.io)).size;
    try j.writePrivateCheckpoint(t.io, path, &.{0xab});
    try t.expectError(error.ManifestChanged, owner.claimBatchSigned(1, &challenges, p, &pins, &signed, 2, ownerPin(key).id, key));
    try t.expect(owner.log.poisoned);
    try t.expectEqual(before, owner.manifest);
    try t.expectEqual(size, (try owner.log.file.stat(t.io)).size);
    try t.expectEqual(ch, challenges.slots[0].?);
}

test "provisioned signer integrity covers every encoded key byte and independent queue owner pin" {
    const key = try c.generateDeterministic(@splat(91));
    const other = try c.generateDeterministic(@splat(92));
    const id = ownerPin(key).id;
    var prepared = try a.ProvisionedSigner.prepare(queue, id, key);
    defer prepared.credential.clear();
    for (&prepared.credential.secret_bytes) |*byte| {
        byte.* ^= 1;
        try t.expectError(error.SignerIntegrityChanged, prepared.credential.checkedPair(prepared.pin, queue, id));
        byte.* ^= 1;
    }
    for (&prepared.credential.public_bytes) |*byte| {
        byte.* ^= 1;
        try t.expectError(error.SignerIntegrityChanged, prepared.credential.checkedPair(prepared.pin, queue, id));
        byte.* ^= 1;
    }
    try t.expectError(error.WrongOwner, prepared.credential.checkedPair(prepared.pin, @splat(99), id));
    try t.expectError(error.WrongOwner, prepared.credential.checkedPair(prepared.pin, queue, ownerPin(other).id));
    var bad_pin = prepared.pin;
    bad_pin.integrity[0] ^= 1;
    try t.expectError(error.SignerIntegrityChanged, prepared.credential.checkedPair(bad_pin, queue, id));
    var other_credential = try a.ProvisionedSigner.prepare(queue, ownerPin(other).id, other);
    defer other_credential.credential.clear();
    try t.expectError(error.SignerIntegrityChanged, other_credential.credential.checkedPair(prepared.pin, queue, id));
    try t.expectError(error.WrongOwner, other_credential.credential.checkedPair(other_credential.pin, queue, id));
    var bad = key;
    bad.secret_key.tr[0] ^= 1;
    try t.expectError(error.WrongOwner, a.ProvisionedSigner.prepare(queue, id, bad));
    var checked = try prepared.credential.checkedPair(prepared.pin, queue, id);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&checked));
    try t.expectEqualSlices(u8, &key.public_key.toBytes(), &checked.public_key.toBytes());
    try t.expectEqualSlices(u8, &key.secret_key.toBytes(), &checked.secret_key.toBytes());
    prepared.credential.clear();
    for (prepared.credential.secret_bytes) |byte| try t.expectEqual(@as(u8, 0), byte);
    try t.expectError(error.SignerIntegrityChanged, prepared.credential.checkedPair(prepared.pin, queue, id));
}

test "provisioned owner refuses changed credential pin and incorrect startup without consuming challenge or FIFO" {
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const path = try std.fs.path.join(alloc, &.{ root, "owner.manifest" });
    defer alloc.free(path);
    var owner = try m.Owner(3).create(alloc, t.io, tmp.dir, path, "events.bin", policy, queue);
    var live = true;
    defer if (live) owner.close();
    const task = try owner.add(work);
    var other = work;
    other.seed = 2;
    _ = try owner.add(other);
    const key = try c.generateDeterministic(@splat(21));
    const id = ownerPin(key).id;
    const rogue = try c.generateDeterministic(@splat(23));
    const worker = try c.generateDeterministic(@splat(22));
    const pins = [_]r.Worker{workerPin(worker)};
    const p = permit(pins[0].id);
    var challenges = try h.Challenges(1).initForTesting(queue, @splat(93));
    defer challenges.deinit();
    const ch = try challenges.issue(policy, &pins, p.peer, 1, 10);
    const signed = try h.signBatchPull(request(p.peer, ch.nonce, 5, 1), worker);
    const before = owner.manifest;
    const before_size = (try owner.log.file.stat(t.io)).size;
    try t.expectError(error.ClaimCreditNotConfigured, owner.claimBatchProvisioned(1, &challenges, p, &pins, &signed, 2, id));
    var corrupt = key;
    corrupt.secret_key.tr[0] ^= 1;
    try t.expectError(error.WrongOwner, owner.provisionSigner(id, corrupt));
    try t.expect(owner.signer == null and owner.signer_pin == null);
    try owner.configureProducerCredit(.{ .max_live = 1, .max_receipt_bytes = work.receipt_bytes });
    try t.expectError(error.SignerNotProvisioned, owner.claimBatchProvisioned(1, &challenges, p, &pins, &signed, 2, id));
    try owner.provisionSigner(id, key);
    try t.expectError(error.SignerAlreadyProvisioned, owner.provisionSigner(ownerPin(rogue).id, rogue));
    try t.expectError(error.WrongOwner, owner.claimBatchProvisioned(1, &challenges, p, &pins, &signed, 2, ownerPin(rogue).id));
    owner.signer.?.secret_bytes[0] ^= 1;
    try t.expectError(error.SignerIntegrityChanged, owner.claimBatchProvisioned(1, &challenges, p, &pins, &signed, 2, id));
    owner.signer.?.secret_bytes[0] ^= 1;
    owner.signer.?.public_bytes[0] ^= 1;
    try t.expectError(error.SignerIntegrityChanged, owner.claimBatchProvisioned(1, &challenges, p, &pins, &signed, 2, id));
    owner.signer.?.public_bytes[0] ^= 1;
    owner.signer_pin.?.integrity[0] ^= 1;
    try t.expectError(error.SignerIntegrityChanged, owner.claimBatchProvisioned(1, &challenges, p, &pins, &signed, 2, id));
    owner.signer_pin.?.integrity[0] ^= 1;
    owner.signer_pin.?.owner[0] ^= 1;
    try t.expectError(error.WrongOwner, owner.claimBatchProvisioned(1, &challenges, p, &pins, &signed, 2, id));
    owner.signer_pin.?.owner[0] ^= 1;
    owner.signer_pin.?.queue[0] ^= 1;
    try t.expectError(error.WrongOwner, owner.claimBatchProvisioned(1, &challenges, p, &pins, &signed, 2, id));
    owner.signer_pin.?.queue[0] ^= 1;
    const saved = owner.signer.?;
    const saved_pin = owner.signer_pin.?;
    var swap = try a.ProvisionedSigner.prepare(queue, ownerPin(rogue).id, rogue);
    defer swap.credential.clear();
    owner.signer = swap.credential;
    try t.expectError(error.SignerIntegrityChanged, owner.claimBatchProvisioned(1, &challenges, p, &pins, &signed, 2, id));
    owner.signer_pin = swap.pin;
    try t.expectError(error.WrongOwner, owner.claimBatchProvisioned(1, &challenges, p, &pins, &signed, 2, id));
    owner.signer = saved;
    owner.signer_pin = saved_pin;
    try t.expectEqual(before, owner.manifest);
    try t.expectEqual(before_size, (try owner.log.file.stat(t.io)).size);
    try t.expectEqual(w.CreditUse{ .live = 0, .receipt_bytes = 0 }, try owner.log.state.book.liveClaimCredit(p.peer, 2));
    // Exact original nonce/FIFO still works, independently verified.
    const ack = try owner.claimBatchProvisioned(1, &challenges, p, &pins, &signed, 2, id);
    var verifier = try a.Verifier(2).init(ownerPin(key), queue, p.peer, policy, null);
    try verifier.begin(ch, &signed, 1);
    const receipt = try verifier.verify(&ack, 2);
    try t.expectEqual(task, receipt.claimed.leases[0].?.task);
    try t.expectError(error.StaleChallenge, owner.claimBatchProvisioned(1, &challenges, p, &pins, &signed, 3, id));
    const committed = owner.manifest;
    owner.close();
    live = false;
    owner = try m.Owner(3).open(alloc, t.io, tmp.dir, path, policy, queue, committed.seq, committed.tick, committed.head);
    live = true;
    try t.expect(owner.signer == null and owner.signer_pin == null);
    try owner.configureProducerCredit(.{ .max_live = 1, .max_receipt_bytes = work.receipt_bytes });
    const next = try challenges.issue(policy, &pins, p.peer, 8, 10);
    const next_signed = try h.signBatchPull(request(p.peer, next.nonce, 5, 1), worker);
    const reopened = owner.manifest;
    try t.expectError(error.SignerNotProvisioned, owner.claimBatchProvisioned(1, &challenges, p, &pins, &next_signed, 8, id));
    try t.expectEqual(reopened, owner.manifest);
    try owner.provisionSigner(id, key);
    const next_ack = try owner.claimBatchProvisioned(1, &challenges, p, &pins, &next_signed, 8, id);
    try verifier.begin(next, &next_signed, 8);
    try t.expectEqual(@as(usize, 1), (try verifier.verify(&next_ack, 8)).claimed.len);
}
