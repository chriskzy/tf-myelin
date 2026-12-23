//! Single-owner, transport-free coordinator manifest. Every wrapper
//! acknowledgement is after the event log and small atomic manifest are
//! synced. Existing files are retained. Ambiguous crash-ahead state refuses;
//! this is not a multiwriter, malicious-owner or power-loss recovery protocol.
const std = @import("std");
const w = @import("hive_work_protocol.zig");
const l = @import("hive_work_log.zig");
const s = @import("hive_work_log_local.zig");
const j = @import("hive_journal.zig");
const h = @import("hive_pull_auth.zig");
const r = @import("hive_result_receipt.zig");
const a = @import("hive_authenticated_log.zig");
const q = @import("hive_result_quorum.zig");
const response = @import("hive_owner_ack.zig");
const crypto = @import("hive_crypto.zig");
const Digest = w.Digest;
const zero: Digest = @splat(0);
const magic = "MYMAN1\x00\x00";
const domain = "myelin.hive.private-manifest.v1\x00";
pub const bytes_len = 282;
const hash_at = bytes_len - 32;
fn same(x: Digest, y: Digest) bool {
    return std.crypto.timing_safe.eql(Digest, x, y);
}
fn digest(bytes: []const u8) Digest {
    var sha = std.crypto.hash.sha2.Sha256.init(.{});
    sha.update(domain);
    sha.update(bytes);
    return sha.finalResult();
}
fn safeName(name: []const u8) bool {
    if (name.len == 0 or name.len > 128 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    for (name) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_' or ch == '.')) return false;
    return true;
}
pub const Manifest = struct {
    queue: Digest,
    anchor: Digest, // zero means initial bound log
    seq: u64,
    tick: u64,
    head: Digest,
    name_len: u8,
    name_buf: [128]u8,
    pub fn init(queue: Digest, anchor: Digest, seq: u64, tick: u64, head: Digest, segment_name: []const u8) !Manifest {
        if (!safeName(segment_name)) return error.UnsafePath;
        if (same(queue, zero) or same(head, zero)) return error.InvalidManifest;
        if (seq == 0 and (!same(anchor, zero) or tick != 0 or !same(head, try l.boundGenesis(queue)))) return error.InvalidManifest;
        var out: Manifest = .{ .queue = queue, .anchor = anchor, .seq = seq, .tick = tick, .head = head, .name_len = @intCast(segment_name.len), .name_buf = @splat(0) };
        @memcpy(out.name_buf[0..segment_name.len], segment_name);
        return out;
    }
    pub fn name(self: *const Manifest) []const u8 {
        return self.name_buf[0..self.name_len];
    }
    pub fn encode(self: Manifest) [bytes_len]u8 {
        var b: [bytes_len]u8 = @splat(0);
        @memcpy(b[0..8], magic);
        @memcpy(b[8..40], &self.queue);
        b[40] = @intFromBool(!same(self.anchor, zero));
        @memcpy(b[41..73], &self.anchor);
        std.mem.writeInt(u64, b[73..81], self.seq, .little);
        std.mem.writeInt(u64, b[81..89], self.tick, .little);
        @memcpy(b[89..121], &self.head);
        b[121] = self.name_len;
        @memcpy(b[122..250], &self.name_buf);
        @memcpy(b[hash_at..], &digest(b[0..hash_at]));
        return b;
    }
    pub fn decode(bytes: []const u8) !Manifest {
        if (bytes.len != bytes_len or !std.mem.eql(u8, bytes[0..8], magic)) return error.InvalidManifest;
        if (!same(digest(bytes[0..hash_at]), bytes[hash_at..][0..32].*)) return error.CorruptManifest;
        const len = bytes[121];
        if (len > 128 or bytes[40] > 1) return error.InvalidManifest;
        const out = try init(bytes[8..40].*, bytes[41..73].*, std.mem.readInt(u64, bytes[73..81], .little), std.mem.readInt(u64, bytes[81..89], .little), bytes[89..121].*, bytes[122..][0..len]);
        if (!std.mem.eql(u8, bytes, &out.encode())) return error.InvalidManifest;
        return out;
    }
};
/// Local acknowledgement only, not a signed transport envelope. Includes the
/// exact authenticated request and exact newly acknowledged manifest head.
pub const BatchAck = struct { request: h.BatchPull, claimed: s.ClaimBatch, seq: u64, head: Digest };

pub fn Owner(comptime cap: usize) type {
    return struct {
        const Self = @This();
        log: s.LocalLog(cap),
        manifest: Manifest,
        path: []const u8,
        dir: std.Io.Dir,
        // Trusted owner configuration is deliberately not durable. On every
        // create/reopen, both signed claim versions refuse until the owner
        // explicitly installs its limits. The legacy manifest format remains
        // unchanged; missing startup configuration cannot become unlimited.
        producer_credit: ?w.ClaimCredit = null,
        // In-memory immutable-by-contract provisioned key and independent
        // trusted pin. New handles require explicit provisioning.
        signer: ?response.ProvisionedSigner = null,
        signer_pin: ?response.SignerPin = null,

        fn readExact(self: *const Self) !void {
            const bytes = try j.readPrivateCheckpoint(self.log.a, self.log.io, self.path);
            defer self.log.a.free(bytes);
            if (!std.mem.eql(u8, bytes, &self.manifest.encode())) return error.ManifestChanged;
        }
        fn publish(self: *Self, next: Manifest, initial: bool) !void {
            errdefer self.log.poisoned = true;
            if (!initial) try self.readExact();
            const bytes = next.encode();
            try j.writePrivateCheckpoint(self.log.io, self.path, &bytes);
            const observed = try j.readPrivateCheckpoint(self.log.a, self.log.io, self.path);
            defer self.log.a.free(observed);
            if (!std.mem.eql(u8, observed, &bytes)) return error.ManifestChanged;
            self.manifest = next;
        }
        pub fn create(alloc: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, manifest_path: []const u8, segment: []const u8, policy: w.Policy, queue: Digest) !Self {
            if (std.mem.eql(u8, std.fs.path.basename(manifest_path), segment)) return error.UnsafePath;
            if (j.readPrivateCheckpoint(alloc, io, manifest_path)) |existing| {
                alloc.free(existing);
                return error.ManifestExists;
            } else |err| if (err != error.FileNotFound) return err;
            var log = try s.LocalLog(cap).createBound(alloc, io, dir, segment, policy, queue);
            errdefer log.close();
            const manifest = try Manifest.init(queue, zero, log.state.seq, log.state.book.last_tick, log.state.last_hash, segment);
            var self: Self = .{ .log = log, .manifest = manifest, .path = manifest_path, .dir = dir };
            try self.publish(manifest, true);
            return self;
        }
        /// Trusted expected head is supplied independently of the mutable
        /// manifest. A crash-ahead complete but unacknowledged frame is not
        /// silently replayed: exact head mismatch refuses.
        pub fn open(alloc: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, manifest_path: []const u8, policy: w.Policy, queue: Digest, min_seq: u64, min_tick: u64, expected_head: Digest) !Self {
            const bytes = try j.readPrivateCheckpoint(alloc, io, manifest_path);
            defer alloc.free(bytes);
            const manifest = try Manifest.decode(bytes);
            if (std.mem.eql(u8, std.fs.path.basename(manifest_path), manifest.name())) return error.UnsafePath;
            if (!same(manifest.queue, queue)) return error.WrongCoordinator;
            if (manifest.seq < min_seq or manifest.tick < min_tick) return error.ManifestRollback;
            if (!same(manifest.head, expected_head)) return error.ManifestHeadMismatch;
            var log = if (same(manifest.anchor, zero))
                try s.LocalLog(cap).openBound(alloc, io, dir, manifest.name(), policy, queue, manifest.seq, manifest.tick, manifest.head)
            else
                try s.LocalLog(cap).openBoundSegment(alloc, io, dir, manifest.name(), policy, queue, manifest.anchor, manifest.seq, manifest.tick, manifest.head);
            errdefer log.close();
            var self: Self = .{ .log = log, .manifest = manifest, .path = manifest_path, .dir = dir };
            // The explicit restart fence has already been synced; never expose
            // a usable coordinator until the new exact head is also saved.
            try self.commitHead();
            return self;
        }
        pub fn close(self: *Self) void {
            if (self.signer) |*credential| credential.clear();
            if (self.signer_pin) |*pin| std.crypto.secureZero(u8, std.mem.asBytes(pin));
            self.signer = null;
            self.signer_pin = null;
            self.log.close();
        }
        fn healthy(self: *Self) !void {
            try self.log.ensureHealthy();
            if (self.log.state.seq != self.manifest.seq or !same(self.log.state.last_hash, self.manifest.head)) {
                self.log.poisoned = true;
                return error.ManifestHeadMismatch;
            }
            self.readExact() catch |err| {
                self.log.poisoned = true;
                return err;
            };
        }
        fn commitHead(self: *Self) !void {
            if (self.log.state.seq == self.manifest.seq and same(self.log.state.last_hash, self.manifest.head)) return;
            errdefer self.log.poisoned = true;
            if (self.log.state.seq <= self.manifest.seq) return error.ManifestRollback;
            const next = try Manifest.init(self.manifest.queue, self.manifest.anchor, self.log.state.seq, self.log.state.book.last_tick, self.log.state.last_hash, self.manifest.name());
            try self.publish(next, false);
        }
        pub fn add(self: *Self, work: w.Work) !Digest {
            try self.healthy();
            const id = try self.log.add(work);
            try self.commitHead();
            return id;
        }
        pub fn addBatch(self: *Self, works: []const w.Work) !s.BatchAdd {
            try self.healthy();
            const result = try self.log.addBatch(works);
            try self.commitHead();
            return result;
        }
        pub fn claim(self: *Self, comptime challenge_cap: usize, challenges: *h.Challenges(challenge_cap), permit: w.LocalPermit, pins: []const r.Worker, envelope: []const u8, now: u64) !?w.Lease {
            try self.healthy();
            const credit = try self.requireProducerCredit();
            const lease = try challenges.claimLogWithCredit(cap, &self.log, permit, pins, envelope, now, credit);
            try self.commitHead();
            return lease;
        }
        /// The trusted local startup caller must configure before routing
        /// *either* signed claim version to this serialized owner. Cannot
        /// change or disable the limits on a live handle. This is an
        /// in-process trust boundary, not a transport or persisted policy.
        pub fn configureProducerCredit(self: *Self, credit: w.ClaimCredit) !void {
            try self.healthy();
            if (credit.max_live == 0 or credit.max_receipt_bytes == 0) return error.InvalidClaimCredit;
            if (self.producer_credit != null) return error.ClaimCreditAlreadyConfigured;
            self.producer_credit = credit;
        }
        fn requireProducerCredit(self: *const Self) !w.ClaimCredit {
            return self.producer_credit orelse return error.ClaimCreditNotConfigured;
        }
        pub fn claimBatch(self: *Self, comptime challenge_cap: usize, challenges: *h.Challenges(challenge_cap), permit: w.LocalPermit, pins: []const r.Worker, envelope: []const u8, now: u64) !BatchAck {
            try self.healthy();
            const credit = try self.requireProducerCredit();
            return self.claimBatchConfigured(challenge_cap, challenges, permit, pins, envelope, now, credit);
        }
        fn claimBatchConfigured(self: *Self, comptime challenge_cap: usize, challenges: *h.Challenges(challenge_cap), permit: w.LocalPermit, pins: []const r.Worker, envelope: []const u8, now: u64, credit: w.ClaimCredit) !BatchAck {
            const accepted = try challenges.claimBatchLog(cap, &self.log, permit, pins, envelope, now, credit);
            try self.commitHead();
            return .{ .request = accepted.request, .claimed = accepted.claimed, .seq = self.manifest.seq, .head = self.manifest.head };
        }
        /// Explicit trusted startup provision, once per owner handle.
        /// This neither modifies the log nor stores a key in the manifest.
        pub fn provisionSigner(self: *Self, owner_id: Digest, pair: crypto.MLDSA65.KeyPair) !void {
            try self.healthy();
            if (self.signer != null or self.signer_pin != null) return error.SignerAlreadyProvisioned;
            var prepared = try response.ProvisionedSigner.prepare(self.manifest.queue, owner_id, pair);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&prepared));
            self.signer = prepared.credential;
            self.signer_pin = prepared.pin;
        }
        /// Same exact counted ACK and unknown-after-commit semantics, but
        /// amortize the expensive key consistency signing preflight.
        /// The expected owner remains a separate trusted caller input.
        pub fn claimBatchProvisioned(self: *Self, comptime challenge_cap: usize, challenges: *h.Challenges(challenge_cap), permit: w.LocalPermit, pins: []const r.Worker, envelope: []const u8, now: u64, owner_id: Digest) ![response.envelope_bytes]u8 {
            return self.claimBatchProvisionedWith(challenge_cap, challenges, permit, pins, envelope, now, owner_id, response.signTrusted);
        }
        fn claimBatchProvisionedWith(self: *Self, comptime challenge_cap: usize, challenges: *h.Challenges(challenge_cap), permit: w.LocalPermit, pins: []const r.Worker, envelope: []const u8, now: u64, owner_id: Digest, comptime sign: anytype) ![response.envelope_bytes]u8 {
            try self.healthy();
            const credit = try self.requireProducerCredit();
            if (response.envelope_bytes > self.log.policy.max_receipt_bytes) return error.TransferBudget;
            const pin = self.signer_pin orelse return error.SignerNotProvisioned;
            const credential = if (self.signer) |*value| value else return error.SignerNotProvisioned;
            var checked_pair = try credential.checkedPair(pin, self.manifest.queue, owner_id);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&checked_pair));
            return self.claimBatchChecked(challenge_cap, challenges, permit, pins, envelope, now, credit, owner_id, checked_pair, sign);
        }
        /// Transport-free signed v2 ACK. The trusted caller pins the owner
        /// signing identity independently of the worker's request. Preflight
        /// configuration, response size, and signing key before consuming the
        /// worker's challenge. Claim frames and exact manifest are committed
        /// before signing. Unknown reply after commit is NOT a rollback.
        pub fn claimBatchSigned(self: *Self, comptime challenge_cap: usize, challenges: *h.Challenges(challenge_cap), permit: w.LocalPermit, pins: []const r.Worker, envelope: []const u8, now: u64, owner_id: Digest, pair: crypto.MLDSA65.KeyPair) ![response.envelope_bytes]u8 {
            return self.claimBatchSignedWith(challenge_cap, challenges, permit, pins, envelope, now, owner_id, pair, response.signTrusted);
        }
        fn claimBatchSignedWith(self: *Self, comptime challenge_cap: usize, challenges: *h.Challenges(challenge_cap), permit: w.LocalPermit, pins: []const r.Worker, envelope: []const u8, now: u64, owner_id: Digest, pair: crypto.MLDSA65.KeyPair, comptime sign: anytype) ![response.envelope_bytes]u8 {
            try self.healthy();
            const credit = try self.requireProducerCredit();
            if (response.envelope_bytes > self.log.policy.max_receipt_bytes) return error.TransferBudget;
            var checked_pair = try response.validateSigner(owner_id, pair);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&checked_pair));
            return self.claimBatchChecked(challenge_cap, challenges, permit, pins, envelope, now, credit, owner_id, checked_pair, sign);
        }
        fn claimBatchChecked(self: *Self, comptime challenge_cap: usize, challenges: *h.Challenges(challenge_cap), permit: w.LocalPermit, pins: []const r.Worker, envelope: []const u8, now: u64, credit: w.ClaimCredit, owner_id: Digest, checked_pair: crypto.MLDSA65.KeyPair, comptime sign: anytype) ![response.envelope_bytes]u8 {
            const committed = try self.claimBatchConfigured(challenge_cap, challenges, permit, pins, envelope, now, credit);
            // This includes the exact unchanged-head/no-work case. If
            // rechecking or signing fails here, the claim was already
            // acknowledged locally: never retry the consumed nonce, remove
            // its frame, or promise that no work was granted.
            self.healthy() catch return error.PostCommitReplyUnknown;
            const bytes = self.manifest.encode();
            const receipt: response.Receipt = .{
                .request = committed.request,
                .owner = owner_id,
                .request_digest = response.requestCommitment(envelope),
                .stamp = .{ .seq = committed.seq, .tick = self.manifest.tick, .head = committed.head, .manifest_digest = bytes[hash_at..][0..32].* },
                .claimed = committed.claimed,
            };
            return sign(receipt, checked_pair) catch return error.PostCommitReplyUnknown;
        }
        pub fn submit(self: *Self, prefix: []const u8, pins: []const r.Worker, envelope: []const u8, now: u64) !w.Submission {
            try self.healthy();
            const status = try a.submit(cap, &self.log, self.manifest.queue, prefix, pins, envelope, now);
            try self.commitHead();
            return status;
        }
        pub fn planForReview(self: *Self, prefix: []const u8, validators: []const q.Validator, task: Digest, expected_artifact: Digest, expected_output: Digest, required_domains: u8) !q.Plan {
            try self.healthy();
            return q.planFromLog(cap, &self.log, self.manifest.queue, prefix, validators, task, expected_artifact, expected_output, required_domains);
        }
        pub fn rotate(self: *Self, name: []const u8) !void {
            try self.healthy();
            if (std.mem.eql(u8, std.fs.path.basename(self.path), name)) return error.UnsafePath;
            const anchor = try self.log.prepareRotation(self.dir, name);
            errdefer self.log.poisoned = true;
            const next = try Manifest.init(self.manifest.queue, anchor, self.log.state.seq, self.log.state.book.last_tick, self.log.state.last_hash, name);
            try self.publish(next, false);
            try self.log.activatePrepared(anchor);
        }
    };
}

test "manifest commit failure after synced operation poisons owner without acknowledgement" {
    const t = std.testing;
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const path = try std.fs.path.join(alloc, &.{ root, "manifest.bin" });
    defer alloc.free(path);
    const test_policy: w.Policy = .{ .enabled = true };
    const queue: Digest = @splat(27);
    const work: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = q.envelope_bytes };
    var owner = try Owner(2).create(alloc, t.io, tmp.dir, path, "one.bin", test_policy, queue);
    var live = true;
    defer if (live) owner.close();
    const before = owner.manifest;
    _ = try owner.log.add(work); // exact synced frame, no wrapper acknowledgement
    try tmp.dir.deleteFile(t.io, "manifest.bin");
    try t.expectError(error.FileNotFound, owner.commitHead());
    try t.expect(owner.log.poisoned);
    try t.expectEqual(before, owner.manifest);
    try t.expectError(error.PoisonedLog, owner.add(work));
    owner.close();
    live = false;
    // Restoring the old trusted manifest may not silently accept the complete
    // but unacknowledged later frame.
    try j.writePrivateCheckpoint(t.io, path, &before.encode());
    try t.expectError(error.LogHeadMismatch, Owner(2).open(alloc, t.io, tmp.dir, path, test_policy, queue, before.seq, before.tick, before.head));
}

test "manifest canonical padding and format marker reject recomputed hashes" {
    const t = std.testing;
    const queue: Digest = @splat(27);
    const initial = try Manifest.init(queue, zero, 0, 0, try l.boundGenesis(queue), "a.bin");
    var bytes = initial.encode();
    // A self-consistent digest is not enough: padding and kind stay canonical.
    bytes[249] = 0x77;
    @memcpy(bytes[hash_at..], &digest(bytes[0..hash_at]));
    try t.expectError(error.InvalidManifest, Manifest.decode(&bytes));
    bytes = initial.encode();
    bytes[40] = 1;
    @memcpy(bytes[hash_at..], &digest(bytes[0..hash_at]));
    try t.expectError(error.InvalidManifest, Manifest.decode(&bytes));
}

test "configured owner counts live older leases across model and environment when limit is lower than use" {
    const t = std.testing;
    const alloc = t.allocator;
    const c = @import("hive_crypto.zig");
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const path = try std.fs.path.join(alloc, &.{ root, "migrated.bin" });
    defer alloc.free(path);
    const policy: w.Policy = .{ .enabled = true };
    const queue: Digest = @splat(31);
    const work: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = q.envelope_bytes };
    var other = work;
    other.env = @splat(8);
    other.model = @splat(9);
    other.seed = 2;
    var fresh = work;
    fresh.seed = 3;
    var owner = try Owner(4).create(alloc, t.io, tmp.dir, path, "one.bin", policy, queue);
    defer owner.close();
    _ = try owner.add(work);
    _ = try owner.add(other);
    const next_task = try owner.add(fresh);
    const key = try c.generateDeterministic(@splat(1));
    const pin: r.Worker = .{ .id = c.keyIdFromPublicKey(key.public_key), .public_key = c.publicKeyB64(key.public_key) };
    const pins = [_]r.Worker{pin};
    const permit: w.LocalPermit = .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .local_model = work.model, .env = work.env, .peer = pin.id };
    var other_permit = permit;
    other_permit.env = other.env;
    other_permit.local_model = other.model;
    var challenges = try h.Challenges(1).initForTesting(queue, @splat(51));
    defer challenges.deinit();

    // Test-only migration fixture: write two genuine old, uncapped signed
    // local-log grants and acknowledge their heads, reproducing the
    // historical owner behavior. Not an alternate public owner route.
    const ch1 = try challenges.issue(policy, &pins, pin.id, 1, 10);
    const pull1: h.Pull = .{ .coordinator = queue, .nonce = ch1.nonce, .peer = pin.id, .env = work.env, .model = work.model, .ttl = 10 };
    const lease1 = (try challenges.claimLog(4, &owner.log, permit, &pins, &try h.signPull(pull1, key), 1)).?;
    try owner.commitHead();
    const ch2 = try challenges.issue(policy, &pins, pin.id, 2, 10);
    const pull2: h.Pull = .{ .coordinator = queue, .nonce = ch2.nonce, .peer = pin.id, .env = other.env, .model = other.model, .ttl = 10 };
    const lease2 = (try challenges.claimLog(4, &owner.log, other_permit, &pins, &try h.signPull(pull2, key), 2)).?;
    try owner.commitHead();
    try t.expectEqual(work.digest(), lease1.task);
    try t.expectEqual(other.digest(), lease2.task);
    try t.expectEqual(w.CreditUse{ .live = 2, .receipt_bytes = 2 * work.receipt_bytes }, try owner.log.state.book.liveClaimCredit(pin.id, 3));
    const before = owner.manifest;
    const size = (try owner.log.file.stat(t.io)).size;
    try owner.configureProducerCredit(.{ .max_live = 1, .max_receipt_bytes = work.receipt_bytes });
    const ch3 = try challenges.issue(policy, &pins, pin.id, 3, 10);
    var request: h.Pull = pull1;
    request.nonce = ch3.nonce;
    try t.expectError(error.ClaimCreditExhausted, owner.claim(1, &challenges, permit, &pins, &try h.signPull(request, key), 3));
    const ch4 = try challenges.issue(policy, &pins, pin.id, 4, 10);
    request.nonce = ch4.nonce;
    try t.expectError(error.ClaimCreditExhausted, owner.claimBatch(1, &challenges, permit, &pins, &try h.signBatchPull(.{ .pull = request, .count = 1 }, key), 4));
    try t.expectEqual(before, owner.manifest);
    try t.expectEqual(size, (try owner.log.file.stat(t.io)).size);
    // At exact expiry of the first grant, the surviving *different* model
    // still consumes the only slot. It is not a per-model credit cap.
    const ch5 = try challenges.issue(policy, &pins, pin.id, lease1.expires, 10);
    request.nonce = ch5.nonce;
    try t.expectError(error.ClaimCreditExhausted, owner.claim(1, &challenges, permit, &pins, &try h.signPull(request, key), lease1.expires));
    try t.expectEqual(before, owner.manifest);
    try t.expectEqual(size, (try owner.log.file.stat(t.io)).size);
    // Once both old leases expire, FIFO retry of the first task is allowed.
    // No work is skipped to prefer a newly queued task.
    const ch6 = try challenges.issue(policy, &pins, pin.id, lease2.expires, 10);
    request.nonce = ch6.nonce;
    const ack = try owner.claimBatch(1, &challenges, permit, &pins, &try h.signBatchPull(.{ .pull = request, .count = 1 }, key), lease2.expires);
    try t.expectEqual(@as(usize, 1), ack.claimed.len);
    try t.expectEqual(lease1.task, ack.claimed.leases[0].?.task);
    try t.expect(ack.claimed.leases[0].?.epoch > lease1.epoch);
    try t.expect(!same(next_task, ack.claimed.leases[0].?.task));
    try t.expectEqual(before.seq + 1, ack.seq);
}

test "post-commit signing failure leaves durable grant and consumed nonce until expiry" {
    const t = std.testing;
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const path = try std.fs.path.join(alloc, &.{ root, "signed-unknown.manifest" });
    defer alloc.free(path);
    const policy: w.Policy = .{ .enabled = true };
    const queue: Digest = @splat(31);
    const work: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = q.envelope_bytes };
    var owner = try Owner(3).create(alloc, t.io, tmp.dir, path, "events.bin", policy, queue);
    defer owner.close();
    const id1 = try owner.add(work);
    var other = work;
    other.seed = 2;
    _ = try owner.add(other);
    try owner.configureProducerCredit(.{ .max_live = 1, .max_receipt_bytes = work.receipt_bytes });
    const owner_key = try crypto.generateDeterministic(@splat(41));
    const owner_id = crypto.keyIdFromPublicKey(owner_key.public_key);
    const worker_key = try crypto.generateDeterministic(@splat(42));
    const worker: r.Worker = .{ .id = crypto.keyIdFromPublicKey(worker_key.public_key), .public_key = crypto.publicKeyB64(worker_key.public_key) };
    const pins = [_]r.Worker{worker};
    const permit: w.LocalPermit = .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .local_model = work.model, .env = work.env, .peer = worker.id };
    var challenges = try h.Challenges(1).initForTesting(queue, @splat(52));
    defer challenges.deinit();
    const challenge = try challenges.issue(policy, &pins, worker.id, 1, 10);
    var req: h.BatchPull = .{ .pull = .{ .coordinator = queue, .nonce = challenge.nonce, .peer = worker.id, .env = work.env, .model = work.model, .ttl = 5 }, .count = 1 };
    const signed = try h.signBatchPull(req, worker_key);
    const before = owner.manifest;
    const size = (try owner.log.file.stat(t.io)).size;
    const Fault = struct {
        fn sign(_: response.Receipt, _: crypto.MLDSA65.KeyPair) ![response.envelope_bytes]u8 {
            return error.InjectedSigningFailure;
        }
    };
    // Private test-only hook: actual configured owner, auth, durable claim,
    // exact manifest readback; only the final signing operation fails.
    try t.expectError(error.PostCommitReplyUnknown, owner.claimBatchSignedWith(1, &challenges, permit, &pins, &signed, 2, owner_id, owner_key, Fault.sign));
    try t.expectEqual(before.seq + 1, owner.manifest.seq);
    try t.expectEqual(size + l.record_bytes, (try owner.log.file.stat(t.io)).size);
    const stored = try j.readPrivateCheckpoint(alloc, t.io, path);
    defer alloc.free(stored);
    try t.expectEqual(owner.manifest, try Manifest.decode(stored));
    try t.expectEqual(w.CreditUse{ .live = 1, .receipt_bytes = work.receipt_bytes }, try owner.log.state.book.liveClaimCredit(worker.id, 2));
    const committed = owner.manifest;
    try t.expectError(error.StaleChallenge, owner.claimBatchSigned(1, &challenges, permit, &pins, &signed, 3, owner_id, owner_key));
    const later = try challenges.issue(policy, &pins, worker.id, 3, 10);
    req.pull.nonce = later.nonce;
    const another = try h.signBatchPull(req, worker_key);
    try t.expectError(error.ClaimCreditExhausted, owner.claimBatchSigned(1, &challenges, permit, &pins, &another, 3, owner_id, owner_key));
    try t.expectEqual(committed, owner.manifest);
    try t.expectEqual(size + l.record_bytes, (try owner.log.file.stat(t.io)).size);
    // An explicit new request at exact expiry can receive the FIFO task
    // under the next epoch. Nothing was automatically retransmitted.
    const after_expiry = try challenges.issue(policy, &pins, worker.id, 7, 10);
    req.pull.nonce = after_expiry.nonce;
    const new_envelope = try h.signBatchPull(req, worker_key);
    const ack = try owner.claimBatchSigned(1, &challenges, permit, &pins, &new_envelope, 7, owner_id, owner_key);
    var verifier = try response.Verifier(1).init(.{ .id = owner_id, .public_key = crypto.publicKeyB64(owner_key.public_key) }, queue, worker.id, policy, null);
    try verifier.begin(after_expiry, &new_envelope, 7);
    const receipt = try verifier.verify(&ack, 7);
    try t.expectEqual(id1, receipt.claimed.leases[0].?.task);
    try t.expectEqual(@as(u64, 2), receipt.claimed.leases[0].?.epoch);
    try t.expectEqual(committed.seq + 1, receipt.stamp.seq);
}

test "provisioned post-commit signing failure leaves durable grant and consumed nonce until expiry" {
    const t = std.testing;
    const alloc = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", alloc);
    defer alloc.free(root);
    const path = try std.fs.path.join(alloc, &.{ root, "signed-unknown.manifest" });
    defer alloc.free(path);
    const policy: w.Policy = .{ .enabled = true };
    const queue: Digest = @splat(31);
    const work: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = q.envelope_bytes };
    var owner = try Owner(3).create(alloc, t.io, tmp.dir, path, "events.bin", policy, queue);
    defer owner.close();
    const id1 = try owner.add(work);
    var other = work;
    other.seed = 2;
    _ = try owner.add(other);
    try owner.configureProducerCredit(.{ .max_live = 1, .max_receipt_bytes = work.receipt_bytes });
    const owner_key = try crypto.generateDeterministic(@splat(41));
    const owner_id = crypto.keyIdFromPublicKey(owner_key.public_key);
    try owner.provisionSigner(owner_id, owner_key);
    const worker_key = try crypto.generateDeterministic(@splat(42));
    const worker: r.Worker = .{ .id = crypto.keyIdFromPublicKey(worker_key.public_key), .public_key = crypto.publicKeyB64(worker_key.public_key) };
    const pins = [_]r.Worker{worker};
    const permit: w.LocalPermit = .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .local_model = work.model, .env = work.env, .peer = worker.id };
    var challenges = try h.Challenges(1).initForTesting(queue, @splat(52));
    defer challenges.deinit();
    const challenge = try challenges.issue(policy, &pins, worker.id, 1, 10);
    var req: h.BatchPull = .{ .pull = .{ .coordinator = queue, .nonce = challenge.nonce, .peer = worker.id, .env = work.env, .model = work.model, .ttl = 5 }, .count = 1 };
    const signed = try h.signBatchPull(req, worker_key);
    const before = owner.manifest;
    const size = (try owner.log.file.stat(t.io)).size;
    const Fault = struct {
        fn sign(_: response.Receipt, _: crypto.MLDSA65.KeyPair) ![response.envelope_bytes]u8 {
            return error.InjectedSigningFailure;
        }
    };
    // Private test-only hook: actual configured owner, auth, durable claim,
    // exact manifest readback; only the final signing operation fails.
    try t.expectError(error.PostCommitReplyUnknown, owner.claimBatchProvisionedWith(1, &challenges, permit, &pins, &signed, 2, owner_id, Fault.sign));
    try t.expectEqual(before.seq + 1, owner.manifest.seq);
    try t.expectEqual(size + l.record_bytes, (try owner.log.file.stat(t.io)).size);
    const stored = try j.readPrivateCheckpoint(alloc, t.io, path);
    defer alloc.free(stored);
    try t.expectEqual(owner.manifest, try Manifest.decode(stored));
    try t.expectEqual(w.CreditUse{ .live = 1, .receipt_bytes = work.receipt_bytes }, try owner.log.state.book.liveClaimCredit(worker.id, 2));
    const committed = owner.manifest;
    try t.expectError(error.StaleChallenge, owner.claimBatchProvisioned(1, &challenges, permit, &pins, &signed, 3, owner_id));
    const later = try challenges.issue(policy, &pins, worker.id, 3, 10);
    req.pull.nonce = later.nonce;
    const another = try h.signBatchPull(req, worker_key);
    try t.expectError(error.ClaimCreditExhausted, owner.claimBatchProvisioned(1, &challenges, permit, &pins, &another, 3, owner_id));
    try t.expectEqual(committed, owner.manifest);
    try t.expectEqual(size + l.record_bytes, (try owner.log.file.stat(t.io)).size);
    // An explicit new request at exact expiry can receive the FIFO task
    // under the next epoch. Nothing was automatically retransmitted.
    const after_expiry = try challenges.issue(policy, &pins, worker.id, 7, 10);
    req.pull.nonce = after_expiry.nonce;
    const new_envelope = try h.signBatchPull(req, worker_key);
    const ack = try owner.claimBatchProvisioned(1, &challenges, permit, &pins, &new_envelope, 7, owner_id);
    var verifier = try response.Verifier(1).init(.{ .id = owner_id, .public_key = crypto.publicKeyB64(owner_key.public_key) }, queue, worker.id, policy, null);
    try verifier.begin(after_expiry, &new_envelope, 7);
    const receipt = try verifier.verify(&ack, 7);
    try t.expectEqual(id1, receipt.claimed.leases[0].?.task);
    try t.expectEqual(@as(u64, 2), receipt.claimed.leases[0].?.epoch);
    try t.expectEqual(committed.seq + 1, receipt.stamp.seq);
}
