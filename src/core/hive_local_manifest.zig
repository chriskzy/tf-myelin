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
        // Trusted owner configuration, disabled by default. On reopen the
        // caller must explicitly configure again before admitting v2 pulls.
        producer_credit: ?w.ClaimCredit = null,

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
            const lease = try challenges.claimLogWithCredit(cap, &self.log, permit, pins, envelope, now, self.producer_credit);
            try self.commitHead();
            return lease;
        }
        /// One trusted configuration for every v1 and v2 claim on this
        /// serialized owner. Cannot change or disable it on a live handle.
        pub fn configureProducerCredit(self: *Self, credit: w.ClaimCredit) !void {
            try self.healthy();
            if (credit.max_live == 0 or credit.max_receipt_bytes == 0) return error.InvalidClaimCredit;
            if (self.producer_credit != null) return error.ClaimCreditAlreadyConfigured;
            self.producer_credit = credit;
        }
        pub fn claimBatch(self: *Self, comptime challenge_cap: usize, challenges: *h.Challenges(challenge_cap), permit: w.LocalPermit, pins: []const r.Worker, envelope: []const u8, now: u64) !BatchAck {
            try self.healthy();
            const credit = self.producer_credit orelse return error.ClaimCreditNotConfigured;
            const accepted = try challenges.claimBatchLog(cap, &self.log, permit, pins, envelope, now, credit);
            try self.commitHead();
            return .{ .request = accepted.request, .claimed = accepted.claimed, .seq = self.manifest.seq, .head = self.manifest.head };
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
