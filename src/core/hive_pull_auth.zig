//! Transport-free authenticated pull admission. No network endpoints, worker
//! enrollment, model bytes, private prompts, executable payloads or telemetry.
//! Challenges are coordinator-issued and single-use; a new process MUST use a
//! fresh unpredictable 32-byte boot secret before accepting a pull. The caller
//! serializes Book and durable.Local in the same private coordinator owner.
const std = @import("std");
const w = @import("hive_work_protocol.zig");
const d = @import("hive_work_durable.zig");
const log_storage = @import("hive_work_log_local.zig");
const log_receipt = @import("hive_authenticated_log.zig");
const quorum = @import("hive_result_quorum.zig");
const crypto = @import("hive_crypto.zig");
const r = @import("hive_result_receipt.zig");
const zero: w.Digest = @splat(0);
const domain = "myelin.hive.pull.v1\x00";
pub const payload_bytes = 169;
pub const envelope_bytes = payload_bytes + crypto.sig_bytes;
const signing_bytes = domain.len + payload_bytes;

fn same(a: w.Digest, b: w.Digest) bool {
    return std.crypto.timing_safe.eql(w.Digest, a, b);
}

pub const Pull = struct {
    coordinator: w.Digest,
    nonce: w.Digest,
    peer: w.Digest,
    env: w.Digest,
    model: w.Digest,
    ttl: u64,
    pub fn encode(p: Pull) [payload_bytes]u8 {
        var b: [payload_bytes]u8 = undefined;
        b[0] = 1;
        @memcpy(b[1..33], &p.coordinator);
        @memcpy(b[33..65], &p.nonce);
        @memcpy(b[65..97], &p.peer);
        @memcpy(b[97..129], &p.env);
        @memcpy(b[129..161], &p.model);
        std.mem.writeInt(u64, b[161..169], p.ttl, .little);
        return b;
    }
    pub fn decode(b: []const u8) !Pull {
        if (b.len != payload_bytes) return error.InvalidPullLength;
        if (b[0] != 1) return error.InvalidPullVersion;
        const p: Pull = .{ .coordinator = b[1..33].*, .nonce = b[33..65].*, .peer = b[65..97].*, .env = b[97..129].*, .model = b[129..161].*, .ttl = std.mem.readInt(u64, b[161..169], .little) };
        for ([_]w.Digest{ p.coordinator, p.nonce, p.peer, p.env, p.model }) |id| if (same(id, zero)) return error.MissingIdentity;
        if (p.ttl == 0) return error.NotAllowed;
        return p;
    }
};
fn signingBytes(p: Pull) [signing_bytes]u8 {
    return domain.* ++ p.encode();
}
pub fn signPull(p: Pull, pair: crypto.MLDSA65.KeyPair) ![envelope_bytes]u8 {
    if (!same(p.peer, crypto.keyIdFromPublicKey(pair.public_key))) return error.WrongWorker;
    const encoded = p.encode();
    _ = try Pull.decode(&encoded);
    const signature = try crypto.sign(pair, &signingBytes(p));
    return encoded ++ try crypto.decodeBase64Url(crypto.sig_bytes, &signature);
}

// The signed count is part of a distinct v2 domain/version. A v1 signature
// or a locally supplied count can never authorize additional work.
const batch_domain = "myelin.hive.pull.v2\x00";
pub const batch_payload_bytes = payload_bytes + 1;
pub const batch_envelope_bytes = batch_payload_bytes + crypto.sig_bytes;
pub const BatchPull = struct {
    pull: Pull,
    count: u8,
    pub fn encode(p: BatchPull) [batch_payload_bytes]u8 {
        var b = p.pull.encode() ++ [1]u8{p.count};
        b[0] = 2;
        return b;
    }
    pub fn decode(b: []const u8) !BatchPull {
        if (b.len != batch_payload_bytes) return error.InvalidPullLength;
        if (b[0] != 2) return error.InvalidPullVersion;
        if (b[payload_bytes] == 0 or b[payload_bytes] > log_storage.max_claim_batch) return error.InvalidClaimBatch;
        var original = b[0..payload_bytes].*;
        original[0] = 1;
        return .{ .pull = try Pull.decode(&original), .count = b[payload_bytes] };
    }
};
fn batchSigning(p: BatchPull) [batch_domain.len + batch_payload_bytes]u8 {
    return batch_domain.* ++ p.encode();
}
pub fn signBatchPull(p: BatchPull, pair: crypto.MLDSA65.KeyPair) ![batch_envelope_bytes]u8 {
    if (!same(p.pull.peer, crypto.keyIdFromPublicKey(pair.public_key))) return error.WrongWorker;
    const encoded = p.encode();
    _ = try BatchPull.decode(&encoded);
    const signature = try crypto.sign(pair, &batchSigning(p));
    return encoded ++ try crypto.decodeBase64Url(crypto.sig_bytes, &signature);
}
pub const AcceptedBatch = struct { request: BatchPull, claimed: log_storage.ClaimBatch };

fn pinFor(workers: []const r.Worker, id: w.Digest) !r.Worker {
    var found: ?r.Worker = null;
    for (workers) |pin| {
        if (!same(pin.id, id)) continue;
        if (found != null) return error.AmbiguousWorker;
        if (!same(try crypto.keyIdFromB64(&pin.public_key), id)) return error.UntrustedWorker;
        found = pin;
    }
    return found orelse error.UntrustedWorker;
}

pub const Challenge = struct { coordinator: w.Digest, peer: w.Digest, nonce: w.Digest, expires: u64 };

pub fn Challenges(comptime capacity: usize) type {
    if (capacity == 0 or capacity > 1024) @compileError("bounded pull challenge book required");
    return struct {
        const Self = @This();
        coordinator: w.Digest,
        boot_secret: w.Digest,
        sequence: u64 = 0,
        last_tick: u64 = 0,
        slots: [capacity]?Challenge = @splat(null),

        pub fn init(io: std.Io, coordinator: w.Digest) !Self {
            var secret: w.Digest = undefined;
            try io.randomSecure(&secret); // no less-secure fallback, including on restart
            defer std.crypto.secureZero(u8, &secret);
            return initWithSecret(coordinator, secret);
        }
        fn initWithSecret(coordinator: w.Digest, fresh_secret: w.Digest) !Self {
            if (same(coordinator, zero) or same(fresh_secret, zero)) return error.MissingIdentity;
            return .{ .coordinator = coordinator, .boot_secret = fresh_secret };
        }
        pub fn initForTesting(coordinator: w.Digest, secret: w.Digest) !Self {
            if (!@import("builtin").is_test) @compileError("deterministic pull secrets are test-only");
            return initWithSecret(coordinator, secret);
        }
        pub fn deinit(self: *Self) void {
            std.crypto.secureZero(u8, &self.boot_secret);
            self.slots = @splat(null);
            self.coordinator = zero;
        }
        // Refuse unauthenticated/unapproved identities before allocating a slot.
        // The actual transport must still authenticate the challenge endpoint and rate limit.
        pub fn issue(self: *Self, policy: w.Policy, workers: []const r.Worker, peer: w.Digest, now: u64, ttl: u64) !Challenge {
            if (!policy.enabled or same(self.coordinator, zero) or ttl == 0 or ttl > policy.max_lease_ticks) return error.NotAllowed;
            if (now < self.last_tick) return error.ClockRewind;
            self.last_tick = now; // coordinator-observed, never supplied by the peer
            _ = try pinFor(workers, peer);
            const expires = std.math.add(u64, now, ttl) catch return error.ClockOverflow;
            const next = std.math.add(u64, self.sequence, 1) catch return error.ChallengeOverflow;
            var slot: ?usize = null;
            for (self.slots, 0..) |candidate, i| {
                if (candidate) |c| {
                    if (same(c.peer, peer) and now < c.expires) return error.ChallengeOutstanding;
                    if (now >= c.expires and slot == null) slot = i;
                } else if (slot == null) slot = i;
            }
            const i = slot orelse return error.ChallengeBookFull;
            var counter: [8]u8 = undefined;
            std.mem.writeInt(u64, &counter, next, .little);
            var mac = std.crypto.auth.hmac.sha2.HmacSha256.init(&self.boot_secret);
            mac.update("myelin.hive.pull.challenge.v1\x00");
            mac.update(&self.coordinator);
            mac.update(&peer);
            mac.update(&counter);
            var nonce: w.Digest = undefined;
            mac.final(&nonce);
            if (same(nonce, zero)) return error.InvalidNonce;
            const challenge: Challenge = .{ .coordinator = self.coordinator, .peer = peer, .nonce = nonce, .expires = expires };
            self.slots[i] = challenge;
            self.sequence = next;
            self.last_tick = now;
            return challenge;
        }
        // Verify request and one live challenge before any lease mutation.
        // LocalPermit must be independently supplied by a local/owned worker
        // policy boundary; a signature alone never asserts real resources or consent.
        pub fn claimLocal(self: *Self, comptime work_capacity: usize, local: *d.Local(work_capacity), policy: w.Policy, permit: w.LocalPermit, workers: []const r.Worker, envelope: []const u8, now: u64) !?w.Lease {
            const ttl = try self.consume(policy, permit, workers, envelope, now);
            return local.claim(policy, permit, now, ttl);
        }
        /// Trusted legacy local-log operation; NOT an owner-facing transport
        /// endpoint. It preserves existing direct local caller behavior.
        pub fn claimLog(self: *Self, comptime work_capacity: usize, local: *log_storage.LocalLog(work_capacity), permit: w.LocalPermit, workers: []const r.Worker, envelope: []const u8, now: u64) !?w.Lease {
            const ttl = try self.authorizeLog(work_capacity, local, permit, workers, envelope, now);
            return local.claim(permit, now, ttl);
        }
        /// The owner-facing primitive requires a concrete credit limit:
        /// there is no null/unlimited branch on this route. The trusted
        /// owner must durably acknowledge the manifest before replying.
        pub fn claimLogWithCredit(self: *Self, comptime work_capacity: usize, local: *log_storage.LocalLog(work_capacity), permit: w.LocalPermit, workers: []const r.Worker, envelope: []const u8, now: u64, credit: w.ClaimCredit) !?w.Lease {
            const ttl = try self.authorizeLog(work_capacity, local, permit, workers, envelope, now);
            return local.claimWithCredit(permit, now, ttl, credit);
        }
        fn authorizeLog(self: *Self, comptime work_capacity: usize, local: *log_storage.LocalLog(work_capacity), permit: w.LocalPermit, workers: []const r.Worker, envelope: []const u8, now: u64) !u64 {
            try local.requireQueue(self.coordinator);
            const ttl = try self.consume(local.policy, permit, workers, envelope, now);
            // Every signed assignment must also fit a compact independent
            // validator receipt; an unreviewable job is refused before a lease.
            try local.state.book.requireReceiptFloor(local.policy, permit, @max(log_receipt.envelope_bytes, quorum.envelope_bytes));
            return ttl;
        }
        /// Trusted owner adapter must commit its manifest before exposing the
        /// result. One shared challenge book for both wire versions.
        pub fn claimBatchLog(self: *Self, comptime work_capacity: usize, local: *log_storage.LocalLog(work_capacity), permit: w.LocalPermit, workers: []const r.Worker, envelope: []const u8, now: u64, credit: w.ClaimCredit) !AcceptedBatch {
            try local.requireQueue(self.coordinator);
            const request = try self.consumeVersioned(true, local.policy, permit, workers, envelope, now);
            try local.state.book.requireReceiptFloor(local.policy, permit, @max(log_receipt.envelope_bytes, quorum.envelope_bytes));
            const claimed = try local.claimBatchWithCredit(permit, now, request.pull.ttl, request.count, credit);
            return .{ .request = request, .claimed = claimed };
        }
        fn consume(self: *Self, policy: w.Policy, permit: w.LocalPermit, workers: []const r.Worker, envelope: []const u8, now: u64) !u64 {
            return (try self.consumeVersioned(false, policy, permit, workers, envelope, now)).pull.ttl;
        }
        fn consumeVersioned(self: *Self, comptime batch: bool, policy: w.Policy, permit: w.LocalPermit, workers: []const r.Worker, envelope: []const u8, now: u64) !BatchPull {
            if (!policy.enabled or same(self.coordinator, zero) or !permit.consent or permit.foreground_busy or !permit.thermal_ok or !permit.memory_fit) return error.NotAllowed;
            if (now < self.last_tick) return error.ClockRewind;
            self.last_tick = now; // even an expired/refused request cannot rewind time
            const bytes = if (batch) batch_payload_bytes else payload_bytes;
            if (envelope.len != bytes + crypto.sig_bytes) return error.InvalidPullLength;
            if (envelope.len > policy.max_receipt_bytes) return error.TransferBudget;
            const request: BatchPull = if (batch) try BatchPull.decode(envelope[0..bytes]) else .{ .pull = try Pull.decode(envelope[0..bytes]), .count = 1 };
            const p = request.pull;
            if (!same(p.coordinator, self.coordinator)) return error.WrongCoordinator;
            if (!same(p.peer, permit.peer) or !same(p.env, permit.env) or !same(p.model, permit.local_model)) return error.WrongLocalPermit;
            if (p.ttl > policy.max_lease_ticks) return error.NotAllowed;
            const pin = try pinFor(workers, p.peer);
            var slot: ?usize = null;
            for (self.slots, 0..) |candidate, i| if (candidate) |c| {
                if (same(c.peer, p.peer) and same(c.nonce, p.nonce) and now < c.expires) slot = i;
            };
            const i = slot orelse return error.StaleChallenge;
            const raw: *const [crypto.sig_bytes]u8 = envelope[bytes..][0..crypto.sig_bytes];
            const sig = crypto.encodeBase64Url(crypto.sig_bytes, raw);
            if (batch) try crypto.verify(&pin.public_key, &batchSigning(request), &sig) else try crypto.verify(&pin.public_key, &signingBytes(p), &sig);
            // Consume before durable claim: a storage failure or no work needs
            // a new challenge, not retransmission under the old authorization.
            self.slots[i] = null;
            self.last_tick = now;
            return request;
        }
    };
}
