//! Transport-free, signed owner acknowledgement for the counted v2 pull.
//! The trusted serialized owner signs only after acknowledging its manifest.
//! The signature attests that owner's claim/manifest commitment; it is not
//! independently verifiable storage, a physical reservation, or transport auth.
const std = @import("std");
const w = @import("hive_work_protocol.zig");
const h = @import("hive_pull_auth.zig");
const s = @import("hive_work_log_local.zig");
const crypto = @import("hive_crypto.zig");
const Digest = w.Digest;
const zero: Digest = @splat(0);
const domain = "myelin.hive.owner-counted-ack.v1\x00";
const request_domain = "myelin.hive.owner-ack-request.v1\x00";
const request_at = 1;
const owner_at = request_at + h.batch_payload_bytes;
const request_digest_at = owner_at + 32;
const seq_at = request_digest_at + 32;
const tick_at = seq_at + 8;
const head_at = tick_at + 8;
const manifest_at = head_at + 32;
const count_at = manifest_at + 32;
const slots_at = count_at + 1;
const slot_bytes = 48;
pub const payload_bytes = slots_at + s.max_claim_batch * slot_bytes;
pub const envelope_bytes = payload_bytes + crypto.sig_bytes;
comptime {
    std.debug.assert(payload_bytes == 700);
    std.debug.assert(envelope_bytes == 4009);
    std.debug.assert(envelope_bytes <= (w.Policy{}).max_receipt_bytes);
}

fn same(a: Digest, b: Digest) bool {
    return std.crypto.timing_safe.eql(Digest, a, b);
}

pub const OwnerPin = struct { id: Digest, public_key: [crypto.pk_b64_len]u8 };
pub const ManifestStamp = struct {
    seq: u64,
    tick: u64,
    head: Digest,
    manifest_digest: Digest,
    fn validate(self: ManifestStamp) !void {
        if (same(self.head, zero) or same(self.manifest_digest, zero)) return error.InvalidManifestStamp;
    }
};

/// Commits the actual authenticated v2 envelope, not an unsigned caller's
/// reconstruction. The caller checks exact length and request identity.
pub fn requestCommitment(envelope: []const u8) Digest {
    var sha = std.crypto.hash.sha2.Sha256.init(.{});
    sha.update(request_domain);
    sha.update(envelope);
    return sha.finalResult();
}

pub const Receipt = struct {
    request: h.BatchPull,
    owner: Digest,
    request_digest: Digest,
    stamp: ManifestStamp,
    claimed: s.ClaimBatch,

    fn validate(self: Receipt) !void {
        _ = try h.BatchPull.decode(&self.request.encode());
        if (same(self.owner, zero) or same(self.request_digest, zero)) return error.MissingIdentity;
        try self.stamp.validate();
        if (self.claimed.len > self.request.count or self.claimed.len > s.max_claim_batch) return error.InvalidAckCount;
        if (self.stamp.seq < @as(u64, @intCast(self.claimed.len))) return error.InvalidManifestStamp;
        const expiry = std.math.add(u64, self.stamp.tick, self.request.pull.ttl) catch return error.InvalidAckLease;
        for (self.claimed.leases, 0..) |maybe_lease, i| {
            if (i >= self.claimed.len) {
                if (maybe_lease != null) return error.InvalidAckCount;
                continue;
            }
            const lease = maybe_lease orelse return error.InvalidAckCount;
            if (same(lease.task, zero) or !same(lease.peer, self.request.pull.peer) or lease.epoch == 0 or lease.expires != expiry) return error.InvalidAckLease;
            for (self.claimed.leases[0..i]) |prior| if (same(prior.?.task, lease.task)) return error.DuplicateAckTask;
        }
    }
    pub fn encode(self: Receipt) ![payload_bytes]u8 {
        try self.validate();
        var bytes: [payload_bytes]u8 = @splat(0);
        bytes[0] = 1;
        @memcpy(bytes[request_at..owner_at], &self.request.encode());
        @memcpy(bytes[owner_at..request_digest_at], &self.owner);
        @memcpy(bytes[request_digest_at..seq_at], &self.request_digest);
        std.mem.writeInt(u64, bytes[seq_at..tick_at], self.stamp.seq, .little);
        std.mem.writeInt(u64, bytes[tick_at..head_at], self.stamp.tick, .little);
        @memcpy(bytes[head_at..manifest_at], &self.stamp.head);
        @memcpy(bytes[manifest_at..count_at], &self.stamp.manifest_digest);
        bytes[count_at] = @intCast(self.claimed.len);
        for (self.claimed.leases[0..self.claimed.len], 0..) |lease, i| {
            const slot = bytes[slots_at + i * slot_bytes ..][0..slot_bytes];
            @memcpy(slot[0..32], &lease.?.task);
            std.mem.writeInt(u64, slot[32..40], lease.?.epoch, .little);
            std.mem.writeInt(u64, slot[40..48], lease.?.expires, .little);
        }
        return bytes;
    }
    pub fn decode(bytes: []const u8) !Receipt {
        if (bytes.len != payload_bytes) return error.InvalidAckLength;
        if (bytes[0] != 1) return error.InvalidAckVersion;
        const request = try h.BatchPull.decode(bytes[request_at..owner_at]);
        const count = bytes[count_at];
        if (count > s.max_claim_batch or count > request.count) return error.InvalidAckCount;
        var claimed: s.ClaimBatch = .{ .len = count };
        for (0..s.max_claim_batch) |i| {
            const slot = bytes[slots_at + i * slot_bytes ..][0..slot_bytes];
            if (i < count) {
                claimed.leases[i] = .{ .task = slot[0..32].*, .peer = request.pull.peer, .epoch = std.mem.readInt(u64, slot[32..40], .little), .expires = std.mem.readInt(u64, slot[40..48], .little) };
            } else {
                for (slot) |byte| if (byte != 0) return error.NonCanonicalAck;
            }
        }
        const receipt: Receipt = .{
            .request = request,
            .owner = bytes[owner_at..request_digest_at].*,
            .request_digest = bytes[request_digest_at..seq_at].*,
            .stamp = .{
                .seq = std.mem.readInt(u64, bytes[seq_at..tick_at], .little),
                .tick = std.mem.readInt(u64, bytes[tick_at..head_at], .little),
                .head = bytes[head_at..manifest_at].*,
                .manifest_digest = bytes[manifest_at..count_at].*,
            },
            .claimed = claimed,
        };
        try receipt.validate();
        if (!std.mem.eql(u8, bytes, &try receipt.encode())) return error.NonCanonicalAck;
        return receipt;
    }
};

fn signingBytes(receipt: Receipt) ![domain.len + payload_bytes]u8 {
    return domain.* ++ try receipt.encode();
}

/// Check the supplied trusted owner identity and public/secret key binding
/// before a caller can consume a worker's nonce or append a claim.
pub fn validateSigner(owner: Digest, pair: crypto.MLDSA65.KeyPair) !crypto.MLDSA65.KeyPair {
    if (same(owner, zero) or !same(owner, crypto.keyIdFromPublicKey(pair.public_key))) return error.WrongOwner;
    var derived = crypto.MLDSA65.KeyPair.fromSecretKey(pair.secret_key) catch return error.WrongOwner;
    errdefer std.crypto.secureZero(u8, std.mem.asBytes(&derived));
    if (!same(owner, crypto.keyIdFromPublicKey(derived.public_key))) return error.WrongOwner;
    // Re-derivation does not check every encoded secret-key component:
    // in particular tr can disagree with the canonical public key while
    // its fingerprint still matches. Prove this exact supplied signer
    // can sign and verify against canonical public-key bytes before a
    // worker's challenge or a durable grant is touched.
    const preflight = "myelin.hive.owner-ack-signer-preflight.v1\x00";
    const canonical = crypto.publicKeyB64(derived.public_key);
    const signature = crypto.sign(derived, preflight) catch return error.WrongOwner;
    crypto.verify(&canonical, preflight, &signature) catch return error.WrongOwner;
    return derived;
}

/// Separate trusted owner-side binding; never persist or send its secret
/// integrity digest. This is corruption detection within one serialized
/// process, not protection against arbitrary code changing all its memory.
pub const SignerPin = struct {
    queue: Digest,
    owner: Digest,
    integrity: Digest,
};

/// Only canonical encoded key bytes are retained; no unencoded or cached
/// secret objects can escape the integrity check. Caller-owned transient
/// copies still require the usual secret-handling discipline.
pub const ProvisionedSigner = struct {
    public_bytes: [crypto.pk_bytes]u8,
    secret_bytes: [crypto.sk_bytes]u8,

    fn fingerprint(self: *const ProvisionedSigner, queue: Digest, owner: Digest) Digest {
        var sha = std.crypto.hash.sha2.Sha256.init(.{});
        defer std.crypto.secureZero(u8, std.mem.asBytes(&sha));
        sha.update("myelin.hive.owner-ack-local-signer-integrity.v1\x00");
        sha.update(&queue);
        sha.update(&owner);
        sha.update(&self.public_bytes);
        sha.update(&self.secret_bytes);
        return sha.finalResult();
    }
    fn decode(self: *const ProvisionedSigner) !crypto.MLDSA65.KeyPair {
        const public_key = crypto.MLDSA65.PublicKey.fromBytes(self.public_bytes) catch return error.WrongOwner;
        var secret_key = crypto.MLDSA65.SecretKey.fromBytes(self.secret_bytes) catch return error.WrongOwner;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&secret_key));
        var roundtrip = secret_key.toBytes();
        defer std.crypto.secureZero(u8, &roundtrip);
        if (!std.crypto.timing_safe.eql([crypto.sk_bytes]u8, self.secret_bytes, roundtrip)) return error.WrongOwner;
        if (!std.mem.eql(u8, &self.public_bytes, &public_key.toBytes())) return error.WrongOwner;
        return .{ .public_key = public_key, .secret_key = secret_key };
    }
    /// Construct once from exact canonical bytes, then run the original
    /// conservative sign/verify preflight on the reconstructed pair.
    /// Neither successful nor failed credentials are serialized.
    pub fn prepare(queue: Digest, owner: Digest, pair: crypto.MLDSA65.KeyPair) !struct { credential: ProvisionedSigner, pin: SignerPin } {
        if (same(queue, zero) or same(owner, zero)) return error.WrongOwner;
        var credential: ProvisionedSigner = .{ .public_bytes = pair.public_key.toBytes(), .secret_bytes = pair.secret_key.toBytes() };
        defer credential.clear();
        var canonical = try credential.decode();
        defer std.crypto.secureZero(u8, std.mem.asBytes(&canonical));
        var validated = try validateSigner(owner, canonical);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&validated));
        // Ensure the exact bytes signed and decoded at provisioning are
        // also the bytes pinned for every subsequent admission.
        var validated_bytes = validated.secret_key.toBytes();
        defer std.crypto.secureZero(u8, &validated_bytes);
        if (!std.crypto.timing_safe.eql([crypto.sk_bytes]u8, credential.secret_bytes, validated_bytes) or !std.mem.eql(u8, &credential.public_bytes, &validated.public_key.toBytes())) return error.WrongOwner;
        return .{ .credential = credential, .pin = .{ .queue = queue, .owner = owner, .integrity = credential.fingerprint(queue, owner) } };
    }
    /// The caller supplies the independent startup pin and expected owner
    /// identity; queue and owner substitutions fail before any claim.
    pub fn checkedPair(self: *const ProvisionedSigner, pin: SignerPin, queue: Digest, expected_owner: Digest) !crypto.MLDSA65.KeyPair {
        if (same(queue, zero) or same(expected_owner, zero) or !same(pin.queue, queue) or !same(pin.owner, expected_owner)) return error.WrongOwner;
        if (!same(pin.integrity, self.fingerprint(queue, expected_owner))) return error.SignerIntegrityChanged;
        if (!same(expected_owner, crypto.keyIdBytes(&self.public_bytes))) return error.WrongOwner;
        return self.decode();
    }
    pub fn clear(self: *ProvisionedSigner) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};

/// Trusted in-process signer, NOT a standalone work-admission operation.
/// Owner.claimBatchSigned is the local after-manifest acknowledgement route.
pub fn signTrusted(receipt: Receipt, pair: crypto.MLDSA65.KeyPair) ![envelope_bytes]u8 {
    if (!same(receipt.owner, crypto.keyIdFromPublicKey(pair.public_key))) return error.WrongOwner;
    const encoded = try receipt.encode();
    const sig = try crypto.sign(pair, &try signingBytes(receipt));
    return encoded ++ try crypto.decodeBase64Url(crypto.sig_bytes, &sig);
}

const Pending = struct {
    request: h.BatchPull,
    request_digest: Digest,
    start_tick: u64,
    challenge_expires: u64,
};
const Seen = struct { nonce: Digest, expires: u64 };

/// Serialized, bounded worker-side reference for one pinned owner/queue/peer.
/// A trusted caller supplies coordinator-domain monotonic ticks and legitimate
/// issued challenges; no endpoint, clock mapping or durable client replay
/// storage is provided. Invalid replies do not consume the pending ticket or
/// alter high-water/seen records. Previously begun live nonces are never evicted.
pub fn Verifier(comptime capacity: usize) type {
    if (capacity == 0 or capacity > 1024) @compileError("bounded owner ACK replay capacity required");
    return struct {
        const Self = @This();
        owner: OwnerPin,
        coordinator: Digest,
        peer: Digest,
        policy: w.Policy,
        high_water: ?ManifestStamp,
        last_tick: u64,
        pending: ?Pending = null,
        seen: [capacity]?Seen = @splat(null),

        pub fn init(owner: OwnerPin, coordinator: Digest, peer: Digest, policy: w.Policy, prior: ?ManifestStamp) !Self {
            if (!policy.enabled) return error.NotAllowed;
            if (envelope_bytes > policy.max_receipt_bytes) return error.TransferBudget;
            if (same(owner.id, zero) or same(coordinator, zero) or same(peer, zero)) return error.MissingIdentity;
            if (!same(try crypto.keyIdFromB64(&owner.public_key), owner.id)) return error.UntrustedOwner;
            if (prior) |stamp| try stamp.validate();
            return .{ .owner = owner, .coordinator = coordinator, .peer = peer, .policy = policy, .high_water = prior, .last_tick = if (prior) |stamp| stamp.tick else 0 };
        }
        fn advance(self: *Self, now: u64) !void {
            if (now < self.last_tick) return error.ClockRewind;
            self.last_tick = now;
        }
        /// The worker locally retains the exact request bytes it sent.
        /// Request signatures are authenticated by the owner; this state
        /// compares the acknowledgement to those exact bytes and challenge.
        pub fn begin(self: *Self, challenge: h.Challenge, envelope: []const u8, now: u64) !void {
            try self.advance(now);
            if (envelope.len != h.batch_envelope_bytes) return error.InvalidPullLength;
            if (envelope.len > self.policy.max_receipt_bytes) return error.TransferBudget;
            const request = try h.BatchPull.decode(envelope[0..h.batch_payload_bytes]);
            if (!same(challenge.coordinator, self.coordinator) or !same(request.pull.coordinator, self.coordinator) or !same(challenge.peer, self.peer) or !same(request.pull.peer, self.peer) or !same(challenge.nonce, request.pull.nonce)) return error.WrongRequest;
            if (now >= challenge.expires) return error.StaleChallenge;
            if (request.pull.ttl > self.policy.max_lease_ticks or challenge.expires - now > self.policy.max_lease_ticks) return error.NotAllowed;
            if (self.pending) |pending| if (now < pending.challenge_expires) return error.ReplyOutstanding;
            var available: ?usize = null;
            for (self.seen, 0..) |maybe_seen, i| {
                if (maybe_seen) |seen| {
                    if (now < seen.expires) {
                        if (same(seen.nonce, challenge.nonce)) return error.ReplayedRequest;
                    } else if (available == null) available = i;
                } else if (available == null) available = i;
            }
            const index = available orelse return error.ReplyBookFull;
            self.seen[index] = .{ .nonce = challenge.nonce, .expires = challenge.expires };
            self.pending = .{ .request = request, .request_digest = requestCommitment(envelope), .start_tick = now, .challenge_expires = challenge.expires };
        }
        pub fn verify(self: *Self, envelope: []const u8, now: u64) !Receipt {
            try self.advance(now);
            const pending = self.pending orelse return error.NoPendingReply;
            if (now >= pending.challenge_expires) return error.StaleReply;
            if (envelope.len != envelope_bytes) return error.InvalidAckLength;
            if (envelope.len > self.policy.max_receipt_bytes) return error.TransferBudget;
            const receipt = try Receipt.decode(envelope[0..payload_bytes]);
            if (!same(receipt.owner, self.owner.id)) return error.UntrustedOwner;
            if (!same(receipt.request_digest, pending.request_digest) or !std.mem.eql(u8, &receipt.request.encode(), &pending.request.encode())) return error.WrongRequest;
            if (receipt.stamp.tick < pending.start_tick or receipt.stamp.tick > now) return error.StaleReply;
            for (receipt.claimed.leases[0..receipt.claimed.len]) |lease| if (now >= lease.?.expires) return error.StaleReply;
            if (self.high_water) |prior| {
                if (receipt.stamp.seq < prior.seq or receipt.stamp.tick < prior.tick) return error.StaleManifest;
                if (receipt.stamp.seq - prior.seq < @as(u64, @intCast(receipt.claimed.len))) return error.StaleManifest;
                // At equal sequence, require the exact prior commitment. A
                // rotation at unchanged sequence remains conservatively
                // unaccepted until a new acknowledged record advances it.
                if (receipt.stamp.seq == prior.seq and (receipt.stamp.tick != prior.tick or !same(receipt.stamp.head, prior.head) or !same(receipt.stamp.manifest_digest, prior.manifest_digest))) return error.ManifestConflict;
            }
            const raw: *const [crypto.sig_bytes]u8 = envelope[payload_bytes..][0..crypto.sig_bytes];
            const signature = crypto.encodeBase64Url(crypto.sig_bytes, raw);
            try crypto.verify(&self.owner.public_key, &try signingBytes(receipt), &signature);
            self.high_water = receipt.stamp;
            self.pending = null;
            return receipt;
        }
    };
}
