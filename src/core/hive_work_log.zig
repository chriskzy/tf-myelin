//! Local-only bounded event log for the existing queue state machine. This
//! prototype is transport-free and never installs work or touches user data.
//! It reduces write amplification by recording one fixed-width transition,
//! not serializing the entire catalogue. A storage adapter must sync a record
//! before applying it/acknowledging and refuse a partial or corrupt tail.
const std = @import("std");
const w = @import("hive_work_protocol.zig");
const Sha = std.crypto.hash.sha2.Sha256;
const zero: w.Digest = @splat(0);
const domain = "myelin.hive.work-log.v1\x00";
const anchor_domain = "myelin.hive.work-log-anchor.v1\x00";
const anchor_magic = "MYANCH1\x00";
const anchor_header = 8 + 8 + 32 + 32;
pub fn maxAnchorBytes(comptime capacity: usize) usize {
    return anchor_header + w.maxCheckpointBytes(capacity) + 32;
}
pub const payload_bytes = 164;
pub const record_bytes = 1 + 1 + 8 + 32 + 8 + 32 + payload_bytes + 32;
const payload_at = 82;
const hash_at = payload_at + payload_bytes;
const Kind = enum(u8) { add = 1, claim = 2, submit = 3, restart = 4 };
pub const Claim = struct { permit: w.LocalPermit, ttl: u64, expected: ?w.Lease };
pub const Submit = struct { lease: w.Lease, result: w.Result, expected: w.Submission };
pub const Event = union(Kind) { add: w.Work, claim: Claim, submit: Submit, restart: void };
/// Nonzero domain-separated genesis commits the first record to the logical
/// queue identity. Legacy unbound logs retain their original zero genesis.
pub fn boundGenesis(queue: w.Digest) !w.Digest {
    if (same(queue, zero)) return error.MissingQueueBinding;
    var h = Sha.init(.{});
    h.update("myelin.hive.bound-log-genesis.v1\x00");
    h.update(&queue);
    return h.finalResult();
}
fn same(a: w.Digest, b: w.Digest) bool {
    return std.crypto.timing_safe.eql(w.Digest, a, b);
}
fn digest(bytes: []const u8) w.Digest {
    var h = Sha.init(.{});
    h.update(domain);
    h.update(bytes);
    return h.finalResult();
}
fn putLease(b: *[80]u8, lease: w.Lease) void {
    @memcpy(b[0..32], &lease.task);
    @memcpy(b[32..64], &lease.peer);
    std.mem.writeInt(u64, b[64..72], lease.epoch, .little);
    std.mem.writeInt(u64, b[72..80], lease.expires, .little);
}
fn getLease(b: *const [80]u8) w.Lease {
    return .{ .task = b[0..32].*, .peer = b[32..64].*, .epoch = std.mem.readInt(u64, b[64..72], .little), .expires = std.mem.readInt(u64, b[72..80], .little) };
}
fn sameLease(a: ?w.Lease, b: ?w.Lease) bool {
    if (a == null or b == null) return a == null and b == null;
    return std.meta.eql(a.?, b.?);
}
fn flags(p: w.LocalPermit) u8 {
    return @as(u8, @intFromBool(p.consent)) | (@as(u8, @intFromBool(p.foreground_busy)) << 1) | (@as(u8, @intFromBool(p.thermal_ok)) << 2) | (@as(u8, @intFromBool(p.memory_fit)) << 3);
}
fn policyDigest(policy: w.Policy) w.Digest {
    var b: [25]u8 = undefined;
    b[0] = @intFromBool(policy.enabled);
    std.mem.writeInt(u16, b[1..3], policy.max_tile, .little);
    b[3] = policy.max_unroll;
    b[4] = policy.max_lanes;
    std.mem.writeInt(u64, b[5..13], policy.max_elements, .little);
    std.mem.writeInt(u32, b[13..17], policy.max_receipt_bytes, .little);
    std.mem.writeInt(u64, b[17..25], policy.max_lease_ticks, .little);
    return digest(&b);
}
/// The entire segment is bound to one policy. Tightening/changing policy
/// requires a separate, explicitly validated new segment, not silent replay.
pub fn encode(seq: u64, previous: w.Digest, now: u64, policy: w.Policy, event: Event) ![record_bytes]u8 {
    var b: [record_bytes]u8 = @splat(0);
    b[0] = 1;
    b[1] = @backingInt(std.meta.activeTag(event));
    std.mem.writeInt(u64, b[2..10], seq, .little);
    @memcpy(b[10..42], &previous);
    std.mem.writeInt(u64, b[42..50], now, .little);
    @memcpy(b[50..82], &policyDigest(policy));
    const p = b[payload_at..hash_at];
    switch (event) {
        .add => |work| @memcpy(p, &w.encodeWork(work)),
        .claim => |cl| {
            @memcpy(p[0..32], &cl.permit.peer);
            @memcpy(p[32..64], &cl.permit.env);
            @memcpy(p[64..96], &cl.permit.local_model);
            p[96] = flags(cl.permit);
            std.mem.writeInt(u64, p[97..105], cl.ttl, .little);
            if (cl.expected) |lease| {
                if (!same(lease.peer, cl.permit.peer)) return error.LogTransition;
                // Peer is already in the permit; store remaining canonical lease identity.
                p[105] = 1;
                @memcpy(p[106..138], &lease.task);
                std.mem.writeInt(u64, p[138..146], lease.epoch, .little);
                std.mem.writeInt(u64, p[146..154], lease.expires, .little);
            }
        },
        .submit => |s| {
            putLease(p[0..80], s.lease);
            @memcpy(p[80..112], &s.result.artifact);
            @memcpy(p[112..144], &s.result.evidence);
            p[144] = if (s.expected == .recorded_unverified) 1 else 2;
        },
        .restart => {},
    }
    @memcpy(b[hash_at..], &digest(b[0..hash_at]));
    return b;
}
const Decoded = struct { seq: u64, previous: w.Digest, now: u64, event: Event, hash: w.Digest };
pub fn decode(bytes: []const u8, policy: w.Policy) !Decoded {
    if (bytes.len != record_bytes or bytes[0] != 1) return error.InvalidLogRecord;
    const hash = bytes[hash_at..][0..32].*;
    if (!same(digest(bytes[0..hash_at]), hash)) return error.CorruptLogRecord;
    const kind = std.enums.fromInt(Kind, bytes[1]) orelse return error.InvalidLogRecord;
    const seq = std.mem.readInt(u64, bytes[2..10], .little);
    if (seq == 0) return error.InvalidLogRecord;
    const prev = bytes[10..42].*;
    const now = std.mem.readInt(u64, bytes[42..50], .little);
    if (!same(bytes[50..82].*, policyDigest(policy))) return error.LogPolicyMismatch;
    const p = bytes[payload_at..hash_at];
    const ev: Event = switch (kind) {
        .add => .{ .add = try w.decodeWork(p, policy) },
        .claim => blk: {
            const f = p[96];
            if (f > 15 or p[105] > 1) return error.InvalidLogRecord;
            const permit: w.LocalPermit = .{ .peer = p[0..32].*, .env = p[32..64].*, .local_model = p[64..96].*, .consent = f & 1 != 0, .foreground_busy = f & 2 != 0, .thermal_ok = f & 4 != 0, .memory_fit = f & 8 != 0 };
            const lease: ?w.Lease = if (p[105] == 1) .{ .task = p[106..138].*, .peer = permit.peer, .epoch = std.mem.readInt(u64, p[138..146], .little), .expires = std.mem.readInt(u64, p[146..154], .little) } else null;
            break :blk .{ .claim = .{ .permit = permit, .ttl = std.mem.readInt(u64, p[97..105], .little), .expected = lease } };
        },
        .submit => .{ .submit = .{ .lease = getLease(p[0..80]), .result = .{ .artifact = p[80..112].*, .evidence = p[112..144].* }, .expected = switch (p[144]) {
            1 => .recorded_unverified,
            2 => .duplicate,
            else => return error.InvalidLogRecord,
        } } },
        .restart => .{ .restart = {} },
    };
    // Reject noncanonical padding and impossible extra fields even if an
    // untrusted editor recomputes the hash. Hash chaining is not authentication.
    if (!std.mem.eql(u8, bytes, &try encode(seq, prev, now, policy, ev))) return error.InvalidLogRecord;
    return .{ .seq = seq, .previous = prev, .now = now, .event = ev, .hash = hash };
}

pub const max_records: u64 = 16_384;
pub fn Replay(comptime capacity: usize) type {
    if (capacity == 0 or capacity > 1024) @compileError("bounded local queue required");
    return struct {
        const Self = @This();
        book: w.Book(capacity) = .{},
        seq: u64 = 0,
        base_seq: u64 = 0,
        policy_hash: w.Digest = zero,
        last_hash: w.Digest = zero,
        /// Prepare and validate the exact next record. Caller must persist and
        /// sync bytes before adopting proposed. Mutating current state first is unsafe.
        pub fn applied(self: *const Self, a: std.mem.Allocator, policy: w.Policy, bytes: []const u8) !Self {
            const rec = try decode(bytes, policy);
            const policy_hash = policyDigest(policy);
            if (self.seq != 0 and !same(self.policy_hash, policy_hash)) return error.LogPolicyMismatch;
            const following = std.math.add(u64, self.seq, 1) catch return error.LogSequence;
            if (self.seq < self.base_seq or self.seq - self.base_seq >= max_records or rec.seq != following or !same(rec.previous, self.last_hash)) return error.LogSequence;
            var next = self.*;
            switch (rec.event) {
                .add => |work| {
                    if (rec.now != 0) return error.InvalidLogRecord;
                    _ = try next.book.add(work, policy);
                },
                .claim => |cl| {
                    const got = try next.book.claim(policy, cl.permit, rec.now, cl.ttl);
                    if (!sameLease(got, cl.expected)) return error.LogTransition;
                },
                .submit => |s| {
                    if (try next.book.submit(s.lease, s.result, rec.now) != s.expected) return error.LogTransition;
                },
                .restart => {
                    // Explicitly journal fencing when reopening. Replaying
                    // later claims without the fence could resurrect an old lease.
                    const bytes0 = try w.checkpoint(capacity, &next.book, a);
                    defer a.free(bytes0);
                    next.book = try w.restore(capacity, bytes0, policy, rec.now);
                },
            }
            next.seq = rec.seq;
            next.policy_hash = policy_hash;
            next.last_hash = rec.hash;
            return next;
        }
        pub fn replay(a: std.mem.Allocator, policy: w.Policy, bytes: []const u8, min_seq: u64, min_tick: u64, expected_head: ?w.Digest) !Self {
            const empty: Self = .{};
            return empty.replayAfter(a, policy, bytes, min_seq, min_tick, expected_head);
        }
        pub fn replayBound(a: std.mem.Allocator, policy: w.Policy, queue: w.Digest, bytes: []const u8, min_seq: u64, min_tick: u64, expected_head: ?w.Digest) !Self {
            const empty: Self = .{ .last_hash = try boundGenesis(queue) };
            return empty.replayAfter(a, policy, bytes, min_seq, min_tick, expected_head);
        }
        fn replayAfter(self: *const Self, a: std.mem.Allocator, policy: w.Policy, bytes: []const u8, min_seq: u64, min_tick: u64, expected_head: ?w.Digest) !Self {
            if (bytes.len % record_bytes != 0 or bytes.len / record_bytes > max_records) return error.CorruptLogTail;
            var out = self.*;
            var pos: usize = 0;
            while (pos < bytes.len) : (pos += record_bytes) out = try out.applied(a, policy, bytes[pos..][0..record_bytes]);
            if (out.seq < min_seq or out.book.last_tick < min_tick) return error.LogRollback;
            if (expected_head) |head| if (!same(head, out.last_hash)) return error.LogHeadMismatch;
            return out;
        }
        /// A private immutable segment anchor binds the exact live state to its
        /// previous event sequence and hash, under the unchanged policy. The
        /// digest must be stored by a trusted caller separately from the bytes.
        /// Creating an anchor never fences leases or deletes old log records.
        pub fn anchor(self: *const Self, a: std.mem.Allocator, policy: w.Policy) ![]u8 {
            if (self.seq == 0 or self.seq < self.base_seq or same(self.last_hash, zero)) return error.InvalidAnchor;
            if (!same(self.policy_hash, policyDigest(policy))) return error.LogPolicyMismatch;
            const snapshot = try w.checkpoint(capacity, &self.book, a);
            defer a.free(snapshot);
            const bytes = try a.alloc(u8, anchor_header + snapshot.len + 32);
            errdefer a.free(bytes);
            @memcpy(bytes[0..8], anchor_magic);
            std.mem.writeInt(u64, bytes[8..16], self.seq, .little);
            @memcpy(bytes[16..48], &self.last_hash);
            @memcpy(bytes[48..80], &policyDigest(policy));
            @memcpy(bytes[anchor_header..][0..snapshot.len], snapshot);
            @memcpy(bytes[bytes.len - 32 ..], &anchorDigest(bytes[0 .. bytes.len - 32]));
            return bytes;
        }
        /// Validate the immutable base against an independently trusted exact
        /// digest. An anchor's embedded digest is not trusted authentication.
        /// This preserves live lease identity during replay; open/restart still
        /// must fence outstanding leases before any external acknowledgement.
        pub fn fromAnchor(policy: w.Policy, bytes: []const u8, trusted_anchor: w.Digest) !Self {
            if (bytes.len < anchor_header + 32 or bytes.len > maxAnchorBytes(capacity) or !std.mem.eql(u8, bytes[0..8], anchor_magic)) return error.InvalidAnchor;
            const hash = anchorDigest(bytes[0 .. bytes.len - 32]);
            if (!same(hash, trusted_anchor) or !same(hash, bytes[bytes.len - 32 ..][0..32].*)) return error.AnchorMismatch;
            if (!same(bytes[48..80].*, policyDigest(policy))) return error.LogPolicyMismatch;
            const seq = std.mem.readInt(u64, bytes[8..16], .little);
            const last_hash = bytes[16..48].*;
            if (seq == 0 or same(last_hash, zero)) return error.InvalidAnchor;
            const snapshot = bytes[anchor_header .. bytes.len - 32];
            const book = try w.restoreSegmentBase(capacity, snapshot, policy, 0);
            return .{ .book = book, .seq = seq, .base_seq = seq, .policy_hash = policyDigest(policy), .last_hash = last_hash };
        }
        pub fn replaySegment(a: std.mem.Allocator, policy: w.Policy, anchor_bytes: []const u8, trusted_anchor: w.Digest, records: []const u8, min_seq: u64, min_tick: u64, expected_head: ?w.Digest) !Self {
            const base = try fromAnchor(policy, anchor_bytes, trusted_anchor);
            return base.replayAfter(a, policy, records, min_seq, min_tick, expected_head);
        }
    };
}
fn anchorDigest(bytes: []const u8) w.Digest {
    var h = Sha.init(.{});
    h.update(anchor_domain);
    h.update(bytes);
    return h.finalResult();
}
