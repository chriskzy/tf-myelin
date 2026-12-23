//! Local, transport-free work contract for a future pull coordinator.
//! The only admitted track is public/synthetic declarative kernel search.
//! A task identifies locally installed model and kernel assets by digest;
//! it cannot embed weights, prompts, executable code, or filesystem paths.
const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;
pub const Digest = [32]u8;
const zero: Digest = @splat(0);
pub const WorkKind = enum(u8) { kernel_schedule = 1, inference = 2, training = 3 };
pub const DataClass = enum(u8) { public_synthetic = 1, private = 2 };
pub const Operation = enum(u8) { matvec = 1, matmul_q4k = 2, attention = 3, reduce = 4, copy = 5 };
pub const Work = struct {
    kind: WorkKind = .kernel_schedule,
    data_class: DataClass = .public_synthetic,
    env: Digest,
    model: Digest,
    kernel_abi: Digest,
    oracle: Digest,
    operation: Operation,
    shape: [4]u32,
    rank: u8,
    tile: u16,
    unroll: u8,
    lanes: u8,
    seed: u64,
    // Only a budget for the tiny descriptor/receipt. No weights are transferred.
    receipt_bytes: u32,

    pub fn validate(w: Work, p: Policy) !void {
        if (w.kind != .kernel_schedule or w.data_class != .public_synthetic) return error.UnsupportedTrack;
        if (std.mem.eql(u8, &w.env, &zero) or std.mem.eql(u8, &w.model, &zero) or std.mem.eql(u8, &w.kernel_abi, &zero) or std.mem.eql(u8, &w.oracle, &zero)) return error.MissingIdentity;
        if (w.rank == 0 or w.rank > 4 or w.tile == 0 or w.tile > p.max_tile or w.unroll == 0 or w.unroll > p.max_unroll or w.lanes == 0 or w.lanes > p.max_lanes) return error.InvalidShape;
        var elements: u64 = 1;
        for (w.shape, 0..) |n, i| {
            if (i >= w.rank) {
                if (n != 0) return error.InvalidShape;
                continue;
            }
            if (n == 0) return error.InvalidShape;
            elements = std.math.mul(u64, elements, n) catch return error.InvalidShape;
            if (elements > p.max_elements) return error.WorkBudget;
        }
        if (w.receipt_bytes == 0 or w.receipt_bytes > p.max_receipt_bytes) return error.TransferBudget;
    }
    pub fn digest(w: Work) Digest {
        var h = Sha256.init(.{});
        h.update("myelin.work.v1\x00");
        h.update(&.{ @backingInt(w.kind), @backingInt(w.data_class), @backingInt(w.operation), w.rank, w.unroll, w.lanes });
        for ([_]Digest{ w.env, w.model, w.kernel_abi, w.oracle }) |id| h.update(&id);
        var b: [8]u8 = undefined;
        for (w.shape) |n| {
            std.mem.writeInt(u32, b[0..4], n, .little);
            h.update(b[0..4]);
        }
        std.mem.writeInt(u16, b[0..2], w.tile, .little);
        h.update(b[0..2]);
        std.mem.writeInt(u64, &b, w.seed, .little);
        h.update(&b);
        std.mem.writeInt(u32, b[0..4], w.receipt_bytes, .little);
        h.update(b[0..4]);
        return h.finalResult();
    }
};
pub const Policy = struct {
    // Local operator consent, not something a coordinator/network can set.
    enabled: bool = false,
    max_tile: u16 = 256,
    max_unroll: u8 = 8,
    max_lanes: u8 = 32,
    max_elements: u64 = 16 * 1024 * 1024,
    max_receipt_bytes: u32 = 4096,
    max_lease_ticks: u64 = 120_000,
};
pub const LocalPermit = struct {
    // All flags are observed/issued locally for the current reservation.
    consent: bool = false,
    foreground_busy: bool = true,
    thermal_ok: bool = false,
    memory_fit: bool = false,
    local_model: Digest = zero,
    env: Digest = zero,
    peer: Digest = zero,
    fn ready(p: LocalPermit, policy: Policy) bool {
        return policy.enabled and p.consent and !p.foreground_busy and p.thermal_ok and p.memory_fit and !std.mem.eql(u8, &p.peer, &zero);
    }
    fn matches(p: LocalPermit, w: Work) bool {
        return std.mem.eql(u8, &p.env, &w.env) and std.mem.eql(u8, &p.local_model, &w.model);
    }
    pub fn allows(p: LocalPermit, w: Work, policy: Policy) bool {
        return p.ready(policy) and p.matches(w);
    }
};
/// Trusted local aggregate producer limits; not a peer-signed budget or a
/// persisted/replayed policy change. Every versioned claim adapter that opts
/// into this authority must use the same limits and serialized queue owner.
/// This primitive does not reserve physical worker resources or validator credit.
pub const ClaimCredit = struct { max_live: u16, max_receipt_bytes: u64 };
pub const CreditUse = struct { live: u16 = 0, receipt_bytes: u64 = 0 };
pub const Lease = struct { task: Digest, peer: Digest, epoch: u64, expires: u64 };
pub const Result = struct { artifact: Digest, evidence: Digest };
pub const Recorded = struct { lease: Lease, result: Result };
pub const Submission = enum { recorded_unverified, duplicate };
const Status = enum { queued, leased, submitted };
const Record = struct {
    work: Work,
    key: Digest,
    status: Status = .queued,
    epoch: u64 = 0,
    peer: Digest = zero,
    expires: u64 = 0,
    result: ?Result = null,
};
/// In-memory reference state machine; persistence and authentication are
/// separate required integration gates. Coordinator ticks must be monotonic.
/// Never treat `submitted` as independently verified or installable.
pub fn Book(comptime capacity: usize) type {
    return struct {
        const Self = @This();
        const slot_count = @max(1, capacity * 2);
        records: [capacity]Record = undefined,
        // Derived, non-wire index: zero means empty, otherwise record index + 1.
        // Records are append-only and selection is still in admission order.
        index_slots: [slot_count]usize = @splat(0),
        len: usize = 0,
        last_tick: u64 = 0,
        const Location = struct { slot: usize, record: ?usize };
        fn locate(self: *const Self, key: Digest) Location {
            var slot: usize = @intCast(std.mem.readInt(u64, key[0..8], .little) % slot_count);
            for (0..slot_count) |_| {
                const entry = self.index_slots[slot];
                if (entry == 0) return .{ .slot = slot, .record = null };
                const index = entry - 1;
                std.debug.assert(index < self.len);
                if (std.mem.eql(u8, &self.records[index].key, &key))
                    return .{ .slot = slot, .record = index };
                slot = if (slot + 1 == slot_count) 0 else slot + 1;
            }
            // At most capacity entries in a table of twice that size.
            unreachable;
        }
        fn appendRecord(self: *Self, record: Record) void {
            const loc = self.locate(record.key);
            std.debug.assert(loc.record == null and self.len < capacity);
            self.records[self.len] = record;
            self.index_slots[loc.slot] = self.len + 1;
            self.len += 1;
        }
        fn advance(self: *Self, now: u64) !void {
            if (now < self.last_tick) return error.ClockRewind;
            self.last_tick = now;
        }
        pub const AddPlan = struct { key: Digest, is_new: bool };
        /// Read-only preflight. Preserve validation-before-dedup and full-queue
        /// refusal; the ordinary add remains the sole applying transition.
        pub fn planAdd(self: *const Self, work: Work, policy: Policy) !AddPlan {
            try work.validate(policy);
            const key = work.digest();
            if (self.locate(key).record != null) return .{ .key = key, .is_new = false };
            if (self.len == capacity) return error.QueueFull;
            return .{ .key = key, .is_new = true };
        }
        pub fn add(self: *Self, work: Work, policy: Policy) !Digest {
            const plan = try self.planAdd(work, policy);
            if (!plan.is_new) return plan.key;
            self.appendRecord(.{ .work = work, .key = plan.key });
            return plan.key;
        }
        /// A versioned receipt adapter must never lease compatible work that
        /// cannot carry its authenticated result. Conservative refusal of a
        /// mixed-version queue avoids changing the ordinary event-log selector.
        pub fn requireReceiptFloor(self: *const Self, policy: Policy, permit: LocalPermit, minimum: u32) !void {
            if (minimum > policy.max_receipt_bytes) return error.TransferBudget;
            if (!permit.ready(policy)) return;
            for (self.records[0..self.len]) |*record| {
                if (record.status == .submitted or !permit.matches(record.work)) continue;
                record.work.validate(policy) catch continue;
                if (record.work.receipt_bytes < minimum) return error.TransferBudget;
            }
        }
        pub const ClaimPlan = struct { index: usize, lease: Lease };
        /// Read-only selection on exact current state. The applying operation
        /// still owns tick advancement and the single durable transition.
        pub fn planClaim(self: *const Self, policy: Policy, permit: LocalPermit, now: u64, ttl: u64) !?ClaimPlan {
            if (now < self.last_tick) return error.ClockRewind;
            if (!policy.enabled or ttl == 0 or ttl > policy.max_lease_ticks) return error.NotAllowed;
            const expires = std.math.add(u64, now, ttl) catch return error.ClockOverflow;
            if (!permit.ready(policy)) return null;
            for (self.records[0..self.len], 0..) |*r, index| {
                if (r.status == .submitted or (r.status == .leased and now < r.expires) or !permit.matches(r.work)) continue;
                r.work.validate(policy) catch continue;
                const epoch = std.math.add(u64, r.epoch, 1) catch return error.EpochOverflow;
                return .{ .index = index, .lease = .{ .task = r.key, .peer = permit.peer, .epoch = epoch, .expires = expires } };
            }
            return null;
        }
        /// Scan all unexpired claims owned by this exact worker, including
        /// legacy claims and unlike model/environment pairs. Submitted or
        /// expired leases do not reserve producer queue credit. This is
        /// logical queue credit, not worker ACK-held physical resources.
        pub fn liveClaimCredit(self: *const Self, peer: Digest, now: u64) !CreditUse {
            if (now < self.last_tick) return error.ClockRewind;
            var use: CreditUse = .{};
            for (self.records[0..self.len]) |*record| {
                if (record.status != .leased or now >= record.expires or !std.mem.eql(u8, &record.peer, &peer)) continue;
                use.live = std.math.add(u16, use.live, 1) catch return error.ClaimCreditOverflow;
                use.receipt_bytes = std.math.add(u64, use.receipt_bytes, record.work.receipt_bytes) catch return error.ClaimCreditOverflow;
            }
            return use;
        }
        /// Select exactly the ordinary FIFO claim, never skip unaffordable
        /// work or report a credit refusal as empty. No state changes here;
        /// durable callers must reapply this preflight on their scratch replay
        /// for each claim in the same batch before acknowledging any work.
        pub fn planClaimWithCredit(self: *const Self, policy: Policy, permit: LocalPermit, now: u64, ttl: u64, limit: ClaimCredit) !?ClaimPlan {
            if (limit.max_live == 0 or limit.max_receipt_bytes == 0) return error.InvalidClaimCredit;
            const plan = (try self.planClaim(policy, permit, now, ttl)) orelse return null;
            const use = try self.liveClaimCredit(permit.peer, now);
            if (use.live >= limit.max_live or use.receipt_bytes > limit.max_receipt_bytes) return error.ClaimCreditExhausted;
            if (self.records[plan.index].work.receipt_bytes > limit.max_receipt_bytes - use.receipt_bytes) return error.ClaimCreditExhausted;
            return plan;
        }
        pub fn claim(self: *Self, policy: Policy, permit: LocalPermit, now: u64, ttl: u64) !?Lease {
            try self.advance(now);
            const plan = (try self.planClaim(policy, permit, now, ttl)) orelse return null;
            const r = &self.records[plan.index];
            r.epoch = plan.lease.epoch;
            r.peer = plan.lease.peer;
            r.expires = plan.lease.expires;
            r.status = .leased;
            return plan.lease;
        }
        /// Trusted coordinator lookup for the signed-receipt gate; never exposed over transport.
        pub fn lookupWork(self: *const Self, key: Digest) ?Work {
            const index = self.locate(key).record orelse return null;
            return self.records[index].work;
        }
        /// Trusted local lookup only: does not establish result correctness.
        pub fn lookupRecorded(self: *const Self, key: Digest) ?Recorded {
            const index = self.locate(key).record orelse return null;
            const r = &self.records[index];
            if (r.status != .submitted) return null;
            return .{
                .lease = .{ .task = r.key, .peer = r.peer, .epoch = r.epoch, .expires = r.expires },
                .result = r.result.?,
            };
        }
        pub const SubmitPlan = struct { index: usize, submission: Submission };
        pub fn planSubmit(self: *const Self, lease: Lease, result: Result, now: u64) !SubmitPlan {
            if (now < self.last_tick) return error.ClockRewind;
            const index = self.locate(lease.task).record orelse return error.UnknownTask;
            const r = &self.records[index];
            if (r.epoch != lease.epoch or !std.mem.eql(u8, &r.peer, &lease.peer) or lease.expires != r.expires) return error.StaleLease;
            if (std.mem.eql(u8, &result.artifact, &zero) or std.mem.eql(u8, &result.evidence, &zero)) return error.MissingIdentity;
            if (r.status == .submitted) {
                const prev = r.result.?;
                if (std.mem.eql(u8, &prev.artifact, &result.artifact) and std.mem.eql(u8, &prev.evidence, &result.evidence)) return .{ .index = index, .submission = .duplicate };
                return error.ConflictingDuplicate;
            }
            if (r.status != .leased or now >= r.expires) return error.StaleLease;
            return .{ .index = index, .submission = .recorded_unverified };
        }
        pub fn submit(self: *Self, lease: Lease, result: Result, now: u64) !Submission {
            try self.advance(now);
            const plan = try self.planSubmit(lease, result, now);
            if (plan.submission == .recorded_unverified) {
                const r = &self.records[plan.index];
                r.result = result;
                r.status = .submitted;
            }
            return plan.submission;
        }
    };
}

// Compact checkpoint format: explicit fixed-width little-endian fields,
// no raw host memory/ABI serialization. Digest detects corruption, NOT
// malicious rewriting by a party able to change both bytes and digest.
const checkpoint_magic = "MYWORK1\x00";
pub const work_wire_bytes = 164;
const record_wire_bytes = work_wire_bytes + 1 + 8 + 32 + 8 + 1 + 32 + 32;
const header_wire_bytes = checkpoint_magic.len + 4 + 8;
pub fn maxCheckpointBytes(comptime capacity: usize) usize {
    return header_wire_bytes + capacity * record_wire_bytes + 32;
}
const Cursor = struct {
    bytes: []u8,
    at: usize = 0,
    fn put(self: *Cursor, data: []const u8) void {
        @memcpy(self.bytes[self.at..][0..data.len], data);
        self.at += data.len;
    }
    fn number(self: *Cursor, comptime T: type, value: T) void {
        var b: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &b, value, .little);
        self.put(&b);
    }
};
const Reader = struct {
    bytes: []const u8,
    at: usize = 0,
    fn take(self: *Reader, comptime n: usize) ![n]u8 {
        if (n > self.bytes.len - self.at) return error.InvalidCheckpoint;
        const data = self.bytes[self.at..][0..n].*;
        self.at += n;
        return data;
    }
    fn number(self: *Reader, comptime T: type) !T {
        const b = try self.take(@sizeOf(T));
        return std.mem.readInt(T, &b, .little);
    }
};
fn writeWork(c: *Cursor, work: Work) void {
    c.put(&.{ @backingInt(work.kind), @backingInt(work.data_class), @backingInt(work.operation), work.rank, work.unroll, work.lanes });
    for ([_]Digest{ work.env, work.model, work.kernel_abi, work.oracle }) |id| c.put(&id);
    for (work.shape) |n| c.number(u32, n);
    c.number(u16, work.tile);
    c.number(u64, work.seed);
    c.number(u32, work.receipt_bytes);
}
fn readWork(r: *Reader) !Work {
    const fields = try r.take(6);
    const kind = std.enums.fromInt(WorkKind, fields[0]) orelse return error.InvalidCheckpoint;
    const data_class = std.enums.fromInt(DataClass, fields[1]) orelse return error.InvalidCheckpoint;
    const operation = std.enums.fromInt(Operation, fields[2]) orelse return error.InvalidCheckpoint;
    const env = try r.take(32);
    const model = try r.take(32);
    const abi = try r.take(32);
    const oracle = try r.take(32);
    var shape: [4]u32 = undefined;
    for (&shape) |*n| n.* = try r.number(u32);
    return .{ .kind = kind, .data_class = data_class, .operation = operation, .rank = fields[3], .unroll = fields[4], .lanes = fields[5], .env = env, .model = model, .kernel_abi = abi, .oracle = oracle, .shape = shape, .tile = try r.number(u16), .seed = try r.number(u64), .receipt_bytes = try r.number(u32) };
}
/// Exact fixed-width descriptor: no extensions, strings, or trailing bytes.
pub fn encodeWork(work: Work) [work_wire_bytes]u8 {
    var bytes: [work_wire_bytes]u8 = undefined;
    var c: Cursor = .{ .bytes = &bytes };
    writeWork(&c, work);
    return bytes;
}
pub fn decodeWork(bytes: []const u8, policy: Policy) !Work {
    if (bytes.len != work_wire_bytes) return error.InvalidDescriptorLength;
    var r: Reader = .{ .bytes = bytes };
    const work = try readWork(&r);
    try work.validate(policy);
    return work;
}

/// Encode compact local state. Caller must commit atomically before sending
/// a lease/result acknowledgement. Public transport/replication isn't enabled.
pub fn checkpoint(comptime capacity: usize, book: *const Book(capacity), a: std.mem.Allocator) ![]u8 {
    if (book.len > capacity or book.len > std.math.maxInt(u32)) return error.InvalidCheckpoint;
    const size = header_wire_bytes + book.len * record_wire_bytes + 32;
    const bytes = try a.alloc(u8, size);
    var c: Cursor = .{ .bytes = bytes };
    c.put(checkpoint_magic);
    c.number(u32, @intCast(book.len));
    c.number(u64, book.last_tick);
    for (book.records[0..book.len]) |r| {
        writeWork(&c, r.work);
        c.number(u8, @backingInt(r.status));
        c.number(u64, r.epoch);
        c.put(&r.peer);
        c.number(u64, r.expires);
        if (r.result) |value| {
            c.number(u8, 1);
            c.put(&value.artifact);
            c.put(&value.evidence);
        } else {
            c.number(u8, 0);
            c.put(&zero);
            c.put(&zero);
        }
    }
    std.debug.assert(c.at + 32 == size);
    var digest: Digest = undefined;
    Sha256.hash(bytes[0..c.at], &digest, .{});
    c.put(&digest);
    return bytes;
}
/// Restore only complete, validated snapshots. Fence *all* outstanding leases
/// on restart (keep per-task epoch, clear peer/expiry). Prior acknowledgements
/// survive for dedup; no submitted artifact is promoted. min_tick is the
/// caller's trusted monotonic lower bound; hash alone cannot prevent rollback.
pub fn restore(comptime capacity: usize, bytes: []const u8, policy: Policy, min_tick: u64) !Book(capacity) {
    return restoreImpl(capacity, bytes, policy, min_tick, true);
}
/// Preserve live lease identity only while validating a trusted segment anchor.
/// A coordinator reopen must still journal a restart fence before serving work.
pub fn restoreSegmentBase(comptime capacity: usize, bytes: []const u8, policy: Policy, min_tick: u64) !Book(capacity) {
    return restoreImpl(capacity, bytes, policy, min_tick, false);
}
fn restoreImpl(comptime capacity: usize, bytes: []const u8, policy: Policy, min_tick: u64, fence: bool) !Book(capacity) {
    if (bytes.len < header_wire_bytes + 32 or bytes.len > maxCheckpointBytes(capacity)) return error.InvalidCheckpoint;
    const payload = bytes[0 .. bytes.len - 32];
    var digest: Digest = undefined;
    Sha256.hash(payload, &digest, .{});
    if (!std.mem.eql(u8, &digest, bytes[bytes.len - 32 ..])) return error.CorruptCheckpoint;
    var r: Reader = .{ .bytes = payload };
    const magic = try r.take(checkpoint_magic.len);
    if (!std.mem.eql(u8, &magic, checkpoint_magic)) return error.InvalidCheckpoint;
    const len = try r.number(u32);
    const now = try r.number(u64);
    if (now < min_tick) return error.CheckpointRollback;
    if (len > capacity or payload.len != header_wire_bytes + @as(usize, len) * record_wire_bytes) return error.InvalidCheckpoint;
    var book: Book(capacity) = .{};
    book.last_tick = now;
    for (0..len) |_| {
        const work = try readWork(&r);
        try work.validate(policy);
        const key = work.digest();
        if (book.locate(key).record != null) return error.InvalidCheckpoint;
        const status = std.enums.fromInt(Status, try r.number(u8)) orelse return error.InvalidCheckpoint;
        const epoch = try r.number(u64);
        const peer = try r.take(32);
        const expires = try r.number(u64);
        const has_result = try r.number(u8);
        const artifact = try r.take(32);
        const evidence = try r.take(32);
        if (has_result > 1) return error.InvalidCheckpoint;
        const both_zero = std.mem.eql(u8, &artifact, &zero) and std.mem.eql(u8, &evidence, &zero);
        const any_zero = std.mem.eql(u8, &artifact, &zero) or std.mem.eql(u8, &evidence, &zero);
        const peer_zero = std.mem.eql(u8, &peer, &zero);
        var item: Record = .{ .work = work, .key = key, .status = status, .epoch = epoch, .peer = peer, .expires = expires };
        switch (status) {
            .queued => {
                if (!peer_zero or expires != 0 or has_result != 0 or !both_zero) return error.InvalidCheckpoint;
            },
            .leased => {
                if (peer_zero or epoch == 0 or expires == 0 or has_result != 0 or !both_zero) return error.InvalidCheckpoint;
                if (fence) {
                    item.status = .queued;
                    item.peer = zero;
                    item.expires = 0;
                }
            },
            .submitted => {
                if (peer_zero or epoch == 0 or expires == 0 or has_result != 1 or any_zero) return error.InvalidCheckpoint;
                item.result = .{ .artifact = artifact, .evidence = evidence };
            },
        }
        book.appendRecord(item);
    }
    if (r.at != payload.len) return error.InvalidCheckpoint;
    return book;
}
