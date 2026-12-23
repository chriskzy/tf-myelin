//! Single-owner local log storage prototype. The directory must already be
//! private and exclusively owned by the caller; no network, remote paths,
//! credential enrollments or production signing adapters are activated here.
const std = @import("std");
const builtin = @import("builtin");
const w = @import("hive_work_protocol.zig");
const l = @import("hive_work_log.zig");
const Io = std.Io;
const queue_magic = "MYQUEUE1";
const queue_header_bytes = queue_magic.len + 32;
fn same(a: w.Digest, b: w.Digest) bool {
    return std.crypto.timing_safe.eql(w.Digest, a, b);
}
pub fn boundHeader(queue: w.Digest) ![queue_header_bytes]u8 {
    _ = try l.boundGenesis(queue);
    return queue_magic.* ++ queue;
}
fn verifyHeader(file: Io.File, io: Io, queue: w.Digest) !void {
    var actual: [queue_header_bytes]u8 = undefined;
    if (try file.readPositionalAll(io, &actual, 0) != actual.len) return error.MissingQueueBinding;
    if (!std.mem.eql(u8, &actual, &try boundHeader(queue))) return error.WrongCoordinator;
}
fn boundAnchor(queue: w.Digest, bytes: []const u8) w.Digest {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("myelin.hive.bound-log-anchor.v1\x00");
    h.update(&queue);
    h.update(bytes);
    return h.finalResult();
}
fn anchorTrust(queue: ?w.Digest, bytes: []const u8) !w.Digest {
    if (bytes.len < 32) return error.InvalidAnchor;
    return if (queue) |id| boundAnchor(id, bytes) else bytes[bytes.len - 32 ..][0..32].*;
}

fn safeName(name: []const u8) bool {
    if (name.len == 0 or name.len > 128 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    for (name) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_' or ch == '.')) return false;
    return true;
}
fn permissions() Io.File.Permissions {
    if (comptime builtin.os.tag == .windows) return .default_file;
    return Io.File.Permissions.fromMode(0o600);
}
pub const max_batch_add = 64;
pub const BatchAdd = struct {
    keys: [max_batch_add]w.Digest = @splat(@splat(0)),
    len: usize = 0,
};

pub const max_claim_batch = 8;
pub const ClaimBatch = struct {
    leases: [max_claim_batch]?w.Lease = @splat(null),
    len: usize = 0,
};

pub fn LocalLog(comptime capacity: usize) type {
    return struct {
        const Self = @This();
        state: l.Replay(capacity) = .{},
        policy: w.Policy,
        a: std.mem.Allocator,
        io: Io,
        file: Io.File,
        poisoned: bool = false,
        data_offset: u64 = 0,
        pending_anchor: ?w.Digest = null,
        queue_id: ?w.Digest = null,

        pub fn create(a: std.mem.Allocator, io: Io, dir: Io.Dir, name: []const u8, policy: w.Policy) !Self {
            if (!safeName(name)) return error.UnsafePath;
            const file = try dir.createFile(io, name, .{ .read = true, .exclusive = true, .truncate = false, .permissions = permissions() });
            errdefer file.close(io);
            try file.sync(io);
            return .{ .a = a, .io = io, .file = file, .policy = policy };
        }
        /// An explicit bound genesis has an immutable named queue header,
        /// first-record hash commitment and separately trusted owner identity.
        /// The ordinary create/open API is unbound and cannot serve v2 receipts.
        pub fn createBound(a: std.mem.Allocator, io: Io, dir: Io.Dir, name: []const u8, policy: w.Policy, queue: w.Digest) !Self {
            if (!safeName(name)) return error.UnsafePath;
            const header = try boundHeader(queue);
            const file = try dir.createFile(io, name, .{ .read = true, .exclusive = true, .truncate = false, .permissions = permissions() });
            errdefer file.close(io);
            try file.writePositionalAll(io, &header, 0);
            try file.sync(io);
            return .{ .a = a, .io = io, .file = file, .policy = policy, .queue_id = queue, .data_offset = queue_header_bytes, .state = .{ .last_hash = try l.boundGenesis(queue) } };
        }
        /// Open checks complete, bounded log framing, chain, fixed policy and
        /// optional trusted high-water/head. Fence old leases with an explicit
        /// synced restart event before supplying a usable coordinator object.
        pub fn open(a: std.mem.Allocator, io: Io, dir: Io.Dir, name: []const u8, policy: w.Policy, min_seq: u64, min_tick: u64, expected_head: ?w.Digest) !Self {
            return openInitial(a, io, dir, name, policy, null, min_seq, min_tick, expected_head);
        }
        pub fn openBound(a: std.mem.Allocator, io: Io, dir: Io.Dir, name: []const u8, policy: w.Policy, queue: w.Digest, min_seq: u64, min_tick: u64, expected_head: w.Digest) !Self {
            return openInitial(a, io, dir, name, policy, queue, min_seq, min_tick, expected_head);
        }
        fn openInitial(a: std.mem.Allocator, io: Io, dir: Io.Dir, name: []const u8, policy: w.Policy, queue: ?w.Digest, min_seq: u64, min_tick: u64, expected_head: ?w.Digest) !Self {
            if (!safeName(name)) return error.UnsafePath;
            const file = try dir.openFile(io, name, .{ .mode = .read_write, .follow_symlinks = false });
            errdefer file.close(io);
            const st = try file.stat(io);
            const offset: u64 = if (queue != null) queue_header_bytes else 0;
            if (st.kind != .file or st.size < offset or st.size - offset > l.max_records * l.record_bytes) return error.UnsafePath;
            if (queue) |id| try verifyHeader(file, io, id);
            const bytes = try a.alloc(u8, @intCast(st.size - offset));
            defer a.free(bytes);
            if (try file.readPositionalAll(io, bytes, offset) != bytes.len) return error.CorruptLogTail;
            const state = if (queue) |id| try l.Replay(capacity).replayBound(a, policy, id, bytes, min_seq, min_tick, expected_head) else try l.Replay(capacity).replay(a, policy, bytes, min_seq, min_tick, expected_head);
            var self: Self = .{ .state = state, .a = a, .io = io, .file = file, .policy = policy, .data_offset = offset, .queue_id = queue };
            try self.append(min_tick, .{ .restart = {} });
            return self;
        }
        /// Prepare a new private, exclusive segment file and freeze this
        /// coordinator until an independently stored manifest names its exact
        /// anchor digest. The old file is retained; no acknowledged data is
        /// deleted. This is not an atomic power-loss-safe manifest protocol.
        pub fn prepareRotation(self: *Self, dir: Io.Dir, name: []const u8) !w.Digest {
            try self.ensureHealthy();
            if (!safeName(name)) return error.UnsafePath;
            const bytes = try self.state.anchor(self.a, self.policy);
            defer self.a.free(bytes);
            const trust = try anchorTrust(self.queue_id, bytes);
            const state = try l.Replay(capacity).fromAnchor(self.policy, bytes, try anchorTrust(null, bytes));
            if (self.queue_id) |id| try verifyHeader(self.file, self.io, id);
            const old_stat = try self.file.stat(self.io);
            const old_end = self.data_offset + (self.state.seq - self.state.base_seq) * l.record_bytes;
            if (old_stat.kind != .file or old_stat.size != old_end) {
                self.poisoned = true;
                return error.LogSizeChanged;
            }
            const file = try dir.createFile(self.io, name, .{ .read = true, .exclusive = true, .truncate = false, .permissions = permissions() });
            errdefer file.close(self.io);
            var length: [8]u8 = undefined;
            std.mem.writeInt(u64, &length, @intCast(bytes.len), .little);
            const offset: u64 = if (self.queue_id != null) queue_header_bytes else 0;
            if (self.queue_id) |id| try file.writePositionalAll(self.io, &try boundHeader(id), 0);
            try file.writePositionalAll(self.io, &length, offset);
            try file.writePositionalAll(self.io, bytes, offset + length.len);
            try file.sync(self.io);
            self.file.close(self.io);
            self.file = file;
            self.state = state;
            self.data_offset = offset + length.len + bytes.len;
            self.pending_anchor = trust;
            return trust;
        }
        /// Only after the caller atomically persists the trusted segment
        /// identity/anchor externally. A mismatch never unfreezes the queue.
        pub fn activatePrepared(self: *Self, trusted_anchor: w.Digest) !void {
            if (self.poisoned) return error.PoisonedLog;
            const expected = self.pending_anchor orelse return error.NoPendingRotation;
            if (!std.crypto.timing_safe.eql(w.Digest, expected, trusted_anchor)) return error.AnchorMismatch;
            const st = try self.file.stat(self.io);
            const offset: u64 = if (self.queue_id != null) queue_header_bytes else 0;
            if (st.kind != .file or st.size != self.data_offset or self.data_offset < offset + 8) return error.LogSizeChanged;
            if (self.queue_id) |id| try verifyHeader(self.file, self.io, id);
            var length: [8]u8 = undefined;
            if (try self.file.readPositionalAll(self.io, &length, offset) != length.len) return error.CorruptLogTail;
            const len = std.mem.readInt(u64, &length, .little);
            if (len != self.data_offset - offset - 8 or len > l.maxAnchorBytes(capacity)) return error.InvalidAnchor;
            const bytes = try self.a.alloc(u8, @intCast(len));
            defer self.a.free(bytes);
            if (try self.file.readPositionalAll(self.io, bytes, offset + 8) != bytes.len) return error.CorruptLogTail;
            if (!same(try anchorTrust(self.queue_id, bytes), trusted_anchor)) return error.AnchorMismatch;
            _ = try l.Replay(capacity).fromAnchor(self.policy, bytes, try anchorTrust(null, bytes));
            self.pending_anchor = null;
        }
        /// Recover a rotated file only with the manifest's independently
        /// trusted anchor identity and high-water/head. Fence all live leases
        /// through a durable restart record before returning a usable handle.
        pub fn openSegment(a: std.mem.Allocator, io: Io, dir: Io.Dir, name: []const u8, policy: w.Policy, trusted_anchor: w.Digest, min_seq: u64, min_tick: u64, expected_head: ?w.Digest) !Self {
            return openSegmentImpl(a, io, dir, name, policy, null, trusted_anchor, min_seq, min_tick, expected_head);
        }
        pub fn openBoundSegment(a: std.mem.Allocator, io: Io, dir: Io.Dir, name: []const u8, policy: w.Policy, queue: w.Digest, trusted_anchor: w.Digest, min_seq: u64, min_tick: u64, expected_head: w.Digest) !Self {
            return openSegmentImpl(a, io, dir, name, policy, queue, trusted_anchor, min_seq, min_tick, expected_head);
        }
        fn openSegmentImpl(a: std.mem.Allocator, io: Io, dir: Io.Dir, name: []const u8, policy: w.Policy, queue: ?w.Digest, trusted_anchor: w.Digest, min_seq: u64, min_tick: u64, expected_head: ?w.Digest) !Self {
            if (!safeName(name)) return error.UnsafePath;
            const file = try dir.openFile(io, name, .{ .mode = .read_write, .follow_symlinks = false });
            errdefer file.close(io);
            const st = try file.stat(io);
            const offset: u64 = if (queue != null) queue_header_bytes else 0;
            if (st.kind != .file or st.size < offset + 8 or st.size > offset + 8 + l.maxAnchorBytes(capacity) + l.max_records * l.record_bytes) return error.UnsafePath;
            if (queue) |id| try verifyHeader(file, io, id);
            var len_bytes: [8]u8 = undefined;
            if (try file.readPositionalAll(io, &len_bytes, offset) != len_bytes.len) return error.CorruptLogTail;
            const len = std.mem.readInt(u64, &len_bytes, .little);
            if (len == 0 or len > l.maxAnchorBytes(capacity) or len > st.size - offset - 8) return error.InvalidAnchor;
            const bytes = try a.alloc(u8, @intCast(st.size - offset - 8));
            defer a.free(bytes);
            if (try file.readPositionalAll(io, bytes, offset + 8) != bytes.len) return error.CorruptLogTail;
            const at: usize = @intCast(len);
            if (!same(try anchorTrust(queue, bytes[0..at]), trusted_anchor)) return error.AnchorMismatch;
            const state = try l.Replay(capacity).replaySegment(a, policy, bytes[0..at], try anchorTrust(null, bytes[0..at]), bytes[at..], min_seq, min_tick, expected_head);
            var self: Self = .{ .state = state, .a = a, .io = io, .file = file, .policy = policy, .data_offset = offset + 8 + len, .queue_id = queue };
            try self.append(min_tick, .{ .restart = {} });
            return self;
        }
        /// Every authenticated adapter checks the actual durable queue binding,
        /// not a caller-supplied identity alone. Legacy logs require explicit
        /// migration, never a silent v2 compatibility fallback.
        pub fn requireQueue(self: *const Self, expected: w.Digest) !void {
            const queue = self.queue_id orelse return error.MissingQueueBinding;
            if (!same(queue, expected)) return error.WrongCoordinator;
            try verifyHeader(self.file, self.io, queue);
        }
        pub fn close(self: *Self) void {
            self.file.close(self.io);
            self.poisoned = true;
        }
        pub fn ensureHealthy(self: *const Self) !void {
            if (self.poisoned) return error.PoisonedLog;
            if (self.pending_anchor != null) return error.RotationPending;
        }
        fn append(self: *Self, now: u64, event: l.Event) !void {
            try self.ensureHealthy();
            if (self.queue_id) |id| self.requireQueue(id) catch |err| {
                self.poisoned = true;
                return err;
            };
            const seq = std.math.add(u64, self.state.seq, 1) catch return error.LogSequence;
            const frame = try l.encode(seq, self.state.last_hash, now, self.policy, event);
            const next = try self.state.applied(self.a, self.policy, &frame);
            try self.commitFrames(next, &frame);
        }
        fn commitFrames(self: *Self, next: l.Replay(capacity), frames: []const u8) !void {
            const st = self.file.stat(self.io) catch |err| {
                self.poisoned = true;
                return err;
            };
            const offset = self.data_offset + (self.state.seq - self.state.base_seq) * l.record_bytes;
            if (st.kind != .file or st.size != offset) {
                self.poisoned = true;
                return error.LogSizeChanged;
            }
            // A failed write or sync can leave a partial or unacknowledged
            // complete frame. Stop this handle; never retry at the old offset.
            self.file.writePositionalAll(self.io, frames, offset) catch |err| {
                self.poisoned = true;
                return err;
            };
            self.file.sync(self.io) catch |err| {
                self.poisoned = true;
                return err;
            };
            self.state = next;
        }
        pub fn add(self: *Self, work: w.Work) !w.Digest {
            try self.ensureHealthy();
            const plan = try self.state.book.planAdd(work, self.policy);
            if (plan.is_new) try self.append(0, .{ .add = work });
            return plan.key;
        }
        /// Validate the complete bounded batch in scratch state before writing.
        /// Exact ordinary frames remain independently replayable, but only the
        /// complete successful batch is acknowledged by the caller.
        pub fn addBatch(self: *Self, works: []const w.Work) !BatchAdd {
            try self.ensureHealthy();
            if (works.len > max_batch_add) return error.BatchTooLarge;
            if (self.queue_id) |id| self.requireQueue(id) catch |err| {
                self.poisoned = true;
                return err;
            };
            var result: BatchAdd = .{ .len = works.len };
            if (works.len == 0) return result;
            const frames = try self.a.alloc(u8, works.len * l.record_bytes);
            defer self.a.free(frames);
            var next = self.state;
            var used: usize = 0;
            for (works, 0..) |work, i| {
                const plan = try next.book.planAdd(work, self.policy);
                result.keys[i] = plan.key;
                if (!plan.is_new) continue;
                const seq = std.math.add(u64, next.seq, 1) catch return error.LogSequence;
                const frame = try l.encode(seq, next.last_hash, 0, self.policy, .{ .add = work });
                next = try next.applied(self.a, self.policy, &frame);
                @memcpy(frames[used..][0..l.record_bytes], &frame);
                used += l.record_bytes;
            }
            if (used != 0) try self.commitFrames(next, frames[0..used]);
            return result;
        }
        /// Trusted owner-side producer primitive only. A future wire batch
        /// must authenticate the count with a versioned single-use challenge
        /// and commit the owner manifest before returning an acknowledgement.
        /// Ordinary FIFO frame selection and replay remain the only state
        /// transitions, including same-tick no-work handling. Credit refusal
        /// anywhere in the scratch prefix aborts the entire batch.
        pub fn claimBatchWithCredit(self: *Self, permit: w.LocalPermit, now: u64, ttl: u64, count: usize, credit: w.ClaimCredit) !ClaimBatch {
            try self.ensureHealthy();
            if (count == 0 or count > max_claim_batch) return error.InvalidClaimBatch;
            if (self.queue_id) |id| self.requireQueue(id) catch |err| {
                self.poisoned = true;
                return err;
            };
            var result: ClaimBatch = .{};
            var frames: [max_claim_batch * l.record_bytes]u8 = undefined;
            var next = self.state;
            var used: usize = 0;
            for (0..count) |_| {
                const plan = try next.book.planClaimWithCredit(self.policy, permit, now, ttl, credit);
                const expected = if (plan) |selection| selection.lease else null;
                if (expected != null or now != next.book.last_tick) {
                    const seq = std.math.add(u64, next.seq, 1) catch return error.LogSequence;
                    const frame = try l.encode(seq, next.last_hash, now, self.policy, .{ .claim = .{ .permit = permit, .ttl = ttl, .expected = expected } });
                    next = try next.applied(self.a, self.policy, &frame);
                    @memcpy(frames[used..][0..l.record_bytes], &frame);
                    used += l.record_bytes;
                }
                if (expected) |lease| {
                    result.leases[result.len] = lease;
                    result.len += 1;
                } else break; // Further identical no-work polls cannot change state.
            }
            if (used != 0) try self.commitFrames(next, frames[0..used]);
            return result;
        }
        /// Same credit authority and exact primitive for a one-claim adapter.
        pub fn claimWithCredit(self: *Self, permit: w.LocalPermit, now: u64, ttl: u64, credit: w.ClaimCredit) !?w.Lease {
            const result = try self.claimBatchWithCredit(permit, now, ttl, 1, credit);
            return result.leases[0];
        }
        pub fn claim(self: *Self, permit: w.LocalPermit, now: u64, ttl: u64) !?w.Lease {
            try self.ensureHealthy();
            const plan = try self.state.book.planClaim(self.policy, permit, now, ttl);
            const expected = if (plan) |selection| selection.lease else null;
            // No-work polls still persist a new observed tick. Identical-tick
            // no-work polls have no state effect and do not grow the log.
            if (expected != null or now != self.state.book.last_tick) try self.append(now, .{ .claim = .{ .permit = permit, .ttl = ttl, .expected = expected } });
            return expected;
        }
        pub fn submit(self: *Self, lease: w.Lease, result: w.Result, now: u64) !w.Submission {
            try self.ensureHealthy();
            const expected = (try self.state.book.planSubmit(lease, result, now)).submission;
            if (expected != .duplicate or now != self.state.book.last_tick) try self.append(now, .{ .submit = .{ .lease = lease, .result = result, .expected = expected } });
            return expected;
        }
    };
}
