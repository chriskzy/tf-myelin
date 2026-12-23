//! Single-owner local log storage prototype. The directory must already be
//! private and exclusively owned by the caller; no network, remote paths,
//! credential enrollments or production signing adapters are activated here.
const std = @import("std");
const builtin = @import("builtin");
const w = @import("hive_work_protocol.zig");
const l = @import("hive_work_log.zig");
const Io = std.Io;
fn safeName(name: []const u8) bool {
    if (name.len == 0 or name.len > 128 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    for (name) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_' or ch == '.')) return false;
    return true;
}
fn permissions() Io.File.Permissions {
    if (comptime builtin.os.tag == .windows) return .default_file;
    return Io.File.Permissions.fromMode(0o600);
}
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

        pub fn create(a: std.mem.Allocator, io: Io, dir: Io.Dir, name: []const u8, policy: w.Policy) !Self {
            if (!safeName(name)) return error.UnsafePath;
            const file = try dir.createFile(io, name, .{ .read = true, .exclusive = true, .truncate = false, .permissions = permissions() });
            errdefer file.close(io);
            try file.sync(io);
            return .{ .a = a, .io = io, .file = file, .policy = policy };
        }
        /// Open checks complete, bounded log framing, chain, fixed policy and
        /// optional trusted high-water/head. Fence old leases with an explicit
        /// synced restart event before supplying a usable coordinator object.
        pub fn open(a: std.mem.Allocator, io: Io, dir: Io.Dir, name: []const u8, policy: w.Policy, min_seq: u64, min_tick: u64, expected_head: ?w.Digest) !Self {
            if (!safeName(name)) return error.UnsafePath;
            const file = try dir.openFile(io, name, .{ .mode = .read_write, .follow_symlinks = false });
            errdefer file.close(io);
            const st = try file.stat(io);
            if (st.kind != .file or st.size > l.max_records * l.record_bytes) return error.UnsafePath;
            const bytes = try a.alloc(u8, @intCast(st.size));
            defer a.free(bytes);
            if (try file.readPositionalAll(io, bytes, 0) != bytes.len) return error.CorruptLogTail;
            const state = try l.Replay(capacity).replay(a, policy, bytes, min_seq, min_tick, expected_head);
            var self: Self = .{ .state = state, .a = a, .io = io, .file = file, .policy = policy };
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
            const trust = bytes[bytes.len - 32 ..][0..32].*;
            const state = try l.Replay(capacity).fromAnchor(self.policy, bytes, trust);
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
            try file.writePositionalAll(self.io, &length, 0);
            try file.writePositionalAll(self.io, bytes, length.len);
            try file.sync(self.io);
            self.file.close(self.io);
            self.file = file;
            self.state = state;
            self.data_offset = length.len + bytes.len;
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
            if (st.kind != .file or st.size != self.data_offset or self.data_offset < 8) return error.LogSizeChanged;
            var length: [8]u8 = undefined;
            if (try self.file.readPositionalAll(self.io, &length, 0) != length.len) return error.CorruptLogTail;
            const len = std.mem.readInt(u64, &length, .little);
            if (len != self.data_offset - 8 or len > l.maxAnchorBytes(capacity)) return error.InvalidAnchor;
            const bytes = try self.a.alloc(u8, @intCast(len));
            defer self.a.free(bytes);
            if (try self.file.readPositionalAll(self.io, bytes, 8) != bytes.len) return error.CorruptLogTail;
            _ = try l.Replay(capacity).fromAnchor(self.policy, bytes, trusted_anchor);
            self.pending_anchor = null;
        }
        /// Recover a rotated file only with the manifest's independently
        /// trusted anchor identity and high-water/head. Fence all live leases
        /// through a durable restart record before returning a usable handle.
        pub fn openSegment(a: std.mem.Allocator, io: Io, dir: Io.Dir, name: []const u8, policy: w.Policy, trusted_anchor: w.Digest, min_seq: u64, min_tick: u64, expected_head: ?w.Digest) !Self {
            if (!safeName(name)) return error.UnsafePath;
            const file = try dir.openFile(io, name, .{ .mode = .read_write, .follow_symlinks = false });
            errdefer file.close(io);
            const st = try file.stat(io);
            if (st.kind != .file or st.size < 8 or st.size > 8 + l.maxAnchorBytes(capacity) + l.max_records * l.record_bytes) return error.UnsafePath;
            var len_bytes: [8]u8 = undefined;
            if (try file.readPositionalAll(io, &len_bytes, 0) != len_bytes.len) return error.CorruptLogTail;
            const len = std.mem.readInt(u64, &len_bytes, .little);
            if (len == 0 or len > l.maxAnchorBytes(capacity) or len > st.size - 8) return error.InvalidAnchor;
            const bytes = try a.alloc(u8, @intCast(st.size - 8));
            defer a.free(bytes);
            if (try file.readPositionalAll(io, bytes, 8) != bytes.len) return error.CorruptLogTail;
            const at: usize = @intCast(len);
            const state = try l.Replay(capacity).replaySegment(a, policy, bytes[0..at], trusted_anchor, bytes[at..], min_seq, min_tick, expected_head);
            var self: Self = .{ .state = state, .a = a, .io = io, .file = file, .policy = policy, .data_offset = 8 + len };
            try self.append(min_tick, .{ .restart = {} });
            return self;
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
            const seq = std.math.add(u64, self.state.seq, 1) catch return error.LogSequence;
            const frame = try l.encode(seq, self.state.last_hash, now, self.policy, event);
            const next = try self.state.applied(self.a, self.policy, &frame);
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
            self.file.writePositionalAll(self.io, &frame, offset) catch |err| {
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
            var proposed = self.state.book;
            const key = try proposed.add(work, self.policy);
            if (proposed.len != self.state.book.len) try self.append(0, .{ .add = work });
            return key;
        }
        pub fn claim(self: *Self, permit: w.LocalPermit, now: u64, ttl: u64) !?w.Lease {
            try self.ensureHealthy();
            var proposed = self.state.book;
            const expected = try proposed.claim(self.policy, permit, now, ttl);
            // No-work polls still persist a new observed tick. Identical-tick
            // no-work polls have no state effect and do not grow the log.
            if (expected != null or proposed.last_tick != self.state.book.last_tick) try self.append(now, .{ .claim = .{ .permit = permit, .ttl = ttl, .expected = expected } });
            return expected;
        }
        pub fn submit(self: *Self, lease: w.Lease, result: w.Result, now: u64) !w.Submission {
            try self.ensureHealthy();
            var proposed = self.state.book;
            const expected = try proposed.submit(lease, result, now);
            if (expected != .duplicate or proposed.last_tick != self.state.book.last_tick) try self.append(now, .{ .submit = .{ .lease = lease, .result = result, .expected = expected } });
            return expected;
        }
    };
}
