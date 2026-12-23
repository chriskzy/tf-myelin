//! Transport-free, coordinator-bound signed result adapter for the synced
//! local work log. The owner must bind a unique logical queue identity to its
//! challenge issuer, log and retained receipt namespace in a trusted manifest.
//! No transport, enrollment, promotion or installation is enabled here.
const std = @import("std");
const w = @import("hive_work_protocol.zig");
const c = @import("hive_crypto.zig");
const r = @import("hive_result_receipt.zig");
const s = @import("hive_work_log_local.zig");
const journal = @import("hive_journal.zig");
const zero: w.Digest = @splat(0);
const domain = "myelin.hive.signed-log-result.v2\x00";
pub const payload_bytes = 32 + r.payload_bytes;
pub const envelope_bytes = payload_bytes + c.sig_bytes;
const signing_bytes = domain.len + payload_bytes;
fn same(a: w.Digest, b: w.Digest) bool {
    return std.crypto.timing_safe.eql(w.Digest, a, b);
}
pub const Receipt = struct {
    queue: w.Digest,
    inner: r.Receipt,
    pub fn encode(receipt: Receipt) [payload_bytes]u8 {
        return receipt.queue ++ receipt.inner.encode();
    }
    pub fn decode(bytes: []const u8) !Receipt {
        if (bytes.len != payload_bytes) return error.InvalidReceiptLength;
        const queue = bytes[0..32].*;
        if (same(queue, zero)) return error.MissingIdentity;
        return .{ .queue = queue, .inner = try r.Receipt.decode(bytes[32..]) };
    }
};
fn signingBytes(receipt: Receipt) [signing_bytes]u8 {
    return domain.* ++ receipt.encode();
}
pub fn sign(receipt: Receipt, pair: c.MLDSA65.KeyPair) ![envelope_bytes]u8 {
    const encoded = receipt.encode();
    _ = try Receipt.decode(&encoded);
    if (!same(receipt.inner.lease.peer, c.keyIdFromPublicKey(pair.public_key))) return error.WrongWorker;
    const signature = try c.sign(pair, &signingBytes(receipt));
    return encoded ++ try c.decodeBase64Url(c.sig_bytes, &signature);
}
pub fn admit(queue: w.Digest, work: w.Work, policy: w.Policy, workers: []const r.Worker, envelope: []const u8) !Receipt {
    if (!policy.enabled) return error.NotAllowed;
    if (envelope.len != envelope_bytes) return error.InvalidReceiptLength;
    if (envelope.len > policy.max_receipt_bytes or envelope.len > work.receipt_bytes) return error.TransferBudget;
    try work.validate(policy);
    const receipt = try Receipt.decode(envelope[0..payload_bytes]);
    if (!same(receipt.queue, queue)) return error.WrongCoordinator;
    if (!same(receipt.inner.lease.task, work.digest())) return error.WrongWork;
    var pin: ?r.Worker = null;
    for (workers) |worker| {
        if (!same(worker.id, receipt.inner.lease.peer)) continue;
        if (pin != null) return error.AmbiguousWorker;
        if (!same(try c.keyIdFromB64(&worker.public_key), worker.id)) return error.UntrustedWorker;
        pin = worker;
    }
    const worker = pin orelse return error.UntrustedWorker;
    const raw: *const [c.sig_bytes]u8 = envelope[payload_bytes..][0..c.sig_bytes];
    const sig = c.encodeBase64Url(c.sig_bytes, raw);
    try c.verify(&worker.public_key, &signingBytes(receipt), &sig);
    return receipt;
}
/// Owner-provided stable private prefix across segment rotations, scoped by
/// logical queue identity. No peer-supplied names/paths. The manifest must
/// bind this prefix, identity and current segment; this adapter owns no manifest.
pub fn retainedPath(a: std.mem.Allocator, prefix: []const u8, queue: w.Digest, lease: w.Lease) ![]u8 {
    const id = std.fmt.bytesToHex(queue, .lower);
    const base = try std.fmt.allocPrint(a, "{s}.queue.{s}", .{ prefix, &id });
    defer a.free(base);
    return r.retainedPath(a, base, lease);
}
/// Verify signature and exact current lease before any storage side effect.
/// Retained signed receipt first, then synced event-log transition. Existing
/// retained conflicting evidence fails closed, including interrupted writes.
/// Remains recorded_unverified until independent quorum. No v1 compatibility
/// fallback: old signatures do not bind this queue.
pub fn submit(comptime capacity: usize, local: *s.LocalLog(capacity), queue: w.Digest, prefix: []const u8, workers: []const r.Worker, envelope: []const u8, now: u64) !w.Submission {
    try local.ensureHealthy();
    try local.requireQueue(queue);
    if (!local.policy.enabled) return error.NotAllowed;
    if (envelope.len != envelope_bytes) return error.InvalidReceiptLength;
    const parsed = try Receipt.decode(envelope[0..payload_bytes]);
    const work = local.state.book.lookupWork(parsed.inner.lease.task) orelse return error.UnknownTask;
    const admitted = try admit(queue, work, local.policy, workers, envelope);
    var proposed = local.state.book;
    const status = try proposed.submit(admitted.inner.lease, admitted.inner.result, now);
    const path = try retainedPath(local.a, prefix, queue, admitted.inner.lease);
    defer local.a.free(path);
    const prior = journal.readPrivateCheckpoint(local.a, local.io, path) catch |err| switch (err) {
        error.FileNotFound => blk: {
            if (status == .duplicate) return error.MissingRetainedReceipt;
            try journal.writePrivateCheckpoint(local.io, path, envelope);
            break :blk null;
        },
        else => return err,
    };
    if (prior) |bytes| {
        defer local.a.free(bytes);
        const saved = try admit(queue, work, local.policy, workers, bytes);
        if (!std.mem.eql(u8, &saved.encode(), &admitted.encode())) return error.ConflictingRetainedReceipt;
    }
    return local.submit(admitted.inner.lease, admitted.inner.result, now);
}
