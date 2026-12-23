//! Transport-free authenticated result boundary. A signature identifies the
//! locally approved worker, not an independently correct or installable result.
//! No payload, model bytes, file path, prompt, or training data enters this API.
const std = @import("std");
const w = @import("hive_work_protocol.zig");
const crypto = @import("hive_crypto.zig");
const durable = @import("hive_work_durable.zig");
const journal = @import("hive_journal.zig");
const zero: w.Digest = @splat(0);
const domain = "myelin.hive.signed-result.v1\x00";
pub const payload_bytes = 145;
pub const envelope_bytes = payload_bytes + crypto.sig_bytes;
pub const signing_bytes = domain.len + payload_bytes;
comptime {
    std.debug.assert(envelope_bytes == 3454);
}
pub const Worker = struct { id: w.Digest, public_key: [crypto.pk_b64_len]u8 };
pub const Receipt = struct {
    lease: w.Lease,
    result: w.Result,
    pub fn encode(r: Receipt) [payload_bytes]u8 {
        var b: [payload_bytes]u8 = undefined;
        b[0] = 1;
        @memcpy(b[1..33], &r.lease.task);
        @memcpy(b[33..65], &r.lease.peer);
        std.mem.writeInt(u64, b[65..73], r.lease.epoch, .little);
        std.mem.writeInt(u64, b[73..81], r.lease.expires, .little);
        @memcpy(b[81..113], &r.result.artifact);
        @memcpy(b[113..145], &r.result.evidence);
        return b;
    }
    pub fn decode(data: []const u8) !Receipt {
        if (data.len != payload_bytes) return error.InvalidReceiptLength;
        if (data[0] != 1) return error.InvalidReceiptVersion;
        const r: Receipt = .{
            .lease = .{ .task = data[1..33].*, .peer = data[33..65].*, .epoch = std.mem.readInt(u64, data[65..73], .little), .expires = std.mem.readInt(u64, data[73..81], .little) },
            .result = .{ .artifact = data[81..113].*, .evidence = data[113..145].* },
        };
        if (same(r.lease.task, zero) or same(r.lease.peer, zero) or same(r.result.artifact, zero) or same(r.result.evidence, zero) or r.lease.epoch == 0 or r.lease.expires == 0) return error.MissingIdentity;
        return r;
    }
};
fn same(a: w.Digest, b: w.Digest) bool {
    return std.crypto.timing_safe.eql(w.Digest, a, b);
}
pub fn signingBytes(receipt: Receipt) [signing_bytes]u8 {
    return domain.* ++ receipt.encode();
}
/// Signature is binary on the wire; the already trusted local public key is not
/// transmitted. Base64 encoding below is only an adapter to the existing crypto API.
pub fn encodeSigned(receipt: Receipt, pair: crypto.MLDSA65.KeyPair) ![envelope_bytes]u8 {
    if (!same(receipt.lease.peer, crypto.keyIdFromPublicKey(pair.public_key))) return error.WrongWorker;
    const signature_b64 = try crypto.sign(pair, &signingBytes(receipt));
    const signature = try crypto.decodeBase64Url(crypto.sig_bytes, &signature_b64);
    return receipt.encode() ++ signature;
}
pub fn admit(work: w.Work, policy: w.Policy, workers: []const Worker, envelope: []const u8) !Receipt {
    if (!policy.enabled) return error.NotAllowed;
    if (envelope.len != envelope_bytes) return error.InvalidReceiptLength;
    try work.validate(policy);
    if (envelope.len > work.receipt_bytes or envelope.len > policy.max_receipt_bytes) return error.TransferBudget;
    const r = try Receipt.decode(envelope[0..payload_bytes]);
    if (!same(r.lease.task, work.digest())) return error.WrongWork;
    const raw_signature: *const [crypto.sig_bytes]u8 = envelope[payload_bytes..][0..crypto.sig_bytes];
    const signature_b64 = crypto.encodeBase64Url(crypto.sig_bytes, raw_signature);
    for (workers) |worker| {
        if (!same(worker.id, r.lease.peer)) continue;
        const actual = try crypto.keyIdFromB64(&worker.public_key);
        if (!same(actual, worker.id)) return error.UntrustedWorker;
        try crypto.verify(&worker.public_key, &signingBytes(r), &signature_b64);
        return r;
    }
    return error.UntrustedWorker;
}
/// Local-only deterministic filename, derived from the trusted checkpoint path
/// and the exact fenced task/epoch, never from an external filename.
pub fn retainedPath(a: std.mem.Allocator, checkpoint_path: []const u8, lease: w.Lease) ![]u8 {
    const hex = std.fmt.bytesToHex(lease.task, .lower);
    return std.fmt.allocPrint(a, "{s}.receipt.{s}.{d}", .{ checkpoint_path, &hex, lease.epoch });
}

/// Admission occurs before any mutation. The existing durable single-writer
/// adapter rechecks lease epoch/owner/expiry, detects duplicate conflicts and
/// writes the local checkpoint before acknowledging a novel result.
/// `now` is coordinator-observed, never a worker-supplied timestamp.
pub fn submitLocal(comptime capacity: usize, local: *durable.Local(capacity), policy: w.Policy, workers: []const Worker, envelope: []const u8, now: u64) !w.Submission {
    if (!policy.enabled) return error.NotAllowed;
    if (envelope.len != envelope_bytes) return error.InvalidReceiptLength;
    const parsed = try Receipt.decode(envelope[0..payload_bytes]);
    const work = local.state.lookupWork(parsed.lease.task) orelse return error.UnknownTask;
    const admitted = try admit(work, policy, workers, envelope);
    // Preflight every lease/duplicate check on a private copy before touching disk.
    var proposed = local.state;
    const status = try proposed.submit(admitted.lease, admitted.result, now);
    const path = try retainedPath(local.a, local.path, admitted.lease);
    defer local.a.free(path);
    const prior = journal.readPrivateCheckpoint(local.a, local.io, path) catch |err| switch (err) {
        error.FileNotFound => blk: {
            if (status == .duplicate) return error.MissingRetainedReceipt;
            // Receipt first, then checkpoint. After an interrupted write a retry
            // must present the same result; a different one is refused as equivocation.
            try journal.writePrivateCheckpoint(local.io, path, envelope);
            break :blk null;
        },
        else => return err,
    };
    if (prior) |bytes| {
        defer local.a.free(bytes);
        const saved = try admit(work, policy, workers, bytes);
        if (!std.mem.eql(u8, &saved.encode(), &admitted.encode())) return error.ConflictingRetainedReceipt;
    }
    return local.submit(admitted.lease, admitted.result, now);
}
