//! Local performance qualification after independent correctness review.
//! Signed, fixed-size paired receipts compare one environment and workload.
//! No timing receipt can install code or certify a remote clock's honesty.
const std = @import("std");
const w = @import("hive_work_protocol.zig");
const q = @import("hive_result_quorum.zig");
const c = @import("hive_crypto.zig");
const Digest = w.Digest;
const zero: Digest = @splat(0);
const domain = "myelin.hive.paired-performance.v1\x00";
pub const payload_bytes = 289;
pub const envelope_bytes = payload_bytes + c.sig_bytes;
const Sha = std.crypto.hash.sha2.Sha256;
fn same(a: Digest, b: Digest) bool {
    return std.crypto.timing_safe.eql(Digest, a, b);
}
fn less(_: void, a: Digest, b: Digest) bool {
    return std.mem.order(u8, &a, &b) == .lt;
}
pub const Plan = struct {
    candidate: q.Plan,
    baseline: w.Work,
    baseline_artifact: Digest,
    harness: Digest,
    minimum_ppm: u64 = 1_020_000,
    min_sample_ns: u64 = 10_000,
};
/// Each sample is elapsed time for the exact same declared batch. Fixed
/// order ABBA BAAB mirrors drift; both blocks must clear the threshold.
pub const Evidence = struct {
    baseline: Digest,
    baseline_artifact: Digest,
    correctness_transcript: Digest,
    harness: Digest,
    validator: Digest,
    baseline_output: Digest,
    candidate_output: Digest,
    timings: [8]u64,
    pub fn encode(e: Evidence) [payload_bytes]u8 {
        var b: [payload_bytes]u8 = undefined;
        b[0] = 1;
        for ([_]Digest{ e.baseline, e.baseline_artifact, e.correctness_transcript, e.harness, e.validator, e.baseline_output, e.candidate_output }, 0..) |id, i| @memcpy(b[1 + i * 32 ..][0..32], &id);
        for (e.timings, 0..) |n, i| std.mem.writeInt(u64, b[225 + i * 8 ..][0..8], n, .little);
        return b;
    }
    fn decode(b: []const u8) !Evidence {
        if (b.len != payload_bytes or b[0] != 1) return error.InvalidEvidence;
        var e: Evidence = .{ .baseline = b[1..33].*, .baseline_artifact = b[33..65].*, .correctness_transcript = b[65..97].*, .harness = b[97..129].*, .validator = b[129..161].*, .baseline_output = b[161..193].*, .candidate_output = b[193..225].*, .timings = undefined };
        for (&e.timings, 0..) |*n, i| n.* = std.mem.readInt(u64, b[225 + i * 8 ..][0..8], .little);
        return e;
    }
};
fn signing(e: Evidence) [domain.len + payload_bytes]u8 {
    return domain.* ++ e.encode();
}
pub fn encodeSigned(e: Evidence, k: c.MLDSA65.KeyPair) ![envelope_bytes]u8 {
    if (!same(e.validator, c.keyIdFromPublicKey(k.public_key))) return error.WrongValidator;
    const sig = try c.sign(k, &signing(e));
    return e.encode() ++ try c.decodeBase64Url(c.sig_bytes, &sig);
}
fn sameTask(a: w.Work, b: w.Work) bool {
    return a.kind == b.kind and a.data_class == b.data_class and same(a.env, b.env) and same(a.model, b.model) and same(a.kernel_abi, b.kernel_abi) and same(a.oracle, b.oracle) and a.operation == b.operation and a.rank == b.rank and std.mem.eql(u32, &a.shape, &b.shape) and a.seed == b.seed;
}
fn ratio(a: u64, b: u64, x: u64, y: u64) u64 {
    const n = (@as(u128, a) + b) * 1_000_000;
    const d = @as(u128, x) + y;
    return @intCast(@min(n / d, std.math.maxInt(u64)));
}
pub const Verdict = enum { waiting, qualified_for_review, not_faster, quarantined };
pub const Result = struct { verdict: Verdict, domains: usize, worst_ppm: u64, transcript: Digest };
/// Recheck all correctness envelopes rather than accepting a caller-supplied
/// quorum flag. A performance voter must already be a valid correctness voter.
pub fn evaluate(p: Plan, policy: w.Policy, validators: []const q.Validator, checks: []const []const u8, measures: []const []const u8) !Result {
    const correctness = try q.evaluate(p.candidate, policy, validators, checks);
    try p.baseline.validate(policy);
    if (!sameTask(p.baseline, p.candidate.work) or same(p.baseline.digest(), p.candidate.work.digest()) or same(p.baseline_artifact, zero) or same(p.baseline_artifact, p.candidate.artifact) or same(p.harness, zero) or p.minimum_ppm < 1_000_000 or p.min_sample_ns == 0) return error.InvalidPlan;
    if (measures.len > 64 or envelope_bytes > p.baseline.receipt_bytes or envelope_bytes > p.candidate.work.receipt_bytes or envelope_bytes > policy.max_receipt_bytes) return error.TransferBudget;
    var seen_ids: [64]Digest = undefined;
    var seen_hash: [64]Digest = undefined;
    var domains: [64]Digest = undefined;
    var leaves: [64]Digest = undefined;
    var ns: usize = 0;
    var nd: usize = 0;
    var nl: usize = 0;
    var worst: u64 = std.math.maxInt(u64);
    var conflict = correctness.verdict == .quarantined;
    for (measures) |raw| {
        if (raw.len != envelope_bytes) return error.InvalidEvidence;
        const e = try Evidence.decode(raw[0..payload_bytes]);
        if (!same(e.baseline, p.baseline.digest()) or !same(e.baseline_artifact, p.baseline_artifact) or !same(e.correctness_transcript, correctness.transcript) or !same(e.harness, p.harness)) return error.WrongEvidence;
        var voter: ?q.Validator = null;
        for (validators) |v| if (same(v.worker.id, e.validator)) {
            if (voter != null) return error.AmbiguousValidator;
            voter = v;
        };
        const v = voter orelse return error.UntrustedValidator;
        var matched = false;
        for (checks) |raw_check| {
            const ce = try q.Evidence.decode(raw_check[0..q.payload_bytes]);
            if (same(ce.validator, e.validator)) matched = true;
        }
        if (!matched) return error.NotIndependent;
        const sig = c.encodeBase64Url(c.sig_bytes, raw[payload_bytes..][0..c.sig_bytes]);
        try c.verify(&v.worker.public_key, &signing(e), &sig);
        for (e.timings) |n| if (n < p.min_sample_ns) return error.InvalidMeasurement;
        var h = Sha.init(.{});
        h.update(&e.encode());
        h.update(&v.fault_domain);
        const leaf = h.finalResult();
        leaves[nl] = leaf;
        nl += 1;
        if (!same(e.baseline_output, p.candidate.expected_output) or !same(e.candidate_output, p.candidate.expected_output)) conflict = true;
        worst = @min(worst, @min(ratio(e.timings[0], e.timings[3], e.timings[1], e.timings[2]), ratio(e.timings[5], e.timings[6], e.timings[4], e.timings[7])));
        var repeat = false;
        for (seen_ids[0..ns], seen_hash[0..ns]) |id, prev| if (same(id, e.validator)) {
            repeat = true;
            if (!same(prev, leaf)) conflict = true;
            break;
        };
        if (repeat) continue;
        seen_ids[ns] = e.validator;
        seen_hash[ns] = leaf;
        ns += 1;
        var exists = false;
        for (domains[0..nd]) |id| if (same(id, v.fault_domain)) {
            exists = true;
            break;
        };
        if (!exists) {
            domains[nd] = v.fault_domain;
            nd += 1;
        }
    }
    std.mem.sort(Digest, leaves[0..nl], {}, less);
    var digest = Sha.init(.{});
    digest.update("myelin.hive.paired-performance-transcript.v1\x00");
    for ([_]Digest{ correctness.transcript, p.baseline.digest(), p.baseline_artifact, p.harness }) |id| digest.update(&id);
    var b: [8]u8 = undefined;
    for ([_]u64{ p.minimum_ppm, p.min_sample_ns }) |n| {
        std.mem.writeInt(u64, &b, n, .little);
        digest.update(&b);
    }
    for (leaves[0..nl], 0..) |leaf, i| {
        if (i > 0 and same(leaf, leaves[i - 1])) continue;
        digest.update(&leaf);
    }
    return .{ .verdict = if (conflict) .quarantined else if (correctness.verdict != .qualified_for_review or nd < p.candidate.required_domains) .waiting else if (worst < p.minimum_ppm) .not_faster else .qualified_for_review, .domains = nd, .worst_ppm = if (ns == 0) 0 else worst, .transcript = digest.finalResult() };
}
