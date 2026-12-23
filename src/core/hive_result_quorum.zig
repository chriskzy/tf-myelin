//! Local-only independent validation evidence. Trust domains and oracle output
//! digests are configured locally, not asserted by the peer. This gate can
//! qualify a candidate for further review, never install/publish it.
const std = @import("std");
const w = @import("hive_work_protocol.zig");
const crypto = @import("hive_crypto.zig");
const receipt = @import("hive_result_receipt.zig");
const durable = @import("hive_work_durable.zig");
const journal = @import("hive_journal.zig");
const log_storage = @import("hive_work_log_local.zig");
const log_receipt = @import("hive_authenticated_log.zig");
const Digest = w.Digest;
const zero: Digest = @splat(0);
const domain = "myelin.hive.independent-validation.v2\x00";
pub const payload_bytes = 237;
pub const envelope_bytes = payload_bytes + crypto.sig_bytes;
pub const Validator = struct {
    worker: receipt.Worker,
    // Local administrative grouping of shared failure/trust sources. Distinct
    // IDs are not proof of distinct physical operators or independent honesty.
    fault_domain: Digest,
    env: Digest,
};
pub const Plan = struct {
    // Approved independently derived expected artifact and output digests for
    // this exact Work. Never derive expected from a submitted worker receipt.
    work: w.Work,
    artifact: Digest,
    expected_output: Digest,
    producer_id: Digest,
    producer_receipt: Digest,
    required_domains: u8 = 2,
    max_trials: u32 = 1_000_000,
};
pub const Evidence = struct {
    task: Digest,
    artifact: Digest,
    validator: Digest,
    observed_output: Digest,
    oracle: Digest,
    env: Digest,
    trials: u32,
    elapsed_ns: u64,
    producer_receipt: Digest,
    pub fn encode(v: Evidence) [payload_bytes]u8 {
        var b: [payload_bytes]u8 = undefined;
        b[0] = 2;
        @memcpy(b[1..33], &v.task);
        @memcpy(b[33..65], &v.artifact);
        @memcpy(b[65..97], &v.validator);
        @memcpy(b[97..129], &v.observed_output);
        @memcpy(b[129..161], &v.oracle);
        @memcpy(b[161..193], &v.env);
        std.mem.writeInt(u32, b[193..197], v.trials, .little);
        std.mem.writeInt(u64, b[197..205], v.elapsed_ns, .little);
        @memcpy(b[205..237], &v.producer_receipt);
        return b;
    }
    pub fn decode(b: []const u8) !Evidence {
        if (b.len != payload_bytes) return error.InvalidEvidenceLength;
        if (b[0] != 2) return error.InvalidEvidenceVersion;
        const v: Evidence = .{ .task = b[1..33].*, .artifact = b[33..65].*, .validator = b[65..97].*, .observed_output = b[97..129].*, .oracle = b[129..161].*, .env = b[161..193].*, .trials = std.mem.readInt(u32, b[193..197], .little), .elapsed_ns = std.mem.readInt(u64, b[197..205], .little), .producer_receipt = b[205..237].* };
        for ([_]Digest{ v.task, v.artifact, v.validator, v.observed_output, v.oracle, v.env, v.producer_receipt }) |id| if (same(id, zero)) return error.MissingIdentity;
        if (v.trials == 0 or v.elapsed_ns == 0) return error.InvalidMeasurement;
        return v;
    }
};
fn same(a: Digest, b: Digest) bool {
    return std.crypto.timing_safe.eql(Digest, a, b);
}
fn signing(v: Evidence) [domain.len + payload_bytes]u8 {
    return domain.* ++ v.encode();
}
pub fn encodeSigned(v: Evidence, k: crypto.MLDSA65.KeyPair) ![envelope_bytes]u8 {
    if (!same(v.validator, crypto.keyIdFromPublicKey(k.public_key))) return error.WrongValidator;
    const s = try crypto.sign(k, &signing(v));
    return v.encode() ++ try crypto.decodeBase64Url(crypto.sig_bytes, &s);
}
fn pinned(validators: []const Validator, id: Digest) !Validator {
    var found: ?Validator = null;
    for (validators) |v| if (same(v.worker.id, id)) {
        if (found != null) return error.AmbiguousValidator;
        if (!same(try crypto.keyIdFromB64(&v.worker.public_key), id) or same(v.fault_domain, zero) or same(v.env, zero)) return error.UntrustedValidator;
        found = v;
    };
    return found orelse error.UntrustedValidator;
}
/// Build a plan only from the exact locally acknowledged, retained producer
/// envelope. The expected artifact/output digests still come from the trusted
/// independent oracle, never from the producer. No external file path accepted.
pub fn planFromLocal(comptime capacity: usize, local: *const durable.Local(capacity), policy: w.Policy, validators: []const Validator, task: Digest, expected_artifact: Digest, expected_output: Digest, required_domains: u8) !Plan {
    if (!policy.enabled) return error.NotAllowed;
    if (same(expected_artifact, zero) or same(expected_output, zero) or required_domains < 2 or required_domains > 64) return error.InvalidPlan;
    const work = local.state.lookupWork(task) orelse return error.UnknownTask;
    const recorded = local.state.lookupRecorded(task) orelse return error.NotSubmitted;
    if (!same(recorded.result.artifact, expected_artifact)) return error.WrongEvidence;
    const producer = try pinned(validators, recorded.lease.peer);
    if (!same(producer.env, work.env)) return error.WrongEvidence;
    const path = try receipt.retainedPath(local.a, local.path, recorded.lease);
    defer local.a.free(path);
    const envelope = try journal.readPrivateCheckpoint(local.a, local.io, path);
    defer local.a.free(envelope);
    const signed = try receipt.admit(work, policy, &.{producer.worker}, envelope);
    const expect = (receipt.Receipt{ .lease = recorded.lease, .result = recorded.result }).encode();
    if (!std.mem.eql(u8, &signed.encode(), &expect)) return error.WrongEvidence;
    return .{ .work = work, .artifact = expected_artifact, .expected_output = expected_output, .producer_id = producer.worker.id, .producer_receipt = producerCommitment(signed), .required_domains = required_domains };
}

/// Equivalent trusted plan boundary for the authenticated event log. Its
/// producer commitment additionally binds the logical queue, so otherwise
/// identical leases in distinct queues cannot share validator evidence.
pub fn planFromLog(comptime capacity: usize, local: *const log_storage.LocalLog(capacity), queue: Digest, prefix: []const u8, validators: []const Validator, task: Digest, expected_artifact: Digest, expected_output: Digest, required_domains: u8) !Plan {
    try local.ensureHealthy();
    try local.requireQueue(queue);
    if (!local.policy.enabled) return error.NotAllowed;
    if (same(queue, zero) or same(expected_artifact, zero) or same(expected_output, zero) or required_domains < 2 or required_domains > 64) return error.InvalidPlan;
    const work = local.state.book.lookupWork(task) orelse return error.UnknownTask;
    if (envelope_bytes > work.receipt_bytes or envelope_bytes > local.policy.max_receipt_bytes) return error.TransferBudget;
    const recorded = local.state.book.lookupRecorded(task) orelse return error.NotSubmitted;
    if (!same(recorded.result.artifact, expected_artifact)) return error.WrongEvidence;
    const producer = try pinned(validators, recorded.lease.peer);
    if (!same(producer.env, work.env)) return error.WrongEvidence;
    const path = try log_receipt.retainedPath(local.a, prefix, queue, recorded.lease);
    defer local.a.free(path);
    const envelope = try journal.readPrivateCheckpoint(local.a, local.io, path);
    defer local.a.free(envelope);
    const signed = try log_receipt.admit(queue, work, local.policy, &.{producer.worker}, envelope);
    const expected: log_receipt.Receipt = .{ .queue = queue, .inner = .{ .lease = recorded.lease, .result = recorded.result } };
    if (!std.mem.eql(u8, &signed.encode(), &expected.encode())) return error.WrongEvidence;
    return .{ .work = work, .artifact = expected_artifact, .expected_output = expected_output, .producer_id = producer.worker.id, .producer_receipt = logProducerCommitment(signed), .required_domains = required_domains };
}

pub const Verdict = enum { waiting, qualified_for_review, quarantined };
pub const Quorum = struct { verdict: Verdict, distinct_domains: usize, valid_receipts: usize, transcript: Digest };
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Commits to the canonical authenticated lease epoch, producer and result, not
/// signature encoding. Validators must observe this exact producer receipt.
pub fn producerCommitment(r: receipt.Receipt) Digest {
    var h = Sha256.init(.{});
    h.update("myelin.hive.producer-receipt.v1\x00");
    h.update(&r.encode());
    return h.finalResult();
}
/// A distinct authenticated identity from v1, including the queue-bound
/// receipt bytes, while retaining the same compact validator envelope layout.
pub fn logProducerCommitment(r: log_receipt.Receipt) Digest {
    var h = Sha256.init(.{});
    h.update("myelin.hive.producer-log-receipt.v2\x00");
    h.update(&r.encode());
    return h.finalResult();
}
fn digestLess(_: void, a: Digest, b: Digest) bool {
    return std.mem.order(u8, &a, &b) == .lt;
}
fn transcript(plan: Plan, policy: w.Policy, producer: Validator, leaves: []Digest) Digest {
    std.mem.sort(Digest, leaves, {}, digestLess);
    var h = Sha256.init(.{});
    h.update("myelin.hive.quorum-transcript.v1\x00");
    for ([_]Digest{ plan.work.digest(), plan.artifact, plan.expected_output, plan.producer_id, plan.producer_receipt, producer.fault_domain }) |id| h.update(&id);
    h.update(&.{plan.required_domains});
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, plan.max_trials, .little);
    h.update(&b);
    std.mem.writeInt(u32, &b, policy.max_receipt_bytes, .little);
    h.update(&b);
    for (leaves, 0..) |leaf, i| {
        if (i > 0 and same(leaf, leaves[i - 1])) continue;
        h.update(&leaf);
    }
    return h.finalResult();
}
/// Bound the accepted compact input count. Exact duplicates do not create new
/// votes; one authenticated mismatch quarantines even if a majority agrees.
/// Conflicting same-key evidence also quarantines, preventing equivocation from
/// silently counting twice. The caller must independently price the transport.
pub fn evaluate(plan: Plan, policy: w.Policy, validators: []const Validator, envelopes: []const []const u8) !Quorum {
    if (!policy.enabled) return error.NotAllowed;
    try plan.work.validate(policy);
    if (same(plan.artifact, zero) or same(plan.expected_output, zero) or same(plan.producer_id, zero) or same(plan.producer_receipt, zero) or plan.required_domains < 2 or plan.required_domains > 64 or plan.max_trials == 0) return error.InvalidPlan;
    if (envelopes.len > 64 or envelope_bytes > plan.work.receipt_bytes or envelope_bytes > policy.max_receipt_bytes) return error.TransferBudget;
    const producer = try pinned(validators, plan.producer_id);
    if (!same(producer.env, plan.work.env)) return error.WrongEvidence;
    var seen_ids: [64]Digest = undefined;
    var seen_evidence: [64]Digest = undefined;
    var domains: [64]Digest = undefined;
    var seen: usize = 0;
    var nd: usize = 0;
    var conflict = false;
    var leaves: [64]Digest = undefined;
    var nl: usize = 0;
    for (envelopes) |raw| {
        if (raw.len != envelope_bytes) return error.InvalidEvidenceLength;
        const v = try Evidence.decode(raw[0..payload_bytes]);
        if (!same(v.task, plan.work.digest()) or !same(v.artifact, plan.artifact) or !same(v.producer_receipt, plan.producer_receipt) or !same(v.oracle, plan.work.oracle) or !same(v.env, plan.work.env) or v.trials > plan.max_trials) return error.WrongEvidence;
        const signer = try pinned(validators, v.validator);
        if (!same(signer.env, plan.work.env) or same(signer.worker.id, producer.worker.id) or same(signer.fault_domain, producer.fault_domain)) return error.NotIndependent;
        const raw_sig: *const [crypto.sig_bytes]u8 = raw[payload_bytes..][0..crypto.sig_bytes];
        const sig = crypto.encodeBase64Url(crypto.sig_bytes, raw_sig);
        try crypto.verify(&signer.worker.public_key, &signing(v), &sig);
        var digest: Digest = undefined;
        std.crypto.hash.sha2.Sha256.hash(&v.encode(), &digest, .{});
        var leaf = Sha256.init(.{});
        leaf.update("myelin.hive.quorum-leaf.v1\x00");
        leaf.update(&digest);
        leaf.update(&signer.fault_domain);
        leaves[nl] = leaf.finalResult();
        nl += 1;
        var repeat = false;
        for (seen_ids[0..seen], seen_evidence[0..seen]) |id, prior| if (same(id, v.validator)) {
            repeat = true;
            if (!same(prior, digest)) conflict = true;
            break;
        };
        if (!same(v.observed_output, plan.expected_output)) conflict = true;
        if (repeat) continue;
        seen_ids[seen] = v.validator;
        seen_evidence[seen] = digest;
        seen += 1;
        var domain_seen = false;
        for (domains[0..nd]) |prior| if (same(prior, signer.fault_domain)) {
            domain_seen = true;
            break;
        };
        if (!domain_seen) {
            domains[nd] = signer.fault_domain;
            nd += 1;
        }
    }
    return .{ .verdict = if (conflict) .quarantined else if (nd >= plan.required_domains) .qualified_for_review else .waiting, .distinct_domains = nd, .valid_receipts = seen, .transcript = transcript(plan, policy, producer, leaves[0..nl]) };
}
