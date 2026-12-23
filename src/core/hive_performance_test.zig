const std = @import("std");
const t = std.testing;
const w = @import("hive_work_protocol.zig");
const q = @import("hive_result_quorum.zig");
const perf = @import("hive_performance.zig");
const c = @import("hive_crypto.zig");
const policy: w.Policy = .{ .enabled = true };
const work: w.Work = .{ .env = @splat(1), .model = @splat(2), .kernel_abi = @splat(3), .oracle = @splat(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = 4096 };
fn validator(k: c.MLDSA65.KeyPair, domain: u8) q.Validator {
    return .{ .worker = .{ .id = c.keyIdFromPublicKey(k.public_key), .public_key = c.publicKeyB64(k.public_key) }, .fault_domain = @splat(domain), .env = work.env };
}
fn evidence(v: q.Validator) q.Evidence {
    return .{ .task = work.digest(), .artifact = @splat(5), .validator = v.worker.id, .observed_output = @splat(6), .oracle = work.oracle, .env = work.env, .trials = 10, .elapsed_ns = 1000, .producer_receipt = @splat(9) };
}
fn measurement(v: q.Validator, p: perf.Plan, tr: w.Digest, timings: [8]u64) perf.Evidence {
    return .{ .baseline = p.baseline.digest(), .baseline_artifact = p.baseline_artifact, .correctness_transcript = tr, .harness = p.harness, .validator = v.worker.id, .baseline_output = p.candidate.expected_output, .candidate_output = p.candidate.expected_output, .timings = timings };
}
test "paired performance uses exact correctness transcript and conservative independent mirrored measurements" {
    const k0 = try c.generateDeterministic(@splat(1));
    const k1 = try c.generateDeterministic(@splat(2));
    const k2 = try c.generateDeterministic(@splat(3));
    const k3 = try c.generateDeterministic(@splat(4));
    const vs = [_]q.Validator{ validator(k0, 1), validator(k1, 2), validator(k2, 3), validator(k3, 2) };
    var base = work;
    base.tile = 32;
    const p: perf.Plan = .{ .candidate = .{ .work = work, .artifact = @splat(5), .expected_output = @splat(6), .producer_id = vs[0].worker.id, .producer_receipt = @splat(9) }, .baseline = base, .baseline_artifact = @splat(8), .harness = @splat(10) };
    const ca = try q.encodeSigned(evidence(vs[1]), k1);
    const cb = try q.encodeSigned(evidence(vs[2]), k2);
    const cc = try q.encodeSigned(evidence(vs[3]), k3);
    const checks = &[_][]const u8{ &ca, &cb, &cc };
    const tr = (try q.evaluate(p.candidate, policy, &vs, checks)).transcript;
    const fast = [_]u64{ 15000, 11000, 11000, 15000, 11000, 15000, 15000, 11000 };
    const ma = try perf.encodeSigned(measurement(vs[1], p, tr, fast), k1);
    const mb = try perf.encodeSigned(measurement(vs[2], p, tr, fast), k2);
    const mc = try perf.encodeSigned(measurement(vs[3], p, tr, fast), k3);
    const good = try perf.evaluate(p, policy, &vs, checks, &.{ &ma, &mb });
    try t.expectEqual(perf.Verdict.qualified_for_review, good.verdict);
    try t.expectEqual(@as(u64, 1363636), good.worst_ppm);
    try t.expectEqual(good, try perf.evaluate(p, policy, &vs, checks, &.{ &mb, &ma, &ma }));
    try t.expectEqual(perf.Verdict.waiting, (try perf.evaluate(p, policy, &vs, checks, &.{ &ma, &mc })).verdict);
    var slow = fast;
    slow[4] = 20000;
    slow[7] = 20000;
    const ms = try perf.encodeSigned(measurement(vs[3], p, tr, slow), k3);
    try t.expectEqual(perf.Verdict.not_faster, (try perf.evaluate(p, policy, &vs, checks, &.{ &ma, &mb, &ms })).verdict);
    const conflict = try perf.evaluate(p, policy, &vs, checks, &.{ &ma, &mb, &mc, &ms });
    try t.expectEqual(perf.Verdict.quarantined, conflict.verdict);
    try t.expectEqual(conflict, try perf.evaluate(p, policy, &vs, checks, &.{ &ms, &mc, &ma, &mb }));
    var wrong = measurement(vs[2], p, tr, fast);
    wrong.baseline_output = @splat(99);
    const mw = try perf.encodeSigned(wrong, k2);
    try t.expectEqual(perf.Verdict.quarantined, (try perf.evaluate(p, policy, &vs, checks, &.{ &ma, &mw })).verdict);
    wrong = measurement(vs[2], p, tr, fast);
    wrong.candidate_output = @splat(99);
    const wrong_candidate = try perf.encodeSigned(wrong, k2);
    try t.expectEqual(perf.Verdict.quarantined, (try perf.evaluate(p, policy, &vs, checks, &.{ &ma, &wrong_candidate })).verdict);
    var stale = p;
    stale.harness = @splat(11);
    try t.expectError(error.WrongEvidence, perf.evaluate(stale, policy, &vs, checks, &.{ &ma, &mb }));
    stale = p;
    stale.baseline.env = @splat(88);
    try t.expectError(error.InvalidPlan, perf.evaluate(stale, policy, &vs, checks, &.{ &ma, &mb }));
    stale = p;
    stale.baseline_artifact = p.candidate.artifact;
    try t.expectError(error.InvalidPlan, perf.evaluate(stale, policy, &vs, checks, &.{ &ma, &mb }));
    var forged = mb;
    forged[205] ^= 1;
    try t.expectError(error.InvalidSignature, perf.evaluate(p, policy, &vs, checks, &.{ &ma, &forged }));
    for (0..ma.len) |i| try t.expectError(error.InvalidEvidence, perf.evaluate(p, policy, &vs, checks, &.{ma[0..i]}));
    var no_time = fast;
    no_time[0] = 0;
    const mz = try perf.encodeSigned(measurement(vs[1], p, tr, no_time), k1);
    try t.expectError(error.InvalidMeasurement, perf.evaluate(p, policy, &vs, checks, &.{ &mz, &mb }));
    const huge = [_]u64{ std.math.maxInt(u64), 10000, 10000, std.math.maxInt(u64), 10000, std.math.maxInt(u64), std.math.maxInt(u64), 10000 };
    const mh = try perf.encodeSigned(measurement(vs[1], p, tr, huge), k1);
    try t.expectEqual(@as(u64, 1363636), (try perf.evaluate(p, policy, &vs, checks, &.{ &mh, &mb })).worst_ppm);
}
