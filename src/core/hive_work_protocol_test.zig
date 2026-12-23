const std = @import("std");
const w = @import("hive_work_protocol.zig");
const t = std.testing;
const ids = struct {
    fn id(i: u8) w.Digest {
        return @splat(i);
    }
};
fn work() w.Work {
    return .{ .env = ids.id(1), .model = ids.id(2), .kernel_abi = ids.id(3), .oracle = ids.id(4), .operation = .matmul_q4k, .shape = .{ 32, 4096, 0, 0 }, .rank = 2, .tile = 64, .unroll = 4, .lanes = 8, .seed = 1, .receipt_bytes = 64 };
}
fn permit(peer: u8) w.LocalPermit {
    return .{ .consent = true, .foreground_busy = false, .thermal_ok = true, .memory_fit = true, .local_model = ids.id(2), .env = ids.id(1), .peer = ids.id(peer) };
}
test "local consent, foreground, thermal, memory, local model and environment gate" {
    var p: w.Policy = .{};
    var b: w.Book(4) = .{};
    _ = try b.add(work(), p);
    try t.expectError(error.NotAllowed, b.claim(p, permit(5), 0, 20));
    p.enabled = true;
    var permit2 = permit(5);
    permit2.foreground_busy = true;
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit2, 0, 20));
    permit2 = permit(5);
    permit2.thermal_ok = false;
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit2, 0, 20));
    permit2 = permit(5);
    permit2.memory_fit = false;
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit2, 0, 20));
    permit2 = permit(5);
    permit2.local_model = ids.id(6);
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit2, 0, 20));
    permit2 = permit(5);
    permit2.env = ids.id(6);
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit2, 0, 20));
    permit2 = permit(5);
    permit2.consent = false;
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit2, 0, 20));
    try t.expect((try b.claim(p, permit(5), 0, 20)) != null);
}
test "canonical identity, immutable bounded schema, no training/inference/private or oversized receipt" {
    const p: w.Policy = .{};
    var a = work();
    try a.validate(p);
    const before = a.digest();
    a.seed += 1;
    try t.expect(!std.mem.eql(u8, &before, &a.digest()));
    a = work();
    a.model = ids.id(9);
    try t.expect(!std.mem.eql(u8, &before, &a.digest()));
    a = work();
    a.env = ids.id(9);
    try t.expect(!std.mem.eql(u8, &before, &a.digest()));
    a = work();
    a.kind = .training;
    try t.expectError(error.UnsupportedTrack, a.validate(p));
    a.kind = .inference;
    try t.expectError(error.UnsupportedTrack, a.validate(p));
    a = work();
    a.data_class = .private;
    try t.expectError(error.UnsupportedTrack, a.validate(p));
    a = work();
    a.receipt_bytes = 4097;
    try t.expectError(error.TransferBudget, a.validate(p));
    a = work();
    a.unroll = 9;
    try t.expectError(error.InvalidShape, a.validate(p));
    a = work();
    a.shape = .{ std.math.maxInt(u32), std.math.maxInt(u32), std.math.maxInt(u32), std.math.maxInt(u32) };
    a.rank = 4;
    try t.expectError(error.WorkBudget, a.validate(p));
    a = work();
    a.shape[3] = 1;
    try t.expectError(error.InvalidShape, a.validate(p));
    a = work();
    a.oracle = @splat(0);
    try t.expectError(error.MissingIdentity, a.validate(p));
}
test "single live lease, epoch fencing, expiry, duplicate receipt but not conflicting output" {
    var p: w.Policy = .{ .enabled = true };
    _ = &p;
    var b: w.Book(2) = .{};
    const id = try b.add(work(), p);
    const same = try b.add(work(), p);
    try t.expectEqual(id, same);
    try t.expectEqual(@as(usize, 1), b.len);
    const first = (try b.claim(p, permit(5), 10, 10)).?;
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit(6), 19, 10));
    const next = (try b.claim(p, permit(6), 20, 10)).?;
    try t.expectEqual(first.epoch + 1, next.epoch);
    const result: w.Result = .{ .artifact = ids.id(7), .evidence = ids.id(8) };
    try t.expectError(error.StaleLease, b.submit(first, result, 20));
    var forged = next;
    forged.peer = ids.id(9);
    try t.expectError(error.StaleLease, b.submit(forged, result, 21));
    try t.expectEqual(w.Submission.recorded_unverified, try b.submit(next, result, 22));
    try t.expectEqual(w.Submission.duplicate, try b.submit(next, result, 100));
    try t.expectError(error.ConflictingDuplicate, b.submit(next, .{ .artifact = ids.id(9), .evidence = ids.id(8) }, 101));
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit(6), 102, 10));
    try t.expectError(error.ClockRewind, b.claim(p, permit(6), 101, 10));
}
test "expiry, queue bound and clock overflow" {
    const p: w.Policy = .{ .enabled = true };
    var b: w.Book(1) = .{};
    _ = try b.add(work(), p);
    var second = work();
    second.seed = 2;
    try t.expectError(error.QueueFull, b.add(second, p));
    const lease = (try b.claim(p, permit(5), 10, 1)).?;
    try t.expectError(error.StaleLease, b.submit(lease, .{ .artifact = ids.id(7), .evidence = ids.id(8) }, 11));
    try t.expectError(error.ClockOverflow, b.claim(p, permit(6), std.math.maxInt(u64), 1));
}

test "tightened local policy refuses queued work originally admitted at larger budget" {
    var p: w.Policy = .{ .enabled = true };
    var b: w.Book(1) = .{};
    _ = try b.add(work(), p);
    p.max_elements = 128;
    try t.expectEqual(@as(?w.Lease, null), try b.claim(p, permit(5), 0, 10));
    p.max_elements = 16 * 1024 * 1024;
    try t.expect((try b.claim(p, permit(5), 0, 10)) != null);
}

test "checkpoint compact deterministic, restores results, fences active lease and rejects stale rollback/corruption" {
    const p: w.Policy = .{ .enabled = true };
    var b: w.Book(4) = .{};
    _ = try b.add(work(), p);
    var w2 = work();
    w2.seed = 2;
    _ = try b.add(w2, p);
    const done = (try b.claim(p, permit(5), 1, 20)).?;
    const result: w.Result = .{ .artifact = ids.id(7), .evidence = ids.id(8) };
    _ = try b.submit(done, result, 2);
    const pending = (try b.claim(p, permit(6), 3, 20)).?;
    const a = t.allocator;
    const data = try w.checkpoint(4, &b, a);
    defer a.free(data);
    const again = try w.checkpoint(4, &b, a);
    defer a.free(again);
    try t.expectEqualSlices(u8, data, again);
    try t.expect(data.len < 1024);
    try t.expectError(error.CheckpointRollback, w.restore(4, data, p, 4));
    var restored = try w.restore(4, data, p, 3);
    try t.expectEqual(@as(usize, 2), restored.len);
    try t.expectEqual(w.Submission.duplicate, try restored.submit(done, result, 4));
    try t.expectError(error.StaleLease, restored.submit(pending, result, 4));
    const next = (try restored.claim(p, permit(7), 4, 20)).?;
    try t.expectEqual(pending.epoch + 1, next.epoch);
    try t.expectEqual(pending.task, next.task);
    const damaged = try a.dupe(u8, data);
    defer a.free(damaged);
    damaged[5] ^= 1;
    try t.expectError(error.CorruptCheckpoint, w.restore(4, damaged, p, 0));
    try t.expectError(error.CorruptCheckpoint, w.restore(4, data[0 .. data.len - 1], p, 0));
}

test "durable local acknowledgement, restart fences pending work, failed write leaves in-memory unchanged" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", a);
    defer a.free(root);
    const path = try std.fs.path.join(a, &.{ root, "work.checkpoint" });
    defer a.free(path);
    const d = @import("hive_work_durable.zig");
    const p: w.Policy = .{ .enabled = true };
    var local: d.Local(2) = .{ .a = a, .io = t.io, .path = path };
    _ = try local.add(work(), p);
    const first = (try local.claim(p, permit(5), 1, 10)).?;
    var resumed = try d.Local(2).open(a, t.io, path, p, 1);
    try t.expectError(error.StaleLease, resumed.submit(first, .{ .artifact = ids.id(7), .evidence = ids.id(8) }, 2));
    const next = (try resumed.claim(p, permit(6), 2, 10)).?;
    try t.expectEqual(first.epoch + 1, next.epoch);
    const result: w.Result = .{ .artifact = ids.id(7), .evidence = ids.id(8) };
    _ = try resumed.submit(next, result, 3);
    var after = try d.Local(2).open(a, t.io, path, p, 3);
    try t.expectEqual(w.Submission.duplicate, try after.submit(next, result, 4));
    // Existing directory must not be replaced as a checkpoint file.
    const before = after.state.len;
    after.path = root;
    var another = work();
    another.seed = 55;
    try t.expectError(error.UnsafePath, after.add(another, p));
    try t.expectEqual(before, after.state.len);
}

test "no-effect durable polls keep in-process monotonic clock without rewriting checkpoint" {
    const a = t.allocator;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(t.io, ".", a);
    defer a.free(root);
    const path = try std.fs.path.join(a, &.{ root, "clock.checkpoint" });
    defer a.free(path);
    const d = @import("hive_work_durable.zig");
    const p: w.Policy = .{ .enabled = true };
    var local: d.Local(1) = .{ .a = a, .io = t.io, .path = path };
    _ = try local.add(work(), p);
    const first = (try local.claim(p, permit(5), 10, 100)).?;
    try t.expectEqual(@as(?w.Lease, null), try local.claim(p, permit(6), 50, 10));
    try t.expectError(error.ClockRewind, local.submit(first, .{ .artifact = ids.id(7), .evidence = ids.id(8) }, 49));
    const result: w.Result = .{ .artifact = ids.id(7), .evidence = ids.id(8) };
    _ = try local.submit(first, result, 55);
    _ = try local.submit(first, result, 70);
    try t.expectError(error.ClockRewind, local.submit(first, result, 69));
}

test "read-only add plan matches exact canonical mutation and error precedence" {
    const p: w.Policy = .{ .enabled = true };
    var book: w.Book(2) = .{};
    const before = try w.checkpoint(2, &book, t.allocator);
    defer t.allocator.free(before);
    const first = try book.planAdd(work(), p);
    try t.expect(first.is_new);
    try t.expectEqual(work().digest(), first.key);
    const after_plan = try w.checkpoint(2, &book, t.allocator);
    defer t.allocator.free(after_plan);
    try t.expectEqualSlices(u8, before, after_plan);
    try t.expectEqual(first.key, try book.add(work(), p));
    var second = work();
    second.seed = 2;
    try t.expect((try book.planAdd(second, p)).is_new);
    _ = try book.add(second, p);
    try t.expectEqual(@as(usize, 2), book.len);
    const duplicate = try book.planAdd(work(), p);
    try t.expect(!duplicate.is_new);
    try t.expectEqual(first.key, duplicate.key);
    var third = work();
    third.seed = 3;
    try t.expectError(error.QueueFull, book.planAdd(third, p));
    var stricter = p;
    stricter.max_lanes = 1;
    try t.expectError(error.InvalidShape, book.planAdd(work(), stricter));
    try t.expectEqual(@as(usize, 2), book.len);
}

test "lease and submission preflight is read-only and preserves exact transition" {
    const policy: w.Policy = .{ .enabled = true };
    var book: w.Book(1024) = .{};
    const key = try book.add(work(), policy);
    const good = permit(5);
    const plan = (try book.planClaim(policy, good, 10, 20)).?;
    try t.expectEqual(@as(u64, 0), book.last_tick);
    try t.expectEqual(key, plan.lease.task);
    try t.expectEqual(@as(u64, 1), plan.lease.epoch);
    try t.expectEqual(@as(u64, 30), plan.lease.expires);
    try t.expectEqual(plan.lease, (try book.claim(policy, good, 10, 20)).?);
    try t.expectEqual(@as(?w.Book(1024).ClaimPlan, null), try book.planClaim(policy, good, 11, 20));
    try t.expectEqual(@as(u64, 10), book.last_tick);
    const result: w.Result = .{ .artifact = ids.id(8), .evidence = ids.id(9) };
    try t.expectEqual(w.Submission.recorded_unverified, (try book.planSubmit(plan.lease, result, 12)).submission);
    try t.expect(book.lookupRecorded(key) == null);
    try t.expectEqual(@as(u64, 10), book.last_tick);
    try t.expectEqual(w.Submission.recorded_unverified, try book.submit(plan.lease, result, 12));
    try t.expectEqual(w.Submission.duplicate, (try book.planSubmit(plan.lease, result, 40)).submission);
    try t.expectEqual(@as(u64, 12), book.last_tick);
    try t.expectError(error.ConflictingDuplicate, book.planSubmit(plan.lease, .{ .artifact = ids.id(6), .evidence = ids.id(9) }, 40));
    try t.expectError(error.ClockRewind, book.planClaim(policy, good, 11, 20));
    try t.expectError(error.ClockRewind, book.planSubmit(plan.lease, result, 11));
    try t.expectEqual(@as(u64, 12), book.last_tick);
    // The public applying methods historically advance observed tick before
    // validation. Keep that distinct from read-only preflight.
    try t.expectError(error.NotAllowed, book.claim(policy, good, 50, 0));
    try t.expectEqual(@as(u64, 50), book.last_tick);
}

test "derived digest index preserves collision handling, queue order, and checkpoint restore" {
    const p: w.Policy = .{ .enabled = true };
    var book: w.Book(4) = .{};
    // Four deliberately colliding initial buckets. Full SHA-256 identity,
    // not the bucket prefix, determines duplicates and lookup results.
    var selected: [4]w.Work = undefined;
    var keys: [4]w.Digest = undefined;
    var count: usize = 0;
    var seed: u64 = 0;
    while (count < selected.len) : (seed += 1) {
        var candidate = work();
        candidate.seed = seed;
        const key = candidate.digest();
        if (std.mem.readInt(u64, key[0..8], .little) % 8 != 7) continue;
        selected[count] = candidate;
        keys[count] = try book.add(candidate, p);
        count += 1;
    }
    try t.expect(@hasField(w.Book(4), "index_slots"));
    for (selected, keys) |item, key| {
        try t.expectEqual(item, book.lookupWork(key).?);
        try t.expectEqual(key, try book.add(item, p));
    }
    try t.expectEqual(@as(usize, 4), book.len);
    var absent = work();
    absent.seed = seed + 1;
    try t.expect(book.lookupWork(absent.digest()) == null);
    try t.expectError(error.QueueFull, book.add(absent, p));
    const lease = (try book.claim(p, permit(5), 1, 10)).?;
    try t.expectEqual(keys[0], lease.task);
    const receipt: w.Result = .{ .artifact = ids.id(7), .evidence = ids.id(8) };
    try t.expectEqual(w.Submission.recorded_unverified, try book.submit(lease, receipt, 2));
    const before = try w.checkpoint(4, &book, t.allocator);
    defer t.allocator.free(before);
    var restored = try w.restoreSegmentBase(4, before, p, 2);
    const after = try w.checkpoint(4, &restored, t.allocator);
    defer t.allocator.free(after);
    try t.expectEqualSlices(u8, before, after);
    for (selected, keys) |item, key| try t.expectEqual(item, restored.lookupWork(key).?);
    try t.expectEqual(receipt, restored.lookupRecorded(keys[0]).?.result);
    try t.expectEqual(w.Submission.duplicate, try restored.submit(lease, receipt, 2));
    try t.expectEqual(keys[1], (try restored.claim(p, permit(5), 3, 10)).?.task);
    // A maliciously rehashed checkpoint carrying duplicate work must still
    // be rejected; the derived index does not become an admission shortcut.
    const duplicate = try t.allocator.dupe(u8, before);
    defer t.allocator.free(duplicate);
    const header = 20;
    const record_size = 278;
    @memcpy(duplicate[header + record_size ..][0..w.work_wire_bytes], duplicate[header..][0..w.work_wire_bytes]);
    std.crypto.hash.sha2.Sha256.hash(duplicate[0 .. duplicate.len - 32], duplicate[duplicate.len - 32 ..][0..32], .{});
    try t.expectError(error.InvalidCheckpoint, w.restoreSegmentBase(4, duplicate, p, 2));
}

test "all 4096 bucket sequences preserve exact digest identity and ordering" {
    const p: w.Policy = .{ .enabled = true };
    var candidates: [8][5]w.Work = undefined;
    var counts: [8]usize = @splat(0);
    var remaining: usize = 40;
    var seed: u64 = 0;
    while (remaining != 0) : (seed += 1) {
        var candidate = work();
        candidate.seed = seed;
        const key = candidate.digest();
        const bucket: usize = @intCast(std.mem.readInt(u64, key[0..8], .little) % 8);
        if (counts[bucket] == 5) continue;
        candidates[bucket][counts[bucket]] = candidate;
        counts[bucket] += 1;
        remaining -= 1;
    }
    for (0..4096) |sequence| {
        var book: w.Book(4) = .{};
        var selected: [4]w.Work = undefined;
        var keys: [4]w.Digest = undefined;
        var code = sequence;
        for (0..4) |i| {
            selected[i] = candidates[code % 8][i];
            code /= 8;
            keys[i] = try book.add(selected[i], p);
            try t.expectEqual(selected[i].digest(), keys[i]);
        }
        for (0..4) |i| {
            try t.expectEqual(selected[i], book.lookupWork(keys[i]).?);
            try t.expectEqual(keys[i], try book.add(selected[i], p));
        }
        for (0..8) |bucket| {
            const absent = candidates[bucket][4];
            try t.expect(book.lookupWork(absent.digest()) == null);
            try t.expectError(error.QueueFull, book.add(absent, p));
        }
        const wire = try w.checkpoint(4, &book, t.allocator);
        defer t.allocator.free(wire);
        var restored = try w.restoreSegmentBase(4, wire, p, 0);
        const replay = try w.checkpoint(4, &restored, t.allocator);
        defer t.allocator.free(replay);
        try t.expectEqualSlices(u8, wire, replay);
        for (0..4) |i| {
            try t.expectEqual(selected[i], restored.lookupWork(keys[i]).?);
            const lease = (try restored.claim(p, permit(5), @intCast(i * 2 + 1), 20)).?;
            try t.expectEqual(keys[i], lease.task);
            const receipt: w.Result = .{ .artifact = ids.id(7), .evidence = ids.id(8) };
            try t.expectEqual(w.Submission.recorded_unverified, try restored.submit(lease, receipt, @intCast(i * 2 + 2)));
            try t.expectEqual(receipt, restored.lookupRecorded(keys[i]).?.result);
            try t.expectEqual(w.Submission.duplicate, try restored.submit(lease, receipt, @intCast(i * 2 + 2)));
        }
    }
}

test "cheap claim rejection preserves expiry, policy, order and error precedence" {
    const policy: w.Policy = .{ .enabled = true };
    var book: w.Book(4) = .{};
    var other = work();
    other.model = ids.id(8);
    _ = try book.add(other, policy);
    var expensive = work();
    expensive.receipt_bytes = 1024;
    _ = try book.add(expensive, policy);
    var cheap = work();
    cheap.seed = 9;
    const key = try book.add(cheap, policy);
    var tight = policy;
    tight.max_receipt_bytes = 128;
    const good = permit(5);
    var denied = good;
    denied.consent = false;
    try t.expectEqual(@as(?w.Book(4).ClaimPlan, null), try book.planClaim(tight, denied, 1, 10));
    try t.expectError(error.ClockOverflow, book.planClaim(tight, denied, std.math.maxInt(u64), 1));
    try t.expectError(error.NotAllowed, book.planClaim(tight, denied, 1, 0));
    try t.expectError(error.TransferBudget, book.requireReceiptFloor(tight, denied, 129));
    try book.requireReceiptFloor(tight, denied, 128);
    try t.expectError(error.TransferBudget, book.requireReceiptFloor(tight, good, 65));
    try book.requireReceiptFloor(tight, good, 64);
    const lease = (try book.claim(tight, good, 1, 10)).?;
    try t.expectEqual(key, lease.task);
    try t.expectEqual(@as(?w.Book(4).ClaimPlan, null), try book.planClaim(tight, good, 10, 10));
    try t.expectEqual(key, (try book.planClaim(tight, good, 11, 10)).?.lease.task);
    try t.expectError(error.ClockRewind, book.planClaim(tight, denied, 0, 10));
    var missing = good;
    missing.env = ids.id(99);
    try t.expectEqual(@as(?w.Book(4).ClaimPlan, null), try book.planClaim(tight, missing, 11, 10));
}


test "one producer credit authority counts old claims across env/model and exact expiry" {
    const policy: w.Policy = .{ .enabled = true };
    var book: w.Book(4) = .{};
    var old = work();
    old.env = ids.id(81);
    old.model = ids.id(82);
    old.receipt_bytes = 120;
    _ = try book.add(old, policy);
    var ordinary = work();
    ordinary.receipt_bytes = 90;
    const expected = try book.add(ordinary, policy);
    var cheaper = work();
    cheaper.seed = 2;
    cheaper.receipt_bytes = 20;
    _ = try book.add(cheaper, policy);
    var other = permit(5);
    other.env = old.env;
    other.local_model = old.model;
    const legacy = (try book.claim(policy, other, 1, 10)).?;
    const credit: w.ClaimCredit = .{ .max_live = 2, .max_receipt_bytes = 200 };
    const before = try w.checkpoint(4, &book, t.allocator);
    defer t.allocator.free(before);
    try t.expectEqual(w.CreditUse{ .live = 1, .receipt_bytes = 120 }, try book.liveClaimCredit(permit(5).peer, 10));
    try t.expectEqual(w.CreditUse{}, try book.liveClaimCredit(permit(6).peer, 10));
    // A later cheaper work must NOT be chosen by a budget adapter.
    try t.expectError(error.ClaimCreditExhausted, book.planClaimWithCredit(policy, permit(5), 10, 20, credit));
    try t.expectError(error.ClaimCreditExhausted, book.planClaimWithCredit(policy, permit(5), 10, 20, .{ .max_live = 1, .max_receipt_bytes = 500 }));
    try t.expectError(error.ClockRewind, book.planClaimWithCredit(policy, permit(5), 0, 20, credit));
    try t.expectError(error.InvalidClaimCredit, book.planClaimWithCredit(policy, permit(5), 10, 20, .{ .max_live = 0, .max_receipt_bytes = 200 }));
    try t.expectEqual(expected, (try book.planClaimWithCredit(policy, permit(6), 10, 20, credit)).?.lease.task);
    const after = try w.checkpoint(4, &book, t.allocator);
    defer t.allocator.free(after);
    try t.expectEqualSlices(u8, before, after);
    try t.expectEqual(w.CreditUse{}, try book.liveClaimCredit(permit(5).peer, legacy.expires));
    const plan = (try book.planClaimWithCredit(policy, permit(5), legacy.expires, 20, credit)).?;
    try t.expectEqual(expected, plan.lease.task);
    try t.expectEqual(plan.lease, (try book.claim(policy, permit(5), legacy.expires, 20)).?);
    try t.expectEqual(w.CreditUse{ .live = 1, .receipt_bytes = 90 }, try book.liveClaimCredit(permit(5).peer, legacy.expires));
    _ = try book.submit(plan.lease, .{ .artifact = ids.id(7), .evidence = ids.id(9) }, legacy.expires + 1);
    try t.expectEqual(w.CreditUse{}, try book.liveClaimCredit(permit(5).peer, legacy.expires + 1));
}
