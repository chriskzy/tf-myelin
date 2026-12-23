//! Standalone Zig 0.17 build for `ashhart/tf-myelin` (Pure-Zig Myelin + Hive package).
const std = @import("std");

pub fn build(b: *std.Build) void {
    const fixed_cpu = b.option(bool, "fixed-cpu", "Compile host code for one CPU, so a kept build cache fits other machines") orelse false;
    if (fixed_cpu and b.graph.host.result.cpu.arch == .x86_64) {
        b.graph.host = b.resolveTargetQuery(.{ .cpu_model = .{ .explicit = &std.Target.x86.cpu.x86_64_v3 } });
    }
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Named modules exported for TensorFold when built with `-Dmyelin=true`.
    const hive_engine_mod = b.addModule("hive_engine", .{ .root_source_file = b.path("src/core/hive_engine.zig") });
    _ = b.addModule("core_root", .{ .root_source_file = b.path("src/core/root.zig") });
    _ = b.addModule("day0_admit", .{ .root_source_file = b.path("src/core/day0_admit.zig") });
    _ = b.addModule("myelin_contract", .{ .root_source_file = b.path("src/core/myelin_contract.zig") });
    _ = b.addModule("cuda_root", .{ .root_source_file = b.path("src/cuda/root.zig") });
    const server_routes_mod = b.addModule("server_routes", .{ .root_source_file = b.path("src/server/routes.zig") });
    server_routes_mod.addImport("hive_engine", hive_engine_mod);
    const hive_routes_mod = b.addModule("hive_routes", .{ .root_source_file = b.path("src/server/myelin_hive_routes.zig") });
    hive_routes_mod.addImport("hive_engine", hive_engine_mod);
    _ = b.addModule("native_day0_cuda", .{ .root_source_file = b.path("src/native/day0_cuda.zig") });
    _ = b.addModule("native_day0_metal", .{ .root_source_file = b.path("src/native/day0_metal.zig") });
    _ = b.addModule("native_qwen27_myelin", .{ .root_source_file = b.path("src/native/qwen27_myelin.zig") });

    // Operational standalone `hive-cli` executable (installable + cross-compilable to Windows).
    const cli_mod = b.createModule(.{
        .root_source_file = b.path("src/core/hive_cli_main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const cli_exe = b.addExecutable(.{ .name = "hive-cli", .root_module = cli_mod });
    b.installArtifact(cli_exe);
    const cli_step = b.step("hive-cli", "Build the operational Pure-Zig Myelin Hive CLI");
    cli_step.dependOn(&b.addInstallArtifact(cli_exe, .{}).step);

    const test_step = b.step("test", "Run standalone Pure-Zig Myelin & Hive host tests");

    const standalone_tests = [_]struct { name: []const u8, path: []const u8 }{
        .{ .name = "myelin-contract", .path = "src/core/myelin_contract.zig" },
        .{ .name = "day0-admit", .path = "src/core/day0_admit_test.zig" },
        .{ .name = "hive-store", .path = "src/core/hive_store_test.zig" },
        .{ .name = "hive-canonical", .path = "src/core/hive_canonical_test.zig" },
        .{ .name = "hive-config", .path = "src/core/hive_config_test.zig" },
        .{ .name = "hive-daemon", .path = "src/core/hive_daemon_test.zig" },
        .{ .name = "hive-client", .path = "src/core/hive_client_test.zig" },
        .{ .name = "hive-engine", .path = "src/core/hive_engine_test.zig" },
        .{ .name = "hive-cli", .path = "src/core/hive_cli_test.zig" },
        .{ .name = "hive-cli-main", .path = "src/core/hive_cli_main.zig" },
        .{ .name = "hive-pckg-verify", .path = "src/core/hive_pckg_verify_test.zig" },
        .{ .name = "hive-reputation", .path = "src/core/hive_reputation_test.zig" },
        .{ .name = "hive-journal", .path = "src/core/hive_journal_test.zig" },
        .{ .name = "hive-work-protocol", .path = "src/core/hive_work_protocol_test.zig" },
        .{ .name = "hive-artifact-admission", .path = "src/core/hive_artifact_admission_test.zig" },
        .{ .name = "hive-result-receipt", .path = "src/core/hive_result_receipt_test.zig" },
        .{ .name = "hive-pull-auth", .path = "src/core/hive_pull_auth_test.zig" },
        .{ .name = "hive-work-log", .path = "src/core/hive_work_log_test.zig" },
        .{ .name = "hive-work-log-local", .path = "src/core/hive_work_log_local_test.zig" },
        .{ .name = "hive-authenticated-log", .path = "src/core/hive_authenticated_log_test.zig" },
        .{ .name = "hive-local-manifest", .path = "src/core/hive_local_manifest_test.zig" },
        .{ .name = "hive-owner-ack", .path = "src/core/hive_owner_ack_test.zig" },
        .{ .name = "hive-result-quorum", .path = "src/core/hive_result_quorum_test.zig" },
        .{ .name = "hive-performance", .path = "src/core/hive_performance_test.zig" },
        .{ .name = "hive-metrics", .path = "src/core/hive_metrics_test.zig" },
        .{ .name = "hive-allele-diff", .path = "src/core/hive_allele_diff_test.zig" },
        .{ .name = "hive-hgt", .path = "src/core/hive_hgt_test.zig" },
        .{ .name = "hive-landscape", .path = "src/core/hive_landscape_test.zig" },
        .{ .name = "hive-routes", .path = "src/server/myelin_hive_routes_test.zig" },
        .{ .name = "hive-runtime", .path = "src/server/myelin_hive_runtime_test.zig" },
        .{ .name = "install-producer", .path = "src/server/myelin_install_observation_test.zig" },
    };

    const compile_step = b.step("compile-all", "Compile hive-cli and all standalone test targets without running (for cross-compilation)");
    compile_step.dependOn(&cli_exe.step);

    for (standalone_tests) |spec| {
        const mod = b.createModule(.{
            .root_source_file = b.path(spec.path),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        mod.addImport("hive_engine", hive_engine_mod);
        const test_exe = b.addTest(.{ .name = spec.name, .root_module = mod });
        compile_step.dependOn(&test_exe.step);
        const run = b.addRunArtifact(test_exe);
        test_step.dependOn(&run.step);
    }
}
