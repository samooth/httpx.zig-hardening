const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const httpx_dep = b.dependency("httpx", .{
        .target = target,
        .optimize = optimize,
    });
    const httpx_mod = httpx_dep.module("httpx");

    const suites = [_]struct { name: []const u8, path: []const u8 }{
        .{ .name = "integration", .path = "tests/integration/smoke.zig" },
        .{ .name = "tls-handshake", .path = "tests/tls/handshake.zig" },
        .{ .name = "http2-connection", .path = "tests/http2/connection.zig" },
        .{ .name = "http3-connection", .path = "tests/http3/connection.zig" },
        .{ .name = "load", .path = "tests/load/resources.zig" },
        .{ .name = "client", .path = "tests/client/security.zig" },
        .{ .name = "websocket", .path = "tests/websocket/handshake.zig" },
        .{ .name = "compression", .path = "tests/compression/zipbomb.zig" },
        .{ .name = "ftp", .path = "tests/ftp/security.zig" },
        .{ .name = "templates", .path = "tests/templates/xss.zig" },
    };

    const test_step = b.step("test", "Run all hardening suites");

    inline for (suites) |s| {
        const t = b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path(s.path),
                .target = target,
                .optimize = optimize,
            }),
        });
        t.root_module.addImport("httpx", httpx_mod);
        const run = b.addRunArtifact(t);
        const step = b.step("test-" ++ s.name, "Run " ++ s.name ++ " suite");
        step.dependOn(&run.step);
        test_step.dependOn(&run.step);
    }
}
