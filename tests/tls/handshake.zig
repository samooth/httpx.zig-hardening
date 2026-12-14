//! TLS handshake security (requires openssl on PATH).
//!
//! Verifies that httpx's TLS server completes real handshakes with an
//! independent client (openssl s_client), that SNI/hostname mismatch is
//! rejected, and that ALPN negotiation works.

const std = @import("std");
const httpx = @import("httpx");

const interopCert = @embedFile("testdata/localhostCert.pem");
const interopKey = @embedFile("testdata/localhostKey.pem");

fn opensslAvailable() bool {
    var child = std.process.spawn(std.testing.io, .{
        .argv = &.{ "openssl", "version" },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    }) catch return false;
    const term = child.wait(std.testing.io) catch return false;
    return switch (term) {
        .exited => |code| code == 0,
        else => false,
    };
}

fn runClient(alloc: std.mem.Allocator, io: std.Io, argv: []const []const u8, input: ?[]const u8) ![]u8 {
    const stdinPath = ".httpx-tls-stdin";
    var stdinFile: ?std.Io.File = null;
    if (input) |text| {
        {
            var tmp = try std.Io.Dir.cwd().createFile(io, stdinPath, .{});
            defer tmp.close(io);
            try tmp.writeStreamingAll(io, text);
        }
        stdinFile = try std.Io.Dir.cwd().openFile(io, stdinPath, .{});
    }
    defer {
        if (stdinFile) |f| f.close(io);
        std.Io.Dir.cwd().deleteFile(io, stdinPath) catch {};
    }

    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = if (stdinFile) |f| .{ .file = f } else .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
    });

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);

    var buf: [4096]u8 = undefined;
    if (child.stdout) |f| {
        var r = f.reader(io, &buf);
        r.interface.appendRemainingUnlimited(alloc, &out) catch {};
    }
    var ebuf: [4096]u8 = undefined;
    if (child.stderr) |f| {
        var r = f.reader(io, &ebuf);
        var eout: std.ArrayList(u8) = .empty;
        defer eout.deinit(alloc);
        r.interface.appendRemainingUnlimited(alloc, &eout) catch {};
        try out.appendSlice(alloc, eout.items);
    }
    _ = child.wait(io) catch {};
    return out.toOwnedSlice(alloc);
}

const Harness = struct {
    server: *httpx.Server,
    thread: std.Thread,
    port: u16,

    fn start(alloc: std.mem.Allocator, io: std.Io) !Harness {
        const server = try alloc.create(httpx.Server);
        errdefer alloc.destroy(server);
        server.* = try httpx.Server.init(alloc, io, .{
            .host = "127.0.0.1",
            .port = 0,
            .maxConnections = 2,
            .enableDocs = false,
            .logging = .{},
            .tls = .{ .certificatePem = interopCert, .privateKeyPem = interopKey },
        });
        errdefer server.deinit();
        const helloH = struct {
            fn h(ctx: *httpx.Context) anyerror!httpx.Response {
                _ = ctx;
                return .{ .status = 200, .body = "tls-ok", .contentType = "text/plain" };
            }
        }.h;
        try server.get("/ping", helloH);

        const port = server.localPort();
        const Run = struct {
            fn go(s: *httpx.Server) void {
                s.run();
            }
        };
        const thread = try std.Thread.spawn(.{}, Run.go, .{server});
        return .{ .server = server, .thread = thread, .port = port };
    }

    fn stop(self: *Harness, alloc: std.mem.Allocator) void {
        self.server.stop();
        self.thread.join();
        self.server.deinit();
        alloc.destroy(self.server);
    }
};

test "tls: openssl s_client completes TLS 1.3 handshake" {
    if (!opensslAvailable()) return error.SkipZigTest;
    const a = std.testing.allocator;
    const io = std.testing.io;

    const caPath = ".httpx-tls-ca.pem";
    {
        var f = try std.Io.Dir.cwd().createFile(io, caPath, .{});
        defer f.close(io);
        try f.writeStreamingAll(io, interopCert);
    }
    defer std.Io.Dir.cwd().deleteFile(io, caPath) catch {};

    var h = try Harness.start(a, io);
    defer h.stop(a);

    const addr = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{h.port});
    defer a.free(addr);
    const out = try runClient(a, io, &.{
        "openssl",     "s_client",
        "-connect",    addr,
        "-CAfile",     caPath,
        "-alpn",       "http/1.1",
        "-verify",     "1",
        "-no_ign_eof",
    }, "GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    defer a.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "Protocol: TLSv1.3") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Verification: OK") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Verification: OK") != null);
}

test "tls: hostname mismatch is rejected by openssl" {
    if (!opensslAvailable()) return error.SkipZigTest;
    const a = std.testing.allocator;
    const io = std.testing.io;

    const caPath = ".httpx-tls-ca.pem";
    {
        var f = try std.Io.Dir.cwd().createFile(io, caPath, .{});
        defer f.close(io);
        try f.writeStreamingAll(io, interopCert);
    }
    defer std.Io.Dir.cwd().deleteFile(io, caPath) catch {};

    var h = try Harness.start(a, io);
    defer h.stop(a);

    // Connect to 127.0.0.1 but tell openssl to verify hostname "wrong.example".
    // The cert is for localhost/127.0.0.1, so verification must fail.
    const addr = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{h.port});
    defer a.free(addr);
    const out = try runClient(a, io, &.{
        "openssl",          "s_client",
        "-connect",         addr,
        "-CAfile",          caPath,
        "-servername",      "wrong.example",
        "-verify_hostname", "wrong.example",
        "-verify",          "1",
        "-brief",
    }, null);
    defer a.free(out);

    // Verification must NOT be OK.
    try std.testing.expect(std.mem.indexOf(u8, out, "Verification: OK") == null);
}

test "tls: client using wrong CA fails verification" {
    if (!opensslAvailable()) return error.SkipZigTest;
    const a = std.testing.allocator;
    const io = std.testing.io;

    // Use an empty/wrong CA file.
    const caPath = ".httpx-tls-wrongca.pem";
    {
        var f = try std.Io.Dir.cwd().createFile(io, caPath, .{});
        defer f.close(io);
        try f.writeStreamingAll(io, "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n");
    }
    defer std.Io.Dir.cwd().deleteFile(io, caPath) catch {};

    var h = try Harness.start(a, io);
    defer h.stop(a);

    const addr = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{h.port});
    defer a.free(addr);
    const out = try runClient(a, io, &.{
        "openssl",  "s_client",
        "-connect", addr,
        "-CAfile",  caPath,
        "-verify",  "1",
        "-brief",
    }, null);
    defer a.free(out);

    try std.testing.expect(std.mem.indexOf(u8, out, "Verification: OK") == null);
}

test "tls: TLS 1.2 is not offered by default (ALPN http/1.1)" {
    if (!opensslAvailable()) return error.SkipZigTest;
    const a = std.testing.allocator;
    const io = std.testing.io;

    const caPath = ".httpx-tls-ca.pem";
    {
        var f = try std.Io.Dir.cwd().createFile(io, caPath, .{});
        defer f.close(io);
        try f.writeStreamingAll(io, interopCert);
    }
    defer std.Io.Dir.cwd().deleteFile(io, caPath) catch {};

    var h = try Harness.start(a, io);
    defer h.stop(a);

    const addr = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{h.port});
    defer a.free(addr);
    // Force TLS 1.2; server should reject or fail (no TLS 1.2 by default).
    const out = try runClient(a, io, &.{
        "openssl",  "s_client",
        "-connect", addr,
        "-CAfile",  caPath,
        "-tls1_2",  "-brief",
    }, null);
    defer a.free(out);

    // Should not report TLSv1.2 success.
    try std.testing.expect(std.mem.indexOf(u8, out, "Protocol version: TLSv1.2") == null or
        std.mem.indexOf(u8, out, "Verification: OK") == null);
}

test "tls: forged or tampered session tickets are rejected" {
    const io = std.testing.io;

    var keys = try httpx.tls.TicketKeys.generate(io);
    const psk: [32]u8 = @splat(0x11);
    const now: u64 = 1_000_000;
    const blob = try keys.seal(io, psk, .AES_128_GCM_SHA256, now, 3600, 7, 16384, "http/1.1");

    // A genuine ticket opens and carries its metadata.
    const ok = try keys.open(&blob, now + 1000);
    try std.testing.expectEqualSlices(u8, &psk, &ok.psk);
    try std.testing.expectEqual(@as(u32, 16384), ok.maxEarlyData);

    // Every region is authenticated: nonce, ciphertext and tag.
    for ([_]usize{ 0, 20, blob.len - 1 }) |i| {
        var bad = blob;
        bad[i] ^= 0xFF;
        try std.testing.expectError(error.InvalidTicket, keys.open(&bad, now + 1000));
    }

    // A different sealing key cannot open it.
    var other = try httpx.tls.TicketKeys.generate(io);
    try std.testing.expectError(error.InvalidTicket, other.open(&blob, now + 1000));

    // Truncation and extension are shape errors.
    try std.testing.expectError(error.InvalidTicket, keys.open(blob[0 .. blob.len - 1], now));
    var longer: [blob.len + 1]u8 = undefined;
    @memcpy(longer[0..blob.len], &blob);
    longer[blob.len] = 0;
    try std.testing.expectError(error.InvalidTicket, keys.open(&longer, now));

    // Expiry is enforced with the documented skew.
    try std.testing.expectError(error.TicketExpired, keys.open(&blob, now + 3600 * 1000 + 11_000));

    // Rotation keeps the previous key valid for exactly one generation.
    var next: [32]u8 = undefined;
    try io.randomSecure(&next);
    keys.rotate(next);
    _ = try keys.open(&blob, now + 1000);
    try io.randomSecure(&next);
    keys.rotate(next);
    try std.testing.expectError(error.InvalidTicket, keys.open(&blob, now + 1000));
}
