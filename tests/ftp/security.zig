//! FTP server security: authentication gating and command robustness.

const std = @import("std");
const httpx = @import("httpx");
const ftp = httpx.ftp;

test "ftp: unauthenticated commands are rejected" {
    const a = std.testing.allocator;
    var ctx = httpx.tcp.IoContext.init(a) catch return;
    defer ctx.deinit();

    const cbs = ftp.Callbacks{};
    var srv = ftp.Server.init(a, ctx.io, .{ .port = 0, .callbacks = cbs }) catch return;
    defer srv.deinit();

    const Runner = struct {
        fn run(s: *ftp.Server) void {
            s.run(1) catch {};
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch return;
    defer t.join();

    var client = httpx.tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch return;
    defer client.close();

    var buf: [512]u8 = undefined;
    // Read greeting.
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, buf[0..total], "\r\n") != null) break;
    }
    // Send RETR before login.
    client.writeAll("RETR /etc/passwd\r\n") catch {};
    // Read response.
    var total2: usize = 0;
    while (total2 < buf.len) {
        const n = client.read(buf[total2..]) catch break;
        if (n == 0) break;
        total2 += n;
        if (std.mem.indexOf(u8, buf[total2 - n .. total2], "\r\n") != null) break;
    }
    // Must be 530 Not logged in.
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total2], "530") != null);
}

test "ftp: login with default credentials succeeds" {
    const a = std.testing.allocator;
    var ctx = httpx.tcp.IoContext.init(a) catch return;
    defer ctx.deinit();

    const cbs = ftp.Callbacks{};
    var srv = ftp.Server.init(a, ctx.io, .{ .port = 0, .user = "anonymous", .password = "anonymous@", .callbacks = cbs }) catch return;
    defer srv.deinit();

    const Runner = struct {
        fn run(s: *ftp.Server) void {
            s.run(1) catch {};
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch return;
    defer t.join();

    var client = httpx.tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch return;
    defer client.close();

    var buf: [512]u8 = undefined;
    // Read greeting.
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, buf[0..total], "\r\n") != null) break;
    }
    client.writeAll("USER anonymous\r\n") catch {};
    // Read response.
    total = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, buf[total - n .. total], "\r\n") != null) break;
    }
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "331") != null);

    client.writeAll("PASS anonymous@\r\n") catch {};
    total = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, buf[total - n .. total], "\r\n") != null) break;
    }
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "230") != null);
}

test "ftp: wrong password rejected" {
    const a = std.testing.allocator;
    var ctx = httpx.tcp.IoContext.init(a) catch return;
    defer ctx.deinit();

    const cbs = ftp.Callbacks{};
    var srv = ftp.Server.init(a, ctx.io, .{ .port = 0, .user = "admin", .password = "secret", .callbacks = cbs }) catch return;
    defer srv.deinit();

    const Runner = struct {
        fn run(s: *ftp.Server) void {
            s.run(1) catch {};
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch return;
    defer t.join();

    var client = httpx.tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch return;
    defer client.close();

    var buf: [512]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, buf[0..total], "\r\n") != null) break;
    }
    client.writeAll("USER admin\r\n") catch {};
    total = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, buf[total - n .. total], "\r\n") != null) break;
    }
    client.writeAll("PASS wrong\r\n") catch {};
    total = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, buf[total - n .. total], "\r\n") != null) break;
    }
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "530") != null);
}

test "ftp: oversized command does not crash" {
    const a = std.testing.allocator;
    var ctx = httpx.tcp.IoContext.init(a) catch return;
    defer ctx.deinit();

    const cbs = ftp.Callbacks{};
    var srv = ftp.Server.init(a, ctx.io, .{ .port = 0, .callbacks = cbs }) catch return;
    defer srv.deinit();

    const Runner = struct {
        fn run(s: *ftp.Server) void {
            s.run(1) catch {};
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch return;
    defer t.join();

    var client = httpx.tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch return;
    defer client.close();

    var buf: [512]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, buf[0..total], "\r\n") != null) break;
    }
    // Send a very long command.
    var long: [4096]u8 = undefined;
    @memset(&long, 'A');
    client.writeAll("USER ") catch {};
    client.writeAll(&long) catch {};
    client.writeAll("\r\n") catch {};
    // Server should handle without crash; read whatever comes.
    total = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, buf[total - n .. total], "\r\n") != null) break;
    }
    // Either 530 (too long user) or 331; must not crash. Just ensure we got a response.
    try std.testing.expect(total > 0);
}
