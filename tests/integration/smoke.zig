//! End-to-end smoke test: client fetches from a local httpx server.

const std = @import("std");
const httpx = @import("httpx");

test "smoke: client fetches from local server" {
    const a = std.testing.allocator;
    var ctx = httpx.tcp.IoContext.init(a) catch return;
    defer ctx.deinit();

    var srv = httpx.Server.init(a, ctx.io, .{ .port = 0, .enableDocs = false, .maxConnections = 1 }) catch return;
    defer srv.deinit();
    const h = struct {
        fn handle(c: *httpx.Context) anyerror!httpx.Response {
            _ = c;
            return .{ .status = 200, .body = "smoke-ok", .contentType = "text/plain" };
        }
    }.handle;
    try srv.router.get("/smoke", h, .{});

    const Runner = struct {
        fn run(s: *httpx.Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch return;
    defer t.join();

    var client = httpx.Client.init(a, ctx.io, .{});
    defer client.deinit();
    const url = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/smoke", .{srv.localPort()});
    defer a.free(url);
    var resp = try client.fetch(url, .{});
    defer resp.deinit();
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("smoke-ok", resp.bytes());
}
