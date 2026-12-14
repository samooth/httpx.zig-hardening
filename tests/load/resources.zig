const std = @import("std");
const httpx = @import("httpx");
const Pool = httpx.WorkerPool;
const Queue = httpx.Queue;

const tcp = httpx.tcp;

test "worker pool: all submitted tasks complete" {
    const a = std.testing.allocator;
    var pool = try Pool.init(a, .{ .workers = 4, .queueCapacity = 64, .autoStart = true });
    defer pool.deinit();

    const Ctx = struct {
        counter: *std.atomic.Value(usize),
        fn run(ctx: ?*anyopaque, cancel: *std.atomic.Value(bool)) void {
            _ = cancel;
            const c: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = c.counter.fetchAdd(1, .monotonic);
        }
    };
    var counter = std.atomic.Value(usize).init(0);
    var ctxs: [100]Ctx = undefined;
    for (&ctxs) |*c| c.* = .{ .counter = &counter };

    for (&ctxs) |*c| {
        try pool.submit(Ctx.run, c, null);
    }
    pool.shutdownDrain();
    pool.join();
    try std.testing.expectEqual(@as(usize, 100), counter.load(.monotonic));
}

test "worker pool: trySubmit returns QueueFull when saturated" {
    const a = std.testing.allocator;
    var cancelFlag = std.atomic.Value(bool).init(false);
    var pool = try Pool.init(a, .{ .workers = 1, .queueCapacity = 2, .autoStart = false });
    defer pool.deinit();
    try pool.start();

    const blocker = struct {
        started: *std.atomic.Value(bool),
        fn run(ctx: ?*anyopaque, cancel: *std.atomic.Value(bool)) void {
            const b: *@This() = @ptrCast(@alignCast(ctx.?));
            b.started.store(true, .release);
            while (!cancel.load(.acquire)) {}
        }
    };

    var started = std.atomic.Value(bool).init(false);
    var bctx = blocker{ .started = &started };
    try pool.submit(blocker.run, &bctx, &cancelFlag);

    var spins: usize = 0;
    while (!started.load(.acquire) and spins < 10_000_000) : (spins += 1) {}

    _ = pool.trySubmit(blocker.run, &bctx, &cancelFlag) catch {};
    _ = pool.trySubmit(blocker.run, &bctx, &cancelFlag) catch {};

    const r = pool.trySubmit(blocker.run, &bctx, &cancelFlag);
    try std.testing.expectError(httpx.workerPool.SubmitError.QueueFull, r);

    cancelFlag.store(true, .release);
    pool.shutdownDrain();
    pool.join();
}

test "server: handles connection flood without crash" {
    const a = std.testing.allocator;
    var ctx = httpx.tcp.IoContext.init(a) catch return;
    defer ctx.deinit();

    var srv = httpx.Server.init(a, ctx.io, .{ .port = 0, .enableDocs = false, .maxConnections = 50 }) catch return;
    defer srv.deinit();
    const helloH = struct {
        fn h(c: *httpx.Context) anyerror!httpx.Response {
            _ = c;
            return .{ .status = 200, .body = "ok" };
        }
    }.h;
    try srv.router.get("/", helloH, .{});

    const Runner = struct {
        fn run(s: *httpx.Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch return;
    defer t.join();

    var i: usize = 0;
    while (i < 50) : (i += 1) {
        var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch continue;
        client.writeAll("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n") catch {};
        var buf: [256]u8 = undefined;
        _ = client.read(&buf) catch {};
        client.close();
    }
}

test "server: partial (slowloris) requests do not crash" {
    const a = std.testing.allocator;
    var ctx = httpx.tcp.IoContext.init(a) catch return;
    defer ctx.deinit();

    var srv = httpx.Server.init(a, ctx.io, .{ .port = 0, .enableDocs = false, .maxConnections = 5 }) catch return;
    defer srv.deinit();
    const helloH = struct {
        fn h(c: *httpx.Context) anyerror!httpx.Response {
            _ = c;
            return .{ .status = 200, .body = "ok" };
        }
    }.h;
    try srv.router.get("/", helloH, .{});

    const Runner = struct {
        fn run(s: *httpx.Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch return;
    defer t.join();

    var i: usize = 0;
    while (i < 5) : (i += 1) {
        var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch continue;
        client.writeAll("GET / HTTP/1.1\r\nHost: x") catch {};
        client.close();
    }
    // busy wait ~50ms
    var spins: usize = 0;
    while (spins < 5_000_000) : (spins += 1) {}
}

test "rate limiter: flood with tiny maxEntries evicts, no OOM" {
    const a = std.testing.allocator;
    const rlmod = httpx.middleware;
    var rl = rlmod.RateLimiter.init(a, .{ .policy = .{ .limit = 10, .windowMs = 1000 }, .maxEntries = 8 });
    defer rl.deinit();

    var i: usize = 0;
    while (i < 10_000) : (i += 1) {
        var keyBuf: [32]u8 = undefined;
        const key = std.fmt.bufPrint(&keyBuf, "flood:{d}", .{i}) catch continue;
        _ = rl.check(key, @intCast(i % 1000)) catch {};
    }
    try std.testing.expect(rl.entryCount() <= 8);
}

test "server: oversized body rejected, not buffered" {
    const a = std.testing.allocator;
    var ctx = httpx.tcp.IoContext.init(a) catch return;
    defer ctx.deinit();

    var srv = httpx.Server.init(a, ctx.io, .{ .port = 0, .enableDocs = false, .maxConnections = 1, .maxBody = 64 }) catch return;
    defer srv.deinit();
    const echoH = struct {
        fn h(c: *httpx.Context) anyerror!httpx.Response {
            _ = c;
            return .{ .status = 200, .body = "ok" };
        }
    }.h;
    try srv.router.post("/echo", echoH, .{});

    const Runner = struct {
        fn run(s: *httpx.Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch return;
    defer t.join();

    var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch return;
    defer client.close();

    const body = @as([128]u8, @splat('A'));
    var reqBuf: [256]u8 = undefined;
    const raw = try std.fmt.bufPrint(&reqBuf, "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
    try client.writeAll(raw);

    var buf: [512]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
    }
    try std.testing.expect(total == 0 or std.mem.indexOf(u8, buf[0..total], "413") != null);
}

test "queue: bounded backpressure" {
    const a = std.testing.allocator;
    var q = try Queue(u32).init(a, 4);
    defer q.deinit();

    var i: u32 = 0;
    while (i < 4) : (i += 1) {
        try q.push(i);
    }
    try std.testing.expectError(error.Full, q.tryPush(99));
}

test "server: keep-alive soak serves every request without growing" {
    const a = std.testing.allocator;
    var ctx = httpx.tcp.IoContext.init(a) catch return;
    defer ctx.deinit();

    // Long-lived connection with a per-request arena reset. Running many
    // requests through it is what makes a leak (or an arena that is never
    // reset) visible: std.testing.allocator reports at test end.
    var srv = try httpx.Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .enableDocs = false,
        .maxConnections = 1,
        .keepAlive = true,
        .maxRequestsPerConn = 300,
    });
    defer srv.deinit();
    const H = struct {
        fn h(c: *httpx.Context) anyerror!httpx.Response {
            _ = c;
            return .{ .status = 200, .body = "ok", .contentType = "text/plain" };
        }
    }.h;
    try srv.router.get("/", H, .{});

    const Runner = struct {
        fn run(s: *httpx.Server) void {
            s.run();
        }
    };
    const t = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer {
        srv.requestShutdown();
        t.join();
    }

    var client = try httpx.tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    defer client.close();

    const req = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    const total_requests: usize = 200;
    var acc = std.ArrayList(u8).empty;
    defer acc.deinit(a);
    var seen: usize = 0;
    var buf: [4096]u8 = undefined;

    var i: usize = 0;
    while (i < total_requests) : (i += 1) {
        try client.writeAll(req);
        while (seen < i + 1) {
            const n = try client.read(&buf);
            if (n == 0) return error.UnexpectedEof;
            try acc.appendSlice(a, buf[0..n]);
            seen = std.mem.count(u8, acc.items, "HTTP/1.1 200");
        }
    }
    try std.testing.expectEqual(total_requests, seen);

    // Free the accumulated stream before the server join so the leak check
    // speaks about the server, not the test's own buffer.
    acc.clearAndFree(a);
}
