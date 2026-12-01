//! Auth and rate-limiting security boundaries.
//!
//! Covers Basic/Bearer extraction edge cases that could lead to auth bypass,
//! scheme confusion, and rate-limiter isolation under spoofed keys.

const std = @import("std");
const httpx = @import("httpx");
const basic = httpx.auth.basic;
const bearer = httpx.auth.bearer;
const rlmod = httpx.middleware;

test "basic auth: scheme is case-insensitive but requires separator" {
    var decoded: [128]u8 = undefined;
    // lowercase scheme accepted
    const c = try basic.parse("basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==", &decoded);
    try std.testing.expectEqualStrings("Aladdin", c.username);
    // missing space -> NotBasic
    try std.testing.expectError(basic.ParseError.NotBasic, basic.parse("BasicQWxhZGRpbjpvcGVuIHNlc2FtZQ==", &decoded));
    // wrong scheme
    try std.testing.expectError(basic.ParseError.NotBasic, basic.parse("Bearer abc", &decoded));
}

test "basic auth: only the first colon splits user/pass" {
    var decoded: [128]u8 = undefined;
    // password contains colons
    const hv = "Basic " ++ "dXNlcjpwYXNzOndpdGg6Y29sb25z"; // user:pass:with:colons
    const c = try basic.parse(hv, &decoded);
    try std.testing.expectEqualStrings("user", c.username);
    try std.testing.expectEqualStrings("pass:with:colons", c.password);
}

test "basic auth: oversized decoded payload is rejected (no overflow)" {
    var decoded: [8]u8 = undefined;
    // valid base64 of a long string
    const long = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 32 A's -> decoded 24 bytes > 8
    var buf: [64]u8 = undefined;
    const enc = std.base64.standard.Encoder;
    const b64 = enc.encode(&buf, long);
    var header: [128]u8 = undefined;
    const hv = try std.fmt.bufPrint(&header, "Basic {s}", .{b64});
    try std.testing.expectError(basic.ParseError.InvalidBase64, basic.parse(hv, &decoded));
}

test "basic auth: bad base64 and missing colon" {
    var decoded: [128]u8 = undefined;
    try std.testing.expectError(basic.ParseError.InvalidBase64, basic.parse("Basic !!!", &decoded));
    // base64 of "nocolon"
    try std.testing.expectError(basic.ParseError.NoColon, basic.parse("Basic bm9jb2xvbg==", &decoded));
}

test "basic auth: verify rejects wrong length without panic" {
    const creds = basic.Credentials{ .username = "u", .password = "p" };
    try std.testing.expect(!basic.verify(creds, "u", "pp"));
    try std.testing.expect(!basic.verify(creds, "uu", "p"));
    try std.testing.expect(!basic.verify(.{ .username = "", .password = "" }, "u", "p"));
    // ctEql length mismatch
    try std.testing.expect(!basic.ctEql("abc", "abcd"));
    try std.testing.expect(basic.ctEql("abc", "abc"));
}

test "basic auth: encode/parse roundtrip with special chars" {
    var buf: [256]u8 = undefined;
    const hv = basic.encodeHeaderValue(&buf, "user", "p@ss:w0rd!");
    var decoded: [128]u8 = undefined;
    const c = try basic.parse(hv, &decoded);
        try std.testing.expectEqualStrings("user", c.username);
    try std.testing.expectEqualStrings("p@ss:w0rd!", c.password);
}

test "bearer: scheme confusion is rejected" {
    // "BearerX" must not be accepted as Bearer
    try std.testing.expect(bearer.parseBearer("BearerX token") == null);
    // "Bearer" without space+token
    try std.testing.expect(bearer.parseBearer("Bearer") == null);
    try std.testing.expect(bearer.parseBearer("Bearer ") == null);
    // wrong scheme
    try std.testing.expect(bearer.parseBearer("Basic abc") == null);
    // empty
    try std.testing.expect(bearer.parseBearer("") == null);
}

test "bearer: token is trimmed but preserved" {
    try std.testing.expectEqualStrings("tok", bearer.parseBearer("Bearer tok").?);
    try std.testing.expectEqualStrings("tok", bearer.parseBearer("BEARER   tok ").?);
    // token with no spaces survives
    try std.testing.expectEqualStrings("a.b-c_d", bearer.parseBearer("Bearer a.b-c_d").?);
}

test "bearer: api key requires separator" {
    try std.testing.expect(bearer.parseApiKey("X-Key k1", "X-Key") != null);
    try std.testing.expect(bearer.parseApiKey("X-Keyk1", "X-Key") == null); // no space
    try std.testing.expect(bearer.parseApiKey("Other k1", "X-Key") == null);
    try std.testing.expect(bearer.parseApiKey("X-Key ", "X-Key") == null); // empty after trim
    // scheme with empty string never matches
    try std.testing.expect(bearer.parseApiKey("X-Key k1", "") == null);
}

test "bearer: verifyToken rejects mismatched lengths" {
    try std.testing.expect(bearer.verifyToken("abc", "abc"));
    try std.testing.expect(!bearer.verifyToken("abc", "abd"));
    try std.testing.expect(!bearer.verifyToken("abc", "abcd"));
    try std.testing.expect(!bearer.verifyToken("", "abc"));
}

test "bearer: authorizeBearer integrates with context" {
    const routerMod = httpx.web.router;
    const Context = routerMod.Context;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var ctx = Context{ .allocator = arena.allocator(), .path = "/", .method = .GET };
    // no header -> false
    try std.testing.expect(!bearer.authorizeBearer(&ctx, "Authorization", "secret"));
    // wrong scheme
    ctx.headers = &.{.{ .name = "Authorization", .value = "Basic abc" }};
    try std.testing.expect(!bearer.authorizeBearer(&ctx, "Authorization", "secret"));
    // correct
    ctx.headers = &.{.{ .name = "Authorization", .value = "Bearer secret" }};
    try std.testing.expect(bearer.authorizeBearer(&ctx, "Authorization", "secret"));
    // wrong token
    ctx.headers = &.{.{ .name = "Authorization", .value = "Bearer wrong" }};
    try std.testing.expect(!bearer.authorizeBearer(&ctx, "Authorization", "secret"));
}

test "rate limiter: spoofed XFF-style keys are isolated (no global collapse)" {
    const a = std.testing.allocator;
    const rlmod2 = httpx.middleware;
    var rl = rlmod2.RateLimiter.init(a, .{ .policy = .{ .limit = 1, .windowMs = 1000 } });
    defer rl.deinit();
    // Two different "IP" keys must not share quota.
    _ = try rl.check("ip:10.0.0.1", 0);
    try std.testing.expectEqual(@as(?u32, null), try rl.check("ip:10.0.0.1", 1));
    try std.testing.expectEqual(@as(?u32, 0), try rl.check("ip:10.0.0.2", 1)); // independent
}

test "rate limiter: maxEntries eviction never panics under flood" {
    const a = std.testing.allocator;
    const rlmod2 = httpx.middleware;
    var rl = rlmod2.RateLimiter.init(a, .{ .policy = .{ .limit = 10, .windowMs = 1000 }, .maxEntries = 4 });
    defer rl.deinit();
    var i: usize = 0;
    while (i < 100) : (i += 1) {
        var keyBuf: [32]u8 = undefined;
        const key = try std.fmt.bufPrint(&keyBuf, "flood:{d}", .{i});
        _ = rl.check(key, @intCast(i)) catch {};
    }
    try std.testing.expect(rl.entryCount() <= 4);
}

test "rate limiter: clear resets all entries" {
    const a = std.testing.allocator;
    const rlmod2 = httpx.middleware;
    var rl = rlmod2.RateLimiter.init(a, .{ .policy = .{ .limit = 2, .windowMs = 1000 } });
    defer rl.deinit();
    _ = try rl.check("k", 0);
    _ = try rl.check("k", 1);
    try std.testing.expectEqual(@as(?u32, null), try rl.check("k", 2));
    rl.clear();
    try std.testing.expect((try rl.check("k", 3)) != null);
}

// ---------------------------------------------------------------------------
// Client cookie jar security (RFC 6265 scoping)
// ---------------------------------------------------------------------------

test "cookie jar: secure cookies never emitted over plain HTTP" {
    const jar_mod = httpx.cookies;
    var jar = jar_mod.Jar.init(std.testing.allocator);
    defer jar.deinit();
    jar.setFromHeader("s=secret; Path=/; Secure", "example.com");
    var buf: [256]u8 = undefined;
    try std.testing.expect(jar.cookieHeader("example.com", "/", false, &buf) == null);
    const h = jar.cookieHeader("example.com", "/", true, &buf);
    try std.testing.expect(h != null);
    try std.testing.expectEqualStrings("s=secret", h.?);
}

test "cookie jar: domain scoping prevents cross-domain leak" {
    const jar_mod = httpx.cookies;
    var jar = jar_mod.Jar.init(std.testing.allocator);
    defer jar.deinit();
    jar.setFromHeader("a=1; Domain=example.com; Path=/", "example.com");
    var buf: [256]u8 = undefined;
    // Same domain OK.
    try std.testing.expect(jar.cookieHeader("example.com", "/", false, &buf) != null);
    // Subdomain OK (domain match).
    try std.testing.expect(jar.cookieHeader("sub.example.com", "/", false, &buf) != null);
    // Unrelated domain must NOT receive the cookie.
    try std.testing.expect(jar.cookieHeader("evil.com", "/", false, &buf) == null);
    try std.testing.expect(jar.cookieHeader("notexample.com", "/", false, &buf) == null);
    // Suffix spoof: example.com.evil.com must not match.
    try std.testing.expect(jar.cookieHeader("example.com.evil.com", "/", false, &buf) == null);
}

test "cookie jar: path scoping prevents cross-path leak" {
    const jar_mod = httpx.cookies;
    var jar = jar_mod.Jar.init(std.testing.allocator);
    defer jar.deinit();
    jar.setFromHeader("a=1; Path=/admin; Secure", "example.com");
    var buf: [256]u8 = undefined;
    // Exact and sub-path OK (over TLS).
    try std.testing.expect(jar.cookieHeader("example.com", "/admin", true, &buf) != null);
    try std.testing.expect(jar.cookieHeader("example.com", "/admin/users", true, &buf) != null);
    // Different path must not receive.
    try std.testing.expect(jar.cookieHeader("example.com", "/public", true, &buf) == null);
    try std.testing.expect(jar.cookieHeader("example.com", "/", true, &buf) == null);
}

test "cookie jar: HttpOnly is stored but jar still emits (transport enforces)" {
    const jar_mod = httpx.cookies;
    var jar = jar_mod.Jar.init(std.testing.allocator);
    defer jar.deinit();
    jar.setFromHeader("sess=xyz; Path=/; HttpOnly", "example.com");
    var buf: [256]u8 = undefined;
    const h = jar.cookieHeader("example.com", "/", false, &buf);
    try std.testing.expect(h != null);
    try std.testing.expectEqualStrings("sess=xyz", h.?);
}

test "cookie jar: bounded by maxCookies" {
    const jar_mod = httpx.cookies;
    var jar = jar_mod.Jar.init(std.testing.allocator);
    defer jar.deinit();
    jar.maxCookies = 4;
    var i: usize = 0;
    while (i < 10) : (i += 1) {
        var hdr: [64]u8 = undefined;
        const s = try std.fmt.bufPrint(&hdr, "c{d}=v{d}; Path=/", .{ i, i });
        jar.setFromHeader(s, "example.com");
    }
    try std.testing.expect(jar.cookies.items.len <= 4);
}

test "cookie jar: expiry purges" {
    const jar_mod = httpx.cookies;
    var jar = jar_mod.Jar.init(std.testing.allocator);
    defer jar.deinit();
    jar.setFromHeader("t=1; Max-Age=0", "example.com");
    jar.purgeExpired();
    var buf: [256]u8 = undefined;
    try std.testing.expect(jar.cookieHeader("example.com", "/", false, &buf) == null);
}

// ---------------------------------------------------------------------------
// URI parsing security
// ---------------------------------------------------------------------------

test "uri: hasPathTraversal detects encoded and raw traversal" {
    const uri = httpx.uri;
    try std.testing.expect(uri.hasPathTraversal("/../etc/passwd"));
    try std.testing.expect(uri.hasPathTraversal("/a/../../etc/passwd"));
    try std.testing.expect(uri.hasPathTraversal("/foo\\..\\bar"));
    // null byte
    const withNull = [_]u8{ '/', 'a', 0, 'b' };
    try std.testing.expect(uri.hasPathTraversal(&withNull));
    // clean path
    try std.testing.expect(!uri.hasPathTraversal("/css/app.css"));
    try std.testing.expect(!uri.hasPathTraversal("/api/users/123"));
}

test "uri: parse extracts host/port without userinfo confusion" {
    const uri = httpx.uri;
    const u = try uri.parse("https://evil.com@example.com/path");
    // userinfo should be separated; host is example.com
    try std.testing.expectEqualStrings("example.com", u.host);
    try std.testing.expectEqualStrings("evil.com", u.userinfo);
}

test "uri: parse handles IPv6 literals and ports" {
    const uri = httpx.uri;
    const u = try uri.parse("http://[::1]:8080/path");
    try std.testing.expectEqualStrings("::1", u.host);
    try std.testing.expectEqual(@as(u16, 8080), u.port);
}

test "uri: parse handles missing scheme as path" {
    const uri = httpx.uri;
    const u = try uri.parse("/just/a/path");
    try std.testing.expectEqualStrings("/just/a/path", u.path);
}
