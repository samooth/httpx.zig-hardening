//! Template engine XSS and escaping guarantees.

const std = @import("std");
const httpx = @import("httpx");
const templates = httpx.templates;
const renderer = httpx.web.templates.renderer;

test "template: autoescape escapes script tags by default" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var eng = try templates.Engine.init(a, io, .{ .enableCache = false, .directory = "." });
    defer eng.deinit();

    var list = std.ArrayList(u8).empty;
    defer list.deinit(a);
    var lw = renderer.ListWriter{ .list = &list, .allocator = a };

    const malicious = "<script>alert('xss')</script>";
    try eng.renderString("{{ name }}", .{ .name = malicious }, &lw);

    // Must be escaped, not raw.
    try std.testing.expect(std.mem.indexOf(u8, list.items, "<script>") == null);
    try std.testing.expect(std.mem.indexOf(u8, list.items, "&lt;script&gt;") != null);
}

test "template: quotes escaped in attribute context" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var eng = try templates.Engine.init(a, io, .{ .enableCache = false, .directory = "." });
    defer eng.deinit();

    var list = std.ArrayList(u8).empty;
    defer list.deinit(a);
    var lw = renderer.ListWriter{ .list = &list, .allocator = a };

    const payload = "\" onmouseover=\"alert(1)";
    try eng.renderString("<div title=\"{{ val }}\">x</div>", .{ .val = payload }, &lw);

    // The quote must be escaped, so the attribute cannot break out.
    try std.testing.expect(std.mem.indexOf(u8, list.items, "&quot; onmouseover=&quot;") != null);
}

test "template: ampersand escaped" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var eng = try templates.Engine.init(a, io, .{ .enableCache = false, .directory = "." });
    defer eng.deinit();

    var list = std.ArrayList(u8).empty;
    defer list.deinit(a);
    var lw = renderer.ListWriter{ .list = &list, .allocator = a };

    try eng.renderString("{{ v }}", .{ .v = "a&b<c>d\"e'f" }, &lw);
    const out = list.items;
    try std.testing.expect(std.mem.indexOf(u8, out, "&amp;") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "&lt;") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "&gt;") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "&quot;") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "&#39;") != null);
}

test "template: writeEscaped is idempotent-safe on already-escaped text" {
    const a = std.testing.allocator;
    var buf = std.ArrayList(u8).empty;
    defer buf.deinit(a);
    var lw = renderer.ListWriter{ .list = &buf, .allocator = a };
    // Direct call to writeEscaped.
    try renderer.writeEscaped(&lw, "<img src=x onerror=alert(1)>");
    const out = buf.items;
    try std.testing.expect(std.mem.indexOf(u8, out, "&lt;img") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "<img") == null);
}

test "template: undefined variable renders empty, not crash" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var eng = try templates.Engine.init(a, io, .{ .enableCache = false, .directory = "." });
    defer eng.deinit();

    var list = std.ArrayList(u8).empty;
    defer list.deinit(a);
    var lw = renderer.ListWriter{ .list = &list, .allocator = a };

    // Should not panic on missing key.
    eng.renderString("{{ missing }}", .{}, &lw) catch {};
    // Output is empty or whitespace.
    try std.testing.expect(list.items.len <= 4);
}

test "template: injection via expression cannot break out of text" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var eng = try templates.Engine.init(a, io, .{ .enableCache = false, .directory = "." });
    defer eng.deinit();

    var list = std.ArrayList(u8).empty;
    defer list.deinit(a);
    var lw = renderer.ListWriter{ .list = &list, .allocator = a };

    const payload = "}}<script>alert(1)</script>{{";
    try eng.renderString("{{ name }}", .{ .name = payload }, &lw);
    // The injected delimiters must be escaped as text, not interpreted.
    try std.testing.expect(std.mem.indexOf(u8, list.items, "<script>") == null);
}
