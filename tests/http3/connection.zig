//! HTTP/3 connection-level security.
//!
//! Drives an H3 Connection with adversarial settings, control frames,
//! and stream creation to verify protocol-error handling.

const std = @import("std");
const httpx = @import("httpx");
const h3 = httpx.http3;
const frame = h3.frame;
const conn = h3.connection;

test "h3: processPeerSettings rejects HTTP/2-only ENABLE_PUSH (0x2)" {
    const a = std.testing.allocator;
    var c = conn.Connection.init(a, .server);
    defer c.deinit();

    const entries = [_]frame.SettingEntry{.{ .id = 0x2, .value = 0 }};
    try std.testing.expectError(conn.Error.InvalidSettings, c.processPeerSettings(&entries));
}

test "h3: processPeerSettings rejects duplicate settings" {
    const a = std.testing.allocator;
    var c = conn.Connection.init(a, .server);
    defer c.deinit();

    const entries = [_]frame.SettingEntry{
        .{ .id = 0x1, .value = 100 },
        .{ .id = 0x1, .value = 200 },
    };
    try std.testing.expectError(conn.Error.InvalidSettings, c.processPeerSettings(&entries));
}

test "h3: processPeerSettings rejects connect protocol value > 1" {
    const a = std.testing.allocator;
    var c = conn.Connection.init(a, .server);
    defer c.deinit();

    const entries = [_]frame.SettingEntry{.{ .id = 0x8, .value = 2 }};
    try std.testing.expectError(conn.Error.InvalidSettings, c.processPeerSettings(&entries));
}

test "h3: processPeerSettings rejects h3 datagram value > 1" {
    const a = std.testing.allocator;
    var c = conn.Connection.init(a, .server);
    defer c.deinit();

    const entries = [_]frame.SettingEntry{.{ .id = 0x33, .value = 2 }};
    try std.testing.expectError(conn.Error.InvalidSettings, c.processPeerSettings(&entries));
}

test "h3: processPeerSettings is one-shot" {
    const a = std.testing.allocator;
    var c = conn.Connection.init(a, .server);
    defer c.deinit();

    const entries = [_]frame.SettingEntry{.{ .id = 0x1, .value = 100 }};
    try c.processPeerSettings(&entries);
    try std.testing.expectError(conn.Error.InvalidSettings, c.processPeerSettings(&entries));
}

test "h3: control stream rejects DATA/HEADERS/PUSH_PROMISE" {
    const a = std.testing.allocator;
    var c = conn.Connection.init(a, .server);
    defer c.deinit();

    // SETTINGS must come first; establish settings.
    const settings = [_]frame.SettingEntry{.{ .id = 0x1, .value = 100 }};
    const spayload = try frame.buildSettingsPayload(a, &settings);
    defer a.free(spayload);
    try c.processControlFrame(0x4, spayload);
    // Now DATA on control stream -> ProtocolViolation.
    try std.testing.expectError(conn.Error.ProtocolViolation, c.processControlFrame(0x0, "data"));
    try std.testing.expectError(conn.Error.ProtocolViolation, c.processControlFrame(0x1, ""));
    try std.testing.expectError(conn.Error.ProtocolViolation, c.processControlFrame(0x5, "\x00"));
}

test "h3: control stream SETTINGS requires prior settings once" {
    const a = std.testing.allocator;
    var c = conn.Connection.init(a, .server);
    defer c.deinit();

    // Before any settings, a non-SETTINGS frame is invalid.
    try std.testing.expectError(conn.Error.InvalidSettings, c.processControlFrame(0x7, "\x00"));

    // SETTINGS accepted.
    const settings = [_]frame.SettingEntry{.{ .id = 0x1, .value = 100 }};
    const payload = try frame.buildSettingsPayload(a, &settings);
    defer a.free(payload);
    try c.processControlFrame(0x4, payload);

    // Second SETTINGS rejected.
    try std.testing.expectError(conn.Error.InvalidSettings, c.processControlFrame(0x4, payload));
}

test "h3: GOAWAY on control stream is shape-validated" {
    const a = std.testing.allocator;
    var c = conn.Connection.init(a, .server);
    defer c.deinit();

    const settings = [_]frame.SettingEntry{.{ .id = 0x1, .value = 100 }};
    const payload = try frame.buildSettingsPayload(a, &settings);
    defer a.free(payload);
    try c.processControlFrame(0x4, payload);

    // GOAWAY truncated -> ProtocolViolation.
    try std.testing.expectError(conn.Error.ProtocolViolation, c.processControlFrame(0x7, "\x40"));
    // Valid GOAWAY (stream id 0).
    try c.processControlFrame(0x7, "\x00");
    try std.testing.expect(c.goawayReceived);
}

test "h3: reserved frame types rejected at frame level" {
    const a = std.testing.allocator;
    for ([_]u64{ 0x2, 0x6, 0x8, 0x9 }) |t| {
        try std.testing.expect(frame.isReservedFrameType(t));
        try std.testing.expectError(frame.Error.InvalidFrame, frame.validateFramePayload(a, t, ""));
    }
}

test "h3: checkFrameAllowed rejects reserved types on all stream kinds" {
    for ([_]u64{ 0x2, 0x6, 0x8, 0x9 }) |t| {
        try std.testing.expectEqual(frame.H3Error.frameUnexpected, frame.checkFrameAllowed(.control, t).?);
        try std.testing.expectEqual(frame.H3Error.frameUnexpected, frame.checkFrameAllowed(.requestBidi, t).?);
    }
}

test "h3: feedQuic rejects duplicate control stream" {
    const a = std.testing.allocator;
    var c = conn.Connection.init(a, .server);
    defer c.deinit();

    // First control stream (sid 2, uni, type 0x00).
    const ctrlPrefix = [_]u8{ 0x00 }; // stream type 0 (control)
    try c.feedQuic(2, &ctrlPrefix, false);
    // Second control stream -> streamCreationError.
    try std.testing.expectError(conn.Error.ProtocolViolation, c.feedQuic(6, &ctrlPrefix, false));
}

test "h3: feedQuic rejects push streams (no-push policy)" {
    const a = std.testing.allocator;
    var c = conn.Connection.init(a, .server);
    defer c.deinit();

    const pushPrefix = [_]u8{ 0x01 }; // stream type 1 (push)
    try std.testing.expectError(conn.Error.ProtocolViolation, c.feedQuic(2, &pushPrefix, false));
}

test "h3: feedQuic rejects client-initiated bidi on client role" {
    const a = std.testing.allocator;
    var c = conn.Connection.init(a, .client);
    defer c.deinit();

    // Client role must not receive peer-initiated bidi streams.
    const data = [_]u8{ 0x00 };
    try std.testing.expectError(conn.Error.ProtocolViolation, c.feedQuic(0, &data, false));
}

test "h3: QPACK max field section size enforced" {
    const a = std.testing.allocator;
    var d = h3.qpack.Decoder.init(a);
    defer d.deinit();
    d.setMaxFieldSectionSize(16);
    // A section larger than 16+16 bytes is rejected.
    var big: [64]u8 = undefined;
    @memset(&big, 0);
    try std.testing.expectError(h3.qpack.Error.InvalidInstruction, d.decodeSectionCounted(&big, 0, null));
}

test "h3: QPACK encoder stream buffer bound" {
    const a = std.testing.allocator;
    var d = h3.qpack.Decoder.init(a);
    defer d.deinit();
    d.setMaxTableCapacity(256);
    // Feed more than MAX_ENCODER_BUF (128KB) -> InvalidInstruction.
    const chunk = try a.alloc(u8, 128 * 1024 + 1);
    defer a.free(chunk);
    @memset(chunk, 0);
    try std.testing.expectError(h3.qpack.Error.InvalidInstruction, d.readEncoderStream(chunk, false));
}

test "h3: frame parser fuzz (truncation) does not crash" {
    const a = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x4833);
    const rng = prng.random();
    var buf: [32]u8 = undefined;
    var round: usize = 0;
    while (round < 300) : (round += 1) {
        for (&buf) |*b| b.* = rng.int(u8);
        var off: usize = 0;
        _ = h3.frame.parseFrameHeader(buf[0..], &off) catch {};
        var off2: usize = 0;
        _ = h3.frame.parseFrame(buf[0..], &off2) catch {};
    }
    _ = a;
}
