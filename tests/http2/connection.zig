//! HTTP/2 connection-level security.
//!
//! Drives a real server Session with crafted frame sequences to verify
//! protocol-error handling for adversarial input: bad preface, SETTINGS
//! overflow, illegal stream ids, orphan CONTINUATION, oversized frames,
//! concurrent-stream exhaustion, zero WINDOW_UPDATE.

const std = @import("std");
const httpx = @import("httpx");
const h2 = httpx.http2;
const frame = h2.frame;
const conn = h2.connection;

fn makeServerSession(a: std.mem.Allocator) !*conn.Session {
    const cbs = conn.Callbacks{};
    const s = try a.create(conn.Session);
    s.* = try conn.Session.init(a, .server, cbs);
    return s;
}

fn prefaceBytes(a: std.mem.Allocator) ![]u8 {
    const preface = frame.CONNECTION_PREFACE;
    var out = std.ArrayList(u8).empty;
    try out.appendSlice(a, preface);
    // SETTINGS frame advertising defaults (empty settings).
    try frame.writeSettings(&out, a, &.{});
    return out.toOwnedSlice(a);
}

test "h2: bad connection preface is rejected" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }

    const garbage = "NOT AN HTTP/2 PREFACE AT ALL\r\n\r\n";
    try std.testing.expectError(conn.Error.ProtocolViolation, s.feed(garbage));
}

test "h2: SETTINGS initialWindowSize beyond MAX_WINDOW is flow-control error" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }

    // Preface only (no settings) — server waits; feed preface first.
    const preface = frame.CONNECTION_PREFACE;
    try s.feed(preface);

    // SETTINGS with initialWindowSize = MAX_WINDOW+1.
    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    const entries = [_]frame.SettingEntry{
        .{ .id = @intFromEnum(frame.SettingsId.initialWindowSize), .value = @as(u32, @intCast(frame.MAX_WINDOW)) + 1 },
    };
    try frame.writeSettings(&out, a, &entries);
    try std.testing.expectError(conn.Error.FlowControlError, s.feed(out.items));
}

test "h2: SETTINGS maxFrameSize below minimum is protocol error" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }

    try s.feed(frame.CONNECTION_PREFACE);

    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    const entries = [_]frame.SettingEntry{
        .{ .id = @intFromEnum(frame.SettingsId.maxFrameSize), .value = 1000 }, // below 16384
    };
    try frame.writeSettings(&out, a, &entries);
    try std.testing.expectError(conn.Error.ProtocolViolation, s.feed(out.items));
}

test "h2: SETTINGS enablePush > 1 is protocol error" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }

    try s.feed(frame.CONNECTION_PREFACE);

    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    const entries = [_]frame.SettingEntry{
        .{ .id = @intFromEnum(frame.SettingsId.enablePush), .value = 2 },
    };
    try frame.writeSettings(&out, a, &entries);
    try std.testing.expectError(conn.Error.ProtocolViolation, s.feed(out.items));
}

test "h2: frame on stream 0 for stream-level type is protocol error" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }

    // Complete handshake with empty settings.
    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    // HEADERS frame on stream 0.
    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    try frame.writeHeader(&out, a, 0, .headers, 0, 0); // streamId 0
    try std.testing.expectError(conn.Error.ProtocolViolation, s.feed(out.items));
}

test "h2: orphan CONTINUATION without HEADERS is protocol error" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }

    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    // CONTINUATION on stream 1 without preceding HEADERS.
    try frame.writeHeader(&out, a, 0, .continuation, frame.Flags.END_HEADERS, 1);
    try std.testing.expectError(conn.Error.ProtocolViolation, s.feed(out.items));
}

test "h2: oversized frame (beyond maxFrameSize) is frame size error" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }

    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    // Frame with length 20000 (> default maxFrameSize 16384) but we declare a small maxFrameSize via settings?
    // Use default maxFrameSize 16384; send 20000 bytes of DATA on stream 1.
    // First need to open a stream? DATA on unknown stream -> protocol error possibly. Instead test frame-size check on SETTINGS (stream 0).
    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    // Build a raw frame header with length 20000 type settings (stream 0) — violates maxFrameSize.
    var hdr: [frame.FRAME_HEADER_SIZE]u8 = undefined;
    const fh = frame.FrameHeader{ .length = 20000, .frameType = .settings, .flags = 0, .streamId = 0 };
    fh.serialize(&hdr);
    try out.appendSlice(a, &hdr);
    // payload of 20000 zeros
    const payload = try a.alloc(u8, 20000);
    defer a.free(payload);
    @memset(payload, 0);
    try out.appendSlice(a, payload);
    try std.testing.expectError(conn.Error.FrameSizeExceeded, s.feed(out.items));
}

test "h2: zero WINDOW_UPDATE increment is protocol error" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }

    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    try frame.writeWindowUpdate(&out, a, 0, 0);
    try std.testing.expectError(conn.Error.ProtocolViolation, s.feed(out.items));
}

test "h2: max concurrent streams enforced" {
    const a = std.testing.allocator;
    // Configure server with maxConcurrentStreams = 1.
    const cbs = conn.Callbacks{};
    const s = try a.create(conn.Session);
    // init uses default settings (100). We'll lower via localSettings after init.
    s.* = try conn.Session.init(a, .server, cbs);
    s.localSettings.maxConcurrentStreams = 1;
    defer {
        s.deinit();
        a.destroy(s);
    }

    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    // First request stream (stream 1) HEADERS.
    var out1 = std.ArrayList(u8).empty;
    defer out1.deinit(a);
    // HEADERS frame with END_HEADERS, empty block, on stream 1.
    try frame.writeHeader(&out1, a, 0, .headers, frame.Flags.END_HEADERS, 1);
    try s.feed(out1.items);

    // Second request stream (stream 3) should exceed limit.
    var out2 = std.ArrayList(u8).empty;
    defer out2.deinit(a);
    try frame.writeHeader(&out2, a, 0, .headers, frame.Flags.END_HEADERS, 3);
    try std.testing.expectError(conn.Error.ProtocolViolation, s.feed(out2.items));
}

test "h2: HPACK dynamic table size update beyond protocol max is invalid" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }

    // Build a HEADERS frame whose HPACK block is a dynamic table size update to 1<<30.
    // HPACK size update: 001xxxxx with value. Encode 2^30 as continuation.
    // Simpler: use hpack encoder to encode a header, then tamper? Instead test at HPACK level.
    // Direct HPACK decoder test (already in httpx, but re-verify here).
    var d = h2.hpack.Decoder.init(a);
    defer d.deinit();
    d.setProtocolMaxSize(256);
    // Size update to 4096 (> 256).
    var buf: [8]u8 = undefined;
    buf[0] = 0x3F;
    var v: u64 = 4096 - 31;
    var i: usize = 1;
    while (true) {
        const byte: u8 = @intCast((v & 0x7F) | (if (v > 0x7F) @as(u8, 0x80) else 0));
        buf[i] = byte;
        i += 1;
        if (v <= 0x7F) break;
        v >>= 7;
    }
    try std.testing.expectError(h2.hpack.Error.InvalidTableSize, d.decode(buf[0..i]));
}

test "h2: stream header block fuzz (truncation) does not crash" {
    var prng = std.Random.DefaultPrng.init(0x4832);
    const rng = prng.random();
    var buf: [64]u8 = undefined;
    var round: usize = 0;
    while (round < 200) : (round += 1) {
        for (&buf) |*b| b.* = rng.int(u8);
        // Try parsing frame header; must not panic.
        if (buf.len >= frame.FRAME_HEADER_SIZE) {
            var hbuf: [frame.FRAME_HEADER_SIZE]u8 = undefined;
            @memcpy(&hbuf, buf[0..frame.FRAME_HEADER_SIZE]);
            _ = frame.FrameHeader.parse(&hbuf);
        }
    }
}

// ---------------------------------------------------------------------------
// Stream state machine
// ---------------------------------------------------------------------------

fn encodeRequestBlock(a: std.mem.Allocator) ![]u8 {
    var enc = h2.hpack.Encoder.init(a);
    defer enc.deinit();
    var block = std.ArrayList(u8).empty;
    errdefer block.deinit(a);
    try enc.encode(&block, ":method", "GET", .without, false);
    try enc.encode(&block, ":scheme", "http", .without, false);
    try enc.encode(&block, ":path", "/", .without, false);
    return block.toOwnedSlice(a);
}

fn feedHeaders(a: std.mem.Allocator, s: *conn.Session, sid: u31, block: []const u8, endHeaders: bool, endStream: bool) !void {
    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    var flags: u8 = 0;
    if (endHeaders) flags |= frame.Flags.END_HEADERS;
    if (endStream) flags |= frame.Flags.END_STREAM;
    try frame.writeHeader(&out, a, block.len, .headers, flags, sid);
    try out.appendSlice(a, block);
    try s.feed(out.items);
}

test "h2: interleaved frame during a CONTINUATION chain is a protocol error" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }
    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    // HEADERS without END_HEADERS opens a CONTINUATION chain.
    try frame.writeHeader(&out, a, 0, .headers, 0, 1);
    try s.feed(out.items);

    var d = std.ArrayList(u8).empty;
    defer d.deinit(a);
    try frame.writeData(&d, a, 1, "x", false);
    try std.testing.expectError(conn.Error.ProtocolViolation, s.feed(d.items));
}

test "h2: CONTINUATION on a different stream than HEADERS is a protocol error" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }
    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    try frame.writeHeader(&out, a, 0, .headers, 0, 1);
    try s.feed(out.items);

    var c = std.ArrayList(u8).empty;
    defer c.deinit(a);
    try frame.writeHeader(&c, a, 0, .continuation, frame.Flags.END_HEADERS, 3);
    try std.testing.expectError(conn.Error.ProtocolViolation, s.feed(c.items));
}

test "h2: client-initiated even stream id is a protocol error on the server" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }
    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    const block = try encodeRequestBlock(a);
    defer a.free(block);
    try std.testing.expectError(conn.Error.ProtocolViolation, feedHeaders(a, s, 2, block, true, true));
}

test "h2: stream ids must increase" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }
    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    const block = try encodeRequestBlock(a);
    defer a.free(block);
    try feedHeaders(a, s, 3, block, true, false);
    try std.testing.expectError(conn.Error.ProtocolViolation, feedHeaders(a, s, 1, block, true, true));
}

test "h2: PUSH_PROMISE from a client is a protocol error on the server" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }
    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    const block = try encodeRequestBlock(a);
    defer a.free(block);
    try feedHeaders(a, s, 1, block, true, false);

    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    try frame.writeHeader(&out, a, 4, .pushPromise, 0, 1);
    try out.appendSlice(a, &.{ 0, 0, 0, 2 }); // promised stream id 2
    try std.testing.expectError(conn.Error.ProtocolViolation, s.feed(out.items));
}

test "h2: WINDOW_UPDATE overflowing the connection window is a flow-control error" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }
    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    try frame.writeWindowUpdate(&out, a, 0, @intCast(frame.MAX_WINDOW));
    try std.testing.expectError(conn.Error.FlowControlError, s.feed(out.items));
}

test "h2: DATA beyond the connection receive window is a flow-control error" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }
    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    const block = try encodeRequestBlock(a);
    defer a.free(block);
    try feedHeaders(a, s, 1, block, true, false);

    // Shrink the advertised window, then send more than it allows.
    s.localSettings.initialWindowSize = 8;
    var d = std.ArrayList(u8).empty;
    defer d.deinit(a);
    try frame.writeData(&d, a, 1, "0123456789ABCDEF", false);
    try std.testing.expectError(conn.Error.FlowControlError, s.feed(d.items));
}

test "h2: RST_STREAM on an idle stream is a protocol error" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }
    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    try frame.writeRstStream(&out, a, 5, 0);
    try std.testing.expectError(conn.Error.ProtocolViolation, s.feed(out.items));
}

test "h2: GOAWAY refuses new streams above last-stream-id" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }
    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    var g = std.ArrayList(u8).empty;
    defer g.deinit(a);
    try frame.writeGoaway(&g, a, 0, 0, "");
    try s.feed(g.items);

    const block = try encodeRequestBlock(a);
    defer a.free(block);
    try std.testing.expectError(conn.Error.StreamClosed, feedHeaders(a, s, 1, block, true, true));
}

test "h2: header list size limit is enforced when configured" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }
    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    // The decoder's limit comes from localSettings at init; shrink it for
    // the test. Each 0x82 (indexed :method GET) is 42 decoded bytes.
    s.hdec.maxHeaderList = 64;

    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    const bomb = @as([4]u8, @splat(0x82)); // 168 decoded bytes > 64
    try frame.writeHeader(&out, a, bomb.len, .headers, frame.Flags.END_HEADERS, 1);
    try out.appendSlice(a, &bomb);
    try std.testing.expectError(conn.Error.ProtocolViolation, s.feed(out.items));
}

test "h2: SETTINGS ACK without a pending SETTINGS is a protocol error" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }
    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    try frame.writeSettingsAck(&out, a);
    try std.testing.expectError(conn.Error.ProtocolViolation, s.feed(out.items));
}

test "h2: CONTINUATION flood is bounded" {
    const a = std.testing.allocator;
    const s = try makeServerSession(a);
    defer {
        s.deinit();
        a.destroy(s);
    }
    const pb = try prefaceBytes(a);
    defer a.free(pb);
    try s.feed(pb);

    // Open a header block that never ends.
    var head = std.ArrayList(u8).empty;
    defer head.deinit(a);
    try frame.writeHeader(&head, a, 0, .headers, 0, 1);
    try s.feed(head.items);

    // 16 KiB fragments: the reassembly buffer is bounded by the advertised
    // header-list size (64 KiB by default), so the fifth must be refused
    // instead of growing memory forever.
    const payload = try a.alloc(u8, 16384);
    defer a.free(payload);
    @memset(payload, 0);

    var cont = std.ArrayList(u8).empty;
    defer cont.deinit(a);
    try frame.writeHeader(&cont, a, payload.len, .continuation, 0, 1);
    try cont.appendSlice(a, payload);

    var i: usize = 0;
    while (i < 4) : (i += 1) {
        try s.feed(cont.items);
    }
    try std.testing.expectError(conn.Error.ProtocolViolation, s.feed(cont.items));
}
