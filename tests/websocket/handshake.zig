//! WebSocket handshake and frame security.
//!
//! Covers RFC 6455 accept computation, upgrade validation (bypass attempts),
//! frame header invariants (reserved opcodes, control frames, canonical
//! lengths, masking), and masking symmetry.

const std = @import("std");
const httpx = @import("httpx");
const ws = httpx.web.websocket;
const frame = ws.Frame;

test "computeAccept matches RFC 6455 example" {
    var accept: [28]u8 = undefined;
    ws.computeAccept("dGhlIHNhbXBsZSBub25jZQ==", &accept);
    try std.testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", &accept);
}

test "computeAccept is key-sensitive" {
    var a1: [28]u8 = undefined;
    var a2: [28]u8 = undefined;
    ws.computeAccept("dGhlIHNhbXBsZSBub25jZQ==", &a1);
    ws.computeAccept("AAAAAAAAAAAAAAAAAAAAAA==", &a2);
    try std.testing.expect(!std.mem.eql(u8, &a1, &a2));
}

test "validateUpgradeResponse rejects missing required headers" {
    const accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    const base = "HTTP/1.1 101 Switching Protocols\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Connection: Upgrade\r\n" ++
        "Sec-WebSocket-Accept: " ++ accept ++ "\r\n\r\n";
    try std.testing.expect(ws.Handshake.validateUpgradeResponse(base, accept));

    // Missing Upgrade
    const noUpg = "HTTP/1.1 101 Switching Protocols\r\n" ++
        "Connection: Upgrade\r\n" ++
        "Sec-WebSocket-Accept: " ++ accept ++ "\r\n\r\n";
    try std.testing.expect(!ws.Handshake.validateUpgradeResponse(noUpg, accept));

    // Missing Connection
    const noConn = "HTTP/1.1 101 Switching Protocols\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Sec-WebSocket-Accept: " ++ accept ++ "\r\n\r\n";
    try std.testing.expect(!ws.Handshake.validateUpgradeResponse(noConn, accept));

    // Wrong accept
    try std.testing.expect(!ws.Handshake.validateUpgradeResponse(base, "AAAAAAAAAAAAAAAAAAAAAAAAAAA="));

    // Non-101 status
    const not101 = "HTTP/1.1 200 OK\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Connection: Upgrade\r\n" ++
        "Sec-WebSocket-Accept: " ++ accept ++ "\r\n\r\n";
    try std.testing.expect(!ws.Handshake.validateUpgradeResponse(not101, accept));
}

test "validateUpgradeResponse accepts token lists (intermediary-appended)" {
    const accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    const resp = "HTTP/1.1 101 Switching Protocols\r\n" ++
        "Upgrade: foo, websocket, bar\r\n" ++
        "Connection: keep-alive, Upgrade\r\n" ++
        "Sec-WebSocket-Accept: " ++ accept ++ "\r\n\r\n";
    try std.testing.expect(ws.Handshake.validateUpgradeResponse(resp, accept));
}

test "validateUpgradeResponse is case-insensitive on header names" {
    const accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    const resp = "HTTP/1.1 101 Switching Protocols\r\n" ++
        "upgrade: WebSocket\r\n" ++
        "connection: UPGRADE\r\n" ++
        "sec-websocket-accept: " ++ accept ++ "\r\n\r\n";
    try std.testing.expect(ws.Handshake.validateUpgradeResponse(resp, accept));
}

test "frame parser rejects reserved opcodes" {
    // reserved opcodes 3-7, B-F (first nibble of first byte)
    const reserved = [_]u8{ 0x03, 0x04, 0x05, 0x06, 0x07, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F };
    for (reserved) |op| {
        const buf = [_]u8{ op, 0x00 };
        try std.testing.expectError(frame.Error.InvalidFrame, frame.parseFrameHeader(&buf));
    }
}

test "frame parser enforces control-frame invariants" {
    // Control frame (ping 0x9) not final -> ProtocolViolation
    const notFinal = [_]u8{ 0x09, 0x00 };
    try std.testing.expectError(frame.Error.ProtocolViolation, frame.parseFrameHeader(&notFinal));

    // Control frame payload > 125 -> ProtocolViolation
    const tooLarge = [_]u8{ 0x89, 126, 0, 126 };
    try std.testing.expectError(frame.Error.ProtocolViolation, frame.parseFrameHeader(&tooLarge));

    // Control frame with 126 extended length but small value -> canonical violation already
    // (control check runs after length parse)
}

test "frame parser rejects non-canonical extended lengths" {
    // 16-bit extended length encoding a value < 126
    const noncanon16 = [_]u8{ 0x82, 126, 0, 5 };
    try std.testing.expectError(frame.Error.ProtocolViolation, frame.parseFrameHeader(&noncanon16));

    // 64-bit with high bit set
    const highBit64 = [_]u8{ 0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expectError(frame.Error.ProtocolViolation, frame.parseFrameHeader(&highBit64));

    // 64-bit encoding value < 65536 (non-canonical)
    const noncanon64 = [_]u8{ 0x82, 127, 0, 0, 0, 0, 0, 0, 0, 5 };
    try std.testing.expectError(frame.Error.ProtocolViolation, frame.parseFrameHeader(&noncanon64));
}

test "frame parser rejects truncated input" {
    const buf = [_]u8{0x82}; // only 1 byte
    try std.testing.expectError(frame.Error.InvalidFrame, frame.parseFrameHeader(&buf));

    // 126 extended but truncated
    const t16 = [_]u8{ 0x82, 126, 0 };
    try std.testing.expectError(frame.Error.InvalidFrame, frame.parseFrameHeader(&t16));

    // 127 extended but truncated
    const t64 = [_]u8{ 0x82, 127, 0, 0, 0 };
    try std.testing.expectError(frame.Error.InvalidFrame, frame.parseFrameHeader(&t64));

    // masked but no mask key
    const masked = [_]u8{ 0x82, 0x80, 0x00, 0x00, 0x00 };
    // payloadLen 0, masked bit set, needs 4 mask bytes -> truncated
    try std.testing.expectError(frame.Error.InvalidFrame, frame.parseFrameHeader(&masked));
}

test "frame parser survives mutation without panic" {
    var prng = std.Random.DefaultPrng.init(0x57);
    const rng = prng.random();
    var buf: [16]u8 = undefined;
    var round: usize = 0;
    while (round < 500) : (round += 1) {
        for (&buf) |*b| b.* = rng.int(u8);
        // Ensure at least 2 bytes so parser reaches the main path.
        buf[0] = rng.uintAtMost(u8, 0x0F) | 0x80; // fin set, random opcode (may be reserved -> InvalidFrame)
        buf[1] = rng.int(u8);
        _ = frame.parseFrameHeader(&buf) catch {};
    }
}

test "applyMask is symmetric" {
    var data: [13]u8 = "hello, world!".*;
    const original = data;
    const key = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF };
    frame.applyMask(&data, key);
    try std.testing.expect(!std.mem.eql(u8, &data, &original));
    frame.applyMask(&data, key);
    try std.testing.expectEqualSlices(u8, &original, &data);
}

test "generateKey produces 24-char base64" {
    var out: [24]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(0x4B);
    const key = ws.Frame.generateKey(prng.random(), &out);
    try std.testing.expectEqual(@as(usize, 24), key.len);
    // Must decode to 16 bytes.
    var raw: [16]u8 = undefined;
    try std.base64.standard.Decoder.decode(&raw, key);
    // 16 bytes decoded (base64 of 16 bytes = 24 chars with padding)
}

test "buildUpgradeRequest contains required headers" {
    const a = std.testing.allocator;
    const req = try ws.buildUpgradeRequest(a, "srv.example.com", "/chat", "dGhlIHNhbXBsZSBub25jZQ==", &.{});
    defer a.free(req);
    try std.testing.expect(std.mem.indexOf(u8, req, "GET /chat HTTP/1.1\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, req, "Upgrade: websocket\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, req, "Connection: Upgrade\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, req, "Sec-WebSocket-Version: 13\r\n") != null);
}

test "RSV1 bit is parsed but not rejected (extension negotiation)" {
    // RSV1 set on a text frame — protocol allows only if extension negotiated.
    // Parser exposes it; rejection is the handler's job. Ensure no crash.
    const buf = [_]u8{ 0xC2, 0x05 }; // fin + rsv1 + binary, payload 5
    const parsed = try frame.parseFrameHeader(&buf);
    try std.testing.expect(parsed.hdr.rsv1);
    try std.testing.expect(parsed.hdr.fin);
}

test "masking rules are enforced by role" {
    const masked = frame.FrameHeader{ .fin = true, .opcode = .text, .masked = true, .payloadLen = 0, .maskKey = .{ 0, 0, 0, 0 } };
    const unmasked = frame.FrameHeader{ .fin = true, .opcode = .text, .masked = false, .payloadLen = 0 };

    // A server must reject unmasked client frames...
    try std.testing.expectError(frame.Error.ProtocolViolation, frame.checkMasking(true, unmasked));
    try frame.checkMasking(true, masked);
    // ...and a client must reject masked server frames.
    try std.testing.expectError(frame.Error.ProtocolViolation, frame.checkMasking(false, masked));
    try frame.checkMasking(false, unmasked);
}
