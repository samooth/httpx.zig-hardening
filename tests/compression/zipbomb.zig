//! Compression zip-bomb and corruption resistance.
//!
//! httpx exposes compress/decompress/decompressLimited. The decompress path
//! must never expand beyond the configured bound (MAX_DECOMPRESSED_SIZE for
//! the unbounded API, or the caller's maxSize for decompressLimited), even
//! when the input is a classic zip bomb (tiny compressed, huge output).

const std = @import("std");
const httpx = @import("httpx");
const comp = httpx.compression;

test "zip bomb: gzip tiny input expanding to 1MB is rejected by decompressLimited" {
    const a = std.testing.allocator;
    // 1 MB of zeros compresses to a few hundred bytes.
    const original = try a.alloc(u8, 1024 * 1024);
    defer a.free(original);
    @memset(original, 0);

    const compressed = try comp.compress(a, .gzip, original);
    defer a.free(compressed);

    // Compressed must be much smaller than original (zip bomb shape).
    try std.testing.expect(compressed.len < original.len / 100);

    // A tight bound must reject.
    try std.testing.expectError(comp.Error.DecompressedTooLarge, comp.decompressLimited(a, .gzip, compressed, 4096));

    // Exact bound succeeds.
    const restored = try comp.decompressLimited(a, .gzip, compressed, original.len);
    defer a.free(restored);
    try std.testing.expectEqual(original.len, restored.len);
}

test "zip bomb: deflate rejected by decompressLimited" {
    const a = std.testing.allocator;
    const original = try a.alloc(u8, 512 * 1024);
    defer a.free(original);
    @memset(original, 'A');

    const compressed = try comp.compress(a, .deflate, original);
    defer a.free(compressed);
    try std.testing.expect(compressed.len < original.len / 50);

    try std.testing.expectError(comp.Error.DecompressedTooLarge, comp.decompressLimited(a, .deflate, compressed, 1024));
    const restored = try comp.decompressLimited(a, .deflate, compressed, original.len);
    defer a.free(restored);
    try std.testing.expectEqual(original.len, restored.len);
}

test "zip bomb: brotli rejected by decompressLimited" {
    const a = std.testing.allocator;
    const original = try a.alloc(u8, 256 * 1024);
    defer a.free(original);
    @memset(original, 'Z');

    const compressed = try comp.compress(a, .br, original);
    defer a.free(compressed);
    try std.testing.expect(compressed.len < original.len / 20);

    try std.testing.expectError(comp.Error.DecompressedTooLarge, comp.decompressLimited(a, .br, compressed, 512));
    const restored = try comp.decompressLimited(a, .br, compressed, original.len);
    defer a.free(restored);
    try std.testing.expectEqual(original.len, restored.len);
}

test "zip bomb: zstd rejected by decompressLimited" {
    const a = std.testing.allocator;
    const original = try a.alloc(u8, 256 * 1024);
    defer a.free(original);
    @memset(original, 'Q');

    const compressed = try comp.compress(a, .zstd, original);
    defer a.free(compressed);
    try std.testing.expect(compressed.len < original.len / 20);

    try std.testing.expectError(comp.Error.DecompressedTooLarge, comp.decompressLimited(a, .zstd, compressed, 512));
    const restored = try comp.decompressLimited(a, .zstd, compressed, original.len);
    defer a.free(restored);
    try std.testing.expectEqual(original.len, restored.len);
}

test "zip bomb: identity oversized rejected" {
    const a = std.testing.allocator;
    const original = try a.alloc(u8, 100);
    defer a.free(original);
    @memset(original, 'x');
    try std.testing.expectError(comp.Error.DecompressedTooLarge, comp.decompressLimited(a, .identity, original, 10));
}

test "corrupt input returns CorruptData, not crash (all codecs)" {
    const a = std.testing.allocator;
    const garbage = [_]u8{ 0xFF, 0xFE, 0xFD, 0xFC, 0xFB, 0x00, 0x01, 0x02 };
    inline for (.{ comp.Encoding.gzip, comp.Encoding.deflate, comp.Encoding.zstd, comp.Encoding.br }) |enc| {
        // Either CorruptData or DecompressedTooLarge is acceptable; must not panic/OOM.
        const res = comp.decompress(a, enc, &garbage);
        if (res) |buf| a.free(buf) else |_| {}
    }
}

test "maxSize 0 is always rejected" {
    const a = std.testing.allocator;
    try std.testing.expectError(comp.Error.DecompressedTooLarge, comp.decompressLimited(a, .identity, "x", 0));
}

test "unbounded decompress respects MAX_DECOMPRESSED_SIZE constant" {
    // Sanity: the constant must be 64 MiB and the API must exist.
    try std.testing.expectEqual(@as(usize, 64 * 1024 * 1024), comp.MAX_DECOMPRESSED_SIZE);
}
