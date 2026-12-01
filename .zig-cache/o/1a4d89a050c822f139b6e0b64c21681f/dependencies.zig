pub const packages = struct {
    pub const @"brotli-0.0.3-utAAyElaCQDYD5YHF9fRTrOpepnxcULV_7-2dP3ogzC-" = struct {
        pub const build_root = "/jardin/gh-samooth/httpx.zig-hardening/zig-pkg/brotli-0.0.3-utAAyElaCQDYD5YHF9fRTrOpepnxcULV_7-2dP3ogzC-";
        pub const build_zig = @import("brotli-0.0.3-utAAyElaCQDYD5YHF9fRTrOpepnxcULV_7-2dP3ogzC-");
        pub const deps: []const struct { []const u8, []const u8 } = &.{
        };
    };
    pub const @"env-0.0.2-TMsAe4W0AgASsiE9dbVmd5L8xSduIybTGPONqK9AZ-_e" = struct {
        pub const build_root = "/jardin/gh-samooth/httpx.zig-hardening/zig-pkg/env-0.0.2-TMsAe4W0AgASsiE9dbVmd5L8xSduIybTGPONqK9AZ-_e";
        pub const build_zig = @import("env-0.0.2-TMsAe4W0AgASsiE9dbVmd5L8xSduIybTGPONqK9AZ-_e");
        pub const deps: []const struct { []const u8, []const u8 } = &.{
        };
    };
    pub const @"httpx-0.2.4-8qj2elG2BgHz7Oy21aS1WeBZzseAEziSxP2wi7Jh9lfQ" = struct {
        pub const build_root = "/jardin/gh-samooth/httpx.zig-hardening/zig-pkg/httpx-0.2.4-8qj2elG2BgHz7Oy21aS1WeBZzseAEziSxP2wi7Jh9lfQ";
        pub const build_zig = @import("httpx-0.2.4-8qj2elG2BgHz7Oy21aS1WeBZzseAEziSxP2wi7Jh9lfQ");
        pub const deps: []const struct { []const u8, []const u8 } = &.{
            .{ "zstd", "zstd-0.0.3-biH4jDimBAD0PHm3NyvoEj19M-Y3_8W0_mgNBbiUcI1a" },
            .{ "brotli", "brotli-0.0.3-utAAyElaCQDYD5YHF9fRTrOpepnxcULV_7-2dP3ogzC-" },
            .{ "env", "env-0.0.2-TMsAe4W0AgASsiE9dbVmd5L8xSduIybTGPONqK9AZ-_e" },
            .{ "loaders", "loaders-0.0.6-lPpNad1mAgBBPiQ4G94Ywn7kGP21S-CxMtv7noE5lhdT" },
            .{ "treesitter", "treesitter-0.0.1-QlQpWG_bBgDu5W6swtL7ROwFKek4n-gWzfnWUgUB9jcC" },
        };
    };
    pub const @"loaders-0.0.6-lPpNad1mAgBBPiQ4G94Ywn7kGP21S-CxMtv7noE5lhdT" = struct {
        pub const build_root = "/jardin/gh-samooth/httpx.zig-hardening/zig-pkg/loaders-0.0.6-lPpNad1mAgBBPiQ4G94Ywn7kGP21S-CxMtv7noE5lhdT";
        pub const build_zig = @import("loaders-0.0.6-lPpNad1mAgBBPiQ4G94Ywn7kGP21S-CxMtv7noE5lhdT");
        pub const deps: []const struct { []const u8, []const u8 } = &.{
            .{ "tint", "tint-0.0.1-UOf2-eCcAQDCOLQD9hhyreeUZnXH48SJQcXg4x5NRBT2" },
        };
    };
    pub const @"tint-0.0.1-UOf2-eCcAQDCOLQD9hhyreeUZnXH48SJQcXg4x5NRBT2" = struct {
        pub const build_root = "/jardin/gh-samooth/httpx.zig-hardening/zig-pkg/tint-0.0.1-UOf2-eCcAQDCOLQD9hhyreeUZnXH48SJQcXg4x5NRBT2";
        pub const build_zig = @import("tint-0.0.1-UOf2-eCcAQDCOLQD9hhyreeUZnXH48SJQcXg4x5NRBT2");
        pub const deps: []const struct { []const u8, []const u8 } = &.{
        };
    };
    pub const @"treesitter-0.0.1-QlQpWG_bBgDu5W6swtL7ROwFKek4n-gWzfnWUgUB9jcC" = struct {
        pub const build_root = "/jardin/gh-samooth/httpx.zig-hardening/zig-pkg/treesitter-0.0.1-QlQpWG_bBgDu5W6swtL7ROwFKek4n-gWzfnWUgUB9jcC";
        pub const build_zig = @import("treesitter-0.0.1-QlQpWG_bBgDu5W6swtL7ROwFKek4n-gWzfnWUgUB9jcC");
        pub const deps: []const struct { []const u8, []const u8 } = &.{
        };
    };
    pub const @"zstd-0.0.3-biH4jDimBAD0PHm3NyvoEj19M-Y3_8W0_mgNBbiUcI1a" = struct {
        pub const build_root = "/jardin/gh-samooth/httpx.zig-hardening/zig-pkg/zstd-0.0.3-biH4jDimBAD0PHm3NyvoEj19M-Y3_8W0_mgNBbiUcI1a";
        pub const build_zig = @import("zstd-0.0.3-biH4jDimBAD0PHm3NyvoEj19M-Y3_8W0_mgNBbiUcI1a");
        pub const deps: []const struct { []const u8, []const u8 } = &.{
        };
    };
};

pub const root_deps: []const struct { []const u8, []const u8 } = &.{
    .{ "httpx", "httpx-0.2.4-8qj2elG2BgHz7Oy21aS1WeBZzseAEziSxP2wi7Jh9lfQ" },
};
