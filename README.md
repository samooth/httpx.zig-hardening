# httpx.zig-hardening

Extended security hardening suite for [httpx.zig](https://github.com/samooth/httpx.zig).

The in-tree tests of `httpx.zig` cover parser/framing/middleware invariants at
unit level. This repository holds the **heavier** suites that are too costly,
flaky, or environment-dependent to live in the main repo's default CI.

## Suites

| Suite | Tests | Focus |
|---|---|---|
| compression | 8 | Zip bombs (gzip/deflate/brotli/zstd), corrupt input, bounds |
| client | 24 | Auth (Basic/Bearer), cookies scoping, URI traversal, rate limits |
| websocket | 15 | Handshake accept, frame invariants, masking, fuzz |
| http2 | 11 | Connection-level: preface, SETTINGS, flow control, concurrency, HPACK |
| http3 | 16 | Connection-level: settings, control frames, stream creation, QPACK bounds |
| load | 7 | Worker pool, connection flood, slowloris, oversized body, eviction |
| templates | 6 | XSS autoescape, attribute injection, delimiter injection |
| ftp | 4 | Auth gating, wrong password, oversized commands |
| tls | 4 | TLS 1.3 handshake, SNI mismatch, bad CA, no TLS 1.2 |
| integration | 1 | End-to-end client/server smoke |

Run a single suite: `zig build test-<name>` (e.g. `zig build test-tls`).

## Status

All suites implemented. Contributions welcome for deeper coverage
(0-RTT replay, HTTP/2 full stream state machine, load/soak tests).

## Build

Requires Zig 0.16.0 and (for the `tls` suite) `openssl` on PATH.

```bash
zig build test                 # all suites
zig build test-tls            # single suite
```

## Relationship to httpx.zig

- `httpx.zig` (main repo) keeps fast, hermetic, unit-level security tests
  that run on every commit (`zig build test`).
- This repo holds integration/load/interop tests that need real sockets,
  external binaries (openssl, curl, aioquic), or long runtimes.

Interop tests in `httpx.zig` (`src/interop_test.zig`) are gated on
`HTTPX_INTEROP=1`. This repo is where those tests grow into full suites.

## License

MIT
EOF
echo done