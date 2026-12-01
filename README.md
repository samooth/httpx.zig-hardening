# httpx.zig-hardening

Extended security hardening suite for [httpx.zig](https://github.com/samooth/httpx.zig).

The in-tree tests of `httpx.zig` cover parser/framing/middleware invariants at
unit level. This repository holds the **heavier** suites that are too costly,
flaky, or environment-dependent to live in the main repo's default CI:

- TLS handshake-level (SNI, session tickets, 0-RTT replay, client certs)
- HTTP/2 connection-level (stream state machine, flow control, HPACK runtime)
- HTTP/3 connection-level (QPACK, encoder/decoder streams, 0-RTT)
- Load / resource exhaustion (slowloris, connection floods, memory)
- Client security (redirects, cookies, proxy, SOCKS)
- WebSocket handshake and frame handling
- Compression zip bombs
- FTP server security
- Template engine XSS

## Status

Scaffolding only. Each suite under `tests/` is a placeholder. Contributions
welcome: implement a suite, remove the placeholder, open a PR.

## Build

Requires Zig 0.16.0.

```bash
zig build test                 # all suites
zig build test-tls-handshake   # single suite
```

## Relationship to httpx.zig

- `httpx.zig` (main repo) keeps fast, hermetic, unit-level security tests
  that run on every commit.
- This repo holds integration/load/interop tests that need real sockets,
  external binaries (openssl, curl, aioquic), or long runtimes.

Interop tests in `httpx.zig` (`src/interop_test.zig`) are gated on
`HTTPX_INTEROP=1`. This repo is where those tests grow into full suites.

## License

MIT
EOF
echo done