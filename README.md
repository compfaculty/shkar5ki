# shkar5ki

Lightweight, async SOCKS5 TCP proxy server — a Rust rewrite of [MicroSocks](https://github.com/rofl0r/microsocks) with improved concurrency, safety, and operability.

**Repository:** [github.com/compfaculty/shkar5ki](https://github.com/compfaculty/shkar5ki)

## Features

- SOCKS5 CONNECT for IPv4, IPv6, and domain names (no UDP BIND/ASSOCIATE)
- Authentication: none, username/password (RFC 1929), IP whitelist (`-w`), auth-once (`-1`)
- Outbound source bind (`-b`)
- Tokio async I/O — one task per client, bounded by semaphore (default 1024)
- Graceful shutdown on SIGINT / SIGTERM (Linux/Unix)
- Structured logging via `tracing` (disable with `-q`)
- Optional metrics summary on shutdown (`--features metrics`)
- OOM-safe: rejects connections at capacity instead of aborting

## Requirements

- Rust 1.70+
- Linux or Unix (uses `SIGTERM` for graceful shutdown)

## Build and run

```bash
cargo build --release
./target/release/shkar5ki -i 127.0.0.1 -p 1080 -u lab -P secret
```

Or with Make:

```bash
make          # release binary → target/release/shkar5ki
make dev      # debug build
make test     # unit + integration tests
make check    # clippy + fmt
make musl     # static musl build (requires musl target installed)
```

A C toolchain is only needed when cross-compiling to musl.

Install the binary manually, for example:

```bash
sudo install -D -m 755 target/release/shkar5ki /usr/local/bin/shkar5ki
```

## Usage

```bash
shkar5ki -1 -q -i listenip -p port -u user -P pass -b bindaddr -w ips
```

All arguments are optional. Defaults: listen `0.0.0.0`, port `1080`.

| Flag | Description |
|------|-------------|
| `-i` | Listen address (default `0.0.0.0`) |
| `-p` | Listen port (default `1080`) |
| `-u` / `-P` | Username and password (must be used together) |
| `-w` | Comma-separated IP whitelist (no-auth for listed IPs; requires `-u`/`-P`) |
| `-1` | Auth-once: successful auth adds client IP to whitelist |
| `-b` | Outbound bind address for proxied connections |
| `-q` | Quiet mode (no logging) |

### Auth-once workflow (Firefox-friendly)

Authenticate once with a client that supports user/pass:

```bash
curl --socks5 user:password@listenip:port https://example.com
```

Subsequent connections from the same client IP skip auth.

### Environment

| Variable | Description |
|----------|-------------|
| `SHKAR5KI_MAX_CONN` | Max concurrent clients (default `1024`) |
| `RUST_LOG` | Log filter, e.g. `shkar5ki=debug` |

### Metrics feature

```bash
cargo build --release --features metrics
```

Logs connection/byte counters on shutdown.

## Security

Do not expose an unauthenticated SOCKS proxy to untrusted networks. Use `-u`/`-P`, firewall rules, and bind to `127.0.0.1` (`-i 127.0.0.1`) when the proxy is for local use only.

## Architecture

See [docs/architecture.md](docs/architecture.md) for module layout, handshake FSM, and concurrency model.

## History

Based on **MicroSocks** by rofl0r (MIT). The C implementation used one pthread per client with minimal stack sizes; shkar5ki replaces that with Tokio tasks and explicit backpressure while preserving CLI compatibility.

## License

MIT — see `license` in [Cargo.toml](Cargo.toml). Original MicroSocks copyright retained in the history section above.

## Publishing to GitHub

See [docs/github-publish.md](docs/github-publish.md) for the first-push checklist.
