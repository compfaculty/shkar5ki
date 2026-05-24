# shkar5ki Architecture

[← README](../README.md) · [Repository](https://github.com/compfaculty/shkar5ki)

## Overview

shkar5ki is a SOCKS5 TCP proxy. Each inbound client gets a Tokio task that runs a three-phase handshake, opens an outbound TCP connection, then relays bytes bidirectionally until idle timeout or close.

```mermaid
flowchart TD
    main[main] --> parse[clap Config]
    parse --> bind[TcpListener bind]
    bind --> loop[select accept or shutdown]
    loop --> sem[Semaphore acquire]
    sem --> spawn[tokio spawn handle_client]
    spawn --> hs[handshake FSM]
    hs --> relay[relay_bidirectional]
    relay --> done[drop permit metrics]
```

## Module map

| Module | Role |
|--------|------|
| `config` | CLI parsing, validation, credential zeroization |
| `listener` | Dual-stack bind with `SO_REUSEADDR` via `socket2` |
| `auth` | Whitelist `HashSet`, method selection, credential check |
| `socks5/protocol` | Frame encode/decode (RFC 1928 / 1929) |
| `socks5/handshake` | Method → auth → CONNECT state machine |
| `net` | DNS lookup, multi-address connect, outbound bind |
| `relay` | Bidirectional copy with 15-minute idle timeout |
| `server` | Accept loop, semaphore backpressure, shutdown |
| `metrics` | Atomic counters (optional summary on exit) |

## SOCKS5 handshake FSM

```mermaid
stateDiagram-v2
    [*] --> MethodSelect
    MethodSelect --> Authed: NO_AUTH selected
    MethodSelect --> NeedAuth: USERNAME selected
    MethodSelect --> [*]: INVALID method
    NeedAuth --> Authed: credentials OK
    NeedAuth --> [*]: credentials fail
    Authed --> Relay: CONNECT OK
    Authed --> [*]: CONNECT error reply
```

### Method selection

Client sends `VER NMETHODS METHODS…`. Server picks:

1. `NO_AUTH (0)` if no credentials configured, **or** client IP is whitelisted
2. `USERNAME (2)` if credentials configured and client not whitelisted
3. `INVALID (0xFF)` otherwise

Matches original MicroSocks logic in `check_auth_method()`.

### Auth-once / whitelist

When `-1` or `-w` is used (requires `-u`/`-P`):

- Initial whitelist loaded from `-w` comma list at startup
- After successful password auth, client IP is inserted into `HashSet<IpAddr>` (O(1) lookup vs C’s linear scan)

Protected by `std::sync::RwLock` — reads on every method selection, writes after auth.

## Outbound connect

For domain ATYP, `tokio::net::lookup_host` resolves all addresses. The server tries each candidate in order (IPv4-first when `-b` is IPv4, etc.) until one connects — same behavior as C’s `getaddrinfo` walk + `addr_choose`.

`errno` / `io::ErrorKind` maps to SOCKS5 reply codes:

| Condition | Reply |
|-----------|-------|
| Connection refused | `CONNECTION_REFUSED (5)` |
| Network unreachable | `NETWORK_UNREACHABLE (3)` |
| Host unreachable | `HOST_UNREACHABLE (4)` |
| Timed out | `TTL_EXPIRED (6)` |
| Other | `GENERAL_FAILURE (1)` |

## Relay

C used `poll()` with a 15-minute timeout and 16 KB stack buffer. Rust uses `tokio::select!` between client and remote reads; any transfer resets the idle timer. After 900 s without data, the relay exits and sockets drop.

Buffer: 16 KB per direction (heap allocated in task, not stack).

## Concurrency model

| C (MicroSocks) | Rust (shkar5ki) |
|----------------|----------------|
| `pthread` per client, 16–64 KB stack | Tokio task per client (~few KB) |
| `malloc` failure → reject + `usleep(64)` | `Semaphore` at capacity → close accepted socket |
| Manual `collect()` / `pthread_join` | Tasks drop on completion; permit released via `_permit` guard |

Default `SHKAR5KI_MAX_CONN=1024`. The semaphore bounds in-flight clients deterministically.

## Why Tokio over threads

- **Scalability**: thousands of idle clients cost far less than thousands of pthread stacks
- **Idle relay**: async wait without blocking a kernel thread for 15 minutes
- **Linux**: runtime can use epoll (and io_uring where enabled) for readiness
- **Shutdown**: `select!` integrates accept + broadcast shutdown in one loop

Trade-off: slightly larger binary vs musl-static C (~50 KB). Acceptable for lab/server deployment.

## Logging

`tracing` with `RUST_LOG` filter. `-q` skips subscriber init entirely (zero logging overhead).

Credentials stored in `zeroize` structs; dropped when `Config` is released.

## Graceful shutdown

SIGINT / SIGTERM triggers broadcast on shutdown channel. Accept loop exits; in-flight relays continue until idle timeout or peer close. With `metrics` feature, counters logged on exit.

## Syscall path (LABMODE)

1. **Accept**: `epoll_wait` → `accept4` on listen fd
2. **Handshake read**: async read → `recvmsg` edge-triggered epoll
3. **Outbound connect**: `getaddrinfo` / async DNS → `connect` (non-blocking + epoll)
4. **Relay**: `epoll` on both fds via Tokio; `read`/`write` in userspace loop

No UDP, no `sendmmsg` batching — pure TCP byte shoveling.
