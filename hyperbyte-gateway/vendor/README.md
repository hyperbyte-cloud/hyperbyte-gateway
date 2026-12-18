# Vendored Pingora crates

`pingora-core` and `pingora-runtime` 0.9.1, unchanged from crates.io except for
`pingora-thread-affinity.patch`. `Cargo.toml` points at them with `[patch.crates-io]`.

## Why

nginx serves a connection entirely inside one worker. Stock Pingora does not, even with
`work_stealing: false`. It accepts on one runtime and processes on a random one, and it
spawns every HTTP/2 stream, idle-pool watcher and upstream HTTP/2 driver on a random
thread (`pingora_runtime::current_handle()`). Each hand-off is a cross-thread wakeup.

Measured (HTTP/2, one client connection, 12 threads):

| | req per CPU-second | futex calls per request |
|---|---|---|
| stock Pingora, work stealing | ~7–10k | ~3.7 |
| patched, `work_stealing: false` | ~22k | 0 |
| nginx 1.27 | ~29–33k | 0 |

## The patch

- `pingora-runtime`: add `all_handles()`, every thread's handle under a no-steal runtime.
- `services/listening.rs`: run one accept loop per runtime thread, and process each
  accepted connection on the thread that accepted it.
- `apps/mod.rs`, `connectors/mod.rs`, `connectors/http/v2.rs`,
  `protocols/http/v2/client.rs`: `current_handle().spawn` becomes `tokio::spawn`, so
  per-connection work stays on the connection's thread.

On a work-stealing runtime `tokio::spawn` and `current_handle().spawn` are the same, so
the patch changes nothing there. `tests/h2_affinity.rs` fails without it.

- `connectors/mod.rs`: a reused upstream connection is checked against the peer address
  cached in its socket digest instead of a `getpeername` call on every reuse (one
  syscall per request). Proxied and `0.0.0.0` peers keep the original check.
  `tests/h2_affinity.rs::upstream_connections_are_reused_across_requests` fails if the
  check rejects a valid connection. With `tracing` capped at `warn` in release builds:
  +1.5% to +4% HTTP/2 requests per CPU-second on n3.

## Upgrading Pingora

Copy the new crate versions from `~/.cargo/registry/src/*/` over these directories,
re-apply the patch (`patch -p0 < pingora-thread-affinity.patch` from this directory),
and run `cargo test --test h2_affinity`.

- `protocols/l4/stream.rs`: `Stream::set_buffer` is public, so an HTTP/2 connection the
  fast engine hands over (`src/runtime/h2_handoff.rs`) gets the same read and write
  buffers as one Pingora accepted itself.
