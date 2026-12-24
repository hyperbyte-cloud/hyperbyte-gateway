# Vendored Pingora crates

`pingora-core`, `pingora-runtime` and `pingora-proxy` 0.9.1, unchanged from crates.io
except for `pingora-thread-affinity.patch` (the first two) and `pingora-proxy.patch`, and
without the examples and benchmarks of `pingora-proxy`. `Cargo.toml` points at them with
`[patch.crates-io]`.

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

- `protocols/http/v2/server.rs`: the write timeout runs while an HTTP/2 client takes
  nothing, not over a whole block of the body, which would also end clients that are only
  slow. `tests/h2_clients.rs::a_slow_reader_gets_everything` fails without it.

- `protocols/http/v2/server.rs`: the idle timeout is one timer that looks, when it runs out,
  whether there were requests since. Stock Pingora wakes the connection's task and sets a
  new timer after every request. A connection is closed after one to two idle timeouts.
- `protocols/http/v1/body.rs`: the buffer for a response body starts at the size of what
  came with the header, not always at 64 KiB. With borrowed headers in `request_filter`,
  2.9% fewer user instructions per small HTTP/2 request.

## pingora-proxy.patch

Changes to the HTTP/1 backend loop in `proxy_h1.rs`. `tests/every_way.rs` fails
without each of them.

- A WebSocket closed after its handshake when the backend's 101 was read before the end of
  the request, which then counted as the end of the tunnel (cloudflare/pingora issues 946,
  1050 and 1142, open at the time of writing). Drop this once a release has a fix.
- The read timeout ran while the client was still sending its request. It is now the client's
  timeout until then (60 s, or the read timeout if longer), and its error the client's.
- An answer without a length, from a backend that hung up during the request, was passed on
  as complete.

## Upgrading Pingora

Copy the new crate versions from `~/.cargo/registry/src/*/` over these directories,
re-apply the patch (`patch -p0 < pingora-thread-affinity.patch` from this directory),
and run `cargo test --test h2_affinity`.

- `protocols/l4/stream.rs`: `Stream::set_buffer` is public, so an HTTP/2 connection the
  fast engine hands over (`src/runtime/h2_handoff.rs`) gets the same read and write
  buffers as one Pingora accepted itself.
