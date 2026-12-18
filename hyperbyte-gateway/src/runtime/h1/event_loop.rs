//! One worker: a `mio` poll over its own listener and every connection accepted on it.
//!
//! Only sockets that are ready are touched. Timers are checked once a second.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use mio::{Events, Interest, Poll, Token};
use slab::Slab;

use super::conn::{Conn, TOKENS_PER_CONN};
use super::{net, ServeOptions};
use crate::plan::Plan;

const LISTENER: Token = Token(usize::MAX);
/// Connections accepted per wake, so a burst cannot starve established connections.
const ACCEPT_BATCH: usize = 64;
const TICK: Duration = Duration::from_secs(1);

pub(super) fn run(plan: &ArcSwap<Plan>, port: u16, opts: &Arc<ServeOptions>) -> io::Result<()> {
    let mut poll = Poll::new()?;
    let mut events = Events::with_capacity(1024);
    let mut listener = net::listen_reuse(port)?;
    poll.registry().register(&mut listener, LISTENER, Interest::READABLE)?;
    let mut conns: Slab<Conn> = Slab::new();
    let mut scratch = vec![0u8; 64 * 1024];
    let mut next_tick = Instant::now() + TICK;
    let mut accept_pending = false;
    let mut dead = Vec::new();
    loop {
        let timeout = if accept_pending { Duration::ZERO } else { next_tick.saturating_duration_since(Instant::now()) };
        if let Err(err) = poll.poll(&mut events, Some(timeout)) {
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let now = Instant::now();
        let snapshot = plan.load();
        for event in events.iter() {
            if event.token() == LISTENER {
                accept_pending = true;
                continue;
            }
            let slot = event.token().0 / TOKENS_PER_CONN;
            let sub = event.token().0 % TOKENS_PER_CONN;
            let readable = event.is_readable() || event.is_read_closed() || event.is_error();
            let writable = event.is_writable() || event.is_write_closed() || event.is_error();
            let Some(conn) = conns.get_mut(slot) else {
                continue;
            };
            let alive = isolate(|| conn.on_event(poll.registry(), sub, readable, writable, now, &snapshot, &mut scratch));
            if !alive {
                conns.remove(slot);
            }
        }
        if accept_pending {
            accept_pending = false;
            for _ in 0..ACCEPT_BATCH {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        let entry = conns.vacant_entry();
                        let slot = entry.key();
                        match Conn::new(poll.registry(), slot, stream, peer, Arc::clone(opts), now) {
                            Ok(conn) => {
                                let conn = entry.insert(conn);
                                let alive = isolate(|| conn.on_event(poll.registry(), 0, true, true, now, &snapshot, &mut scratch));
                                if !alive {
                                    conns.remove(slot);
                                }
                            }
                            Err(err) => log::debug!("register: {err}"),
                        }
                        accept_pending = true;
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        accept_pending = false;
                        break;
                    }
                    Err(err) => {
                        log::debug!("accept: {err}");
                        accept_pending = false;
                        break;
                    }
                }
            }
        }
        if now >= next_tick {
            next_tick = now + TICK;
            for (slot, conn) in conns.iter_mut() {
                if !isolate(|| conn.on_tick(poll.registry(), now, &snapshot, &mut scratch)) {
                    dead.push(slot);
                }
            }
            for slot in dead.drain(..) {
                conns.remove(slot);
            }
        }
    }
}

/// Run one connection's work. A panic closes that connection instead of the worker, its
/// listener and every other connection on it.
fn isolate(work: impl FnOnce() -> bool) -> bool {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)) {
        Ok(alive) => alive,
        Err(_) => {
            log::error!("http worker: a connection panicked and was closed");
            false
        }
    }
}
