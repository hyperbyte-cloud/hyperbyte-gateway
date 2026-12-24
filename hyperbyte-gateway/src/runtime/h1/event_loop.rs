//! One worker: a `mio` poll over its own listener and every connection accepted on it.
//!
//! Only sockets that are ready are touched. Timers are checked once a second.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use mio::{Events, Interest, Poll, Token};
use slab::Slab;

use super::conn::Conn;
use super::pool::{upstream_id, Pool};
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
    let stats = crate::metrics::worker(opts.tls.is_some());
    let mut pool = Pool::new(Arc::clone(&stats));
    let mut scratch = vec![0u8; 64 * 1024];
    let mut next_tick = Instant::now() + TICK;
    let mut accept_pending = false;
    let mut accept_failed = false;
    let mut dead = Vec::new();
    // Connections that stopped with work left: they go on after the others had a turn.
    let mut unfinished: Vec<usize> = Vec::new();
    let mut resume = Vec::new();
    loop {
        let timeout =
            if accept_pending || !unfinished.is_empty() { Duration::ZERO } else { next_tick.saturating_duration_since(Instant::now()) };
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
            let closed = event.is_read_closed() || event.is_error();
            let readable = event.is_readable() || closed;
            let writable = event.is_writable() || event.is_write_closed() || event.is_error();
            let slot = match upstream_id(event.token()) {
                Some(id) => match pool.on_event(id, readable, writable, closed) {
                    Some(owner) => owner,
                    None => continue,
                },
                None => {
                    let slot = event.token().0;
                    if let Some(conn) = conns.get_mut(slot) {
                        conn.client_ready(readable, writable, closed);
                    }
                    slot
                }
            };
            run_conn(
                &mut conns,
                slot,
                |conn| conn.run(poll.registry(), &mut pool, now, &snapshot, &mut scratch),
                &mut dead,
                &mut unfinished,
            );
            close_dead(&mut conns, &mut pool, &mut dead);
        }
        // Taken out first, so that each gets one turn. An event above may have finished one.
        std::mem::swap(&mut resume, &mut unfinished);
        for slot in resume.drain(..) {
            if conns.get(slot).is_some_and(Conn::is_unfinished) {
                run_conn(
                    &mut conns,
                    slot,
                    |conn| conn.run(poll.registry(), &mut pool, now, &snapshot, &mut scratch),
                    &mut dead,
                    &mut unfinished,
                );
                close_dead(&mut conns, &mut pool, &mut dead);
            }
        }
        if accept_pending {
            accept_pending = false;
            for _ in 0..ACCEPT_BATCH {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        stats.accepted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let entry = conns.vacant_entry();
                        let slot = entry.key();
                        match Conn::new(poll.registry(), slot, stream, peer, Arc::clone(opts), now) {
                            Ok(conn) => {
                                entry.insert(conn);
                                run_conn(
                                    &mut conns,
                                    slot,
                                    |conn| conn.run(poll.registry(), &mut pool, now, &snapshot, &mut scratch),
                                    &mut dead,
                                    &mut unfinished,
                                );
                                close_dead(&mut conns, &mut pool, &mut dead);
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
                        // Out of file descriptors, most likely. The connection stays queued and
                        // raises no new event, so try again at the next tick.
                        log::warn!("accept: {err}");
                        accept_pending = false;
                        accept_failed = true;
                        break;
                    }
                }
            }
        }
        if now >= next_tick {
            next_tick = now + TICK;
            accept_pending |= std::mem::take(&mut accept_failed);
            let close_idle = opts.drain.closing_idle();
            for (slot, conn) in conns.iter_mut() {
                if close_idle && conn.is_idle() || !isolate(|| conn.on_tick(poll.registry(), &mut pool, now, &snapshot, &mut scratch)) {
                    dead.push(slot);
                } else if conn.is_unfinished() && !unfinished.contains(&slot) {
                    unfinished.push(slot);
                }
            }
            close_dead(&mut conns, &mut pool, &mut dead);
            pool.expire(now);
        }
        pool.publish(conns.len());
    }
}

/// Run `work` on the client in `slot`, noting it in `dead` when it is finished and in
/// `unfinished` when it needs another turn.
fn run_conn(conns: &mut Slab<Conn>, slot: usize, work: impl FnOnce(&mut Conn) -> bool, dead: &mut Vec<usize>, unfinished: &mut Vec<usize>) {
    let Some(conn) = conns.get_mut(slot) else {
        return;
    };
    if !isolate(|| work(conn)) {
        dead.push(slot);
    } else if conn.is_unfinished() && !unfinished.contains(&slot) {
        unfinished.push(slot);
    }
}

/// Remove finished clients, each with the backend connection it was still using: a client
/// that left mid-exchange leaves that connection in the middle of a message.
fn close_dead(conns: &mut Slab<Conn>, pool: &mut Pool, dead: &mut Vec<usize>) {
    for slot in dead.drain(..) {
        if let Some(id) = conns.remove(slot).upstream() {
            pool.close(id);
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
