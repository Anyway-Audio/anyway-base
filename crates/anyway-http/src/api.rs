// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A listener for an API, safe as it comes (feature `tokio`): every
//! check this crate has is made before a handler runs.
//!
//! [`serve`] accepts on a listener and, for each connection, in this
//! order:
//!
//! 1. **The peer filter** ([`PeerFilter`]): a peer it does not admit is
//!    closed unanswered.
//! 2. **The seats** ([`Seats`]): past its address's share, its IPv6
//!    /64's, or the listener's total, the connection is told 503 and
//!    closed.
//! 3. **The reader** ([`read_unchecked`]): the head and the body under
//!    their bounds and deadlines.
//! 4. **The guard** ([`admit`]): `Host` (with the connection's own
//!    address), `Origin` for writes and for WebSocket upgrades,
//!    `Content-Type`.
//!
//! Only then is the [`Service`] asked, with a [`Request`], a type that
//! only the guard makes. Answers are written in pieces ([`Pieces`]).
//! The parts stay public for a program that must put them together
//! another way; this is the way that forgets none of them.
//!
//! **Who a connection is for** is worked out, not asked, and for each
//! connection: one that came in on a loopback address (a listener bound
//! to loopback, or a wildcard listener reached on 127.0.0.1), and every
//! connection of a listener whose peer filter leaves out the local
//! subnets, is [`Reach::Narrow`] (it takes `localhost`, loopback
//! literals and the listed hosts, and no `.local` name); any other is
//! [`Reach::Lan`].

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::prelude::rust_2024::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::authority::Reach;
use crate::guard::{Cors, Policy, Request, admit};
use crate::head::{Response, encode, reason};
use crate::hosts::HostList;
use crate::io::{Pieces, ReadError, read_unchecked, write_all};
use crate::peers::PeerFilter;
use crate::prefix::canonical;
use crate::seats::{SeatLimits, Seats};

/// How long a connection refused for want of a seat is given to take its
/// 503.
pub const REFUSAL_TIMEOUT: Duration = Duration::from_millis(250);
/// The most refusals for want of a seat being written at once; past it a
/// connection is closed unanswered.
pub const MAX_REFUSALS: usize = 32;
/// The most of a refused connection's request that is read and dropped
/// so that its 503 arrives.
pub const REFUSAL_DRAIN_BYTES: usize = 16 * 1024;

/// What a listener lets in. The defaults: loopback and the local
/// subnets, the default seats, no page (`Cors::Listed` of nothing), no
/// host listed.
#[derive(Clone, Debug, Default)]
pub struct ApiOptions {
    /// Which peers are served at all.
    pub peers: PeerFilter,
    /// How many connections an address, an IPv6 /64 and everybody
    /// together may hold.
    pub seats: SeatLimits,
    /// Which pages may read and write.
    pub cors: Cors,
    /// Hosts served beside the rule's own; changeable while it runs.
    pub hosts: HostList,
}

/// A connection that passed the guard and asked to upgrade to WebSocket,
/// for the service to carry on: the request, the stream (nothing has
/// been answered), and any bytes read past the request.
pub type Upgrade = Box<
    dyn FnOnce(Request, Pieces<TcpStream>, Vec<u8>) -> Pin<Box<dyn Future<Output = ()> + Send>>
        + Send,
>;

/// What answers the requests of a listener.
pub trait Service: Send + Sync + 'static {
    /// The answer to a request that passed every check.
    fn answer(&self, request: &Request, peer: SocketAddr) -> Response;

    /// A WebSocket upgrade that passed every check (the `Origin` rule of
    /// an upgrade included): what carries the connection on, or `None`
    /// when there is no WebSocket at that path (answered 404). The
    /// default has none.
    fn upgrade(&self, request: &Request, peer: SocketAddr) -> Option<Upgrade> {
        let _ = (request, peer);
        None
    }

    /// The answer for a request refused before the service was asked
    /// (by the reader or the guard). The default is the reason as plain
    /// text; an API with error bodies of its own writes them here.
    fn refusal(&self, status: u16, why: &str) -> Response {
        let _ = why;
        Response::error(status)
    }
}

impl<F> Service for F
where
    F: Fn(&Request, SocketAddr) -> Response + Send + Sync + 'static,
{
    fn answer(&self, request: &Request, peer: SocketAddr) -> Response {
        self(request, peer)
    }
}

/// A seat taken, given back when it is dropped.
struct Seat {
    seats: Arc<Mutex<Seats>>,
    ip: std::net::IpAddr,
}

impl Drop for Seat {
    fn drop(&mut self) {
        lock(&self.seats).leave(self.ip);
    }
}

fn lock(seats: &Mutex<Seats>) -> std::sync::MutexGuard<'_, Seats> {
    seats.lock().unwrap_or_else(|e| e.into_inner())
}

/// Serves `listener` until the future is dropped; every connection ends
/// with it. See the module for what is checked, and in which order.
pub async fn serve<S: Service>(listener: TcpListener, options: ApiOptions, service: Arc<S>) {
    // For named peers: narrow. A connection that comes in on a loopback
    // address is narrow whatever is said here (`host_allowed` decides
    // that for each connection, from its local address).
    let narrow = !options.peers.local_subnets;
    let reach = if narrow { Reach::Narrow } else { Reach::Lan };
    let options = Arc::new(options);
    let seats = Arc::new(Mutex::new(Seats::new()));
    let refusing = Arc::new(AtomicUsize::new(0));
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        // Finished connections leave the set.
        while tasks.try_join_next().is_some() {}
        let Ok((stream, peer)) = listener.accept().await else {
            // Out of descriptors, say: wait, do not spin.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let ip = canonical(peer.ip());
        if !options.peers.admits(ip) {
            // Closed unanswered.
            continue;
        }
        if !lock(&seats).take(ip, &options.seats) {
            if refusing.fetch_add(1, Ordering::Relaxed) >= MAX_REFUSALS {
                refusing.fetch_sub(1, Ordering::Relaxed);
                continue;
            }
            let (refusing, service) = (refusing.clone(), service.clone());
            tasks.spawn(async move {
                let mut stream = stream;
                let answer = encode(&service.refusal(503, reason(503)), true);
                // Written, ended, and what the client sent is read for a
                // moment: closed with its request unread, a socket
                // resets, and on Windows the client then loses the
                // answer it was just sent.
                let farewell = async {
                    if write_all(&mut stream, &answer).await && stream.shutdown().await.is_ok() {
                        let mut sink = [0u8; 512];
                        let mut read = 0;
                        while read < REFUSAL_DRAIN_BYTES {
                            match stream.read(&mut sink).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => read += n,
                            }
                        }
                    }
                };
                let _ = tokio::time::timeout(REFUSAL_TIMEOUT, farewell).await;
                refusing.fetch_sub(1, Ordering::Relaxed);
            });
            continue;
        }
        let (options, seats, service) = (options.clone(), seats.clone(), service.clone());
        tasks.spawn(async move {
            // Given back however the connection ends, a panic of the
            // service included.
            let _seat = Seat { seats, ip };
            connection(stream, peer, reach, &options, &*service).await;
        });
    }
}

async fn connection<S: Service>(
    stream: TcpStream,
    peer: SocketAddr,
    reach: Reach,
    options: &ApiOptions,
    service: &S,
) {
    let local = stream.local_addr().ok().map(|a| canonical(a.ip()));
    let mut stream = Pieces::new(stream);
    let mut carry = Vec::new();
    loop {
        let unchecked = match read_unchecked(&mut stream, &mut carry).await {
            Ok(r) => r,
            Err(ReadError::Closed) => return,
            Err(ReadError::Refused(status)) => {
                let answer = encode(&service.refusal(status, reason(status)), true);
                let _ = write_all(&mut stream, &answer).await;
                return;
            }
        };
        let close = unchecked.close;
        // Read for each request: the list may change while this runs.
        let policy = Policy {
            cors: options.cors.clone(),
            reach,
            hosts: options.hosts.to_vec(),
        };
        let request = match admit(unchecked, &policy, local) {
            Ok(request) => request,
            Err(refused) => {
                let answer = encode(&service.refusal(refused.code, refused.reason), true);
                let _ = write_all(&mut stream, &answer).await;
                return;
            }
        };
        if request.websocket_key().is_some() {
            match service.upgrade(&request, peer) {
                Some(upgrade) => upgrade(request, stream, carry).await,
                None => {
                    let answer = encode(&service.refusal(404, reason(404)), true);
                    let _ = write_all(&mut stream, &answer).await;
                }
            }
            return;
        }
        let answer = service.answer(&request, peer);
        if !write_all(&mut stream, &encode(&answer, close)).await || close {
            return;
        }
    }
}

#[cfg(test)]
#[path = "api_tests.rs"]
mod tests;
