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
//!    On an HTTPS listener ([`Server::tls`]) a connection has no seat until
//!    its TLS handshake is done. Until then it holds one of
//!    [`MAX_HANDSHAKES`] places, at most [`MAX_HANDSHAKES_PER_ADDRESS`] of
//!    its address, for [`HANDSHAKE_TIMEOUT`] at
//!    most, and a newcomer that finds none takes the oldest of the address
//!    that has the most. So who opens connections and says nothing takes
//!    nobody's seat, and closes its own connections first.
//! 3. **The reader** ([`read_unchecked`]): the head and the body under
//!    their bounds and deadlines.
//! 4. **The guard** ([`admit`]): `Host` (with the connection's own
//!    address), `Origin` for writes and for WebSocket upgrades,
//!    `Content-Type`.
//! 5. **The token**, when the server has an authorizer
//!    (`Server::tls_and_tokens`, feature `auth`).
//!
//! Only then is the [`Service`] asked, with a [`Request`], a type that
//! only the guard makes. Answers are written in pieces ([`Pieces`]).
//! The parts stay public for a program that must put them together
//! another way; this is the way that forgets none of them. [`Server`] is
//! the same with more to say: TLS, and access tokens.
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
use tokio::net::TcpListener;

use crate::authority::Reach;
use crate::conn::Conn;
use crate::guard::{Cors, Policy, Request, admit};
use crate::head::{Response, encode, reason};
use crate::hosts::HostList;
use crate::io::{Pieces, ReadError, read_unchecked, write_all};
use crate::peers::PeerFilter;
use crate::prefix::canonical;
use crate::seats::{SeatLimits, Seats};
#[cfg(feature = "tls")]
use crate::tls::{HANDSHAKE_TIMEOUT, Tls};

/// How long a connection refused for want of a seat is given to take its
/// 503.
pub const REFUSAL_TIMEOUT: Duration = Duration::from_millis(250);
/// The most refusals for want of a seat being written at once; past it a
/// connection is closed unanswered.
pub const MAX_REFUSALS: usize = 32;
/// The most of a refused connection's request that is read and dropped
/// so that its 503 arrives.
pub const REFUSAL_DRAIN_BYTES: usize = 16 * 1024;

/// The most TLS handshakes of one listener at once.
#[cfg(feature = "tls")]
pub const MAX_HANDSHAKES: usize = 64;
/// The most TLS handshakes of one address at once.
#[cfg(feature = "tls")]
pub const MAX_HANDSHAKES_PER_ADDRESS: usize = 16;
/// How long the end of a TLS connection may take to write.
#[cfg(feature = "tls")]
const GOODBYE_TIMEOUT: Duration = Duration::from_millis(250);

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
    dyn FnOnce(Request, Pieces<Conn>, Vec<u8>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send,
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

/// The connections whose TLS handshake is not done, oldest first.
#[cfg(feature = "tls")]
#[derive(Default)]
struct Handshakes {
    places: Vec<(u64, std::net::IpAddr, tokio::task::AbortHandle)>,
    next: u64,
}

/// Which place of `held` (oldest first) a newcomer from `ip` takes: none
/// while there is room, its own address's oldest past its address's share,
/// else the oldest of the address with the most (of equals, the one whose
/// connection is the oldest).
#[cfg(feature = "tls")]
fn makes_room(held: &[std::net::IpAddr], ip: std::net::IpAddr) -> Option<usize> {
    let of = |a: std::net::IpAddr| held.iter().filter(|&&h| h == a).count();
    let crowd = if of(ip) >= MAX_HANDSHAKES_PER_ADDRESS {
        ip
    } else if held.len() >= MAX_HANDSHAKES {
        // min_by_key keeps the first of equals.
        *held.iter().min_by_key(|&&a| std::cmp::Reverse(of(a)))?
    } else {
        return None;
    };
    held.iter().position(|&a| a == crowd)
}

/// Serves `listener`, plain HTTP, until the future is dropped; every
/// connection ends with it. See the module for what is checked, and in
/// which order. The short form of [`Server`].
pub async fn serve<S: Service>(listener: TcpListener, options: ApiOptions, service: Arc<S>) {
    Server::new(options, service).serve(listener).await;
}

/// An API's server: what it lets in, how, and what answers.
///
/// Plain HTTP as [`Server::new`] makes it. For HTTP and HTTPS, make two
/// with the same service, each on a port of its own (BCP-003-01 wants no
/// plain HTTP at all beside its HTTPS).
pub struct Server<S> {
    ctx: Ctx<S>,
    #[cfg(feature = "tls")]
    tls: Option<Tls>,
}

/// What every connection of a server is served with.
struct Ctx<S> {
    options: Arc<ApiOptions>,
    service: Arc<S>,
    reach: Reach,
    /// `Strict-Transport-Security`, when it is sent.
    hsts: Option<String>,
    #[cfg(feature = "auth")]
    authorizer: Option<crate::auth::Authorizer>,
    seats: Arc<Mutex<Seats>>,
    refusing: Arc<AtomicUsize>,
}

impl<S> Clone for Ctx<S> {
    fn clone(&self) -> Ctx<S> {
        Ctx {
            options: self.options.clone(),
            service: self.service.clone(),
            reach: self.reach,
            hsts: self.hsts.clone(),
            #[cfg(feature = "auth")]
            authorizer: self.authorizer.clone(),
            seats: self.seats.clone(),
            refusing: self.refusing.clone(),
        }
    }
}

impl<S: Service> Server<S> {
    /// A server of plain HTTP.
    pub fn new(options: ApiOptions, service: Arc<S>) -> Server<S> {
        Server {
            ctx: Ctx {
                options: Arc::new(options),
                service,
                reach: Reach::Narrow,
                hsts: None,
                #[cfg(feature = "auth")]
                authorizer: None,
                seats: Arc::new(Mutex::new(Seats::new())),
                refusing: Arc::new(AtomicUsize::new(0)),
            },
            #[cfg(feature = "tls")]
            tls: None,
        }
    }

    /// HTTPS, and no plain HTTP.
    #[cfg(feature = "tls")]
    pub fn tls(mut self, tls: Tls) -> Server<S> {
        self.ctx.hsts = tls.hsts().value();
        self.tls = Some(tls);
        self
    }

    /// HTTPS, and every request needs an access token that allows it
    /// (AMWA IS-10; see [`crate::auth`]). There is no way to ask for
    /// tokens on plain HTTP: who listens to one could use it.
    #[cfg(feature = "auth")]
    pub fn tls_and_tokens(self, tls: Tls, authorizer: crate::auth::Authorizer) -> Server<S> {
        let mut server = self.tls(tls);
        server.ctx.authorizer = Some(authorizer);
        server
    }

    /// Serves `listener` until the future is dropped; every connection
    /// ends with it.
    pub async fn serve(self, listener: TcpListener) {
        let mut ctx = self.ctx;
        // For named peers: narrow. A connection that comes in on a loopback
        // address is narrow whatever is said here (`host_allowed` decides
        // that for each connection, from its local address).
        let narrow = !ctx.options.peers.local_subnets;
        ctx.reach = if narrow { Reach::Narrow } else { Reach::Lan };
        #[cfg(feature = "tls")]
        let handshakes = Arc::new(Mutex::new(Handshakes::default()));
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
            if !ctx.options.peers.admits(ip) {
                // Closed unanswered.
                continue;
            }
            #[cfg(feature = "tls")]
            if let Some(tls) = &self.tls {
                let (ctx, tls, waiting) = (ctx.clone(), tls.clone(), handshakes.clone());
                // Locked until the place is noted: the task gives it back
                // under the same lock, so never before it was taken.
                let mut held = handshakes.lock().unwrap_or_else(|e| e.into_inner());
                let of: Vec<_> = held.places.iter().map(|p| p.1).collect();
                if let Some(i) = makes_room(&of, ip) {
                    held.places.remove(i).2.abort();
                }
                let id = held.next;
                held.next += 1;
                let task = tasks.spawn(async move {
                    let shaken = tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)).await;
                    waiting
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .places
                        .retain(|p| p.0 != id);
                    if let Ok(Ok(stream)) = shaken {
                        seated(stream, peer, ctx).await;
                    }
                });
                held.places.push((id, ip, task));
                continue;
            }
            // A seat, or a place among the refusals, before there is a
            // task: a flood costs no more than its accepts.
            match Place::take(&ctx, ip) {
                Some(place) => {
                    let ctx = ctx.clone();
                    tasks.spawn(async move { place.serve(stream.into(), peer, &ctx).await });
                }
                None => continue,
            }
        }
    }
}

/// A connection past its handshake: seated and served, or told 503.
#[cfg(feature = "tls")]
async fn seated<S: Service>(stream: Conn, peer: SocketAddr, ctx: Ctx<S>) {
    if let Some(place) = Place::take(&ctx, canonical(peer.ip())) {
        place.serve(stream, peer, &ctx).await;
    }
}

/// What a connection was given: a seat, or the time to be told there is
/// none. Given back however the connection ends, a panic of the service
/// included.
enum Place {
    Seat(#[allow(dead_code, reason = "held for its Drop")] Seat),
    Refusal(#[allow(dead_code, reason = "held for its Drop")] Refusing),
}

/// One of the refusals being written.
struct Refusing(Arc<AtomicUsize>);

impl Drop for Refusing {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Place {
    /// `None`: nothing left, not even for a refusal; to be closed
    /// unanswered.
    fn take<S>(ctx: &Ctx<S>, ip: std::net::IpAddr) -> Option<Place> {
        if lock(&ctx.seats).take(ip, &ctx.options.seats) {
            let seats = ctx.seats.clone();
            return Some(Place::Seat(Seat { seats, ip }));
        }
        let before = ctx.refusing.fetch_add(1, Ordering::Relaxed);
        let refusing = Refusing(ctx.refusing.clone());
        (before < MAX_REFUSALS).then_some(Place::Refusal(refusing))
    }

    async fn serve<S: Service>(self, stream: Conn, peer: SocketAddr, ctx: &Ctx<S>) {
        match &self {
            Place::Seat(_) => connection(stream, peer, ctx).await,
            Place::Refusal(_) => turned_away(stream, ctx).await,
        }
    }
}

/// Tells a connection that there is no seat for it.
async fn turned_away<S: Service>(mut stream: Conn, ctx: &Ctx<S>) {
    // Written, ended, and what the client sent is read for a
    // moment: closed with its request unread, a socket
    // resets, and on Windows the client then loses the
    // answer it was just sent.
    let farewell = async {
        let answer = ctx.service.refusal(503, reason(503));
        if ctx.send(&mut stream, answer, true).await && stream.shutdown().await.is_ok() {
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
}

impl<S: Service> Ctx<S> {
    /// Writes an answer, with what every answer of this server has.
    async fn send<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        stream: &mut W,
        mut answer: Response,
        close: bool,
    ) -> bool {
        if let Some(hsts) = &self.hsts {
            let hsts = ("Strict-Transport-Security", hsts.clone());
            answer.headers.push(hsts);
        }
        write_all(stream, &encode(&answer, close)).await
    }
}

async fn connection<S: Service>(stream: Conn, peer: SocketAddr, ctx: &Ctx<S>) {
    let local = stream.local_addr().ok().map(|a| canonical(a.ip()));
    let mut stream = Pieces::new(stream);
    let Some((request, carry)) = requests(&mut stream, peer, local, ctx).await else {
        // A TLS connection says that it ends, so that its client can tell
        // the end of an answer from one cut short.
        #[cfg(feature = "tls")]
        if stream.get_ref().is_tls() {
            let _ = tokio::time::timeout(GOODBYE_TIMEOUT, stream.shutdown()).await;
        }
        return;
    };
    match ctx.service.upgrade(&request, peer) {
        Some(upgrade) => upgrade(request, stream, carry).await,
        None => {
            let answer = ctx.service.refusal(404, reason(404));
            ctx.send(&mut stream, answer, true).await;
            #[cfg(feature = "tls")]
            if stream.get_ref().is_tls() {
                let _ = tokio::time::timeout(GOODBYE_TIMEOUT, stream.shutdown()).await;
            }
        }
    }
}

/// Answers the requests of a connection until it ends (`None`), or until
/// one that passed every check asks for a WebSocket.
async fn requests<S: Service>(
    stream: &mut Pieces<Conn>,
    peer: SocketAddr,
    local: Option<std::net::IpAddr>,
    ctx: &Ctx<S>,
) -> Option<(Request, Vec<u8>)> {
    let mut carry = Vec::new();
    loop {
        let unchecked = match read_unchecked(stream, &mut carry).await {
            Ok(r) => r,
            Err(ReadError::Closed) => return None,
            Err(ReadError::Refused(status)) => {
                let answer = ctx.service.refusal(status, reason(status));
                ctx.send(stream, answer, true).await;
                return None;
            }
        };
        let close = unchecked.close;
        // Read for each request: the list may change while this runs.
        let policy = Policy {
            cors: ctx.options.cors.clone(),
            reach: ctx.reach,
            hosts: ctx.options.hosts.to_vec(),
        };
        let request = match admit(unchecked, &policy, local) {
            Ok(request) => request,
            Err(refused) => {
                let answer = ctx.service.refusal(refused.code, refused.reason);
                ctx.send(stream, answer, true).await;
                return None;
            }
        };
        #[cfg(feature = "auth")]
        let request = match &ctx.authorizer {
            None => request,
            Some(authorizer) => match authorizer.authorize(request, peer, &policy.cors).await {
                Ok(request) => request,
                Err(denied) => {
                    let mut answer = ctx.service.refusal(denied.status, denied.reason);
                    answer.headers.extend(denied.headers);
                    ctx.send(stream, answer, true).await;
                    return None;
                }
            },
        };
        if request.websocket_key().is_some() {
            return Some((request, carry));
        }
        let answer = ctx.service.answer(&request, peer);
        if !ctx.send(stream, answer, close).await || close {
            return None;
        }
    }
}

#[cfg(test)]
#[path = "api_tests.rs"]
mod tests;
