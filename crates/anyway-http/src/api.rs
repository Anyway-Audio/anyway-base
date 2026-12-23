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
//! 2. **The seats** ([`SeatLimits`]): past its address's share the
//!    connection is told 503 and closed. With its IPv6 /64's or the
//!    listener's all taken, the connection that has waited longest for a
//!    request gives its seat up, if the rule below allows; else 503.
//!    On an HTTPS listener ([`Server::tls`]) a connection has no seat until
//!    its TLS handshake is done. Until then it holds one of
//!    [`Limits::waiting`] places, at most [`Limits::waiting_per_address`] of
//!    its address, while it sends its first message, waits for its turn
//!    ([`crate::tls`]: so many handshakes begin in a second) and does the
//!    handshake, each in its time. With none left, one whose client is
//!    slow is closed for the newcomer, or one of the address that has the
//!    most, if that is two more than the newcomer's; else the newcomer is.
//!    An address that was served lately goes before strangers, but holds
//!    its places by the same rule. Loopback has [`Limits::waiting_loopback`]
//!    of its own. So who opens connections and says nothing takes nobody's
//!    seat.
//! 3. **The reader** ([`crate::io::read_unchecked`]): the head and the body
//!    under their bounds and deadlines.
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
//! **Who gives a seat up.** A kept-alive connection that says nothing
//! would keep a newcomer out until it times out. So one is closed for the
//! newcomer: of the address that holds the most seats, the connection that
//! has waited longest for a request. But only
//!
//! - when that address holds at least two more than the newcomer's: an
//!   address's only connection is never taken, or strangers with many
//!   addresses could throw everybody out. An IPv6 /64 counts as 16
//!   addresses here, since a machine gives itself as many as it likes, but
//!   a plant may have all of its machines in one; for a newcomer of the
//!   same /64 its addresses count;
//! - when it has waited [`IDLE_PROTECTED`], so that a client that has just
//!   connected has time to ask;
//! - from an address that holds fewer than 8, [`EVICTIONS_PER_SECOND`]
//!   times in a second for one newcomer's address (an IPv6 /64 counts as
//!   16) and 16 times that for all newcomers together that hold no seat,
//!   and again for all that hold some. From one that holds 8 or more there
//!   is no such limit;
//! - and never while its request is being answered, nor once it is a
//!   WebSocket.
//!
//! A connection waits until the first byte of a request. From then on it
//! has the reader's deadlines ([`crate::io::READ_TIMEOUT`] for the head,
//! again for the body), and gives its seat up, by the same rules, only if
//! no connection that waits can: first one whose head was not whole after
//! that second, or of whose body nothing came for one; last one whose body
//! still comes after two. So neither a byte and then silence nor a byte now
//! and then is a way to keep seats. It is told 503.
//!
//! **Loopback has seats of its own** ([`Server::loopback_seats`]), which
//! no other address gets, so that the machine's own page and tools are let
//! in when others have taken all the rest. What counts is the address of
//! the peer, never what a header says: behind a proxy on the same machine
//! everybody is loopback.
//!
//! **WebSockets** may hold half of the seats, [`WEBSOCKETS_PER_ADDRESS`] of
//! one address, and those of one IPv6 /64 half of that half
//! ([`Server::websockets`]), since none is ever taken from them. One more
//! is told 503 with the reason. A program can read it, but a browser tells
//! its page only that the WebSocket failed: so it is counted
//! ([`Counts::websockets`]), and the program is told for its log
//! ([`Server::websocket_refusals`]).
//!
//! What stays possible: some 270 addresses, 16 of them with WebSockets and
//! the others with one connection each, keep newcomers out for as long as
//! they come back ([`crate::io::IDLE_TIMEOUT`]).
//!
//! **Where the service runs.** [`Service::answer`] and [`Service::upgrade`]
//! are called on the runtime's blocking threads, at most
//! [`Limits::handlers`] at once, so they may wait for a lock or write a file.
//! The others wait, and addresses take turns: the next is a request of the
//! one that has had none for the longest (an IPv6 /64 counts as 16).
//! One that panics is a 500, and its connection ends. When the client goes,
//! or the server is dropped, a call that has begun runs to its end: a
//! thread cannot be stopped safely, so there is no limit on its time. One
//! that has run for [`HANDLER_SLOW`] is counted ([`Counts::slow_now`]).
//! While every place is held by such a one the service hangs: that is
//! reported once ([`Server::slow_handlers`]), and every request, also one
//! that waits for its turn, is answered 503 at once, until one ends. So a
//! request that a client may make, and whose answer can really take 5 s,
//! lets any client that makes 16 of them have everybody told 503: give
//! such work a place of its own and answer at once (202, say), or raise
//! both numbers.
//!
//! **What was turned away** is counted: [`Server::counters`].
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
use std::sync::Arc;
#[cfg(feature = "tls")]
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
#[cfg(feature = "tls")]
use tokio::net::TcpStream;

use crate::authority::Reach;
use crate::conn::Conn;
use crate::guard::{Cors, Policy, Request, admit};
pub use crate::handlers::SlowHandler;
use crate::handlers::{Handlers, Turn, told_path};
use crate::head::{Response, encode, encode_head, reason};
use crate::hosts::HostList;
use crate::io::{NO_MEMORY, Pieces, ROOM_WITHIN, Stop, Went, read_within, write_all, write_within};
pub use crate::limits::Limits;
use crate::limits::{FREE_ANSWER_BYTES, ONE_PIECE_BYTES, refusals};
use crate::peers::PeerFilter;
pub use crate::places::SocketLimit;
use crate::places::{Eviction, Places, Seat, Sockets};
use crate::pot::{Hold, Pot};
use crate::prefix::canonical;
use crate::seats::SeatLimits;
#[cfg(feature = "tls")]
use crate::tls::{HANDSHAKE_TIMEOUT, TURN_TIMEOUT, Tls, first_message};

/// How long a connection refused for want of a seat is given to take its
/// 503.
pub const REFUSAL_TIMEOUT: Duration = Duration::from_millis(250);
/// The most refusals for want of a seat being written at once; past it a
/// connection is closed unanswered. With few seats a quarter of them, and
/// at least 4.
pub const MAX_REFUSALS: usize = 32;
/// The most of a refused connection's request that is read and dropped
/// so that its 503 arrives.
pub const REFUSAL_DRAIN_BYTES: usize = 16 * 1024;

/// How long a connection must have waited for a request before it may be
/// closed for a newcomer: time for a client that has just connected, or has
/// just had an answer, to ask ([`Server::evictions`]).
pub const IDLE_PROTECTED: Duration = Duration::from_secs(1);
/// The most connections of addresses that hold only a few that are closed
/// in one second for the newcomers of one address ([`Server::evictions`]).
pub const EVICTIONS_PER_SECOND: u32 = 4;
/// The most WebSockets of one address ([`Server::websockets`]).
pub const WEBSOCKETS_PER_ADDRESS: usize = 16;
/// How often refused WebSockets are told of ([`Server::websocket_refusals`]).
pub const REFUSALS_TOLD_EVERY: Duration = Duration::from_secs(10);
/// How long an answer of the service may take before it is counted as slow
/// ([`Counts::slow`], [`Server::slow_handlers`]).
pub const HANDLER_SLOW: Duration = Duration::from_secs(5);

/// The default of [`Limits::handlers`].
pub const MAX_HANDLERS: usize = 16;
/// The default of [`Limits::waiting`].
pub const MAX_HANDSHAKES: usize = 256;
/// The default of [`Limits::waiting_per_address`]: as many as an address
/// has seats by default.
pub const MAX_HANDSHAKES_PER_ADDRESS: usize = 64;
/// The default of [`Limits::waiting_loopback`].
pub const LOOPBACK_HANDSHAKES: usize = MAX_HANDSHAKES_PER_ADDRESS;
/// How long a client's first message may take before its connection's place
/// goes to a newcomer that finds none: some round trips of a LAN. (For the
/// rest of the handshake: [`crate::tls`].)
#[cfg(feature = "tls")]
const HELLO_PROTECTED: Duration = Duration::from_millis(250);
/// How long the end of a TLS connection may take to write.
const GOODBYE_TIMEOUT: Duration = Duration::from_millis(250);
/// How long the last answer of a connection is given to arrive: what its
/// client still sends is read and dropped until it closes, as unread bytes
/// would make the system reset the connection, and the answer be lost.
const LINGER: Duration = Duration::from_secs(1);
/// How long a change waits for room for its answer: longer than it takes
/// until one whose client takes nothing gives way.
const CHANGE_ROOM_WITHIN: Duration = Duration::from_secs(2);
/// What is held for the head of an answer of which the service said the
/// body.
const CHANGE_HEAD_BYTES: usize = 1024;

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
    /// The answer to a request that passed every check. May block (see
    /// the module). It must change nothing for a `GET`, `HEAD` or `OPTIONS`:
    /// the client of one can be told 503 afterwards ([`Limits::answers`]).
    fn answer(&self, request: &Request, peer: SocketAddr) -> Response;

    /// The longest body the answer to this request may have, in bytes, where
    /// that is not [`Limits::answer_to_change`]. Asked before
    /// [`Service::answer`] for anything but a `GET`, `HEAD` or `OPTIONS`, so
    /// that nothing is changed whose answer finds no room (503) or is too
    /// long to be sent at all (413). An API that answers with what it was
    /// sent says the length of [`Request::body`] and what it adds. Called on
    /// the connection's task: it must not block.
    fn longest_answer(&self, request: &Request) -> Option<usize> {
        let _ = request;
        None
    }

    /// A WebSocket upgrade that passed every check (the `Origin` rule of
    /// an upgrade included): what carries the connection on, or `None`
    /// when there is no WebSocket at that path (answered 404). The
    /// default has none. It must change nothing: only what it returns runs
    /// for a client that is told of it.
    fn upgrade(&self, request: &Request, peer: SocketAddr) -> Option<Upgrade> {
        let _ = (request, peer);
        None
    }

    /// The answer for a request refused before the service was asked
    /// (by the reader or the guard). The default is the reason as plain
    /// text; an API with error bodies of its own writes them here. Called
    /// on the connection's task: it must not block.
    fn refusal(&self, status: u16, why: &str) -> Response {
        let mut answer = Response::error(status);
        answer.body = why.as_bytes().to_vec();
        answer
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

/// What a server has turned away since it was made: a handle, cheap to
/// clone, to read while the server runs ([`Server::counters`]).
#[derive(Clone)]
pub struct Counters {
    counting: Arc<Counting>,
    handlers: Handlers,
}

impl std::fmt::Debug for Counters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.read().fmt(f)
    }
}

#[derive(Debug, Default)]
struct Counting {
    peers: AtomicU64,
    seats: AtomicU64,
    requests: AtomicU64,
    bodies: AtomicU64,
    answers: AtomicU64,
    long_answers: AtomicU64,
    cut: AtomicU64,
    websockets: AtomicU64,
    evicted: AtomicU64,
    handshakes: AtomicU64,
}

/// What [`Counters`] read at one time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Counts {
    /// Connections closed unanswered, as the peer filter does not admit
    /// their address.
    pub peers: u64,
    /// Connections that got no seat (503, or closed unanswered).
    pub seats: u64,
    /// Requests refused before the service was asked: by the reader, the
    /// guard, for want of a token that allows them, or because the service
    /// hangs.
    pub requests: u64,
    /// Those of them told 503 for want of memory for their body
    /// ([`Limits::bodies`]).
    pub bodies: u64,
    /// Requests told 503 for want of memory for their answer
    /// ([`Limits::answers`]). Of these the service was asked only for a
    /// `GET`, `HEAD` or `OPTIONS`.
    pub answers: u64,
    /// Answers longer than [`Limits::answer`], or than the service said for
    /// a change: a client was told 500, or for a change the status without
    /// the body. A fault of the service or of the limit, not a client's.
    pub long_answers: u64,
    /// Answers cut before their end, as the client took too little for too
    /// long or others wanted the memory ([`Limits::answers`]).
    pub cut: u64,
    /// WebSockets refused because there were as many as there may be.
    pub websockets: u64,
    /// Connections waiting for a request that were closed for a newcomer.
    pub evicted: u64,
    /// Connections whose TLS handshake failed or took too long, that found
    /// no place to wait for one, or gave theirs to a newcomer.
    pub handshakes: u64,
    /// Answers of the service that took, or have by now taken, longer than
    /// [`HANDLER_SLOW`] (or as [`Server::slow_handlers`] says).
    pub slow: u64,
    /// Those of them that run now. This one can go down.
    pub slow_now: u64,
}

impl Counts {
    /// All that was refused: peers, seats, requests, WebSockets and
    /// handshakes.
    pub fn refused(&self) -> u64 {
        self.peers + self.seats + self.requests + self.answers + self.websockets + self.handshakes
    }
}

impl Counters {
    /// The counts now.
    pub fn read(&self) -> Counts {
        let of = |n: &AtomicU64| n.load(Ordering::Relaxed);
        let (slow_now, slow) = self.handlers.slow();
        Counts {
            peers: of(&self.counting.peers),
            seats: of(&self.counting.seats),
            requests: of(&self.counting.requests),
            bodies: of(&self.counting.bodies),
            answers: of(&self.counting.answers),
            long_answers: of(&self.counting.long_answers),
            cut: of(&self.counting.cut),
            websockets: of(&self.counting.websockets),
            evicted: of(&self.counting.evicted),
            handshakes: of(&self.counting.handshakes),
            slow,
            slow_now,
        }
    }
}

fn count(n: &AtomicU64) {
    n.fetch_add(1, Ordering::Relaxed);
}

/// The connections whose TLS handshake is not done, oldest first.
#[cfg(feature = "tls")]
#[derive(Default)]
struct Handshakes {
    places: Vec<Shaking>,
    next: u64,
}

#[cfg(feature = "tls")]
struct Shaking {
    id: u64,
    ip: std::net::IpAddr,
    phase: Phase,
    /// Since when it is in it.
    since: tokio::time::Instant,
    /// Its address was served lately ([`crate::tls`]).
    known: bool,
    task: tokio::task::AbortHandle,
}

/// What a connection whose handshake is not done waits for.
#[cfg(feature = "tls")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Its client's first message.
    Hello,
    /// Its turn.
    Turn,
    /// The rest of the handshake, whose turn it is.
    Rest,
}

/// Where a newcomer among the [`Handshakes`] goes.
#[cfg(feature = "tls")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Room {
    Free,
    /// The place of this one, which is closed.
    Of(usize),
    /// Nowhere: it is closed itself.
    None,
}

/// What [`room`] looks at of one of the [`Handshakes`].
#[cfg(feature = "tls")]
#[derive(Clone, Copy)]
struct Held {
    ip: std::net::IpAddr,
    known: bool,
    /// Nothing, or not all of its first message, has come.
    silent: bool,
    /// It has had its turn: what that cost is spent.
    turned: bool,
    /// Its client has been waited for longer than it should take.
    slow: bool,
}

/// Room for a newcomer from `ip` among `held`, oldest first. Loopback has
/// places of its own, and nobody else gets them. (`docs/design/http-tls.md`,
/// "Who may take what from whom", has the rule beside the others'.)
///
/// - Past its address's share: the place of the oldest there that is silent
///   or slow, else none: who asked first is before who asks now.
/// - With every place taken, or half of them by the newcomer's IPv6 /64 (and
///   then of that /64 only): the place of one that is slow, a stranger's
///   first, the oldest of the host that has the most.
/// - Else the latest of the host that has the most, whether it is known or
///   not, if that is two more than the newcomer's has.
/// - Else, for a known address that has none, the latest stranger's.
///
/// A host is an address, and an IPv6 /64 counts as 16 of them; within the
/// newcomer's own /64 its addresses are weighed. The only place of a host whose client answers is
/// so taken by nobody, but a stranger's for the first of a known address.
/// One that has had its turn gives way only when it is slow.
#[cfg(feature = "tls")]
fn room(limits: &Limits, held: &[Held], ip: std::net::IpAddr, known: bool) -> Room {
    use crate::prefix::{ipv6_subnet, neighbours, one_host};
    use std::cmp::Reverse;
    let local = ip.is_loopback();
    let ours = || {
        let all = held.iter().enumerate();
        all.filter(move |(_, h)| h.ip.is_loopback() == local)
    };
    let mut addresses = std::collections::HashMap::new();
    let mut hosts = std::collections::HashMap::new();
    for (_, h) in ours() {
        *addresses.entry(h.ip).or_insert(0usize) += 1;
        *hosts.entry(one_host(h.ip)).or_insert(0usize) += 1;
    }
    let of_address = |ip| addresses.get(&ip).copied().unwrap_or(0);
    let of_host = |ip| hosts.get(&one_host(ip)).copied().unwrap_or(0);
    let same = |h: &Held| neighbours(h.ip, ip);
    let mine = of_address(ip);
    // What another has, and what the newcomer has to be weighed with it.
    let weigh = |h: &Held| match same(h) {
        true => (of_address(h.ip), mine),
        false => (of_host(h.ip), of_host(ip)),
    };
    if mine >= limits.waiting_per_address {
        let slow = ours().find(|(_, h)| h.ip == ip && (h.silent || h.slow));
        return slow.map_or(Room::None, |(i, _)| Room::Of(i));
    }
    let most = match local {
        true => limits.waiting_loopback,
        false => limits.waiting,
    };
    let near = ours().filter(|(_, h)| same(h)).count();
    let crowded = !local && ipv6_subnet(ip).is_some() && near >= most / 2;
    if ours().count() < most && !crowded {
        return Room::Free;
    }
    let may = || ours().filter(|(_, h)| !crowded || same(h));
    let slow = may().filter(|(_, h)| h.slow);
    // min_by_key keeps the first of equals: the oldest.
    let slow = slow.min_by_key(|(_, h)| (h.known, Reverse((weigh(h).0, of_address(h.ip)))));
    if let Some((i, _)) = slow {
        return Room::Of(i);
    }
    let waits = || may().filter(|(_, h)| !h.turned);
    let crowd = waits().filter(|(_, h)| {
        let (theirs, mine) = weigh(h);
        theirs >= mine + 2
    });
    // max_by_key keeps the last of equals: the latest.
    let crowd = crowd.max_by_key(|(_, h)| (weigh(h).0, of_address(h.ip), !h.known));
    if let Some((i, _)) = crowd {
        return Room::Of(i);
    }
    let stranger = waits().filter(|(_, h)| known && mine == 0 && !h.known);
    stranger
        .max_by_key(|(i, _)| *i)
        .map_or(Room::None, |(i, _)| Room::Of(i))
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
    /// As [`Server::handlers`] was told.
    handlers: Option<usize>,
    #[cfg(feature = "tls")]
    tls: Option<Tls>,
}

/// What every connection of a server is served with.
struct Ctx<S> {
    options: Arc<ApiOptions>,
    limits: Limits,
    service: Arc<S>,
    reach: Reach,
    /// `Strict-Transport-Security`, when it is sent.
    hsts: Option<String>,
    /// Told of who was served, on an HTTPS listener.
    #[cfg(feature = "tls")]
    turns: Option<crate::turns::Turns>,
    #[cfg(feature = "auth")]
    authorizer: Option<crate::auth::Authorizer>,
    places: Places,
    eviction: Eviction,
    sockets: Sockets,
    refusals: Told<WebSocketRefused>,
    lost: [Told<LostAnswer>; 3],
    /// The service's answers being worked out.
    handlers: Handlers,
    /// What the bodies of requests take.
    bodies: Pot,
    /// What the service's answers to reads take while they are sent.
    reads: Pot,
    /// And those to changes, from before the service is asked.
    changes: Pot,
    refusing: Arc<AtomicUsize>,
    counters: Arc<Counting>,
}

impl<S> Clone for Ctx<S> {
    fn clone(&self) -> Ctx<S> {
        Ctx {
            options: self.options.clone(),
            limits: self.limits,
            service: self.service.clone(),
            reach: self.reach,
            hsts: self.hsts.clone(),
            #[cfg(feature = "tls")]
            turns: self.turns.clone(),
            #[cfg(feature = "auth")]
            authorizer: self.authorizer.clone(),
            places: self.places.clone(),
            eviction: self.eviction,
            sockets: self.sockets,
            refusals: self.refusals.clone(),
            lost: self.lost.clone(),
            handlers: self.handlers.clone(),
            bodies: self.bodies.clone(),
            reads: self.reads.clone(),
            changes: self.changes.clone(),
            refusing: self.refusing.clone(),
            counters: self.counters.clone(),
        }
    }
}

impl<S: Service> Server<S> {
    /// A server of plain HTTP.
    pub fn new(options: ApiOptions, service: Arc<S>) -> Server<S> {
        let limits = Limits::default();
        Server {
            ctx: Ctx {
                options: Arc::new(options),
                limits,
                service,
                reach: Reach::Narrow,
                hsts: None,
                #[cfg(feature = "tls")]
                turns: None,
                #[cfg(feature = "auth")]
                authorizer: None,
                places: Places::default(),
                eviction: Eviction {
                    after: IDLE_PROTECTED,
                    per_second: EVICTIONS_PER_SECOND,
                    loopback: None,
                },
                sockets: Sockets {
                    most: None,
                    per_address: WEBSOCKETS_PER_ADDRESS,
                },
                refusals: Told::default(),
                lost: Default::default(),
                handlers: Handlers::new(limits.handlers, HANDLER_SLOW),
                bodies: limits.bodies_pot(),
                reads: limits.reads_pot(),
                changes: limits.changes_pot(),
                refusing: Arc::new(AtomicUsize::new(0)),
                counters: Arc::default(),
            },
            handlers: None,
            #[cfg(feature = "tls")]
            tls: None,
        }
    }

    /// What the server may hold at once. [`Server::memory`] says what that
    /// comes to.
    pub fn limits(mut self, limits: Limits) -> Server<S> {
        if let Some(seats) = limits.seats {
            Arc::make_mut(&mut self.ctx.options).seats = seats;
        }
        self.ctx.limits = limits;
        self.limited()
    }

    /// How many answers of the service are worked out at once, at least 1.
    /// It goes before [`Limits::handlers`], whichever is given first. Each
    /// has a thread of the runtime's blocking pool, with its stack, while it
    /// runs.
    pub fn handlers(mut self, most: usize) -> Server<S> {
        self.handlers = Some(most);
        self.limited()
    }

    fn limited(mut self) -> Server<S> {
        let ctx = &mut self.ctx;
        if let Some(most) = self.handlers {
            ctx.limits.handlers = most;
        }
        ctx.handlers.set_most(ctx.limits.handlers);
        ctx.bodies = ctx.limits.bodies_pot();
        ctx.reads = ctx.limits.reads_pot();
        ctx.changes = ctx.limits.changes_pot();
        self
    }

    /// The most memory this server holds, in bytes, as it is set up now,
    /// with TLS; without it, less. Worked out from what a connection was
    /// measured to take on a 64-bit machine. **Not in it**: the stacks of
    /// the threads the service runs on, the system's socket buffers, what a
    /// WebSocket's program holds, answers of [`Service::refusal`] that are
    /// longer than a line, and what the service holds beside the answers it
    /// gives: a buffer that grows while an answer is written into it takes
    /// up to three times the answer for a moment.
    pub fn memory(&self) -> usize {
        self.ctx.limits.memory(&self.ctx.options.seats)
    }

    /// Calls the service's answers slow once they have run for `after`
    /// (default [`HANDLER_SLOW`]), and has `report` told, for the
    /// program's log, when **every** place is held by a slow one: the
    /// service hangs, and requests are answered 503 until one ends. Told
    /// once, with what they were asked, when the first request finds it
    /// so; again only after one has ended. Called on a connection's task:
    /// it must not block.
    ///
    /// A program should give one: without it only [`Counts::slow_now`]
    /// shows that the service hangs.
    pub fn slow_handlers(
        mut self,
        after: Duration,
        report: impl Fn(&[SlowHandler]) + Send + Sync + 'static,
    ) -> Server<S> {
        self.ctx.handlers.set_slow(after, Arc::new(report));
        self
    }

    /// When a connection that waits for a request may be closed for a
    /// newcomer: once it has waited `after` (default [`IDLE_PROTECTED`]),
    /// and, where its address holds only a few, at most `per_second` in one
    /// second for the newcomers of one address (default
    /// [`EVICTIONS_PER_SECOND`]; for all together 16 times that, twice: see the module). With 0
    /// none ever is: with every seat taken a newcomer is told 503.
    pub fn evictions(mut self, after: Duration, per_second: u32) -> Server<S> {
        self.ctx.eviction.after = after;
        self.ctx.eviction.per_second = per_second;
        self
    }

    /// How many of the seats only loopback gets (default 4, but never more
    /// than one in eight of them all). It may take the others' too. At
    /// least one stays for the others.
    pub fn loopback_seats(mut self, own: usize) -> Server<S> {
        self.ctx.eviction.loopback = Some(own);
        self
    }

    /// The most WebSockets: `most` in all (default half of the seats), and
    /// `per_address` of one address (default [`WEBSOCKETS_PER_ADDRESS`]).
    /// One IPv6 /64 may have half of `most`, as a LAN is commonly one.
    /// One more is told 503 before the service is asked. Loopback's are
    /// counted apart, as many again, so that others' never keep the
    /// machine's own page out.
    ///
    /// A WebSocket keeps its seat until it ends, whoever waits for one:
    /// without a limit a few addresses could take them all.
    pub fn websockets(mut self, most: usize, per_address: usize) -> Server<S> {
        self.ctx.sockets = Sockets {
            most: Some(most),
            per_address,
        };
        self
    }

    /// Has `report` told of refused WebSockets, for the program's log: the
    /// first at once, then at most every [`REFUSALS_TOLD_EVERY`], with how
    /// many there were. A program should give one: a browser says to its
    /// page only that the WebSocket failed, so nobody at the page can know
    /// why. Called on a connection's task: it must not block.
    pub fn websocket_refusals(
        mut self,
        report: impl Fn(&WebSocketRefused) + Send + Sync + 'static,
    ) -> Server<S> {
        self.ctx.refusals.report = Some(Arc::new(report));
        self
    }

    /// Has `report` told of answers that were not sent whole, for the
    /// program's log, as [`Server::websocket_refusals`] is of WebSockets,
    /// each kind of loss by itself. A program should give one: the client
    /// sees a connection that ends, and nobody why.
    pub fn lost_answers(
        mut self,
        report: impl Fn(&LostAnswer) + Send + Sync + 'static,
    ) -> Server<S> {
        let report: Arc<Report<LostAnswer>> = Arc::new(report);
        for told in &mut self.ctx.lost {
            told.report = Some(report.clone());
        }
        self
    }

    /// What this server turns away, counted: keep it, and read it while
    /// the server runs.
    pub fn counters(&self) -> Counters {
        Counters {
            counting: self.ctx.counters.clone(),
            handlers: self.ctx.handlers.clone(),
        }
    }

    /// HTTPS, and no plain HTTP.
    #[cfg(feature = "tls")]
    pub fn tls(mut self, tls: Tls) -> Server<S> {
        self.ctx.hsts = tls.hsts().value();
        self.ctx.turns = Some(tls.turns().clone());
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
                count(&ctx.counters.peers);
                continue;
            }
            #[cfg(feature = "tls")]
            if let Some(tls) = &self.tls {
                let known = tls.turns().knows(ip);
                // Locked until the place is noted: the task gives it back
                // under the same lock, so never before it was taken.
                let mut held = handshakes.lock().unwrap_or_else(|e| e.into_inner());
                let rest = tls.turns().patience();
                // The limit on turns bounds those that had theirs: at the
                // usual one to a few dozen, which are left alone. A higher
                // one could fill every place with them.
                let turned = |p: &&Shaking| p.phase == Phase::Rest;
                let many = held.places.iter().filter(turned).count() > ctx.limits.waiting / 2;
                let of = held.places.iter().map(|p| Held {
                    ip: p.ip,
                    known: p.known,
                    silent: p.phase == Phase::Hello,
                    turned: p.phase == Phase::Rest,
                    slow: match p.phase {
                        Phase::Hello => p.since.elapsed() >= HELLO_PROTECTED,
                        Phase::Turn => false,
                        Phase::Rest => many && p.since.elapsed() >= rest,
                    },
                });
                let of: Vec<_> = of.collect();
                match room(&ctx.limits, &of, ip, known) {
                    Room::Free => {}
                    Room::Of(i) => {
                        held.places.remove(i).task.abort();
                        count(&ctx.counters.handshakes);
                    }
                    Room::None => {
                        count(&ctx.counters.handshakes);
                        continue;
                    }
                }
                let id = held.next;
                held.next += 1;
                let (ctx, tls, waiting) = (ctx.clone(), tls.clone(), handshakes.clone());
                let task = tasks.spawn(async move {
                    let shaken = shake(stream, ip, &tls, |phase| {
                        let mut held = waiting.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(p) = held.places.iter_mut().find(|p| p.id == id) {
                            p.phase = phase;
                            p.since = tokio::time::Instant::now();
                        }
                    });
                    let shaken = shaken.await;
                    waiting
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .places
                        .retain(|p| p.id != id);
                    match shaken {
                        Some(stream) => seated(stream, peer, ctx).await,
                        None => count(&ctx.counters.handshakes),
                    }
                });
                held.places.push(Shaking {
                    id,
                    ip,
                    phase: Phase::Hello,
                    since: tokio::time::Instant::now(),
                    known,
                    task,
                });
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

/// A connection from its accept to the end of its handshake, each part in
/// its time; `enters` is told of each phase but the first.
#[cfg(feature = "tls")]
async fn shake(
    stream: TcpStream,
    ip: std::net::IpAddr,
    tls: &Tls,
    enters: impl Fn(Phase),
) -> Option<Conn> {
    use tokio::time::timeout;
    let first = timeout(HANDSHAKE_TIMEOUT, first_message(&stream)).await;
    // Refused by its first byte, if it cannot be one.
    if first.ok()?.ok()? {
        enters(Phase::Turn);
        timeout(TURN_TIMEOUT, tls.turns().turn(ip)).await.ok()?;
        enters(Phase::Rest);
    }
    let began = tokio::time::Instant::now();
    let shaken = timeout(HANDSHAKE_TIMEOUT, tls.handshake(stream)).await;
    let shaken = shaken.ok()?.ok()?;
    tls.turns().took(began.elapsed());
    Some(shaken)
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
    Seat(Seat),
    Refusal(#[allow(dead_code, reason = "held for its Drop")] Refusing),
}

/// One of the refusals being written.
struct Refusing(Arc<AtomicUsize>);

impl Refusing {
    /// A place of the few for that, if fewer than `most` are taken.
    fn take<S>(ctx: &Ctx<S>, most: usize) -> Option<Refusing> {
        let before = ctx.refusing.fetch_add(1, Ordering::Relaxed);
        let refusing = Refusing(ctx.refusing.clone());
        (before < most).then_some(refusing)
    }
}

impl Drop for Refusing {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Place {
    /// `None`: nothing left, not even for a refusal; to be closed
    /// unanswered.
    fn take<S>(ctx: &Ctx<S>, ip: std::net::IpAddr) -> Option<Place> {
        if let Some((seat, evicted)) = ctx.places.take(ip, &ctx.options.seats, &ctx.eviction) {
            if evicted {
                count(&ctx.counters.evicted);
            }
            return Some(Place::Seat(seat));
        }
        count(&ctx.counters.seats);
        Refusing::take(ctx, refusals(&ctx.options.seats)).map(Place::Refusal)
    }

    async fn serve<S: Service>(self, stream: Conn, peer: SocketAddr, ctx: &Ctx<S>) {
        match self {
            Place::Seat(seat) => connection(stream, peer, seat, ctx).await,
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
        self.dress(&mut answer);
        write_all(stream, &encode(&answer, close)).await
    }

    fn dress(&self, answer: &mut Response) {
        if let Some(hsts) = &self.hsts {
            let hsts = ("Strict-Transport-Security", hsts.clone());
            answer.headers.push(hsts);
        }
    }

    /// Says that there is no memory for an answer; the connection ends.
    async fn no_room(&self, stream: &mut Pieces<Conn>) -> Next {
        count(&self.counters.answers);
        let why = "there is no memory to send another answer now";
        let mut answer = self.service.refusal(503, why);
        answer.headers.push(("Retry-After", "1".into()));
        self.send(stream, answer, true).await;
        Next::Said
    }

    /// Asks the service for its answer and sends it, within
    /// [`Limits::answer`] and [`Limits::answers`].
    async fn answer(
        &self,
        stream: &mut Pieces<Conn>,
        request: Request,
        peer: SocketAddr,
        body: Hold,
        close: bool,
    ) -> Next {
        let (method, path) = (request.method().to_string(), told_path(request.target()));
        let changes = !matches!(request.method(), "GET" | "HEAD" | "OPTIONS");
        let lost = |bytes, loss| {
            let kind = match loss {
                Loss::TooLong { .. } => &self.lost[0],
                Loss::TooSlow { .. } => &self.lost[1],
                Loss::GaveWay { .. } => &self.lost[2],
            };
            kind.tell(|since| LostAnswer {
                peer,
                method: method.clone(),
                path: path.clone(),
                bytes,
                loss,
                since,
            });
        };
        let mut longest = self.limits.answer;
        let memory = match changes {
            false => self.reads.hold(peer.ip()),
            true => self.changes.hold(peer.ip()),
        };
        // What may change something is not begun without room for its
        // answer: told 503 after it, a client would do it twice.
        if changes {
            let said = self.service.longest_answer(&request);
            longest = said.map_or(self.limits.change_answer(), |body| {
                body.saturating_add(CHANGE_HEAD_BYTES)
            });
            if longest > self.limits.answer {
                drop((request, body));
                count(&self.counters.long_answers);
                let most = self.limits.answer;
                lost(longest, Loss::TooLong { most });
                let why = "the answer to this could be too long to send: nothing was done";
                let answer = self.service.refusal(413, why);
                self.refuse(stream, answer).await;
                return Next::Said;
            }
            if !memory.grow(longest, CHANGE_ROOM_WITHIN).await {
                drop((request, body));
                return self.no_room(stream).await;
            }
            // From now it gives way to nobody, or the answer is lost.
            memory.settle();
        }
        let Some(turn) = self.turn(&request, peer).await else {
            drop((request, body, memory));
            self.unanswered(stream, Unanswered::Hangs).await;
            return Next::Said;
        };
        let ctx = self.clone();
        let asked = self.call(turn, request, move |service, request| {
            let mut answer = service.answer(&request, peer);
            drop(request);
            // The body's bytes were its request's.
            drop(body);
            ctx.dress(&mut answer);
            let good = answer.status < 400;
            let bytes = length(&answer, close);
            if bytes > longest && changes {
                status_only(&mut answer, longest);
            }
            let written = (bytes <= longest || changes).then(|| Written::new(answer, close));
            (written, bytes, good)
        });
        let ((written, bytes, good), turn) = match asked.await {
            Ok(asked) => asked,
            Err(why) => {
                drop(memory);
                self.unanswered(stream, why).await;
                return Next::Said;
            }
        };
        if bytes > longest {
            count(&self.counters.long_answers);
            lost(bytes, Loss::TooLong { most: longest });
        }
        let Some(written) = written else {
            drop(turn);
            let answer = self.service.refusal(500, "the answer is too long to send");
            self.send(stream, answer, true).await;
            return Next::Said;
        };
        if good {
            self.served(peer);
        }
        if changes {
            memory.shrink(written.bytes());
        } else if written.bytes() > FREE_ANSWER_BYTES
            && !memory.grow(written.bytes(), ROOM_WITHIN).await
        {
            drop(written);
            drop(turn);
            return self.no_room(stream).await;
        }
        // Until here it was one of the answers being made.
        drop(turn);
        if !written.rest.is_empty() {
            stream.get_ref().sends_long();
        }
        let parts = [&written.first[..], &written.rest[..]];
        let went = write_within(stream, parts, &memory, changes).await;
        // The bytes before what is held for them.
        drop(written);
        let loss = match went {
            Went::Whole if close => return Next::Said,
            Went::Whole => return Next::More,
            Went::Gone => return Next::Closed,
            Went::TooSlow(sent) => Loss::TooSlow { sent },
            Went::GaveWay(sent) => Loss::GaveWay { sent },
        };
        count(&self.counters.cut);
        lost(bytes, loss);
        Next::Closed
    }

    /// A good request of `peer`'s was answered: under TLS its address goes
    /// before strangers' ([`crate::tls`]).
    fn served(&self, peer: SocketAddr) {
        #[cfg(feature = "tls")]
        if let Some(turns) = &self.turns {
            turns.served(peer.ip());
        }
        let _ = peer;
    }

    /// Writes the answer to a request the service was not asked about.
    async fn refuse(&self, stream: &mut Pieces<Conn>, answer: Response) {
        count(&self.counters.requests);
        self.send(stream, answer, true).await;
    }

    /// Asks the service about a request, off the runtime's own threads.
    /// Its turn is over when what is returned for it is dropped.
    async fn ask<T: Send + 'static>(
        &self,
        request: Request,
        peer: SocketAddr,
        ask: impl FnOnce(&S, Request) -> T + Send + 'static,
    ) -> Result<(T, Turn), Unanswered> {
        let turn = self.turn(&request, peer).await;
        let turn = turn.ok_or(Unanswered::Hangs)?;
        self.call(turn, request, ask).await
    }

    /// A turn of the service for this request; none: it hangs.
    async fn turn(&self, request: &Request, peer: SocketAddr) -> Option<Turn> {
        let path = told_path(request.target());
        self.handlers.turn(peer.ip(), request.method(), &path).await
    }

    /// Calls the service in its turn.
    async fn call<T: Send + 'static>(
        &self,
        turn: Turn,
        request: Request,
        ask: impl FnOnce(&S, Request) -> T + Send + 'static,
    ) -> Result<(T, Turn), Unanswered> {
        let service = self.service.clone();
        let work = tokio::task::spawn_blocking(move || {
            // Outlives the call also when that panics.
            let turn = turn;
            (ask(&service, request), turn)
        });
        work.await.map_err(|_| Unanswered::Panicked)
    }

    /// Says to the client why the service gave no answer.
    async fn unanswered(&self, stream: &mut Pieces<Conn>, why: Unanswered) {
        match why {
            Unanswered::Hangs => {
                let mut answer = self.service.refusal(503, "the service does not answer");
                let after = HANDLER_SLOW.as_secs().to_string();
                answer.headers.push(("Retry-After", after));
                self.refuse(stream, answer).await;
            }
            Unanswered::Panicked => {
                let answer = self.service.refusal(500, reason(500));
                self.send(stream, answer, true).await;
            }
        }
    }
}

impl SocketLimit {
    fn reason(self) -> &'static str {
        match self {
            SocketLimit::Address => "too many WebSockets are open from this address",
            SocketLimit::Subnet => "too many WebSockets are open from this IPv6 /64",
            SocketLimit::All => "too many WebSockets are open",
        }
    }
}

/// WebSockets refused, for the program's log ([`Server::websocket_refusals`]).
/// Its `Display` is one line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct WebSocketRefused {
    /// Who asked for the latest.
    pub peer: SocketAddr,
    /// The limit that kept it out.
    pub limit: SocketLimit,
    /// How many were refused since the last time this was told, this one
    /// counted.
    pub since: u64,
}

impl std::fmt::Display for WebSocketRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let WebSocketRefused { peer, limit, since } = self;
        write!(
            f,
            "WebSocket refused: {}; {peer}, {since} since last said",
            limit.reason()
        )
    }
}

/// An answer of the service that was not sent whole
/// ([`Server::lost_answers`]). Its `Display` is one line.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LostAnswer {
    /// Whose request it answers.
    pub peer: SocketAddr,
    /// The method of that request.
    pub method: String,
    /// Its path, without the query: the first 256 bytes, if it is longer.
    pub path: String,
    /// How long the answer is, in bytes.
    pub bytes: usize,
    /// What became of it.
    pub loss: Loss,
    /// How many were lost in the same way since the last time this was told,
    /// this one counted.
    pub since: u64,
}

/// How an answer was lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Loss {
    /// It is longer than it may be.
    TooLong {
        /// How long it may be: [`Limits::answer`], or for a change what the
        /// service said.
        most: usize,
    },
    /// Its client took it at less than 16 KiB a second.
    TooSlow {
        /// How much of it was sent.
        sent: usize,
    },
    /// Others wanted the memory it took ([`Limits::answers`]).
    GaveWay {
        /// How much of it was sent.
        sent: usize,
    },
}

impl std::fmt::Display for LostAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let LostAnswer {
            peer,
            method,
            path,
            bytes,
            loss,
            since,
        } = self;
        let (method, path) = (method.escape_debug(), path.escape_debug());
        write!(f, "answer to {method} {path} of {peer} ")?;
        match loss {
            Loss::TooLong { most } => write!(f, "not sent: {bytes} bytes, more than {most}"),
            Loss::TooSlow { sent } => {
                write!(f, "cut after {sent} of {bytes} bytes: read too slowly")
            }
            Loss::GaveWay { sent } => {
                write!(
                    f,
                    "cut after {sent} of {bytes} bytes: others wanted the memory"
                )
            }
        }?;
        write!(f, "; {since} since last said")
    }
}

type Report<T> = dyn Fn(&T) + Send + Sync;

/// Tells the program of what is to be in its log, the first at once and the
/// rest together, so that a client that tries again and again does not fill
/// it.
struct Told<T> {
    report: Option<Arc<Report<T>>>,
    /// When it was told last, and how many there were since.
    last: Arc<std::sync::Mutex<(Option<tokio::time::Instant>, u64)>>,
}

impl<T> Default for Told<T> {
    fn default() -> Told<T> {
        Told {
            report: None,
            last: Arc::default(),
        }
    }
}

impl<T> Clone for Told<T> {
    fn clone(&self) -> Told<T> {
        Told {
            report: self.report.clone(),
            last: self.last.clone(),
        }
    }
}

impl<T> Told<T> {
    /// `what` is given how many there were since the last time.
    fn tell(&self, what: impl FnOnce(u64) -> T) {
        let Some(report) = &self.report else {
            return;
        };
        let since = {
            let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
            last.1 += 1;
            if last
                .0
                .is_some_and(|told| told.elapsed() < REFUSALS_TOLD_EVERY)
            {
                return;
            }
            last.0 = Some(tokio::time::Instant::now());
            std::mem::take(&mut last.1)
        };
        report(&what(since));
    }
}

/// An answer as it is sent, none of it held twice: a short one in one piece,
/// a long one its head and the service's own buffer.
struct Written {
    first: Vec<u8>,
    rest: Vec<u8>,
}

impl Written {
    fn new(mut answer: Response, close: bool) -> Written {
        let mut first = encode_head(&answer, close);
        if !answer.sends_body() {
            answer.body = Vec::new();
        }
        let mut rest = answer.body;
        if first.len() + rest.len() <= ONE_PIECE_BYTES {
            first.reserve_exact(rest.len());
            first.append(&mut rest);
            rest = Vec::new();
        }
        // What it was made in may be twice what it needs.
        first.shrink_to_fit();
        rest.shrink_to_fit();
        Written { first, rest }
    }

    /// What it takes.
    fn bytes(&self) -> usize {
        self.first.capacity() + self.rest.capacity()
    }
}

/// How long an answer is, sent whole.
fn length(answer: &Response, close: bool) -> usize {
    encode_head(answer, close).len() + answer.body.len()
}

/// What is left of the answer to a change that is longer than `most`: it was
/// made, so its status is told, and what fits of the rest.
fn status_only(answer: &mut Response, most: usize) {
    let of_body = |name: &str| name.to_ascii_lowercase().starts_with("content-");
    answer.body = Vec::new();
    answer.headers.retain(|(name, _)| !of_body(name));
    if length(answer, true) > most {
        answer.headers.clear();
    }
}

/// How a connection goes on.
enum Next {
    /// With its next request.
    More,
    /// It ends, and the last answer was sent.
    Said,
    /// It ends, and nothing more is due.
    Closed,
    /// It passed every check and asks for a WebSocket: its request, and what
    /// was read past that.
    Upgrade(Box<(Request, Vec<u8>)>),
}

/// Why the service gave no answer.
enum Unanswered {
    /// Every place is held by a call that has run too long.
    Hangs,
    Panicked,
}

async fn connection<S: Service>(stream: Conn, peer: SocketAddr, seat: Seat, ctx: &Ctx<S>) {
    let local = stream.local_addr().ok().map(|a| canonical(a.ip()));
    let mut stream = Pieces::new(stream);
    let (request, carry) = match requests(&mut stream, peer, local, &seat, ctx).await {
        Next::Upgrade(it) => *it,
        next => return goodbye(&mut stream, matches!(next, Next::Said), seat, ctx).await,
    };
    if let Err(limit) = seat.open(&ctx.options.seats, &ctx.sockets) {
        count(&ctx.counters.websockets);
        ctx.refusals
            .tell(|since| WebSocketRefused { peer, limit, since });
        let mut answer = ctx.service.refusal(503, limit.reason());
        let after = HANDLER_SLOW.as_secs().to_string();
        answer.headers.push(("Retry-After", after));
        ctx.send(&mut stream, answer, true).await;
        return goodbye(&mut stream, true, seat, ctx).await;
    }
    let asked = ctx.ask(request, peer, move |service, request| {
        let upgrade = service.upgrade(&request, peer);
        (request, upgrade)
    });
    match asked.await.map(|(asked, _turn)| asked) {
        Ok((request, Some(upgrade))) => {
            ctx.served(peer);
            return upgrade(request, stream, carry).await;
        }
        Ok((_, None)) => {
            let answer = ctx.service.refusal(404, reason(404));
            ctx.send(&mut stream, answer, true).await;
        }
        Err(why) => ctx.unanswered(&mut stream, why).await,
    }
    goodbye(&mut stream, true, seat, ctx).await;
}

/// The end of a connection. A TLS one says that it ends, so that its client
/// can tell the end of an answer from one cut short. After an answer it
/// waits a moment for the client to close, too ([`LINGER`]): not in its seat,
/// which its client may want back at once, but in one of the places for those
/// that are told there is none, while half of these are free.
async fn goodbye<S>(stream: &mut Pieces<Conn>, said: bool, seat: Seat, ctx: &Ctx<S>) {
    if !said && !stream.get_ref().is_tls() {
        return;
    }
    let elsewhere = match said {
        true => Refusing::take(ctx, refusals(&ctx.options.seats) / 2),
        false => None,
    };
    let _seat = elsewhere.is_none().then_some(seat);
    let ended = tokio::time::timeout(GOODBYE_TIMEOUT, stream.shutdown()).await;
    if !said || !matches!(ended, Ok(Ok(()))) {
        return;
    }
    let arrives = async {
        let mut sink = [0u8; 512];
        // What was on its way when it was refused, and no more.
        let mut left = ctx.limits.body.saturating_add(REFUSAL_DRAIN_BYTES);
        while left > 0 {
            match stream.read(&mut sink).await {
                Ok(0) | Err(_) => return,
                Ok(n) => left = left.saturating_sub(n),
            }
        }
    };
    let _ = tokio::time::timeout(LINGER, arrives).await;
}

/// Answers the requests of a connection until it ends, or until one asks for
/// a WebSocket.
async fn requests<S: Service>(
    stream: &mut Pieces<Conn>,
    peer: SocketAddr,
    local: Option<std::net::IpAddr>,
    seat: &Seat,
    ctx: &Ctx<S>,
) -> Next {
    let mut carry = Vec::new();
    loop {
        // Waiting for a request: the seat may go to another, and then the
        // connection closes.
        seat.idle();
        let begun = AtomicBool::new(false);
        let memory = ctx.bodies.hold(peer.ip());
        let read = {
            let tell = || {
                begun.store(true, Ordering::Relaxed);
                seat.arriving();
            };
            let read = read_within(stream, &mut carry, ctx.limits.body, Some(&memory), tell);
            let mut read = std::pin::pin!(read);
            let mut wanted = std::pin::pin!(seat.wanted());
            let mut gives_way = std::pin::pin!(memory.wanted());
            // The request first: one that is there is answered.
            std::future::poll_fn(|cx| {
                if let Poll::Ready(read) = read.as_mut().poll(cx) {
                    return Poll::Ready(read);
                }
                if gives_way.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(Stop::Refused(503, NO_MEMORY)));
                }
                let gone = wanted.as_mut().poll(cx);
                // One that has begun to ask is told; an idle one is closed.
                gone.map(|()| match begun.load(Ordering::Relaxed) {
                    true => Err(Stop::Refused(503, reason(503))),
                    false => Err(Stop::Closed),
                })
            })
            .await
        };
        seat.busy();
        // One that was told to give way as its last byte came is answered
        // all the same.
        memory.settle();
        let unchecked = match read {
            Ok(r) => r,
            Err(Stop::Closed) => return Next::Closed,
            Err(Stop::Refused(status, why)) => {
                // Given back before the answer, which may take a while.
                drop(memory);
                let mut answer = ctx.service.refusal(status, why);
                if why == NO_MEMORY {
                    count(&ctx.counters.bodies);
                    answer.headers.push(("Retry-After", "1".into()));
                }
                ctx.refuse(stream, answer).await;
                return Next::Said;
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
                ctx.refuse(stream, answer).await;
                return Next::Said;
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
                    ctx.refuse(stream, answer).await;
                    return Next::Said;
                }
            },
        };
        if request.websocket_key().is_some() {
            // Its bytes would be the program's from here, counted by nobody.
            if !request.body().is_empty() {
                drop(memory);
                let answer = ctx.service.refusal(400, "a WebSocket upgrade has no body");
                ctx.refuse(stream, answer).await;
                return Next::Said;
            }
            return Next::Upgrade(Box::new((request, carry)));
        }
        match ctx.answer(stream, request, peer, memory, close).await {
            Next::More => {}
            next => return next,
        }
    }
}

#[cfg(test)]
#[path = "api_tests.rs"]
mod tests;
