// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The client's side: a request sent and its answer read, and a WebSocket
//! opened (feature `client`; `https` and `wss` with `tls` on too).
//!
//! The other side is somebody else's, as a listener's peer is, so the same
//! rules hold: every read has a bound in bytes, every call one deadline
//! for all of it, and what can be read two ways is refused.
//!
//! - A connection is made only to an address that the program's filter
//!   admits, asked after any look-up of a name; **and never to this
//!   machine**, by loopback or by one of its own addresses, unless the
//!   program opens that by name ([`Client::with_loopback`],
//!   [`Client::with_own_addresses`]).
//! - **No redirect is followed.** The caller gets the 3xx.
//! - Names are looked up only by who the program says ([`Names`]).
//! - Under TLS only the authorities and keys the operator named are
//!   believed (`Trust`).
//! - An access token goes over TLS only.
//! - The environment's proxies are not read.
//!
//! What stays the caller's: how many calls run at once, and JSON, which it
//! weighs before it makes a tree of values of it (a text can take a
//! hundred times its length).
//!
//! ```no_run
//! use anyway_http::client::{Client, Request, Url};
//! # async fn f() -> Result<(), Box<dyn std::error::Error>> {
//! let lan = anyway_http::peers::PeerFilter::default();
//! let client = Client::new(move |to| lan.admits(to.ip()));
//! let url = Url::parse("http://192.0.2.10:8010/x-nmos/query/v1.3/nodes")?;
//! let answer = client.send(Request::get(url).limit(1 << 20)).await?;
//! println!("{} {}", answer.head.status, answer.body.len());
//! # Ok(()) }
//! ```

mod interface;
mod names;
mod reach;
mod request;
mod session;
mod stream;
#[cfg(all(test, feature = "tls"))]
mod tests;
#[cfg(feature = "tls")]
mod trust;
mod url;

use std::boxed::Box;
use std::fmt;
use std::future::{Future, poll_fn};
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::prelude::rust_2024::*;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use ring::rand::SecureRandom;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

use crate::answer::{self, Fault};
pub use crate::answer::{Head, MAX_ANSWER_HEAD_BYTES};
use crate::authority::Key;
use crate::prefix::canonical;
pub use interface::{Interface, Through};
pub use names::{Addresses, NameFault, Names, SystemNames};
use reach::Reach;
pub use request::{DEFAULT_LIMIT, DEFAULT_TIME, Request};
pub use session::Session;
pub use stream::Stream;
#[cfg(feature = "tls")]
pub use trust::Trust;
pub use url::{BadUrl, MAX_URL_BYTES, Scheme, Url};

/// The most addresses of a name that are looked at.
pub const MAX_ADDRESSES: usize = 8;
/// How long the connection to one address may take, TLS included, within
/// the call's own time.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Why a call has no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The request cannot be written: a method, a field or a scheme that
    /// is not one for this call. Nothing was sent.
    BadRequest,
    /// It carries an access token and its URL is not under TLS. Nothing
    /// was sent.
    TokenInClear,
    /// Its host has no address.
    Name(NameFault),
    /// No address of its host is one this program may call.
    NotAdmitted,
    /// It is `https` or `wss`, and this client has no [`Trust`] (or no
    /// feature `tls`).
    NoTls,
    /// No connection could be made.
    NoConnection,
    /// It has to go out of one interface
    /// ([`Client::with_interfaces`]), and the system does not let this
    /// program bind it to that one, or has it no more. Nothing was sent.
    Interface,
    /// The server's certificate is not one that is trusted for that host,
    /// or there is no TLS there.
    Certificate,
    /// The call's time ran out.
    Timeout,
    /// The connection ended before the answer was whole.
    Closed,
    /// What came is not an answer in HTTP/1.1, or it can be read in two
    /// ways.
    Unreadable,
    /// The body is longer than [`Request::limit`]. Its head was read.
    TooLarge(Box<Head>),
    /// To a WebSocket request: an answer that opens none.
    NotOpened(Box<Head>),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::BadRequest => f.write_str("the request cannot be written"),
            Error::TokenInClear => f.write_str("an access token goes over TLS only"),
            Error::Name(fault) => fault.fmt(f),
            Error::NotAdmitted => f.write_str("not an address that may be called from here"),
            Error::NoTls => f.write_str("nobody is trusted here for TLS"),
            Error::NoConnection => f.write_str("no connection"),
            Error::Interface => {
                f.write_str("the system does not let it go out of the interface it has to")
            }
            Error::Certificate => f.write_str("its certificate is not trusted"),
            Error::Timeout => f.write_str("no answer in time"),
            Error::Closed => f.write_str("the connection ended before the answer"),
            Error::Unreadable => f.write_str("the answer cannot be read"),
            Error::TooLarge(_) => f.write_str("the answer is too large"),
            Error::NotOpened(head) => write!(f, "no WebSocket: status {}", head.status),
        }
    }
}

impl std::error::Error for Error {}

/// An answer. Its `Debug` says how long the body is, not what is in it.
#[derive(Clone, PartialEq, Eq)]
pub struct Answer {
    /// Its status and header fields.
    pub head: Head,
    /// Its body.
    pub body: Vec<u8>,
}

impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Answer")
            .field("head", &self.head)
            .field("body", &format_args!("{} bytes", self.body.len()))
            .finish()
    }
}

/// What a call tells while it goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// The connection stands (under TLS too).
    Connected,
    /// The first byte of the answer is there.
    FirstByte,
}

/// A WebSocket that was opened: the frames are the caller's.
#[derive(Debug)]
pub struct Opened {
    /// The connection.
    pub stream: Stream,
    /// What was read past the answer's head: the first bytes of frames,
    /// to be read before the stream's.
    pub rest: Vec<u8>,
    /// The subprotocol the server chose, one of those asked for.
    pub protocol: Option<String>,
}

type Admits = dyn Fn(SocketAddr) -> bool + Send + Sync;

type Interfaces = dyn Fn(SocketAddr) -> Through + Send + Sync;

/// Sends requests. Cheap to clone; it holds no connection.
#[derive(Clone)]
pub struct Client {
    admits: Arc<Admits>,
    reach: Reach,
    names: Option<Arc<dyn Names>>,
    interfaces: Option<Arc<Interfaces>>,
    #[cfg(feature = "tls")]
    tls: Option<Arc<rustls::ClientConfig>>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Client")
    }
}

impl Client {
    /// One that connects to the addresses `admits` says yes to (an IPv4
    /// address seen as IPv6 is asked for as IPv4; a link-local one comes
    /// with its zone). It is asked for every address right before the
    /// connection, also for one a name led to: a name is no way inside. And
    /// once more when the connection stands, before anything is sent: a
    /// connect may wait for seconds, and what was so before may not be now.
    ///
    /// It is not asked for this machine's own addresses, loopback among
    /// them, and those are refused: a filter of the local network such as
    /// [`PeerFilter`](crate::peers::PeerFilter) admits them, since it is
    /// made for a listener's peers.
    pub fn new(admits: impl Fn(SocketAddr) -> bool + Send + Sync + 'static) -> Client {
        Client {
            admits: Arc::new(admits),
            reach: Reach::default(),
            names: None,
            interfaces: None,
            #[cfg(feature = "tls")]
            tls: None,
        }
    }

    /// Lets it connect to loopback addresses, if `admits` says yes too: for
    /// a program that talks to another on this machine, and for tests.
    /// Never for URLs that somebody else wrote.
    #[must_use]
    pub fn with_loopback(mut self) -> Client {
        self.reach.loopback = true;
        self
    }

    /// The same for the addresses that this machine's interfaces have.
    #[must_use]
    pub fn with_own_addresses(mut self) -> Client {
        self.reach.own = true;
        self
    }

    /// With somebody to look host names up. Without, only addresses, and
    /// URLs that carry one ([`Url::found_at`]), are called.
    #[must_use]
    pub fn with_names(mut self, names: Arc<dyn Names>) -> Client {
        self.names = Some(names);
        self
    }

    /// With a word on the interface that a connection to an address goes out
    /// of ([`Through`]), whatever the system's routes say: for what was heard
    /// on one interface of a computer that has two in subnets of the same
    /// numbers. It is asked after `admits`, for the same address, right
    /// before the connection and once more when that stands: with another
    /// answer then, nothing is sent.
    ///
    /// The call fails ([`Error::Interface`]), and nothing is sent, where the
    /// system refuses, and where the interface with that index does not have
    /// that address now ([`Interface`]). Linux from 5.7, macOS and Windows;
    /// any other system refuses.
    ///
    /// - **Linux with strict reverse-path filtering** (`rp_filter` is 1, as
    ///   some distributions have it) drops the answers that come by another
    ///   interface than its routes prefer: such a call ends with
    ///   [`Error::Timeout`]. With 0 or 2 it works.
    /// - It is asked about an address. Two hosts with the same one, each on
    ///   an interface of its own, need a client each:
    ///   `client.clone().with_interfaces(..)`.
    #[must_use]
    pub fn with_interfaces(
        mut self,
        which: impl Fn(SocketAddr) -> Through + Send + Sync + 'static,
    ) -> Client {
        self.interfaces = Some(Arc::new(which));
        self
    }

    /// With whom to believe under TLS.
    #[cfg(feature = "tls")]
    pub fn with_trust(mut self, trust: &Trust) -> Result<Client, crate::tls::TlsError> {
        self.tls = Some(trust.config()?);
        Ok(self)
    }

    /// Sends a request on a connection of its own, and reads the answer.
    /// A future that is dropped closes the connection.
    pub async fn send(&self, request: Request) -> Result<Answer, Error> {
        self.send_telling(request, |_| ()).await
    }

    /// [`send`](Self::send), saying how it goes on.
    pub async fn send_telling(
        &self,
        request: Request,
        mut tell: impl FnMut(Progress) + Send,
    ) -> Result<Answer, Error> {
        let text = plain(&request, "Connection: close\r\n")?;
        let by = after(request.within);
        let mut stream = self.connect(&request.url, by).await?;
        tell(Progress::Connected);
        let mut carry = Vec::new();
        let got = exchange(&mut stream, &mut carry, &request, &text, by, &mut tell).await;
        stream.close(by).await;
        got.map_err(Into::into)
    }

    /// Opens a WebSocket (RFC 6455): `request` is a `GET` of a `ws` or
    /// `wss` URL. Of `protocols` the server may choose one, and no other;
    /// no extension is asked for, and an answer with one is refused. No
    /// `Origin` is sent: this is no browser.
    pub async fn websocket(&self, request: Request, protocols: &[&str]) -> Result<Opened, Error> {
        let word = |p: &&str| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
        };
        if request.method != "GET"
            || !request.is_safe()
            || !request.url.scheme().is_websocket()
            || !protocols.iter().all(word)
        {
            return Err(Error::BadRequest);
        }
        let mut key = [0u8; 16];
        ring::rand::SystemRandom::new()
            .fill(&mut key)
            .map_err(|_| Error::BadRequest)?;
        let key = Base64::encode_string(&key);
        let mut own = format!(
            "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n"
        );
        if !protocols.is_empty() {
            own.push_str(&format!(
                "Sec-WebSocket-Protocol: {}\r\n",
                protocols.join(", ")
            ));
        }
        let text = request.encode(&own)?;
        let by = after(request.within);
        let mut stream = self.connect(&request.url, by).await?;
        let mut rest = Vec::new();
        let head = {
            let (mut from, to) = tokio::io::split(&mut stream);
            let read = answer::read_head(&mut from, &mut rest, "GET", || ());
            let (head, _) = timeout_at(by, beside(to, &text, read))
                .await
                .map_err(|_| Error::Timeout)?;
            head?
        };
        let mut chosen = head.all("sec-websocket-protocol");
        let protocol = chosen.next().map(str::to_string);
        let right = head.status == 101
            && head.has_word("upgrade", "websocket")
            && head.has_word("connection", "upgrade")
            && head.all("sec-websocket-accept").count() == 1
            && head.get("sec-websocket-accept") == Some(accept(&key).as_str())
            && head.get("sec-websocket-extensions").is_none()
            && chosen.next().is_none()
            && protocol.as_deref().is_none_or(|p| protocols.contains(&p));
        drop(chosen);
        if !right {
            stream.close(by).await;
            return Err(Error::NotOpened(Box::new(head)));
        }
        Ok(Opened {
            stream,
            rest,
            protocol,
        })
    }

    /// A connection to the host of `url`.
    async fn connect(&self, url: &Url, by: Instant) -> Result<Stream, Error> {
        #[cfg(feature = "tls")]
        let tls = match (url.scheme().is_secure(), &self.tls) {
            (false, _) => None,
            (true, Some(config)) => {
                let host = trust::server_name(&url.host_text()).ok_or(Error::BadRequest)?;
                Some((tokio_rustls::TlsConnector::from(Arc::clone(config)), host))
            }
            (true, None) => return Err(Error::NoTls),
        };
        #[cfg(not(feature = "tls"))]
        if url.scheme().is_secure() {
            return Err(Error::NoTls);
        }
        let found = timeout_at(by, self.addresses(url))
            .await
            .map_err(|_| Error::Timeout)??;
        let admitted = found
            .into_iter()
            .take(MAX_ADDRESSES)
            .filter(|a| self.reach.allows(*a, reach::own_addresses))
            .filter(|a| (self.admits)(plain_v4(*a)));
        let mut last = Error::NotAdmitted;
        for addr in admitted {
            let until = by.min(after(CONNECT_TIMEOUT));
            let connected = timeout_at(until, async {
                let to = plain_v4(addr);
                let through = || match &self.interfaces {
                    Some(which) => which(to),
                    None => Through::Routes,
                };
                let by = through();
                let stream = match by {
                    Through::Routes => TcpStream::connect(addr).await,
                    Through::Interface(by) => {
                        let socket = interface::socket(to, by);
                        socket.map_err(|_| Error::Interface)?.connect(to).await
                    }
                    Through::Refuse => return Err(Error::Interface),
                };
                let stream = stream.map_err(|_| Error::NoConnection)?;
                let ends = stream
                    .local_addr()
                    .and_then(|l| Ok((l, stream.peer_addr()?)));
                if !ends.is_ok_and(|(from, to)| self.reach.allows_made(from, to)) {
                    return Err(Error::NotAdmitted);
                }
                // Asked once more, before a byte is sent: while a connect
                // waits the system tries again, and this computer may be in
                // another network by then, where somebody else has that
                // address.
                if !(self.admits)(to) {
                    return Err(Error::NotAdmitted);
                }
                if through() != by || !by.is_still_there() {
                    return Err(Error::Interface);
                }
                let _ = stream.set_nodelay(true);
                #[cfg(feature = "tls")]
                if let Some((connector, host)) = &tls {
                    let stream = connector.connect(host.clone(), stream).await;
                    return stream.map(Stream::tls).map_err(|e| {
                        // rustls's own errors come inside this one; the
                        // others are the connection's.
                        if e.get_ref().is_some_and(|e| e.is::<rustls::Error>()) {
                            Error::Certificate
                        } else {
                            Error::Closed
                        }
                    });
                }
                Ok(Stream::plain(stream))
            })
            .await;
            last = match connected {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => e,
                Err(_) => Error::Timeout,
            };
            if Instant::now() >= by {
                break;
            }
        }
        Err(last)
    }

    async fn addresses(&self, url: &Url) -> Result<Vec<SocketAddr>, Error> {
        if let Some(found) = url.found() {
            return Ok(vec![found]);
        }
        let name = match url.host() {
            Key::V4(ip) => return Ok(vec![SocketAddr::new(IpAddr::V4(*ip), url.port())]),
            Key::V6(ip) => return Ok(vec![SocketAddr::new(IpAddr::V6(*ip), url.port())]),
            Key::Name(name) => name,
        };
        let Some(names) = &self.names else {
            return Err(Error::Name(if names::is_local(name) {
                NameFault::LocalNotYet
            } else {
                NameFault::NoLookUp
            }));
        };
        let mut found = names
            .addresses(name, url.port())
            .await
            .map_err(Error::Name)?;
        // The port is the URL's, whatever the look-up says.
        found.iter_mut().for_each(|a| a.set_port(url.port()));
        if found.is_empty() {
            return Err(Error::Name(NameFault::Unknown));
        }
        Ok(found)
    }
}

/// Reads the answer to a request of `method` from any stream, with at most
/// `limit` bytes of body: what [`Client::send`] reads with, for a program
/// with a connection of its own. **It has no deadline**: the caller sets
/// one for the whole.
pub async fn read_answer<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    method: &str,
    limit: usize,
) -> Result<Answer, Error> {
    let mut carry = Vec::new();
    let head = answer::read_head(stream, &mut carry, method, || ()).await?;
    match answer::read_body(stream, &mut carry, &head, limit).await {
        Ok(body) => Ok(Answer { head, body }),
        Err(Fault::TooLarge) => Err(Error::TooLarge(Box::new(head))),
        Err(e) => Err(e.into()),
    }
}

/// `request` as sent, for one that opens no WebSocket.
fn plain(request: &Request, own: &str) -> Result<Vec<u8>, Error> {
    if request.url.scheme().is_websocket() {
        return Err(Error::BadRequest);
    }
    request.encode(own)
}

/// The moment `time` from now: with a time that no clock counts to, one
/// far enough.
fn after(time: Duration) -> Instant {
    const FAR: Duration = Duration::from_secs(30 * 365 * 86_400);
    Instant::now() + time.min(FAR)
}

/// An IPv4 address seen as IPv6, as IPv4.
fn plain_v4(addr: SocketAddr) -> SocketAddr {
    match canonical(addr.ip()) {
        IpAddr::V4(ip) => SocketAddr::from((ip, addr.port())),
        IpAddr::V6(_) => addr,
    }
}

/// How an exchange failed: with nothing heard on a connection that may
/// have been closed long before, or otherwise.
enum Failed {
    Silent,
    With(Error),
}

impl From<Failed> for Error {
    fn from(f: Failed) -> Error {
        match f {
            Failed::Silent => Error::Closed,
            Failed::With(e) => e,
        }
    }
}

impl From<Fault> for Error {
    fn from(f: Fault) -> Error {
        match f {
            Fault::Silent | Fault::Cut => Error::Closed,
            // (`exchange` keeps the head of one that is too large.)
            Fault::Bad | Fault::TooLarge => Error::Unreadable,
        }
    }
}

/// Sends `text` while `read` goes on, and gives what that gives: a server
/// may answer, and refuse, before it has read all of a request, and its
/// answer is lost if nobody listens until the last byte is out. Whether
/// all was sent.
async fn beside<T>(
    mut to: impl AsyncWrite + Unpin,
    text: &[u8],
    read: impl Future<Output = T>,
) -> (T, bool) {
    let write = async {
        to.write_all(text).await?;
        to.flush().await
    };
    let (mut write, mut read) = (pin!(write), pin!(read));
    let mut sent = None;
    let got = poll_fn(|cx| {
        if sent.is_none()
            && let Poll::Ready(wrote) = write.as_mut().poll(cx)
        {
            sent = Some(wrote.is_ok());
        }
        read.as_mut().poll(cx)
    })
    .await;
    (got, sent == Some(true))
}

/// Writes a request and reads its answer, by the deadline. Whether the
/// connection may be used again is in the answer's head.
async fn exchange(
    stream: &mut Stream,
    carry: &mut Vec<u8>,
    request: &Request,
    text: &[u8],
    by: Instant,
    tell: &mut (impl FnMut(Progress) + Send),
) -> Result<Answer, Failed> {
    let (mut from, to) = tokio::io::split(stream);
    let read = async {
        let head = answer::read_head(&mut from, carry, &request.method, || {
            tell(Progress::FirstByte);
        })
        .await
        .map_err(|e| match e {
            Fault::Silent => Failed::Silent,
            e => Failed::With(e.into()),
        })?;
        // It was not asked for.
        if head.status == 101 {
            return Err(Failed::With(Error::Unreadable));
        }
        match answer::read_body(&mut from, carry, &head, request.limit).await {
            Ok(body) => Ok(Answer { head, body }),
            Err(Fault::TooLarge) => Err(Failed::With(Error::TooLarge(Box::new(head)))),
            Err(e) => Err(Failed::With(e.into())),
        }
    };
    let (got, sent) = timeout_at(by, beside(to, text, read))
        .await
        .map_err(|_| Failed::With(Error::Timeout))?;
    got.map(|mut answer| {
        // With part of the request unsent, what is sent next would be
        // read as the rest of it.
        answer.head.keeps &= sent;
        answer
    })
}

/// The `Sec-WebSocket-Accept` for a key (RFC 6455 section 4.2.2).
fn accept(key: &str) -> String {
    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let hash = ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        format!("{key}{GUID}").as_bytes(),
    );
    Base64::encode_string(hash.as_ref())
}
