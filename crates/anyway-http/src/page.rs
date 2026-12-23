// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A small web listener for a device (feature `tokio`): one HTTP port
//! serves a page's files and hands over the WebSocket upgrade, so that a
//! browser page the device serves can control it (and other devices).
//! [`Pool`] holds a listener's connections; [`serve`] serves one.
//!
//! **What it serves.** `GET` and `HEAD` of the files in
//! [`WebOptions::files`], a table in memory (`&'static [File]`, filled
//! with `include_bytes!`): there is no file system behind it, so there is
//! nothing to walk. The path of the request (the part before any `?`) must
//! equal a file's path exactly, byte for byte (no percent-decoding, no
//! `..`, no directory index but `/`, which is [`WebOptions::index`]). A
//! file may be stored gzipped ([`File::gzip`]), and a path may have both
//! forms: the gzipped one is sent, with `Content-Encoding: gzip`, when the
//! request's `Accept-Encoding` takes gzip, the plain one otherwise; when
//! only the gzipped one exists and the request does not take gzip, the
//! answer is 406. A file is sent with an `ETag` of its bytes (each form of
//! a path has its own), and a request whose `If-None-Match` names it (or
//! is `*`) is answered 304 with no body: with `Cache-Control: no-cache` a
//! browser asks each time, and a file it holds is not sent again. Every
//! answer but a 304 has `Content-Length`; every answer has
//! `Cache-Control: no-cache`, `X-Content-Type-Options: nosniff`,
//! `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy:
//! same-origin` and `Connection: close`: one request per connection, no
//! keep-alive, so a
//! connection's cost is bounded and short. A file also has the
//! [`WebOptions::content_security_policy`] ([`CONTENT_SECURITY_POLICY`]
//! by default). Errors: 400 (a request that does not parse, a missing or
//! repeated `Host` on HTTP/1.1, a bad upgrade), 403 (a `Host` or `Origin`
//! refused), 404, 405 (with `Allow: GET, HEAD`), 406, 408 (no whole head
//! within [`HEAD_TIMEOUT`]), 426 (a WebSocket version other than 13, with
//! `Sec-WebSocket-Version: 13`), 431 (a head over [`MAX_HEAD_BYTES`] or
//! with more than [`MAX_HEADERS`] fields).
//!
//! **The upgrade.** A `GET` with `Upgrade: websocket` at
//! [`WebOptions::ws_path`] that passes every check here is handed to the
//! program as an [`Upgrade`], with nothing answered yet: the program
//! finishes the WebSocket handshake on the stream it is given (which
//! starts again at the request head) and speaks its own protocol. This
//! crate has no WebSocket in it, so a program without one builds none.
//! With [`WebOptions::ws_protocol`] set, that subprotocol is to be echoed
//! when offered ([`Upgrade::protocol`]); a request offering no
//! subprotocol is accepted; one offering others but not this one is
//! refused with 400. The upgrade must have one `Upgrade` field that is
//! exactly `websocket`, one `Connection` field with the `Upgrade` token,
//! one `Sec-WebSocket-Version: 13` and one canonical `Sec-WebSocket-Key`,
//! else 400 (426 for the version): the checks a WebSocket handshake
//! makes, made first so that each refusal has an answer and the policy
//! headers. The program adds [`UPGRADE_HEADERS`] to its 101, and bounds
//! its handshake in time itself. Until it drops the [`Upgrade::place`]
//! the connection keeps its place in the pool and in its address's count
//! of connections being answered, so unfinished handshakes are bounded
//! with everything else here.
//!
//! **Who may connect** (a device accepts control only from pages served
//! by devices on the local network, its own page or another's). On every
//! request, under every policy, the `Host`
//! must name this network: an IPv4 literal in 10/8, 172.16/12, 192.168/16
//! (RFC 1918), 169.254/16 (link-local) or 127/8 (loopback); a bracketed
//! IPv6 literal in fc00::/7 (unique local), fe80::/10 (link-local) or
//! `::1`; a name ending in `.local`; `localhost`; or a name (or literal)
//! listed in [`WebOptions::allowed_hosts`] (exact names or literals only:
//! no wildcard, no range). 100.64/10 (shared address space: carrier NAT,
//! some mesh VPNs) is not among them and is refused unless listed. That
//! stops DNS rebinding: a hostile site's name pointed at a device's
//! address arrives with the hostile name as `Host`. On the upgrade, the
//! `Origin` must be absent (a program, not a browser) or an `http://`
//! origin that [`WebOptions::origin_policy`] accepts: by default
//! ([`OriginPolicy::SameHost`]) only the device's own page, whose origin
//! is the request's own host and port; [`OriginPolicy::Listed`] adds exact
//! origins of other devices (fixed, or in an [`OriginList`] that may change
//! while the server runs); [`OriginPolicy::LocalNetwork`] takes any page
//! whose host passes the `Host` rule (wider: see there). `Origin: null` (a
//! sandboxed frame, a file opened from disk) is refused unless
//! [`WebOptions::allow_null_origin`]. An `https` origin is refused: a page
//! from `https` cannot open a `ws://` socket anyway (mixed content). An
//! HTTPS listener (`Pool::with_tls`, feature `tls`) takes `https` origins
//! and no others.
//!
//! Hosts are read strictly, after lower-casing (host names are
//! case-insensitive); anything that is not plainly one of the forms above
//! is refused: no trailing dot, no user information (`@`), a port of 1 to
//! 65535 written without leading zeros, an IPv4 literal only as four
//! decimal parts without leading zeros (so `2130706433`, `0x7f.1`,
//! `0177.0.0.1` and `127.1` are refused), no IPv6 zone (`%`), no
//! IPv4-mapped IPv6 literal, and a name whose last label is a number
//! (decimal or `0x`) is refused, since a browser would read it as an
//! address. The scheme must be written `http`, in lower case, as browsers
//! send it.
//!
//! **Bounds** (per listener): the head within [`MAX_HEAD_BYTES`] and
//! [`HEAD_TIMEOUT`], counted from the accept; the answer (a file, an error
//! or the handshake's) within [`RESPONSE_TIMEOUT`]; at most
//! [`MAX_HANDSHAKES`] connections between accept and session (reading,
//! answering, handshaking in the program's hands) at once. From one address, two bounds:
//!
//! - at most [`MAX_HEADLESS_PER_ADDRESS`] connections that have not sent a
//!   whole head: past it, a newcomer closes that address's oldest such
//!   connection accepted at least [`HEADLESS_GRACE`] ago (when every one
//!   is younger, as in a browser's burst, it joins them under the pool's
//!   bound). So idle sockets older than the grace from an address past
//!   this bound are closed unanswered: a browser's preconnects (4 sockets,
//!   4 more 150 ms later, heads only at 400 ms) lose the first 4. Browsers
//!   are believed to retry a request on a fresh connection then;
//!   unverified (see below);
//! - at most [`MAX_ANSWERING_PER_ADDRESS`] being answered: a connection
//!   whose head comes when its address already has that many is answered
//!   at once `503 Service Unavailable` with `Retry-After: 1` (an upgrade
//!   too, before any 101), never closed silently.
//!
//! A refusal (400, 403, 404, 405, 406, 408, 426, 431, 503) is small: it is
//! written within [`REFUSAL_TIMEOUT`] (250 ms), shut down and dropped at
//! once, with no [`LINGER`] (what the client already sent is read and
//! dropped, nothing waited for), and its place given back. While it is
//! written it counts again as a connection without a head of its address,
//! so that its address's newcomers displace it first: a flood of refused
//! requests from one address displaces only itself.
//!
//! A connection whose whole head has come is never closed early, and a
//! newcomer is never closed for its address's connections being answered:
//! a browser's page load (6 connections at once, and preconnects) is never
//! cut. With every place taken, the oldest connection without a whole head
//! of the address that has the most of them is closed for the newcomer;
//! when every place is being answered, the newcomer waits and the listener
//! accepts nothing more until a place frees: connections queue in the
//! system's backlog, not dropped.
//!
//! So a peer that opens silent connections only ever displaces silent
//! connections, its own first, and a request whose head comes at once is
//! served. File answers share the places with heads (one pool, not two):
//! a client that never reads its answer holds its place up to
//! [`RESPONSE_TIMEOUT`]. Two addresses can so hold all 16 places for that
//! long (8 answers each; with one bound of 4 before, it took four): the
//! trade made so that a page load from one browser is never cut. A
//! connection holds its head buffer ([`MAX_HEAD_BYTES`], allocated when
//! it is accepted): 16 of them (and one waiting) under 150 KiB, beside
//! the program's own state. Files are written from the table, never
//! copied.
//!
//! **Not yet tried with a browser.** Everything here is tested with
//! programs on loopback, none with a real browser. Still to be seen with
//! one: how it retries a connection closed for a newcomer (an idle
//! preconnect past its address's bound), answered 503 or a WebSocket
//! closed with 1013; that a page served by name reaches the
//! WebSocket under [`OriginPolicy::SameHost`] when it builds the URL from
//! `location.host`; that a page keeping to the rules of the default
//! [`CONTENT_SECURITY_POLICY`] loads under it, its WebAssembly included.

use crate::authority::{Authority, HostRule, Key, Reach, authority, authority_or, host_allowed};
use crate::conn::Conn;
use crate::hosts::HostList;
use crate::io::MAX_WRITE_BYTES;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};

use crate::prefix::canonical as canonical_ip;
use std::pin::Pin;
use std::prelude::rust_2024::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};

/// The largest request head read, in bytes: 8 KiB (a longer one is 431).
pub const MAX_HEAD_BYTES: usize = crate::head::MAX_HEAD_BYTES;

/// Header fields in a request head, at most (more is 431).
pub const MAX_HEADERS: usize = crate::head::MAX_HEADERS;

/// How long a connection has to send its whole request head: 5 s (then
/// 408).
pub const HEAD_TIMEOUT: Duration = Duration::from_secs(5);

/// How long writing an answer may take (a file, an error, the handshake's
/// answer): 30 s, then the connection is dropped.
pub const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Connections of one web listener between accept and session at once, at
/// most: 16 (see the module for what happens past it).
pub const MAX_HANDSHAKES: usize = 16;

/// Connections from one address that have not sent a whole head, at
/// most: 4 (see the module for what happens past it). Connections being
/// answered are not counted.
pub const MAX_HEADLESS_PER_ADDRESS: usize = 4;

/// How long a new connection is not closed for the per-address bound of
/// connections without a whole head: 100 ms, time for its head to come.
/// A browser opens several connections at once and the listener may
/// accept them all before any head arrives; without it, the newest would
/// close the oldest of the same page load.
pub const HEADLESS_GRACE: Duration = Duration::from_millis(100);

/// Connections from one address being answered (their whole head come),
/// at most: 8; one more is answered 503 with `Retry-After: 1` (see the
/// module).
pub const MAX_ANSWERING_PER_ADDRESS: usize = 8;

/// After a file's answer (not a refusal: see [`REFUSAL_TIMEOUT`]), how
/// long the listener reads (and drops) what the client still sends, waiting for it to close, so that its unread bytes
/// do not make the system reset the connection before the answer arrives.
pub const LINGER: Duration = Duration::from_secs(1);

/// How long writing a refusal (any 4xx or 5xx answer) may take: 250 ms.
/// It is small, and goes out at once to a client that reads; then the
/// connection is shut down and dropped, with no [`LINGER`], and its place
/// given back, so that a client sending requests that are refused holds
/// places only for that long.
pub const REFUSAL_TIMEOUT: Duration = Duration::from_millis(250);

/// The least rate at which an answer's body must be taken: 16 KiB a
/// second ([`WebOptions::min_write_rate`]).
pub const MIN_WRITE_RATE: usize = 16 * 1024;
/// The least time one piece of a body is given, whatever the rate.
pub const MIN_PIECE_TIME: Duration = Duration::from_millis(250);
/// How long a [`Place`] is kept for a handshake the program has not
/// finished ([`WebOptions::handshake_timeout`]).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The most upgrades of one address in the program's hands at once
/// ([`WebOptions::max_upgrading_per_address`]): a page opens its
/// WebSocket once, and a handshake takes milliseconds.
pub const MAX_UPGRADING_PER_ADDRESS: usize = 2;

/// The `Content-Security-Policy` of every file, by default: the page's own
/// scripts, styles, images and WebAssembly, `fetch` of its own files, and
/// WebSocket connections to any host (`ws:`), so that the page reaches
/// other devices as well; nothing from anywhere else, no plugins, and no
/// framing by another page.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' ws:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// [`CONTENT_SECURITY_POLICY`] on an HTTPS listener: WebSocket connections
/// under TLS only (`wss:`), the only ones a browser lets such a page open.
pub const CONTENT_SECURITY_POLICY_TLS: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' wss:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Of an HTTPS listener, the least [`WebOptions::headless_grace`]: 1 s. A
/// browser's connections spend some round trips on their handshakes
/// before any of their heads can come.
#[cfg(feature = "tls")]
pub const TLS_HEADLESS_GRACE: Duration = Duration::from_secs(1);

/// Bytes the linger reads at most before it gives up waiting.
const LINGER_BYTES: usize = 64 * 1024;

/// One file the web listener serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct File {
    /// Its path, starting with `/`, as requested (`/index.html`).
    pub path: &'static str,
    /// Its `Content-Type` (`text/html; charset=utf-8`).
    pub content_type: &'static str,
    /// `bytes` are gzipped: sent with `Content-Encoding: gzip`.
    pub gzip: bool,
    /// Its content.
    pub bytes: &'static [u8],
}

impl File {
    /// A file served as it is.
    pub const fn new(path: &'static str, content_type: &'static str, bytes: &'static [u8]) -> File {
        File {
            path,
            content_type,
            gzip: false,
            bytes,
        }
    }

    /// A file stored gzipped: `bytes` are the gzip of the content whose type
    /// is `content_type`.
    pub const fn gzip(
        path: &'static str,
        content_type: &'static str,
        bytes: &'static [u8],
    ) -> File {
        File {
            path,
            content_type,
            gzip: true,
            bytes,
        }
    }

    /// A WebAssembly module, served as `application/wasm` (the type
    /// `WebAssembly.instantiateStreaming` requires).
    pub const fn wasm(path: &'static str, bytes: &'static [u8]) -> File {
        File::new(path, "application/wasm", bytes)
    }

    /// A gzipped WebAssembly module, served as `application/wasm` with
    /// `Content-Encoding: gzip`.
    pub const fn wasm_gzip(path: &'static str, bytes: &'static [u8]) -> File {
        File::gzip(path, "application/wasm", bytes)
    }
}

/// Which pages may open the WebSocket: the upgrade's `Origin` (when it has
/// one) against the request's own `Host`. Under every policy an upgrade
/// with no `Origin` (a program, not a browser) is accepted, `Origin: null`
/// is refused unless [`WebOptions::allow_null_origin`], the `Origin` must
/// be `http://`, and the `Host` is checked as on every request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum OriginPolicy {
    /// The device's own page only (the default): the `Origin`'s host and
    /// port equal the request's `Host` (port 80 when not written), compared
    /// after strict parsing. A page must build its WebSocket URL from
    /// `location.host` (`"ws://" + location.host + "/"`): a page loaded by
    /// name that dials the device by address (or the other way round) sends
    /// an `Origin` that differs from the `Host` and is refused.
    #[default]
    SameHost,
    /// The device's own page, and pages of the origins in
    /// [`WebOptions::allowed_origins`], each an exact `host:port` (for
    /// other devices, from their peer list), and of those in
    /// [`WebOptions::origin_list`], which may change while the server runs
    /// (see [`OriginList`]).
    Listed,
    /// Any page whose host is on the local network by the `Host` rule
    /// (private, link-local and loopback literals, `.local` names,
    /// `localhost`, [`WebOptions::allowed_hosts`]), any port. Wider than
    /// "pages served by devices": a router's or a NAS's page, or a local
    /// development server, may then control the device. For reaching an
    /// device from another device's page before peer lists exist.
    LocalNetwork,
}

/// What a web listener serves, and to whom.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct WebOptions {
    /// The files (default none: every file is 404).
    pub files: &'static [File],
    /// The path served for `/` (default `/index.html`).
    pub index: &'static str,
    /// The path of the WebSocket upgrade (default `/`).
    pub ws_path: &'static str,
    /// The WebSocket subprotocol of the upgrade (default none). With one,
    /// an upgrade that offers subprotocols must offer this one (400
    /// otherwise), and [`Upgrade::protocol`] says whether to echo it; an
    /// upgrade that offers none is accepted. With none, what is offered
    /// is not looked at.
    pub ws_protocol: Option<&'static str>,
    /// A subprotocol that is refused with a message of its own, as the
    /// body of the 400, when it is offered without
    /// [`WebOptions::ws_protocol`]: for one a program has reserved and not
    /// built (default none).
    pub ws_reserved: Option<(&'static str, &'static str)>,
    /// Host names (or literals) accepted beside this network's, in lower
    /// case as [`WebOptions::allow_host`] stores them (default none).
    pub allowed_hosts: Vec<String>,
    /// Which pages may open the WebSocket (default
    /// [`OriginPolicy::SameHost`]).
    pub origin_policy: OriginPolicy,
    /// The origins [`OriginPolicy::Listed`] accepts beside the device's
    /// own, fixed, as [`WebOptions::allow_origin`] stores them (default
    /// none). Each is read as an [`OriginList`] reads its entries and
    /// compared in that normalised form; one that does not read is never
    /// matched.
    pub allowed_origins: Vec<String>,
    /// More origins [`OriginPolicy::Listed`] accepts, read at each upgrade:
    /// a list that may change while the server runs (default an empty one
    /// of its own; a clone of these options shares it). See [`OriginList`]
    /// and [`WebOptions::listed`].
    pub origin_list: OriginList,
    /// Accept an upgrade with `Origin: null` (default false; a sandboxed
    /// frame on any site sends it), under every policy.
    pub allow_null_origin: bool,
    /// See [`MAX_HEAD_BYTES`] (the default).
    pub max_head_bytes: usize,
    /// See [`HEAD_TIMEOUT`] (the default).
    pub head_timeout: Duration,
    /// See [`RESPONSE_TIMEOUT`] (the default).
    pub response_timeout: Duration,
    /// See [`MAX_HANDSHAKES`] (the default).
    pub max_handshakes: usize,
    /// See [`MAX_HEADLESS_PER_ADDRESS`] (the default).
    pub max_headless_per_address: usize,
    /// See [`HEADLESS_GRACE`] (the default).
    pub headless_grace: Duration,
    /// See [`MAX_ANSWERING_PER_ADDRESS`] (the default). Taken as at most
    /// [`WebOptions::max_handshakes`].
    pub max_answering_per_address: usize,
    /// Who the listener is for (default [`Reach::Lan`]): a listener
    /// whose peers are named is set [`Reach::Narrow`] and takes no
    /// `.local` name and no private address unlisted. A connection that
    /// came in on a loopback address is narrow whatever is set here
    /// (in a [`Pool`], which knows the connection's address; a program
    /// that calls [`serve`] itself on a loopback stream sets it).
    pub reach: Reach,
    /// Hosts accepted beside [`WebOptions::allowed_hosts`], in a list
    /// that may change while the listener runs (default an empty one).
    pub hosts: HostList,
    /// The least rate, in bytes a second, at which a client must take an
    /// answer's body (default [`MIN_WRITE_RATE`]). The body is written in
    /// pieces of 64 KiB; a piece not taken within the time this rate
    /// gives it (at least [`MIN_PIECE_TIME`]) ends the answer. So a
    /// client that asks for a large file and does not read loses its
    /// place in seconds, not after [`WebOptions::response_timeout`],
    /// which bounds only the head of an answer and a small one.
    pub min_write_rate: usize,
    /// How long an [`Upgrade`]'s [`Place`] is kept for a program that
    /// has not dropped it (default [`HANDSHAKE_TIMEOUT`]).
    pub handshake_timeout: Duration,
    /// The most upgrades of one address whose [`Place`] the program
    /// holds at once (default [`MAX_UPGRADING_PER_ADDRESS`]); one more
    /// is answered 503 with `Retry-After`.
    pub max_upgrading_per_address: usize,
    /// The `Content-Security-Policy` of every file (default
    /// [`CONTENT_SECURITY_POLICY`]). The default allows no inline script,
    /// no inline style (no `<style>` element, no `style=` attribute), no
    /// `data:` or remote image, nothing from another site: a page must keep
    /// its scripts, styles and images in files of its own. A `.wasm` file
    /// must be served as `application/wasm` ([`File::wasm`]).
    pub content_security_policy: &'static str,
    /// Where `GET /sdp/<endpoint>` finds a send's SDP (default none: the
    /// path is a file path like any other). With one set, the request is
    /// answered `200` with `Content-Type: application/sdp` and the text the
    /// source gives for `<endpoint>`, or `404` when it gives none. Behind
    /// the same Host rule and peer filter as every request.
    pub sdp: Option<SdpSource>,
}

/// The SDPs a device core's listener serves at `/sdp/<endpoint>`: a
/// function from the path's last part (as requested, not decoded) to the
/// send's SDP text, `None` when there is no such send. Called on the
/// listener's task: it must return quickly (read a copy the device keeps).
#[derive(Clone)]
pub struct SdpSource(std::sync::Arc<SdpFn>);

/// The function an [`SdpSource`] holds.
type SdpFn = dyn Fn(&str) -> Option<String> + Send + Sync;

impl SdpSource {
    /// A source answering with `f`.
    pub fn new(f: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> SdpSource {
        SdpSource(std::sync::Arc::new(f))
    }

    /// The SDP of `endpoint`.
    pub fn get(&self, endpoint: &str) -> Option<String> {
        (self.0)(endpoint)
    }
}

impl std::fmt::Debug for SdpSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SdpSource(..)")
    }
}

impl Default for WebOptions {
    fn default() -> WebOptions {
        WebOptions {
            files: &[],
            index: "/index.html",
            ws_path: "/",
            ws_protocol: None,
            ws_reserved: None,
            allowed_hosts: Vec::new(),
            origin_policy: OriginPolicy::SameHost,
            allowed_origins: Vec::new(),
            origin_list: OriginList::new(),
            allow_null_origin: false,
            max_head_bytes: MAX_HEAD_BYTES,
            head_timeout: HEAD_TIMEOUT,
            response_timeout: RESPONSE_TIMEOUT,
            max_handshakes: MAX_HANDSHAKES,
            max_headless_per_address: MAX_HEADLESS_PER_ADDRESS,
            headless_grace: HEADLESS_GRACE,
            max_answering_per_address: MAX_ANSWERING_PER_ADDRESS,
            reach: Reach::Lan,
            hosts: HostList::new(),
            min_write_rate: MIN_WRITE_RATE,
            handshake_timeout: HANDSHAKE_TIMEOUT,
            max_upgrading_per_address: MAX_UPGRADING_PER_ADDRESS,
            content_security_policy: CONTENT_SECURITY_POLICY,
            sdp: None,
        }
    }
}

impl WebOptions {
    /// The defaults, serving `files`.
    pub fn new(files: &'static [File]) -> WebOptions {
        WebOptions {
            files,
            ..WebOptions::default()
        }
    }

    /// The options of a device core's listener (the Anyway device
    /// contract, Provisional): no files; the stateless Origin rule,
    /// [`OriginPolicy::LocalNetwork`] with no extra hosts (no `Origin`
    /// accepted, `Origin: null` refused, an `https` origin refused, an
    /// `http://` origin accepted exactly when its host passes the Host
    /// rule, any port); the Host rule on every request. Add the SDP source
    /// with [`WebOptions::with_sdp`].
    pub fn device_core() -> WebOptions {
        WebOptions {
            origin_policy: OriginPolicy::LocalNetwork,
            ..WebOptions::default()
        }
    }

    /// The same options, serving `GET /sdp/<endpoint>` from `sdp`.
    pub fn with_sdp(mut self, sdp: SdpSource) -> WebOptions {
        self.sdp = Some(sdp);
        self
    }

    /// Accepts `host` as `Host` (and, under [`OriginPolicy::LocalNetwork`],
    /// in `Origin`), beside this network's: one exact name such as
    /// `studio.example`, or one literal such as `192.0.2.7` or
    /// `[2001:db8::7]`, without a port; no wildcard, no range, no
    /// sub-domains. Stored in lower case and compared without regard to
    /// case. Use it for a host outside the ranges the module lists, such
    /// as an address in 100.64/10 (carrier NAT, some mesh VPNs), which is
    /// refused otherwise.
    pub fn allow_host(mut self, host: &str) -> WebOptions {
        self.allowed_hosts.push(host.to_ascii_lowercase());
        self
    }

    /// Accepts pages of `origin` under [`OriginPolicy::Listed`]: an exact
    /// `host[:port]` or `http://host[:port]` (`192.0.2.7:65080`,
    /// `device-2.local`), the port 80 when not written; stored in lower
    /// case, and compared as [`OriginList`] compares (normalised: case,
    /// IPv6 written longer or shorter, one trailing dot of a name or IPv4 literal). Fixed
    /// once the listener starts: use an [`OriginList`] for origins that
    /// change.
    pub fn allow_origin(mut self, origin: &str) -> WebOptions {
        self.allowed_origins.push(origin.to_ascii_lowercase());
        self
    }

    /// Sets [`OriginPolicy::Listed`] and accepts, beside the device's own
    /// page, the pages of the origins in `list` as it is at each upgrade.
    /// Keep a clone of `list` to change it while the server runs.
    pub fn listed(mut self, list: OriginList) -> WebOptions {
        self.origin_policy = OriginPolicy::Listed;
        self.origin_list = list;
        self
    }
}

/// Origins of pages that may open the WebSocket under
/// [`OriginPolicy::Listed`], changeable while the server runs: a handle to
/// one shared list, cheap to clone (an `Arc`); every clone sees every
/// change. Give one clone to [`WebOptions::listed`] (or
/// [`WebOptions::origin_list`]) and keep another to change the list, for
/// example from the devices found by DNS-SD. The same list may serve
/// several web listeners.
///
/// **What it holds.** `http` origins, normalised: written
/// `http://host[:port]` (as a browser sends `Origin`) or `host[:port]`
/// (as [`WebOptions::allow_origin`] takes them), the port 80 when not
/// written. One trailing dot of a name or IPv4 literal is dropped (`device-2.local.`, as
/// DNS-SD gives an SRV target, is `device-2.local`); a browser never sends
/// one, and an `Origin` with one is still refused. The host is then read by
/// the strict rules of the module (lower-cased; an IPv6 literal in
/// brackets, compared as an address, so `[fd00:0::7]` is `[fd00::7]`; no
/// user information, no path, no second trailing dot, no zone, no
/// IPv4-mapped literal, no IPv4 literal but four plain decimal parts) and
/// stored as `http://host:port`. Names are ASCII only: a name with other
/// characters (an internationalised name, which RFC 6762 allows in
/// DNS-SD) is refused, since this crate has no IDNA conversion; convert it
/// to its punycode form (`xn--…`, what a browser sends) before inserting
/// it. Anything else (`https`, `ws`, `null`, a path, even `/`) is refused
/// with [`BadOrigin`]; `Origin: null` is
/// [`WebOptions::allow_null_origin`]'s alone. An `Origin` is accepted when
/// it reads to the same host and port as one in the list: exactly that
/// origin, no wildcard, no range, no sub-domain. The `Host` rule (against
/// DNS rebinding) and the peer filter apply to every request as before.
///
/// **Feeding it from the network.** Build the whole list from each new set
/// of devices found and give it to [`OriginList::set_lossy`]: every valid
/// entry is set at once and the refused ones are returned, so one bad
/// record neither blocks the update nor leaves devices that have left in
/// the list ([`OriginList::set`] is all or nothing, and `clear` then
/// `insert` shows upgrades a partial list between the two). Entries come
/// from the network: bound the list with [`OriginList::with_limit`] (the
/// default, [`OriginList::new`], has no bound), or cap what you feed it.
/// Under a limit, put the entries you know first (the device's own names,
/// fixed peers), since [`OriginList::set_lossy`] keeps the first ones, and
/// log the refusals whose [`BadOrigin::list_full`] is true: a full list
/// leaves devices out of it silently otherwise.
///
/// **What it can prove.** The list is only as trustworthy as what feeds
/// it. DNS-SD is not authenticated: any host on the local network that
/// announces itself as a device gets its page's origin listed. So the
/// Origin check keeps out pages of remote web sites (and, with the list,
/// local pages that nobody announced), not hosts of the local network,
/// which can connect without a browser and send no `Origin` at all.
///
/// **When a change applies.** Each WebSocket upgrade reads the list when it
/// checks its `Origin`; a change applies to every upgrade checked after it.
/// Sessions already open are not closed when their origin is removed: the
/// origin is checked once, at the upgrade, and is given to the program
/// with it ([`Upgrade::origin`]); a program that must close the sessions
/// of one origin keeps that record itself.
///
/// **The device's own page needs no entry.** Under
/// [`OriginPolicy::Listed`], as under [`OriginPolicy::SameHost`], a page
/// whose origin is the request's own `Host` (host and port) is accepted,
/// whatever port the listener was bound to. To accept its page under
/// another name (a page loaded by name that dials the device by address),
/// insert that origin once the listener's port is known:
/// `list.insert(&format!("{name}:{port}"))`.
#[derive(Clone, Default)]
pub struct OriginList {
    inner: Arc<ListInner>,
}

#[derive(Default)]
struct ListInner {
    /// The most origins held; `None`: no bound.
    limit: Option<usize>,
    set: std::sync::RwLock<std::collections::BTreeSet<String>>,
}

impl std::fmt::Debug for OriginList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("OriginList").field(&self.to_vec()).finish()
    }
}

/// An origin an [`OriginList`] refused: a text it does not take as an
/// `http` origin, or one more than its limit. The list is unchanged by it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BadOrigin {
    text: String,
    full: bool,
}

impl BadOrigin {
    /// The text refused, as given.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Whether it was refused because the list held its limit
    /// ([`OriginList::with_limit`]) and not for its form.
    pub fn list_full(&self) -> bool {
        self.full
    }
}

impl std::fmt::Display for BadOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.full {
            write!(f, "origin list full, origin refused: {:?}", self.text)
        } else {
            write!(
                f,
                "not an http origin (http://host[:port] or host[:port]): {:?}",
                self.text
            )
        }
    }
}

impl std::error::Error for BadOrigin {}

impl OriginList {
    /// An empty list, with no bound on its size.
    pub fn new() -> OriginList {
        OriginList::default()
    }

    /// An empty list that holds at most `limit` origins: past it,
    /// [`OriginList::insert`] and [`OriginList::set`] refuse, and
    /// [`OriginList::set_lossy`] keeps the first `limit` valid ones given.
    pub fn with_limit(limit: usize) -> OriginList {
        OriginList {
            inner: Arc::new(ListInner {
                limit: Some(limit),
                set: Default::default(),
            }),
        }
    }

    /// Its bound on the origins it holds, if it has one.
    pub fn limit(&self) -> Option<usize> {
        self.inner.limit
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, std::collections::BTreeSet<String>> {
        // A panic while the lock was held cannot leave the set half-changed
        // (each change is one call), so a poisoned lock is still sound.
        self.inner.set.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, std::collections::BTreeSet<String>> {
        self.inner.set.write().unwrap_or_else(|e| e.into_inner())
    }

    fn room(&self, len: usize) -> bool {
        self.inner.limit.is_none_or(|limit| len < limit)
    }

    /// Adds `origin`: `Ok(true)` when it was not there, `Ok(false)` when it
    /// was (written in any of its forms), [`BadOrigin`] when it is not an
    /// `http` origin or the list holds its limit.
    pub fn insert(&self, origin: &str) -> Result<bool, BadOrigin> {
        let key = list_key(origin).ok_or_else(|| bad(origin, false))?;
        let mut set = self.write();
        if set.contains(&key) {
            return Ok(false);
        }
        if !self.room(set.len()) {
            return Err(bad(origin, true));
        }
        Ok(set.insert(key))
    }

    /// Removes `origin` (written in any of its forms): whether it was there.
    pub fn remove(&self, origin: &str) -> bool {
        list_key(origin).is_some_and(|key| self.write().remove(&key))
    }

    /// Replaces the whole list with `origins`, at once: an upgrade sees the
    /// old list or the new one, never part of each. When one of them is not
    /// an `http` origin, or they are more than the limit, nothing changes
    /// and the first refused is returned. See [`OriginList::set_lossy`] to
    /// set the valid ones whatever the others are.
    pub fn set<I>(&self, origins: I) -> Result<(), BadOrigin>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let (new, mut refused) = self.build(origins);
        if refused.is_empty() {
            *self.write() = new;
            Ok(())
        } else {
            Err(refused.swap_remove(0))
        }
    }

    /// Replaces the whole list, at once, with the valid ones of `origins`
    /// (the first ones up to the limit), and returns those refused, in the
    /// order given: an upgrade sees the old list or the new one, never part
    /// of each. Use it when the origins come from the network (see the type).
    pub fn set_lossy<I>(&self, origins: I) -> Vec<BadOrigin>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let (new, refused) = self.build(origins);
        *self.write() = new;
        refused
    }

    /// The set `origins` make, and those refused.
    fn build<I>(&self, origins: I) -> (std::collections::BTreeSet<String>, Vec<BadOrigin>)
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let mut new = std::collections::BTreeSet::new();
        let mut refused = Vec::new();
        for origin in origins {
            let origin = origin.as_ref();
            match list_key(origin) {
                None => refused.push(bad(origin, false)),
                Some(key) if new.contains(&key) => {}
                Some(_) if !self.room(new.len()) => refused.push(bad(origin, true)),
                Some(key) => {
                    new.insert(key);
                }
            }
        }
        (new, refused)
    }

    /// Empties the list.
    pub fn clear(&self) {
        self.write().clear();
    }

    /// Whether `origin` (written in any of its forms) is in the list.
    pub fn contains(&self, origin: &str) -> bool {
        list_key(origin).is_some_and(|key| self.read().contains(&key))
    }

    /// How many origins the list holds.
    pub fn len(&self) -> usize {
        self.read().len()
    }

    /// Whether the list is empty.
    pub fn is_empty(&self) -> bool {
        self.read().is_empty()
    }

    /// The origins, each as `http://host:port`, in the order of their text.
    pub fn to_vec(&self) -> Vec<String> {
        self.read().iter().cloned().collect()
    }

    /// Whether an `Origin` already read as `o` is in the list.
    fn holds(&self, o: &Authority) -> bool {
        self.read().contains(&canonical(o))
    }
}

fn bad(origin: &str, full: bool) -> BadOrigin {
    BadOrigin {
        text: origin.to_string(),
        full,
    }
}

/// The normalised form of an `Origin` as a browser sends it: `Some("http://host:port")`
/// (host lower case, read by the listener's strict rules, the port 80 when
/// not written, one trailing dot of a name or IPv4 literal dropped, an
/// IPv6 literal compressed), the form [`OriginList`] stores and compares;
/// `None` for anything that is not an `http` origin (`null`, `https`, a
/// bare host). For a program's own policy, to compare
/// [`Upgrade::origin`] with origins it knows; the default policy does not
/// use it. (Provisional.)
pub fn normalise_origin(origin: &str) -> Option<String> {
    if !origin
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        return None;
    }
    list_key(&origin[7..])
}

/// The stored form of an origin given to an [`OriginList`] (or
/// [`WebOptions::allow_origin`]), or `None`.
fn list_key(origin: &str) -> Option<String> {
    // `null` is no host here: `Origin: null` is WebOptions::allow_null_origin's.
    if origin.eq_ignore_ascii_case("null") {
        return None;
    }
    let rest = origin.strip_prefix("http://").unwrap_or(origin);
    if rest.is_empty() || rest.contains("://") {
        return None;
    }
    // One trailing dot of a name or IPv4 literal (an SRV target's) dropped.
    let rest = if rest.starts_with('[') {
        std::borrow::Cow::Borrowed(rest)
    } else {
        let (host, port) = rest.split_at(rest.find(':').unwrap_or(rest.len()));
        match host.strip_suffix('.') {
            Some(host) => std::borrow::Cow::Owned(format!("{host}{port}")),
            None => std::borrow::Cow::Borrowed(rest),
        }
    };
    authority(&rest).map(|a| canonical(&a))
}

/// `http://host:port` of an authority read strictly: the host as its parsed
/// form writes it (an IPv6 literal compressed, in brackets).
fn canonical(a: &Authority) -> String {
    match &a.host {
        Key::V4(ip) => format!("http://{ip}:{}", a.port),
        Key::V6(ip) => format!("http://[{ip}]:{}", a.port),
        Key::Name(name) => format!("http://{name}:{}", a.port),
    }
}

/// A stream that gives `head` first, then what `inner` reads: the request
/// head already read, for the program's WebSocket handshake.
#[derive(Debug)]
pub struct Replay<S> {
    head: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Replay<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.pos < this.head.len() {
            let n = (this.head.len() - this.pos).min(buf.remaining());
            buf.put_slice(&this.head[this.pos..this.pos + n]);
            this.pos += n;
            if this.pos == this.head.len() {
                // Given out: its memory goes now, not with the session.
                this.head = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Replay<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // In pieces, as every accepted stream is written
        // ([`crate::io::Pieces`]): the program's WebSocket frames too.
        let piece = &buf[..buf.len().min(MAX_WRITE_BYTES)];
        Pin::new(&mut self.inner).poll_write(cx, piece)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A request that asked for the WebSocket upgrade and passed every check
/// here: the path, the `Host` and `Origin` rules, and the handshake
/// headers. No answer has been written. The program finishes the
/// handshake on [`Upgrade::stream`], which gives the request head again
/// and then the connection, and speaks its protocol on it; this crate
/// knows no WebSocket.
#[derive(Debug)]
pub struct Upgrade<S> {
    /// The connection, starting again at the request head.
    pub stream: Replay<S>,
    /// The request's `Origin`, as sent, when it had one.
    pub origin: Option<String>,
    /// Whether to echo [`WebOptions::ws_protocol`] in the 101: the
    /// request offered it.
    pub protocol: bool,
    /// The connection's place in its listener's pool. Keep it until the
    /// handshake is done or given up, then drop it.
    pub place: Place,
}

/// The place an [`Upgrade`]'s connection still holds in its [`Pool`]: one
/// of the pool's places, and one of its address's connections being
/// answered, so that handshakes the program has not finished are bounded
/// exactly as the answers written here are. Dropping it gives both back.
/// The program bounds its handshake in time
/// ([`WebOptions::response_timeout`] is the time an answer has here);
/// a place never dropped is a place lost.
pub struct Place {
    inner: Arc<PlaceInner>,
}

/// A place and what gives it back, once: the program dropping it, or
/// the pool when its time is up.
struct PlaceInner {
    mark: std::sync::Mutex<Option<Mark>>,
}

impl PlaceInner {
    /// Gives the place back; nothing the second time.
    fn release(&self) {
        let mark = self.mark.lock().ok().and_then(|mut m| m.take());
        let Some(mark) = mark else {
            return;
        };
        if let Some(handed) = &mark.handed {
            handed.count.fetch_sub(1, Ordering::Relaxed);
            let waker = handed.waker.lock().ok().and_then(|mut w| w.take());
            if let Some(waker) = waker {
                waker.wake();
            }
        }
        // Dropping the mark gives back its address's count.
    }
}

impl std::fmt::Debug for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Place(..)")
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.inner.release();
    }
}

/// A place in the program's hands: when it is due back, whose it is.
type HandedPlace = (Instant, Option<IpAddr>, Arc<PlaceInner>);

/// The upgrades of a pool that are in the program's hands: how many, and
/// who to wake when one gives its place back.
#[derive(Default)]
struct Handed {
    /// Each with the time its place is taken back at.
    places: std::sync::Mutex<Vec<HandedPlace>>,
    count: AtomicUsize,
    waker: std::sync::Mutex<Option<std::task::Waker>>,
}

/// The headers a program adds to its 101 answer, so that the upgrade has
/// the policy every other answer of the listener has.
pub const UPGRADE_HEADERS: [(&str, &str); 2] = [
    ("referrer-policy", "no-referrer"),
    ("cross-origin-resource-policy", "same-origin"),
];

/// Serves one connection: a file or an error is answered here, and the
/// connection ends (`None`); a WebSocket upgrade is returned for the
/// program to finish.
pub async fn serve<S>(stream: S, options: &WebOptions) -> Option<Upgrade<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = Instant::now() + options.head_timeout;
    let mark = Mark {
        headed: Arc::new(AtomicBool::new(false)),
        answering: Arc::new(AtomicUsize::new(0)),
        counted: false,
        handed: None,
        source: None,
    };
    serve_until(stream, options, &Scheme::HTTP, deadline, mark, None).await
}

/// What a listener speaks, HTTP or HTTPS, and what follows from it.
#[derive(Clone)]
struct Scheme {
    /// How an origin of the same scheme begins.
    origin: &'static str,
    /// Its port when none is written.
    port: u16,
    /// `Strict-Transport-Security`, when it is sent.
    hsts: Option<String>,
    /// Told of who was served, on an HTTPS listener.
    #[cfg(feature = "tls")]
    turns: Option<crate::turns::Turns>,
}

impl Scheme {
    const HTTP: Scheme = Scheme {
        origin: "http://",
        port: 80,
        hsts: None,
        #[cfg(feature = "tls")]
        turns: None,
    };
}

/// What a connection tells its pool: whether its whole head has come, and
/// (once it has) its place among its address's connections being
/// answered, given back when it ends, however it ends.
struct Mark {
    headed: Arc<AtomicBool>,
    /// Its address's connections being answered.
    answering: Arc<AtomicUsize>,
    counted: bool,
    /// Its pool's count of upgrades in the program's hands.
    handed: Option<Arc<Handed>>,
    /// Its address, in a pool.
    source: Option<IpAddr>,
}

impl Mark {
    /// It is being refused: counted again as without a head (so that its
    /// address's newcomers displace it first), no more as being answered.
    fn refusing(&mut self) {
        self.headed.store(false, Ordering::Relaxed);
        if self.counted {
            self.answering.fetch_sub(1, Ordering::Relaxed);
            self.counted = false;
        }
    }

    /// The head has come: counted as being answered, unless its address
    /// already has `max` (then `false`, and not counted).
    fn headed(&mut self, max: usize) -> bool {
        self.headed.store(true, Ordering::Relaxed);
        if self.answering.fetch_add(1, Ordering::Relaxed) >= max {
            self.answering.fetch_sub(1, Ordering::Relaxed);
            return false;
        }
        self.counted = true;
        true
    }
}

impl Drop for Mark {
    fn drop(&mut self) {
        if self.counted {
            self.answering.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// [`serve`], the whole head due by `deadline` (the accept's time plus the
/// head timeout), telling its pool by `mark`: the WebSocket and its
/// upgrade's `Origin`, if it had one.
async fn serve_until<S>(
    mut stream: S,
    options: &WebOptions,
    scheme: &Scheme,
    deadline: Instant,
    mut mark: Mark,
    local: Option<IpAddr>,
) -> Option<Upgrade<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = vec![0u8; options.max_head_bytes];
    let len = match timeout_at(deadline, read_head(&mut stream, &mut head)).await {
        Ok(Ok(len)) => {
            let max = options
                .max_answering_per_address
                .min(options.max_handshakes);
            if !mark.headed(max) {
                // Its address has as many being answered as it may: told
                // to come back, never closed silently (a GET or an upgrade).
                let head_only = head.starts_with(b"HEAD ");
                let mut a = Answer::error(503, head_only);
                a.extra = "Retry-After: 1";
                mark.refusing();
                answer(&mut stream, options, scheme, a).await;
                return None;
            }
            len
        }
        Ok(Err(HeadEnd::TooLarge)) => {
            mark.refusing();
            answer(&mut stream, options, scheme, Answer::error(431, false)).await;
            return None;
        }
        // The client closed or failed before a whole head: nobody to answer.
        Ok(Err(HeadEnd::Closed)) => return None,
        Err(_) => {
            mark.refusing();
            answer(&mut stream, options, scheme, Answer::error(408, false)).await;
            return None;
        }
    };
    head.truncate(len);
    let route = route(&head, options, scheme, local);
    #[cfg(feature = "tls")]
    if let (Some(turns), Some(ip)) = (&scheme.turns, mark.source)
        && !matches!(&route, Route::Answer(a) if a.status >= 400)
    {
        turns.served(ip);
    }
    match route {
        Route::Answer(a) => {
            if a.status >= 400 {
                mark.refusing();
            }
            answer(&mut stream, options, scheme, a).await;
            None
        }
        Route::Upgrade { protocol, origin } => {
            // Its place, and its address's count, go with it, for the
            // handshake time at most.
            let handed = mark.handed.clone();
            let source = mark.source;
            // An address has only so many handshakes in the program's
            // hands at once: those places cannot be taken back from
            // here before their time, so a few addresses must not hold
            // them all.
            let kept = handed.as_ref().is_some_and(|handed| {
                handed.places.lock().is_ok_and(|places| {
                    let held = |p: &&HandedPlace| {
                        p.1 == source && p.2.mark.lock().is_ok_and(|m| m.is_some())
                    };
                    places.iter().filter(held).count() >= options.max_upgrading_per_address
                })
            });
            if kept {
                let mut a = Answer::error(503, false);
                a.extra = "Retry-After: 1";
                mark.refusing();
                answer(&mut stream, options, scheme, a).await;
                return None;
            }
            let inner = Arc::new(PlaceInner {
                mark: std::sync::Mutex::new(Some(mark)),
            });
            if let Some(handed) = handed {
                handed.count.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut places) = handed.places.lock() {
                    places.push((
                        Instant::now() + options.handshake_timeout,
                        source,
                        Arc::clone(&inner),
                    ));
                }
            }
            Some(Upgrade {
                stream: Replay {
                    head,
                    pos: 0,
                    inner: stream,
                },
                origin,
                protocol,
                place: Place { inner },
            })
        }
    }
}

/// An upgrade on a listener's connection, plain or under TLS.
pub type Upgraded = Upgrade<Conn>;

type Served = Option<Upgraded>;

/// One connection of a web listener between accept and session.
struct Slot {
    source: IpAddr,
    /// The peer's address and port.
    peer: SocketAddr,
    accepted: Instant,
    /// Its whole request head has come: it is being answered or
    /// handshaking, and is never the one closed for a newcomer.
    headed: Arc<AtomicBool>,
    serving: Pin<Box<dyn Future<Output = Served> + Send>>,
}

/// The connections of one web listener between accept and answer, with
/// the upgrades whose [`Place`] the program still holds, bounded as the
/// module says.
pub struct Pool {
    options: Arc<WebOptions>,
    scheme: Arc<Scheme>,
    #[cfg(feature = "tls")]
    tls: Option<crate::tls::Tls>,
    /// Oldest first.
    slots: Vec<Slot>,
    /// A connection accepted while every place was held by one with a
    /// whole head: placed as soon as one frees. While it waits the
    /// listener accepts nothing more (the system's backlog queues).
    waiting: Option<(TcpStream, SocketAddr, Instant)>,
    /// Per address with a connection here: how many are being answered.
    answering: HashMap<IpAddr, Arc<AtomicUsize>>,
    /// The upgrades handed to the program that still hold their places.
    handed: Arc<Handed>,
    /// Wakes the pool when the next kept place is due back.
    place_timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl Pool {
    /// An empty pool that serves by `options`.
    pub fn new(options: WebOptions) -> Pool {
        Pool {
            options: Arc::new(options),
            scheme: Arc::new(Scheme::HTTP),
            #[cfg(feature = "tls")]
            tls: None,
            slots: Vec::new(),
            waiting: None,
            answering: HashMap::new(),
            handed: Arc::default(),
            place_timer: None,
        }
    }

    /// An empty pool of an HTTPS listener: it speaks no plain HTTP.
    ///
    /// A connection is without a head until its handshake is done and its
    /// head has come, both within [`WebOptions::head_timeout`] of the
    /// accept, and so gives way as a silent one does. The WebSocket takes
    /// pages of `https` origins only: under [`OriginPolicy::SameHost`] the
    /// device's own; under [`OriginPolicy::Listed`] those whose host and
    /// port are listed, so list `host:443` for an `https` page on its
    /// usual port.
    #[cfg(feature = "tls")]
    pub fn with_tls(mut options: WebOptions, tls: crate::tls::Tls) -> Pool {
        options.headless_grace = options.headless_grace.max(TLS_HEADLESS_GRACE);
        let scheme = Scheme {
            origin: "https://",
            port: 443,
            hsts: tls.hsts().value(),
            turns: Some(tls.turns().clone()),
        };
        Pool {
            scheme: Arc::new(scheme),
            tls: Some(tls),
            ..Pool::new(options)
        }
    }

    /// Whether the listener should accept another connection now.
    pub fn accepting(&self) -> bool {
        self.waiting.is_none()
    }

    /// A connection just accepted from `source`.
    pub fn offer(&mut self, stream: TcpStream, source: SocketAddr) {
        self.place(stream, source, Instant::now());
    }

    /// Gives `stream` a place: past its address's bound of connections
    /// without a whole head, that address's oldest such (accepted at least
    /// the grace ago) is closed for it; with every place taken, the oldest
    /// connection without a whole head of the address with the most of
    /// them is closed for it (or, when none, the newcomer waits). A
    /// newcomer is never closed for connections being answered.
    fn place(&mut self, stream: TcpStream, peer: SocketAddr, accepted: Instant) {
        let source = peer.ip();
        let unheaded = |s: &Slot| !s.headed.load(Ordering::Relaxed);
        let headless = |slots: &[Slot], a: IpAddr| {
            slots
                .iter()
                .filter(|s| s.source == a && unheaded(s))
                .count()
        };
        if headless(&self.slots, source) >= self.options.max_headless_per_address {
            let old = Instant::now().checked_sub(self.options.headless_grace);
            let evictable = |s: &Slot| {
                s.source == source && unheaded(s) && old.is_some_and(|old| s.accepted <= old)
            };
            if let Some(i) = self.slots.iter().position(evictable) {
                drop(self.slots.remove(i));
            }
            // Else every one is within its grace: the newcomer joins them,
            // under the pool's bound.
        }
        if self.held() >= self.options.max_handshakes {
            // The address with the most silent connections loses its
            // oldest; of addresses with as many, the one whose silent
            // connection is the oldest (the slots are oldest first, and
            // only a greater count takes over).
            let mut worst: Option<(usize, usize)> = None;
            for (i, s) in self.slots.iter().enumerate().filter(|(_, s)| unheaded(s)) {
                let n = headless(&self.slots, s.source);
                if worst.is_none_or(|(_, most)| n > most) {
                    worst = Some((i, n));
                }
            }
            match worst {
                Some((i, _)) => drop(self.slots.remove(i)),
                // Every place is being answered. An address that holds
                // far more of them than the newcomer's gives up its
                // longest answer; else the newcomer waits.
                None => match self.greediest(source) {
                    Some(i) => drop(self.slots.remove(i)),
                    None => {
                        self.waiting = Some((stream, peer, accepted));
                        return;
                    }
                },
            }
        }
        // Evictions too leave counts behind: at most one per place.
        self.forget();
        let headed = Arc::new(AtomicBool::new(false));
        let mark = Mark {
            headed: Arc::clone(&headed),
            answering: Arc::clone(self.answering.entry(source).or_default()),
            counted: false,
            handed: Some(Arc::clone(&self.handed)),
            source: Some(source),
        };
        let options = Arc::clone(&self.options);
        let scheme = Arc::clone(&self.scheme);
        #[cfg(feature = "tls")]
        let tls = self.tls.clone();
        let deadline = accepted + options.head_timeout;
        self.slots.push(Slot {
            source,
            peer,
            accepted,
            headed,
            serving: Box::pin(async move {
                let local = stream.local_addr().ok().map(|a| canonical_ip(a.ip()));
                #[cfg(feature = "tls")]
                let stream = match tls {
                    None => Conn::from(stream),
                    Some(tls) => timeout_at(deadline, tls.accept(stream)).await.ok()?.ok()?,
                };
                #[cfg(not(feature = "tls"))]
                let stream = Conn::from(stream);
                serve_until(stream, &options, &scheme, deadline, mark, local).await
            }),
        });
    }

    /// With every place being answered: the oldest connection of the
    /// address that holds the most places, when that is at least two
    /// more than `newcomer`'s address holds. So two addresses cannot shut
    /// the listener to a third by filling it with slow answers, and one
    /// address's own page load (its connections all its own) is never
    /// cut for itself. An upgrade in the program's hands cannot be
    /// closed from here; it has its own time limit.
    fn greediest(&self, newcomer: IpAddr) -> Option<usize> {
        let held = |a: IpAddr| self.slots.iter().filter(|s| s.source == a).count();
        let mine = held(newcomer);
        let mut most: Option<(usize, usize)> = None;
        for (i, s) in self.slots.iter().enumerate() {
            let n = held(s.source);
            if most.is_none_or(|(_, m)| n > m) {
                most = Some((i, n));
            }
        }
        most.filter(|&(_, n)| n >= mine + 2).map(|(i, _)| i)
    }

    /// Takes back the places the program has kept past their time, and
    /// says when the next is due.
    fn expire(&mut self) -> Option<Instant> {
        let Ok(mut places) = self.handed.places.lock() else {
            return None;
        };
        let now = Instant::now();
        places.retain(|(due, _, place)| {
            if *due <= now {
                place.release();
            }
            *due > now && place.mark.lock().is_ok_and(|m| m.is_some())
        });
        places.iter().map(|(due, _, _)| *due).min()
    }

    /// The places taken: the connections here, and the upgrades in the
    /// program's hands.
    fn held(&self) -> usize {
        self.slots.len() + self.handed.count.load(Ordering::Relaxed)
    }

    /// Forgets the counts of addresses with no connection here.
    fn forget(&mut self) {
        self.answering.retain(|_, n| Arc::strong_count(n) > 1);
    }

    /// Polls every connection, giving each upgraded one to `upgraded` with
    /// its peer's address and port and its upgrade's `Origin`, and
    /// places the waiting one when a place frees. Whether anything ended.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        mut upgraded: impl FnMut(Upgraded, SocketAddr),
    ) -> bool {
        let mut progressed = false;
        // A place given back by the program wakes this task.
        if let Ok(mut waker) = self.handed.waker.lock() {
            *waker = Some(cx.waker().clone());
        }
        // And so does the time a kept place is taken back at.
        if let Some(due) = self.expire() {
            let mut sleep = Box::pin(tokio::time::sleep_until(due));
            if sleep.as_mut().poll(cx).is_ready() {
                self.expire();
                progressed = true;
            } else {
                self.place_timer = Some(sleep);
            }
        } else {
            self.place_timer = None;
        }
        loop {
            let mut i = 0;
            while let Some(slot) = self.slots.get_mut(i) {
                match slot.serving.as_mut().poll(cx) {
                    Poll::Pending => i += 1,
                    Poll::Ready(ws) => {
                        progressed = true;
                        let peer = slot.peer;
                        drop(self.slots.remove(i));
                        if let Some(upgrade) = ws {
                            upgraded(upgrade, peer);
                        }
                    }
                }
            }
            if progressed {
                self.forget();
            }
            let room = self.held() < self.options.max_handshakes
                || self.slots.iter().any(|s| !s.headed.load(Ordering::Relaxed));
            match self.waiting.take() {
                Some((stream, peer, accepted)) if room => {
                    progressed = true;
                    self.place(stream, peer, accepted);
                    // Polled now, so that it registers its wakers.
                }
                waiting => {
                    self.waiting = waiting;
                    return progressed;
                }
            }
        }
    }
}

/// Why no whole head was read.
#[derive(Debug, PartialEq, Eq)]
enum HeadEnd {
    /// The client ended its side, or the stream failed.
    Closed,
    /// `buf` is full and holds no whole head.
    TooLarge,
}

/// Reads into `buf` until it holds a whole request head (up to an empty
/// line): its length with what came after it, all of `buf` it filled.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut [u8]) -> Result<usize, HeadEnd> {
    let mut filled = 0;
    loop {
        if filled == buf.len() {
            return Err(HeadEnd::TooLarge);
        }
        let n = match stream.read(&mut buf[filled..]).await {
            Ok(0) | Err(_) => return Err(HeadEnd::Closed),
            Ok(n) => n,
        };
        // The end of the head may straddle reads: look back 3 bytes.
        let from = filled.saturating_sub(3);
        filled += n;
        let seen = &buf[from..filled];
        if seen.windows(2).any(|w| w == b"\n\n") || seen.windows(3).any(|w| w == b"\n\r\n") {
            return Ok(filled);
        }
    }
}

/// What to do with a request.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    /// Answer it (a file or an error) and close.
    Answer(Answer),
    /// Hand it to the WebSocket handshake; echo the subprotocol when
    /// `protocol`. `origin`: the request's `Origin`, as sent, when it had
    /// one (it passed the origin rule), for the access policy.
    Upgrade {
        protocol: bool,
        origin: Option<String>,
    },
}

/// An answer: a status, maybe a file, maybe one more header.
#[derive(Debug, PartialEq, Eq)]
struct Answer {
    status: u16,
    /// A `HEAD`: no body.
    head_only: bool,
    file: Option<&'static File>,
    /// A body made for this request (an SDP from [`WebOptions::sdp`]),
    /// served as `application/sdp`, when there is no file.
    made: Option<Vec<u8>>,
    /// `Vary: Accept-Encoding`: the path has a gzipped form.
    vary: bool,
    /// One more header line, without its CRLF, or empty.
    extra: &'static str,
    /// An error's body in place of its status line, or empty.
    message: &'static str,
}

impl Answer {
    fn error(status: u16, head_only: bool) -> Answer {
        Answer {
            status,
            head_only,
            file: None,
            made: None,
            vary: false,
            extra: match status {
                405 => "Allow: GET, HEAD",
                426 => "Sec-WebSocket-Version: 13",
                _ => "",
            },
            message: "",
        }
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        304 => "Not Modified",
        406 => "Not Acceptable",
        408 => "Request Timeout",
        426 => "Upgrade Required",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

/// Writes `a`, shuts the stream down, then, for a file, waits a little for
/// the client to close (see [`LINGER`]); a refusal (4xx, 5xx) is written
/// within [`REFUSAL_TIMEOUT`] and has no linger: what the client has
/// already sent is read and dropped (so that the system does not reset the
/// connection for unread bytes), nothing is waited for.
async fn answer<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    options: &WebOptions,
    scheme: &Scheme,
    a: Answer,
) {
    let mut head = String::with_capacity(512);
    let body: &[u8];
    let error_body;
    // Writing to a String does not fail.
    let _ = write!(head, "HTTP/1.1 {} {}\r\n", a.status, reason(a.status));
    match a.file {
        Some(file) => {
            // A 304 has the file's head and no body.
            body = if a.status == 304 { &[] } else { file.bytes };
            let _ = write!(head, "ETag: {}\r\n", etag(file));
            let _ = write!(head, "Content-Type: {}\r\n", file.content_type);
            if file.gzip {
                head.push_str("Content-Encoding: gzip\r\n");
            }
            if a.vary {
                head.push_str("Vary: Accept-Encoding\r\n");
            }
            let policy = options.content_security_policy;
            let policy = if scheme.port == 443 && policy == CONTENT_SECURITY_POLICY {
                CONTENT_SECURITY_POLICY_TLS
            } else {
                policy
            };
            let _ = write!(head, "Content-Security-Policy: {policy}\r\n");
        }
        None if a.made.is_some() => {
            body = a.made.as_deref().unwrap_or_default();
            head.push_str("Content-Type: application/sdp\r\n");
        }
        None => {
            error_body = if a.message.is_empty() {
                format!("{} {}\n", a.status, reason(a.status))
            } else {
                format!("{}\n", a.message)
            };
            body = error_body.as_bytes();
            head.push_str("Content-Type: text/plain; charset=utf-8\r\n");
        }
    }
    if a.status != 304 {
        let _ = write!(head, "Content-Length: {}\r\n", body.len());
    }
    if !a.extra.is_empty() {
        let _ = write!(head, "{}\r\n", a.extra);
    }
    if let Some(hsts) = &scheme.hsts {
        let _ = write!(head, "Strict-Transport-Security: {hsts}\r\n");
    }
    head.push_str(
        "Cache-Control: no-cache\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\nConnection: close\r\n\r\n",
    );
    let refusal = a.status >= 400;
    let limit = if refusal {
        REFUSAL_TIMEOUT
    } else {
        options.response_timeout
    };
    // The head, and a body of one piece, within the answer's time. A
    // longer body piece by piece, each within the time the least rate
    // gives it: an answer may take as long as its size needs, but not
    // stand still.
    let body = if a.head_only { &[][..] } else { body };
    let (first, more) = body.split_at(body.len().min(MAX_WRITE_BYTES));
    let start = async {
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(first).await?;
        stream.flush().await
    };
    if !matches!(timeout(limit, start).await, Ok(Ok(()))) {
        return;
    }
    for piece in more.chunks(MAX_WRITE_BYTES) {
        let rate = options.min_write_rate.max(1) as u64;
        let allowed = Duration::from_millis(piece.len() as u64 * 1000 / rate).max(MIN_PIECE_TIME);
        let write = async {
            stream.write_all(piece).await?;
            stream.flush().await
        };
        if !matches!(timeout(allowed, write).await, Ok(Ok(()))) {
            return;
        }
    }
    if !matches!(timeout(limit, stream.shutdown()).await, Ok(Ok(()))) {
        return;
    }
    if refusal {
        let mut sink = [0u8; 512];
        let mut read = 0;
        std::future::poll_fn(|cx| {
            while read < LINGER_BYTES {
                let mut buf = ReadBuf::new(&mut sink);
                match Pin::new(&mut *stream).poll_read(cx, &mut buf) {
                    Poll::Ready(Ok(())) if !buf.filled().is_empty() => read += buf.filled().len(),
                    _ => break,
                }
            }
            Poll::Ready(())
        })
        .await;
        return;
    }
    let linger = async {
        let mut sink = [0u8; 512];
        let mut read = 0;
        while read < LINGER_BYTES {
            match stream.read(&mut sink).await {
                Ok(0) | Err(_) => return,
                Ok(n) => read += n,
            }
        }
    };
    let _ = timeout(LINGER, linger).await;
}

/// The values of every header field named `name`, as text (a value that is
/// not UTF-8 is `None`).
fn values<'h>(
    headers: &'h [httparse::Header<'h>],
    name: &'static str,
) -> impl Iterator<Item = Option<&'h str>> + 'h {
    headers
        .iter()
        .filter(move |h| h.name.eq_ignore_ascii_case(name))
        .map(|h| {
            std::str::from_utf8(h.value)
                .ok()
                .map(|v| v.trim_matches([' ', '\t']))
        })
}

/// The one value of header `name`: `Ok(None)` when absent, `Err(())` when
/// repeated or not text.
fn single<'h>(
    headers: &'h [httparse::Header<'h>],
    name: &'static str,
) -> Result<Option<&'h str>, ()> {
    let mut all = values(headers, name);
    let first = all.next();
    if all.next().is_some() {
        return Err(());
    }
    match first {
        None => Ok(None),
        Some(None) => Err(()),
        Some(Some(v)) => Ok(Some(v)),
    }
}

/// The comma-separated tokens of every header `name`, trimmed; a value that
/// is not text gives one empty token.
fn tokens<'h>(
    headers: &'h [httparse::Header<'h>],
    name: &'static str,
) -> impl Iterator<Item = &'h str> + 'h {
    values(headers, name).flat_map(|v| {
        v.unwrap_or("")
            .split(',')
            .map(|t| t.trim_matches([' ', '\t']))
    })
}

/// At most this many files' tags are kept (a server's files are few; past it a tag is worked
/// out anew on each request).
const ETAGS_KEPT: usize = 1024;

/// A file's entity tag, a strong one: `"<length>-<hash>"` in hexadecimal, the hash FNV-1a
/// (64 bits) of its bytes as sent (the gzipped form's tag is of the gzipped bytes). It tells
/// one build of a file from the next, not a forged file from the true one. Worked out once for
/// each file (its bytes are `'static`, so their place and length name them) and kept.
fn etag(file: &File) -> String {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static KEPT: OnceLock<Mutex<HashMap<(usize, usize), u64>>> = OnceLock::new();
    let key = (file.bytes.as_ptr() as usize, file.bytes.len());
    let kept = KEPT.get_or_init(Default::default);
    let known = kept
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&key)
        .copied();
    let hash = known.unwrap_or_else(|| {
        let hash = file.bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, &b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        });
        let mut kept = kept.lock().unwrap_or_else(|p| p.into_inner());
        if kept.len() < ETAGS_KEPT {
            kept.insert(key, hash);
        }
        hash
    });
    format!("\"{:x}-{hash:016x}\"", file.bytes.len())
}

/// Whether the `Accept-Encoding` fields take gzip.
fn accepts_gzip(headers: &[httparse::Header<'_>]) -> bool {
    let mut gzip = None;
    let mut any = None;
    for t in tokens(headers, "accept-encoding") {
        let mut parts = t.split(';');
        let coding = parts.next().unwrap_or("").trim();
        let mut q = true;
        for p in parts {
            let p = p.trim();
            if let Some(v) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")) {
                // q=0, 0.0, 0.00, 0.000: not acceptable.
                q = !(v.starts_with('0') && v.bytes().skip(1).all(|b| b == b'.' || b == b'0'));
            }
        }
        if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
            gzip = Some(q);
        } else if coding == "*" {
            any = Some(q);
        }
    }
    gzip.or(any).unwrap_or(false)
}

/// Whether `key` is a `Sec-WebSocket-Key`: 16 bytes in canonical base64
/// (the last character before `==` carries only 2 bits: A, Q, g or w).
fn key_ok(key: &str) -> bool {
    key.len() == 24
        && key.ends_with("==")
        && key[..22]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        && matches!(key.as_bytes()[21], b'A' | b'Q' | b'g' | b'w')
}

/// The one value of header `name` as sent, untrimmed (a WebSocket handshake reads
/// these so): `Ok(None)` when absent, `Err(())` when repeated or not text.
fn single_raw<'h>(
    headers: &'h [httparse::Header<'h>],
    name: &'static str,
) -> Result<Option<&'h str>, ()> {
    let mut all = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name));
    let first = all.next();
    if all.next().is_some() {
        return Err(());
    }
    match first {
        None => Ok(None),
        Some(h) => std::str::from_utf8(h.value).map(Some).map_err(|_| ()),
    }
}

/// Decides what a whole request head is answered with.
fn route(head: &[u8], options: &WebOptions, scheme: &Scheme, local: Option<IpAddr>) -> Route {
    let mut fields = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut fields);
    match req.parse(head) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => return Route::Answer(Answer::error(400, false)),
        Err(httparse::Error::TooManyHeaders) => return Route::Answer(Answer::error(431, false)),
        Err(_) => return Route::Answer(Answer::error(400, false)),
    }
    let (Some(method), Some(target), Some(version)) = (req.method, req.path, req.version) else {
        return Route::Answer(Answer::error(400, false));
    };
    let headers: &[httparse::Header<'_>] = req.headers;
    let head_only = method == "HEAD";
    let refuse = |status| Route::Answer(Answer::error(status, head_only));
    // No control character inside any value, as the API reader has it
    // (`head::parse_head`): what is read here may be passed on (the
    // `Origin`, to the program) and written out.
    let clean = |h: &httparse::Header<'_>| {
        std::str::from_utf8(h.value)
            .is_ok_and(|v| crate::head::value_is_clean(v.trim_matches([' ', '\t'])))
    };
    if !headers.iter().all(clean) {
        return refuse(400);
    }

    // The hosts listed now: the fixed ones and the list that may change.
    let mut listed = options.hosts.to_vec();
    listed.extend(options.allowed_hosts.iter().cloned());
    let rule = HostRule {
        reach: options.reach,
        listed: &listed,
        local,
    };
    // Exactly one Host, whatever the version: a file is behind the Host
    // rule as everything is.
    let host = match single(headers, "host") {
        Err(()) | Ok(None) => return refuse(400),
        Ok(Some(host)) if !host_allowed(host, &rule) => return refuse(403),
        Ok(Some(host)) => host,
    };
    let _ = version;
    // One Origin at most, whatever is asked for, as the API reader has
    // it: two are a request that two readers could read two ways.
    if single(headers, "origin").is_err() {
        return refuse(400);
    }
    if !target.starts_with('/') {
        return refuse(400);
    }
    let path = target.split('?').next().unwrap_or(target);

    if tokens(headers, "upgrade").any(|t| t.eq_ignore_ascii_case("websocket")) {
        if method != "GET" || version < 1 {
            return refuse(400);
        }
        if path != options.ws_path {
            return refuse(404);
        }
        let origin = match single(headers, "origin") {
            Err(()) => return refuse(400),
            Ok(None) => None,
            Ok(Some(origin)) if !origin_allowed_by(origin, host, options, scheme, &rule) => {
                return refuse(403);
            }
            Ok(Some(origin)) => Some(origin.to_string()),
        };
        // As a WebSocket handshake reads them, so that nothing passes here that its
        // handshake then refuses without an answer: one Upgrade field that
        // is exactly websocket, one Connection field with the Upgrade
        // token, one version field that is exactly 13, one canonical key.
        match single_raw(headers, "upgrade") {
            Ok(Some(v)) if v.eq_ignore_ascii_case("websocket") => {}
            _ => return refuse(400),
        }
        match single_raw(headers, "connection") {
            Ok(Some(v))
                if v.split([' ', ','])
                    .any(|t| t.eq_ignore_ascii_case("upgrade")) => {}
            _ => return refuse(400),
        }
        if single_raw(headers, "sec-websocket-version") != Ok(Some("13")) {
            return refuse(426);
        }
        match single_raw(headers, "sec-websocket-key") {
            Ok(Some(key)) if key_ok(key) => {}
            _ => return refuse(400),
        }
        let mut offered = tokens(headers, "sec-websocket-protocol")
            .filter(|t| !t.is_empty())
            .peekable();
        let protocol = offered.peek().is_some();
        let Some(wanted) = options.ws_protocol else {
            return Route::Upgrade {
                protocol: false,
                origin,
            };
        };
        let mut reserved = None;
        if protocol
            && !offered.any(|t| {
                if let Some((name, message)) = options.ws_reserved
                    && t == name
                {
                    reserved = Some(message);
                }
                t == wanted
            })
        {
            // None of what it offers is spoken here; a reserved one is
            // answered with its own message.
            let mut a = Answer::error(400, head_only);
            if let Some(message) = reserved {
                a.message = message;
            }
            return Route::Answer(a);
        }
        return Route::Upgrade { protocol, origin };
    }

    if method != "GET" && method != "HEAD" {
        return refuse(405);
    }
    if let (Some(endpoint), Some(sdp)) = (path.strip_prefix("/sdp/"), &options.sdp) {
        return match sdp.get(endpoint) {
            Some(text) => Route::Answer(Answer {
                status: 200,
                head_only,
                file: None,
                made: Some(text.into_bytes()),
                vary: false,
                extra: "",
                message: "",
            }),
            None => refuse(404),
        };
    }
    let path = if path == "/" { options.index } else { path };
    let mut plain = None;
    let mut gzipped = None;
    for f in options.files.iter().filter(|f| f.path == path) {
        if f.gzip {
            gzipped = gzipped.or(Some(f));
        } else {
            plain = plain.or(Some(f));
        }
    }
    let file = match (gzipped, plain) {
        (None, None) => return refuse(404),
        (Some(g), _) if accepts_gzip(headers) => g,
        (_, Some(p)) => p,
        (Some(_), None) => return refuse(406),
    };
    // Held by the client as it is (RFC 9110 13.1.2: `*`, or a tag that names these bytes; the
    // comparison is weak, so `W/` is dropped): not sent again.
    let tag = etag(file);
    let held = tokens(headers, "if-none-match")
        .any(|t| t == "*" || t.strip_prefix("W/").unwrap_or(t) == tag);
    Route::Answer(Answer {
        status: if held { 304 } else { 200 },
        head_only,
        file: Some(file),
        made: None,
        vary: gzipped.is_some(),
        extra: "",
        message: "",
    })
}

/// Whether an `Origin` may open the WebSocket of a request whose `Host` is
/// `host`, by the options' policy (see [`OriginPolicy`]).
#[cfg(test)]
fn origin_allowed(origin: &str, host: &str, options: &WebOptions) -> bool {
    let rule = HostRule {
        reach: options.reach,
        listed: &options.allowed_hosts,
        local: None,
    };
    origin_allowed_by(origin, host, options, &Scheme::HTTP, &rule)
}

/// As the doc above, with the request's own Host rule.
fn origin_allowed_by(
    origin: &str,
    host: &str,
    options: &WebOptions,
    scheme: &Scheme,
    rule: &HostRule<'_>,
) -> bool {
    if origin == "null" {
        return options.allow_null_origin;
    }
    let Some(rest) = origin.strip_prefix(scheme.origin) else {
        return false;
    };
    let Some(o) = authority_or(rest, scheme.port) else {
        return false;
    };
    let same =
        authority_or(host, scheme.port).is_some_and(|h| h.host == o.host && h.port == o.port);
    match options.origin_policy {
        OriginPolicy::SameHost => same,
        OriginPolicy::Listed => {
            same || {
                let key = canonical(&o);
                options
                    .allowed_origins
                    .iter()
                    .any(|a| list_key(a).is_some_and(|a| a == key))
                    || options.origin_list.holds(&o)
            }
        }
        OriginPolicy::LocalNetwork => host_allowed(rest, rule),
    }
}

#[cfg(test)]
#[path = "page_tests.rs"]
mod tests;
