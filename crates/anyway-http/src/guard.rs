// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The guard of an API a browser can reach: who may change anything
//! through it.
//!
//! A web page of any site can make a browser send requests to a device on
//! the user's network. Three checks, made before a handler runs, keep such
//! a page from changing anything ([`check`]):
//!
//! 1. **`Host`** ([`crate::authority::host_allowed`]): a page that makes
//!    its own name resolve to the device's address (DNS rebinding) sends
//!    that name as `Host`. Checked for every method.
//! 2. **`Origin`**: a browser names the page's origin on every request
//!    that can change state. Such a request is refused unless the
//!    [`Cors`] policy lets that origin write. A request with no `Origin`
//!    is from a program, not a page.
//! 3. **`Content-Type`**: a page can send `text/plain` with no preflight.
//!    A request with a body must say `application/json`, which a page
//!    cannot send without a preflight that the policy answers.
//!
//! Reads are answered whatever the origin: whether a page may *see* the
//! answer is CORS, the handler's headers ([`Cors::allows`]).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use core::net::IpAddr;

use crate::authority::{HostRule, Reach, host_allowed};
use crate::head::{Secret, UncheckedRequest};

/// The request headers a preflight is answered with: only those the APIs
/// here read from a browser's request.
pub const ALLOWED_REQUEST_HEADERS: &str = "Content-Type, Accept";

/// [`ALLOWED_REQUEST_HEADERS`] of an API that asks for access tokens.
pub const ALLOWED_REQUEST_HEADERS_WITH_TOKENS: &str = "Content-Type, Accept, Authorization";

/// Which `Origin`s may use an API from a browser.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Cors {
    /// These origins only (compared with ASCII case ignored), to read and
    /// to write. Empty, the default: no page may do either.
    Listed(Vec<String>),
    /// Every origin may read and write: for a test bench only (any page of
    /// any site can then change the device).
    Any,
    /// Every origin may read; only these may write.
    AnyRead(Vec<String>),
    /// No page at all: a request that has an `Origin`, whatever its
    /// method, is refused. For what only programs read (metrics, say): a
    /// browser sends no `Origin` on a plain navigation or an `<img>`, but
    /// it does on every `fetch` from another origin, and those are the
    /// requests whose answer a page could try to use.
    NoPages,
}

impl Default for Cors {
    fn default() -> Cors {
        Cors::Listed(Vec::new())
    }
}

impl Cors {
    fn listed(list: &[String], origin: &str) -> bool {
        list.iter().any(|o| o.eq_ignore_ascii_case(origin))
    }

    /// Whether a page of `origin` may send a request that changes state.
    pub fn allows_write(&self, origin: &str) -> bool {
        match self {
            Cors::Any => true,
            Cors::Listed(list) | Cors::AnyRead(list) => Cors::listed(list, origin),
            Cors::NoPages => false,
        }
    }

    /// The `Access-Control-Allow-Origin` value for an answer to `method`
    /// from `origin`, or `None` when the page may not see it. `origin` is
    /// echoed only as the request head gave it, and
    /// [`crate::head::parse_head`] lets no control character through.
    pub fn allows(&self, origin: &str, method: &str) -> Option<String> {
        match self {
            Cors::Any => Some("*".into()),
            Cors::Listed(list) => Cors::listed(list, origin).then(|| origin.to_string()),
            Cors::AnyRead(list) => {
                if Cors::listed(list, origin) {
                    Some(origin.to_string())
                } else {
                    (!changes_state(method)).then(|| "*".into())
                }
            }
            Cors::NoPages => None,
        }
    }
}

/// Whether a method can change state: every one but `GET`, `HEAD` and
/// `OPTIONS`.
pub fn changes_state(method: &str) -> bool {
    !matches!(method, "GET" | "HEAD" | "OPTIONS")
}

/// Whether a `Content-Type` is `application/json` (parameters ignored).
pub fn is_json(content_type: Option<&str>) -> bool {
    content_type.is_some_and(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/json")
    })
}

/// What of a request the guard reads.
#[derive(Clone, Copy, Debug)]
pub struct Checked<'a> {
    /// The method, as sent.
    pub method: &'a str,
    /// The `Host` header.
    pub host: Option<&'a str>,
    /// The `Origin` header.
    pub origin: Option<&'a str>,
    /// The `Content-Type` header.
    pub content_type: Option<&'a str>,
    /// Whether the request asks to upgrade to WebSocket.
    pub websocket: bool,
}

/// A request the guard refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The status to answer with.
    pub code: u16,
    /// Why, for the answer's body.
    pub reason: &'static str,
}

/// The `Host` and `Origin` checks.
///
/// - A `Host` the rule does not serve: 403, for every method. No `Host`:
///   400 when the method can change state.
/// - An `Origin` under [`Cors::NoPages`]: 403, for every method.
/// - An `Origin` on a request that can change state: 403 unless the
///   policy lets that origin write.
/// - An `Origin` on a WebSocket upgrade: 403 unless the policy lets that
///   origin read. A browser applies no CORS to a WebSocket: it sends the
///   handshake from any page and gives the page every message, so the
///   server's check of `Origin` is the only one there is.
pub fn check_source(req: &Checked<'_>, cors: &Cors, hosts: &HostRule<'_>) -> Result<(), Refusal> {
    match req.host {
        Some(host) if !host_allowed(host, hosts) => {
            return Err(Refusal {
                code: 403,
                reason: "this Host is not served",
            });
        }
        None if changes_state(req.method) => {
            return Err(Refusal {
                code: 400,
                reason: "a Host header is required",
            });
        }
        _ => {}
    }
    let Some(origin) = req.origin else {
        return Ok(());
    };
    if matches!(cors, Cors::NoPages) {
        return Err(Refusal {
            code: 403,
            reason: "no web page may use this",
        });
    }
    if changes_state(req.method) && !cors.allows_write(origin) {
        return Err(Refusal {
            code: 403,
            reason: "this origin may not change anything through the API",
        });
    }
    if req.websocket && cors.allows(origin, "GET").is_none() {
        return Err(Refusal {
            code: 403,
            reason: "this origin may not open a WebSocket here",
        });
    }
    Ok(())
}

/// The `Content-Type` check: a `POST`, `PATCH` or `PUT` says
/// `application/json`.
pub fn check_body_type(req: &Checked<'_>) -> Result<(), Refusal> {
    if matches!(req.method, "POST" | "PATCH" | "PUT") && !is_json(req.content_type) {
        return Err(Refusal {
            code: 415,
            reason: "the Content-Type must be application/json",
        });
    }
    Ok(())
}

/// All three checks.
pub fn check(req: &Checked<'_>, cors: &Cors, hosts: &HostRule<'_>) -> Result<(), Refusal> {
    check_source(req, cors, hosts)?;
    check_body_type(req)
}

/// What a listener lets in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// Which pages may read and write.
    pub cors: Cors,
    /// Who the listener is for ([`Reach`]).
    pub reach: Reach,
    /// Hosts served beside the rule's own ([`HostRule::listed`]).
    pub hosts: Vec<String>,
}

/// A request that passed the guard: the only kind a handler is given.
///
/// It is not an [`UncheckedRequest`] and does not pass for one: what is
/// written for `&UncheckedRequest` cannot be handed a `Request`, nor the
/// other way round, so no helper takes both by accident. It reads
/// through its own methods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    inner: UncheckedRequest,
    read_only: bool,
    #[cfg(feature = "auth")]
    access: Option<crate::auth::Access>,
}

impl Request {
    /// The method.
    pub fn method(&self) -> &str {
        &self.inner.method
    }

    /// The request target (path and query).
    pub fn target(&self) -> &str {
        &self.inner.target
    }

    /// `Host`.
    pub fn host(&self) -> Option<&str> {
        self.inner.host.as_deref()
    }

    /// `Origin`.
    pub fn origin(&self) -> Option<&str> {
        self.inner.origin.as_deref()
    }

    /// `Content-Type`.
    pub fn content_type(&self) -> Option<&str> {
        self.inner.content_type.as_deref()
    }

    /// `Access-Control-Request-Headers`.
    pub fn request_headers(&self) -> Option<&str> {
        self.inner.request_headers.as_deref()
    }

    /// `Sec-WebSocket-Key`, when the request asks to upgrade to
    /// WebSocket.
    pub fn websocket_key(&self) -> Option<&str> {
        self.inner.websocket_key.as_deref()
    }

    /// Whether the connection ends after the answer.
    pub fn close(&self) -> bool {
        self.inner.close
    }

    /// `Authorization`: none once an access token was checked.
    pub fn authorization(&self) -> Option<&Secret> {
        self.inner.authorization.as_ref()
    }

    /// The body.
    pub fn body(&self) -> &[u8] {
        &self.inner.body
    }

    /// Whether the request comes from a page that may read and may not
    /// write: it has an `Origin`, and the policy does not let that
    /// origin change anything ([`Cors::allows_write`]).
    ///
    /// The guard has already refused such a page's `POST`. It cannot
    /// refuse what the page sends later on a WebSocket it was let open
    /// (under [`Cors::AnyRead`] or [`Cors::Any`] every page may open
    /// one): **a service takes no command on a connection whose request
    /// is read-only**, and sends it only what a `GET` would have given.
    pub fn read_only(&self) -> bool {
        self.read_only
    }

    /// What its access token says, where the server asks for one
    /// (`api::Server::tls_and_tokens`). `None` without an authorizer, and
    /// for a path that needs no token.
    #[cfg(feature = "auth")]
    pub fn access(&self) -> Option<&crate::auth::Access> {
        self.access.as_ref()
    }

    /// The same, its token checked and taken out.
    #[cfg(feature = "auth")]
    pub(crate) fn authorized(mut self, access: Option<crate::auth::Access>) -> Request {
        self.inner.authorization = None;
        self.inner.target = crate::head::without_token(&self.inner.target);
        self.access = access;
        self
    }

    /// The request, its checks behind it.
    pub fn into_inner(self) -> UncheckedRequest {
        self.inner
    }
}

/// The guard: all of [`check`] on a request as read, for a connection
/// whose local address is `local` (see [`HostRule::local`]). The only
/// way to a [`Request`].
pub fn admit(
    request: UncheckedRequest,
    policy: &Policy,
    local: Option<IpAddr>,
) -> Result<Request, Refusal> {
    let rule = HostRule {
        reach: policy.reach,
        listed: &policy.hosts,
        local,
    };
    check(
        &Checked {
            method: &request.method,
            host: request.host.as_deref(),
            origin: request.origin.as_deref(),
            content_type: request.content_type.as_deref(),
            websocket: request.websocket_key.is_some(),
        },
        &policy.cors,
        &rule,
    )?;
    let read_only = request
        .origin
        .as_deref()
        .is_some_and(|origin| !policy.cors.allows_write(origin));
    Ok(Request {
        inner: request,
        read_only,
        #[cfg(feature = "auth")]
        access: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    #[test]
    fn json_types() {
        assert!(is_json(Some("application/json")));
        assert!(is_json(Some("Application/JSON; charset=utf-8")));
        for bad in [
            None,
            Some("text/plain"),
            Some("application/jsonx"),
            Some(""),
        ] {
            assert!(!is_json(bad), "{bad:?}");
        }
    }

    fn req<'a>(method: &'a str, origin: Option<&'a str>, ct: Option<&'a str>) -> Checked<'a> {
        Checked {
            method,
            host: Some("127.0.0.1"),
            origin,
            content_type: ct,
            websocket: false,
        }
    }

    #[test]
    fn a_page_cannot_write_without_being_let() {
        let json = Some("application/json");
        let listed = Cors::Listed(vec!["http://ok.example".into()]);
        let read_any = Cors::AnyRead(vec!["http://ok.example".into()]);
        for cors in [&listed, &read_any, &Cors::default()] {
            // The no-preflight POST of a hostile page.
            let e = check(
                &req("POST", Some("http://evil.example"), Some("text/plain")),
                cors,
                &HostRule::default(),
            );
            assert_eq!(e.unwrap_err().code, 403);
            // And with the right type (after a preflight it could not pass).
            let e = check(
                &req("PATCH", Some("http://evil.example"), json),
                cors,
                &HostRule::default(),
            );
            assert_eq!(e.unwrap_err().code, 403);
            assert_eq!(
                check(
                    &req("DELETE", Some("null"), None),
                    cors,
                    &HostRule::default()
                )
                .unwrap_err()
                .code,
                403
            );
            // Reads are answered (without the CORS header, the handler's part).
            assert!(
                check(
                    &req("GET", Some("http://evil.example"), None),
                    cors,
                    &HostRule::default()
                )
                .is_ok()
            );
        }
        for cors in [&listed, &read_any] {
            assert!(
                check(
                    &req("PATCH", Some("http://ok.example"), json),
                    cors,
                    &HostRule::default()
                )
                .is_ok()
            );
        }
        // A controller that is not a browser sends no Origin.
        assert!(check(&req("POST", None, json), &listed, &HostRule::default()).is_ok());
        // Whoever writes must say JSON, also under the open policy.
        for cors in [&listed, &Cors::Any] {
            for ct in [
                None,
                Some("text/plain"),
                Some("application/x-www-form-urlencoded"),
            ] {
                assert_eq!(
                    check(&req("POST", None, ct), cors, &HostRule::default())
                        .unwrap_err()
                        .code,
                    415
                );
                assert_eq!(
                    check(&req("PUT", None, ct), cors, &HostRule::default())
                        .unwrap_err()
                        .code,
                    415
                );
            }
        }
        assert!(check(&req("DELETE", None, None), &listed, &HostRule::default()).is_ok());
    }

    #[test]
    fn the_host_is_checked_for_every_method() {
        let cors = Cors::Any;
        let mut r = req("GET", None, None);
        r.host = Some("evil.example");
        assert_eq!(
            check(&r, &cors, &HostRule::default()).unwrap_err().code,
            403
        );
        r.host = None;
        assert!(check(&r, &cors, &HostRule::default()).is_ok());
        r.method = "DELETE";
        assert_eq!(
            check(&r, &cors, &HostRule::default()).unwrap_err().code,
            400
        );
    }

    /// A browser sends a WebSocket handshake from any page and applies
    /// no CORS to it: the `Origin` check is the server's alone.
    #[test]
    fn a_page_cannot_open_a_websocket_without_being_let() {
        let ws = |origin| Checked {
            websocket: true,
            ..req("GET", origin, None)
        };
        let listed = Cors::Listed(vec!["http://ok.example".into()]);
        let evil = Some("http://evil.example");
        let none = HostRule::default();
        assert_eq!(check(&ws(evil), &listed, &none).unwrap_err().code, 403);
        assert_eq!(
            check(&ws(evil), &Cors::default(), &none).unwrap_err().code,
            403
        );
        assert_eq!(
            check(&ws(Some("null")), &listed, &none).unwrap_err().code,
            403
        );
        // The same GET with no upgrade is answered (CORS withholds it).
        assert!(check(&req("GET", evil, None), &listed, &none).is_ok());
        // A program (no Origin), a listed page, and the policies that let
        // every page read.
        assert!(check(&ws(None), &listed, &none).is_ok());
        assert!(check(&ws(Some("http://ok.example")), &listed, &none).is_ok());
        assert!(check(&ws(evil), &Cors::Any, &none).is_ok());
        assert!(check(&ws(evil), &Cors::AnyRead(vec![]), &none).is_ok());
    }

    #[test]
    fn no_pages_refuses_every_origin_whatever_the_method() {
        let none = HostRule::default();
        for method in ["GET", "HEAD", "OPTIONS", "POST", "DELETE"] {
            for origin in ["http://evil.example", "http://127.0.0.1", "null"] {
                let r = req(method, Some(origin), Some("application/json"));
                assert_eq!(check(&r, &Cors::NoPages, &none).unwrap_err().code, 403);
            }
        }
        assert!(check(&req("GET", None, None), &Cors::NoPages, &none).is_ok());
        assert_eq!(Cors::NoPages.allows("http://127.0.0.1", "GET"), None);
        assert!(!Cors::NoPages.allows_write("http://127.0.0.1"));
    }

    #[test]
    fn only_the_guard_makes_a_request() {
        let head = |text: &str| crate::head::parse_head(text.as_bytes()).unwrap().0;
        let policy = Policy::default();
        let ok = admit(
            head("GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
            &policy,
            None,
        )
        .unwrap();
        assert_eq!((ok.method(), ok.target()), ("GET", "/x"));
        assert!(!ok.read_only());
        for (text, code) in [
            ("GET /x HTTP/1.1\r\nHost: evil.example\r\n\r\n", 403),
            (
                "POST /x HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://evil.example\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n",
                403,
            ),
            (
                "POST /x HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n",
                415,
            ),
            (
                "GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                403,
            ),
        ] {
            assert_eq!(
                admit(head(text), &policy, None).unwrap_err().code,
                code,
                "{text}"
            );
        }
        // The connection's own address, routable or not, is a Host served.
        let text = "GET /x HTTP/1.1\r\nHost: 203.0.113.5:8080\r\n\r\n";
        assert_eq!(admit(head(text), &policy, None).unwrap_err().code, 403);
        assert!(admit(head(text), &policy, Some("203.0.113.5".parse().unwrap())).is_ok());
    }

    /// Under `AnyRead` any page may open a WebSocket; the service is
    /// told which requests come from a page that may only read.
    #[test]
    fn a_request_says_when_its_page_may_only_read() {
        let head = |origin: &str| {
            let text = format!(
                "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\n{origin}Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            );
            crate::head::parse_head(text.as_bytes()).unwrap().0
        };
        let policy = |cors| Policy {
            cors,
            ..Policy::default()
        };
        let any_read = policy(Cors::AnyRead(vec!["http://ok.example".into()]));
        let stranger = admit(head("Origin: http://evil.example\r\n"), &any_read, None).unwrap();
        assert!(stranger.read_only() && stranger.websocket_key().is_some());
        let listed = admit(head("Origin: http://ok.example\r\n"), &any_read, None).unwrap();
        assert!(!listed.read_only());
        // A program (no Origin) is not a page.
        assert!(!admit(head(""), &any_read, None).unwrap().read_only());
        // Where every page may write, none is read-only.
        let any = policy(Cors::Any);
        assert!(
            !admit(head("Origin: http://evil.example\r\n"), &any, None)
                .unwrap()
                .read_only()
        );
    }
}
