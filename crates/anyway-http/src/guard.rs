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

use crate::authority::host_allowed;

/// The request headers a preflight is answered with: only those the APIs
/// here read from a browser's request.
pub const ALLOWED_REQUEST_HEADERS: &str = "Content-Type, Accept";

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
}

/// A request the guard refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The status to answer with.
    pub code: u16,
    /// Why, for the answer's body.
    pub reason: &'static str,
}

/// The `Host` and `Origin` checks. `hosts`: the hosts served beside this
/// network's (see [`host_allowed`]).
pub fn check_source(req: &Checked<'_>, cors: &Cors, hosts: &[String]) -> Result<(), Refusal> {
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
    if let Some(origin) = req.origin
        && changes_state(req.method)
        && !cors.allows_write(origin)
    {
        return Err(Refusal {
            code: 403,
            reason: "this origin may not change anything through the API",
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
pub fn check(req: &Checked<'_>, cors: &Cors, hosts: &[String]) -> Result<(), Refusal> {
    check_source(req, cors, hosts)?;
    check_body_type(req)
}

#[cfg(test)]
mod tests {
    use super::*;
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
                &[],
            );
            assert_eq!(e.unwrap_err().code, 403);
            // And with the right type (after a preflight it could not pass).
            let e = check(&req("PATCH", Some("http://evil.example"), json), cors, &[]);
            assert_eq!(e.unwrap_err().code, 403);
            assert_eq!(
                check(&req("DELETE", Some("null"), None), cors, &[])
                    .unwrap_err()
                    .code,
                403
            );
            // Reads are answered (without the CORS header, the handler's part).
            assert!(check(&req("GET", Some("http://evil.example"), None), cors, &[]).is_ok());
        }
        for cors in [&listed, &read_any] {
            assert!(check(&req("PATCH", Some("http://ok.example"), json), cors, &[]).is_ok());
        }
        // A controller that is not a browser sends no Origin.
        assert!(check(&req("POST", None, json), &listed, &[]).is_ok());
        // Whoever writes must say JSON, also under the open policy.
        for cors in [&listed, &Cors::Any] {
            for ct in [
                None,
                Some("text/plain"),
                Some("application/x-www-form-urlencoded"),
            ] {
                assert_eq!(
                    check(&req("POST", None, ct), cors, &[]).unwrap_err().code,
                    415
                );
                assert_eq!(
                    check(&req("PUT", None, ct), cors, &[]).unwrap_err().code,
                    415
                );
            }
        }
        assert!(check(&req("DELETE", None, None), &listed, &[]).is_ok());
    }

    #[test]
    fn the_host_is_checked_for_every_method() {
        let cors = Cors::Any;
        let mut r = req("GET", None, None);
        r.host = Some("evil.example");
        assert_eq!(check(&r, &cors, &[]).unwrap_err().code, 403);
        r.host = None;
        assert!(check(&r, &cors, &[]).is_ok());
        r.method = "DELETE";
        assert_eq!(check(&r, &cors, &[]).unwrap_err().code, 400);
    }
}
