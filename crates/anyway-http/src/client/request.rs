// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A request, and how it is written.

use std::prelude::rust_2024::*;
use std::time::Duration;

use super::{Error, Url};
use crate::answer::Fields;
use crate::head::Secret;

/// The most bytes of answer body when a request does not say.
pub const DEFAULT_LIMIT: usize = 256 * 1024;
/// The time for a whole call when a request does not say.
pub const DEFAULT_TIME: Duration = Duration::from_secs(5);
/// The longest head written.
const MAX_HEAD: usize = 16 * 1024;

/// Fields this client writes itself, or that would change what an answer
/// or a connection means.
const OWN: [&str; 14] = [
    "host",
    "content-length",
    "content-type",
    "connection",
    "transfer-encoding",
    "accept-encoding",
    "authorization",
    "upgrade",
    "expect",
    "te",
    "trailer",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
];

/// A request. Its `Debug` shows no token, no field that may carry a
/// secret, and of the body its length.
#[derive(Clone)]
pub struct Request {
    pub(super) method: String,
    pub(super) url: Url,
    fields: Vec<(String, String)>,
    body: Option<(String, Vec<u8>)>,
    pub(super) bearer: Option<Secret>,
    pub(super) limit: usize,
    pub(super) within: Duration,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let body = self.body.as_ref().map_or(0, |(_, b)| b.len());
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("fields", &Fields(&self.fields))
            .field("bearer", &self.bearer)
            .field("body", &format_args!("{body} bytes"))
            .field("limit", &self.limit)
            .field("within", &self.within)
            .finish()
    }
}

impl Request {
    /// A request of `method`.
    pub fn new(method: &str, url: Url) -> Request {
        Request {
            method: method.to_string(),
            url,
            fields: Vec::new(),
            body: None,
            bearer: None,
            limit: DEFAULT_LIMIT,
            within: DEFAULT_TIME,
        }
    }

    /// A `GET`.
    pub fn get(url: Url) -> Request {
        Request::new("GET", url)
    }

    /// With one more header field. The call fails with
    /// [`Error::BadRequest`] for a name or a value that is not plain, and
    /// for a field that the client writes itself (`Host`, the length and
    /// type of the body, `Authorization`, all that is about the
    /// connection, and `Sec-WebSocket-...`).
    #[must_use]
    pub fn header(mut self, name: &str, value: &str) -> Request {
        self.fields.push((name.to_string(), value.to_string()));
        self
    }

    /// With a body of this type.
    #[must_use]
    pub fn body(mut self, content_type: &str, body: Vec<u8>) -> Request {
        self.body = Some((content_type.to_string(), body));
        self
    }

    /// With an access token (RFC 6750). It goes over TLS only: to another
    /// URL the call fails before it connects ([`Error::TokenInClear`]).
    #[must_use]
    pub fn bearer(mut self, token: Secret) -> Request {
        self.bearer = Some(token);
        self
    }

    /// At most this many bytes of answer body ([`DEFAULT_LIMIT`]).
    #[must_use]
    pub fn limit(mut self, bytes: usize) -> Request {
        self.limit = bytes;
        self
    }

    /// The time for the whole call ([`DEFAULT_TIME`]): the look-up of the
    /// name, the connection, TLS, the request and the last byte of the
    /// answer.
    #[must_use]
    pub fn within(mut self, time: Duration) -> Request {
        self.within = time;
        self
    }

    /// Where it goes.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Whether it changes nothing, so that it may be sent again.
    pub(super) fn is_safe(&self) -> bool {
        matches!(self.method.as_str(), "GET" | "HEAD") && self.body.is_none()
    }

    /// The request as sent, with `more` fields of the client's own.
    pub(super) fn encode(&self, more: &str) -> Result<Vec<u8>, Error> {
        let method = !self.method.is_empty()
            && self.method.len() <= 16
            && self.method.bytes().all(|b| b.is_ascii_uppercase());
        // (CONNECT and TRACE have other forms, and no use here.)
        if !method || matches!(self.method.as_str(), "CONNECT" | "TRACE") {
            return Err(Error::BadRequest);
        }
        let token = self.bearer.is_some()
            || crate::head::without_token(self.url.target()) != self.url.target();
        if token && !self.url.scheme().is_secure() {
            return Err(Error::TokenInClear);
        }
        let mut out = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\n",
            self.method,
            self.url.target(),
            self.url.authority()
        );
        let mut push = |name: &str, value: &str| {
            let plain = !value.is_empty() && value.bytes().all(|b| matches!(b, b' '..=b'~'));
            if !plain || out.len() + name.len() + value.len() > MAX_HEAD {
                return Err(Error::BadRequest);
            }
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
            Ok(())
        };
        for (name, value) in &self.fields {
            let lower = name.to_ascii_lowercase();
            let plain =
                !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
            if !plain || OWN.contains(&lower.as_str()) || lower.starts_with("sec-websocket-") {
                return Err(Error::BadRequest);
            }
            push(name, value)?;
        }
        if let Some(token) = &self.bearer {
            // RFC 6750 section 2.1: no space, or two words would be read.
            let b68 = |b: u8| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b);
            if token.expose().is_empty() || !token.expose().bytes().all(b68) {
                return Err(Error::BadRequest);
            }
            push("Authorization", &format!("Bearer {}", token.expose()))?;
        }
        let body = match &self.body {
            Some((kind, body)) => {
                push("Content-Type", kind)?;
                body.as_slice()
            }
            None => &[],
        };
        if self.body.is_some() || matches!(self.method.as_str(), "POST" | "PUT" | "PATCH") {
            push("Content-Length", &body.len().to_string())?;
        }
        out.push_str(more);
        out.push_str("\r\n");
        let mut out = out.into_bytes();
        out.extend_from_slice(body);
        Ok(out)
    }
}
