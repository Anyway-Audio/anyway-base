// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Where a request goes.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::prelude::rust_2024::*;

use crate::authority::{Key, authority_or};
use crate::head::without_token;
use crate::prefix::canonical;

/// The longest URL read.
pub const MAX_URL_BYTES: usize = 4096;

/// An absolute `http`, `https`, `ws` or `wss` URL, read strictly: no
/// userinfo, no fragment, printable ASCII only, and an IP address only in
/// its plain form.
///
/// It may carry the address found for its host ([`Url::found_at`]): then
/// that is where the connection goes, nothing is looked up, and `Host`
/// and the certificate are still the URL's own.
#[derive(Clone, PartialEq, Eq)]
pub struct Url {
    scheme: Scheme,
    /// As in `Host`, without the port.
    text: String,
    host: Key,
    port: u16,
    target: String,
    found: Option<SocketAddr>,
}

/// The scheme of a [`Url`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// `http`.
    Http,
    /// `https`.
    Https,
    /// `ws`.
    Ws,
    /// `wss`.
    Wss,
}

impl Scheme {
    /// Whether it is under TLS.
    pub const fn is_secure(self) -> bool {
        matches!(self, Scheme::Https | Scheme::Wss)
    }

    /// Whether it opens a WebSocket.
    pub const fn is_websocket(self) -> bool {
        matches!(self, Scheme::Ws | Scheme::Wss)
    }

    const fn text(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
            Scheme::Ws => "ws",
            Scheme::Wss => "wss",
        }
    }

    const fn port(self) -> u16 {
        if self.is_secure() { 443 } else { 80 }
    }
}

/// Not a URL this client takes (see [`Url`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadUrl;

impl fmt::Display for BadUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a plain http, https, ws or wss URL")
    }
}

impl std::error::Error for BadUrl {}

fn target_is_plain(target: &str) -> bool {
    target.starts_with('/')
        && target
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'#' | b'\\'))
}

impl Url {
    /// Reads a URL.
    pub fn parse(text: &str) -> Result<Url, BadUrl> {
        if text.len() > MAX_URL_BYTES {
            return Err(BadUrl);
        }
        let (scheme, rest) = text.split_once("://").ok_or(BadUrl)?;
        let scheme = [Scheme::Http, Scheme::Https, Scheme::Ws, Scheme::Wss]
            .into_iter()
            .find(|s| s.text().eq_ignore_ascii_case(scheme))
            .ok_or(BadUrl)?;
        let (authority, tail) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
        let host = authority_or(authority, scheme.port()).ok_or(BadUrl)?;
        let target = match tail.chars().next() {
            None => "/".to_string(),
            Some('/') => tail.to_string(),
            Some(_) => format!("/{tail}"),
        };
        if !target_is_plain(&target) {
            return Err(BadUrl);
        }
        Ok(Url {
            scheme,
            text: host.text,
            host: host.host,
            port: host.port,
            target,
            found: None,
        })
    }

    /// `target` (path and query, from its `/`) at an address. The zone of
    /// an IPv6 link-local address is used to connect, and is not in
    /// `Host`.
    pub fn at(scheme: Scheme, addr: SocketAddr, target: &str) -> Result<Url, BadUrl> {
        if !target_is_plain(target) || target.len() > MAX_URL_BYTES || addr.port() == 0 {
            return Err(BadUrl);
        }
        let (host, text) = match canonical(addr.ip()) {
            IpAddr::V4(ip) => (Key::V4(ip), ip.to_string()),
            IpAddr::V6(ip) => (Key::V6(ip), format!("[{ip}]")),
        };
        Ok(Url {
            scheme,
            text,
            host,
            port: addr.port(),
            target: target.to_string(),
            found: Some(addr),
        })
    }

    /// The same, reached at `addr`: what DNS-SD gave for its host. Only
    /// where to connect: `Host` and the certificate stay the URL's.
    #[must_use]
    pub fn found_at(mut self, addr: SocketAddr) -> Url {
        self.found = Some(addr);
        self
    }

    /// Another path and query on the same host.
    pub fn with_target(&self, target: &str) -> Result<Url, BadUrl> {
        if !target_is_plain(target) || target.len() > MAX_URL_BYTES {
            return Err(BadUrl);
        }
        Ok(Url {
            target: target.to_string(),
            ..self.clone()
        })
    }

    /// The scheme.
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The host.
    pub fn host(&self) -> &Key {
        &self.host
    }

    /// The port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Path and query.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The address it carries.
    pub fn found(&self) -> Option<SocketAddr> {
        self.found
    }

    /// Whether two URLs are of one scheme, host and port, and are reached
    /// at one address.
    pub fn same_origin(&self, other: &Url) -> bool {
        (self.scheme, &self.host, self.port, self.found)
            == (other.scheme, &other.host, other.port, other.found)
    }

    /// The host as in `Host`, without the port.
    #[cfg(feature = "tls")]
    pub(super) fn host_text(&self) -> String {
        self.text.clone()
    }

    /// The value of `Host`.
    pub(super) fn authority(&self) -> String {
        if self.port == self.scheme.port() {
            self.text.clone()
        } else {
            format!("{}:{}", self.text, self.port)
        }
    }
}

impl fmt::Display for Url {
    /// With the value of an `access_token` left out: it may be logged.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let target = without_token(&self.target);
        write!(f, "{}://{}{target}", self.scheme.text(), self.authority())
    }
}

impl fmt::Debug for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")?;
        match self.found {
            Some(addr) => write!(f, " (at {addr})"),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_read_strictly() {
        for (text, want) in [
            ("http://192.0.2.1", "http://192.0.2.1/"),
            (
                "HTTPS://Studio.Example:443/a?b=c",
                "https://studio.example/a?b=c",
            ),
            ("ws://[2001:DB8::1]:8010/ws", "ws://[2001:db8::1]:8010/ws"),
            ("wss://a.example?x", "wss://a.example/?x"),
            ("http://device.local:80/", "http://device.local/"),
            ("http://a/x?access_token=secret&y=1", "http://a/x?y=1"),
        ] {
            assert_eq!(Url::parse(text).unwrap().to_string(), want);
        }
        for bad in [
            "",
            "a",
            "ftp://a/",
            "http:/a/",
            "http://",
            "http://u@a/",
            "http://u:p@a/",
            "http://a/#x",
            "http://a#x",
            "http://a/ b",
            "http://a/\r\nX: y",
            "http://a/\u{e9}",
            "http://\u{e9}/",
            "http://a\\b/",
            "http://a/\\b",
            "http://a:0/",
            "http://a:99999/",
            "http://0x7f.1/",
            "http://2130706433/",
            "http://127.1/",
            "http://192.0.2.01/",
            "http://[fe80::1%5]/",
            "http://[::ffff:127.0.0.1]/",
            "http://a..b/",
        ] {
            assert_eq!(Url::parse(bad), Err(BadUrl), "{bad}");
        }
        assert_eq!(
            Url::parse(&format!("http://a/{}", "x".repeat(MAX_URL_BYTES))),
            Err(BadUrl)
        );
    }

    #[test]
    fn an_address_keeps_its_zone_to_itself() {
        let zoned: SocketAddr = "[fe80::1%3]:8010".parse().unwrap();
        let url = Url::at(Scheme::Http, zoned, "/x").unwrap();
        assert_eq!(url.to_string(), "http://[fe80::1]:8010/x");
        assert_eq!(url.found(), Some(zoned));
        let mapped = Url::at(
            Scheme::Https,
            "[::ffff:192.0.2.1]:443".parse().unwrap(),
            "/",
        );
        assert_eq!(mapped.unwrap().authority(), "192.0.2.1");
        for bad in ["", "x", "/a b", "/a\r\n", "/#"] {
            assert_eq!(url.with_target(bad), Err(BadUrl));
        }
        let other = url.with_target("/y").unwrap();
        assert!(other.same_origin(&url));
        assert!(
            !other
                .found_at("[fe80::1%4]:8010".parse().unwrap())
                .same_origin(&url)
        );
    }
}
