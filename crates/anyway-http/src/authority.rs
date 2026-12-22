// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! An authority (`host` or `host:port`, as in `Host` and in an `Origin`)
//! read strictly, and the `Host` rule.
//!
//! **Strictly** means: only the forms a browser and this crate read the
//! same way. An IPv4 literal is four decimal parts with no leading zero; an
//! IPv6 literal is in brackets, in hexadecimal, with no zone and no
//! embedded IPv4, and is not IPv4-mapped; a name is lower-case DNS labels
//! whose last is not a number (a browser reads `0x7f.1` and `2130706433`
//! as addresses); a port is 1 to 65535 with no leading zero. Anything else
//! is no authority at all.
//!
//! **The `Host` rule** ([`host_allowed`]) is the defence against DNS
//! rebinding: a page of another site that makes its own name resolve to a
//! device's address sends requests whose `Host` is that name. A `Host` is
//! served when it is a private, link-local or loopback address literal, a
//! `.local` name, `localhost`, or a host the program listed. A public
//! address literal is not served unless it is listed: the stricter of the
//! two rules this crate was made from (the other served every literal).
//! A `.local` name is the one case where the wider answer was kept; the
//! reason is beside the rule, in [`host_allowed`].

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};

/// Whether an authority (`host` or `host:port`, as in `Host`) names this
/// network or a listed host (see the module for the forms). `listed`:
/// hosts in lower case, as written in a `Host` without the port (an IPv6
/// literal in its brackets).
pub fn host_allowed(text: &str, listed: &[String]) -> bool {
    let Some(a) = authority(text) else {
        return false;
    };
    let local = match &a.host {
        Key::V4(ip) => {
            let [a, b, ..] = ip.octets();
            a == 10
                || (a == 172 && (16..32).contains(&b))
                || (a == 192 && b == 168)
                || (a == 169 && b == 254)
                || a == 127
        }
        Key::V6(ip) => {
            let first = ip.segments()[0];
            *ip == Ipv6Addr::LOCALHOST || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
        // A `.local` name is served without being listed. Of the two
        // rules this one was made from, the stricter answer was kept
        // wherever they differed, except here (the API listener refused
        // such a name unless listed; decided 2026-12-22). The reason: a
        // `.local` name is answered by multicast DNS on the link only
        // (RFC 6762 section 3), so a page of another site cannot make
        // one resolve to a device; whoever can is already on the link
        // and needs no browser. And a device's own page is reached by
        // its `.local` name, which the device may not know to list.
        Key::Name(name) => {
            name == "localhost"
                || name
                    .strip_suffix(".local")
                    .is_some_and(|rest| !rest.is_empty())
        }
    };
    local || listed.contains(&a.text)
}

/// A host, as read strictly.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Host<'a> {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
    Name(&'a str),
}

/// A host, owned, for comparing two authorities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Key {
    /// An IPv4 literal.
    V4(Ipv4Addr),
    /// An IPv6 literal (written in brackets).
    V6(Ipv6Addr),
    /// A name, in lower case.
    Name(String),
}

/// An authority read strictly after lower-casing (host names are
/// case-insensitive): its host as text (brackets kept), its host, its port
/// (80 when not written).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authority {
    /// The host as written, in lower case (an IPv6 literal in its
    /// brackets), without the port.
    pub text: String,
    /// The host.
    pub host: Key,
    /// The port: 80 when none is written.
    pub port: u16,
}

/// Reads an authority strictly (see the module); `None` when it is not
/// plainly one of the forms.
pub fn authority(text: &str) -> Option<Authority> {
    let lower = text.to_ascii_lowercase();
    let (host, port) = host_of(&lower)?;
    let host = match host {
        Host::V4(ip) => Key::V4(ip),
        Host::V6(ip) => Key::V6(ip),
        Host::Name(n) => Key::Name(n.to_string()),
    };
    Some(Authority {
        text: authority_host(&lower).to_string(),
        host,
        port: port.unwrap_or(80),
    })
}

/// The host part of an authority, text as given (brackets kept).
fn authority_host(authority: &str) -> &str {
    if authority.starts_with('[') {
        match authority.find(']') {
            Some(i) => &authority[..=i],
            None => authority,
        }
    } else {
        authority.split(':').next().unwrap_or(authority)
    }
}

/// The host and port of a lower-case `authority` when it is plainly one of
/// the allowed forms, with a valid port or none; `None` otherwise.
fn host_of(authority: &str) -> Option<(Host<'_>, Option<u16>)> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let inner = &rest[..end];
        let after = &rest[end + 1..];
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':')?),
        };
        if !inner
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b':'))
        {
            // No zone (%), no embedded IPv4.
            return None;
        }
        let ip: Ipv6Addr = inner.parse().ok()?;
        if ip.to_ipv4_mapped().is_some() {
            return None;
        }
        (Host::V6(ip), port)
    } else {
        let mut parts = authority.split(':');
        let host = parts.next()?;
        let port = parts.next();
        if parts.next().is_some() {
            return None;
        }
        (name_or_v4(host)?, port)
    };
    let port = match port {
        None => None,
        Some(port) => {
            let plain = !port.is_empty()
                && port.len() <= 5
                && port.bytes().all(|b| b.is_ascii_digit())
                && !port.starts_with('0');
            Some(port.parse::<u16>().ok().filter(|&p| plain && p >= 1)?)
        }
    };
    Some((host, port))
}

/// An IPv4 literal written as four decimal parts, or a lower-case DNS name
/// whose last label is not a number.
fn name_or_v4(host: &str) -> Option<Host<'_>> {
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        let parts: Vec<&str> = host.split('.').collect();
        let plain = parts.len() == 4
            && parts.iter().all(|p| {
                !p.is_empty()
                    && p.len() <= 3
                    && (p.len() == 1 || !p.starts_with('0'))
                    && p.parse::<u16>().is_ok_and(|v| v <= 255)
            });
        return if plain {
            host.parse().ok().map(Host::V4)
        } else {
            None
        };
    }
    let mut labels = host.split('.').peekable();
    while let Some(label) = labels.next() {
        let ok = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return None;
        }
        if labels.peek().is_none() {
            // A browser reads a last label that is a number as an address.
            let hex = label
                .strip_prefix("0x")
                .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
            if hex || label.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
    }
    Some(Host::Name(host))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Hosts the two rules this crate was made from answered differently:
    /// the host, the page listener's answer, the API listener's answer.
    /// (Listed in both: `studio.example` and `203.0.113.9`.) The stricter
    /// answer is kept for each, but for the `.local` names, which stay
    /// served: a `.local` name is answered by multicast DNS on the link
    /// only, so a page elsewhere cannot make one resolve to a device, and
    /// a device's own page is reached by that name.
    const DIFFERED: &[(&str, bool, bool)] = &[
        ("0.0.0.0", false, true),
        ("100.64.0.1", false, true),
        ("127.0.0.1:0", false, true),
        ("127.0.0.1:080", false, true),
        ("127.0.0.1:65536", false, true),
        ("127.0.0.1:99999", false, true),
        ("172.32.0.1", false, true),
        ("192.0.2.1", false, true),
        ("203.0.113.5", false, true),
        ("224.0.0.1", false, true),
        ("255.255.255.255", false, true),
        ("8.8.8.8:80", false, true),
        ("Device.Local", true, false),
        ("[2001:db8::1]", false, true),
        ("[2001:db8::1]:80", false, true),
        ("[::]", false, true),
        ("[::ffff:127.0.0.1]", false, true),
        ("[::ffff:7f00:1]", false, true),
        ("[ff02::1]", false, true),
        ("a.b.local", true, false),
        ("device.local", true, false),
        ("device.local:8080", true, false),
        ("localhost.", false, true),
        ("localhost.:80", false, true),
        ("studio.example.", false, true),
        ("xn--e1afmkfd.local", true, false),
    ];

    /// Hosts both rules answered alike.
    const AGREED: &[(&str, bool, bool)] = &[
        ("  ", false, false),
        ("", false, false),
        ("-a.local", false, false),
        (".local", false, false),
        ("010.0.0.1", false, false),
        ("0177.0.0.1", false, false),
        ("0x7f.1", false, false),
        ("1.2.3", false, false),
        ("10.1.2.3", true, true),
        ("127.0.0.01", false, false),
        ("127.0.0.1", true, true),
        ("127.0.0.1#x", false, false),
        ("127.0.0.1,10.0.0.1", false, false),
        ("127.0.0.1.", false, false),
        ("127.0.0.1/", false, false),
        ("127.0.0.1:", false, false),
        ("127.0.0.1:+80", false, false),
        ("127.0.0.1:123456", false, false),
        ("127.0.0.1:65535", true, true),
        ("127.0.0.1:8080", true, true),
        ("127.0.0.1:8a", false, false),
        ("127.1", false, false),
        ("169.254.1.1", true, true),
        ("172.16.0.1", true, true),
        ("192.168.1.1:80", true, true),
        ("203.0.113.9", true, true),
        ("203.0.113.9:8080", true, true),
        ("2130706433", false, false),
        ("::1", false, false),
        ("LOCALHOST", true, true),
        ("STUDIO.example", true, true),
        ("[::1", false, false),
        ("[::1]", true, true),
        ("[::1]:80", true, true),
        ("[fd00::1]:80", true, true),
        ("[fe80::1%eth0]", false, false),
        ("[fe80::1]", true, true),
        ("a b", false, false),
        ("a..local", false, false),
        ("a_b.local", false, false),
        ("device.local.", false, false),
        ("evil.example", false, false),
        ("evil.example:80", false, false),
        ("local", false, false),
        ("localhost", true, true),
        ("studio.example", true, true),
        ("studio.example:80", true, true),
        ("user@127.0.0.1", false, false),
    ];

    #[test]
    fn the_stricter_host_rule_is_kept_case_by_case() {
        let listed = vec![String::from("studio.example"), String::from("203.0.113.9")];
        for &(host, page, api) in DIFFERED {
            assert_ne!(page, api, "{host:?}");
            let local = authority(host).is_some_and(
                |a| matches!(&a.host, Key::Name(n) if n == "local" || n.ends_with(".local")),
            );
            let kept = if local { true } else { page && api };
            assert_eq!(host_allowed(host, &listed), kept, "{host:?}");
        }
        for &(host, page, api) in AGREED {
            assert_eq!(page, api, "{host:?}");
            assert_eq!(host_allowed(host, &listed), page, "{host:?}");
        }
    }
}
