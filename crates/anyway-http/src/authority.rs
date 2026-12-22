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
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Who a listener is for, which decides the hosts it takes unlisted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Reach {
    /// A listener open to the local network: private, link-local and
    /// loopback address literals, `.local` names and `localhost`.
    #[default]
    Lan,
    /// A listener for this computer only, or for peers it names (a
    /// loopback bind, a peer filter without the local subnets): loopback
    /// literals and `localhost` only. A `.local` name is not taken: a
    /// hostile multicast DNS responder on the link can make any `.local`
    /// name resolve to 127.0.0.1 in the owner's browser, and so reach a
    /// listener that no peer on the link can reach itself.
    Narrow,
}

/// The `Host` rule of one request.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostRule<'a> {
    /// Who the listener is for.
    pub reach: Reach,
    /// Hosts served beside the rule's own, in lower case, as written in a
    /// `Host` without the port (an IPv6 literal in its brackets): the
    /// computer's own names, and any other the program lists.
    pub listed: &'a [String],
    /// The local address of the connection the request came on, when
    /// known. A `Host` that is this address, written as a literal, is
    /// always served: the client reached the listener at that address,
    /// and a DNS rebinding attack needs a name. So an address outside the
    /// private ranges (a routable one, 100.64/10 of carrier NAT and mesh
    /// VPNs) needs no entry in `listed`.
    pub local: Option<IpAddr>,
}

impl<'a> HostRule<'a> {
    /// The rule of a listener open to the local network.
    pub fn lan(listed: &'a [String]) -> HostRule<'a> {
        HostRule {
            reach: Reach::Lan,
            listed,
            local: None,
        }
    }

    /// The rule of a listener for this computer or for named peers only.
    pub fn narrow(listed: &'a [String]) -> HostRule<'a> {
        HostRule {
            reach: Reach::Narrow,
            listed,
            local: None,
        }
    }

    /// The same rule for a connection whose local address is `local`.
    pub fn at(mut self, local: IpAddr) -> HostRule<'a> {
        self.local = Some(local);
        self
    }
}

/// Whether an authority (`host` or `host:port`, as in `Host`) is one the
/// listener serves (see the module for the forms, and [`HostRule`]).
pub fn host_allowed(text: &str, by: &HostRule<'_>) -> bool {
    let Some(a) = authority(text) else {
        return false;
    };
    // The address the client connected to, as a literal.
    let HostRule {
        reach,
        listed,
        local: connected_to,
    } = *by;
    // Who the listener is for is decided for each connection: one that
    // came in on a loopback address is for this computer, whatever the
    // listener was told. A wildcard bind is reached on 127.0.0.1 too,
    // and a program may forget to say that its page is local; a hostile
    // `.local` name must find neither.
    let on_loopback = match connected_to {
        Some(IpAddr::V4(local)) => local.is_loopback(),
        Some(IpAddr::V6(local)) => {
            local.is_loopback() || local.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        None => false,
    };
    let reach = if on_loopback { Reach::Narrow } else { reach };
    let own = match (&a.host, connected_to) {
        (Key::V4(ip), Some(IpAddr::V4(local))) => *ip == local,
        (Key::V4(ip), Some(IpAddr::V6(local))) => local.to_ipv4_mapped() == Some(*ip),
        (Key::V6(ip), Some(IpAddr::V6(local))) => *ip == local,
        _ => false,
    };
    let lan = reach == Reach::Lan;
    let local = match &a.host {
        Key::V4(ip) => {
            let [a, b, ..] = ip.octets();
            a == 127
                || (lan
                    && (a == 10
                        || (a == 172 && (16..32).contains(&b))
                        || (a == 192 && b == 168)
                        || (a == 169 && b == 254)))
        }
        Key::V6(ip) => {
            let first = ip.segments()[0];
            *ip == Ipv6Addr::LOCALHOST
                || (lan && ((first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80))
        }
        // A `.local` name is served without being listed, by a listener
        // open to the local network. Of the two rules this one was made
        // from, the stricter answer was kept wherever they differed,
        // except here (the API listener refused such a name unless
        // listed; decided 2026-12-22). The reason: a `.local` name is
        // answered by multicast DNS on the link only (RFC 6762 section
        // 3), so a page of another site cannot make one resolve to a
        // device; whoever can is already on the link and can reach the
        // listener with no browser. And a device's own page is reached
        // by its `.local` name, which the device may not know to list.
        // That reason does not hold for a narrow listener, which a host
        // on the link cannot reach but the owner's browser can: see
        // [`Reach::Narrow`].
        Key::Name(name) => {
            name == "localhost"
                || (lan
                    && name
                        .strip_suffix(".local")
                        .is_some_and(|rest| !rest.is_empty()))
        }
    };
    own || local || listed.contains(&a.text)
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
    authority_or(text, 80)
}

/// [`authority`], with `port` when none is written: 443 for `https`.
pub(crate) fn authority_or(text: &str, default: u16) -> Option<Authority> {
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
        port: port.unwrap_or(default),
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
            assert_eq!(
                host_allowed(host, &HostRule::lan(&listed)),
                kept,
                "{host:?}"
            );
        }
        for &(host, page, api) in AGREED {
            assert_eq!(page, api, "{host:?}");
            assert_eq!(
                host_allowed(host, &HostRule::lan(&listed)),
                page,
                "{host:?}"
            );
        }
    }

    #[test]
    fn a_narrow_listener_takes_loopback_its_names_and_nothing_else() {
        let listed = vec![String::from("desk.example")];
        let rule = HostRule::narrow(&listed);
        for ok in [
            "127.0.0.1",
            "127.0.0.1:9100",
            "127.8.9.1",
            "[::1]:9100",
            "localhost",
            "localhost:80",
            "desk.example",
            "DESK.example:9100",
        ] {
            assert!(host_allowed(ok, &rule), "{ok}");
        }
        // What a listener open to the network takes, and this one does
        // not: above all a `.local` name, which a hostile responder on
        // the link can point at 127.0.0.1.
        for refused in [
            "device.local",
            "desk.local:9100",
            "10.0.0.7",
            "192.168.1.20:9100",
            "169.254.1.1",
            "[fe80::1]",
            "[fd00::1]:80",
            "evil.example",
        ] {
            assert!(!host_allowed(refused, &rule), "{refused}");
            if refused != "evil.example" {
                assert!(host_allowed(refused, &HostRule::lan(&listed)), "{refused}");
            }
        }
    }

    #[test]
    fn the_address_the_client_connected_to_is_always_served() {
        let none: Vec<String> = Vec::new();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // A routable address, carrier NAT (a mesh VPN), documentation:
        // refused as literals, served when they are the connection's own.
        for (host, local) in [
            ("203.0.113.5", "203.0.113.5"),
            ("203.0.113.5:8080", "203.0.113.5"),
            ("100.64.0.1:80", "100.64.0.1"),
            ("[2001:db8::7]:80", "2001:db8::7"),
            ("[2001:db8:0:0::7]", "2001:db8::7"),
            // A dual-stack listener sees an IPv4 client as mapped.
            ("203.0.113.5", "::ffff:203.0.113.5"),
        ] {
            for rule in [HostRule::lan(&none), HostRule::narrow(&none)] {
                assert!(!host_allowed(host, &rule), "{host}");
                assert!(host_allowed(host, &rule.at(ip(local))), "{host} at {local}");
            }
        }
        // Another address than the connection's own gains nothing, and
        // neither does a name, whatever it is: rebinding needs a name.
        let rule = HostRule::lan(&none).at(ip("203.0.113.5"));
        for refused in [
            "203.0.113.6",
            "198.51.100.5",
            "[2001:db8::7]",
            "evil.example",
            "203.0.113.5.evil.example",
            "desk.ts.example",
            "[::ffff:203.0.113.5]",
            "203.0.113.5:0",
        ] {
            assert!(!host_allowed(refused, &rule), "{refused}");
        }
        // The narrow rule stays narrow beside it.
        let narrow = HostRule::narrow(&none).at(ip("100.64.0.1"));
        assert!(!host_allowed("device.local", &narrow));
        assert!(!host_allowed("10.0.0.7", &narrow));
    }

    /// Decided for each connection, whatever the listener was told: one
    /// that came in on a loopback address is for this computer, and gets
    /// the narrow rule. A wildcard bind is reached on 127.0.0.1 too, and
    /// a host of this crate may forget to say that its page is local.
    #[test]
    fn a_connection_that_came_in_on_loopback_is_narrow_whatever_the_rule_says() {
        let listed = [String::from("studio.example")];
        for local in ["127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"] {
            let rule = HostRule::lan(&listed).at(local.parse().unwrap());
            for refused in [
                "evil.local",
                "device.local:9100",
                "10.0.0.7",
                "192.168.1.20:80",
            ] {
                assert!(!host_allowed(refused, &rule), "{refused} at {local}");
            }
            for served in ["localhost", "127.0.0.1:9100", "[::1]", "studio.example"] {
                assert!(host_allowed(served, &rule), "{served} at {local}");
            }
        }
        // A connection that came in on a LAN address keeps the LAN rule.
        let rule = HostRule::lan(&listed).at("192.168.1.20".parse().unwrap());
        assert!(host_allowed("device.local", &rule));
        // And one whose address is not known keeps what it was told.
        assert!(host_allowed("device.local", &HostRule::lan(&listed)));
    }
}
