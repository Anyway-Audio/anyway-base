// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Where this client may connect at all, whatever its program's filter
//! says.
//!
//! A URL is often somebody else's text: a registry's, a device's. One that
//! points at this machine reaches what listens here for its owner alone,
//! this program's own API first of all, from an address that every
//! listener trusts. So these are refused before the filter is asked, and
//! the first two are opened only by name ([`super::Client::with_loopback`],
//! [`super::Client::with_own_addresses`]).

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::prelude::rust_2024::*;

use crate::prefix::canonical;

/// What a program opened by name.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Reach {
    pub(super) loopback: bool,
    pub(super) own: bool,
}

impl Reach {
    /// Whether a connection to `addr` may be made, as far as its kind
    /// goes. `own`: gives this machine's addresses; when they cannot be
    /// read, none is known not to be one of them.
    pub(super) fn allows(
        self,
        addr: SocketAddr,
        own: impl FnOnce() -> io::Result<Vec<IpAddr>>,
    ) -> bool {
        let ip = canonical(addr.ip());
        if !is_a_host(ip) {
            return false;
        }
        if ip.is_loopback() {
            return self.loopback;
        }
        self.own || own().is_ok_and(|own| !own.iter().any(|o| canonical(*o) == ip))
    }

    /// The same of a connection that stands: one from an address to
    /// itself is to this machine, whatever the list said.
    pub(super) fn allows_made(self, from: SocketAddr, to: SocketAddr) -> bool {
        let (from, to) = (canonical(from.ip()), canonical(to.ip()));
        if to.is_loopback() || from.is_loopback() {
            self.loopback
        } else {
            self.own || from != to
        }
    }
}

/// Whether an address is one host's: not the unspecified one (which
/// systems take for this machine), a group, a broadcast, or an address of
/// a form no longer used (`::/96`).
fn is_a_host(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !ip.is_multicast() && !matches!(ip.octets()[0], 0 | 240..),
        IpAddr::V6(ip) => {
            ip == Ipv6Addr::LOCALHOST || (!ip.is_multicast() && ip.segments()[..6] != [0; 6])
        }
    }
}

/// This machine's addresses.
pub(super) fn own_addresses() -> io::Result<Vec<IpAddr>> {
    Ok(if_addrs::get_if_addrs()?.iter().map(|i| i.ip()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_machine_is_reached_only_by_name() {
        let own = || {
            Ok(vec![
                "192.0.2.7".parse().unwrap(),
                "2001:db8::7".parse().unwrap(),
            ])
        };
        let at = |text: &str| -> SocketAddr { text.parse().unwrap() };
        let (none, loopback, all) = (
            Reach::default(),
            Reach {
                loopback: true,
                own: false,
            },
            Reach {
                loopback: true,
                own: true,
            },
        );
        for (addr, want) in [
            ("192.0.2.8:80", [true; 3]),
            ("[2001:db8::8]:80", [true; 3]),
            ("[fe80::1%3]:80", [true; 3]),
            ("127.0.0.1:80", [false, true, true]),
            ("127.9.9.9:80", [false, true, true]),
            ("[::1]:80", [false, true, true]),
            ("[::ffff:127.0.0.1]:80", [false, true, true]),
            ("192.0.2.7:80", [false, false, true]),
            ("[::ffff:192.0.2.7]:80", [false, false, true]),
            ("[2001:db8::7]:80", [false, false, true]),
            ("0.0.0.0:80", [false; 3]),
            ("0.0.0.1:80", [false; 3]),
            ("[::]:80", [false; 3]),
            ("[::ffff:0.0.0.0]:80", [false; 3]),
            ("[::127.0.0.1]:80", [false; 3]),
            ("239.1.1.1:80", [false; 3]),
            ("255.255.255.255:80", [false; 3]),
            ("240.0.0.1:80", [false; 3]),
            ("[ff02::1]:80", [false; 3]),
        ] {
            let got = [none, loopback, all].map(|r| r.allows(at(addr), own));
            assert_eq!(got, want, "{addr}");
        }
        // Its addresses cannot be read: nothing is known to be another's.
        let failed = || Err(io::Error::other("x"));
        assert!(!none.allows(at("192.0.2.8:80"), failed));
        assert!(all.allows(at("192.0.2.8:80"), failed));
        // The connection itself tells, too.
        let to = at("192.0.2.9:80");
        assert!(!none.allows_made(at("192.0.2.9:5"), to) && all.allows_made(at("192.0.2.9:5"), to));
        assert!(none.allows_made(at("192.0.2.1:5"), to));
        assert!(!none.allows_made(at("127.0.0.1:5"), at("127.0.0.1:80")));
    }
}
