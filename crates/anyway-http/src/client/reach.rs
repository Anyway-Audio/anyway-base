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
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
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
        let listed = || own().is_ok_and(|own| !own.iter().any(|o| canonical(*o) == ip));
        self.own || listed() && !is_own_link_local(addr)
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
/// systems take for this machine), a group, a broadcast, an address of
/// a form no longer used (`::/96`), or a link-local one of no form in use.
fn is_a_host(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !ip.is_multicast() && !matches!(ip.octets()[0], 0 | 240..),
        // (The 54 bits after fe80::/10 are zero, RFC 4291 §2.5.6. The BSD
        // systems read an interface's number there.)
        IpAddr::V6(ip) if ip.is_unicast_link_local() => ip.segments()[..4] == [0xfe80, 0, 0, 0],
        IpAddr::V6(ip) => {
            ip == Ipv6Addr::LOCALHOST || (!ip.is_multicast() && ip.segments()[..6] != [0; 6])
        }
    }
}

/// Whether a link-local address is one of this machine's. An IPv6 one
/// counts by its interface too, which the list of addresses does not say, so
/// the system is asked: a socket is bound to an address only where the machine
/// has it. (One set up to bind to any, `ip_nonlocal_bind` on Linux, calls all
/// of them its own, and none is called.)
///
/// With an interface named the connection's two ends would not tell: another
/// address of this machine is the one it is made from.
fn is_own_link_local(addr: SocketAddr) -> bool {
    let binds = |addr: SocketAddr| UdpSocket::bind(addr).is_ok();
    match canonical(addr.ip()) {
        IpAddr::V4(ip) => ip.is_link_local() && binds((ip, 0).into()),
        IpAddr::V6(ip) if ip.is_unicast_link_local() => {
            // By the interface it is to be called on, and by any other that
            // is on a network: two of them may be on one. Not by loopback:
            // every Mac has fe80::1 there, and so have many home routers on
            // their network.
            let zone = match addr {
                SocketAddr::V6(addr) => addr.scope_id(),
                SocketAddr::V4(_) => 0,
            };
            let all = if_addrs::get_if_addrs().unwrap_or_default();
            let loopback = |index| {
                all.iter()
                    .any(|i| i.index == Some(index) && i.is_loopback())
            };
            let zones = all.iter().filter_map(|i| i.index);
            let zones = zones.filter(|index| !loopback(*index)).chain([zone]);
            let mut zones: Vec<u32> = zones.collect();
            zones.sort_unstable();
            zones.dedup();
            let mut at = zones
                .into_iter()
                .map(|zone| SocketAddrV6::new(ip, 0, 0, zone));
            at.any(|at| binds(at.into()))
        }
        IpAddr::V6(_) => false,
    }
}

/// This machine's addresses, but for link-local IPv6 ones, which others may
/// have on another interface's network ([`is_own_link_local`]).
pub(super) fn own_addresses() -> io::Result<Vec<IpAddr>> {
    let all = if_addrs::get_if_addrs()?;
    let all = all.iter().map(|i| i.ip());
    Ok(all.filter(|ip| !is_fe80(*ip)).collect())
}

/// Whether it is a link-local IPv6 address.
pub(super) fn is_fe80(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every Mac has fe80::1 on its loopback interface, and many a router has
    /// it on the network.
    #[cfg(target_os = "macos")]
    #[test]
    fn fe80_1_is_this_macs_on_loopback_only() {
        let all = if_addrs::get_if_addrs().unwrap();
        let loopback = all.iter().find(|i| i.is_loopback()).unwrap();
        let loopback = loopback.index.unwrap();
        let at = |zone| {
            let ip = Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 1);
            SocketAddr::from(SocketAddrV6::new(ip, 80, 0, zone))
        };
        assert!(is_own_link_local(at(loopback)));
        for i in all.iter().filter(|i| i.index != Some(loopback)) {
            assert!(!is_own_link_local(at(i.index.unwrap())), "{}", i.name);
        }
    }

    /// The list has them, and they are not in this one: a router may have
    /// the fe80::1 of a Mac's loopback interface.
    #[test]
    fn the_own_addresses_that_count_everywhere_have_no_fe80() {
        assert!(own_addresses().unwrap().iter().all(|ip| !is_fe80(*ip)));
    }

    /// By whatever interface it is to be called: two of them may be on one
    /// switch, and one may have no other address yet.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_link_local_address_is_this_machines_through_each_interface() {
        let all = if_addrs::get_if_addrs().unwrap();
        for own in all.iter().filter(|i| is_fe80(i.ip())) {
            let IpAddr::V6(ip) = own.ip() else { continue };
            // (One that is not ready is not bound: no address of ours yet.)
            let at = |zone| SocketAddrV6::new(ip, 80, 0, zone);
            if UdpSocket::bind(SocketAddrV6::new(ip, 0, 0, own.index.unwrap())).is_err() {
                continue;
            }
            for by in all.iter().filter_map(|i| i.index) {
                assert!(is_own_link_local(at(by).into()), "{} by {by}", own.name);
            }
        }
    }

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
