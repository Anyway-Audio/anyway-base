// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! How many connections each peer holds: by address, and by IPv6 /64.
//!
//! One address has its share. The addresses of one IPv6 /64 together have
//! a larger one: a host can give itself any address of its /64, so one
//! address's limit alone would not hold it, but a LAN is normally one /64
//! (link-local addresses are one too), so the subnet is not held to one
//! address's share. No I/O: the listener asks before it serves a
//! connection and tells when the connection ends.

use alloc::collections::BTreeMap;
use core::net::IpAddr;

use crate::prefix::{IpPrefix, canonical, ipv6_subnet};

/// The limits of [`Seats`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeatLimits {
    /// The most connections at once from one address.
    pub per_address: usize,
    /// The most connections at once from the addresses of one IPv6 /64
    /// together.
    pub per_ipv6_subnet: usize,
    /// The most connections at once from everybody together.
    pub total: usize,
}

impl Default for SeatLimits {
    /// 64 for an address, 384 for a /64, 512 in all: a LAN is commonly one
    /// /64, and fifty pages that open six connections each are 300.
    fn default() -> SeatLimits {
        SeatLimits {
            per_address: 64,
            per_ipv6_subnet: 384,
            total: 512,
        }
    }
}

/// The connections open, by address and by IPv6 /64.
#[derive(Clone, Debug, Default)]
pub struct Seats {
    by_address: BTreeMap<IpAddr, usize>,
    by_subnet: BTreeMap<IpPrefix, usize>,
    total: usize,
}

impl Seats {
    /// No connection.
    pub fn new() -> Seats {
        Seats::default()
    }

    /// Takes a seat for `ip`, unless its address, its /64 or the whole
    /// listener is full.
    /// Every `true` must be matched by one [`leave`](Self::leave).
    pub fn take(&mut self, ip: IpAddr, limits: &SeatLimits) -> bool {
        let ip = canonical(ip);
        let subnet = ipv6_subnet(ip);
        if self.total >= limits.total
            || self.by_address.get(&ip).copied().unwrap_or(0) >= limits.per_address
            || subnet.is_some_and(|s| {
                self.by_subnet.get(&s).copied().unwrap_or(0) >= limits.per_ipv6_subnet
            })
        {
            return false;
        }
        self.total += 1;
        *self.by_address.entry(ip).or_insert(0) += 1;
        if let Some(s) = subnet {
            *self.by_subnet.entry(s).or_insert(0) += 1;
        }
        true
    }

    /// Gives back the seat of a connection from `ip`.
    pub fn leave(&mut self, ip: IpAddr) {
        let ip = canonical(ip);
        if let Some(n) = self.by_address.get_mut(&ip) {
            self.total -= 1;
            *n -= 1;
            if *n == 0 {
                self.by_address.remove(&ip);
            }
        }
        if let Some(s) = ipv6_subnet(ip)
            && let Some(n) = self.by_subnet.get_mut(&s)
        {
            *n -= 1;
            if *n == 0 {
                self.by_subnet.remove(&s);
            }
        }
    }

    /// The connections held from `ip`'s address.
    pub fn held(&self, ip: IpAddr) -> usize {
        self.by_address.get(&canonical(ip)).copied().unwrap_or(0)
    }

    /// The connections held in all.
    pub fn total(&self) -> usize {
        self.total
    }

    /// Whether nobody holds a seat.
    pub fn is_empty(&self) -> bool {
        self.by_address.is_empty() && self.by_subnet.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_has_its_seats_and_an_ipv6_subnet_a_larger_share() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let limits = SeatLimits {
            per_address: 2,
            per_ipv6_subnet: 5,
            total: 100,
        };
        let mut seats = Seats::new();
        // One address: its two, whatever the family.
        for a in ["192.0.2.7", "2001:db8:1:2::1"] {
            assert!(seats.take(ip(a), &limits) && seats.take(ip(a), &limits));
            assert!(!seats.take(ip(a), &limits), "{a}");
        }
        // Its neighbours on the same /64 are not held to its share.
        assert!(seats.take(ip("2001:db8:1:2::2"), &limits));
        assert!(seats.take(ip("2001:db8:1:2::2"), &limits));
        assert!(seats.take(ip("2001:db8:1:2::3"), &limits));
        // But the /64 together holds five: a host that gives itself new
        // addresses cannot take every seat.
        assert!(!seats.take(ip("2001:db8:1:2::4"), &limits));
        assert!(!seats.take(ip("2001:db8:1:2:ffff:ffff:ffff:ffff"), &limits));
        // Another /64 is another; IPv4 is in none, mapped or not.
        assert!(seats.take(ip("2001:db8:1:3::1"), &limits));
        assert!(seats.take(ip("192.0.2.8"), &limits));
        assert!(!seats.take(ip("::ffff:192.0.2.7"), &limits));
        assert_eq!(seats.held(ip("::ffff:192.0.2.7")), 2);
        // A seat left is free again, and nothing is kept for nobody.
        seats.leave(ip("2001:db8:1:2::3"));
        assert!(seats.take(ip("2001:db8:1:2::4"), &limits));
        for a in [
            "192.0.2.7",
            "192.0.2.7",
            "192.0.2.8",
            "2001:db8:1:2::1",
            "2001:db8:1:2::1",
            "2001:db8:1:2::2",
            "2001:db8:1:2::2",
            "2001:db8:1:2::4",
            "2001:db8:1:3::1",
        ] {
            seats.leave(ip(a));
        }
        assert!(seats.is_empty());
        // A leave with no seat taken does no harm.
        seats.leave(ip("192.0.2.9"));
        assert!(seats.is_empty());
    }

    #[test]
    fn everybody_together_has_a_total() {
        let limits = SeatLimits {
            per_address: 2,
            per_ipv6_subnet: 4,
            total: 5,
        };
        let mut seats = Seats::new();
        // Many addresses, each within its own share: IPv4 has no subnet
        // rule, so the total is what holds them.
        for n in 1..=5u8 {
            assert!(seats.take(IpAddr::from([192, 0, 2, n]), &limits));
        }
        assert_eq!(seats.total(), 5);
        assert!(!seats.take(IpAddr::from([192, 0, 2, 6]), &limits));
        assert!(!seats.take("2001:db8::1".parse().unwrap(), &limits));
        seats.leave(IpAddr::from([192, 0, 2, 3]));
        assert!(seats.take(IpAddr::from([192, 0, 2, 6]), &limits));
        // A refused take and a leave with no seat change nothing.
        seats.leave(IpAddr::from([198, 51, 100, 1]));
        assert_eq!(seats.total(), 5);
    }
}
