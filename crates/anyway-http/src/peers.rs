// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Which peers a listener serves (feature `tokio`).

use std::net::IpAddr;
use std::prelude::rust_2024::*;
use std::vec::Vec;

use crate::prefix::{IpPrefix, canonical};

/// The peers a listener serves: loopback always, the subnets of this
/// machine's interfaces and link-local peers when `local_subnets`, and the
/// prefixes added. A connection from any other peer is closed unanswered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerFilter {
    /// Serve the subnets of this machine's interfaces (read at each
    /// connection, so an interface that comes up later is served) and
    /// link-local peers.
    pub local_subnets: bool,
    /// More prefixes to serve.
    pub extra: Vec<IpPrefix>,
}

impl Default for PeerFilter {
    /// Loopback and the local subnets.
    fn default() -> PeerFilter {
        PeerFilter {
            local_subnets: true,
            extra: Vec::new(),
        }
    }
}

impl PeerFilter {
    /// Loopback only.
    pub fn loopback() -> PeerFilter {
        PeerFilter {
            local_subnets: false,
            extra: Vec::new(),
        }
    }

    /// Whether a connection from `peer` is served.
    pub fn admits(&self, peer: IpAddr) -> bool {
        let peer = canonical(peer);
        if peer.is_loopback() || self.extra.iter().any(|p| p.contains(peer)) {
            return true;
        }
        if !self.local_subnets {
            return false;
        }
        let link_local = match peer {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
        };
        link_local
            || IpPrefix::local_subnets()
                .map(|subnets| subnets.iter().any(|p| p.contains(peer)))
                .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn loopback_is_always_served_and_the_rest_by_the_filter() {
        let only = PeerFilter::loopback();
        assert!(only.admits(ip("127.0.0.1")) && only.admits(ip("::1")));
        assert!(only.admits(ip("::ffff:127.0.0.1")));
        assert!(!only.admits(ip("192.0.2.1")) && !only.admits(ip("169.254.1.1")));
        let mut more = PeerFilter::loopback();
        more.extra.push(IpPrefix::new(ip("192.0.2.0"), 24).unwrap());
        assert!(more.admits(ip("192.0.2.200")) && more.admits(ip("::ffff:192.0.2.9")));
        assert!(!more.admits(ip("192.0.3.1")));
        // The default serves link-local peers; a public address only if it
        // is on one of this machine's subnets, which no test machine is.
        let local = PeerFilter::default();
        assert!(local.admits(ip("169.254.1.1")) && local.admits(ip("fe80::1")));
        assert!(!local.admits(ip("203.0.113.9")));
    }
}
