// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! IP prefixes: which addresses a listener serves, and how its peers are
//! counted.

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// An IP prefix: an address and how many of its leading bits count
/// (`192.0.2.0/24`, `2001:db8::/32`). The bits past the prefix are zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpPrefix {
    addr: IpAddr,
    len: u8,
}

impl IpPrefix {
    /// 127.0.0.0/8, IPv4 loopback.
    pub const LOOPBACK_V4: IpPrefix = IpPrefix {
        addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        len: 8,
    };
    /// ::1/128, IPv6 loopback.
    pub const LOOPBACK_V6: IpPrefix = IpPrefix {
        addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
        len: 128,
    };

    /// The prefix of `len` bits holding `addr` (its bits past `len` are
    /// cleared); `None` when `len` passes the address's width (32 or
    /// 128). An IPv4-mapped IPv6 address is taken as the IPv4 address,
    /// with `len` counted in the IPv6 address (at least 96).
    pub fn new(addr: IpAddr, len: u8) -> Option<IpPrefix> {
        let (addr, len) = match addr {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => (IpAddr::V4(v4), len.checked_sub(96)?),
                None => (addr, len),
            },
            IpAddr::V4(_) => (addr, len),
        };
        let addr = match addr {
            IpAddr::V4(v4) if len <= 32 => IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask32(len))),
            IpAddr::V6(v6) if len <= 128 => {
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask128(len)))
            }
            _ => return None,
        };
        Some(IpPrefix { addr, len })
    }

    /// The prefix of an interface's address and netmask, as an operating
    /// system lists them (192.0.2.10 and 255.255.255.0 give
    /// 192.0.2.0/24). `None` when the two are of different families or
    /// the mask's ones are not contiguous from the top.
    pub fn from_netmask(addr: IpAddr, mask: IpAddr) -> Option<IpPrefix> {
        let len = match (addr, mask) {
            (IpAddr::V4(_), IpAddr::V4(m)) => contiguous(u128::from(u32::from(m)) << 96)?,
            (IpAddr::V6(_), IpAddr::V6(m)) => contiguous(u128::from(m))?,
            _ => return None,
        };
        IpPrefix::new(addr, len)
    }

    /// The prefix's first address (its other bits zero).
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    /// How many leading bits count.
    pub fn prefix_len(&self) -> u8 {
        self.len
    }

    /// Whether `ip` is in the prefix. An IPv4-mapped IPv6 address
    /// (`::ffff:192.0.2.1`, as a dual-stack listener sees an IPv4 peer)
    /// counts as its IPv4 address.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => u32::from(b) & mask32(self.len) == u32::from(a),
            (IpAddr::V6(a), IpAddr::V6(b)) => u128::from(b) & mask128(self.len) == u128::from(a),
            _ => false,
        }
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// A mask of `len` leading ones in 32 bits (`len` at most 32).
fn mask32(len: u8) -> u32 {
    u32::MAX
        .checked_shl(32 - u32::from(len.min(32)))
        .unwrap_or(0)
}

/// A mask of `len` leading ones in 128 bits (`len` at most 128).
fn mask128(len: u8) -> u128 {
    u128::MAX
        .checked_shl(128 - u32::from(len.min(128)))
        .unwrap_or(0)
}

/// The number of leading ones of `mask` when every one is leading.
fn contiguous(mask: u128) -> Option<u8> {
    let ones = mask.leading_ones();
    (mask.count_ones() == ones).then(|| u8::try_from(ones).unwrap_or(128))
}

/// An address as it is compared and counted: an IPv4-mapped IPv6 address
/// (`::ffff:192.0.2.1`, as a dual-stack listener sees an IPv4 peer) is its
/// IPv4 address.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// The /64 of an IPv6 address (link-local addresses are one /64); `None`
/// for an IPv4 address, mapped or not.
pub fn ipv6_subnet(ip: IpAddr) -> Option<IpPrefix> {
    match canonical(ip) {
        IpAddr::V6(_) => IpPrefix::new(ip, 64),
        IpAddr::V4(_) => None,
    }
}

/// As how many addresses an IPv6 /64 counts, at most, where hosts are
/// weighed against each other.
#[cfg(feature = "tokio")]
const SUBNET_COUNTS_AS: u8 = 16;

/// What counts as one host where hosts are weighed against each other: an
/// IPv4 address; of an IPv6 /64, a sixteenth of its addresses. A machine
/// gives itself as many of these as it likes, so they cannot each count;
/// but a LAN is commonly one /64, with every page and controller of a plant
/// in it, so it cannot count as one address either. Written as an address.
#[cfg(feature = "tokio")]
pub(crate) fn one_host(ip: IpAddr) -> IpAddr {
    let ip = canonical(ip);
    match (ip, ipv6_subnet(ip).map(|subnet| subnet.addr())) {
        (IpAddr::V6(own), Some(IpAddr::V6(subnet))) => {
            let [.., a, b, c, d, e, f, g, h] = own.octets();
            let part = [a, b, c, d, e, f, g, h]
                .iter()
                .fold(0u8, |n, o| n.wrapping_add(*o));
            let part = part % SUBNET_COUNTS_AS;
            IpAddr::V6((u128::from(subnet) | u128::from(part)).into())
        }
        _ => ip,
    }
}

/// Whether two addresses are one, or of one IPv6 /64.
#[cfg(feature = "tokio")]
pub(crate) fn neighbours(a: IpAddr, b: IpAddr) -> bool {
    canonical(a) == canonical(b) || (ipv6_subnet(a).is_some() && ipv6_subnet(a) == ipv6_subnet(b))
}

#[cfg(feature = "tokio")]
impl IpPrefix {
    /// The prefixes of this machine's interfaces now: one per address,
    /// from its netmask, loopback included, IPv4 and IPv6. Read with the
    /// `if-addrs` crate (`getifaddrs` on Linux and macOS,
    /// `GetAdaptersAddresses` on Windows). Link-local IPv6 addresses
    /// (fe80::/10) are left out, every interface having one: a peer filter
    /// accepts link-local peers by its own rule. A prefix shorter than /8 (IPv4) or /16 (IPv6) is left
    /// out: no interface on a local network has one, and it would let in
    /// a large part of the Internet.
    pub fn local_subnets() -> std::io::Result<std::vec::Vec<IpPrefix>> {
        let mut prefixes = std::vec::Vec::new();
        for interface in if_addrs::get_if_addrs()? {
            let prefix = match &interface.addr {
                if_addrs::IfAddr::V4(v4) => {
                    IpPrefix::from_netmask(IpAddr::V4(v4.ip), IpAddr::V4(v4.netmask))
                }
                if_addrs::IfAddr::V6(v6) if v6.is_link_local() => continue,
                if_addrs::IfAddr::V6(v6) => {
                    IpPrefix::from_netmask(IpAddr::V6(v6.ip), IpAddr::V6(v6.netmask))
                }
            };
            let Some(prefix) = prefix else {
                continue;
            };
            let shortest = if prefix.addr.is_ipv4() { 8 } else { 16 };
            if prefix.len >= shortest && !prefixes.contains(&prefix) {
                prefixes.push(prefix);
            }
        }
        Ok(prefixes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn prefix(s: &str) -> IpPrefix {
        let (addr, len) = s.split_once('/').unwrap();
        IpPrefix::new(ip(addr), len.parse().unwrap()).unwrap()
    }

    #[test]
    fn prefixes_are_masked_and_contain() {
        let p = IpPrefix::new(ip("192.0.2.77"), 24).unwrap();
        assert_eq!(p.to_string(), "192.0.2.0/24");
        assert!(p.contains(ip("192.0.2.1")));
        assert!(p.contains(ip("::ffff:192.0.2.200")));
        assert!(!p.contains(ip("198.51.100.1")));
        assert!(!p.contains(ip("2001:db8::1")));
        let p6 = prefix("2001:db8:1::/48");
        assert!(p6.contains(ip("2001:db8:1:2::3")));
        assert!(!p6.contains(ip("2001:db8:2::1")));
        assert_eq!(IpPrefix::new(ip("192.0.2.1"), 33), None);
        assert_eq!(
            IpPrefix::new(ip("::ffff:192.0.2.1"), 120),
            Some(prefix("192.0.2.0/24"))
        );
        assert!(prefix("0.0.0.0/0").contains(ip("203.0.113.9")));
        assert!(IpPrefix::LOOPBACK_V4.contains(ip("127.0.0.2")));
        assert!(IpPrefix::LOOPBACK_V6.contains(ip("::1")));
    }

    #[test]
    fn netmasks_give_prefixes() {
        let p = IpPrefix::from_netmask(ip("198.51.100.20"), ip("255.255.255.128")).unwrap();
        assert_eq!(p, prefix("198.51.100.0/25"));
        let p = IpPrefix::from_netmask(ip("2001:db8::5"), ip("ffff:ffff:ffff:ffff::")).unwrap();
        assert_eq!(p, prefix("2001:db8::/64"));
        assert_eq!(
            IpPrefix::from_netmask(ip("192.0.2.1"), ip("255.0.255.0")),
            None
        );
        assert_eq!(IpPrefix::from_netmask(ip("192.0.2.1"), ip("ffff::")), None);
        assert_eq!(
            IpPrefix::from_netmask(ip("192.0.2.1"), ip("255.255.255.255")),
            Some(prefix("192.0.2.1/32"))
        );
    }

    #[test]
    fn addresses_are_counted_as_what_they_are() {
        assert_eq!(canonical(ip("::ffff:192.0.2.7")), ip("192.0.2.7"));
        assert_eq!(canonical(ip("2001:db8::1")), ip("2001:db8::1"));
        assert_eq!(ipv6_subnet(ip("::ffff:192.0.2.7")), None);
        assert_eq!(ipv6_subnet(ip("192.0.2.7")), None);
        assert_eq!(
            ipv6_subnet(ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd")),
            IpPrefix::new(ip("2001:db8:1:2::"), 64)
        );
        assert_ne!(
            ipv6_subnet(ip("2001:db8:1:2::1")),
            ipv6_subnet(ip("2001:db8:1:3::1"))
        );
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn this_machine_has_a_loopback_subnet() {
        let subnets = IpPrefix::local_subnets().unwrap();
        assert!(
            subnets.iter().any(|p| p.contains(ip("127.0.0.1"))),
            "{subnets:?}"
        );
        assert!(
            subnets
                .iter()
                .all(|p| p.prefix_len() >= if p.addr().is_ipv4() { 8 } else { 16 })
        );
        assert!(!subnets.iter().any(|p| p.contains(ip("fe80::1"))));
    }
}
