// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Which DNS servers and domains this computer is set up with, for a
//! [`UnicastBrowser`](crate::unicast::UnicastBrowser).

use alloc::vec::Vec;
use std::io;
use std::net::SocketAddr;
#[cfg(any(unix, test))]
use std::net::{IpAddr, SocketAddrV6};

use crate::name::Name;
use crate::unicast::DnsNetwork;

/// The most of each that is given: more is left out.
const MOST: usize = 16;
#[cfg(any(unix, test))]
const DNS_PORT: u16 = 53;

/// What one network gives, put together: each once, bounded, and only what
/// can be read.
#[derive(Default)]
struct Given(DnsNetwork);

impl Given {
    fn server(&mut self, server: SocketAddr) {
        let servers = &mut self.0.servers;
        if servers.len() < MOST && !servers.contains(&server) {
            servers.push(server);
        }
    }

    fn domain(&mut self, text: &str) {
        // (The root says "in no domain".)
        let name = Name::new(text).ok().filter(|n| !n.is_root());
        let domains = &mut self.0.domains;
        if let Some(name) = name.filter(|n| domains.len() < MOST && !domains.contains(n)) {
            domains.push(name);
        }
    }
}

/// The DNS servers this computer is set up with, each with the domains it
/// is for, in the system's own order. Read from the system as it is now: a
/// laptop moves, so read again from time to time.
///
/// On Unix from `/etc/resolv.conf`, whose servers are for all its domains
/// (none there: nothing, and no error). systemd-resolved's is this
/// computer's own, 127.0.0.53, and knows by itself which server a VPN's
/// domain is for. On macOS the file has the first resolver only, not those
/// a VPN adds for its own domains. On Windows one for each network adapter
/// that is up, with its own suffix; the "DNS suffix search list" of a group
/// policy, which belongs to no adapter, is not read.
pub fn system_dns() -> io::Result<Vec<DnsNetwork>> {
    read::read()
}

/// From the text of a `resolv.conf`. As the system's resolver reads it, the
/// last of `domain` and `search` counts.
#[cfg(any(unix, test))]
fn resolv_conf(text: &str) -> DnsNetwork {
    let mut found = Given::default();
    for line in text.lines() {
        // (A comment begins its line, or follows a space.)
        let words = line.split_whitespace();
        let mut words = words.take_while(|w| !w.starts_with(['#', ';']));
        match words.next() {
            Some("nameserver") => {
                if let Some(server) = words.next().and_then(nameserver) {
                    found.server(server);
                }
            }
            Some("search") => {
                found.0.domains.clear();
                words.for_each(|d| found.domain(d));
            }
            Some("domain") => {
                found.0.domains.clear();
                words.take(1).for_each(|d| found.domain(d));
            }
            _ => {}
        }
    }
    found.0
}

/// An address, `fe80::1%2` too. One whose zone is an interface's name is
/// left out where that name is not known.
#[cfg(any(unix, test))]
fn nameserver(text: &str) -> Option<SocketAddr> {
    let (ip, zone) = match text.split_once('%') {
        Some((ip, zone)) => (ip, Some(zone)),
        None => (text, None),
    };
    let ip: IpAddr = ip.parse().ok()?;
    match (ip, zone) {
        (_, None) => Some(SocketAddr::new(ip, DNS_PORT)),
        (IpAddr::V6(ip), Some(zone)) => {
            let zone = zone.parse().ok().or_else(|| index_of(zone))?;
            Some(SocketAddrV6::new(ip, DNS_PORT, 0, zone).into())
        }
        _ => None,
    }
}

#[cfg(any(unix, test))]
fn index_of(name: &str) -> Option<u32> {
    let all = if_addrs::get_if_addrs().ok()?;
    all.into_iter().find(|i| i.name == name)?.index
}

#[cfg(unix)]
mod read {
    use super::{resolv_conf, DnsNetwork};
    use alloc::string::String;
    use alloc::vec::Vec;
    use std::io::{self, Read};

    /// Longer than any that a person or a system writes.
    const MOST_BYTES: u64 = 64 * 1024;

    pub(super) fn read() -> io::Result<Vec<DnsNetwork>> {
        let file = match std::fs::File::open("/etc/resolv.conf") {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            file => file?,
        };
        let mut bytes = Vec::new();
        file.take(MOST_BYTES).read_to_end(&mut bytes)?;
        Ok([resolv_conf(&String::from_utf8_lossy(&bytes))].into())
    }
}

#[cfg(windows)]
#[allow(unsafe_code)] // One system call and the list it writes; each block says why it is sound.
mod read {
    use super::{DnsNetwork, Given};
    use alloc::string::String;
    use alloc::vec::Vec;
    use std::io;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME,
        GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
    };

    /// What Windows names where no server is set (fec0:0:0:ffff::1 to 3):
    /// an old default that nobody answers at.
    const NOBODY: [u16; 4] = [0xfec0, 0, 0, 0xffff];

    pub(super) fn read() -> io::Result<Vec<DnsNetwork>> {
        let flags = GAA_FLAG_SKIP_UNICAST
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_FRIENDLY_NAME;
        // (In u64 for the list's alignment. It may grow between two calls.)
        let mut buffer = alloc::vec![0u64; 4 * 1024];
        for _ in 0..4 {
            let mut size = u32::try_from(buffer.len() * 8).unwrap_or(u32::MAX);
            let list = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            // SAFETY: `list` points to `size` bytes that are ours, aligned
            // for the structure, and the call writes no more than that; the
            // reserved pointer is null, as it must be.
            let code = unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_UNSPEC),
                    flags,
                    std::ptr::null(),
                    list,
                    &mut size,
                )
            };
            match code {
                // SAFETY: the call succeeded, so `list` is the head of a
                // list that lies in `buffer`, which outlives the reading.
                ERROR_SUCCESS => return Ok(unsafe { collect(list) }),
                ERROR_NO_DATA => return Ok(Vec::new()),
                ERROR_BUFFER_OVERFLOW => buffer = alloc::vec![0; size as usize / 8 + 1_024],
                code => return Err(io::Error::from_raw_os_error(code as i32)),
            }
        }
        Err(io::Error::other("the list of adapters keeps growing"))
    }

    /// # Safety
    ///
    /// `list` is null, or the head of a list that `GetAdaptersAddresses`
    /// wrote, unchanged and alive.
    unsafe fn collect(list: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<DnsNetwork> {
        let mut adapters = Vec::new();
        let mut at = list;
        // SAFETY: every pointer followed is null or one the system wrote
        // into the same list, by this function's condition.
        while let Some(adapter) = unsafe { at.as_ref() } {
            if adapter.OperStatus == IfOperStatusUp {
                adapters.push(adapter);
            }
            at = adapter.Next;
        }
        // The one that Windows prefers first.
        adapters.sort_by_key(|a| a.Ipv4Metric.min(a.Ipv6Metric));
        let mut networks = Vec::new();
        for adapter in adapters {
            let mut found = Given::default();
            let mut next = adapter.FirstDnsServerAddress;
            // SAFETY: as above.
            while let Some(server) = unsafe { next.as_ref() } {
                // SAFETY: as above; the address is one of the list's.
                if let Some(server) = unsafe { address(&server.Address) } {
                    found.server(server);
                }
                next = server.Next;
            }
            if !adapter.DnsSuffix.is_null() {
                // SAFETY: the system ends the text with a zero; it is read
                // up to that, and no further than a name can be long.
                let units = (0..256).map(|n| unsafe { *adapter.DnsSuffix.add(n) });
                let units: Vec<u16> = units.take_while(|u| *u != 0).collect();
                found.domain(&String::from_utf16_lossy(&units));
            }
            networks.push(found.0);
        }
        networks
    }

    /// # Safety
    ///
    /// `from.lpSockaddr` is null or points to `iSockaddrLength` bytes.
    unsafe fn address(from: &SOCKET_ADDRESS) -> Option<SocketAddr> {
        let length = usize::try_from(from.iSockaddrLength).ok()?;
        if from.lpSockaddr.is_null() || length < size_of::<SOCKADDR_IN>() {
            return None;
        }
        // SAFETY: every socket address begins with its family, and there
        // are bytes enough for it (checked above).
        let family = unsafe { (*from.lpSockaddr).sa_family };
        if family == AF_INET {
            // SAFETY: the family says which it is, and it is long enough.
            // Read unaligned: nothing promises an alignment.
            let v4 = unsafe { from.lpSockaddr.cast::<SOCKADDR_IN>().read_unaligned() };
            // SAFETY: each field of this union is the same four bytes.
            let ip = Ipv4Addr::from(unsafe { v4.sin_addr.S_un.S_addr }.to_ne_bytes());
            (!ip.is_unspecified()).then(|| SocketAddr::from((ip, 53)))
        } else if family == AF_INET6 && length >= size_of::<SOCKADDR_IN6>() {
            // SAFETY: as above.
            let v6 = unsafe { from.lpSockaddr.cast::<SOCKADDR_IN6>().read_unaligned() };
            // SAFETY: each field of these unions is the same bytes.
            let (ip, zone) = unsafe { (v6.sin6_addr.u.Byte, v6.Anonymous.sin6_scope_id) };
            let ip = Ipv6Addr::from(ip);
            let nobody = ip.is_unspecified() || ip.segments()[..4] == NOBODY;
            (!nobody).then(|| SocketAddrV6::new(ip, 53, 0, zone).into())
        } else {
            None
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod read {
    use super::DnsNetwork;
    use std::io;

    pub(super) fn read() -> io::Result<Vec<DnsNetwork>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> (Vec<String>, Vec<String>) {
        let found = resolv_conf(text);
        let servers = found.servers.iter().map(ToString::to_string).collect();
        let domains = found.domains.iter().map(ToString::to_string).collect();
        (servers, domains)
    }

    #[test]
    fn a_resolv_conf_is_read_as_the_systems_resolver_reads_it() {
        let of = |s: &[&str], d: &[&str]| {
            let all = |v: &[&str]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
            (all(s), all(d))
        };
        // systemd-resolved's.
        let text = "# This is /run/systemd/resolve/stub-resolv.conf\n\n\
            nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch audio.example.com example.com\n";
        assert_eq!(
            read(text),
            of(&["127.0.0.53:53"], &["audio.example.com", "example.com"])
        );
        // Windows line ends, tabs, comments, twice the same, nonsense.
        let text = "domain example.org\r\nnameserver\t192.0.2.53 # ours\r\n\
            nameserver 192.0.2.53\nnameserver 2001:db8::53\nnameserver fe80::1%7\n\
            nameserver\nnameserver a.b\nnameserver 192.0.2.54%7\n;nameserver 192.0.2.99\n";
        let servers = ["192.0.2.53:53", "[2001:db8::53]:53", "[fe80::1%7]:53"];
        assert_eq!(read(text), of(&servers, &["example.org"]));
        // The last of the two counts; the root is no domain.
        assert_eq!(
            read("search a.example b.example\ndomain c.example d.example\n"),
            of(&[], &["c.example"])
        );
        assert_eq!(read("domain a.example\nsearch .\n"), of(&[], &[]));
        assert_eq!(read(""), of(&[], &[]));
        // Bounded.
        let many: String = (0..200)
            .map(|n| format!("nameserver 10.0.0.{n}\n"))
            .collect();
        assert_eq!(read(&many).0.len(), MOST);
        let many: String = (0..200).map(|n| format!(" d{n}.example")).collect();
        assert_eq!(read(&format!("search{many}")).1.len(), MOST);
        let long = "a".repeat(64);
        assert_eq!(
            read(&format!("search {long}.example ok.example")).1.len(),
            1
        );
    }

    /// Prints nothing of it: what a computer is set up with is its owner's.
    #[test]
    fn this_computers_own_is_read() {
        for network in system_dns().expect("it can be read") {
            assert!(network.servers.iter().all(|s| s.port() == 53));
            assert!(network.domains.iter().all(|d| !d.is_root()));
        }
    }
}
