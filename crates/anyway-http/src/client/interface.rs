// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A socket whose connection goes out of one interface.

use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::num::NonZeroU32;

use tokio::net::TcpSocket;

use super::reach::is_fe80;

/// By which way a connection goes out ([`Client::with_interfaces`]).
///
/// [`Client::with_interfaces`]: super::Client::with_interfaces
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Through {
    /// As the system's routes have it.
    Routes,
    /// By this interface and no other.
    Interface(Interface),
    /// Not at all ([`Error::Interface`](super::Error::Interface)): the
    /// interface that it would have to go out of is not there any more, and
    /// by the routes it might reach somebody else.
    Refuse,
}

impl Through {
    /// Whether an interface it named is there.
    pub(super) fn is_still_there(&self) -> bool {
        match self {
            Through::Interface(by) => by.is_there().unwrap_or(false),
            _ => true,
        }
    }
}

/// One of this computer's interfaces, as its caller knew it: by the system's
/// index and an address it had.
///
/// The index alone would not do: a card that is taken out leaves its number
/// to be given to another one. Both are looked up at the moment of the call,
/// and the connection is made from that address. What this cannot tell is
/// that the same card with the same address is in another network by now: a
/// caller for whom that counts watches the link, and answers
/// [`Through::Refuse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interface {
    index: NonZeroU32,
    own: IpAddr,
}

impl Interface {
    /// The interface with this index, which has this address.
    pub fn new(index: NonZeroU32, own: IpAddr) -> Interface {
        Interface { index, own }
    }

    /// Whether the interface with this index has this address now, and a
    /// link.
    fn is_there(&self) -> io::Result<bool> {
        let all = if_addrs::get_if_addrs()?;
        let is_it = |i: &if_addrs::Interface| {
            i.index == Some(self.index.get()) && is_same(i.ip(), self.own) && i.is_oper_up()
        };
        Ok(all.iter().any(is_it))
    }
}

/// Whether a listed address is this one. (The BSD systems keep a link-local
/// address with its interface's number in the second group, and some lists of
/// theirs show it.)
fn is_same(listed: IpAddr, own: IpAddr) -> bool {
    let plain = |ip| match ip {
        IpAddr::V6(v6) if is_fe80(ip) => {
            IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & !(0xFFFF << 96)))
        }
        ip => ip,
    };
    plain(listed) == plain(own)
}

/// One that connects to `addr` by this interface only.
pub(super) fn socket(addr: SocketAddr, by: Interface) -> io::Result<TcpSocket> {
    let (socket, own) = match (addr, by.own) {
        (SocketAddr::V4(_), IpAddr::V4(_)) => (TcpSocket::new_v4()?, SocketAddr::new(by.own, 0)),
        (SocketAddr::V6(_), IpAddr::V6(ip)) => {
            // (A link-local address is one of an interface: the system takes
            // it only if this one has it.)
            let zone = if ip.is_unicast_link_local() {
                by.index.get()
            } else {
                0
            };
            let own = SocketAddrV6::new(ip, 0, 0, zone);
            (TcpSocket::new_v6()?, own.into())
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    bind(&socket, addr.is_ipv4(), by.index)?;
    // (No address that this computer does not have now.)
    socket.bind(own)?;
    // (Last, so that what is bound is what was looked at. Windows takes the
    // index of an interface that is not there, too, and then connects by
    // another one: measured on Windows 11 with two cards.)
    if !by.is_there()? {
        return Err(io::ErrorKind::AddrNotAvailable.into());
    }
    Ok(socket)
}

/// `SO_BINDTOIFINDEX`, which a program without privileges may set from Linux
/// 5.7; `IP_BOUND_IF` and `IPV6_BOUND_IF` on macOS.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn bind(socket: &TcpSocket, v4: bool, index: NonZeroU32) -> io::Result<()> {
    let socket = socket2::SockRef::from(socket);
    if v4 {
        socket.bind_device_by_index_v4(Some(index))
    } else {
        socket.bind_device_by_index_v6(Some(index))
    }
}

/// `IP_UNICAST_IF`, which takes the index in network byte order, and
/// `IPV6_UNICAST_IF`, which takes it in the machine's own.
#[cfg(windows)]
fn bind(socket: &TcpSocket, v4: bool, index: NonZeroU32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;

    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, setsockopt,
    };
    let (level, option, value) = if v4 {
        (IPPROTO_IP, IP_UNICAST_IF, index.get().to_be_bytes())
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index.get().to_ne_bytes())
    };
    // SAFETY: the socket is open for as long as it is borrowed, and the
    // option's value is four bytes that live through the call.
    #[allow(unsafe_code)]
    let failed = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            level as _,
            option as _,
            value.as_ptr(),
            4,
        )
    };
    if failed == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn bind(_: &TcpSocket, _: bool, _: NonZeroU32) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {
    use std::prelude::rust_2024::*;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::client::{Client, Error, Request, Url};

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[tokio::test]
    async fn it_goes_out_of_the_interface_that_is_named_or_not_at_all() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut some = [0; 1024];
                let _ = stream.read(&mut some).await;
                let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                let _ = stream.write_all(answer).await;
            }
        });
        let interfaces = if_addrs::get_if_addrs().unwrap();
        let own = interfaces.iter().find(|i| i.ip() == at.ip()).unwrap();
        let index = own.index.and_then(NonZeroU32::new).unwrap();
        let own = Interface::new(index, at.ip());
        let by = |through| {
            let client = Client::new(|_| true).with_loopback();
            client.with_interfaces(move |to| {
                assert_eq!(to, at);
                through
            })
        };
        let url = || Url::parse(&std::format!("http://{at}/")).unwrap();
        // The same address written as IPv6, as a look-up may give it: it is
        // asked for, and called, as IPv4.
        let mapped = std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped();
        let mapped = SocketAddr::new(mapped.into(), at.port());
        for through in [Through::Routes, Through::Interface(own)] {
            for url in [url(), url().found_at(mapped)] {
                let answer = by(through).send(Request::get(url)).await.unwrap();
                assert_eq!(answer.body, Vec::from(*b"ok"));
            }
        }
        // One that is not there, one whose number is another card's by now,
        // an address of the other kind, and by the caller's word: refused,
        // and never by another.
        let nowhere = NonZeroU32::new(0x7FFF_FFF0).unwrap();
        let v6 = std::net::Ipv6Addr::LOCALHOST.into();
        for gone in [
            Through::Interface(Interface::new(nowhere, at.ip())),
            Through::Interface(Interface::new(index, IpAddr::from([192, 0, 2, 9]))),
            Through::Interface(Interface::new(index, v6)),
            Through::Refuse,
        ] {
            let refused = by(gone).send(Request::get(url())).await;
            assert_eq!(refused.unwrap_err(), Error::Interface, "{gone:?}");
        }
    }

    /// While a connect waited the caller's word became another: nothing is
    /// sent on the connection that stands.
    #[tokio::test]
    async fn it_is_asked_once_more_before_anything_is_sent() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU32, Ordering};

        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let url = Url::parse(&std::format!("http://{at}/")).unwrap();
        // How often each says yes before it says no; and what is answered.
        for (admits, routes, want) in [
            (1, 9, Error::NotAdmitted),
            (9, 1, Error::Interface),
            (0, 9, Error::NotAdmitted),
            (9, 0, Error::Interface),
        ] {
            let asked = || Arc::new(AtomicU32::new(0));
            let (a, b) = (asked(), asked());
            let client = Client::new(move |_| a.fetch_add(1, Ordering::SeqCst) < admits)
                .with_loopback()
                .with_interfaces(move |_| {
                    if b.fetch_add(1, Ordering::SeqCst) < routes {
                        Through::Routes
                    } else {
                        Through::Refuse
                    }
                });
            let call = client.send(Request::get(url.clone()));
            assert_eq!(call.await.unwrap_err(), want, "{admits} {routes}");
            if admits > 0 && routes > 0 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut all = Vec::new();
                let _ = stream.read_to_end(&mut all).await;
                assert!(all.is_empty(), "not one byte");
            }
        }
    }

    /// A link-local address of this machine, and its interface's number.
    /// Where one has to be there (`ANYWAY_HTTP_HAS_FE80`: CI makes it) its
    /// lack is a failure.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn own_link_local() -> Option<(NonZeroU32, std::net::Ipv6Addr)> {
        let all = if_addrs::get_if_addrs().unwrap();
        let own = all.iter().filter(|i| i.is_oper_up()).find_map(|i| {
            let IpAddr::V6(ip) = i.ip() else { return None };
            let index = i.index.and_then(NonZeroU32::new)?;
            // (Not a loopback interface's, nor one that is not ready.)
            let at = SocketAddrV6::new(ip, 0, 0, index.get());
            let good = is_fe80(ip.into()) && index.get() != 1;
            (good && std::net::UdpSocket::bind(at).is_ok()).then_some((index, ip))
        });
        let has = std::env::var_os("ANYWAY_HTTP_HAS_FE80").is_some();
        assert!(own.is_some() || !has, "no link-local address that is ready");
        own
    }

    /// A URL that names this machine by a link-local address does not reach
    /// it, by whatever interface and from whatever address of its own.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[tokio::test]
    async fn this_machine_is_not_reached_by_a_link_local_address() {
        let Some((index, ip)) = own_link_local() else {
            std::eprintln!("skipped: no link-local address here");
            return;
        };
        let at = SocketAddrV6::new(ip, 0, 0, index.get());
        let listener = tokio::net::TcpListener::bind(at).await.unwrap();
        let mut to = at;
        to.set_port(listener.local_addr().unwrap().port());
        // From itself, and from every other address that interface has.
        let all = if_addrs::get_if_addrs().unwrap().into_iter();
        let all = all.filter(|i| i.index == Some(index.get()) && i.ip().is_ipv6());
        let mut ways: Vec<Through> = all
            .map(|i| Through::Interface(Interface::new(index, i.ip())))
            .collect();
        ways.push(Through::Interface(Interface::new(index, ip.into())));
        ways.push(Through::Routes);
        // And with the interface's number inside the address, as the BSD
        // systems keep it, with and without a zone.
        let inside = u128::from(ip) | u128::from(index.get()) << 96;
        let mut spelled = vec![to];
        for zone in [0, index.get()] {
            spelled.push(SocketAddrV6::new(inside.into(), to.port(), 0, zone));
        }
        for (way, to) in ways
            .iter()
            .flat_map(|w| spelled.iter().map(move |to| (*w, *to)))
        {
            let client = Client::new(|_| true).with_loopback();
            let client = client.with_interfaces(move |_| way);
            let url = Url::parse("http://192.0.2.1/").unwrap().found_at(to.into());
            let call = client.send(Request::get(url));
            let end = call.await.unwrap_err();
            assert_eq!(end, Error::NotAdmitted, "{way:?} {to}");
        }
        let heard = std::time::Duration::from_millis(200);
        let heard = tokio::time::timeout(heard, listener.accept()).await;
        assert!(heard.is_err(), "not even a connection");
    }

    /// A link-local address is bound with its interface's number, and only
    /// where that interface has it.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[tokio::test]
    async fn a_link_local_address_is_one_of_its_interface() {
        let Some((index, ip)) = own_link_local() else {
            std::eprintln!("skipped: no link-local address here");
            return;
        };
        let to = SocketAddrV6::new(ip, 9, 0, index.get()).into();
        assert!(socket(to, Interface::new(index, ip.into())).is_ok());
        let loopback = NonZeroU32::new(1).unwrap();
        assert!(socket(to, Interface::new(loopback, ip.into())).is_err());
        assert!(Through::Interface(Interface::new(index, ip.into())).is_still_there());
        let another = std::net::Ipv6Addr::from(u128::from(ip) ^ 1);
        let gone = Interface::new(index, another.into());
        assert!(!Through::Interface(gone).is_still_there());
        assert!(socket(to, Interface::new(index, another.into())).is_err());
    }

    /// 169.254/16, which a computer gives itself on a network with no router
    /// (`ANYWAY_HTTP_LINK_LOCAL=ADDRESS`, one that this computer's loopback
    /// interface was given, whose number is 1 everywhere: CI does that).
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[tokio::test]
    async fn an_address_of_a_network_with_no_router_will_do() {
        let Ok(own) = std::env::var("ANYWAY_HTTP_LINK_LOCAL") else {
            std::eprintln!("skipped: ANYWAY_HTTP_LINK_LOCAL is not set");
            return;
        };
        let own: std::net::Ipv4Addr = own.parse().unwrap();
        assert!(own.is_link_local());
        let index = NonZeroU32::new(1).unwrap();
        let listener = std::net::TcpListener::bind((own, 0)).unwrap();
        let to = listener.local_addr().unwrap();
        let by = Interface::new(index, own.into());
        let made = socket(to, by).unwrap().connect(to).await.unwrap();
        assert_eq!(made.local_addr().unwrap().ip(), IpAddr::V4(own));
        assert!(Through::Interface(by).is_still_there());
        // The list of interfaces has it: for multicast DNS too.
        let subnets = crate::prefix::IpPrefix::local_subnets().unwrap();
        let listed = subnets.iter().any(|p| p.contains(own.into()));
        assert!(listed, "{own} is not in {subnets:?}");
        let [a, b, c, d] = own.octets();
        let another = Interface::new(index, IpAddr::from([a, b, c, d ^ 1]));
        assert!(socket(to, another).is_err());
        // And a URL that names it does not reach this machine.
        for way in [Through::Routes, Through::Interface(by)] {
            let client = Client::new(|_| true).with_loopback();
            let client = client.with_interfaces(move |_| way);
            let url = Url::parse(&std::format!("http://{to}/")).unwrap();
            let call = client.send(Request::get(url));
            assert_eq!(call.await.unwrap_err(), Error::NotAdmitted, "{way:?}");
        }
    }

    /// Not a test: by which of this computer's interfaces an address
    /// (`ANYWAY_HTTP_REACH=ADDRESS:PORT`) is reached.
    #[tokio::test]
    #[ignore = "a measurement"]
    async fn which_interfaces_lead_there() {
        let Ok(to) = std::env::var("ANYWAY_HTTP_REACH") else {
            return;
        };
        let to: SocketAddr = to.parse().unwrap();
        for i in if_addrs::get_if_addrs().unwrap() {
            let index = i.index.and_then(NonZeroU32::new).unwrap();
            let bound = socket(to, Interface::new(index, i.ip()));
            let made = match bound {
                Err(e) => std::format!("not bound: {e}"),
                Ok(socket) => {
                    let made = socket.connect(to);
                    let made = tokio::time::timeout(std::time::Duration::from_secs(4), made);
                    std::format!("{:?}", made.await.map(|m| m.map(|s| s.local_addr())))
                }
            };
            // The same with its own address alone, as a check of the system.
            let alone = async {
                let socket = match to {
                    SocketAddr::V4(_) => TcpSocket::new_v4()?,
                    SocketAddr::V6(_) => TcpSocket::new_v6()?,
                };
                socket.bind(SocketAddr::new(i.ip(), 0))?;
                socket.connect(to).await.map(|_| ())
            };
            let alone = tokio::time::timeout(std::time::Duration::from_secs(4), alone).await;
            std::println!(
                "{} {index} {}: {made}; by its address alone: {alone:?}",
                i.name,
                i.ip().is_ipv4()
            );
        }
    }
}
