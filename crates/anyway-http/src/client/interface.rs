// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A socket whose connection goes out of one interface.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;

use tokio::net::TcpSocket;

/// One of this computer's interfaces, as its caller knew it: by the system's
/// index and an address it had.
///
/// The index alone would not do: a card that is taken out leaves its number
/// to be given to another one. Both are looked up at the moment of the call,
/// and the connection is made from that address. What this cannot tell is
/// that the same card with the same address is in another network by now: a
/// caller for whom that counts watches the link, and answers with an
/// interface that is not there.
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

    fn is_there(&self) -> io::Result<bool> {
        let all = if_addrs::get_if_addrs()?;
        let is_it = |i: &if_addrs::Interface| {
            i.index == Some(self.index.get()) && i.ip() == self.own && i.is_oper_up()
        };
        Ok(all.iter().any(is_it))
    }
}

/// One that connects to `addr` by this interface only.
pub(super) fn socket(addr: SocketAddr, by: Interface) -> io::Result<TcpSocket> {
    if addr.is_ipv4() != by.own.is_ipv4() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    bind(&socket, addr.is_ipv4(), by.index)?;
    socket.bind(SocketAddr::new(by.own, 0))?;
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
        let by = |interface| {
            let client = Client::new(|_| true).with_loopback();
            client.with_interfaces(move |to| {
                assert_eq!(to, at);
                interface
            })
        };
        let url = Url::parse(&std::format!("http://{at}/")).unwrap();
        for interface in [None, Some(own)] {
            let answer = by(interface).send(Request::get(url.clone())).await.unwrap();
            assert_eq!(answer.body, Vec::from(*b"ok"));
        }
        // One that is not there, one whose number is another card's by now,
        // and an address of the other kind: refused, and never by another.
        let nowhere = NonZeroU32::new(0x7FFF_FFF0).unwrap();
        let v6 = std::net::Ipv6Addr::LOCALHOST.into();
        for gone in [
            Interface::new(nowhere, at.ip()),
            Interface::new(index, IpAddr::from([192, 0, 2, 9])),
            Interface::new(index, v6),
        ] {
            let refused = by(Some(gone)).send(Request::get(url.clone())).await;
            assert_eq!(refused.unwrap_err(), Error::Interface, "{gone:?}");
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
            std::println!("{} {index} {}: {made}", i.name, i.ip().is_ipv4());
        }
    }
}
