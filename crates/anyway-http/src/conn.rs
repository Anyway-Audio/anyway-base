// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A connection a listener accepted, plain or under TLS (feature
//! `tokio`): one type, so that a program carries a WebSocket on in the
//! same way over both.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::prelude::rust_2024::*;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// The system's send buffer for a long answer ([`Conn::sends_long`]). Linux
/// takes twice as much.
const LONG_SEND_BUFFER: usize = 64 * 1024;

/// An accepted connection. Reads and writes are the request's and the
/// answer's own bytes, whatever is below.
#[derive(Debug)]
pub struct Conn {
    inner: Inner,
}

enum Inner {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(Box<tokio_rustls::server::TlsStream<Shaken>>),
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the TLS session's state.
        f.write_str(match self {
            Inner::Plain(_) => "Plain",
            #[cfg(feature = "tls")]
            Inner::Tls(_) => "Tls",
        })
    }
}

impl From<TcpStream> for Conn {
    /// A connection with nothing between it and TCP.
    fn from(stream: TcpStream) -> Conn {
        Conn {
            inner: Inner::Plain(stream),
        }
    }
}

impl Conn {
    #[cfg(feature = "tls")]
    pub(crate) fn tls(mut stream: tokio_rustls::server::TlsStream<Shaken>) -> Conn {
        stream.get_mut().0.left = None;
        Conn {
            inner: Inner::Tls(Box::new(stream)),
        }
    }

    fn tcp(&self) -> &TcpStream {
        match &self.inner {
            Inner::Plain(s) => s,
            #[cfg(feature = "tls")]
            Inner::Tls(s) => &s.get_ref().0.tcp,
        }
    }

    /// Whether the connection is under TLS.
    pub fn is_tls(&self) -> bool {
        !matches!(self.inner, Inner::Plain(_))
    }

    /// The address the client connected to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp().local_addr()
    }

    /// The client's address.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.tcp().peer_addr()
    }

    /// For an answer in many pieces: each goes at once, and the system keeps
    /// no more of it than a slow client takes in a few seconds, so that it
    /// is seen here whether the client takes any.
    pub(crate) fn sends_long(&self) {
        let tcp = self.tcp();
        // Where the system does not do it, the answer goes all the same.
        let _ = tcp.set_nodelay(true);
        let _ = socket2::SockRef::from(tcp).set_send_buffer_size(LONG_SEND_BUFFER);
    }

    /// See [`TcpStream::set_nodelay`].
    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        self.tcp().set_nodelay(nodelay)
    }
}

/// The most a client may send before its TLS handshake is done, in bytes.
/// A usual client sends 0.5 to 2 kB; without this one could have the TLS
/// library keep 64 KiB of a first message that never ends.
#[cfg(feature = "tls")]
pub(crate) const MAX_HANDSHAKE_BYTES: usize = 8 * 1024;

/// What is below TLS: a connection of which only so much is read until its
/// handshake is done.
#[cfg(feature = "tls")]
pub(crate) struct Shaken {
    tcp: TcpStream,
    /// How much more is read of it; `None`: all.
    left: Option<usize>,
}

#[cfg(feature = "tls")]
impl From<TcpStream> for Shaken {
    fn from(tcp: TcpStream) -> Shaken {
        Shaken {
            tcp,
            left: Some(MAX_HANDSHAKE_BYTES),
        }
    }
}

#[cfg(feature = "tls")]
impl AsyncRead for Shaken {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(left) = self.left else {
            return Pin::new(&mut self.tcp).poll_read(cx, buf);
        };
        if left == 0 {
            let why = "too long a TLS handshake";
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, why)));
        }
        let mut part = ReadBuf::new(buf.initialize_unfilled_to(left.min(buf.remaining())));
        std::task::ready!(Pin::new(&mut self.tcp).poll_read(cx, &mut part))?;
        let n = part.filled().len();
        buf.advance(n);
        self.left = Some(left - n);
        Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "tls")]
impl AsyncWrite for Shaken {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.inner {
            Inner::Plain(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "tls")]
            Inner::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.inner {
            Inner::Plain(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "tls")]
            Inner::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            Inner::Plain(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "tls")]
            Inner::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            Inner::Plain(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "tls")]
            Inner::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}
