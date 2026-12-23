// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The client's connection, plain or under TLS.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::prelude::rust_2024::*;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;

/// How long the end of a connection may take: TLS's word for it, and TCP's.
const CLOSE_TIMEOUT: Duration = Duration::from_millis(250);

/// A connection the client made. Reads and writes are the request's and
/// the answer's own bytes, whatever is below.
pub struct Stream(Inner);

enum Inner {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(std::boxed::Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl fmt::Debug for Stream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the TLS session's state.
        write!(f, "Stream(tls: {})", self.is_tls())
    }
}

impl Stream {
    pub(super) fn plain(stream: TcpStream) -> Stream {
        Stream(Inner::Plain(stream))
    }

    #[cfg(feature = "tls")]
    pub(super) fn tls(stream: tokio_rustls::client::TlsStream<TcpStream>) -> Stream {
        Stream(Inner::Tls(std::boxed::Box::new(stream)))
    }

    /// Whether the connection is under TLS.
    pub fn is_tls(&self) -> bool {
        !matches!(self.0, Inner::Plain(_))
    }

    fn tcp(&self) -> &TcpStream {
        match &self.0 {
            Inner::Plain(s) => s,
            #[cfg(feature = "tls")]
            Inner::Tls(s) => s.get_ref().0,
        }
    }

    /// Whether the system holds nothing that came on it, nor its end. The
    /// system itself is asked: the runtime knows only what its loop has
    /// seen, and that did not turn while the caller worked. (Under TLS a
    /// ticket may wait there, which is no answer: that costs one new
    /// connection.)
    pub(super) fn nothing_came(&self) -> bool {
        let mut byte = [std::mem::MaybeUninit::uninit()];
        // (The socket does not block: tokio's never do.)
        let seen = socket2::SockRef::from(self.tcp()).peek(&mut byte);
        seen.is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
    }

    /// The address it goes to.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.tcp().peer_addr()
    }

    /// Says goodbye, for no longer than [`CLOSE_TIMEOUT`] and not past the
    /// end of the call, `by`.
    pub(super) async fn close(mut self, by: Instant) {
        let by = by.min(Instant::now() + CLOSE_TIMEOUT);
        let _ = tokio::time::timeout_at(by, self.shutdown()).await;
    }
}

macro_rules! each {
    ($self:ident, $s:ident => $do:expr) => {
        match &mut $self.0 {
            Inner::Plain($s) => $do,
            #[cfg(feature = "tls")]
            Inner::Tls($s) => $do,
        }
    };
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        each!(self, s => Pin::new(s).poll_read(cx, buf))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        each!(self, s => Pin::new(s).poll_write(cx, buf))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, s => Pin::new(s).poll_flush(cx))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, s => Pin::new(s).poll_shutdown(cx))
    }
}
