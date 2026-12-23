// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Requests read from a stream and answers written to it, with tokio,
//! each under a deadline (feature `tokio`).

use std::pin::Pin;
use std::prelude::rust_2024::*;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::timeout;

use crate::head::{MAX_BODY_BYTES, MAX_HEAD_BYTES, UncheckedRequest, parse_head_within, reason};
use crate::pot::Hold;

/// How long a head, once begun, or a body may take to arrive.
pub const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a connection may stay open with no request.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(15);
/// How long an answer may take to write.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Why no request was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The peer closed, or sent nothing in time: no answer is due.
    Closed,
    /// The request is refused with this status, and the connection ends.
    Refused(u16),
}

/// The most bytes offered to a socket in one write ([`Pieces`]).
pub const MAX_WRITE_BYTES: usize = 64 * 1024;

/// A stream that is offered at most [`MAX_WRITE_BYTES`] in one write.
///
/// A socket that is not blocking takes what its send buffer has room for
/// on Linux and macOS, so an answer to a client that does not read stays
/// in this program, where it is counted and given up after its time.
/// Windows takes one write whole whatever its size while its send buffer
/// has room (measured on Windows 11 loopback: one write of 64,000,000
/// bytes to a peer that never reads is taken in one call), and the bytes
/// are then held by the system, counted by nobody, for as long as the
/// connection lives. Offered in pieces, the system holds its send buffer
/// and about one piece more (measured: 458,752 bytes), and the rest
/// waits here under the listener's bounds.
#[derive(Debug)]
pub struct Pieces<S> {
    inner: S,
}

impl<S> Pieces<S> {
    /// `inner`, written in pieces.
    pub fn new(inner: S) -> Pieces<S> {
        Pieces { inner }
    }

    /// The stream itself.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// The stream itself, to ask it something.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Pieces<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Pieces<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let piece = &buf[..buf.len().min(MAX_WRITE_BYTES)];
        Pin::new(&mut self.inner).poll_write(cx, piece)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Reads one request, **unchecked**: its head is well formed and within
/// the bounds, and nothing more. Whoever calls this owes the request the
/// guard ([`crate::guard::admit`]), and its connection the peer filter
/// and the seats, before any handler sees it; [`crate::api::serve`] is
/// the way that does all of it.
///
/// `carry` holds bytes already read past the last
/// request, and is left holding any read past this one.
///
/// A connection may wait [`IDLE_TIMEOUT`] for the first byte of a request.
/// From that byte the whole head must arrive within [`READ_TIMEOUT`],
/// however the bytes are spread (a client that sends one byte at a time
/// gains nothing), and then the whole body within [`READ_TIMEOUT`] again.
/// A client that sent `Expect: 100-continue` is told to go on before the
/// body is read.
pub async fn read_unchecked<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    carry: &mut Vec<u8>,
) -> Result<UncheckedRequest, ReadError> {
    let read = read_within(stream, carry, MAX_BODY_BYTES, None, || ());
    read.await.map_err(|stop| match stop {
        Stop::Closed => ReadError::Closed,
        Stop::Refused(status, _) => ReadError::Refused(status),
    })
}

/// [`read_unchecked`], calling `came` when the first byte of the request is
/// there (from then on the deadlines of a request count, not that of an
/// idle connection), when its head is whole, and at each part of its body.
///
/// A body is at most `longest` bytes. What its buffer takes is held of
/// `memory`, and the request refused when there is no more.
pub(crate) async fn read_within<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    carry: &mut Vec<u8>,
    longest: usize,
    memory: Option<&Hold>,
    mut came: impl FnMut(),
) -> Result<UncheckedRequest, Stop> {
    if !carry.is_empty() {
        came();
    }
    let mut head_by: Option<tokio::time::Instant> =
        (!carry.is_empty()).then(|| tokio::time::Instant::now() + READ_TIMEOUT);
    let end = loop {
        if let Some(i) = carry.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if carry.len() >= MAX_HEAD_BYTES {
            return Err(refused(431));
        }
        let mut buf = [0u8; 2048];
        let room = (MAX_HEAD_BYTES - carry.len()).min(buf.len());
        let read = stream.read(&mut buf[..room]);
        let got = match head_by {
            // Nothing yet: an idle connection.
            None => match timeout(IDLE_TIMEOUT, read).await {
                Ok(r) => r,
                Err(_) => return Err(Stop::Closed),
            },
            // A head begun finishes by its one deadline.
            Some(by) => match tokio::time::timeout_at(by, read).await {
                Ok(r) => r,
                Err(_) => return Err(refused(408)),
            },
        };
        match got {
            Ok(0) | Err(_) => return Err(Stop::Closed),
            Ok(n) => {
                carry.extend_from_slice(&buf[..n]);
                if head_by.is_none() {
                    came();
                    head_by = Some(tokio::time::Instant::now() + READ_TIMEOUT);
                }
            }
        }
    };
    let (mut request, length) = parse_head_within(&carry[..end], longest).map_err(refused)?;
    // What stays is what was read past the head, in a buffer of its size.
    *carry = carry.split_off(end);
    if request.expect_continue
        && carry.len() < length
        && !write_all(stream, b"HTTP/1.1 100 Continue\r\n\r\n").await
    {
        return Err(Stop::Closed);
    }
    came();
    // The body has a buffer of its own, which grows as it arrives and not
    // by the length that was announced: to what is held, exactly.
    let mut body = Vec::new();
    let read = async {
        let here = length.min(carry.len());
        if here > 0 {
            make_room(&mut body, here, length, memory).await?;
            body.extend(carry.drain(..here));
            carry.shrink_to_fit();
        }
        while body.len() < length {
            // Small: every connection's task has room for it all the time.
            let mut buf = [0u8; 2048];
            let want = (length - body.len()).min(buf.len());
            match stream.read(&mut buf[..want]).await {
                Ok(0) | Err(_) => return Err(Stop::Closed),
                Ok(n) => {
                    make_room(&mut body, n, length, memory).await?;
                    body.extend_from_slice(&buf[..n]);
                    came();
                    if let Some(memory) = memory {
                        memory.moved(n);
                    }
                }
            }
        }
        Ok(())
    };
    match timeout(READ_TIMEOUT, read).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(refused(408)),
    }
    request.body = body;
    Ok(request)
}

/// Room for `more` bytes of a body of `length`, held of `memory` first.
async fn make_room(
    body: &mut Vec<u8>,
    more: usize,
    length: usize,
    memory: Option<&Hold>,
) -> Result<(), Stop> {
    let needed = body.len() + more;
    if needed <= body.capacity() {
        return Ok(());
    }
    let room = length.min(needed.max(2 * body.capacity()).max(FIRST_BODY_BYTES));
    if let Some(memory) = memory
        && !memory.grow(room, ROOM_WITHIN).await
    {
        return Err(Stop::Refused(503, NO_MEMORY));
    }
    body.reserve_exact(room - body.len());
    Ok(())
}

/// Why no request was read, and what to tell the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// As [`ReadError::Closed`].
    Closed,
    /// As [`ReadError::Refused`], with the reason.
    Refused(u16, &'static str),
}

fn refused(status: u16) -> Stop {
    Stop::Refused(status, reason(status))
}

/// How long a request waits for memory that others have.
pub(crate) const ROOM_WITHIN: Duration = Duration::from_secs(1);
/// The first buffer of a body.
const FIRST_BODY_BYTES: usize = 8 * 1024;
/// Why a body is refused that there is no memory for.
pub(crate) const NO_MEMORY: &str = "there is no memory for another request's body now";

/// The pieces of [`write_within`].
const PIECE_BYTES: usize = 8 * 1024;

/// How an answer went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Went {
    Whole,
    /// The client closed.
    Gone,
    /// So many bytes went, and then it gave way to others.
    GaveWay(usize),
    /// So many bytes went, and then too few for too long.
    TooSlow(usize),
}

/// Writes `parts`, telling `memory` of each piece that went, for as long as
/// the client takes them at the least rate or is not [`WRITE_TIMEOUT`]
/// behind it. With `change`, `memory` gives way from the first piece on.
pub(crate) async fn write_within<S: AsyncWrite + Unpin>(
    stream: &mut S,
    parts: [&[u8]; 2],
    memory: &Hold,
    change: bool,
) -> Went {
    let mut sent = 0;
    for mut part in parts {
        while !part.is_empty() {
            let write = async {
                let n = stream.write(&part[..part.len().min(PIECE_BYTES)]).await?;
                if n == 0 {
                    return Err(std::io::ErrorKind::WriteZero.into());
                }
                // TLS holds a sealed copy of what the system did not take:
                // of one piece, not of all.
                stream.flush().await?;
                Ok::<usize, std::io::Error>(n)
            };
            let by = memory.paid() + WRITE_TIMEOUT;
            let mut write = std::pin::pin!(tokio::time::timeout_at(by, write));
            let mut gives_way = std::pin::pin!(memory.wanted());
            let wrote = std::future::poll_fn(|cx| {
                if let Poll::Ready(wrote) = write.as_mut().poll(cx) {
                    return Poll::Ready(match wrote {
                        Ok(Ok(n)) => Ok(n),
                        Ok(Err(_)) => Err(Went::Gone),
                        Err(_) => Err(Went::TooSlow(sent)),
                    });
                }
                let gone = gives_way.as_mut().poll(cx);
                gone.map(|()| Err(Went::GaveWay(sent)))
            });
            let n = match wrote.await {
                Ok(n) => n,
                Err(why) => return why,
            };
            if change && sent == 0 {
                memory.told();
            }
            sent += n;
            memory.moved(n);
            part = &part[n..];
        }
    }
    Went::Whole
}

/// Writes bytes within [`WRITE_TIMEOUT`]; false if it could not.
pub async fn write_all<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> bool {
    matches!(
        timeout(WRITE_TIMEOUT, async {
            stream.write_all(bytes).await?;
            stream.flush().await
        })
        .await,
        Ok(Ok(()))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::head::parse_head;
    use tokio::io::AsyncReadExt;

    /// A stream on which `bytes` were sent, and then closed.
    async fn sent(bytes: &[u8]) -> tokio::io::DuplexStream {
        let (mut client, server) = tokio::io::duplex(bytes.len().max(1));
        client.write_all(bytes).await.unwrap();
        server
    }

    #[tokio::test]
    async fn requests_are_read_one_after_another() {
        let text = b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabcGET /b HTTP/1.1\r\nHost: a\r\n\r\n";
        let mut stream = sent(text).await;
        let mut carry = Vec::new();
        let r = read_unchecked(&mut stream, &mut carry).await.unwrap();
        assert_eq!((r.target.as_str(), r.body.as_slice()), ("/a", &b"abc"[..]));
        let r = read_unchecked(&mut stream, &mut carry).await.unwrap();
        assert_eq!((r.target.as_str(), r.body.len()), ("/b", 0));
        // A connection that is kept does not keep a large body's memory.
        let mut large =
            format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {MAX_BODY_BYTES}\r\n\r\n")
                .into_bytes();
        large.resize(large.len() + MAX_BODY_BYTES, b'1');
        large.extend_from_slice(b"GET /c");
        let (mut one, mut kept) = (sent(&large).await, Vec::new());
        let r = read_unchecked(&mut one, &mut kept).await.unwrap();
        assert_eq!(r.body.len(), MAX_BODY_BYTES);
        assert!(kept.capacity() <= MAX_HEAD_BYTES, "{}", kept.capacity());
        assert_eq!(
            read_unchecked(&mut stream, &mut carry).await,
            Err(ReadError::Closed)
        );
        // A body that ends early.
        let mut stream = sent(b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\nabc").await;
        assert_eq!(
            read_unchecked(&mut stream, &mut Vec::new()).await,
            Err(ReadError::Closed)
        );
        // A head with no end.
        let long = vec![b'a'; MAX_HEAD_BYTES + 10];
        let mut stream = sent(&long).await;
        assert_eq!(
            read_unchecked(&mut stream, &mut Vec::new()).await,
            Err(ReadError::Refused(431))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_head_sent_a_byte_at_a_time_runs_out_of_time() {
        // One byte a second keeps a per-read timeout fresh for ever; the
        // head has one deadline from its first byte.
        let (mut client, mut server) = tokio::io::duplex(64);
        let feeder = tokio::spawn(async move {
            for b in b"GET /x-nmos/query/v1.3/nodes HTTP/1.1\r\nHost: 192.0.2.1\r\n" {
                if client.write_all(&[*b]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            client
        });
        let started = tokio::time::Instant::now();
        let mut carry = Vec::new();
        let r = read_unchecked(&mut server, &mut carry).await;
        assert!(matches!(r, Err(ReadError::Refused(408))), "{r:?}");
        let took = started.elapsed();
        assert!(
            took >= READ_TIMEOUT && took < READ_TIMEOUT + Duration::from_secs(2),
            "{took:?}"
        );
        feeder.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_connection_is_closed_and_a_slow_body_refused() {
        let (_client, mut server) = tokio::io::duplex(64);
        let mut carry = Vec::new();
        let started = tokio::time::Instant::now();
        assert!(matches!(
            read_unchecked(&mut server, &mut carry).await,
            Err(ReadError::Closed)
        ));
        assert_eq!(started.elapsed(), IDLE_TIMEOUT);

        let (mut client, mut server) = tokio::io::duplex(256);
        client
            .write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc")
            .await
            .unwrap();
        let mut carry = Vec::new();
        assert!(matches!(
            read_unchecked(&mut server, &mut carry).await,
            Err(ReadError::Refused(408))
        ));
    }

    #[tokio::test]
    async fn a_client_that_waits_for_100_continue_is_told_to_go_on() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let reading = tokio::spawn(async move {
            let mut carry = Vec::new();
            read_unchecked(&mut server, &mut carry)
                .await
                .map(|r| r.body)
        });
        client
            .write_all(
                b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n",
            )
            .await
            .unwrap();
        let mut interim = [0u8; 25];
        client.read_exact(&mut interim).await.unwrap();
        assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        client.write_all(b"{}").await.unwrap();
        assert_eq!(reading.await.unwrap().unwrap(), b"{}");
        // Any other expectation cannot be met.
        assert_eq!(
            parse_head(b"POST / HTTP/1.1\r\nHost: a\r\nExpect: a-miracle\r\n\r\n").unwrap_err(),
            417
        );
    }

    /// A writer that takes whatever it is given, as Windows does, and
    /// notes the most it was given at once.
    #[derive(Default)]
    struct Greedy {
        taken: usize,
        largest: usize,
    }

    impl AsyncWrite for Greedy {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.taken += buf.len();
            self.largest = self.largest.max(buf.len());
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_large_answer_is_offered_to_the_socket_in_pieces() {
        let mut out = Pieces::new(Greedy::default());
        let big = vec![0x5au8; 6_000_000];
        assert!(write_all(&mut out, &big).await);
        let inner = out.into_inner();
        assert_eq!(inner.taken, big.len());
        assert_eq!(inner.largest, MAX_WRITE_BYTES);
        // Vectored writes would go round the bound: not offered.
        assert!(!Pieces::new(Greedy::default()).is_write_vectored());
    }
}
