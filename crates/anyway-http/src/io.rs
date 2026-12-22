// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Requests read from a stream and answers written to it, with tokio,
//! each under a deadline (feature `tokio`).

use std::prelude::rust_2024::*;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::head::{MAX_HEAD_BYTES, Request, parse_head};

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

/// Reads one request. `carry` holds bytes already read past the last
/// request, and is left holding any read past this one.
///
/// A connection may wait [`IDLE_TIMEOUT`] for the first byte of a request.
/// From that byte the whole head must arrive within [`READ_TIMEOUT`],
/// however the bytes are spread (a client that sends one byte at a time
/// gains nothing), and then the whole body within [`READ_TIMEOUT`] again.
/// A client that sent `Expect: 100-continue` is told to go on before the
/// body is read.
pub async fn read_request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    carry: &mut Vec<u8>,
) -> Result<Request, ReadError> {
    let mut head_by: Option<tokio::time::Instant> =
        (!carry.is_empty()).then(|| tokio::time::Instant::now() + READ_TIMEOUT);
    let end = loop {
        if let Some(i) = carry.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if carry.len() >= MAX_HEAD_BYTES {
            return Err(ReadError::Refused(431));
        }
        let mut buf = [0u8; 2048];
        let room = (MAX_HEAD_BYTES - carry.len()).min(buf.len());
        let read = stream.read(&mut buf[..room]);
        let got = match head_by {
            // Nothing yet: an idle connection.
            None => match timeout(IDLE_TIMEOUT, read).await {
                Ok(r) => r,
                Err(_) => return Err(ReadError::Closed),
            },
            // A head begun finishes by its one deadline.
            Some(by) => match tokio::time::timeout_at(by, read).await {
                Ok(r) => r,
                Err(_) => return Err(ReadError::Refused(408)),
            },
        };
        match got {
            Ok(0) | Err(_) => return Err(ReadError::Closed),
            Ok(n) => {
                carry.extend_from_slice(&buf[..n]);
                head_by.get_or_insert_with(|| tokio::time::Instant::now() + READ_TIMEOUT);
            }
        }
    };
    let (mut request, length) = parse_head(&carry[..end]).map_err(ReadError::Refused)?;
    carry.drain(..end);
    if request.expect_continue
        && carry.len() < length
        && !write_all(stream, b"HTTP/1.1 100 Continue\r\n\r\n").await
    {
        return Err(ReadError::Closed);
    }
    let read = async {
        while carry.len() < length {
            let mut buf = [0u8; 8192];
            let want = (length - carry.len()).min(buf.len());
            match stream.read(&mut buf[..want]).await {
                Ok(0) | Err(_) => return Err(ReadError::Closed),
                Ok(n) => carry.extend_from_slice(&buf[..n]),
            }
        }
        Ok(())
    };
    match timeout(READ_TIMEOUT, read).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(ReadError::Refused(408)),
    }
    request.body = carry.drain(..length).collect();
    Ok(request)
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
    use crate::head::MAX_HEAD_BYTES;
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
        let r = read_request(&mut stream, &mut carry).await.unwrap();
        assert_eq!((r.target.as_str(), r.body.as_slice()), ("/a", &b"abc"[..]));
        let r = read_request(&mut stream, &mut carry).await.unwrap();
        assert_eq!((r.target.as_str(), r.body.len()), ("/b", 0));
        assert_eq!(
            read_request(&mut stream, &mut carry).await,
            Err(ReadError::Closed)
        );
        // A body that ends early.
        let mut stream = sent(b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\nabc").await;
        assert_eq!(
            read_request(&mut stream, &mut Vec::new()).await,
            Err(ReadError::Closed)
        );
        // A head with no end.
        let long = vec![b'a'; MAX_HEAD_BYTES + 10];
        let mut stream = sent(&long).await;
        assert_eq!(
            read_request(&mut stream, &mut Vec::new()).await,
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
        let r = read_request(&mut server, &mut carry).await;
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
            read_request(&mut server, &mut carry).await,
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
            read_request(&mut server, &mut carry).await,
            Err(ReadError::Refused(408))
        ));
    }

    #[tokio::test]
    async fn a_client_that_waits_for_100_continue_is_told_to_go_on() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let reading = tokio::spawn(async move {
            let mut carry = Vec::new();
            read_request(&mut server, &mut carry).await.map(|r| r.body)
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
}
