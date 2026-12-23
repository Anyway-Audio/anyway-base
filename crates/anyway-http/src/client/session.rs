// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! One connection kept for a caller that asks one host many times.

use std::future::poll_fn;
use std::pin::Pin;
use std::prelude::rust_2024::*;
use std::task::Poll;

use tokio::io::{AsyncRead, ReadBuf};
use tokio::time::Instant;

use super::{Answer, Client, Error, Failed, Progress, Request, Stream, Url, exchange, plain};

/// Requests to one scheme, host and port, one after another, on one
/// connection while the server keeps it: a walk of many pages makes one
/// TLS handshake, not one a page.
///
/// - A `GET` or `HEAD` goes on the connection kept. When that turns out to
///   have been closed before a byte of the answer, it is sent once more on
///   a new one.
/// - **Anything else always gets a new connection and is never sent a
///   second time**: nobody can say whether a request without an answer was
///   carried out.
/// - A connection on which anything came that was not asked for is not
///   used again.
#[derive(Debug)]
pub struct Session {
    client: Client,
    origin: Url,
    kept: Option<Stream>,
}

impl Session {
    /// For requests to where `origin` is (its path does not matter).
    pub fn new(client: Client, origin: Url) -> Session {
        Session {
            client,
            origin,
            kept: None,
        }
    }

    /// Whether a connection is kept.
    pub fn is_connected(&self) -> bool {
        self.kept.is_some()
    }

    /// Sends a request and reads its answer. One for another host is
    /// [`Error::BadRequest`]. A future that is dropped closes the
    /// connection.
    pub async fn send(&mut self, request: Request) -> Result<Answer, Error> {
        self.send_telling(request, |_| ()).await
    }

    /// [`send`](Self::send), saying how it goes on.
    pub async fn send_telling(
        &mut self,
        request: Request,
        mut tell: impl FnMut(Progress) + Send,
    ) -> Result<Answer, Error> {
        if !request.url.same_origin(&self.origin) {
            return Err(Error::BadRequest);
        }
        // After any other this connection is not used again.
        let keeps = request.is_safe();
        let text = plain(&request, if keeps { "" } else { "Connection: close\r\n" })?;
        let by = super::after(request.within);
        // Out of `self` while it is used: a call that is dropped half way
        // leaves none behind.
        let mut kept = self.kept.take();
        let usable = match &mut kept {
            Some(stream) => request.is_safe() && is_quiet(stream).await,
            None => false,
        };
        if !usable && let Some(stream) = kept.take() {
            stream.close(by).await;
        }
        if let Some(stream) = kept {
            tell(Progress::Connected);
            match self.on(stream, &request, &text, by, &mut tell).await {
                Err(Failed::Silent) => {}
                other => return other.map_err(Into::into),
            }
        }
        let stream = self.client.connect(&request.url, by).await?;
        tell(Progress::Connected);
        self.on(stream, &request, &text, by, &mut tell)
            .await
            .map_err(Into::into)
    }

    async fn on(
        &mut self,
        mut stream: Stream,
        request: &Request,
        text: &[u8],
        by: Instant,
        tell: &mut (impl FnMut(Progress) + Send),
    ) -> Result<Answer, Failed> {
        let mut carry = Vec::new();
        let got = exchange(&mut stream, &mut carry, request, text, by, tell).await;
        match &got {
            // Not after a body. A server may answer, and refuse, before it
            // has read that, and nothing on this side tells whether it
            // ever will: the system takes a small one, and Windows one of
            // any size, at once. What follows would wait behind it, or be
            // answered by what the server made of it.
            Ok(answer) if request.is_safe() && answer.head.keeps && carry.is_empty() => {
                self.kept = Some(stream);
            }
            _ => stream.close(by).await,
        }
        got
    }

    /// Closes the connection kept, if any.
    pub async fn close(mut self) {
        if let Some(stream) = self.kept.take() {
            stream.close(super::after(super::CONNECT_TIMEOUT)).await;
        }
    }
}

/// Whether nothing has come on a connection since its last answer: neither
/// its end, nor an answer to a question that was not asked yet.
///
/// What comes after this look cannot be told from an answer: nothing in
/// HTTP/1.1 says which question an answer is for.
async fn is_quiet(stream: &mut Stream) -> bool {
    if !stream.nothing_came() {
        return false;
    }
    // (And what is read already, under TLS.)
    poll_fn(|cx| {
        let mut byte = [0u8; 1];
        let read = Pin::new(&mut *stream).poll_read(cx, &mut ReadBuf::new(&mut byte));
        Poll::Ready(read.is_pending())
    })
    .await
}
