// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The end of a connection, so that what was written last arrives.
//!
//! A socket closed with bytes of its peer unread resets the connection,
//! and a reset can take away what the peer had not read yet: on Windows it
//! does. So an answer, or the reason a WebSocket is closed with, is
//! followed by the end of the sending side, and then what the peer still
//! sends is read and dropped until it closes too.
//!
//! [`Goodbye`] is one connection's, polled; [`Goodbyes`] is a server's,
//! which bounds how many wait at once.

use std::collections::VecDeque;
use std::pin::Pin;
use std::prelude::rust_2024::*;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::time::Sleep;

/// How long a peer is waited for, and how much of what it still sends is
/// read, unless told.
const WITHIN: Duration = Duration::from_secs(1);
const BYTES: usize = 1024 * 1024;
/// Reads in one poll, so that a peer that sends fast leaves the thread to
/// others.
const READS_AT_ONCE: usize = 16;

/// The end of one connection: its sending side is ended, then what still
/// comes is read and dropped until the peer closes, a time is over or so
/// many bytes came. Then the stream is to be dropped. It holds nothing of
/// what it reads.
///
/// Write and flush what is to arrive first. The default waits 1 s and reads
/// 1 MiB.
#[derive(Debug)]
pub struct Goodbye {
    within: Duration,
    /// Runs from the first poll.
    until: Option<Pin<Box<Sleep>>>,
    ended: bool,
    left: usize,
}

impl Default for Goodbye {
    fn default() -> Goodbye {
        Goodbye::new(WITHIN, BYTES)
    }
}

impl Goodbye {
    /// Waits for the peer for at most `within`, ending the sending side
    /// included, and reads at most `bytes`.
    pub fn new(within: Duration, bytes: usize) -> Goodbye {
        Goodbye {
            within,
            until: None,
            ended: false,
            left: bytes,
        }
    }

    /// Ready when the stream is to be dropped. Needs tokio's timer.
    pub fn poll<S>(&mut self, stream: &mut S, cx: &mut Context<'_>) -> Poll<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let within = self.within;
        let until = (self.until).get_or_insert_with(|| Box::pin(tokio::time::sleep(within)));
        if until.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        if !self.ended {
            if ready!(Pin::new(&mut *stream).poll_shutdown(cx)).is_err() {
                return Poll::Ready(());
            }
            self.ended = true;
        }
        let mut sink = [0; 1024];
        for _ in 0..READS_AT_ONCE {
            if self.left == 0 {
                return Poll::Ready(());
            }
            let mut read = ReadBuf::new(&mut sink);
            let came = ready!(Pin::new(&mut *stream).poll_read(cx, &mut read));
            let n = read.filled().len();
            if came.is_err() || n == 0 {
                return Poll::Ready(());
            }
            self.left = self.left.saturating_sub(n);
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Whether the sending side is ended and nothing came since.
    pub(crate) fn is_quiet(&self, bytes: usize) -> bool {
        self.ended && self.left == bytes
    }
}

/// The ends of a server's connections, of which only so many wait at once.
///
/// A connection that says goodbye needs no place among those that are
/// served: give its place back first. So peers that never close keep nobody
/// out, however many they are. They wait here, and when one more comes than
/// may wait, the one that has waited longest is dropped: it had the most
/// time to read. That one, and only if it still sends, can lose its last
/// words, as it would with no wait at all.
///
/// Clones are of the same server.
#[derive(Clone, Debug)]
pub struct Goodbyes {
    most: usize,
    waiting: Arc<Mutex<VecDeque<Arc<Notify>>>>,
}

impl Goodbyes {
    /// At most `most` connections wait at once; with 0 none does.
    pub fn new(most: usize) -> Goodbyes {
        Goodbyes {
            most,
            waiting: Arc::default(),
        }
    }

    /// Ends `stream` as `goodbye` says, or sooner when its place is needed.
    pub async fn say<S>(&self, mut stream: S, mut goodbye: Goodbye)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let place = self.place();
        let mut wanted = std::pin::pin!(place.leave.notified());
        std::future::poll_fn(|cx| match goodbye.poll(&mut stream, cx) {
            Poll::Pending => wanted.as_mut().poll(cx),
            ready => ready,
        })
        .await;
    }

    /// How many wait now.
    pub fn waiting(&self) -> usize {
        self.list().len()
    }

    fn place(&self) -> Place<'_> {
        let leave = Arc::new(Notify::new());
        let mut list = self.list();
        list.push_back(leave.clone());
        while list.len() > self.most {
            if let Some(oldest) = list.pop_front() {
                oldest.notify_one();
            }
        }
        drop(list);
        Place { of: self, leave }
    }

    fn list(&self) -> MutexGuard<'_, VecDeque<Arc<Notify>>> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// One that waits; gone from the list when it is dropped.
struct Place<'a> {
    of: &'a Goodbyes,
    leave: Arc<Notify>,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        (self.of.list()).retain(|waits| !Arc::ptr_eq(waits, &self.leave));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::Instant;

    async fn say(stream: DuplexStream, goodbye: Goodbye) -> Duration {
        let since = Instant::now();
        Goodbyes::new(8).say(stream, goodbye).await;
        since.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn it_ends_with_the_peer_or_with_a_bound() {
        // The peer reads the end, and closes.
        let (mut peer, stream) = duplex(64);
        let ends = tokio::spawn(say(stream, Goodbye::default()));
        assert_eq!(peer.read(&mut [0; 8]).await.unwrap(), 0);
        drop(peer);
        assert_eq!(ends.await.unwrap(), Duration::ZERO);
        // It neither closes nor sends.
        let (_peer, stream) = duplex(64);
        assert_eq!(say(stream, Goodbye::default()).await, WITHIN);
        let (_peer, stream) = duplex(64);
        let short = Goodbye::new(Duration::from_millis(50), BYTES);
        assert_eq!(say(stream, short).await, Duration::from_millis(50));
        // It sends without end: so many bytes, and what the pipe holds.
        let (mut peer, stream) = duplex(64);
        let ends = tokio::spawn(say(stream, Goodbye::new(WITHIN, 10_000)));
        let mut sent = 0;
        while peer.write_all(&[0; 50]).await.is_ok() {
            sent += 50;
        }
        assert_eq!(ends.await.unwrap(), Duration::ZERO);
        assert!((10_000..11_000).contains(&sent), "{sent}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_thousand_that_never_close_hold_eight_places_and_the_oldest_goes() {
        let goodbyes = Goodbyes::new(8);
        let mut peers = Vec::new();
        let mut ends = Vec::new();
        for _ in 0..1_000 {
            let (peer, stream) = duplex(64);
            peers.push(peer);
            let says = goodbyes.clone();
            ends.push(tokio::spawn(async move {
                says.say(stream, Goodbye::default()).await;
            }));
            tokio::task::yield_now().await;
            assert!(goodbyes.waiting() <= 8);
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        let over = |ends: &[tokio::task::JoinHandle<()>]| {
            ends.iter().map(|e| e.is_finished()).collect::<Vec<_>>()
        };
        assert!(over(&ends[..992]).iter().all(|&e| e));
        assert!(over(&ends[992..]).iter().all(|&e| !e));
        // Whoever stopped waiting, and those that waited it out, are gone.
        ends[999].abort();
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(goodbyes.waiting(), 7);
        tokio::time::sleep(WITHIN).await;
        assert_eq!(goodbyes.waiting(), 0);
        // With no place at all, the end is said and nobody waited for.
        let (mut peer, stream) = duplex(64);
        let none = Goodbyes::new(0);
        none.say(stream, Goodbye::default()).await;
        assert_eq!(peer.read(&mut [0; 8]).await.unwrap(), 0);
    }

    /// Over sockets, with a peer that goes on sending before it reads: a
    /// reset would have its writes fail, and take the last words on Windows.
    #[tokio::test]
    async fn the_last_words_reach_one_that_still_sends() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        peer.write_all(&[0; 50_000]).await.unwrap();
        let ends = tokio::spawn(async move {
            stream.write_all(b"why").await.unwrap();
            Goodbyes::new(8).say(stream, Goodbye::default()).await;
        });
        for _ in 0..10 {
            peer.write_all(&[0; 50_000]).await.expect("no reset");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut words = Vec::new();
        peer.read_to_end(&mut words).await.expect("no reset");
        assert_eq!(words, b"why");
        drop(peer);
        ends.await.unwrap();
    }
}
