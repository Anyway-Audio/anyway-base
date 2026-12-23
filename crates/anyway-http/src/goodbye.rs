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
use std::sync::atomic::{AtomicBool, Ordering};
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
    /// Something came since the sending side was ended.
    heard: bool,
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
            heard: false,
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
            self.heard = true;
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Whether the sending side is ended and nothing came since.
    pub(crate) fn is_quiet(&self) -> bool {
        self.ended && !self.heard
    }
}

/// The ends of a server's connections, of which only so many wait at once.
///
/// A connection that says goodbye needs no place among those that are
/// served: give its place back first. So peers that never close keep nobody
/// out, however many they are. They wait here, and when one more comes than
/// may wait, one of the others is dropped: the one that has waited longest
/// of those that have sent nothing since their end was said, which loses
/// nothing if it sends nothing afterwards either; only when all of them have
/// sent something, the one that has waited longest of all. The one dropped
/// can lose its last words if it still sends, as it would with no wait at
/// all. So a flood of connections that never close and send nothing cuts
/// short only who is slower to send than the flood is to come round. One
/// whose connections send as well can cut anybody short, if it is fast.
///
/// Clones are of the same server.
#[derive(Clone, Debug)]
pub struct Goodbyes {
    most: usize,
    waiting: Arc<Mutex<VecDeque<Arc<Waits>>>>,
}

/// One that waits.
#[derive(Debug, Default)]
struct Waits {
    leave: Notify,
    /// Its peer has sent something.
    heard: AtomicBool,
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
        // What was unread is read first, so that it is known who sends.
        let first = std::future::poll_fn(|cx| Poll::Ready(goodbye.poll(&mut stream, cx)));
        if first.await.is_ready() {
            return;
        }
        let place = self.place(goodbye.heard);
        let mut wanted = std::pin::pin!(place.waits.leave.notified());
        std::future::poll_fn(|cx| {
            let ends = goodbye.poll(&mut stream, cx);
            (place.waits.heard).store(goodbye.heard, Ordering::Relaxed);
            match ends {
                Poll::Pending => wanted.as_mut().poll(cx),
                Poll::Ready(()) => Poll::Ready(()),
            }
        })
        .await;
    }

    /// How many wait now.
    pub fn waiting(&self) -> usize {
        self.list().len()
    }

    fn place(&self, heard: bool) -> Place<'_> {
        let waits = Arc::new(Waits {
            leave: Notify::new(),
            heard: heard.into(),
        });
        let mut list = self.list();
        list.push_back(waits.clone());
        while list.len() > self.most {
            let quiet = |w: &Arc<Waits>| !w.heard.load(Ordering::Relaxed);
            // Never the one that has just come, unless it is alone: what its
            // peer sends may be on its way.
            let others = list.len() - 1;
            let goes = list.iter().take(others).position(quiet).unwrap_or(0);
            if let Some(waits) = list.remove(goes) {
                waits.leave.notify_one();
            }
        }
        drop(list);
        Place { of: self, waits }
    }

    fn list(&self) -> MutexGuard<'_, VecDeque<Arc<Waits>>> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// A place in the list, given back when it is dropped.
struct Place<'a> {
    of: &'a Goodbyes,
    waits: Arc<Waits>,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        (self.of.list()).retain(|waits| !Arc::ptr_eq(waits, &self.waits));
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

    /// Forty peers one after another, each sending for 200 ms after its end
    /// was said, what it sends first `way` later, and meanwhile `flood`
    /// connections a second that never close: how many of the forty could
    /// send to their end.
    async fn ended_well(flood: u64, floods_send: bool, way: u64) -> usize {
        let goodbyes = Goodbyes::new(8);
        let says = goodbyes.clone();
        let flooding = tokio::spawn(async move {
            let mut peers = VecDeque::new();
            loop {
                tokio::time::sleep(Duration::from_micros(1_000_000 / flood)).await;
                let (mut peer, stream) = duplex(64);
                if floods_send {
                    peer.write_all(b"x").await.unwrap();
                }
                peers.push_back(peer);
                let says = says.clone();
                tokio::spawn(async move { says.say(stream, Goodbye::default()).await });
            }
        });
        let mut well = 0;
        for _ in 0..40 {
            let (mut peer, stream) = duplex(64);
            let says = goodbyes.clone();
            tokio::spawn(async move { says.say(stream, Goodbye::default()).await });
            tokio::time::sleep(Duration::from_millis(way)).await;
            let mut sent = 0;
            while sent < 20 && peer.write_all(b"more").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
                sent += 1;
            }
            well += usize::from(sent == 20);
        }
        flooding.abort();
        well
    }

    #[tokio::test(start_paused = true)]
    async fn a_flood_that_never_closes_cuts_nobody_short_that_still_sends() {
        for flood in [20, 50, 1_000] {
            for way in [0, 2] {
                let well = ended_well(flood, false, way).await;
                assert_eq!(well, 40, "{flood} a second, {way} ms");
            }
        }
        // A slow one that sends as well: the last to come is not taken for
        // one that says nothing.
        for (flood, way) in [(10, 2), (10, 20), (20, 2)] {
            let well = ended_well(flood, true, way).await;
            assert!(well >= 30, "{flood} a second, {way} ms: {well}");
        }
        // A fast one does cut them short: only a limit for each address would
        // hold it, and the listener has the addresses.
        assert_eq!(ended_well(1_000, true, 0).await, 0);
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
