// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A client's call to servers that mean it harm (a review's attacks): each
//! ends within the call's time, and holds no more than the call's limit and
//! a little, measured with a counting allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::{Duration, Instant};

use anyway_http::client::{Client, Request, Scheme, Url};
use anyway_http::peers::PeerFilter;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct Counting;

thread_local! {
    /// Whether what this thread takes is the client's.
    static CLIENT: Cell<bool> = const { Cell::new(false) };
}
static LIVE: AtomicIsize = AtomicIsize::new(0);
static MOST: AtomicIsize = AtomicIsize::new(0);

fn note(by: isize) {
    if CLIENT.try_with(Cell::get).unwrap_or(false) {
        let live = LIVE.fetch_add(by, Ordering::SeqCst) + by;
        MOST.fetch_max(live, Ordering::SeqCst);
    }
}

// SAFETY: forwards to the system allocator; only counts.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size() as isize);
        // SAFETY: as the caller promised.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        note(-(layout.size() as isize));
        // SAFETY: as the caller promised.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const WITHIN: Duration = Duration::from_millis(1_500);
const LIMIT: usize = 256 << 10;

/// One call on a thread of its own, whose memory is counted: whether it was
/// answered, how long it took, and the most it held.
fn call(at: SocketAddr, body: usize, limit: usize) -> (bool, Duration, isize) {
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let filter = PeerFilter::default();
        let client = Client::new(move |to| filter.admits(to.ip())).with_loopback();
        let method = if body > 0 { "POST" } else { "GET" };
        let url = Url::at(Scheme::Http, at, "/").unwrap();
        let mut request = Request::new(method, url).limit(limit).within(WITHIN);
        if body > 0 {
            request = request.body("text/plain", vec![b'x'; body]);
        }
        CLIENT.set(true);
        LIVE.store(0, Ordering::SeqCst);
        MOST.store(0, Ordering::SeqCst);
        let from = Instant::now();
        let got = runtime.block_on(client.send(request));
        let took = from.elapsed();
        CLIENT.set(false);
        (got.is_ok(), took, MOST.load(Ordering::SeqCst))
    })
    .join()
    .expect("the client panicked")
}

/// A server that sends `first`, then `again` for ever, `gap` between.
async fn hostile(first: String, again: String, gap: Duration, reads: bool) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let (first, again) = (first.clone(), again.clone());
            tokio::spawn(async move {
                if reads {
                    let _ = s.read(&mut [0; 4096]).await;
                }
                if s.write_all(first.as_bytes()).await.is_err() {
                    return;
                }
                if again.is_empty() {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
                while s.write_all(again.as_bytes()).await.is_ok() {
                    tokio::time::sleep(gap).await;
                }
            });
        }
    });
    at
}

#[test]
fn whatever_a_server_sends_a_call_ends_in_time_and_holds_little() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let ok = "HTTP/1.1 200 OK\r\n";
    let chunked = format!("{ok}Transfer-Encoding: chunked\r\n\r\n");
    let (at_once, slowly) = (Duration::ZERO, Duration::from_millis(400));
    let refused = "HTTP/1.1 413 x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let cases = [
        ("a head byte by byte", ok.into(), "X".into(), slowly),
        ("headers for ever", ok.into(), "X: y\r\n".into(), at_once),
        (
            "one header for ever",
            format!("{ok}X: "),
            "yyyyyyyy".into(),
            at_once,
        ),
        (
            "interim answers for ever",
            String::new(),
            "HTTP/1.1 100 C\r\n\r\n".into(),
            at_once,
        ),
        (
            "a chunk of 2^64 - 1",
            format!("{chunked}ffffffffffffffff\r\n"),
            "x".into(),
            at_once,
        ),
        (
            "chunks of a byte",
            chunked.clone(),
            "1\r\nx\r\n".repeat(500),
            at_once,
        ),
        (
            "chunks with long extensions",
            chunked.clone(),
            format!("1;{}\r\nx\r\n", "e".repeat(1_000)),
            at_once,
        ),
        (
            "a chunk's line for ever",
            format!("{chunked}1;"),
            "e".into(),
            at_once,
        ),
        (
            "a body for ever",
            format!("{ok}\r\n"),
            "x".repeat(4_096),
            at_once,
        ),
        (
            "a length that never comes",
            format!("{ok}Content-Length: {LIMIT}\r\n\r\n"),
            String::new(),
            at_once,
        ),
    ];
    for (what, first, again, gap) in cases {
        let at = runtime.block_on(hostile(first, again, gap, true));
        let (answered, took, most) = call(at, 0, LIMIT);
        assert!(!answered, "{what}: taken for an answer");
        assert!(took < WITHIN + Duration::from_secs(1), "{what}: {took:?}");
        // A vector doubles as it grows, and both are there for a moment.
        let bound = 3 * LIMIT + (128 << 10);
        assert!(most < bound as isize, "{what}: {most} bytes held");
    }
    // No limit, and a byte now and then: the time ends it all the same.
    let first = format!("{ok}\r\n");
    let at = runtime.block_on(hostile(first, "x".into(), slowly, true));
    let (answered, took, most) = call(at, 0, usize::MAX);
    assert!(!answered && took < WITHIN + Duration::from_secs(1));
    assert!(most < 128 << 10, "{most}");
    // Refused before the request was read: said, not waited for.
    let at = runtime.block_on(hostile(refused.into(), String::new(), at_once, false));
    let (_, took, _) = call(at, 8_000_000, LIMIT);
    assert!(took < WITHIN + Duration::from_secs(1), "{took:?}");
}
