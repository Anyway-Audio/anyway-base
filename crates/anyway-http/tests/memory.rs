// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! What an API's server holds when everything is full at once, under TLS,
//! measured with a counting allocator: never more than [`Limits::memory`]
//! says, for a large and for a small set of limits.
//!
//! The server is full only for some seconds: an answer that nobody reads is
//! given up after 5. (The requests that wait here do so for their turn; one
//! that waits for room is refused after 2.) On a machine that has too little
//! time for this test they can pass before all is there, so it tries again
//! until it saw all of it. What was held is within the limit in every try,
//! full or not.
//!
//! Not on macOS, which has only one loopback address; no host may have the
//! whole of a budget, so one address cannot fill it.
#![cfg(any(target_os = "linux", target_os = "windows"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyway_http::api::{ApiOptions, Counters, Limits, Server, Service};
use anyway_http::guard::Request;
use anyway_http::head::Response;
use anyway_http::seats::SeatLimits;
use anyway_http::tls::{Identity, Tls};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::client::TlsStream;

struct Counting;

thread_local! {
    /// Whether what this thread takes is the server's.
    static SERVER: Cell<bool> = const { Cell::new(false) };
}
static LIVE: AtomicIsize = AtomicIsize::new(0);
static MOST: AtomicIsize = AtomicIsize::new(0);

fn note(by: isize) {
    if SERVER.try_with(Cell::get).unwrap_or(false) {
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

/// `/send`: an answer of the longest there may be. `/make`: the same, once
/// it may end. `/wait`: a short one.
struct Longest {
    bytes: usize,
    changed: usize,
    making: AtomicUsize,
    end: AtomicBool,
}

impl Service for Longest {
    fn longest_answer(&self, request: &Request) -> Option<usize> {
        // There is room for these: they wait for their turn, however long.
        request.target().starts_with("/wait").then_some(0)
    }

    fn answer(&self, request: &Request, _: SocketAddr) -> Response {
        let mut r = Response::new(200);
        if request.target().starts_with("/wait") {
            return r;
        }
        // Its head is some 100 bytes.
        r.body = vec![b'x'; self.bytes - 200];
        if request.method() == "POST" {
            r.body = vec![b'x'; self.changed - 200];
        }
        if request.target().starts_with("/make") {
            self.making.fetch_add(1, Ordering::SeqCst);
            // Not for ever, or a test that fails would not end.
            let from = std::time::Instant::now();
            while !self.end.load(Ordering::SeqCst) && from.elapsed().as_secs() < 60 {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        r
    }
}

const NAME: &str = "node-1.studio.example";

/// An identity, and a client that trusts it.
fn identity() -> (Identity, rustls::ClientConfig) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let params = rcgen::CertificateParams::new(vec![NAME.to_string()]).unwrap();
    let certificate = params.self_signed(&key).unwrap().der().clone();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    #[allow(deprecated)] // As the crate itself: see src/tls.rs.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let identity = Identity::from_der(vec![certificate.to_vec()], key.serialize_der()).unwrap();
    (identity, client)
}

/// A connection of address number `n`, with small buffers.
async fn tcp(at: SocketAddr, n: usize) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let from = SocketAddr::from(([127, 0, 0, 2 + (n % 32) as u8], 0));
    socket.bind(from).unwrap();
    socket.connect(at).await.unwrap()
}

/// A client's first message of which the end is missing: a ClientHello said
/// to be of 65,000 bytes. (One that sends more than 8 KiB is closed.)
fn half_a_hello(bytes: usize) -> Vec<u8> {
    let mut message = vec![1, 0, 0xfd, 0xe8];
    message.resize(bytes, 0);
    let record = |part: &[u8]| {
        let length = (part.len() as u16).to_be_bytes();
        [&[22, 3, 1][..], &length, part].concat()
    };
    message.chunks(16_000).flat_map(record).collect()
}

struct Measured {
    most: usize,
    limit: usize,
    /// Why it was not all full at once, if it was not.
    not_full: Option<String>,
    /// What was refused for want of room or of a seat. All that is asked for
    /// here fits, so that is a fault however slow the machine is.
    refused: u64,
}

/// Waits until so much more is held, and then until no more comes. No longer
/// than the server's shortest patience: whether it lost any is asked last.
async fn held(more: usize, than: isize) -> Result<(), String> {
    let from = std::time::Instant::now();
    let mut last = (0, from);
    loop {
        let now = LIVE.load(Ordering::SeqCst) - than;
        if now != last.0 {
            last = (now, std::time::Instant::now());
        }
        let enough = now > more as isize;
        if enough && last.1.elapsed() >= Duration::from_millis(50) {
            return Ok(());
        }
        if from.elapsed() >= Duration::from_secs(5) {
            // More than enough, and still coming, is not too little.
            return match enough {
                true => Ok(()),
                false => Err(format!("only {now} of {more} bytes were held in time")),
            };
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Fills a server with these limits, all at once if there is time.
fn fill(limits: Limits) -> Measured {
    let (identity, client) = identity();
    let service = Arc::new(Longest {
        bytes: limits.answer,
        changed: limits.answer_to_change,
        making: AtomicUsize::new(0),
        end: AtomicBool::new(false),
    });
    let server = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .on_thread_start(|| SERVER.set(true))
        .build()
        .unwrap();
    let asked = service.clone();
    let (tell, told) = std::sync::mpsc::channel::<(SocketAddr, Counters, usize)>();
    server.spawn(async move {
        // Small buffers, so that the system does not take whole answers.
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_send_buffer_size(4096).unwrap();
        socket.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let listener: TcpListener = socket.listen(1024).unwrap();
        let tls = Tls::new(vec![identity]).unwrap().with_limit(10_000, 10_000);
        let server = Server::new(ApiOptions::default(), asked)
            .limits(limits)
            .slow_handlers(Duration::from_secs(60), |_| ())
            .tls(tls);
        let at = listener.local_addr().unwrap();
        tell.send((at, server.counters(), server.memory())).unwrap();
        server.serve(listener).await;
    });
    let (at, counters, limit) = told.recv().unwrap();
    // The seats, without those that only loopback gets.
    let seats = limits.seats.unwrap().total;
    let making = limits.handlers;
    // Answers to changes that nobody reads, in what the calls that run leave.
    let changed = (limits.answers - making * limits.answer) / limits.answer_to_change;
    let bodies = limits.bodies / limits.body;
    assert!(changed + making + bodies < seats);
    // What is left has room for the short answer of one that waits.
    let left = limits.answers - making * limits.answer - changed * limits.answer_to_change;
    assert!(left > 4096);

    let clients = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let full = clients.block_on(async {
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let all = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = tokio::task::JoinSet::new();
        for n in 0..seats {
            let (connector, all) = (connector.clone(), all.clone());
            tasks.spawn(async move {
                let name = ServerName::try_from(NAME).unwrap();
                let c = connector.connect(name, tcp(at, n).await).await.unwrap();
                all.lock().unwrap().push((n, c));
            });
            if tasks.len() > 12 {
                tasks.join_next().await.unwrap().unwrap();
            }
        }
        while let Some(done) = tasks.join_next().await {
            done.unwrap();
        }
        let mut all = std::mem::take(&mut *all.lock().unwrap());
        all.sort_by_key(|(n, _)| *n);
        let mut all: Vec<TlsStream<TcpStream>> = all.into_iter().map(|(_, c)| c).collect();

        let get =
            |path: &str| format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").into_bytes();
        let gone = |e: std::io::Error| format!("a connection was closed: {e}");
        async fn say(all: &mut [TlsStream<TcpStream>], what: &[u8]) -> std::io::Result<()> {
            for c in all {
                c.write_all(what).await?;
                c.flush().await?;
            }
            Ok(())
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let seated = LIVE.load(Ordering::SeqCst) / seats as isize;
        println!("  a seat: {seated} bytes each");
        let live = || LIVE.load(Ordering::SeqCst);
        let mut before = live();
        let mut step = |what: &str, n: usize| {
            let now = live();
            let each = (now - before) / n as isize;
            println!("  {what}: {each} bytes each");
            before = now;
            now
        };
        let mut at_first = live();
        // The most a seat can take: a request that waits for its turn, with
        // as much behind it as fills its TLS record, and a next record of
        // which the last byte is missing. Sealed before the time runs.
        let head = format!(
            "POST /wait?{} HTTP/1.1\r\nHost: localhost\r\n\
             Content-Type: application/json\r\nContent-Length: 0\r\n\r\n",
            "x".repeat(8000)
        );
        let mut first = head.into_bytes();
        first.resize(16_384, b'x');
        let (rest, waits) = all.split_at_mut(changed + making + bodies);
        let mut ready = Vec::new();
        for c in waits {
            let (tcp, tls) = c.get_mut();
            for record in [&first[..], &[b'x'; 16_384]] {
                std::io::Write::write_all(&mut tls.writer(), record).unwrap();
            }
            let mut sealed = Vec::new();
            while tls.wants_write() {
                tls.write_tls(&mut sealed).unwrap();
            }
            ready.push((tcp, sealed));
        }
        // Answers that nobody reads.
        let post = "POST /send HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
                    Content-Length: 2\r\n\r\n{}";
        // As many at once as there are calls.
        for (i, some) in rest[..changed].chunks_mut(making).enumerate() {
            let n = (i * making + some.len()) * limits.answer_to_change;
            say(some, post.as_bytes()).await.map_err(gone)?;
            held(n, at_first).await?;
        }
        at_first = step("an answer to a change", changed);
        let rest = &mut rest[changed..];
        say(&mut rest[..making], &get("/make"))
            .await
            .map_err(gone)?;
        held(making * limits.answer, at_first).await?;
        at_first = step("an answer being made", making);
        let rest = &mut rest[making..];
        let last = ready.len();
        for (tcp, sealed) in ready {
            let most = sealed.len() - 1;
            tcp.write_all(&sealed[..most]).await.map_err(gone)?;
        }
        held(last * 2 * 16_384, at_first).await?;
        at_first = step("a request that waits", last);
        // Those that wait for their handshake to end.
        let mut waiting = Vec::new();
        for n in 0..limits.waiting_loopback {
            let mut c = tcp(at, n).await;
            c.write_all(&half_a_hello(8_000)).await.map_err(gone)?;
            waiting.push(c);
        }
        let half = limits.waiting_loopback * 8_000;
        held(half, at_first).await?;
        at_first = step("a handshake", limits.waiting_loopback);
        let body = format!(
            "POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            limits.body,
            "x".repeat(limits.body - 1)
        );
        say(rest, body.as_bytes()).await.map_err(gone)?;
        held(bodies * limits.body, at_first).await?;
        step("a body", bodies);
        let counts = counters.read();
        let made = service.making.load(Ordering::SeqCst);
        // Read one, so that the clients are not said to be unused.
        let _ = tokio::time::timeout(Duration::from_millis(10), all[0].read(&mut [0])).await;
        drop(waiting);
        if counts.refused() > 0 || counts.cut > 0 || made != making {
            return Err(format!("{made} answers were being made, {counts:?}"));
        }
        Ok(())
    });
    service.end.store(true, Ordering::SeqCst);
    let most = MOST.load(Ordering::SeqCst) as usize;
    server.shutdown_timeout(Duration::from_secs(5));
    let counts = counters.read();
    LIVE.store(0, Ordering::SeqCst);
    MOST.store(0, Ordering::SeqCst);
    Measured {
        most,
        limit,
        not_full: full.err().map(|why| format!("{why}; {counts:?}")),
        refused: counts.answers + counts.seats,
    }
}

#[cfg(target_os = "linux")]
const AGAIN: &str = "ANYWAY_HTTP_MEMORY_TEST_AGAIN";

/// One test, as both count in one place.
#[test]
fn all_that_is_full_at_once_is_within_the_limits() {
    // Both ends of some 830 connections are open files of this process: more
    // than the 1,024 a Linux shell commonly allows.
    #[cfg(target_os = "linux")]
    if std::env::var_os(AGAIN).is_none() {
        let again = std::process::Command::new("sh")
            .args(["-c", "ulimit -n 4096 && exec \"$0\" --nocapture"])
            .arg(std::env::current_exe().unwrap())
            .env(AGAIN, "1")
            .status();
        assert!(again.unwrap().success());
        return;
    }
    let mut ordinary = Limits::default();
    let mut small = Limits::default();
    ordinary.seats = Some(SeatLimits::default());
    small.seats = Some(SeatLimits {
        total: 16,
        per_address: 16,
        ..SeatLimits::default()
    });
    small.handlers = 4;
    // As much as a registry answers: shorter ones the system takes whole, and
    // they are held no more. The sum is the same.
    ordinary.answer_to_change = 256 * 1024 + 1024;
    small.answer_to_change = 200_000;
    (small.body, small.bodies) = (65_536, 5 * 65_536);
    (small.answer, small.answers) = (256_000, 2_100_000);
    (small.waiting, small.waiting_loopback) = (16, 4);
    for (name, mut limits) in [("ordinary", ordinary), ("small", small)] {
        // All clients here are on loopback, so all places are loopback's.
        limits.waiting_loopback += std::mem::take(&mut limits.waiting);
        limits.waiting_per_address = limits.waiting_loopback;
        let mut tries = 0;
        let (most, limit) = loop {
            let m = fill(limits);
            tries += 1;
            println!("{name}, try {tries}: {} of {} bytes", m.most, m.limit);
            assert!(m.most <= m.limit, "{name}: {} of {}", m.most, m.limit);
            let why = m.not_full;
            assert_eq!(m.refused, 0, "{name}: refused, though it fits: {why:?}");
            let Some(why) = why else {
                break (m.most, m.limit);
            };
            println!("  not full: {why}");
            assert!(tries < 10, "{name}: never full at once: {why}");
        };
        // It was filled. (Of the few seats of the small one most have a body
        // or an answer, and are not at their worst besides.)
        assert!(most > limit / 10 * 7, "{name}: {most} of {limit}");
    }
}
