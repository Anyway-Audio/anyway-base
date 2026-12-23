// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! What an API's server holds when everything is full at once, under TLS,
//! measured with a counting allocator: never more than [`Limits::memory`]
//! says, for a large and for a small set of limits.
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
/// it may end.
struct Longest {
    bytes: usize,
    changed: usize,
    making: AtomicUsize,
    end: AtomicBool,
}

impl Service for Longest {
    fn answer(&self, request: &Request, _: SocketAddr) -> Response {
        let mut r = Response::new(200);
        // Its head is some 100 bytes.
        r.body = vec![b'x'; self.bytes - 200];
        if request.method() == "POST" {
            r.body = vec![b'x'; self.changed - 200];
        }
        if request.target().starts_with("/make") {
            self.making.fetch_add(1, Ordering::SeqCst);
            // Not for ever, or a test that fails would not end.
            let from = std::time::Instant::now();
            while !self.end.load(Ordering::SeqCst) && from.elapsed().as_secs() < 20 {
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
}

/// Fills a server with these limits, all at once.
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
            .tls(tls);
        let at = listener.local_addr().unwrap();
        tell.send((at, server.counters(), server.memory())).unwrap();
        server.serve(listener).await;
    });
    let (at, counters, limit) = told.recv().unwrap();
    // The seats, without those that only loopback gets.
    let seats = limits.seats.unwrap().total;
    // Of all answers a quarter is for changes, or one for each handler, or
    // one of the longest.
    let changes = limits.handlers * limits.answer_to_change;
    let changes = changes.max(limits.answers / 4).max(limits.answer);
    let sending = (limits.answers - changes) / limits.answer;
    // Of these the longest that a change may have.
    let changed = changes / limits.answer_to_change;
    let making = limits.handlers;
    let bodies = limits.bodies / limits.body;
    assert!(sending + changed + making + bodies < seats);

    let clients = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    clients.block_on(async {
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
        async fn say(all: &mut [TlsStream<TcpStream>], what: &[u8]) {
            for c in all {
                c.write_all(what).await.unwrap();
                c.flush().await.unwrap();
            }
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
            each as usize
        };
        // Answers that nobody reads.
        say(&mut all[..sending], &get("/send")).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(step("an answer being sent", sending) > limits.answer);
        let rest = &mut all[sending..];
        let post = "POST /send HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
                    Content-Length: 2\r\n\r\n{}";
        // As many at once as there are calls.
        for some in rest[..changed].chunks_mut(making) {
            say(some, post.as_bytes()).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(step("an answer to a change", changed) > limits.answer_to_change);
        let rest = &mut rest[changed..];
        say(&mut rest[..making], &get("/make")).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(step("an answer being made", making) > limits.answer);
        let rest = &mut rest[making..];
        let body = format!(
            "POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            limits.body,
            "x".repeat(limits.body - 1)
        );
        say(&mut rest[..bodies], body.as_bytes()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(step("a body", bodies) > limits.body);
        // The most a seat can take: a request that waits for its turn, with
        // as much behind it as fills its TLS record, and a next record of
        // which the last byte is missing.
        let head = format!(
            "GET /make?{} HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "x".repeat(8100)
        );
        let mut first = head.into_bytes();
        first.resize(16_384, b'x');
        for c in &mut rest[bodies..] {
            let (tcp, tls) = c.get_mut();
            for record in [&first[..], &[b'x'; 16_384]] {
                std::io::Write::write_all(&mut tls.writer(), record).unwrap();
            }
            let mut sealed = Vec::new();
            while tls.wants_write() {
                tls.write_tls(&mut sealed).unwrap();
            }
            tcp.write_all(&sealed[..sealed.len() - 1]).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
        step("a request that waits", rest.len() - bodies);
        // Those that wait for their handshake to end.
        let mut waiting = Vec::new();
        for n in 0..limits.waiting_loopback {
            let mut c = tcp(at, n).await;
            c.write_all(&half_a_hello(8_000)).await.unwrap();
            waiting.push(c);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        step("a handshake", limits.waiting_loopback);
        assert_eq!(service.making.load(Ordering::SeqCst), making);
        assert_eq!(counters.read().refused(), 0, "{:?}", counters.read());
        service.end.store(true, Ordering::SeqCst);
        // Read one, so that the clients are not said to be unused.
        let _ = tokio::time::timeout(Duration::from_millis(10), all[0].read(&mut [0])).await;
        drop(waiting);
    });
    let most = MOST.load(Ordering::SeqCst) as usize;
    server.shutdown_timeout(Duration::from_secs(5));
    LIVE.store(0, Ordering::SeqCst);
    MOST.store(0, Ordering::SeqCst);
    Measured { most, limit }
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
    (small.answer, small.answers) = (256_000, 1_100_000);
    (small.waiting, small.waiting_loopback) = (16, 4);
    for (name, mut limits) in [("ordinary", ordinary), ("small", small)] {
        // All clients here are on loopback, so all places are loopback's.
        limits.waiting_loopback += std::mem::take(&mut limits.waiting);
        limits.waiting_per_address = limits.waiting_loopback;
        let Measured { most, limit } = fill(limits);
        println!("{name}: {most} of {limit} bytes");
        assert!(most <= limit, "{name}: {most} of {limit}");
        // It was filled. (Of the few seats of the small one most have a body
        // or an answer, and are not at their worst besides.)
        assert!(most > limit / 10 * 7, "{name}: {most} of {limit}");
    }
}
