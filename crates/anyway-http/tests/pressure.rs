// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! An API's server under pressure for its memory, from outside: what honest
//! clients get when nobody else is there, and beside hostile ones. The cases
//! are those of the review that found them wanting.
//!
//! Not on macOS, which has only one loopback address.
#![cfg(any(target_os = "linux", target_os = "windows"))]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyway_http::api::{ApiOptions, Counters, Limits, Server};
use anyway_http::guard::Request;
use anyway_http::head::Response;
use anyway_http::seats::SeatLimits;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpSocket;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep};

/// Answers with as many bytes as the path says; a `POST` takes 20 ms.
fn answer(request: &Request, _: SocketAddr) -> Response {
    if request.method() == "POST" {
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut answer = Response::new(200);
    answer.body = vec![b'y'; request.target()[1..].parse().unwrap()];
    answer
}

/// A small device's limits.
fn small() -> Limits {
    let mut limits = Limits::default();
    limits.seats = Some(SeatLimits {
        total: 16,
        per_address: 16,
        ..SeatLimits::default()
    });
    limits.handlers = 4;
    (limits.body, limits.bodies) = (65_536, 7 * 65_536);
    (limits.answer, limits.answers) = (256_000, 2_100_000);
    (limits.waiting, limits.waiting_loopback) = (16, 4);
    limits
}

/// A server whose connections begin with a small send buffer, so that it
/// sees what a client does not read.
fn serve(limits: Limits) -> (SocketAddr, Counters) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_send_buffer_size(16_384).unwrap();
    socket.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let listener = socket.listen(1024).unwrap();
    let at = listener.local_addr().unwrap();
    let server = Server::new(ApiOptions::default(), Arc::new(answer)).limits(limits);
    let counters = server.counters();
    tokio::spawn(server.serve(listener));
    (at, counters)
}

const HONEST: u8 = 9;

/// One request of 127.0.0.`from`, its answer read at `rate` bytes a second
/// (0: as it comes): the status, and whether all of it came.
async fn once(from: u8, at: SocketAddr, method: &str, size: usize, rate: usize) -> (u16, bool) {
    let socket = TcpSocket::new_v4().unwrap();
    let buffer = if rate > 0 { 8192 } else { 262_144 };
    socket.set_recv_buffer_size(buffer).unwrap();
    socket
        .bind(SocketAddr::from(([127, 0, 0, from], 0)))
        .unwrap();
    let mut c = socket.connect(at).await.unwrap();
    let (of_body, body) = match method {
        "POST" => (
            "Content-Type: application/json\r\nContent-Length: 2\r\n",
            "{}",
        ),
        _ => ("", ""),
    };
    let head = format!(
        "{method} /{size} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n{of_body}\r\n{body}"
    );
    if c.write_all(head.as_bytes()).await.is_err() {
        return (0, false);
    }
    let mut got = Vec::new();
    let mut part = vec![0; if rate > 0 { rate.div_ceil(50) } else { 65_536 }];
    let mut next = Instant::now();
    loop {
        if rate > 0 {
            next += Duration::from_millis(20);
            tokio::time::sleep_until(next).await;
        }
        match c.read(&mut part).await {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&part[..n]),
        }
    }
    let status = got.get(9..12).and_then(|s| str::from_utf8(s).ok());
    let head = got.windows(4).position(|w| w == b"\r\n\r\n");
    let whole = head.is_some_and(|head| got.len() - head - 4 == size);
    (status.and_then(|s| s.parse().ok()).unwrap_or(0), whole)
}

/// So many at once from one honest address.
async fn at_once(at: SocketAddr, n: usize, method: &'static str, size: usize, rate: usize) {
    let mut all = JoinSet::new();
    for _ in 0..n {
        all.spawn(once(HONEST, at, method, size, rate));
    }
    while let Some(one) = all.join_next().await {
        let what = format!("{n} times {method} {size} at {rate}");
        assert_eq!(one.unwrap(), (200, true), "{what}");
    }
}

/// A browser opens six connections at once, and a controller sends as many
/// changes as the device takes: alone on an idle device, none is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn alone_nothing_is_refused() {
    let (at, counters) = serve(small());
    for _ in 0..20 {
        at_once(at, 6, "GET", 200_000, 0).await;
        at_once(at, 6, "GET", 255_000, 0).await;
        at_once(at, 4, "POST", 1000, 0).await;
        at_once(at, 12, "POST", 60_000, 0).await;
    }
    // Over slow Wi-Fi.
    at_once(at, 4, "GET", 200_000, 80_000).await;
    assert_eq!((counters.read().refused(), counters.read().cut), (0, 0));

    // As much as a registry answers with, which holds more than there is
    // room for at once.
    let mut limits = Limits::default();
    limits.answer_to_change = 256 * 1024 + 1024;
    for limits in [Limits::default(), limits] {
        let (at, counters) = serve(limits);
        for _ in 0..10 {
            at_once(at, 16, "POST", 1000, 0).await;
        }
        assert_eq!(counters.read().refused(), 0);
    }
}

/// A phone that is slow, but not idle, has its answers whole, also when it
/// asks for the next while they come.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_phone_has_its_answers() {
    let (at, counters) = serve(Limits::default());
    let mut all = JoinSet::new();
    for (n, size, rate) in [
        (0, 700_000, 250_000),
        (0, 700_000, 250_000),
        (1, 700_000, 250_000),
        (1, 490_000, 180_000),
        (0, 490_000, 50_000),
    ] {
        all.spawn(async move {
            sleep(Duration::from_millis(2200 * n)).await;
            once(HONEST, at, "GET", size, rate).await
        });
    }
    while let Some(one) = all.join_next().await {
        assert_eq!(one.unwrap(), (200, true));
    }
    assert_eq!((counters.read().refused(), counters.read().cut), (0, 0));
}

/// Hostile addresses that ask again and again and read at `rate`; what an
/// honest one's requests come to beside them.
async fn beside(
    limits: Limits,
    (addresses, each): (u8, usize),
    (method, size, rate): (&'static str, usize, usize),
    honest: (&'static str, usize),
) -> (Vec<(u16, bool)>, Counters) {
    let (at, counters) = serve(limits);
    let mut hostile = JoinSet::new();
    for n in 0..usize::from(addresses) * each {
        let from = 20 + (n % usize::from(addresses)) as u8;
        hostile.spawn(async move {
            loop {
                once(from, at, method, size, rate).await;
            }
        });
    }
    sleep(Duration::from_secs(3)).await;
    let mut got = Vec::new();
    let until = Instant::now() + Duration::from_secs(8);
    while Instant::now() < until {
        got.push(once(HONEST, at, honest.0, honest.1, 0).await);
        sleep(Duration::from_millis(50)).await;
    }
    (got, counters)
}

/// Those that read long answers all the time keep no change out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readers_keep_no_change_out() {
    let (got, _) = beside(
        Limits::default(),
        (4, 8),
        ("GET", 483_000, 350_000),
        ("POST", 300),
    )
    .await;
    assert!(
        got.len() > 20 && got.iter().all(|g| *g == (200, true)),
        "{got:?}"
    );
}

/// Nor do those that make changes and do not read their answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unread_changes_keep_no_change_out() {
    // Longer than the system takes of one.
    let mut limits = Limits::default();
    limits.answer_to_change = 256 * 1024 + 1024;
    let hostile = ("POST", 262_000, 50);
    let (got, counters) = beside(limits, (5, 6), hostile, ("POST", 300)).await;
    assert!(
        got.len() > 5 && got.iter().all(|g| *g == (200, true)),
        "{got:?}"
    );
    assert!(counters.read().cut > 0);
}

/// One address that takes all there is for answers, however quickly it reads,
/// gives way to another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_address_keeps_no_reader_out() {
    let (got, counters) = beside(
        Limits::default(),
        (1, 40),
        ("GET", 745_000, 100_000),
        ("GET", 100_000),
    )
    .await;
    assert!(
        got.len() > 5 && got.iter().all(|g| *g == (200, true)),
        "{got:?}"
    );
    assert!(counters.read().cut > 0);
}

/// One address with sixty connections that read slowly, but not too slowly:
/// what waits for room holds no place, so others' changes are quick.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_waits_for_room_holds_nobody_up() {
    let from = Instant::now();
    let hostile = ("GET", 980_000, 350_000);
    let (got, _) = beside(Limits::default(), (1, 60), hostile, ("POST", 300)).await;
    assert!(got.iter().all(|g| *g == (200, true)), "{got:?}");
    // Each takes 20 ms in the service, and 50 pass before the next.
    let each = (from.elapsed() - Duration::from_secs(3)) / got.len() as u32;
    assert!(each < Duration::from_millis(250), "{each:?}");
}

/// The review's: one address with sixty uploads that come slowly takes all
/// the memory for bodies, and others' small ones do not wait for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uploads_hold_no_small_body_up() {
    let (at, _) = serve(Limits::default());
    let mut hostile = JoinSet::new();
    for _ in 0..60 {
        hostile.spawn(async move {
            loop {
                let socket = TcpSocket::new_v4().unwrap();
                socket.bind(SocketAddr::from(([127, 0, 0, 20], 0))).unwrap();
                let mut c = socket.connect(at).await.unwrap();
                let head = "PUT /5 HTTP/1.1\r\nHost: 127.0.0.1\r\n\
                            Content-Type: application/json\r\nContent-Length: 262144\r\n\r\n";
                let _ = c.write_all(head.as_bytes()).await;
                // All but the end, and then slowly.
                let _ = c.write_all(&[b'x'; 250_000]).await;
                for _ in 0..40 {
                    sleep(Duration::from_millis(100)).await;
                    if c.write_all(&[b'x'; 200]).await.is_err() {
                        break;
                    }
                }
            }
        });
    }
    sleep(Duration::from_secs(1)).await;
    let mut took = Duration::ZERO;
    for _ in 0..60 {
        let from = Instant::now();
        assert_eq!(once(HONEST, at, "POST", 300, 0).await, (200, true));
        took += from.elapsed();
        sleep(Duration::from_millis(50)).await;
    }
    // Each takes 20 ms in the service.
    assert!(took / 60 < Duration::from_millis(120), "{:?}", took / 60);
}

/// The review's: a hundred honest clients that each send 256 KiB at once, at
/// 100 Mbit/s: three times what there is room for. All are answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_crowd_of_uploads_is_taken() {
    let (at, counters) = serve(Limits::default());
    let mut all = JoinSet::new();
    for n in 0..100 {
        all.spawn(async move {
            let socket = TcpSocket::new_v4().unwrap();
            let from = SocketAddr::from(([127, 0, 2, 1 + n], 0));
            socket.bind(from).unwrap();
            let mut c = socket.connect(at).await.unwrap();
            let head = "PUT /5 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
                        Content-Type: application/json\r\nContent-Length: 262144\r\n\r\n";
            c.write_all(head.as_bytes()).await.unwrap();
            for _ in 0..32 {
                c.write_all(&[b'x'; 8192]).await.unwrap();
                sleep(Duration::from_micros(650)).await;
            }
            let mut got = String::new();
            c.read_to_string(&mut got).await.unwrap();
            got[9..12].to_string()
        });
    }
    while let Some(one) = all.join_next().await {
        assert_eq!(one.unwrap(), "200");
    }
    assert_eq!(counters.read().refused(), 0);
}

/// Twelve addresses that take every seat, are told that their request is
/// bad, and never close: they hold no seat for that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_never_closes_keeps_nobody_out() {
    let (at, _) = serve(Limits::default());
    let mut hostile = JoinSet::new();
    for n in 0..12 * 64 {
        hostile.spawn(async move {
            loop {
                let socket = TcpSocket::new_v4().unwrap();
                let from = SocketAddr::from(([127, 0, 0, 20 + (n % 12) as u8], 0));
                socket.bind(from).unwrap();
                let Ok(mut c) = socket.connect(at).await else {
                    continue;
                };
                // A change (a quick one) and a bad request, in turn.
                let ask = match n % 2 {
                    0 => "GET /5 HTTP/1.1\r\n\r\n",
                    _ => {
                        "PUT /5 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
                         Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
                    }
                };
                let _ = c.write_all(ask.as_bytes()).await;
                let _ = c.read_to_end(&mut Vec::new()).await;
                while c.write_all(b"x").await.is_ok() {
                    sleep(Duration::from_millis(20)).await;
                }
            }
        });
    }
    sleep(Duration::from_secs(2)).await;
    let mut lost = Vec::new();
    for n in 0..100 {
        let method = if n % 2 == 0 { "GET" } else { "POST" };
        let got = once(HONEST, at, method, 900, 0).await;
        if got != (200, true) {
            lost.push((n, got));
        }
        sleep(Duration::from_millis(20)).await;
    }
    // On a busy machine a few find every seat's request just being answered.
    // While such an end held its seat, 94 of 100 were lost.
    assert!(lost.len() <= 25, "{lost:?}");
}
