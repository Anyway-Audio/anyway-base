// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

use super::*;
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// A service that counts what reaches it, and has a WebSocket at `/ws`.
#[derive(Default)]
struct Counting {
    asked: AtomicUsize,
    upgraded: AtomicUsize,
}

impl Service for Counting {
    fn answer(&self, request: &Request, _: SocketAddr) -> Response {
        self.asked.fetch_add(1, Ordering::Relaxed);
        let mut r = Response::new(200);
        r.body = format!("{} {}", request.method(), request.target()).into_bytes();
        r
    }

    fn upgrade(&self, request: &Request, _: SocketAddr) -> Option<Upgrade> {
        if request.target() != "/ws" {
            return None;
        }
        self.upgraded.fetch_add(1, Ordering::Relaxed);
        Some(Box::new(|_, mut stream, _| {
            Box::pin(async move {
                let _ = stream
                    .write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
                    .await;
            })
        }))
    }
}

async fn listen(options: ApiOptions) -> (SocketAddr, Arc<Counting>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let service = Arc::new(Counting::default());
    let task = tokio::spawn(serve(listener, options, service.clone()));
    (at, service, task)
}

/// One request on a new connection, and everything answered until the
/// server closes (the request says `Connection: close`).
async fn ask(at: SocketAddr, head: &str) -> String {
    let mut c = TcpStream::connect(at).await.unwrap();
    c.write_all(head.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out).await;
    String::from_utf8_lossy(&out).into_owned()
}

fn status(answer: &str) -> &str {
    answer.split(' ').nth(1).unwrap_or("")
}

const UPGRADE: &str = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

/// The review's point: a host of this crate that only calls `serve` has
/// every check made for it, and its service is never asked about a
/// request that fails one.
#[tokio::test]
async fn nothing_refused_reaches_the_service() {
    let (at, service, task) = listen(ApiOptions::default()).await;
    let cases: &[(&str, &str)] = &[
        // A rebinding page: the Host is its own name.
        (
            "GET /x HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
            "403",
        ),
        // A page of another site writes, with the type a form can send
        // and with the right one.
        (
            "POST /x HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://evil.example\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n",
            "403",
        ),
        (
            "DELETE /x HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://evil.example\r\n\r\n",
            "403",
        ),
        // A program that does not say JSON.
        (
            "POST /x HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n",
            "415",
        ),
        // Not a request this reader takes.
        (
            "POST /x HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "411",
        ),
        ("GET /x\ty HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "400"),
        ("GET /x HTTP/1.1\r\n\r\n", "400"),
    ];
    for (head, want) in cases {
        let answer = ask(at, head).await;
        assert_eq!(status(&answer), *want, "{head}");
    }
    // A WebSocket from a page of another site (a browser applies no CORS
    // to it): refused by the guard, whatever the path.
    for path in ["/ws", "/x"] {
        let head = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://evil.example\r\n{UPGRADE}\r\n"
        );
        assert_eq!(status(&ask(at, &head).await), "403", "{path}");
    }
    assert_eq!(service.asked.load(Ordering::Relaxed), 0);
    assert_eq!(service.upgraded.load(Ordering::Relaxed), 0);
    task.abort();
}

#[tokio::test]
async fn what_passes_is_answered_and_a_connection_is_kept() {
    let (at, service, task) = listen(ApiOptions::default()).await;
    // Two requests on one connection.
    let mut c = TcpStream::connect(at).await.unwrap();
    for target in ["/a", "/b"] {
        c.write_all(format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let n = c.read(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(text.starts_with("HTTP/1.1 200 ") && text.ends_with(&format!("GET {target}")));
    }
    assert_eq!(service.asked.load(Ordering::Relaxed), 2);
    // A program's WebSocket (no Origin) where the service has one, and
    // where it has none.
    let head = format!("GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\n{UPGRADE}\r\n");
    assert_eq!(status(&ask(at, &head).await), "101");
    let head = format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1\r\n{UPGRADE}\r\n");
    assert_eq!(status(&ask(at, &head).await), "404");
    assert_eq!(service.upgraded.load(Ordering::Relaxed), 1);
    task.abort();
}

/// A listener on loopback is for this computer: it takes no `.local`
/// name (a hostile responder on the link can point one at 127.0.0.1 in
/// the owner's browser) and no private address, only loopback,
/// `localhost` and the names listed, which may change while it runs.
#[tokio::test]
async fn a_loopback_listener_is_narrow_and_its_names_can_change() {
    let options = ApiOptions::default();
    let hosts = options.hosts.clone();
    let (at, service, task) = listen(options).await;
    let get = |host: &str| format!("GET /x HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    for refused in ["desk.local", "evil.local:80", "10.0.0.7", "desk.example"] {
        assert_eq!(status(&ask(at, &get(refused)).await), "403", "{refused}");
    }
    for served in ["localhost", "127.0.0.1", &at.to_string()] {
        assert_eq!(status(&ask(at, &get(served)).await), "200", "{served}");
    }
    assert!(hosts.insert("Desk.Example"));
    assert_eq!(status(&ask(at, &get("desk.example:8080")).await), "200");
    assert!(hosts.remove("desk.example"));
    assert_eq!(status(&ask(at, &get("desk.example:8080")).await), "403");
    assert_eq!(service.asked.load(Ordering::Relaxed), 4);
    task.abort();
}

#[tokio::test]
async fn past_the_seats_a_connection_is_told_503() {
    let mut options = ApiOptions::default();
    options.seats.per_address = 2;
    let (at, service, task) = listen(options).await;
    // Two connections that hold their seats and say nothing.
    let held = [
        TcpStream::connect(at).await.unwrap(),
        TcpStream::connect(at).await.unwrap(),
    ];
    // Let the listener take them.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let answer = ask(at, "GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(status(&answer), "503");
    drop(held);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let answer = ask(
        at,
        "GET /x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status(&answer), "200");
    assert_eq!(service.asked.load(Ordering::Relaxed), 1);
    task.abort();
}

/// The total holds addresses that each stay within their own share.
#[tokio::test]
async fn the_total_is_a_bound_of_its_own() {
    let mut options = ApiOptions::default();
    options.seats.total = 1;
    let (at, _, task) = listen(options).await;
    let held = TcpStream::connect(at).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let answer = ask(at, "GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(status(&answer), "503");
    drop(held);
    task.abort();
}

/// An API that no page may use at all (metrics): any Origin is refused.
#[tokio::test]
async fn no_pages_refuses_a_read_with_an_origin() {
    let options = ApiOptions {
        cors: Cors::NoPages,
        ..ApiOptions::default()
    };
    let (at, service, task) = listen(options).await;
    let with = "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nConnection: close\r\n\r\n";
    assert_eq!(status(&ask(at, with).await), "403");
    let without = "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    assert_eq!(status(&ask(at, without).await), "200");
    assert_eq!(service.asked.load(Ordering::Relaxed), 1);
    task.abort();
}

/// A listener on every address (not loopback, so the LAN's rule) is
/// reached on 127.0.0.1 too: that connection gets the narrow rule.
#[tokio::test]
async fn a_wildcard_listener_is_narrow_for_a_connection_on_loopback() {
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let at = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    let service = Arc::new(Counting::default());
    let task = tokio::spawn(serve(listener, ApiOptions::default(), service.clone()));
    let get = |host: &str| format!("GET /x HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    for refused in ["evil.local", "desk.local:80", "10.0.0.7"] {
        assert_eq!(status(&ask(at, &get(refused)).await), "403", "{refused}");
    }
    assert_eq!(status(&ask(at, &get("localhost")).await), "200");
    assert_eq!(service.asked.load(Ordering::Relaxed), 1);
    task.abort();
}

/// A server of `service`, its address and its counts.
async fn run<S: Service>(
    service: S,
    make: impl FnOnce(Server<S>) -> Server<S>,
    options: ApiOptions,
) -> (SocketAddr, Counters, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let server = make(Server::new(options, Arc::new(service)));
    let counters = server.counters();
    (at, counters, tokio::spawn(server.serve(listener)))
}

/// A connection from `source`, where the system has that address (127.0.0.2
/// and on are there on Linux and Windows, not on macOS).
async fn from(source: &str, to: SocketAddr) -> Option<TcpStream> {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(format!("{source}:0").parse().unwrap()).ok()?;
    socket.connect(to).await.ok()
}

const GET: &str = "GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n";
const LAST: &str = "GET /x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

/// The status of the next answer, or none when the connection is closed.
async fn next(c: &mut TcpStream, head: &str) -> Option<String> {
    c.write_all(head.as_bytes()).await.ok()?;
    let mut buf = [0u8; 1024];
    let n = c.read(&mut buf).await.ok().filter(|&n| n > 0)?;
    Some(status(&String::from_utf8_lossy(&buf[..n])).to_string())
}

/// With every seat taken, a newcomer of another address gets the seat of
/// the connection that has waited longest, once that has waited its time.
#[tokio::test]
async fn an_idle_connection_makes_room_for_a_newcomer() {
    // Longer than a loaded machine takes to come to the first check.
    let after = Duration::from_millis(1500);
    let mut options = ApiOptions::default();
    options.seats.total = 3;
    let (at, counters, task) = run(Counting::default(), |s| s.evictions(after, 8), options).await;
    let mut old = TcpStream::connect(at).await.unwrap();
    assert_eq!(next(&mut old, GET).await.as_deref(), Some("200"));
    let mut young = TcpStream::connect(at).await.unwrap();
    assert_eq!(next(&mut young, GET).await.as_deref(), Some("200"));
    let mut third = TcpStream::connect(at).await.unwrap();
    assert_eq!(next(&mut third, GET).await.as_deref(), Some("200"));
    let Some(mut early) = from("127.0.0.2", at).await else {
        return;
    };
    assert_eq!(next(&mut early, LAST).await.as_deref(), Some("503"));
    tokio::time::sleep(after).await;
    let mut late = from("127.0.0.2", at).await.unwrap();
    assert_eq!(next(&mut late, GET).await.as_deref(), Some("200"));
    // The oldest is closed; the others go on.
    assert_eq!(next(&mut old, GET).await, None);
    assert_eq!(next(&mut young, GET).await.as_deref(), Some("200"));
    assert_eq!(next(&mut third, GET).await.as_deref(), Some("200"));
    let counts = counters.read();
    assert_eq!((counts.seats, counts.evicted), (1, 1));
    task.abort();
}

/// Strangers of many addresses that flood a full listener do not throw out
/// a client with one connection, and one that asks in time is answered.
#[tokio::test]
async fn a_flood_of_newcomers_throws_no_honest_client_out() {
    let mut options = ApiOptions::default();
    options.seats.total = 8;
    options.seats.per_address = 4;
    let rule = Duration::from_millis(100);
    let (at, _, task) = run(Counting::default(), |s| s.evictions(rule, 8), options).await;
    let Some(mut honest) = from("127.0.0.9", at).await else {
        return;
    };
    assert_eq!(next(&mut honest, GET).await.as_deref(), Some("200"));
    let mut held = Vec::new();
    for round in 0..60 {
        // It has waited longer than anybody each time.
        tokio::time::sleep(Duration::from_millis(20)).await;
        for host in 2..8 {
            held.extend(from(&format!("127.0.0.{host}"), at).await);
        }
        if round % 10 == 9 {
            assert_eq!(
                next(&mut honest, GET).await.as_deref(),
                Some("200"),
                "{round}"
            );
        }
    }
    task.abort();
}

/// Answers `/wait` only once `/go` was asked for, which is on the one
/// thread there is.
struct Waits {
    go: Mutex<std::sync::mpsc::Receiver<()>>,
    tell: Mutex<std::sync::mpsc::Sender<()>>,
    now: AtomicUsize,
    most: AtomicUsize,
}

impl Service for Waits {
    fn answer(&self, request: &Request, _: SocketAddr) -> Response {
        let now = self.now.fetch_add(1, Ordering::SeqCst) + 1;
        self.most.fetch_max(now, Ordering::SeqCst);
        match request.target().split('?').next().unwrap() {
            "/wait" => {
                let go = self.go.lock().unwrap();
                go.recv_timeout(Duration::from_secs(10)).expect("/go");
            }
            "/go" => self.tell.lock().unwrap().send(()).unwrap(),
            "/panic" => {
                self.now.fetch_sub(1, Ordering::SeqCst);
                std::panic!("on purpose");
            }
            _ => std::thread::sleep(Duration::from_millis(30)),
        }
        self.now.fetch_sub(1, Ordering::SeqCst);
        Response::new(200)
    }
}

impl Waits {
    fn new() -> Waits {
        let (tell, go) = std::sync::mpsc::channel();
        Waits {
            go: Mutex::new(go),
            tell: Mutex::new(tell),
            now: AtomicUsize::new(0),
            most: AtomicUsize::new(0),
        }
    }
}

fn get(target: &str) -> String {
    format!("GET {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
}

/// A service that waits holds up no other connection, on a runtime of one
/// thread.
#[tokio::test]
async fn a_service_may_block() {
    let (at, _, task) = run(Waits::new(), |s| s, ApiOptions::default()).await;
    let waiting = tokio::spawn(async move { ask(at, &get("/wait")).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(status(&ask(at, &get("/go")).await), "200");
    assert_eq!(status(&waiting.await.unwrap()), "200");
    task.abort();
}

#[tokio::test]
async fn a_panic_is_a_500_and_so_many_answers_run_at_once() {
    let service = Arc::new(Waits::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let server = Server::new(ApiOptions::default(), service.clone()).handlers(2);
    let task = tokio::spawn(server.serve(listener));
    // More than there are turns: each gives its turn back.
    for _ in 0..3 {
        assert_eq!(status(&ask(at, &get("/panic")).await), "500");
    }
    let all: Vec<_> = (0..8)
        .map(|_| tokio::spawn(async move { ask(at, &get("/x")).await }))
        .collect();
    for one in all {
        assert_eq!(status(&one.await.unwrap()), "200");
    }
    assert_eq!(service.most.load(Ordering::SeqCst), 2);
    task.abort();
}

#[tokio::test]
async fn what_is_turned_away_is_counted() {
    let mut options = ApiOptions::default();
    options.seats.per_address = 1;
    let (at, counters, task) = run(Counting::default(), |s| s, options).await;
    assert_eq!(counters.read(), Counts::default());
    let held = TcpStream::connect(at).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(status(&ask(at, LAST).await), "503");
    drop(held);
    tokio::time::sleep(Duration::from_millis(50)).await;
    // The reader's refusal and the guard's.
    assert_eq!(status(&ask(at, "GET /x HTTP/1.1\r\n\r\n").await), "400");
    let evil = "GET /x HTTP/1.1\r\nHost: evil.example\r\n\r\n";
    assert_eq!(status(&ask(at, evil).await), "403");
    // An answer is not a refusal.
    assert_eq!(status(&ask(at, LAST).await), "200");
    let counts = counters.read();
    let wanted = Counts {
        seats: 1,
        requests: 2,
        ..Counts::default()
    };
    assert_eq!((counts, counts.refused()), (wanted, 3));
    task.abort();
}

/// A peer the filter does not admit: this machine by an address that is not
/// loopback, where it has one.
#[tokio::test]
async fn a_peer_not_admitted_is_counted() {
    let own = if_addrs::get_if_addrs().unwrap_or_default();
    let own = own
        .iter()
        .map(|i| i.ip())
        .find(|ip| ip.is_ipv4() && !ip.is_loopback());
    let Some(own) = own else {
        return;
    };
    let listener = TcpListener::bind((own, 0)).await.unwrap();
    let at = listener.local_addr().unwrap();
    let options = ApiOptions {
        peers: PeerFilter::loopback(),
        ..ApiOptions::default()
    };
    let server = Server::new(options, Arc::new(Counting::default()));
    let counters = server.counters();
    let task = tokio::spawn(server.serve(listener));
    let mut c = TcpStream::connect(at).await.unwrap();
    assert_eq!(next(&mut c, GET).await, None);
    assert_eq!(counters.read().peers, 1);
    task.abort();
}

/// A service that hangs is reported once and answered for with 503 at once,
/// and serves again when it is back.
#[tokio::test]
async fn a_service_that_hangs_is_seen() {
    let said = Arc::new(Mutex::new(Vec::new()));
    let log = said.clone();
    let make = |s: Server<Waits>| {
        s.handlers(1)
            .slow_handlers(Duration::from_millis(400), move |slow| {
                let slow = slow.iter().map(|s| format!("{} {}", s.method, s.path));
                log.lock().unwrap().extend(slow);
            })
    };
    let service = Waits::new();
    let go = service.tell.lock().unwrap().clone();
    let (at, counters, task) = run(service, make, ApiOptions::default()).await;
    let hangs = tokio::spawn(async move { ask(at, &get("/wait?a=secret")).await });
    while counters.read().slow_now == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // (One that waits for its turn before that: `handlers`' own tests.)
    for _ in 0..3 {
        let answer = ask(at, &get("/x")).await;
        assert_eq!(status(&answer), "503");
        assert!(answer.contains("\r\nRetry-After: 5\r\n"), "{answer}");
    }
    let counts = counters.read();
    assert_eq!((counts.slow_now, counts.slow, counts.requests), (1, 1, 3));
    assert_eq!(*said.lock().unwrap(), ["GET /wait"]);
    go.send(()).unwrap();
    assert_eq!(status(&hangs.await.unwrap()), "200");
    assert_eq!(status(&ask(at, &get("/x")).await), "200");
    let counts = counters.read();
    assert_eq!((counts.slow_now, counts.slow), (0, 1));
    task.abort();
}

/// A listener of three seats, all taken by one address: two wait, the
/// third as `begun` leaves it. After `wait` a newcomer comes, twice.
async fn one_begun(begun: &str) -> Option<(TcpStream, Vec<Option<String>>)> {
    let after = Duration::from_millis(200);
    let mut options = ApiOptions::default();
    options.seats.total = 3;
    let (at, _, task) = run(Counting::default(), |s| s.evictions(after, 100), options).await;
    let mut slow = TcpStream::connect(at).await.unwrap();
    slow.write_all(begun.as_bytes()).await.unwrap();
    let mut others = Vec::new();
    for _ in 0..2 {
        let mut c = TcpStream::connect(at).await.unwrap();
        assert_eq!(next(&mut c, GET).await.as_deref(), Some("200"));
        others.push(c);
    }
    tokio::time::sleep(after * 3).await;
    let mut newcomer = from("127.0.0.2", at).await?;
    assert_eq!(next(&mut newcomer, GET).await.as_deref(), Some("200"));
    let mut still = Vec::new();
    for c in &mut others {
        still.push(next(c, GET).await);
    }
    // The listener goes on until the test's runtime ends.
    drop(task);
    Some((slow, still))
}

/// A request that is still arriving is not cut for a newcomer: one that
/// waits is, though it has not waited as long.
#[tokio::test]
async fn a_request_that_arrives_slowly_is_answered() {
    let head = "POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 4\r\n\r\n12";
    let Some((mut slow, others)) = one_begun(head).await else {
        return;
    };
    assert_eq!(next(&mut slow, "34").await.as_deref(), Some("200"));
    assert_eq!(others.iter().filter(|o| o.is_none()).count(), 1);
}

/// Who gives way among the connections that wait for their handshake.
#[cfg(feature = "tls")]
#[test]
fn room_among_the_handshakes() {
    let limits = Limits::default();
    let (places, share, loopback) = (
        limits.waiting,
        limits.waiting_per_address,
        limits.waiting_loopback,
    );
    let room = |held: &[Held], ip, known| room(&limits, held, ip, known);
    use std::net::IpAddr;
    let ip = |n: usize| IpAddr::from([198, 18, (n >> 8) as u8, n as u8]);
    let one = |n: usize| Held {
        ip: ip(n),
        known: false,
        silent: false,
        turned: false,
        slow: false,
    };
    let known = |n: usize| Held {
        known: true,
        ..one(n)
    };
    // An address at its share: its own oldest slow one, else nobody.
    let mut held = vec![one(1); share];
    assert_eq!(room(&held, ip(2), false), Room::Free);
    assert_eq!(room(&held, ip(1), false), Room::None);
    held[3].silent = true;
    held[5].slow = true;
    assert_eq!(room(&held, ip(1), false), Room::Of(3));

    // The review's case: four addresses that were served once, and then
    // fill every place. Whoever comes, they give way, the latest first.
    let crowd: Vec<_> = (0..places).map(|n| known(n % 4)).collect();
    for newcomer in [true, false] {
        assert_eq!(room(&crowd, ip(9), newcomer), Room::Of(places - 1));
    }
    // Among equal crowds strangers do first.
    let mut mixed = crowd.clone();
    mixed
        .iter_mut()
        .filter(|h| h.ip == ip(1))
        .for_each(|h| h.known = false);
    assert_eq!(room(&mixed, ip(9), false), Room::Of(places - 3));
    // The shape: as many addresses as there are places keep a new client
    // out; one fewer, and it gets in.
    for (addresses, wanted) in [(places, Room::None), (places - 1, Room::Of(places - 1))] {
        let held: Vec<_> = (0..places).map(|n| known(n % addresses)).collect();
        assert_eq!(room(&held, ip(1000), false), wanted, "{addresses}");
    }
    // Not for one that has nearly as many.
    let mut even: Vec<_> = (0..places).map(|n| known(n / 2)).collect();
    assert_eq!(room(&even, ip(0), true), Room::None);
    even[7].slow = true;
    assert_eq!(room(&even, ip(0), false), Room::Of(7));

    // Everybody has one: only a known newcomer gets a place, a stranger's.
    let mut held: Vec<_> = (0..places).map(one).collect();
    let last = places - 1;
    assert_eq!(room(&held, ip(1000), false), Room::None);
    held[last].known = true;
    assert_eq!(room(&held, ip(1000), true), Room::Of(last - 1));
    // But not for one that holds a place already: known addresses would
    // else take every stranger's, one after the other.
    held[5].known = true;
    assert_eq!(room(&held, ip(5), true), Room::None);
    held[5].known = false;
    let all_known: Vec<_> = (0..places).map(known).collect();
    assert_eq!(room(&all_known, ip(1000), true), Room::None);
    // Slow ones go first, strangers' before.
    held[last].slow = true;
    assert_eq!(room(&held, ip(1000), false), Room::Of(last));
    held[9].slow = true;
    assert_eq!(room(&held, ip(1000), false), Room::Of(9));

    // One that has had its turn is left to end, unless it is slow.
    let mut turned = crowd.clone();
    turned[last].turned = true;
    assert_eq!(room(&turned, ip(9), true), Room::Of(last - 1));
    turned.iter_mut().for_each(|h| h.turned = true);
    assert_eq!(room(&turned, ip(9), true), Room::None);
    turned[8].slow = true;
    assert_eq!(room(&turned, ip(9), false), Room::Of(8));

    // Loopback has its own, whatever the others hold, and they not its.
    let local = IpAddr::from([127, 0, 0, 1]);
    assert_eq!(room(&all_known, local, true), Room::Free);
    let here = Held {
        ip: local,
        ..known(0)
    };
    let mut held = vec![here; loopback];
    assert_eq!(room(&held, ip(1), false), Room::Free);
    assert_eq!(
        room(&held, IpAddr::from([127, 0, 0, 2]), true),
        Room::Of(loopback - 1)
    );
    held.extend(&all_known);
    assert_eq!(room(&held, ip(1000), true), Room::None);

    // An IPv6 /64 has half, and gives way among itself.
    let six = |net: u16, n: usize| IpAddr::from([0x2001, 0xdb8, 0, net, 0, 0, 0, n as u16]);
    let mut held: Vec<_> = (0..places / 2).map(one).collect();
    held.iter_mut()
        .enumerate()
        .for_each(|(n, h)| h.ip = six(1, n));
    assert_eq!(room(&held, six(1, 999), false), Room::None);
    assert_eq!(room(&held, six(2, 1), false), Room::Free);
    assert_eq!(room(&held, ip(1), false), Room::Free);
    // The shape: one machine with two prefixes fills both halves, and gives
    // way to every client of another; not to new ones of the same /64.
    let mut held: Vec<_> = (0..places).map(one).collect();
    let of = |n: usize| six(1 + (n % 2) as u16, n);
    held.iter_mut().enumerate().for_each(|(n, h)| h.ip = of(n));
    assert_eq!(room(&held, ip(1), false), Room::Of(places - 1));
    assert!(matches!(room(&held, six(3, 1), false), Room::Of(_)));
    assert_eq!(room(&held, six(1, 9999), false), Room::None);
}

/// One byte and then silence: closed for a newcomer, and told why.
#[tokio::test]
async fn a_request_that_stops_gives_way() {
    let after = Duration::from_millis(200);
    let mut options = ApiOptions::default();
    options.seats.total = 3;
    let (at, _, task) = run(Counting::default(), |s| s.evictions(after, 100), options).await;
    let mut held = Vec::new();
    for _ in 0..3 {
        let mut c = TcpStream::connect(at).await.unwrap();
        c.write_all(b"G").await.unwrap();
        held.push(c);
    }
    tokio::time::sleep(after * 3).await;
    let Some(mut newcomer) = from("127.0.0.2", at).await else {
        return;
    };
    assert_eq!(next(&mut newcomer, GET).await.as_deref(), Some("200"));
    let mut said = String::new();
    held[0].read_to_string(&mut said).await.unwrap();
    assert_eq!(status(&said), "503", "{said}");
    // The others go on: told nothing, until their own time is up.
    let more = timeout(after, held[1].read_u8()).await;
    assert!(more.is_err(), "{more:?}");
    task.abort();
}

/// So many WebSockets and no more: the next is told why, plain requests go
/// on, and one that ends makes room.
#[tokio::test]
async fn websockets_are_bounded() {
    /// Keeps each WebSocket until its client goes.
    struct Keeps;
    impl Service for Keeps {
        fn answer(&self, _: &Request, _: SocketAddr) -> Response {
            Response::new(200)
        }
        fn upgrade(&self, _: &Request, _: SocketAddr) -> Option<Upgrade> {
            Some(Box::new(|_, mut stream, _| {
                Box::pin(async move {
                    let head = b"HTTP/1.1 101 Switching Protocols\r\n\r\n";
                    let _ = stream.write_all(head).await;
                    let _ = stream.read_u8().await;
                })
            }))
        }
    }
    let said = Arc::new(Mutex::new(Vec::new()));
    let log = said.clone();
    let make = |s: Server<Keeps>| {
        s.websockets(3, 2)
            .websocket_refusals(move |r| log.lock().unwrap().push(r.to_string()))
    };
    let (at, counters, task) = run(Keeps, make, ApiOptions::default()).await;
    let ws = format!("GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\n{UPGRADE}\r\n");
    let mut open = Vec::new();
    for _ in 0..2 {
        let mut c = TcpStream::connect(at).await.unwrap();
        assert_eq!(next(&mut c, &ws).await.as_deref(), Some("101"));
        open.push(c);
    }
    let refused = ask(at, &ws).await;
    assert_eq!(status(&refused), "503");
    assert!(refused.contains("\r\nRetry-After: 5\r\n"), "{refused}");
    assert!(
        refused.ends_with("too many WebSockets are open from this address"),
        "{refused}"
    );
    assert_eq!(status(&ask(at, LAST).await), "200");
    let counts = counters.read();
    assert_eq!((counts.websockets, counts.refused()), (1, 1));
    // Once in the log, with who and why, however often it tries.
    assert_eq!(status(&ask(at, &ws).await), "503");
    let lines = said.lock().unwrap().clone();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let start = "WebSocket refused: too many WebSockets are open from this address; 127.0.0.1:";
    assert!(
        lines[0].starts_with(start) && lines[0].ends_with(", 1 since last said"),
        "{lines:?}"
    );
    // Another address has room for one: three in all.
    if let Some(mut c) = from("127.0.0.2", at).await {
        assert_eq!(next(&mut c, &ws).await.as_deref(), Some("101"));
        let mut one_more = from("127.0.0.2", at).await.unwrap();
        assert_eq!(next(&mut one_more, &ws).await.as_deref(), Some("503"));
    }
    open.clear();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut c = TcpStream::connect(at).await.unwrap();
    assert_eq!(next(&mut c, &ws).await.as_deref(), Some("101"));
    task.abort();
}

/// An honest site: fifty clients in one /64 that open six connections each
/// at once. Every one of them has a place, whoever came first.
#[cfg(feature = "tls")]
#[test]
fn an_honest_site_has_waiting_places() {
    let six = |n: u16| std::net::IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, n]);
    let mut held: Vec<Held> = Vec::new();
    for client in 1..=50 {
        for _ in 0..6 {
            let of = match room(&Limits::default(), &held, six(client), false) {
                Room::Free => None,
                Room::Of(i) => Some(i),
                Room::None => continue,
            };
            of.map(|i| held.remove(i));
            held.push(Held {
                ip: six(client),
                known: false,
                silent: true,
                turned: false,
                slow: false,
            });
        }
    }
    let least = (1..=50)
        .map(|c| held.iter().filter(|h| h.ip == six(c)).count())
        .min();
    assert!(least >= Some(2), "{least:?} of {}", held.len());
}

/// The shape of a waiting place at other numbers than the defaults: a small
/// device's.
#[cfg(feature = "tls")]
#[test]
fn room_among_few_handshakes() {
    let mut limits = Limits::default();
    (limits.waiting, limits.waiting_per_address) = (16, 8);
    limits.waiting_loopback = 4;
    let ip = |n: usize| std::net::IpAddr::from([198, 18, 0, n as u8]);
    let local = std::net::IpAddr::from([127, 0, 0, 1]);
    let held = |addresses: usize| -> Vec<Held> {
        let one = |n| Held {
            ip: ip(n % addresses),
            known: false,
            silent: false,
            turned: false,
            slow: false,
        };
        (0..16).map(one).collect()
    };
    for (addresses, wanted) in [(16, Room::None), (15, Room::Of(15)), (2, Room::Of(15))] {
        let got = room(&limits, &held(addresses), ip(200), false);
        assert_eq!(got, wanted, "{addresses}");
    }
    assert_eq!(room(&limits, &held(1)[..8], ip(0), false), Room::None);
    assert_eq!(room(&limits, &held(1)[..8], ip(1), false), Room::Free);
    let mut all = held(16);
    for _ in 0..4 {
        assert_eq!(room(&limits, &all, local, true), Room::Free);
        all.push(Held {
            ip: local,
            ..all[0]
        });
    }
    assert_eq!(room(&limits, &all, local, true), Room::None);
}

/// The limits in one: seats, handlers, and what they come to.
#[tokio::test]
async fn limits_are_set_at_once() {
    let server =
        |limits| Server::new(ApiOptions::default(), Arc::new(Counting::default())).limits(limits);
    let ordinary = server(Limits::default()).memory();
    assert!((70_000_000..80_000_000).contains(&ordinary), "{ordinary}");
    // The seats that the options say count, and those of the limits first.
    let mut options = ApiOptions::default();
    options.seats.total = 1024;
    let more = Server::new(options.clone(), Arc::new(Counting::default()));
    assert!(more.memory() > ordinary + 512 * 70_000, "{}", more.memory());
    let mut limits = Limits {
        seats: Some(SeatLimits::default()),
        ..Limits::default()
    };
    assert_eq!(more.limits(limits).memory(), ordinary);
    // `handlers` goes first, in whichever order.
    limits.handlers = 4;
    let (one, other) = (server(limits).handlers(2), {
        let first = Server::new(ApiOptions::default(), Arc::new(Counting::default()));
        first.handlers(2).limits(limits)
    });
    assert_eq!(one.memory(), other.memory());
    assert_eq!(one.memory(), server(limits).memory());
    let limits = Limits {
        seats: Some(SeatLimits {
            per_address: 1,
            ..SeatLimits::default()
        }),
        ..Limits::default()
    };
    let (at, _, task) = run(
        Counting::default(),
        |s| s.limits(limits),
        ApiOptions::default(),
    )
    .await;
    let _held = TcpStream::connect(at).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(status(&ask(at, LAST).await), "503");
    task.abort();
}

/// A request with so long a body, and so much of it.
fn post(target: &str, length: usize, sent: usize) -> String {
    format!(
        "POST {target} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Content-Length: {length}\r\nConnection: close\r\n\r\n{}",
        "x".repeat(sent)
    )
}

/// Limits of so much for one body, and for all.
fn bodies(body: usize, bodies: usize) -> Limits {
    Limits {
        body,
        bodies,
        ..Limits::default()
    }
}

#[tokio::test]
async fn a_body_has_a_limit_to_the_byte() {
    let limits = bodies(20_000, 20_000);
    let (at, _, task) = run(
        Counting::default(),
        |s| s.limits(limits),
        ApiOptions::default(),
    )
    .await;
    let whole = ask(at, &post("/x", 20_000, 20_000)).await;
    assert_eq!(status(&whole), "200");
    assert_eq!(status(&ask(at, &post("/x", 20_001, 0)).await), "413");
    task.abort();
}

/// So many bytes for all bodies: one more is told why, and that it may try
/// again. A length that is only announced takes nothing. What a client
/// that goes held, and one that hung, is there again.
#[tokio::test]
async fn all_bodies_have_a_limit() {
    let limits = bodies(20_000, 20_000);
    let (at, counters, task) = run(
        Counting::default(),
        |s| s.limits(limits),
        ApiOptions::default(),
    )
    .await;
    let mut announced = Vec::new();
    for _ in 0..5 {
        let mut c = TcpStream::connect(at).await.unwrap();
        c.write_all(post("/x", 20_000, 0).as_bytes()).await.unwrap();
        announced.push(c);
    }
    drop(announced);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut half = TcpStream::connect(at).await.unwrap();
    half.write_all(post("/x", 20_000, 19_999).as_bytes())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    // No body, no memory for one: such a request is answered.
    let from = std::time::Instant::now();
    assert_eq!(status(&ask(at, LAST).await), "200");
    assert!(from.elapsed() < Duration::from_secs(1));
    drop(half);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(status(&ask(at, &post("/x", 20_000, 20_000)).await), "200");

    // One that has stopped gives way, and is told why, and that it may try
    // again.
    let mut stopped = TcpStream::connect(at).await.unwrap();
    stopped
        .write_all(post("/x", 20_000, 19_999).as_bytes())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(status(&ask(at, &post("/x", 20_000, 20_000)).await), "200");
    let mut told = String::new();
    stopped.read_to_string(&mut told).await.unwrap();
    assert_eq!(status(&told), "503");
    assert!(told.contains("\r\nRetry-After: 1\r\n"), "{told}");
    let counts = counters.read();
    assert_eq!((counts.bodies, counts.requests), (1, 1));
    task.abort();
}

/// The bytes of a body are held until its answer is worked out, and given
/// back after a panic.
#[tokio::test]
async fn a_body_is_held_until_the_service_is_done() {
    let limits = bodies(20_000, 20_000);
    let (at, _, task) = run(Waits::new(), |s| s.limits(limits), ApiOptions::default()).await;
    for _ in 0..3 {
        assert_eq!(
            status(&ask(at, &post("/panic", 20_000, 20_000)).await),
            "500"
        );
    }
    let mut gone = TcpStream::connect(at).await.unwrap();
    gone.write_all(post("/wait", 20_000, 20_000).as_bytes())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Its client goes; the service has the body still.
    drop(gone);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(status(&ask(at, &post("/x", 1, 1)).await), "503");
    assert_eq!(status(&ask(at, &get("/go")).await), "200");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(status(&ask(at, &post("/x", 1, 1)).await), "200");
    task.abort();
}

/// Answers with as many bytes as the path says, and counts its calls. With
/// `says` it says so before.
#[derive(Default)]
struct Sized {
    calls: Arc<AtomicUsize>,
    says: bool,
}

impl Sized {
    fn bytes(request: &Request) -> usize {
        let path = request.target()[1..].trim_end_matches("?x");
        path.parse().unwrap()
    }
}

impl Service for Sized {
    fn answer(&self, request: &Request, _: SocketAddr) -> Response {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let bytes = Sized::bytes(request);
        let mut r = Response::new(200);
        // In a buffer that is larger than it need be.
        r.body = Vec::with_capacity(2 * bytes);
        r.body.resize(bytes, b'y');
        r.send_body = request.method() != "HEAD";
        r
    }

    fn longest_answer(&self, request: &Request) -> Option<usize> {
        self.says.then(|| Sized::bytes(request))
    }
}

fn answers(answer: usize, answers: usize) -> Limits {
    Limits {
        answer,
        answers,
        ..Limits::default()
    }
}

#[tokio::test]
async fn an_answer_has_a_limit_to_the_byte() {
    let limits = answers(100_000, 100_000);
    let told = Arc::new(Mutex::new(Vec::new()));
    let tell = told.clone();
    let make = |s: Server<Sized>| {
        s.limits(limits)
            .lost_answers(move |a: &LostAnswer| tell.lock().unwrap().push(a.clone()))
    };
    let (at, counters, task) = run(Sized::default(), make, ApiOptions::default()).await;
    let head = ask(at, &get("/20000")).await.len() - 20_000;
    // One digit more in its length would be one byte more.
    let most = 100_000 - head;
    let whole = ask(at, &get(&format!("/{most}"))).await;
    assert_eq!((status(&whole), whole.len()), ("200", 100_000));
    assert!(whole[head..].bytes().all(|b| b == b'y'));
    // Twice: it is told once.
    for _ in 0..2 {
        let long = ask(at, &get(&format!("/{}?x", most + 1))).await;
        assert_eq!(status(&long), "500", "{long}");
    }
    let counts = counters.read();
    assert_eq!((counts.long_answers, counts.refused()), (2, 0));
    let told = std::mem::take(&mut *told.lock().unwrap());
    let [told] = &told[..] else {
        std::panic!("{told:?}");
    };
    assert_eq!((told.bytes, told.since), (100_001, 1));
    assert_eq!(told.loss, Loss::TooLong { most: 100_000 });
    let said = format!("answer to GET /{} of {} not sent", most + 1, told.peer);
    assert!(told.to_string().starts_with(&said), "{told}");
    // The answers to a HEAD, and those around the first piece's size.
    let of = get("/50000").replace("GET", "HEAD");
    let head = ask(at, &of).await;
    assert!(head.contains("Content-Length: 50000\r\n") && head.ends_with("\r\n\r\n"));
    for n in (0..3).chain(16_200..16_500) {
        let answer = ask(at, &get(&format!("/{n}"))).await;
        let body = answer.split_once("\r\n\r\n").unwrap().1;
        assert_eq!(body.len(), n);
    }
    task.abort();
}

/// Reads nothing of an answer that the system cannot take whole.
async fn deaf(at: SocketAddr, bytes: usize) -> TcpStream {
    deaf_with(at, bytes, 4096).await
}

/// As [`deaf`], with a receive buffer of about `buffer` bytes: what the
/// system's buffers take of the answer, and so what the answer is paid for.
async fn deaf_with(at: SocketAddr, bytes: usize, buffer: u32) -> TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(buffer).unwrap();
    let mut c = socket.connect(at).await.unwrap();
    c.write_all(get(&format!("/{bytes}")).as_bytes())
        .await
        .unwrap();
    // Its beginning is there: the server holds the rest.
    timeout(Duration::from_secs(10), c.readable())
        .await
        .expect("an answer")
        .unwrap();
    c
}

/// More than a system's buffers take of one connection.
const BIG: usize = 20_000_000;

/// Has it told of lost answers.
type Lost = Arc<Mutex<Vec<LostAnswer>>>;

fn telling(server: Server<Sized>, lost: &Lost) -> Server<Sized> {
    let lost = lost.clone();
    server.lost_answers(move |a: &LostAnswer| lost.lock().unwrap().push(a.clone()))
}

/// So many bytes for all answers: one more waits a while and is told why;
/// one that goes gives them back; one that does not read gives way, and that
/// is counted and told.
#[tokio::test]
async fn all_answers_have_a_limit() {
    all_answers_have_a_limit_with(4096).await;
}

/// The same where the system's buffers take megabytes of the answer, as
/// Windows may: what moved pays for longer, and the one that gives way
/// gives way later. Before the test asked again until it did, this failed
/// with 503 where 200 was expected (4 MiB and more on Linux; Base #30 on
/// Windows).
#[tokio::test]
async fn all_answers_have_a_limit_where_the_buffers_take_megabytes() {
    all_answers_have_a_limit_with(4 << 20).await;
}

async fn all_answers_have_a_limit_with(buffer: u32) {
    // Room for one read of the longest, and a little.
    let limits = answers(BIG + 2000, 0);
    let lost = Lost::default();
    let make = |s: Server<Sized>| telling(s.limits(limits), &lost);
    let service = Sized {
        says: true,
        ..Sized::default()
    };
    let calls = service.calls.clone();
    let (at, counters, task) = run(service, make, ApiOptions::default()).await;
    let gone = deaf_with(at, BIG, buffer).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let from = std::time::Instant::now();
    let refused = ask(at, &get("/50000")).await;
    assert_eq!(status(&refused), "503");
    assert!(from.elapsed() >= Duration::from_secs(2));
    assert!(refused.contains("nothing was done"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(refused.contains("\r\nRetry-After: 1\r\n"), "{refused}");
    assert_eq!((counters.read().answers, counters.read().refused()), (1, 1));
    // There is room for a small one.
    assert_eq!(status(&ask(at, &get("/100")).await), "200");
    // One that waits has it as soon as it is there.
    let waits = tokio::spawn(async move { ask(at, &get("/50000")).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(gone);
    assert_eq!(waits.await.unwrap().matches('y').count(), 50_000);
    assert_eq!(counters.read().cut, 0);

    let before = crate::io::SENT.with(|all| all.get());
    let mut slow = deaf_with(at, BIG, buffer).await;
    let peer = slow.local_addr().unwrap();
    // What the buffers took pays for up to four seconds, and two are given:
    // a system may take more of it as time goes (Windows does), so how long
    // it is cannot be told here. The one that waits is told 503 after 2 s,
    // so it asks again until the slow one has given way. It may keep the
    // room for as long as the system takes its bytes at the least rate
    // (16 kB a second), and for 4 + 2 s after the last that it took, with
    // the ask that sees it (2 s) and a margin: past either, that is a
    // fault, and what is said is what the server sent and when it last did.
    let begun = std::time::Instant::now();
    let (mut seen, mut last) = (0, begun);
    loop {
        let answer = ask(at, &get("/50000")).await;
        if status(&answer) == "200" {
            break;
        }
        assert_eq!(status(&answer), "503", "{answer}");
        let (now, sent) = (
            std::time::Instant::now(),
            crate::io::SENT.with(|all| all.get()) - before,
        );
        if sent > seen {
            (seen, last) = (sent, now);
        }
        let (waited, idle) = (now - begun, now - last);
        let buys = Duration::from_secs((sent / 16_384) as u64);
        assert!(
            idle < Duration::from_secs(12),
            "the slow one did not give way: the server sent {sent} bytes, none \
             in the last {idle:?}, and it has been {waited:?}"
        );
        assert!(
            waited < buys + Duration::from_secs(12),
            "the slow one did not give way: the server sent {sent} bytes, \
             which buy {buys:?} at the least rate, and it has been {waited:?}"
        );
    }
    let mut got = Vec::new();
    let _ = slow.read_to_end(&mut got).await;
    assert!(got.len() < BIG, "{}", got.len());
    assert_eq!(counters.read().cut, 1);
    let lost = lost.lock().unwrap();
    assert_eq!((lost.len(), lost[0].peer), (1, peer));
    let Loss::GaveWay { sent } = lost[0].loss else {
        std::panic!("{lost:?}");
    };
    assert!(sent > 0 && sent < BIG, "{sent}");
    task.abort();
}

/// With room for all, one that reads nothing is given up all the same, and
/// said; one that reads slowly, but over the least rate, has it whole.
#[tokio::test]
async fn an_answer_is_cut_only_when_it_is_too_slow() {
    let limits = answers(BIG + 1000, 5 * BIG);
    let lost = Lost::default();
    let make = |s: Server<Sized>| telling(s.limits(limits), &lost);
    let (at, counters, task) = run(Sized::default(), make, ApiOptions::default()).await;
    let mut slow = deaf(at, BIG).await;
    // Some 40 kB a second for 12 seconds.
    let honest = tokio::spawn(async move {
        let mut c = deaf(at, 480_000).await;
        let mut got = 0;
        let mut buf = [0; 2000];
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            match c.read(&mut buf).await.unwrap() {
                0 => return got,
                n => got += n,
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(9800)).await;
    let mut got = Vec::new();
    let _ = slow.read_to_end(&mut got).await;
    assert!(got.len() < BIG, "{}", got.len());
    assert!(honest.await.unwrap() > 480_000);
    assert_eq!(counters.read().cut, 1);
    let lost = lost.lock().unwrap();
    assert!(
        matches!(
            lost[..],
            [LostAnswer {
                loss: Loss::TooSlow { .. },
                ..
            }]
        ),
        "{lost:?}"
    );
    task.abort();
}

/// A service that says how long its answers to changes may be: as long as
/// the path says, and that it makes one so much longer after `+`.
struct Says(AtomicUsize);

impl Service for Says {
    fn answer(&self, request: &Request, _: SocketAddr) -> Response {
        self.0.fetch_add(1, Ordering::SeqCst);
        let parts = request.target()[1..].split('+');
        let mut r = Response::new(201);
        r.headers.push(("Location", "/made".into()));
        r.headers.push(("Content-Type", "text/plain".into()));
        r.body = vec![b'y'; parts.map(|n| n.parse::<usize>().unwrap()).sum()];
        r
    }

    fn longest_answer(&self, request: &Request) -> Option<usize> {
        request.target()[1..].split('+').next()?.parse().ok()
    }
}

/// What changes something is done only if its answer can be sent: with no
/// room it is 503, and with an answer that can be too long 413, and the
/// service was not asked. A change that was made is told, whatever its
/// answer.
#[tokio::test]
async fn nothing_is_changed_without_room_for_the_answer() {
    // 100 kB for changes: one answer of the longest.
    let limits = Limits {
        handlers: 2,
        answer_to_change: 30_000,
        ..answers(100_000, 200_000)
    };
    let service = Says(AtomicUsize::new(0));
    let (at, counters, task) = run(service, |s| s.limits(limits), ApiOptions::default()).await;
    let of = |method: &str, target: &str| post(target, 0, 0).replacen("POST", method, 1);
    let made = ask(at, &of("POST", "/90000")).await;
    let body = made.split_once("\r\n\r\n").unwrap().1;
    assert_eq!((status(&made), body.len()), ("201", 90_000));

    let long = ask(at, &of("POST", "/99000")).await;
    assert_eq!(status(&long), "413", "{long}");
    assert!(long.contains("nothing was done"));
    assert_eq!(counters.read().long_answers, 1);

    // Longer than it said: the client is told that it was made, and where.
    let longer = ask(at, &of("PUT", "/20000+5000")).await;
    assert_eq!(status(&longer), "201", "{longer}");
    assert!(longer.contains("\r\nLocation: /made\r\n"), "{longer}");
    assert!(longer.contains("\r\nContent-Length: 0\r\n") && !longer.contains("Content-Type"));
    assert_eq!(counters.read().long_answers, 2);
    task.abort();
}

/// Reads that take all that is for them keep no change out. Nor is anything
/// done for one that finds no room, a read included.
#[tokio::test]
async fn reads_do_not_keep_changes_out() {
    let limits = answers(BIG + 1000, 0);
    let service = Sized::default();
    let calls = service.calls.clone();
    let (at, counters, task) = run(service, |s| s.limits(limits), ApiOptions::default()).await;
    let _deaf = deaf(at, BIG).await;
    // It waits, and holds up nobody but other reads.
    let read = tokio::spawn(async move { ask(at, &get("/50000")).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let from = std::time::Instant::now();
    for method in ["POST", "PUT", "PATCH", "DELETE", "X-ODD"] {
        let ok = ask(at, &post("/2000", 0, 0).replacen("POST", method, 1)).await;
        assert_eq!(status(&ok), "200", "{method}");
    }
    assert!(from.elapsed() < Duration::from_secs(1));
    assert_eq!(status(&read.await.unwrap()), "503");
    assert_eq!(calls.load(Ordering::SeqCst), 6);
    assert_eq!(counters.read().answers, 1);
    task.abort();
}

/// An upgrade carries no body: its bytes would be the program's from there,
/// counted by nobody.
#[tokio::test]
async fn an_upgrade_has_no_body() {
    let (at, service, task) = listen(ApiOptions::default()).await;
    let body = "x".repeat(262_144);
    let head = format!(
        "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\n{UPGRADE}Content-Length: 262144\r\n\r\n{body}"
    );
    assert_eq!(status(&ask(at, &head).await), "400");
    assert_eq!(service.upgraded.load(Ordering::Relaxed), 0);
    task.abort();
}

/// An answer arrives though its client sent more than was read, and goes on
/// sending: closed at once, the system would reset the connection, and
/// (Windows at once, others while it is on its way) drop the answer.
#[tokio::test]
async fn the_last_answer_arrives() {
    let (at, _, task) = run(Counting::default(), |s| s, ApiOptions::default()).await;
    // For a read only what is unread counts; for a change it waits anyway.
    let extra = "z".repeat(30_000);
    for head in [
        post("/x", 2, 2),
        post("/x", 2, 2) + &extra,
        get("/x") + &extra,
    ] {
        for _ in 0..5 {
            let mut c = TcpStream::connect(at).await.unwrap();
            c.write_all(head.as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            let mut out = Vec::new();
            c.read_to_end(&mut out).await.expect("no reset");
            assert!(out.starts_with(b"HTTP/1.1 "));
            // A reset would have it fail from the second on.
            for _ in 0..3 {
                c.write_all(b"more").await.expect("no reset");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
    task.abort();
}

/// A change whose client goes while it waits for its turn is made all the
/// same (docs/design/http-tls.md says so): that a client has ended its side
/// does not say that it no longer reads.
#[tokio::test]
async fn a_change_is_made_though_its_client_went() {
    let service = Arc::new(Waits::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let server = Server::new(ApiOptions::default(), service.clone()).handlers(1);
    let task = tokio::spawn(server.serve(listener));
    let waiting = tokio::spawn(async move { ask(at, &get("/wait")).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut gone = TcpStream::connect(at).await.unwrap();
    gone.write_all(post("/go", 0, 0).as_bytes()).await.unwrap();
    drop(gone);
    tokio::time::sleep(Duration::from_millis(50)).await;
    // The one place is `/wait`'s until somebody says so.
    service.tell.lock().unwrap().send(()).unwrap();
    assert_eq!(status(&waiting.await.unwrap()), "200");
    tokio::time::sleep(Duration::from_millis(100)).await;
    // `/go` was called: what it says is there for the next.
    assert_eq!(status(&ask(at, &get("/wait")).await), "200");
    task.abort();
}

/// Its seat is free for a client that comes back as soon as it has its
/// answer, while the old connection still waits for its end.
#[tokio::test]
async fn a_seat_is_free_when_its_answer_is_there() {
    let mut options = ApiOptions::default();
    options.seats.per_address = 1;
    let (at, _, task) = run(Counting::default(), |s| s, options).await;
    let mut old = Vec::new();
    for _ in 0..10 {
        let mut c = TcpStream::connect(at).await.unwrap();
        c.write_all(LAST.as_bytes()).await.unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).await.unwrap();
        assert_eq!(status(&out), "200");
        // Not closed on this side.
        old.push(c);
    }
    task.abort();
}

/// Who is told that a request is bad is not waited for, nor who has all of
/// the answer to a read.
#[tokio::test]
async fn the_end_waits_only_for_what_counts() {
    let (at, _, task) = run(Counting::default(), |s| s, ApiOptions::default()).await;
    let extra = "z".repeat(3000);
    for head in [
        "GET /x HTTP/1.1\r\n\r\n".to_string() + &extra,
        post("/x", 1_000_000, 3000),
        get("/x"),
    ] {
        let mut c = TcpStream::connect(at).await.unwrap();
        c.write_all(head.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out).await;
        // Windows drops the answer to one that was still sending: that is
        // the price of not waiting for who sends what is bad.
        let still_sending = head.len() > 1000;
        let lost = cfg!(windows) && still_sending && out.is_empty();
        assert!(out.starts_with(b"HTTP/1.1 ") || lost, "{head:.40}");
        // Closed: soon what is sent is answered with a reset.
        let mut more = 0;
        while c.write_all(b"more").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(20)).await;
            more += 1;
            assert!(more < 10, "{head:.40}");
        }
    }
    task.abort();
}

/// The review's: a connection that is waited for at its end holds its seat
/// from nobody, from its own address or another.
#[tokio::test]
async fn who_has_had_its_answer_holds_no_seat_from_others() {
    let mut options = ApiOptions::default();
    options.seats.total = 2;
    let make = |s: Server<Counting>| s.evictions(Duration::from_secs(60), 0);
    let (at, counters, task) = run(Counting::default(), make, options).await;
    let mut old = Vec::new();
    let from = std::time::Instant::now();
    for _ in 0..20 {
        let mut c = TcpStream::connect(at).await.unwrap();
        c.write_all(post("/x", 2, 2).as_bytes()).await.unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).await.unwrap();
        assert_eq!(status(&out), "200");
        old.push(c);
    }
    assert!(from.elapsed() < Duration::from_secs(1));
    assert_eq!((counters.read().seats, counters.read().evicted), (0, 0));
    task.abort();
}
