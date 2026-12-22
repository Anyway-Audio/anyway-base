// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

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
