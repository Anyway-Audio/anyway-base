// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

use super::*;
use crate::api::{ApiOptions, Server};
use crate::guard;
use crate::head::{Response, Secret};
use crate::hosts::HostList;
use crate::tls::Tls;
use crate::tls::tests::{Ca, NAME};
use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn client() -> Client {
    Client::new(|to| to.ip().is_loopback()).with_loopback()
}

/// A server that does as it is told: `each` gets the number of the
/// connection, from 0, and the connection.
struct Host {
    at: SocketAddr,
    connections: Arc<AtomicUsize>,
    /// Every request's text, in order.
    heard: Arc<Mutex<Vec<String>>>,
}

type Wire = (TcpStream, Arc<Mutex<Vec<String>>>);

async fn host<F, R>(each: F) -> Host
where
    F: Fn(usize, Wire) -> R + Send + 'static,
    R: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let heard = Arc::new(Mutex::new(Vec::new()));
    let (count, all) = (Arc::clone(&connections), Arc::clone(&heard));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let n = count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(each(n, (stream, Arc::clone(&all))));
        }
    });
    Host {
        at,
        connections,
        heard,
    }
}

/// One that answers each request on a connection with the same bytes, and
/// keeps the connection.
async fn answering(text: &str) -> Host {
    let text = text.to_string();
    host(move |_, mut wire| {
        let text = text.clone();
        async move {
            while hear(&mut wire).await {
                wire.0.write_all(text.as_bytes()).await.unwrap();
            }
        }
    })
    .await
}

/// Reads one request; false at the end.
async fn hear((stream, heard): &mut Wire) -> bool {
    let mut text = Vec::new();
    let mut byte = [0];
    loop {
        if let Some(end) = text.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8(text.clone()).unwrap();
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .map_or(0, |l| l.parse::<usize>().unwrap());
            if text.len() >= end + 4 + length {
                heard.lock().unwrap().push(head);
                return true;
            }
        }
        match stream.read(&mut byte).await {
            Ok(1) => text.push(byte[0]),
            _ => return false,
        }
    }
}

impl Host {
    fn url(&self, target: &str) -> Url {
        Url::at(Scheme::Http, self.at, target).unwrap()
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn heard(&self) -> Vec<String> {
        self.heard.lock().unwrap().clone()
    }
}

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Paging-Until: 5:0\r\n\r\n{}";

#[tokio::test]
async fn a_request_is_sent_as_it_should_be_and_its_answer_read() {
    let h = answering(OK).await;
    let mut told = Vec::new();
    let request = Request::new("PATCH", h.url("/x?y=1"))
        .header("Accept", "application/json")
        .body("application/json", b"{\"a\":1}".to_vec());
    let answer = client()
        .send_telling(request, |p| told.push(p))
        .await
        .unwrap();
    assert_eq!((answer.head.status, answer.body), (200, b"{}".to_vec()));
    assert_eq!(answer.head.get("x-paging-until"), Some("5:0"));
    assert_eq!(told, [Progress::Connected, Progress::FirstByte]);
    let port = h.at.port();
    assert_eq!(
        h.heard(),
        [format!(
            "PATCH /x?y=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept-Encoding: identity\r\n\
             Accept: application/json\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\
             Connection: close\r\n\r\n{{\"a\":1}}"
        )]
    );
    // A HEAD has no body, whatever its length says; a POST without one
    // says so.
    let head = Request::new("HEAD", h.url("/"));
    let long = answering("HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\n").await;
    client().send(head).await.unwrap();
    let head = Request::new("HEAD", long.url("/"));
    assert_eq!(client().send(head).await.unwrap().body, b"");
    client()
        .send(Request::new("POST", h.url("/")))
        .await
        .unwrap();
    assert!(
        h.heard()
            .last()
            .unwrap()
            .contains("\r\nContent-Length: 0\r\n")
    );
}

#[tokio::test]
async fn what_cannot_be_written_is_not_sent() {
    let h = answering(OK).await;
    let get = || Request::get(h.url("/"));
    for bad in [
        Request::new("get", h.url("/")),
        Request::new("GET /", h.url("/")),
        Request::new("", h.url("/")),
        Request::new("CONNECT", h.url("/")),
        get().header("X", "a\r\nY: b"),
        get().header("X", "a\nb"),
        get().header("X", "\u{e9}"),
        get().header("X", ""),
        get().header("X:", "a"),
        get().header("X Y", "a"),
        get().header("", "a"),
        get().header("Host", "other"),
        get().header("content-length", "5"),
        get().header("Transfer-Encoding", "chunked"),
        get().header("CONNECTION", "upgrade"),
        get().header("Authorization", "Bearer x"),
        get().header("Sec-WebSocket-Key", "x"),
        get().header("X", &"a".repeat(20_000)),
        get().body("text/plain\r\nX: y", Vec::new()),
        Request::get(Url::parse(&format!("ws://{}/", h.at)).unwrap()),
    ] {
        assert_eq!(
            client().send(bad.clone()).await,
            Err(Error::BadRequest),
            "{bad:?}"
        );
    }
    // A token in the clear: in its field, or in the address.
    let token = || Secret::new("abc.def".into());
    let in_url = Request::get(h.url("/x?access_token=abc"));
    for clear in [get().bearer(token()), in_url] {
        assert_eq!(client().send(clear.clone()).await, Err(Error::TokenInClear));
        assert!(!format!("{clear:?}").contains("abc"), "{clear:?}");
    }
    let ws = Url::parse(&format!("ws://{}/", h.at)).unwrap();
    let ws = Request::get(ws).bearer(token());
    assert_eq!(
        client().websocket(ws, &[]).await.unwrap_err(),
        Error::TokenInClear
    );
    assert_eq!(h.connections(), 0);
}

#[tokio::test]
async fn no_redirect_is_followed_and_a_large_answer_keeps_its_head() {
    let other = answering(OK).await;
    let to = format!(
        "HTTP/1.1 301 Moved\r\nLocation: http://{}/x/\r\nContent-Length: 0\r\n\r\n",
        other.at
    );
    let h = answering(&to).await;
    let answer = client().send(Request::get(h.url("/x"))).await.unwrap();
    assert_eq!(answer.head.status, 301);
    assert!(answer.head.get("Location").unwrap().ends_with("/x/"));
    assert_eq!((h.connections(), other.connections()), (1, 0));

    let h = answering(OK).await;
    let got = client().send(Request::get(h.url("/")).limit(1)).await;
    let Err(Error::TooLarge(head)) = got else {
        std::panic!("{got:?}")
    };
    assert_eq!(head.get("X-Paging-Until"), Some("5:0"));
}

#[tokio::test]
async fn every_wait_ends_with_the_calls_time() {
    // Nothing is ever said.
    let silent = host(|_, wire| async move {
        tokio::time::sleep(Duration::from_secs(60)).await;
        drop(wire);
    })
    .await;
    // A byte now and then, in the head or in the body, for ever.
    let slow = |text: &'static str| {
        host(move |_, mut wire| async move {
            for b in text.bytes().chain(std::iter::repeat(b'a')) {
                if wire.0.write_all(&[b]).await.is_err() {
                    break;
                }
                tokio::time::sleep(ms(5)).await;
            }
        })
    };
    let head = slow("HTTP/1.1 200 OK\r\nX: ").await;
    let body = slow("HTTP/1.1 200 OK\r\n\r\n").await;
    for h in [&silent, &head, &body] {
        let from = Instant::now();
        let got = client()
            .send(Request::get(h.url("/")).within(ms(300)))
            .await;
        assert_eq!(got, Err(Error::Timeout));
        assert!((ms(300)..ms(900)).contains(&from.elapsed()));
    }
    let ws = Url::parse(&format!("ws://{}/", silent.at)).unwrap();
    let got = client()
        .websocket(Request::get(ws).within(ms(200)), &[])
        .await;
    assert_eq!(got.unwrap_err(), Error::Timeout);
}

/// Says that a name has these addresses.
struct Says(Vec<SocketAddr>);

impl Names for Says {
    fn addresses<'a>(&'a self, _: &'a str, _: u16) -> Addresses<'a> {
        Box::pin(async { Ok(self.0.clone()) })
    }
}

/// One that never answers.
struct Mute;

impl Names for Mute {
    fn addresses<'a>(&'a self, _: &'a str, _: u16) -> Addresses<'a> {
        Box::pin(std::future::pending())
    }
}

#[tokio::test]
async fn only_an_address_that_is_admitted_is_called() {
    let h = answering(OK).await;
    let port = h.at.port();
    // A filter for the network, not for this machine.
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&asked);
    let lan = Client::new(move |to| {
        log.lock().unwrap().push(to.ip());
        !to.ip().is_loopback()
    })
    .with_loopback();
    let named = Url::parse(&format!("http://studio.example:{port}/")).unwrap();
    // A name that leads inside, an address, one written as IPv6, and one
    // that a URL carries.
    let inside = Arc::new(Says(vec![h.at, "[::ffff:127.0.0.1]:1".parse().unwrap()]));
    let mapped: SocketAddr = format!("[::ffff:127.0.0.1]:{port}").parse().unwrap();
    for (client, url) in [
        (lan.clone().with_names(inside), named.clone()),
        (
            lan.clone(),
            Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap(),
        ),
        (lan.clone(), named.clone().found_at(mapped)),
        (lan.clone(), h.url("/")),
    ] {
        assert_eq!(
            client.send(Request::get(url)).await,
            Err(Error::NotAdmitted)
        );
    }
    assert_eq!(h.connections(), 0);
    assert!(asked.lock().unwrap().iter().all(|ip| ip.is_ipv4()));

    // One that may be called: the name stays in `Host`, the port is the
    // URL's, and an address that does not answer is passed over.
    let two = Arc::new(Says(vec![
        "127.0.0.2:9".parse().unwrap(),
        "127.0.0.1:9".parse().unwrap(),
    ]));
    client()
        .with_names(two)
        .send(Request::get(named.clone()))
        .await
        .unwrap();
    client()
        .send(Request::get(named.clone().found_at(h.at)))
        .await
        .unwrap();
    let want = format!("\r\nHost: studio.example:{port}\r\n");
    assert!(
        h.heard().iter().all(|r| r.contains(&want)),
        "{:?}",
        h.heard()
    );
    assert_eq!(h.heard().len(), 2);

    // Nobody to ask, a `.local` name, a look-up without end.
    let get = |text: &str| Request::get(Url::parse(text).unwrap());
    let fault = |f| Err(Error::Name(f));
    let got = client().send(get("http://studio.example/")).await;
    assert_eq!(got, fault(NameFault::NoLookUp));
    let got = client().send(get("http://device.local/")).await;
    assert_eq!(got, fault(NameFault::LocalNotYet));
    assert_eq!(
        got.unwrap_err().to_string(),
        "its name can't be looked up yet (.local)"
    );
    let system = client().with_names(Arc::new(SystemNames));
    let got = system.send(get("http://device.local/")).await;
    assert_eq!(got, fault(NameFault::LocalNotYet));
    let got = client()
        .with_names(Arc::new(Says(Vec::new())))
        .send(get("http://a/"))
        .await;
    assert_eq!(got, fault(NameFault::Unknown));
    let mute = client().with_names(Arc::new(Mute));
    let got = mute.send(get("http://a/").within(ms(100))).await;
    assert_eq!(got, Err(Error::Timeout));
}

#[tokio::test]
async fn this_machine_is_not_reached_by_somebody_elses_url() {
    // The review of 37fd38e0: with the filter a listener has for its
    // peers, a PATCH that a registry could name was carried out by this
    // program's own API.
    let h = answering(OK).await;
    let port = h.at.port();
    let lan = || {
        let peers = crate::peers::PeerFilter::default();
        Client::new(move |to| peers.admits(to.ip()))
    };
    let patch = |url: Url| Request::new("PATCH", url).body("application/json", b"{}".to_vec());
    let urls = ["127.0.0.1", "127.1.2.3", "0.0.0.0", "[::1]", "[::]"]
        .map(|host| Url::parse(&format!("http://{host}:{port}/")).unwrap());
    for client in [lan(), Client::new(|_| true), lan().with_own_addresses()] {
        for url in &urls {
            let got = client.send(patch(url.clone())).await;
            assert_eq!(got, Err(Error::NotAdmitted), "{url}");
        }
        let name = Url::parse("http://studio.example/").unwrap().found_at(h.at);
        assert_eq!(client.send(patch(name)).await, Err(Error::NotAdmitted));
    }
    assert_eq!(h.connections(), 0);
    // Opened by name, the unspecified address stays closed.
    let open = Client::new(|_| true).with_loopback().with_own_addresses();
    open.send(patch(urls[0].clone())).await.unwrap();
    for url in [&urls[2], &urls[4]] {
        assert_eq!(open.send(patch(url.clone())).await, Err(Error::NotAdmitted));
    }

    // An address of this machine's own interfaces, where it has one.
    let own = reach::own_addresses().unwrap();
    let Some(ip) = own.into_iter().find(|ip| ip.is_ipv4() && !ip.is_loopback()) else {
        return;
    };
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(OK.as_bytes()).await.unwrap();
        let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
    });
    let url = Url::at(Scheme::Http, at, "/").unwrap();
    assert_eq!(
        lan().send(patch(url.clone())).await,
        Err(Error::NotAdmitted)
    );
    open.send(patch(url)).await.unwrap();
}

#[tokio::test]
async fn an_answer_is_heard_while_the_request_is_still_being_sent() {
    // It answers at once and reads nothing: the rest of 8 MB is never
    // taken. What it said is the answer, and not "I don't know".
    let h = host(|_, (mut stream, _)| async move {
        stream
            .write_all(b"HTTP/1.1 413 x\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
    })
    .await;
    let from = Instant::now();
    let mut s = Session::new(client(), h.url("/"));
    let put = Request::new("PUT", h.url("/")).body("text/plain", vec![b'x'; 8_000_000]);
    let answer = s.send(put.within(ms(3_000))).await.unwrap();
    assert_eq!(answer.head.status, 413);
    assert!(from.elapsed() < ms(1_500), "{:?}", from.elapsed());
    // Whatever the system took of it (Windows: all, at once): that
    // connection is not used again.
    assert!(!s.is_connected());

    // One that reads all of it, and answers while it does.
    let h = host(|_, (stream, _)| async move {
        let (mut from, mut to) = stream.into_split();
        to.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4000000\r\n\r\n")
            .await
            .unwrap();
        let mut nowhere = tokio::io::sink();
        let read = tokio::io::copy(&mut from, &mut nowhere);
        let big = vec![b'y'; 4_000_000];
        let (_, wrote) = tokio::join!(read, to.write_all(&big));
        wrote.unwrap();
    })
    .await;
    let put = Request::new("PUT", h.url("/")).body("text/plain", vec![b'x'; 8_000_000]);
    let answer = client().send(put.limit(4_000_000)).await.unwrap();
    assert_eq!(answer.body.len(), 4_000_000);
}

#[tokio::test]
async fn no_request_follows_a_body_on_its_connection() {
    // It refuses a body at once and reads on only later, and then takes the
    // body for its next request, which it answers too: that answer is not
    // the answer to the request after it. Whether a body went out whole
    // cannot be told from a socket: Windows takes 8 MB at once, and any
    // system a small one.
    for size in [10, 8_000_000] {
        let h = host(|n, (mut stream, _)| async move {
            let _ = stream.readable().await;
            if n > 0 {
                stream.write_all(OK.as_bytes()).await.unwrap();
                tokio::time::sleep(Duration::from_secs(60)).await;
                return;
            }
            let refused = b"HTTP/1.1 413 x\r\nContent-Length: 0\r\n\r\n";
            stream.write_all(refused).await.unwrap();
            tokio::time::sleep(ms(300)).await;
            let _ = stream
                .write_all(b"HTTP/1.1 400 the body\r\nContent-Length: 0\r\n\r\n")
                .await;
            tokio::time::sleep(Duration::from_secs(60)).await;
        })
        .await;
        let mut s = Session::new(client(), h.url("/"));
        let put = Request::new("PUT", h.url("/")).body("text/plain", vec![b'x'; size]);
        assert_eq!(s.send(put).await.unwrap().head.status, 413);
        assert!(!s.is_connected(), "{size}");
        let get = Request::get(h.url("/")).within(ms(3_000));
        let answer = s.send(get).await.unwrap();
        assert_eq!(answer.head.status, 200, "{size}");
        assert_eq!(h.connections(), 2);
        // One without a body is kept, as before.
        assert!(s.is_connected());
    }
}

#[tokio::test]
async fn what_waits_in_the_system_is_seen_before_a_connection_is_used_again() {
    // An answer nobody asked for (or a 408 to a connection that was idle)
    // comes while the caller works and does not yield: the runtime has not
    // seen it, and the next answer would have been that one.
    for more in [
        "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nforged",
        "HTTP/1.1 408 x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        // Its end alone.
        "",
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let (came, has_come) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut some = [0; 4096];
            let (mut one, _) = listener.accept().unwrap();
            let _ = one.read(&mut some).unwrap();
            one.write_all(OK.as_bytes()).unwrap();
            std::thread::sleep(ms(20));
            one.write_all(more.as_bytes()).unwrap();
            if more.is_empty() {
                one.shutdown(std::net::Shutdown::Write).unwrap();
            }
            came.send(()).unwrap();
            let (mut two, _) = listener.accept().unwrap();
            let _ = two.read(&mut some).unwrap();
            two.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntrue")
                .unwrap();
            let _ = two.read(&mut some);
        });
        let url = Url::at(Scheme::Http, at, "/").unwrap();
        let mut s = Session::new(client(), url.clone());
        s.send(Request::get(url.clone())).await.unwrap();
        // Without a yield, and however late a busy machine lets the server
        // write; then the time the system takes to hand it over.
        has_come.recv().unwrap();
        std::thread::sleep(ms(100));
        let answer = s.send(Request::get(url).within(ms(2_000))).await.unwrap();
        assert_eq!(answer.body, b"true", "{more}");
        drop(s);
        server.join().unwrap();
    }
}

#[tokio::test]
async fn nothing_secret_is_printed_and_no_size_is_too_much() {
    let moved = "HTTP/1.1 302 x\r\nLocation: https://a.example/?x=1;access_token=SECRET\r\n\
        Set-Cookie: a=SECRET\r\nX-Api-Key: SECRET\r\nContent-Length: 6\r\n\r\nSECRET";
    let h = answering(moved).await;
    let ws = Url::parse(&format!("ws://{}/?a=1&b;c", h.at)).unwrap();
    let request = Request::get(h.url("/"))
        .header("X-Api-Key", "SECRET")
        .header("Cookie", "SECRET");
    let mut printed = vec![format!("{request:?}")];
    printed.push(format!("{:?}", client().send(request.clone()).await));
    printed.push(format!("{:?}", client().send(request.limit(1)).await));
    printed.push(format!(
        "{:?}",
        client().websocket(Request::get(ws), &[]).await
    ));
    for text in &printed {
        assert!(
            !text.contains("SECRET") && text.contains("[hidden]"),
            "{text}"
        );
    }
    assert!(printed[2].starts_with("Err(TooLarge(") && printed[3].starts_with("Err(NotOpened("));
    // Half a token in the address is one, for a URL in the clear.
    let url = h.url("/x?a=1;access_token=abc");
    assert_eq!(
        client().send(Request::get(url)).await,
        Err(Error::TokenInClear)
    );

    // The largest there is, of time and of bytes.
    let to_end = "HTTP/1.1 200 OK\r\n\r\nabc";
    let h = host(move |_, mut wire| async move {
        hear(&mut wire).await;
        wire.0.write_all(to_end.as_bytes()).await.unwrap();
    })
    .await;
    let all = Request::get(h.url("/"))
        .within(Duration::MAX)
        .limit(usize::MAX);
    assert_eq!(client().send(all).await.unwrap().body, b"abc");
}

#[tokio::test]
async fn a_server_that_answers_before_it_has_read_all_is_heard() {
    let h = host(|_, (mut stream, _)| async move {
        let mut some = [0; 100];
        let _ = stream.read(&mut some).await;
        let _ = stream
            .write_all(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n")
            .await;
        let _ = stream.shutdown().await;
        // Reads on, so that no reset takes the answer away.
        let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
    })
    .await;
    let body = vec![b'x'; 4 << 20];
    let request = Request::new("POST", h.url("/")).body("text/plain", body);
    assert_eq!(client().send(request).await.unwrap().head.status, 413);
}

#[tokio::test]
async fn a_call_that_is_dropped_closes_its_connection() {
    let (told, mut gone) = tokio::sync::mpsc::channel(1);
    let h = host(move |_, mut wire| {
        let told = told.clone();
        async move {
            hear(&mut wire).await;
            // The end, and nothing before it.
            let end = wire.0.read(&mut [0]).await;
            told.send(matches!(end, Ok(0) | Err(_))).await.unwrap();
        }
    })
    .await;
    let call = tokio::spawn({
        let url = h.url("/");
        async move { client().send(Request::get(url)).await }
    });
    while h.heard().is_empty() {
        tokio::time::sleep(ms(2)).await;
    }
    call.abort();
    let end = tokio::time::timeout(ms(2_000), gone.recv()).await;
    assert_eq!(end, Ok(Some(true)));
}

#[tokio::test]
async fn a_session_keeps_its_connection_and_never_sends_a_change_twice() {
    let h = answering(OK).await;
    let mut s = Session::new(client(), h.url("/"));
    for _ in 0..3 {
        s.send(Request::get(h.url("/a"))).await.unwrap();
    }
    assert_eq!((h.connections(), h.heard().len()), (1, 3));
    assert!(!h.heard()[0].contains("Connection"));
    // A change gets a new connection each time.
    s.send(Request::new("DELETE", h.url("/b"))).await.unwrap();
    s.send(Request::new("DELETE", h.url("/b"))).await.unwrap();
    assert_eq!(h.connections(), 3);
    // Another host is another session's.
    let other = Url::at(Scheme::Http, "127.0.0.1:1".parse().unwrap(), "/").unwrap();
    assert_eq!(s.send(Request::get(other)).await, Err(Error::BadRequest));
    // One that asks to close is not kept.
    let closing =
        answering("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await;
    let mut c = Session::new(client(), closing.url("/"));
    c.send(Request::get(closing.url("/"))).await.unwrap();
    assert!(!c.is_connected());
    s.close().await;

    // A server that takes one request a connection and then hears the
    // next without an answer, as one that closes just then.
    let h = host(|_, mut wire| async move {
        hear(&mut wire).await;
        wire.0.write_all(OK.as_bytes()).await.unwrap();
        hear(&mut wire).await;
    })
    .await;
    let mut s = Session::new(client(), h.url("/"));
    s.send(Request::get(h.url("/1"))).await.unwrap();
    s.send(Request::get(h.url("/2"))).await.unwrap();
    let paths: Vec<String> = h.heard().iter().map(|r| r[4..6].to_string()).collect();
    assert_eq!(paths, ["/1", "/2", "/2"], "a GET goes once more");

    // One that hears a change and says nothing: once, and no more.
    let h = host(|n, mut wire| async move {
        while hear(&mut wire).await {
            if n > 0 {
                return;
            }
            wire.0.write_all(OK.as_bytes()).await.unwrap();
        }
    })
    .await;
    let mut s = Session::new(client(), h.url("/"));
    s.send(Request::get(h.url("/1"))).await.unwrap();
    let change = Request::new("PATCH", h.url("/2")).body("text/plain", b"x".to_vec());
    assert_eq!(s.send(change).await, Err(Error::Closed));
    assert_eq!(h.heard().len(), 2);
}

#[tokio::test]
async fn an_answer_that_nobody_asked_for_is_no_answer_to_the_next_question() {
    // The first answer comes with a second behind it: at once, or later.
    for later in [false, true] {
        let h = host(move |n, mut wire| async move {
            hear(&mut wire).await;
            let forged = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nforged";
            wire.0.write_all(OK.as_bytes()).await.unwrap();
            if n == 0 {
                if later {
                    tokio::time::sleep(ms(50)).await;
                }
                wire.0.write_all(forged.as_bytes()).await.unwrap();
            }
            hear(&mut wire).await;
        })
        .await;
        let mut s = Session::new(client(), h.url("/"));
        s.send(Request::get(h.url("/1"))).await.unwrap();
        tokio::time::sleep(ms(150)).await;
        let answer = s.send(Request::get(h.url("/2"))).await.unwrap();
        assert_eq!(answer.body, b"{}", "{later}");
        assert_eq!(h.connections(), 2);
    }
}

#[tokio::test]
async fn a_websocket_is_opened_only_as_it_was_asked_for() {
    // The example of RFC 6455 section 1.3.
    assert_eq!(
        accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    // What the server says, with `KEY` as it should be.
    async fn opened(says: &'static str, asked: &[&str]) -> Result<Opened, Error> {
        let h = host(move |_, mut wire| async move {
            hear(&mut wire).await;
            let text = wire.1.lock().unwrap()[0].clone();
            let key = text
                .lines()
                .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "));
            let says = says.replace("KEY", &accept(key.unwrap()));
            wire.0.write_all(says.as_bytes()).await.unwrap();
            hear(&mut wire).await;
        })
        .await;
        let url = Url::parse(&format!("ws://{}/x-nmos/ws", h.at)).unwrap();
        let got = client()
            .websocket(Request::get(url).within(ms(2_000)), asked)
            .await;
        let sent = &h.heard()[0];
        assert!(sent.starts_with("GET /x-nmos/ws HTTP/1.1\r\n"));
        assert!(!sent.contains("Origin") && !sent.contains("Connection: close"));
        got
    }
    let good = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: KEY\r\n\r\n\u{1}\u{2}";
    let o = opened(good, &[]).await.unwrap();
    assert_eq!((o.rest.as_slice(), o.protocol), (&[1u8, 2][..], None));
    let with = "HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: KEY\r\nSec-WebSocket-Protocol: b\r\n\r\n";
    let o = opened(with, &["a", "b"]).await.unwrap();
    assert_eq!(o.protocol.as_deref(), Some("b"));
    for (bad, asked) in [
        (with, &["a"][..]),
        (with, &[]),
        (
            "HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
            &[],
        ),
        (
            "HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            &[],
        ),
        (
            "HTTP/1.1 101 x\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: KEY\r\n\r\n",
            &[],
        ),
        (
            "HTTP/1.1 101 x\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: KEY\r\n\r\n",
            &[],
        ),
        (
            "HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: KEY\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
            &[],
        ),
        (
            "HTTP/1.1 200 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: KEY\r\nContent-Length: 0\r\n\r\n",
            &[],
        ),
        (
            "HTTP/1.1 302 Found\r\nLocation: ws://192.0.2.1/\r\nContent-Length: 0\r\n\r\n",
            &[],
        ),
    ] {
        let got = opened(bad, asked).await;
        assert!(matches!(got, Err(Error::NotOpened(_))), "{bad}: {got:?}");
    }
    // Not asked for, 101 is no answer; and only a GET of ws opens one.
    let h = answering("HTTP/1.1 101 x\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n").await;
    assert_eq!(
        client().send(Request::get(h.url("/"))).await,
        Err(Error::Unreadable)
    );
    let ws = Url::parse(&format!("ws://{}/", h.at)).unwrap();
    for bad in [Request::get(h.url("/")), Request::new("POST", ws.clone())] {
        assert_eq!(
            client().websocket(bad, &[]).await.unwrap_err(),
            Error::BadRequest
        );
    }
    let got = client().websocket(Request::get(ws), &["a\r\nb"]).await;
    assert_eq!(got.unwrap_err(), Error::BadRequest);
}

#[tokio::test]
async fn another_programs_websocket_is_opened() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::{Message, protocol::Role};
    let h = host(|_, (stream, _)| async move {
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        ws.send(Message::text("first")).await.unwrap();
        let echo = ws.next().await.unwrap().unwrap();
        ws.send(echo).await.unwrap();
    })
    .await;
    let url = Url::parse(&format!("ws://{}/", h.at)).unwrap();
    let o = client().websocket(Request::get(url), &[]).await.unwrap();
    let mut ws = WebSocketStream::from_partially_read(o.stream, o.rest, Role::Client, None).await;
    assert_eq!(ws.next().await.unwrap().unwrap(), Message::text("first"));
    ws.send(Message::text("again")).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap(), Message::text("again"));
}

/// This crate's own server under TLS, for `NAME`.
async fn secure(ca: &Ca) -> (SocketAddr, [u8; 32]) {
    let identity = ca.ecdsa(NAME);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let service = Arc::new(|r: &guard::Request, _: SocketAddr| {
        let mut answer = Response::new(200);
        answer.body = r.host().unwrap_or("").as_bytes().to_vec();
        answer
    });
    let options = ApiOptions {
        hosts: HostList::of([NAME]),
        ..ApiOptions::default()
    };
    let tls = Tls::new(vec![identity]).unwrap();
    tokio::spawn(Server::new(options, service).tls(tls).serve(listener));
    // Its key, as somebody reads it off the device.
    let seen = crate::tls::tests::connect(at, ca.client()).await.unwrap();
    let certificate = seen.get_ref().1.peer_certificates().unwrap()[0].clone();
    let parsed = rustls::server::ParsedCertificate::try_from(&certificate).unwrap();
    let key = ring::digest::digest(&ring::digest::SHA256, &parsed.subject_public_key_info());
    (at, key.as_ref().try_into().unwrap())
}

#[tokio::test]
async fn under_tls_only_who_the_operator_named_is_believed() {
    let ca = Ca::new();
    let (at, key) = secure(&ca).await;
    let port = at.port();
    let url = |host: &str| {
        Url::parse(&format!("https://{host}:{port}/"))
            .unwrap()
            .found_at(at)
    };
    let with = |trust: Trust| client().with_trust(&trust).unwrap();
    let roots = || Trust::none().roots(ca.pem().as_bytes());
    let get = |host: &str| Request::get(url(host)).bearer(Secret::new("t".into()));

    let trusting = with(roots());
    let answer = trusting.send(get(NAME)).await.unwrap();
    assert_eq!(answer.body, format!("{NAME}:{port}").as_bytes());
    // One handshake for many requests.
    let mut s = Session::new(trusting.clone(), url(NAME));
    for _ in 0..30 {
        s.send(get(NAME)).await.unwrap();
    }
    assert!(s.is_connected());
    // Another name, though its address is right; another authority; and
    // nobody.
    let refused = Err(Error::Certificate);
    assert_eq!(trusting.send(get("other.example")).await, refused);
    let other = Trust::none().roots(Ca::new().pem().as_bytes());
    assert_eq!(with(other).send(get(NAME)).await, refused);
    assert_eq!(client().send(get(NAME)).await, Err(Error::NoTls));
    // An address: the certificate must be for it.
    let by_ip = Request::get(Url::parse(&format!("https://127.0.0.1:{port}/")).unwrap());
    assert_eq!(trusting.send(by_ip).await, refused);

    // A key pinned: enough by itself; and where one is pinned, no other
    // key is taken, whoever signed it. It is for its host alone.
    let pinned = with(Trust::none().pin(NAME, key).unwrap());
    pinned.send(get(NAME)).await.unwrap();
    assert_eq!(pinned.send(get("other.example")).await, refused);
    let wrong = with(roots().pin(NAME, [7; 32]).unwrap());
    assert_eq!(wrong.send(get(NAME)).await, refused);
    let both = roots().pin(NAME, [7; 32]).unwrap().pin(NAME, key).unwrap();
    with(both).send(get(NAME)).await.unwrap();
    // Nothing to trust, or nonsense, is no trust.
    for bad in [Trust::none(), Trust::none().roots(b"nonsense")] {
        assert!(client().with_trust(&bad).is_err());
    }
    let nonsense = Trust::none().roots(b"nonsense").pin(NAME, key).unwrap();
    assert!(client().with_trust(&nonsense).is_err());
    for bad in ["", "a:80", "a b", "https://a"] {
        assert!(Trust::none().pin(bad, key).is_err(), "{bad}");
    }

    // No TLS where it was asked for.
    let clear = answering(OK).await;
    let url = Url::parse(&format!("https://{NAME}/"))
        .unwrap()
        .found_at(clear.at);
    let got = trusting.send(Request::get(url).within(ms(500))).await;
    assert!(
        matches!(
            got,
            Err(Error::Certificate | Error::Closed | Error::Timeout)
        ),
        "{got:?}"
    );
}

#[tokio::test]
async fn every_connection_under_tls_looks_at_the_certificate() {
    // No session is taken up again: it would be kept by the name alone.
    let ca = Ca::new();
    let acceptor = crate::tls::tests::acceptor(&Tls::new(vec![ca.ecdsa(NAME)]).unwrap());
    let kinds = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&kinds);
    let h = host(move |_, (stream, _)| {
        let (acceptor, log) = (acceptor.clone(), Arc::clone(&log));
        async move {
            let mut stream = acceptor.accept(stream).await.unwrap();
            let mut some = [0; 1000];
            let _ = stream.read(&mut some).await.unwrap();
            log.lock()
                .unwrap()
                .push(stream.get_ref().1.handshake_kind().unwrap());
            stream.write_all(OK.as_bytes()).await.unwrap();
            let _ = stream.shutdown().await;
        }
    })
    .await;
    let trusting = client()
        .with_trust(&Trust::none().roots(ca.pem().as_bytes()))
        .unwrap();
    let url = Url::parse(&format!("https://{NAME}/")).unwrap();
    for _ in 0..3 {
        let get = Request::get(url.clone().found_at(h.at));
        trusting.send(get).await.unwrap();
    }
    let kinds = kinds.lock().unwrap();
    assert_eq!(kinds.len(), 3);
    assert!(
        kinds.iter().all(|k| *k == rustls::HandshakeKind::Full
            || *k == rustls::HandshakeKind::FullWithHelloRetryRequest),
        "{kinds:?}"
    );
}

#[tokio::test]
async fn an_answer_cut_off_under_tls_is_not_a_short_one() {
    // With no length, the end of the connection is the end of the body:
    // under TLS only when TLS says so.
    let ca = Ca::new();
    for clean in [true, false] {
        let acceptor = crate::tls::tests::acceptor(&Tls::new(vec![ca.ecdsa(NAME)]).unwrap());
        let h = host(move |_, (stream, _)| {
            let acceptor = acceptor.clone();
            async move {
                let mut stream = acceptor.accept(stream).await.unwrap();
                let mut some = [0; 1000];
                let _ = stream.read(&mut some).await.unwrap();
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\n\r\nhalf")
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
                if clean {
                    stream.shutdown().await.unwrap();
                } else {
                    stream.get_mut().0.shutdown().await.unwrap();
                }
            }
        })
        .await;
        let trusting = client()
            .with_trust(&Trust::none().roots(ca.pem().as_bytes()))
            .unwrap();
        let url = Url::parse(&format!("https://{NAME}/"))
            .unwrap()
            .found_at(h.at);
        let got = trusting.send(Request::get(url)).await;
        if clean {
            assert_eq!(got.unwrap().body, b"half");
        } else {
            assert_eq!(got, Err(Error::Closed));
        }
    }
}
