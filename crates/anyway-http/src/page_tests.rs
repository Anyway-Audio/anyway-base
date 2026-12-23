// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The web listener's connection, as raw bytes over an in-memory pipe, and
//! its Host and Origin policy, case by case.

use super::*;
use futures_util::{SinkExt, StreamExt};
use std::panic;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::time::timeout;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::{Bytes, Message};

/// The subprotocol of the program these tests stand in for (Anyway
/// Control's OCP.1 over WebSocket), and the one it has reserved.
const SUBPROTOCOL: &str = "AES70-OCP.1";
const RESERVED: (&str, &str) = (
    "x-anyway-ocp1-tls",
    "secure page sessions are not built yet",
);

/// What a program does with an [`Upgrade`]: the WebSocket handshake on
/// its stream, with the subprotocol echoed when it was offered and the
/// policy headers added, within the options' response time.
async fn finish<S>(u: Upgrade<S>, options: &WebOptions) -> Option<WebSocketStream<Replay<S>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let protocol = u.protocol;
    let callback = move |_: &Request, mut response: Response| {
        let h = response.headers_mut();
        if protocol {
            h.insert(
                "sec-websocket-protocol",
                HeaderValue::from_static(SUBPROTOCOL),
            );
        }
        for (name, value) in UPGRADE_HEADERS {
            h.insert(name, HeaderValue::from_static(value));
        }
        Ok::<Response, ErrorResponse>(response)
    };
    let handshake = tokio_tungstenite::accept_hdr_async(u.stream, callback);
    let ws = match timeout(options.response_timeout, handshake).await {
        Ok(Ok(ws)) => Some(ws),
        _ => None,
    };
    // The handshake is over, either way: the place goes back.
    drop(u.place);
    ws
}

/// One connection served to its end: the WebSocket when it was upgraded.
async fn serve<S>(stream: S, options: &WebOptions) -> Option<WebSocketStream<Replay<S>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    serve_origin(stream, options).await.map(|(ws, _)| ws)
}

/// As [`serve`], with the upgrade's `Origin`.
async fn serve_origin<S>(
    stream: S,
    options: &WebOptions,
) -> Option<(WebSocketStream<Replay<S>>, Option<String>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut u = super::serve(stream, options).await?;
    let origin = u.origin.take();
    finish(u, options).await.map(|ws| (ws, origin))
}

/// Every `Host` case: the value, accepted or not, and why.
const HOSTS: &[(&str, bool, &str)] = &[
    ("10.0.0.1", true, "RFC 1918 10/8"),
    ("10.255.255.255", true, "RFC 1918 10/8"),
    ("172.16.0.1", true, "RFC 1918 172.16/12"),
    ("172.31.255.255", true, "RFC 1918 172.16/12, its end"),
    ("172.15.255.255", false, "just below 172.16/12"),
    ("172.32.0.0", false, "just above 172.16/12"),
    ("192.168.0.1", true, "RFC 1918 192.168/16"),
    ("169.254.0.1", true, "IPv4 link-local"),
    ("127.0.0.1", true, "loopback"),
    ("127.0.0.1:8080", true, "a port"),
    ("127.0.0.1:65535", true, "the highest port"),
    ("127.0.0.1:1", true, "the lowest port"),
    ("127.255.0.9", true, "all of 127/8"),
    ("192.0.2.1", false, "a public address (documentation)"),
    ("198.51.100.7:80", false, "a public address with a port"),
    ("203.0.113.9", false, "a public address"),
    (
        "100.64.0.1",
        false,
        "shared address space (RFC 6598) is not RFC 1918",
    ),
    ("0.0.0.0", false, "the unspecified address"),
    ("255.255.255.255", false, "broadcast"),
    ("[::1]", true, "IPv6 loopback"),
    ("[::1]:80", true, "IPv6 loopback with a port"),
    ("[fe80::1]", true, "IPv6 link-local"),
    ("[febf::1]", true, "IPv6 link-local, its end"),
    ("[fec0::1]", false, "past fe80::/10"),
    ("[fc00::1]", true, "IPv6 unique local"),
    (
        "[fd12:3456::1]:65080",
        true,
        "IPv6 unique local with a port",
    ),
    (
        "[2001:db8::1]",
        false,
        "a public IPv6 address (documentation)",
    ),
    (
        "[::ffff:10.0.0.1]",
        false,
        "IPv4-mapped: not plainly one of the forms",
    ),
    ("[::ffff:a00:1]", false, "IPv4-mapped, in hex"),
    ("[FE80::1]", true, "hexadecimal digits in either case"),
    ("[fe80::1%25eth0]", false, "a zone, percent-encoded"),
    ("[fe80::1%eth0]", false, "a zone"),
    ("[::1", false, "no closing bracket"),
    ("[::1]x", false, "text after the bracket"),
    ("[::1]:", false, "an empty port"),
    ("::1", false, "IPv6 without brackets"),
    ("[]", false, "empty brackets"),
    ("localhost", true, "localhost"),
    ("localhost:65080", true, "localhost with a port"),
    ("localhost.", false, "a trailing dot"),
    ("LOCALHOST", true, "host names are case-insensitive"),
    ("a.localhost", false, "only localhost itself"),
    ("engine.local", true, "a .local name"),
    ("amp-1.local:80", true, "a .local name with a port"),
    ("a.b.local", true, "a .local name of three labels"),
    (
        "127.0.0.1.local",
        true,
        "a .local name (its labels are only labels)",
    ),
    ("engine.local.", false, "a trailing dot"),
    ("Engine.local", true, "host names are case-insensitive"),
    ("engine.LOCAL", true, "host names are case-insensitive"),
    ("local", false, "no label before .local"),
    (".local", false, "an empty label"),
    ("a..local", false, "an empty label"),
    ("-a.local", false, "a label starting with a hyphen"),
    ("a-.local", false, "a label ending with a hyphen"),
    ("a_b.local", false, "an underscore"),
    ("evil.example", false, "a name not listed"),
    (
        "10.0.0.1.evil.com",
        false,
        "an address-like start of a public name",
    ),
    ("10.0.0.1@evil.com", false, "user information"),
    ("user@10.0.0.1", false, "user information"),
    (
        "user:pass@10.0.0.1",
        false,
        "user information with a password",
    ),
    ("2130706433", false, "127.0.0.1 as one decimal number"),
    ("0x7f.1", false, "hexadecimal and short form"),
    ("0x7f000001", false, "127.0.0.1 as one hexadecimal number"),
    (
        "0X7F000001",
        false,
        "upper-case hexadecimal, still a number",
    ),
    ("0X7F.1", false, "upper-case hexadecimal and short form"),
    ("[FE80::1%25ETH0]", false, "a zone, in upper case"),
    ("ENGINE.LOCAL.", false, "a trailing dot, in upper case"),
    ("0177.0.0.1", false, "an octal part"),
    ("127.0.0.01", false, "a leading zero"),
    ("127.1", false, "the short form"),
    ("127.0.0.1.", false, "a trailing dot"),
    ("127.0.0.256", false, "a part over 255"),
    ("127.0.0", false, "three parts"),
    ("127.0.0.1.2", false, "five parts"),
    ("1.2.3.4.5.local", true, "a .local name"),
    ("engine.1", false, "a numeric last label"),
    ("engine.0x1f", false, "a hexadecimal last label"),
    ("127.0.0.1:", false, "an empty port"),
    ("127.0.0.1:0", false, "port 0"),
    ("127.0.0.1:65536", false, "a port over 65535"),
    ("127.0.0.1:080", false, "a port with a leading zero"),
    ("127.0.0.1:+80", false, "a port with a sign"),
    ("127.0.0.1:80:80", false, "two ports"),
    (
        "127.0.0.1 ",
        false,
        "a space (the field's own spaces are trimmed first)",
    ),
    ("127.0.0.1/", false, "a path"),
    ("", false, "empty"),
    ("studio.example", true, "listed"),
    ("studio.example:8080", true, "listed, with a port"),
    ("STUDIO.example", true, "listed, in another case"),
    ("www.studio.example", false, "only the listed name itself"),
    ("192.0.2.7", true, "a listed literal"),
    ("[2001:db8::7]", true, "a listed IPv6 literal"),
];

fn listed() -> WebOptions {
    WebOptions::default()
        .allow_host("Studio.Example")
        .allow_host("192.0.2.7")
        .allow_host("[2001:db8::7]")
}

#[test]
fn every_host_case() {
    let options = listed();
    let mut wrong = Vec::new();
    for &(host, want, why) in HOSTS {
        if host_allowed(host, &HostRule::lan(&options.allowed_hosts)) != want {
            wrong.push(format!("{host:?}: expected {want} ({why})"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Every `Origin` case, with the list of [`listed`].
const ORIGINS: &[(&str, bool, &str)] = &[
    ("http://127.0.0.1", true, "loopback"),
    ("http://127.0.0.1:8080", true, "a port"),
    ("http://192.168.0.1", true, "RFC 1918"),
    ("http://[fe80::1]:65080", true, "IPv6 link-local"),
    ("http://engine.local", true, ".local"),
    ("http://localhost:3000", true, "localhost"),
    ("http://studio.example", true, "listed"),
    (
        "https://127.0.0.1",
        false,
        "https (cannot reach ws:// anyway)",
    ),
    ("HTTP://127.0.0.1", false, "an upper-case scheme"),
    ("ws://127.0.0.1", false, "not http"),
    ("file://", false, "a file"),
    ("http://", false, "no host"),
    ("http://127.0.0.1/", false, "a path"),
    ("http://127.0.0.1/page", false, "a path"),
    ("http://user@127.0.0.1", false, "user information"),
    ("http://10.0.0.1.evil.com", false, "a public name"),
    ("http://10.0.0.1@evil.com", false, "user information"),
    ("http://evil.example", false, "a name not listed"),
    ("http://2130706433", false, "an address as one number"),
    ("http://0x7f.1", false, "hexadecimal"),
    ("http://engine.local.", false, "a trailing dot"),
    ("http://192.0.2.1", false, "a public address"),
    ("null", false, "null, not allowed by default"),
    ("NULL", false, "not null, not http"),
    ("", false, "empty"),
];

#[test]
fn every_origin_case_on_the_local_network() {
    let mut options = listed();
    options.origin_policy = OriginPolicy::LocalNetwork;
    let mut wrong = Vec::new();
    for &(origin, want, why) in ORIGINS {
        if origin_allowed(origin, "127.0.0.1:65080", &options) != want {
            wrong.push(format!("{origin:?}: expected {want} ({why})"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    let mut null_ok = listed();
    null_ok.origin_policy = OriginPolicy::LocalNetwork;
    null_ok.allow_null_origin = true;
    assert!(origin_allowed("null", "127.0.0.1", &null_ok));
    assert!(!origin_allowed("NULL", "127.0.0.1", &null_ok));
}

/// Each policy: (the request's Host, its Origin, accepted, why), with the
/// options of [`policy`].
const SAME_HOST: &[(&str, &str, bool, &str)] = &[
    (
        "127.0.0.1:65080",
        "http://127.0.0.1:65080",
        true,
        "the engine's own page",
    ),
    (
        "127.0.0.1",
        "http://127.0.0.1",
        true,
        "own page, port 80 implied on both",
    ),
    (
        "127.0.0.1",
        "http://127.0.0.1:80",
        true,
        "port 80 written in the Origin",
    ),
    (
        "127.0.0.1:80",
        "http://127.0.0.1",
        true,
        "port 80 written in the Host",
    ),
    (
        "engine.local:65080",
        "http://engine.local:65080",
        true,
        "own page by name",
    ),
    (
        "Engine.local:65080",
        "http://engine.local:65080",
        true,
        "names in any case",
    ),
    (
        "[::1]:65080",
        "http://[0:0::1]:65080",
        true,
        "the same IPv6 address",
    ),
    (
        "127.0.0.1:65080",
        "http://127.0.0.1:8080",
        false,
        "same host, another port",
    ),
    (
        "127.0.0.1:65080",
        "http://127.0.0.1",
        false,
        "same host, port 80",
    ),
    (
        "127.0.0.1:65080",
        "http://10.0.0.7:65080",
        false,
        "another private address (listed, but only Listed reads the list)",
    ),
    (
        "127.0.0.1:65080",
        "http://localhost:65080",
        false,
        "another name for the same machine",
    ),
    (
        "engine.local",
        "http://other.local",
        false,
        "another .local engine",
    ),
    (
        "127.0.0.1:65080",
        "http://studio.example",
        false,
        "a listed origin, not read under SameHost",
    ),
    ("127.0.0.1:65080", "https://127.0.0.1:65080", false, "https"),
    (
        "127.0.0.1:65080",
        "http://127.0.0.1:65080/",
        false,
        "a path",
    ),
    (
        "127.0.0.1:65080",
        "http://user@127.0.0.1:65080",
        false,
        "user information",
    ),
    (
        "127.0.0.1:65080",
        "http://127.0.0.1:065080",
        false,
        "a port not plainly written",
    ),
    ("127.0.0.1:65080", "null", false, "null, not allowed"),
];

const LISTED: &[(&str, &str, bool, &str)] = &[
    (
        "127.0.0.1:65080",
        "http://127.0.0.1:65080",
        true,
        "the engine's own page",
    ),
    (
        "127.0.0.1:65080",
        "http://10.0.0.7:65080",
        true,
        "a listed engine",
    ),
    (
        "127.0.0.1:65080",
        "http://studio.example",
        true,
        "a listed name, port 80 implied",
    ),
    (
        "127.0.0.1:65080",
        "http://STUDIO.example:80",
        true,
        "listed, in another case",
    ),
    (
        "127.0.0.1:65080",
        "http://10.0.0.7:8080",
        false,
        "a listed host on another port",
    ),
    (
        "127.0.0.1:65080",
        "http://10.0.0.8:65080",
        false,
        "a private address not listed",
    ),
    (
        "127.0.0.1:65080",
        "http://evil.example",
        false,
        "not listed",
    ),
    ("127.0.0.1:65080", "https://10.0.0.7:65080", false, "https"),
    ("127.0.0.1:65080", "null", false, "null, not allowed"),
];

const LOCAL_NETWORK: &[(&str, &str, bool, &str)] = &[
    (
        "127.0.0.1:65080",
        "http://127.0.0.1:65080",
        true,
        "the engine's own page",
    ),
    (
        "127.0.0.1:65080",
        "http://10.0.0.7:65080",
        true,
        "another private address",
    ),
    (
        "127.0.0.1:65080",
        "http://127.0.0.1:8080",
        true,
        "same host, another port",
    ),
    (
        "127.0.0.1:65080",
        "http://other.local",
        true,
        "another .local name",
    ),
    (
        "127.0.0.1:65080",
        "http://192.0.2.1",
        false,
        "a public address",
    ),
    (
        "127.0.0.1:65080",
        "http://evil.example",
        false,
        "a public name",
    ),
    ("127.0.0.1:65080", "null", false, "null, not allowed"),
];

fn policy(p: OriginPolicy) -> WebOptions {
    let mut o = WebOptions::default()
        .allow_origin("10.0.0.7:65080")
        .allow_origin("Studio.Example:80");
    o.origin_policy = p;
    o
}

#[test]
fn every_policy_case() {
    let mut wrong = Vec::new();
    for (p, table) in [
        (OriginPolicy::SameHost, SAME_HOST),
        (OriginPolicy::Listed, LISTED),
        (OriginPolicy::LocalNetwork, LOCAL_NETWORK),
    ] {
        let options = policy(p);
        for &(host, origin, want, why) in table {
            if origin_allowed(origin, host, &options) != want {
                wrong.push(format!(
                    "{p:?}: Host {host:?}, Origin {origin:?}: expected {want} ({why})"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // allow_null_origin is its own switch, under every policy.
    for p in [
        OriginPolicy::SameHost,
        OriginPolicy::Listed,
        OriginPolicy::LocalNetwork,
    ] {
        let mut o = policy(p);
        assert!(!origin_allowed("null", "127.0.0.1", &o));
        o.allow_null_origin = true;
        assert!(origin_allowed("null", "127.0.0.1", &o), "{p:?}");
    }
}

static INDEX: &[u8] = b"<!doctype html><title>Amp</title>";
static APP_JS: &[u8] = b"console.log(1)";
/// Not a real gzip stream: the listener does not look inside.
static APP_JS_GZ: &[u8] = b"\x1f\x8b gzip of app.js";
static WASM_GZ: &[u8] = b"\x1f\x8b gzip of app.wasm";

static FILES: &[File] = &[
    File::new("/index.html", "text/html; charset=utf-8", INDEX),
    File::new("/app.js", "text/javascript", APP_JS),
    File::gzip("/app.js", "text/javascript", APP_JS_GZ),
    File::gzip("/app.wasm", "application/wasm", WASM_GZ),
];

fn options() -> WebOptions {
    let mut o = WebOptions::new(FILES);
    o.ws_protocol = Some(SUBPROTOCOL);
    o.ws_reserved = Some(RESERVED);
    o
}

/// A parsed answer.
#[derive(Debug)]
struct Got {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Got {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn parse_answer(bytes: &[u8]) -> Got {
    let mut fields = [httparse::EMPTY_HEADER; 32];
    let mut r = httparse::Response::new(&mut fields);
    let httparse::Status::Complete(n) = r.parse(bytes).expect("an HTTP answer") else {
        panic!("a partial answer: {:?}", String::from_utf8_lossy(bytes));
    };
    Got {
        status: r.code.unwrap(),
        headers: r
            .headers
            .iter()
            .map(|h| {
                (
                    h.name.to_string(),
                    String::from_utf8(h.value.to_vec()).unwrap(),
                )
            })
            .collect(),
        body: bytes[n..].to_vec(),
    }
}

/// Sends `request` to a connection served with `options`, gives the answer
/// and whether the connection became a WebSocket.
async fn exchange(request: &[u8], options: WebOptions) -> (Got, bool) {
    let (mut ours, theirs) = duplex(1 << 16);
    let server = tokio::spawn(async move { serve(theirs, &options).await.is_some() });
    ours.write_all(request).await.unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    // An upgraded connection stays open: read until the head ends.
    loop {
        let n = ours.read(&mut buf).await.unwrap();
        out.extend_from_slice(&buf[..n]);
        if n == 0 {
            break;
        }
        if out.starts_with(b"HTTP/1.1 101") && out.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    // Closed: the server's linger ends at once.
    drop(ours);
    let upgraded = server.await.unwrap();
    (parse_answer(&out), upgraded)
}

async fn get(request: &str) -> Got {
    exchange(request.as_bytes(), options()).await.0
}

/// The headers every answer has.
fn common(g: &Got) {
    assert_eq!(g.header("connection"), Some("close"));
    assert_eq!(g.header("cache-control"), Some("no-cache"));
    assert_eq!(g.header("x-content-type-options"), Some("nosniff"));
    assert!(g.header("content-length").is_some());
    assert_eq!(g.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(
        g.header("cross-origin-resource-policy"),
        Some("same-origin")
    );
}

#[tokio::test]
async fn get_the_index_and_a_file() {
    for target in ["/", "/index.html", "/index.html?x=1"] {
        let g = get(&format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")).await;
        assert_eq!(g.status, 200, "{target}");
        common(&g);
        assert_eq!(g.header("content-type"), Some("text/html; charset=utf-8"));
        assert_eq!(g.header("content-length"), Some("33"));
        assert_eq!(
            g.header("content-security-policy"),
            Some(CONTENT_SECURITY_POLICY)
        );
        assert_eq!(g.header("content-encoding"), None);
        assert_eq!(g.body, INDEX);
    }
    let g = get("GET /app.js HTTP/1.1\r\nHost: engine.local:8080\r\n\r\n").await;
    assert_eq!((g.status, &g.body[..]), (200, APP_JS));
    assert_eq!(g.header("vary"), Some("Accept-Encoding"));
}

#[tokio::test]
async fn head_has_no_body() {
    let g = get("HEAD /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(g.status, 200);
    common(&g);
    assert_eq!(g.header("content-length"), Some("33"));
    assert!(g.body.is_empty());
    let g = get("HEAD /nothing HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(g.status, 404);
    assert!(g.body.is_empty());
}

#[tokio::test]
async fn not_found_and_exact_paths() {
    for target in [
        "/nothing",
        "/index.html/",
        "/INDEX.HTML",
        "/%69ndex.html",
        "//index.html",
        "/./index.html",
        "/../index.html",
        "/index.html%00",
    ] {
        let g = get(&format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")).await;
        assert_eq!(g.status, 404, "{target}");
        common(&g);
        assert_eq!(g.body, b"404 Not Found\n");
    }
    // No index in the table: / is 404.
    let (g, _) = exchange(
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        WebOptions::default(),
    )
    .await;
    assert_eq!(g.status, 404);
}

#[tokio::test]
async fn other_methods_are_405() {
    for method in [
        "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "CONNECT",
    ] {
        let g = get(&format!(
            "{method} /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        ))
        .await;
        assert_eq!(g.status, 405, "{method}");
        assert_eq!(g.header("allow"), Some("GET, HEAD"));
        common(&g);
    }
}

#[tokio::test]
async fn gzip_when_accepted() {
    let g = get(
        "GET /app.js HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip, deflate, br\r\n\r\n",
    )
    .await;
    assert_eq!(g.status, 200);
    assert_eq!(g.header("content-encoding"), Some("gzip"));
    assert_eq!(g.header("content-type"), Some("text/javascript"));
    assert_eq!(g.header("vary"), Some("Accept-Encoding"));
    assert_eq!(g.body, APP_JS_GZ);
    // Refused by q=0: the plain one.
    let g = get("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip;q=0, br\r\n\r\n")
        .await;
    assert_eq!(g.header("content-encoding"), None);
    assert_eq!(g.body, APP_JS);
    // Only the gzipped one exists.
    let g = get("GET /app.wasm HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: GZIP\r\n\r\n").await;
    assert_eq!(g.status, 200);
    assert_eq!(g.header("content-type"), Some("application/wasm"));
    assert_eq!(g.body, WASM_GZ);
    let g = get("GET /app.wasm HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: *\r\n\r\n").await;
    assert_eq!(g.status, 200);
    for refusal in [
        "",
        "Accept-Encoding: br\r\n",
        "Accept-Encoding: gzip;q=0.000\r\n",
        "Accept-Encoding: *, gzip;q=0\r\n",
    ] {
        let g = get(&format!(
            "GET /app.wasm HTTP/1.1\r\nHost: 127.0.0.1\r\n{refusal}\r\n"
        ))
        .await;
        assert_eq!(g.status, 406, "{refusal:?}");
        common(&g);
    }
}

#[tokio::test]
async fn host_rules_on_files() {
    let g = get("GET / HTTP/1.1\r\n\r\n").await;
    assert_eq!(g.status, 400, "HTTP/1.1 without Host");
    // No Host is no request, HTTP/1.0 too: a file is as much behind the
    // Host rule as anything else.
    let g = get("GET / HTTP/1.0\r\n\r\n").await;
    assert_eq!(g.status, 400, "HTTP/1.0 without Host");
    let g = get("GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n").await;
    assert_eq!(g.status, 200, "HTTP/1.0 with Host");
    let g = get("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: 127.0.0.1\r\n\r\n").await;
    assert_eq!(g.status, 400, "two Host fields");
    for host in [
        "evil.example",
        "10.0.0.1.evil.com",
        "192.0.2.1",
        "localhost.",
        "2130706433",
    ] {
        let g = get(&format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n")).await;
        assert_eq!(g.status, 403, "{host}");
        common(&g);
    }
    let g = get("GET / HTTP/1.1\r\nHost: LOCALHOST\r\n\r\n").await;
    assert_eq!(g.status, 200, "host names in any case");
    let g = get("GET / HTTP/1.1\r\nhOsT:   127.0.0.1  \r\n\r\n").await;
    assert_eq!(
        g.status, 200,
        "the field's name in any case, its spaces trimmed"
    );
    let (g, _) = exchange(b"GET / HTTP/1.1\r\nHost: studio.example\r\n\r\n", listed()).await;
    assert_eq!(
        g.status, 404,
        "listed: allowed (and that table has no index)"
    );
}

#[tokio::test]
async fn bad_requests_are_400() {
    for request in [
        "GARBAGE\r\n\r\n",
        "GET / HTTP/2.0\r\nHost: 127.0.0.1\r\n\r\n",
        "GET * HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        "GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        "GET / HTTP/1.1\r\nHost 127.0.0.1\r\n\r\n",
    ] {
        let g = get(request).await;
        assert_eq!(g.status, 400, "{request:?}");
        common(&g);
    }
}

#[tokio::test]
async fn a_head_too_large_is_431() {
    let mut request = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX: ".to_vec();
    request.resize(MAX_HEAD_BYTES + 100, b'a');
    let g = get(std::str::from_utf8(&request).unwrap()).await;
    assert_eq!(g.status, 431);
    // Exactly 8 KiB with its blank line is read.
    let mut request = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX: ".to_vec();
    request.resize(MAX_HEAD_BYTES - 4, b'a');
    request.extend_from_slice(b"\r\n\r\n");
    let g = get(std::str::from_utf8(&request).unwrap()).await;
    assert_eq!(g.status, 200);
    // Too many fields.
    let mut request = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n".to_string();
    for i in 0..MAX_HEADERS {
        request.push_str(&format!("X-{i}: 1\r\n"));
    }
    request.push_str("\r\n");
    let g = get(&request).await;
    assert_eq!(g.status, 431);
}

#[tokio::test(start_paused = true)]
async fn a_slow_head_is_408() {
    let (mut ours, theirs) = duplex(1 << 16);
    let options = options();
    let server = tokio::spawn(async move { serve(theirs, &options).await.is_some() });
    let started = tokio::time::Instant::now();
    // One byte every 100 ms: 50 bytes by the 5 s mark, no blank line.
    let request = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n";
    let writer = tokio::spawn(async move {
        for b in request {
            if ours.write_all(&[*b]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        ours
    });
    assert!(!server.await.unwrap());
    let elapsed = started.elapsed();
    assert!(
        elapsed >= HEAD_TIMEOUT && elapsed < HEAD_TIMEOUT + LINGER + Duration::from_millis(200),
        "{elapsed:?}"
    );
    let mut ours = writer.await.unwrap();
    let mut out = Vec::new();
    ours.read_to_end(&mut out).await.unwrap();
    let g = parse_answer(&out);
    assert_eq!(g.status, 408);
    common(&g);
}

#[tokio::test]
async fn a_client_that_closes_early_gets_nothing() {
    let (mut ours, theirs) = duplex(1 << 16);
    let options = options();
    let server = tokio::spawn(async move { serve(theirs, &options).await.is_some() });
    ours.write_all(b"GET / HTTP/1.1\r\nHo").await.unwrap();
    ours.shutdown().await.unwrap();
    assert!(!server.await.unwrap());
    let mut out = Vec::new();
    ours.read_to_end(&mut out).await.unwrap();
    assert!(out.is_empty());
}

/// An upgrade request with `extra` header lines.
fn upgrade(path: &str, extra: &str) -> Vec<u8> {
    format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:65080\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{extra}\r\n"
    )
    .into_bytes()
}

#[tokio::test]
async fn the_upgrade() {
    // RFC 6455 1.3's example key and answer; the subprotocol echoed.
    let (g, upgraded) = exchange(
        &upgrade(
            "/",
            "Origin: http://127.0.0.1:65080\r\nSec-WebSocket-Protocol: other, AES70-OCP.1\r\n",
        ),
        options(),
    )
    .await;
    assert_eq!(g.status, 101);
    assert!(upgraded);
    assert_eq!(
        g.header("sec-websocket-accept"),
        Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
    );
    assert_eq!(g.header("sec-websocket-protocol"), Some(SUBPROTOCOL));
    // No Origin (a program), no subprotocol offered: accepted, none echoed.
    let (g, upgraded) = exchange(&upgrade("/", ""), options()).await;
    assert_eq!((g.status, upgraded), (101, true));
    assert_eq!(g.header("sec-websocket-protocol"), None);
    // Origin null, allowed by the option.
    let mut null_ok = options();
    null_ok.allow_null_origin = true;
    let (g, _) = exchange(&upgrade("/", "Origin: null\r\n"), null_ok).await;
    assert_eq!(g.status, 101);
    // Another path, set in the options.
    let mut at = options();
    at.ws_path = "/ocp1";
    let (g, _) = exchange(&upgrade("/ocp1", ""), at.clone()).await;
    assert_eq!(g.status, 101);
    let (g, _) = exchange(&upgrade("/", ""), at).await;
    assert_eq!(g.status, 404);
}

#[tokio::test]
async fn upgrades_refused() {
    let cases: &[(&str, &str, u16)] = &[
        ("/", "Origin: http://evil.example\r\n", 403),
        ("/", "Origin: http://10.0.0.7:65080\r\n", 403),
        ("/", "Origin: http://127.0.0.1:8080\r\n", 403),
        ("/", "Origin: https://127.0.0.1\r\n", 403),
        ("/", "Origin: null\r\n", 403),
        ("/", "Origin: http://10.0.0.1@evil.com\r\n", 403),
        (
            "/",
            "Origin: http://127.0.0.1\r\nOrigin: http://127.0.0.1\r\n",
            400,
        ),
        ("/", "Sec-WebSocket-Protocol: other\r\n", 400),
        ("/index.html", "", 404),
    ];
    for &(path, extra, status) in cases {
        let (g, upgraded) = exchange(&upgrade(path, extra), options()).await;
        assert_eq!(g.status, status, "{extra:?}");
        assert!(!upgraded);
        common(&g);
    }
    let raw: &[(&str, u16)] = &[
        // Upgrade with another protocol beside websocket; two Upgrade
        // fields; a key whose padding is not canonical; two Connection
        // fields, the Upgrade token in the second; two version fields:
        // tungstenite would refuse each without an answer.
        (
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: h2c, websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            400,
        ),
        (
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            400,
        ),
        (
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAB==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            400,
        ),
        (
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: keep-alive\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            400,
        ),
        (
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Version: 13\r\n\r\n",
            426,
        ),
        // Version 8.
        (
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n",
            426,
        ),
        // No version.
        (
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            426,
        ),
        // No key; a bad key.
        (
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n",
            400,
        ),
        (
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: short\r\nSec-WebSocket-Version: 13\r\n\r\n",
            400,
        ),
        // No Connection: Upgrade.
        (
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            400,
        ),
        // HTTP/1.0; HEAD; a bad Host; no Host.
        (
            "GET / HTTP/1.0\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            400,
        ),
        (
            "HEAD / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            400,
        ),
        (
            "GET / HTTP/1.1\r\nHost: evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            403,
        ),
        (
            "GET / HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            400,
        ),
    ];
    for &(request, status) in raw {
        let (g, upgraded) = exchange(request.as_bytes(), options()).await;
        assert_eq!(g.status, status, "{request:?}");
        assert!(!upgraded);
        if status == 426 {
            assert_eq!(g.header("sec-websocket-version"), Some("13"));
        }
    }
}

/// After the upgrade, what the client sent right behind its head is not
/// lost, and the stream carries binary messages both ways.
#[tokio::test]
async fn the_upgraded_stream_works() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let (ours, theirs) = duplex(1 << 16);
    let server = tokio::spawn(async move { serve(theirs, &options()).await });
    let mut request = "ws://127.0.0.1:65080/".into_client_request().unwrap();
    request
        .headers_mut()
        .insert("origin", HeaderValue::from_static("http://127.0.0.1:65080"));
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    let (mut client, response) = tokio_tungstenite::client_async(request, ours)
        .await
        .unwrap();
    assert_eq!(
        response.headers().get("sec-websocket-protocol").unwrap(),
        SUBPROTOCOL
    );
    let mut ws: WebSocketStream<Replay<DuplexStream>> = server.await.unwrap().expect("upgraded");
    client
        .send(Message::Binary(Bytes::from_static(b"abc")))
        .await
        .unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Binary(Bytes::from_static(b"abc"))
    );
    ws.send(Message::Binary(Bytes::from_static(b"xyz")))
        .await
        .unwrap();
    assert_eq!(
        client.next().await.unwrap().unwrap(),
        Message::Binary(Bytes::from_static(b"xyz"))
    );
}

/// A client must wait for the 101 before it sends frames (RFC 6455 4.1):
/// bytes behind the head are refused by tungstenite's handshake, and the
/// connection is closed without a session.
#[tokio::test]
async fn bytes_behind_the_head_are_refused() {
    let (mut ours, theirs) = duplex(1 << 16);
    let server = tokio::spawn(async move { serve(theirs, &options()).await.is_some() });
    let mut request = upgrade("/", "");
    // A masked binary frame "hi" (mask 0x01020304), right behind the head.
    request.extend_from_slice(&[0x82, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2]);
    ours.write_all(&request).await.unwrap();
    assert!(!server.await.unwrap());
}

/// The 101 has the same two headers as every other answer.
#[tokio::test]
async fn the_101_has_the_policy_headers() {
    let (g, _) = exchange(&upgrade("/", ""), options()).await;
    assert_eq!(g.status, 101);
    assert_eq!(g.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(
        g.header("cross-origin-resource-policy"),
        Some("same-origin")
    );
}

/// Another private page is refused by default, accepted under
/// LocalNetwork (and under Listed when listed); the engine's own page is
/// accepted under every policy.
#[tokio::test]
async fn the_policy_on_the_upgrade() {
    let other = "Origin: http://10.0.0.7:65080\r\n";
    let own = "Origin: http://127.0.0.1:65080\r\n";
    assert_eq!(exchange(&upgrade("/", own), options()).await.0.status, 101);
    assert_eq!(
        exchange(&upgrade("/", other), options()).await.0.status,
        403
    );
    let mut wide = options();
    wide.origin_policy = OriginPolicy::LocalNetwork;
    assert_eq!(
        exchange(&upgrade("/", own), wide.clone()).await.0.status,
        101
    );
    assert_eq!(exchange(&upgrade("/", other), wide).await.0.status, 101);
    let mut listed = options().allow_origin("10.0.0.7:65080");
    listed.origin_policy = OriginPolicy::Listed;
    assert_eq!(
        exchange(&upgrade("/", own), listed.clone()).await.0.status,
        101
    );
    assert_eq!(exchange(&upgrade("/", other), listed).await.0.status, 101);
}

#[test]
fn wasm_files_have_their_type() {
    static W: &[u8] = b"\0asm";
    let f = File::wasm("/app.wasm", W);
    assert_eq!((f.content_type, f.gzip), ("application/wasm", false));
    let f = File::wasm_gzip("/app.wasm", W);
    assert_eq!((f.content_type, f.gzip), ("application/wasm", true));
    for f in FILES {
        if f.path.ends_with(".wasm") {
            assert_eq!(f.content_type, "application/wasm", "{}", f.path);
        }
    }
}

#[test]
fn the_defaults() {
    let o = WebOptions::default();
    assert_eq!(o.max_head_bytes, 8192);
    assert_eq!(o.head_timeout, Duration::from_secs(5));
    assert_eq!(o.response_timeout, Duration::from_secs(30));
    assert_eq!(o.max_handshakes, 16);
    assert_eq!(o.max_headless_per_address, 4);
    assert_eq!(o.max_answering_per_address, 8);
    assert_eq!(o.origin_policy, OriginPolicy::SameHost);
    assert!(o.allowed_origins.is_empty());
    assert_eq!(o.index, "/index.html");
    assert_eq!(o.ws_path, "/");
    assert!(!o.allow_null_origin);
    assert!(o.allowed_hosts.is_empty());
    assert!(o.files.is_empty());
    assert_eq!(o.content_security_policy, CONTENT_SECURITY_POLICY);
    assert_eq!(
        WebOptions::default().allow_host("A.Example").allowed_hosts,
        ["a.example"]
    );
}

/// How long `serve` keeps a connection whose client got its answer (and
/// sent bytes after its request) but keeps it open without reading more.
async fn served_for(request: &[u8]) -> (u16, Duration) {
    let (mut ours, theirs) = duplex(1 << 16);
    let options = options();
    let started = Instant::now();
    let server = tokio::spawn(async move {
        serve(theirs, &options).await;
        started.elapsed()
    });
    ours.write_all(request).await.unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while !out.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = ours.read(&mut buf).await.unwrap();
        assert!(n > 0);
        out.extend_from_slice(&buf[..n]);
    }
    let took = server.await.unwrap();
    drop(ours);
    (parse_answer(&out).status, took)
}

/// A refusal is written, shut down and dropped with no linger; a file
/// answer still lingers for the client to close.
#[tokio::test(start_paused = true)]
async fn refusals_do_not_linger() {
    for (request, status) in [
        (
            &b"GET /nothing HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nxxxx"[..],
            404,
        ),
        (b"GET / HTTP/1.1\r\nHost: evil.example\r\n\r\nxxxx", 403),
        (b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nxxxx", 405),
        (b"GET / HTTP/1.1\r\n\r\nxxxx", 400),
    ] {
        let (got, took) = served_for(request).await;
        assert_eq!(got, status);
        assert!(took < Duration::from_millis(1), "{status}: {took:?}");
    }
    let (got, took) = served_for(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
    assert_eq!(got, 200);
    assert!(took >= LINGER, "200: {took:?}");
}

/// Every form [`OriginList::insert`] takes, and the one it stores.
#[test]
fn an_origin_list_stores_origins_normalised() {
    let list = OriginList::new();
    assert!(list.is_empty());
    for (given, stored) in [
        ("http://10.0.0.7:65080", "http://10.0.0.7:65080"),
        ("10.0.0.8:65080", "http://10.0.0.8:65080"),
        ("http://Engine-2.Local:65080", "http://engine-2.local:65080"),
        ("http://engine-3.local", "http://engine-3.local:80"),
        ("engine-4.local:80", "http://engine-4.local:80"),
        ("http://[FD00:0:0::7]:65080", "http://[fd00::7]:65080"),
    ] {
        assert_eq!(list.insert(given), Ok(true), "{given}");
        assert!(list.contains(stored), "{given} as {stored}");
        assert!(list.contains(given), "{given}");
    }
    // The same origin, written another way, is already there.
    assert_eq!(list.insert("http://engine-3.local:80"), Ok(false));
    assert_eq!(list.insert("[fd00::0:7]:65080"), Ok(false));
    assert_eq!(list.len(), 6);
    assert_eq!(
        list.to_vec(),
        [
            "http://10.0.0.7:65080",
            "http://10.0.0.8:65080",
            "http://[fd00::7]:65080",
            "http://engine-2.local:65080",
            "http://engine-3.local:80",
            "http://engine-4.local:80",
        ]
    );
    assert!(list.remove("http://ENGINE-2.local:65080"));
    assert!(!list.remove("http://engine-2.local:65080"));
    assert!(!list.remove("not an origin"));
    list.clear();
    assert!(list.is_empty());
}

#[test]
fn an_origin_list_refuses_what_is_not_an_http_origin() {
    let list = OriginList::new();
    for bad in [
        "",
        "null",
        "https://10.0.0.7:65080",
        "HTTP://10.0.0.7:65080",
        "ws://10.0.0.7:65080",
        "ws://10.0.0.7:65080/",
        "http://10.0.0.7:65080/",
        "http://10.0.0.7:65080/page",
        "http://10.0.0.7:65080?x",
        "http://user@10.0.0.7:65080",
        "http://10.0.0.7:0",
        "http://10.0.0.7:065080",
        "http://10.0.0.7:65536",
        "http://127.1",
        "http://0x7f.0.0.1",
        "http://engine.local..",
        "http://engine.local..:65080",
        ".",
        "http://.:80",
        "[fd00::7].:80",
        "http://bücher.local:65080",
        "http://engine-é.local",
        "http://[fe80::1%25eth0]:80",
        "http://[::ffff:10.0.0.1]",
        "http://",
        " http://10.0.0.7:65080",
    ] {
        let e = list.insert(bad).expect_err(bad);
        assert!(e.to_string().contains("origin"), "{e}");
        assert!(!list.contains(bad), "{bad}");
    }
    assert!(list.is_empty());
    // set is all or nothing.
    list.set(["http://10.0.0.7:65080"]).unwrap();
    assert!(
        list.set(["http://10.0.0.9:65080", "https://x.local"])
            .is_err()
    );
    assert_eq!(list.to_vec(), ["http://10.0.0.7:65080"]);
    list.set(["10.0.0.9:65080", "http://x.local:65080"])
        .unwrap();
    assert_eq!(
        list.to_vec(),
        ["http://10.0.0.9:65080", "http://x.local:65080"]
    );
    list.set(Vec::<String>::new()).unwrap();
    assert!(list.is_empty());
}

/// Clones are one list: what one changes, the other sees.
#[test]
fn an_origin_list_is_shared_by_its_clones() {
    let list = OriginList::new();
    let options = WebOptions::default().listed(list.clone());
    assert_eq!(options.origin_policy, OriginPolicy::Listed);
    list.insert("http://10.0.0.7:65080").unwrap();
    assert!(options.origin_list.contains("http://10.0.0.7:65080"));
    assert_eq!(
        format!("{list:?}"),
        r#"OriginList(["http://10.0.0.7:65080"])"#
    );
    assert!(WebOptions::default().origin_list.is_empty());
}

/// Under `Listed`, the list's origins exactly, beside the static ones and
/// the engine's own page; read at each upgrade.
#[test]
fn listed_takes_the_origin_list() {
    let list = OriginList::new();
    list.set([
        "http://10.0.0.7:65080",
        "http://engine-2.local:65080",
        "http://[fd00::7]:65080",
    ])
    .unwrap();
    let options = WebOptions::default().listed(list.clone());
    let host = "127.0.0.1:65080";
    let mut wrong = Vec::new();
    for (origin, want, why) in [
        ("http://10.0.0.7:65080", true, "listed"),
        ("http://ENGINE-2.local:65080", true, "listed, another case"),
        ("http://[fd00:0::7]:65080", true, "listed, written longer"),
        ("http://127.0.0.1:65080", true, "the engine's own page"),
        ("http://10.0.0.7:65081", false, "another port"),
        ("http://10.0.0.7", false, "port 80, not listed"),
        ("http://10.0.0.70:65080", false, "a longer address"),
        ("https://10.0.0.7:65080", false, "https"),
        ("null", false, "null"),
        (
            "http://engine-2.local.evil.example:65080",
            false,
            "a suffix",
        ),
        ("http://evil-engine-2.local:65080", false, "a prefix"),
        ("http://engine-2.local.:65080", false, "a trailing dot"),
        (
            "http://10.0.0.7:65080@evil.example",
            false,
            "user information",
        ),
        ("http://10.0.0.7:65080/", false, "a path"),
        ("http://[fd00::7%25eth0]:65080", false, "a zone"),
    ] {
        if origin_allowed(origin, host, &options) != want {
            wrong.push(format!("Origin {origin:?}: expected {want} ({why})"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // A change is seen by the next check.
    list.remove("http://10.0.0.7:65080");
    assert!(!origin_allowed("http://10.0.0.7:65080", host, &options));
    list.insert("http://10.0.0.8:65080").unwrap();
    assert!(origin_allowed("http://10.0.0.8:65080", host, &options));
    // allow_origin's static list still counts.
    let both = options.clone().allow_origin("10.0.0.9:80");
    assert!(origin_allowed("http://10.0.0.9", host, &both));
    // Other policies do not read the list.
    let mut same = options.clone();
    same.origin_policy = OriginPolicy::SameHost;
    assert!(!origin_allowed("http://10.0.0.8:65080", host, &same));
    let mut wide = options;
    wide.origin_policy = OriginPolicy::LocalNetwork;
    assert!(origin_allowed("http://10.0.0.8:65080", host, &wide));
    assert!(!origin_allowed("http://[2001:db8::1]:65080", host, &wide));
}

/// The upgrade itself, refused after removal and accepted once added.
#[tokio::test]
async fn the_upgrade_reads_the_origin_list() {
    let list = OriginList::new();
    list.insert("http://10.0.0.7:65080").unwrap();
    let options = options().listed(list.clone());
    let from = |o: &str| upgrade("/", &format!("Origin: {o}\r\n"));
    let a = "http://10.0.0.7:65080";
    let b = "http://engine-2.local:65080";
    assert_eq!(exchange(&from(a), options.clone()).await.0.status, 101);
    assert_eq!(exchange(&from(b), options.clone()).await.0.status, 403);
    list.remove(a);
    assert_eq!(exchange(&from(a), options.clone()).await.0.status, 403);
    list.insert(b).unwrap();
    assert_eq!(exchange(&from(b), options.clone()).await.0.status, 101);
    assert_eq!(exchange(&from("null"), options.clone()).await.0.status, 403);
    assert_eq!(
        exchange(&from("https://engine-2.local:65080"), options.clone())
            .await
            .0
            .status,
        403
    );
    // The Host rule holds whatever the list says.
    let rebound = format!(
        "GET / HTTP/1.1\r\nHost: evil.example:65080\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nOrigin: {b}\r\n\r\n"
    );
    assert_eq!(exchange(rebound.as_bytes(), options).await.0.status, 403);
}

/// One trailing dot of a name or IPv4 literal (an SRV target's) is dropped on input; an
/// `Origin` with one is still refused.
#[test]
fn an_origin_list_drops_one_trailing_dot() {
    let list = OriginList::new();
    for given in [
        "engine-2.local.:65080",
        "http://engine-2.local.:65080",
        "http://Engine-2.Local.:65080",
    ] {
        assert_eq!(list.insert(given).map(|_| ()), Ok(()), "{given}");
    }
    list.insert("engine-3.local.").unwrap();
    list.insert("10.0.0.7.:65080").unwrap();
    assert_eq!(
        list.to_vec(),
        [
            "http://10.0.0.7:65080",
            "http://engine-2.local:65080",
            "http://engine-3.local:80",
        ]
    );
    let options = WebOptions::default().listed(list);
    let host = "127.0.0.1:65080";
    assert!(origin_allowed(
        "http://engine-2.local:65080",
        host,
        &options
    ));
    assert!(!origin_allowed(
        "http://engine-2.local.:65080",
        host,
        &options
    ));
    assert!(!origin_allowed("http://engine-3.local.", host, &options));
}

/// Names are ASCII: an internationalised name is refused, its punycode
/// form (what a browser sends) is taken and matched.
#[test]
fn an_origin_list_takes_punycode_not_unicode() {
    let list = OriginList::new();
    let e = list.insert("http://bücher.local:65080").unwrap_err();
    assert!(!e.list_full());
    assert_eq!(e.text(), "http://bücher.local:65080");
    list.insert("http://xn--bcher-kva.local:65080").unwrap();
    let options = WebOptions::default().listed(list);
    let host = "127.0.0.1:65080";
    assert!(origin_allowed(
        "http://xn--bcher-kva.local:65080",
        host,
        &options
    ));
    assert!(!origin_allowed("http://bücher.local:65080", host, &options));
    assert!(!origin_allowed(
        "http://xn--bcher-kvb.local:65080",
        host,
        &options
    ));
}

/// The Origin side under `Listed` with a list: a port not written is 80,
/// the scheme in capitals is refused, null is allow_null_origin's alone.
#[test]
fn listed_origins_and_the_edges_of_the_origin_rule() {
    let list = OriginList::new();
    list.set(["engine-3.local:80", "http://10.0.0.7:65080"])
        .unwrap();
    let mut options = WebOptions::default().listed(list.clone());
    let host = "127.0.0.1:65080";
    assert!(origin_allowed("http://engine-3.local", host, &options));
    assert!(origin_allowed("http://engine-3.local:80", host, &options));
    assert!(!origin_allowed("HTTP://10.0.0.7:65080", host, &options));
    assert!(!origin_allowed("Http://engine-3.local", host, &options));
    assert!(!origin_allowed("null", host, &options));
    assert!(list.insert("null").is_err());
    options.allow_null_origin = true;
    assert!(origin_allowed("null", host, &options));
    assert!(origin_allowed("http://10.0.0.7:65080", host, &options));
    assert!(!origin_allowed("http://10.0.0.8:65080", host, &options));
}

/// set_lossy sets every valid entry at once and returns the refused ones;
/// engines that left are gone even when a record is bad.
#[test]
fn set_lossy_keeps_the_valid_and_returns_the_rest() {
    let list = OriginList::new();
    list.set(["http://10.0.0.1:65080", "http://gone.local:65080"])
        .unwrap();
    let refused = list.set_lossy([
        "http://10.0.0.7:65080",
        "https://bad.local",
        "engine-2.local.:65080",
        "http://bücher.local",
        "http://10.0.0.7:65080",
    ]);
    let texts: Vec<&str> = refused.iter().map(|r| r.text()).collect();
    assert_eq!(texts, ["https://bad.local", "http://bücher.local"]);
    assert!(refused.iter().all(|r| !r.list_full()));
    assert_eq!(
        list.to_vec(),
        ["http://10.0.0.7:65080", "http://engine-2.local:65080"]
    );
    assert!(list.set_lossy(["nonsense/"]).len() == 1);
    assert!(list.is_empty());
}

/// A bound on the list: insert and set refuse past it, set_lossy keeps the
/// first ones.
#[test]
fn an_origin_list_with_a_limit() {
    assert_eq!(OriginList::new().limit(), None);
    let list = OriginList::with_limit(2);
    assert_eq!(list.limit(), Some(2));
    list.insert("a.local:1").unwrap();
    list.insert("b.local:1").unwrap();
    let e = list.insert("c.local:1").unwrap_err();
    assert!(e.list_full());
    assert!(e.to_string().contains("full"), "{e}");
    assert_eq!(list.insert("http://A.local:1"), Ok(false));
    let e = list
        .set(["x.local:1", "y.local:1", "x.local:1", "z.local:1"])
        .unwrap_err();
    assert!(e.list_full());
    assert_eq!(e.text(), "z.local:1");
    assert_eq!(list.to_vec(), ["http://a.local:1", "http://b.local:1"]);
    let refused = list.set_lossy(["bad/", "x.local:1", "y.local:1", "z.local:1"]);
    let texts: Vec<(&str, bool)> = refused.iter().map(|r| (r.text(), r.list_full())).collect();
    assert_eq!(texts, [("bad/", false), ("z.local:1", true)]);
    assert_eq!(list.to_vec(), ["http://x.local:1", "http://y.local:1"]);
    assert!(list.remove("x.local:1"));
    list.insert("z.local:1").unwrap();
    // A clone shares the bound.
    assert!(list.clone().insert("w.local:1").unwrap_err().list_full());
    assert!(OriginList::with_limit(0).insert("a.local").is_err());
}

/// allow_origin's fixed origins are compared normalised, as the list's.
#[test]
fn allowed_origins_are_compared_normalised() {
    let mut options = WebOptions::default()
        .allow_origin("[FD00:0::7]:80")
        .allow_origin("engine.local")
        .allow_origin("http://other.local.:65080")
        .allow_origin("not an origin");
    options.origin_policy = OriginPolicy::Listed;
    let host = "127.0.0.1:65080";
    for (origin, want) in [
        ("http://[fd00::7]", true),
        ("http://[fd00::7]:80", true),
        ("http://engine.local", true),
        ("http://engine.local:80", true),
        ("http://other.local:65080", true),
        ("http://engine.local:8080", false),
        ("http://[fd00::8]", false),
        ("http://not an origin", false),
    ] {
        assert_eq!(origin_allowed(origin, host, &options), want, "{origin}");
    }
}

/// The reserved subprotocol of secure page sessions: offered without
/// `AES70-OCP.1` it is refused with 400 and says why; offered beside it,
/// the upgrade goes on in plain OCP.1, as before.
#[tokio::test]
async fn the_secure_subprotocol_is_reserved() {
    for offered in [
        "x-anyway-ocp1-tls",
        "x-anyway-ocp1-tls, other",
        "other, x-anyway-ocp1-tls",
    ] {
        let extra = format!("Sec-WebSocket-Protocol: {offered}\r\n");
        let (g, upgraded) = exchange(&upgrade("/", &extra), options()).await;
        assert_eq!((g.status, upgraded), (400, false), "{offered}");
        assert_eq!(
            String::from_utf8_lossy(&g.body),
            "secure page sessions are not built yet\n"
        );
        common(&g);
    }
    let extra = "Sec-WebSocket-Protocol: x-anyway-ocp1-tls, AES70-OCP.1\r\n";
    let (g, upgraded) = exchange(&upgrade("/", extra), options()).await;
    assert_eq!((g.status, upgraded), (101, true));
    assert_eq!(g.header("sec-websocket-protocol"), Some(SUBPROTOCOL));
    // Another unknown one alone is refused as before, with no reason.
    let extra = "Sec-WebSocket-Protocol: other\r\n";
    let (g, _) = exchange(&upgrade("/", extra), options()).await;
    assert_eq!(g.status, 400);
    assert_eq!(String::from_utf8_lossy(&g.body), "400 Bad Request\n");
}

/// The upgrade's `Origin` is passed on with the WebSocket, as sent; an
/// upgrade without one passes `None`.
#[tokio::test]
async fn the_origin_is_passed_on() {
    for (extra, want) in [
        (
            "Origin: http://127.0.0.1:65080\r\n",
            Some("http://127.0.0.1:65080"),
        ),
        ("", None),
    ] {
        let (mut ours, theirs) = duplex(1 << 16);
        let options = options();
        let server = tokio::spawn(async move {
            serve_origin(theirs, &options)
                .await
                .map(|(_, origin)| origin)
        });
        ours.write_all(&upgrade("/", extra)).await.unwrap();
        let origin = server.await.unwrap().expect("upgraded");
        assert_eq!(origin.as_deref(), want);
    }
}

/// `normalise_origin` gives the form the origin list compares.
#[test]
fn origins_normalise() {
    for (given, want) in [
        ("http://127.0.0.1:65080", Some("http://127.0.0.1:65080")),
        ("HTTP://Amp.Local", Some("http://amp.local:80")),
        ("http://amp.local.:8080", Some("http://amp.local:8080")),
        ("http://[FE80::0:1]:80", Some("http://[fe80::1]:80")),
        ("null", None),
        ("https://amp.local", None),
        ("amp.local:80", None),
    ] {
        assert_eq!(normalise_origin(given).as_deref(), want, "{given}");
    }
}

/// A device core's listener: the stateless Origin rule.
fn core_upgrade(origin: Option<&str>, host: &str) -> Vec<u8> {
    let origin = origin.map_or(String::new(), |o| format!("Origin: {o}\r\n"));
    format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{origin}\r\n"
    )
    .into_bytes()
}

#[tokio::test]
async fn the_device_core_origin_rule() {
    let cases: &[(Option<&str>, &str, u16)] = &[
        // No Origin: a program.
        (None, "192.168.1.20:65001", 101),
        (Some("null"), "192.168.1.20:65001", 403),
        (Some("https://192.168.1.21"), "192.168.1.20:65001", 403),
        // A public page.
        (Some("http://203.0.113.9"), "192.168.1.20:65001", 403),
        (Some("http://evil.example"), "192.168.1.20:65001", 403),
        // Pages on the local network, any port.
        (Some("http://192.168.1.21:8080"), "192.168.1.20:65001", 101),
        (Some("http://10.1.2.3"), "192.168.1.20:65001", 101),
        (
            Some("http://engine-2.local:8080"),
            "mic-3f2a.local:65001",
            101,
        ),
        (Some("http://[fe80::1]:8080"), "192.168.1.20:65001", 101),
        // A public Host is refused whatever the Origin (DNS rebinding).
        (None, "203.0.113.9:65001", 403),
    ];
    for &(origin, host, status) in cases {
        let (g, _) = exchange(&core_upgrade(origin, host), WebOptions::device_core()).await;
        assert_eq!(g.status, status, "{origin:?} {host}");
    }
}

#[tokio::test]
async fn the_device_core_serves_sdp_by_endpoint() {
    let options = WebOptions::device_core().with_sdp(SdpSource::new(|endpoint| {
        (endpoint == "4096").then(|| "v=0\r\ns=Mic 1\r\n".to_string())
    }));
    let (g, _) = exchange(
        b"GET /sdp/4096 HTTP/1.1\r\nHost: 192.168.1.20:65001\r\n\r\n",
        options.clone(),
    )
    .await;
    assert_eq!(g.status, 200);
    common(&g);
    assert_eq!(g.header("content-type"), Some("application/sdp"));
    assert_eq!(g.body, b"v=0\r\ns=Mic 1\r\n");
    let (g, _) = exchange(
        b"HEAD /sdp/4096 HTTP/1.1\r\nHost: 192.168.1.20:65001\r\n\r\n",
        options.clone(),
    )
    .await;
    assert_eq!((g.status, g.body.len()), (200, 0));
    let (g, _) = exchange(
        b"GET /sdp/9 HTTP/1.1\r\nHost: 192.168.1.20:65001\r\n\r\n",
        options.clone(),
    )
    .await;
    assert_eq!(g.status, 404);
    // The Host rule holds here too.
    let (g, _) = exchange(
        b"GET /sdp/4096 HTTP/1.1\r\nHost: 203.0.113.9\r\n\r\n",
        options,
    )
    .await;
    assert_eq!(g.status, 403);
    // Without a source, /sdp/ is a file path like any other.
    let (g, _) = exchange(
        b"GET /sdp/4096 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        WebOptions::device_core(),
    )
    .await;
    assert_eq!(g.status, 404);
}

/// The cases of Anyway Route's reader (its `heads.rs`) and of this
/// crate's API reader: a control character in the request line or in a
/// header's value is refused, whatever the header.
#[tokio::test]
async fn control_characters_are_refused() {
    for line in [
        "GET /x\ny HTTP/1.1",
        "GET /x\ry HTTP/1.1",
        "GET\n / HTTP/1.1",
        "GET /\u{0}y HTTP/1.1",
        "GET /\ty HTTP/1.1",
        "GET /\u{7f} HTTP/1.1",
    ] {
        let g = get(&format!("{line}\r\nHost: 127.0.0.1\r\n\r\n")).await;
        assert_eq!(g.status, 400, "{line:?}");
    }
    for field in [
        "Origin: http://127.0.0.1\u{0}",
        "Origin: http://127.0.0.1\u{1b}[31m",
        "Origin: http://127.0.0.1\u{7f}",
        "Origin: http://127\t.0.0.1",
        "X-Other: a\u{0}b",
        "Accept-Encoding: gzip\u{8}",
    ] {
        let g = get(&format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n{field}\r\n\r\n"
        ))
        .await;
        assert_eq!(g.status, 400, "{field:?}");
        let (g, upgraded) = exchange(&upgrade("/", &format!("{field}\r\n")), options()).await;
        assert_eq!((g.status, upgraded), (400, false), "{field:?}");
    }
    let g = get("GET / HTTP/1.1\r\nHost: \t 127.0.0.1 \t\r\n\r\n").await;
    assert_eq!(g.status, 200);
}

/// A listener on loopback run from a [`Pool`], as a program runs one: it
/// accepts while the pool takes connections, and sends each upgrade here.
async fn listen(
    options: WebOptions,
) -> (
    SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<Upgraded>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let mut pool = Pool::new(options);
        std::future::poll_fn(|cx| {
            loop {
                let mut progressed = pool.poll(cx, |u, _| {
                    let _ = tx.send(u);
                });
                if pool.accepting()
                    && let Poll::Ready(Ok((stream, peer))) = listener.poll_accept(cx)
                {
                    pool.offer(stream, peer);
                    progressed = true;
                }
                if !progressed {
                    return Poll::<()>::Pending;
                }
            }
        })
        .await;
    });
    (addr, rx, task)
}

/// Everything the server sends on `stream` until it closes it.
async fn rest(mut stream: TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = stream.read_to_end(&mut out).await;
    out
}

const GET_INDEX: &[u8] = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

#[tokio::test]
async fn the_pool_serves_files_and_hands_over_upgrades() {
    let (addr, mut upgrades, task) = listen(options()).await;
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(GET_INDEX).await.unwrap();
    assert_eq!(parse_answer(&rest(c).await).status, 200);
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(&upgrade("/", "Origin: http://127.0.0.1:65080\r\n"))
        .await
        .unwrap();
    let u = upgrades.recv().await.unwrap();
    assert_eq!(u.origin.as_deref(), Some("http://127.0.0.1:65080"));
    // Nothing was answered: the program finishes the handshake.
    let mut ws = finish(u, &options()).await.expect("a WebSocket");
    let mut head = [0u8; 12];
    c.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"HTTP/1.1 101");
    ws.close(None).await.unwrap();
    task.abort();
}

/// Past an address's bound of connections with no head, its oldest one
/// (older than the grace) is closed for a newcomer; one that sends its
/// head is served.
#[tokio::test]
async fn silent_connections_displace_only_silent_ones() {
    let mut o = options();
    o.headless_grace = Duration::from_millis(10);
    let (addr, _upgrades, task) = listen(o).await;
    let mut silent = Vec::new();
    for _ in 0..MAX_HEADLESS_PER_ADDRESS {
        silent.push(TcpStream::connect(addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut c = TcpStream::connect(addr).await.unwrap();
    // The oldest silent one is closed, unanswered.
    let first = silent.remove(0);
    assert_eq!(
        timeout(Duration::from_secs(5), rest(first)).await.unwrap(),
        b""
    );
    c.write_all(GET_INDEX).await.unwrap();
    assert_eq!(parse_answer(&rest(c).await).status, 200);
    task.abort();
}

/// An upgrade handed to the program keeps its place, and its address's
/// count of connections being answered, until the program gives the
/// [`Place`] back: handshakes the program has not finished are bounded
/// as the answers here are.
#[tokio::test]
async fn an_upgrade_handed_over_keeps_its_place_until_it_is_given_back() {
    let mut o = options();
    o.max_handshakes = 2;
    o.max_answering_per_address = 2;
    let (addr, mut upgrades, task) = listen(o).await;
    let mut clients = Vec::new();
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&upgrade("/", "")).await.unwrap();
        clients.push(c);
        held.push(upgrades.recv().await.unwrap());
    }
    // Every place is held by a handshake: a third connection waits, with
    // its head sent, and nothing answers it.
    let mut third = TcpStream::connect(addr).await.unwrap();
    third.write_all(GET_INDEX).await.unwrap();
    let mut buf = [0u8; 1];
    assert!(
        timeout(Duration::from_millis(200), third.read(&mut buf))
            .await
            .is_err(),
        "answered while every place was held"
    );
    // One place given back (the handshake done, or given up): served.
    drop(held.pop());
    let got = timeout(Duration::from_secs(5), rest(third)).await.unwrap();
    assert_eq!(parse_answer(&got).status, 200);
    // The address's own bound too: with one handshake still held and one
    // more upgrade handed over, the next request is told to come back.
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(&upgrade("/", "")).await.unwrap();
    held.push(upgrades.recv().await.unwrap());
    let mut busy = TcpStream::connect(addr).await.unwrap();
    busy.write_all(GET_INDEX).await.unwrap();
    assert!(
        timeout(Duration::from_millis(200), busy.read(&mut buf))
            .await
            .is_err()
    );
    held.clear();
    let got = timeout(Duration::from_secs(5), rest(busy)).await.unwrap();
    assert_eq!(parse_answer(&got).status, 200);
    drop(clients);
    task.abort();
}

/// With its address's bound of connections being answered reached (here
/// by handshakes in the program's hands, with places to spare), a request
/// is answered 503 with `Retry-After`, never closed silently.
#[tokio::test]
async fn past_its_address_bound_a_request_is_told_to_come_back() {
    let mut o = options();
    o.max_answering_per_address = 1;
    let (addr, mut upgrades, task) = listen(o).await;
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(&upgrade("/", "")).await.unwrap();
    let held = upgrades.recv().await.unwrap();
    let mut busy = TcpStream::connect(addr).await.unwrap();
    busy.write_all(GET_INDEX).await.unwrap();
    let g = parse_answer(&rest(busy).await);
    assert_eq!(g.status, 503);
    assert_eq!(g.header("retry-after"), Some("1"));
    drop(held);
    let mut again = TcpStream::connect(addr).await.unwrap();
    again.write_all(GET_INDEX).await.unwrap();
    assert_eq!(parse_answer(&rest(again).await).status, 200);
    task.abort();
}

/// A file larger than any socket buffer: 8 MiB.
static BIG: [u8; 8 << 20] = [0x5a; 8 << 20];
static BIG_FILES: &[File] = &[File::new("/big", "application/octet-stream", &BIG)];
const GET_BIG: &[u8] = b"GET /big HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

/// A client that asks for a large file and reads nothing does not hold
/// its place for the whole answer time: a body that makes no headway at
/// the least rate is given up.
#[tokio::test]
async fn a_body_nobody_reads_is_given_up_at_the_least_rate() {
    let mut o = WebOptions::new(BIG_FILES);
    // 64 KiB pieces at 1 MiB/s: each has the floor, a quarter second.
    o.min_write_rate = 1 << 20;
    assert_eq!(o.response_timeout, Duration::from_secs(30));
    let (addr, _upgrades, task) = listen(o).await;
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(GET_BIG).await.unwrap();
    // Not read for two seconds; the 30 s answer time is far off.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let got = timeout(Duration::from_secs(5), rest(c)).await.unwrap();
    assert!(
        got.len() < BIG.len(),
        "the whole file went to a client that was not reading"
    );
    // A client that reads gets all of it, however long that takes.
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(GET_BIG).await.unwrap();
    let got = timeout(Duration::from_secs(20), rest(c)).await.unwrap();
    assert_eq!(parse_answer(&got).body.len(), BIG.len());
    task.abort();
}

/// A client on another loopback address, where the system has one
/// (Linux and Windows route all of 127/8; macOS only 127.0.0.1).
async fn connect_from(source: &str, to: SocketAddr) -> Option<TcpStream> {
    let socket = tokio::net::TcpSocket::new_v4().ok()?;
    socket.bind(format!("{source}:0").parse().unwrap()).ok()?;
    socket.connect(to).await.ok()
}

/// Two addresses that fill every place with answers they read slowly do
/// not shut the listener: a newcomer from an address that holds far less
/// than the greediest takes the place of that address's longest answer.
#[tokio::test]
async fn an_address_with_the_most_places_gives_one_up_to_a_newcomer() {
    let mut o = WebOptions::new(BIG_FILES);
    o.max_handshakes = 4;
    o.max_answering_per_address = 2;
    // Slow readers are not given up in this test's time.
    o.min_write_rate = 1;
    let (addr, _upgrades, task) = listen(o.clone()).await;
    let mut hogs = Vec::new();
    for source in ["127.0.0.2", "127.0.0.2", "127.0.0.3", "127.0.0.3"] {
        let Some(mut c) = connect_from(source, addr).await else {
            task.abort();
            return;
        };
        c.write_all(GET_BIG).await.unwrap();
        hogs.push(c);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Every place is being answered, by two addresses. An honest client:
    let mut honest = TcpStream::connect(addr).await.unwrap();
    honest
        .write_all(b"GET /nothing HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let got = timeout(Duration::from_secs(3), rest(honest))
        .await
        .expect("an honest request waited behind two addresses' answers");
    assert_eq!(parse_answer(&got).status, 404);
    // One of the hogs lost its oldest answer, and only one.
    let mut cut = 0;
    for c in hogs {
        let got = timeout(Duration::from_millis(300), rest(c)).await;
        cut += usize::from(matches!(got, Ok(bytes) if bytes.len() < BIG.len()));
    }
    assert_eq!(cut, 1);
    // One address alone that fills the pool is not cut for itself: its
    // own newcomer waits.
    task.abort();
}

/// A place the program holds for a handshake is given back after the
/// handshake time whether the program drops it or not.
#[tokio::test]
async fn a_place_the_program_keeps_is_taken_back_in_time() {
    let mut o = options();
    o.max_handshakes = 1;
    o.handshake_timeout = Duration::from_millis(300);
    let (addr, mut upgrades, task) = listen(o).await;
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(&upgrade("/", "")).await.unwrap();
    // Kept, and never dropped while this test runs.
    let kept = upgrades.recv().await.unwrap();
    let mut next = TcpStream::connect(addr).await.unwrap();
    next.write_all(GET_INDEX).await.unwrap();
    let mut buf = [0u8; 1];
    assert!(
        timeout(Duration::from_millis(100), next.read(&mut buf))
            .await
            .is_err(),
        "served while the only place was held"
    );
    let got = timeout(Duration::from_secs(3), rest(next))
        .await
        .expect("the place was never taken back");
    assert_eq!(parse_answer(&got).status, 200);
    // Dropping it afterwards counts nothing twice: two more are served.
    drop(kept);
    for _ in 0..2 {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(GET_INDEX).await.unwrap();
        assert_eq!(parse_answer(&rest(c).await).status, 200);
    }
    task.abort();
}

/// Of two addresses with as many silent connections each, the one whose
/// connection is oldest loses it for a newcomer, not the newest.
#[tokio::test]
async fn with_every_place_silent_the_oldest_goes_first() {
    let mut o = options();
    o.max_handshakes = 4;
    o.headless_grace = Duration::from_secs(60);
    let (addr, _upgrades, task) = listen(o).await;
    let Some(oldest) = connect_from("127.0.0.2", addr).await else {
        task.abort();
        return;
    };
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut later = Vec::new();
    for source in ["127.0.0.3", "127.0.0.2", "127.0.0.3"] {
        later.push(connect_from(source, addr).await.unwrap());
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    // A fifth connection needs a place.
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(GET_INDEX).await.unwrap();
    assert_eq!(parse_answer(&rest(c).await).status, 200);
    let got = timeout(Duration::from_secs(1), rest(oldest)).await;
    assert_eq!(got.ok().as_deref(), Some(&[][..]), "the oldest was kept");
    for c in later {
        assert!(
            timeout(Duration::from_millis(100), rest(c)).await.is_err(),
            "a newer silent connection was closed"
        );
    }
    task.abort();
}

/// The page listener has the Host rule's reach and the connection's own
/// address, as the API listener has.
#[tokio::test]
async fn a_narrow_page_listener_and_the_connections_own_address() {
    let mut narrow = options();
    narrow.reach = Reach::Narrow;
    let get = |host: &str| format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes();
    for (host, want) in [
        ("device.local", 403),
        ("10.0.0.7", 403),
        ("localhost", 200),
        ("127.0.0.1:65080", 200),
    ] {
        let (g, _) = exchange(&get(host), narrow.clone()).await;
        assert_eq!(g.status, want, "{host}");
    }
    // Through a pool, the address the client connected to is served
    // even where the rule would not take it: 127.0.0.9 stands in for a
    // routable one under a rule with nothing but the list.
    let hosts = HostList::new();
    narrow.hosts = hosts.clone();
    let (addr, _upgrades, task) = listen(narrow).await;
    let ask = |host: String| async move {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        parse_answer(&rest(c).await).status
    };
    assert_eq!(ask(addr.to_string()).await, 200);
    // A routable address is refused as a Host, unless it is the address
    // the connection came to (no interface here has one, so the router
    // is asked directly).
    let head = b"GET / HTTP/1.1\r\nHost: 203.0.113.5:65080\r\n\r\n";
    let status = |local: Option<&str>| match route(
        head,
        &options(),
        &Scheme::HTTP,
        local.map(|l| l.parse().unwrap()),
    ) {
        Route::Answer(a) => a.status,
        Route::Upgrade { .. } => 101,
    };
    assert_eq!(status(None), 403);
    assert_eq!(status(Some("203.0.113.6")), 403);
    assert_eq!(status(Some("203.0.113.5")), 200);
    // A name is served once listed, while the listener runs.
    assert_eq!(ask("desk.example".into()).await, 403);
    hosts.insert("desk.example");
    assert_eq!(ask("desk.example".into()).await, 200);
    task.abort();
}

/// The handshakes of one address in the program's hands are few: the
/// next is told to come back, and files are still served.
#[tokio::test]
async fn an_address_has_few_handshakes_in_the_programs_hands() {
    let o = options();
    assert_eq!(o.max_upgrading_per_address, 2);
    let (addr, mut upgrades, task) = listen(o).await;
    let mut kept = Vec::new();
    let mut clients = Vec::new();
    for _ in 0..2 {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&upgrade("/", "")).await.unwrap();
        kept.push(upgrades.recv().await.unwrap());
        clients.push(c);
    }
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(&upgrade("/", "")).await.unwrap();
    let got = parse_answer(&rest(c).await);
    assert_eq!(got.status, 503);
    assert_eq!(got.header("retry-after"), Some("1"));
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(GET_INDEX).await.unwrap();
    assert_eq!(parse_answer(&rest(c).await).status, 200);
    // One handshake done (its place dropped): the next is handed over.
    kept.pop();
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(&upgrade("/", "")).await.unwrap();
    assert!(
        timeout(Duration::from_secs(2), upgrades.recv())
            .await
            .unwrap()
            .is_some()
    );
    task.abort();
}

/// Sixteen addresses with one unread answer each (nobody holds more than
/// anybody else, so nobody is cut for the newcomer): an honest request
/// waits no longer than the first piece's time at the least rate, 4 s by
/// default, where it was the whole answer time.
#[tokio::test]
async fn with_every_place_unread_an_honest_request_waits_one_pieces_time() {
    let o = WebOptions::new(BIG_FILES);
    assert_eq!((o.max_handshakes, o.min_write_rate), (16, MIN_WRITE_RATE));
    let (addr, _upgrades, task) = listen(o).await;
    let mut hogs = Vec::new();
    for n in 2..18 {
        let Some(mut c) = connect_from(&format!("127.0.0.{n}"), addr).await else {
            task.abort();
            return;
        };
        c.write_all(GET_BIG).await.unwrap();
        hogs.push(c);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let begun = Instant::now();
    let mut honest = TcpStream::connect(addr).await.unwrap();
    honest
        .write_all(b"GET /nothing HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let got = timeout(Duration::from_secs(8), rest(honest))
        .await
        .expect("an honest request waited past a piece's time");
    assert_eq!(parse_answer(&got).status, 404);
    println!("honest request answered after {:?}", begun.elapsed());
    task.abort();
}

/// The crate has two readers of a request head: `head::parse_head` (the
/// API listener) and the page listener's own. One table, read by both:
/// what one refuses as malformed or for its Host, the other refuses.
#[test]
fn both_readers_take_and_refuse_the_same_heads() {
    const TABLE: &[(&str, bool, &str)] = &[
        (
            "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            true,
            "plain",
        ),
        (
            "GET /index.html HTTP/1.1\r\nhOsT:   localhost:65080  \r\n\r\n",
            true,
            "any case, padded",
        ),
        (
            "GET /index.html HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n",
            true,
            "HTTP/1.0 with Host",
        ),
        (
            "GET /index.html HTTP/1.1\r\nHost: [::1]:65080\r\n\r\n",
            true,
            "IPv6 loopback",
        ),
        (
            "GET /index.html HTTP/1.1\r\nHost: device.local\r\n\r\n",
            true,
            "a .local name, LAN",
        ),
        (
            "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A: caf\u{e9}\r\n\r\n",
            true,
            "UTF-8 in a value",
        ),
        ("GET /index.html HTTP/1.1\r\n\r\n", false, "no Host"),
        (
            "GET /index.html HTTP/1.0\r\n\r\n",
            false,
            "no Host, HTTP/1.0",
        ),
        (
            "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: 127.0.0.1\r\n\r\n",
            false,
            "two Hosts",
        ),
        (
            "GET /index.html HTTP/1.1\r\nHost: evil.example\r\n\r\n",
            false,
            "a public name",
        ),
        (
            "GET /index.html HTTP/1.1\r\nHost: 203.0.113.5\r\n\r\n",
            false,
            "a routable literal",
        ),
        (
            "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1@evil.example\r\n\r\n",
            false,
            "userinfo",
        ),
        (
            "GET /index.html HTTP/1.1\r\nHost: 127.1\r\n\r\n",
            false,
            "a short IPv4 form",
        ),
        (
            "GET /index.html HTTP/1.1\r\nHost: \r\n\r\n",
            false,
            "an empty Host",
        ),
        (
            "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A: a\u{1}b\r\n\r\n",
            false,
            "a control character",
        ),
        (
            "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A: a\tb\r\n\r\n",
            false,
            "a tab inside a value",
        ),
        (
            "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A: a\u{7f}b\r\n\r\n",
            false,
            "DEL",
        ),
        (
            "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A: a\u{85}b\r\n\r\n",
            false,
            "a C1 control",
        ),
        (
            "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A: a\r\n b\r\n\r\n",
            false,
            "a folded line",
        ),
        (
            "GET /index.html HTTP/1.1\r\nHost : 127.0.0.1\r\n\r\n",
            false,
            "a space before the colon",
        ),
        (
            "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://a.example\r\nOrigin: http://b.example\r\n\r\n",
            false,
            "two Origins",
        ),
        (
            "GET /index\u{0}.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            false,
            "NUL in the target",
        ),
        (
            "GET /index\u{b}.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            false,
            "a control in the target",
        ),
        (
            "GET index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            false,
            "a target with no slash",
        ),
        (
            "GET http://127.0.0.1/index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            false,
            "an absolute target",
        ),
        (
            "GET /index.html HTTP/2.0\r\nHost: 127.0.0.1\r\n\r\n",
            false,
            "not HTTP/1",
        ),
        (
            "GET  /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            false,
            "two spaces",
        ),
        (
            "GET /index\u{9e}.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            false,
            "a C1 control in the target (found by the fuzzer)",
        ),
        (
            "GET /index.html HTTP/1.1\nHost: 127.0.0.1\n\n",
            true,
            "bare line feeds",
        ),
        (
            "G\u{e9}T /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            false,
            "a method that is no token",
        ),
    ];
    let options = options();
    let policy = crate::guard::Policy::default();
    let mut wrong = Vec::new();
    for &(head, want, why) in TABLE {
        let api = crate::head::parse_head(head.as_bytes())
            .ok()
            .and_then(|(r, _)| crate::guard::admit(r, &policy, None).ok())
            .is_some();
        let page = match route(head.as_bytes(), &options, &Scheme::HTTP, None) {
            Route::Answer(a) => a.status < 400,
            Route::Upgrade { .. } => true,
        };
        if api != want || page != want {
            wrong.push(format!(
                "{why}: expected {want}, API reader {api}, page {page}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A writer that takes whatever it is given, as a Windows socket does,
/// and notes the most it was given at once.
#[derive(Default)]
struct Greedy {
    taken: usize,
    largest: usize,
}

impl AsyncRead for Greedy {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Greedy {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.taken += buf.len();
        self.largest = self.largest.max(buf.len());
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Every stream the page listener writes is offered at most 64 KiB at a
/// time: a file's body, and whatever the program writes after an upgrade.
#[tokio::test]
async fn a_file_and_an_upgraded_stream_are_written_in_pieces() {
    let o = WebOptions::new(BIG_FILES);
    let mut out = Greedy::default();
    let a = match route(GET_BIG, &o, &Scheme::HTTP, None) {
        Route::Answer(a) => a,
        Route::Upgrade { .. } => panic!("a file"),
    };
    answer(&mut out, &o, &Scheme::HTTP, a).await;
    assert!(out.taken > BIG.len());
    assert!(out.largest <= MAX_WRITE_BYTES, "{}", out.largest);

    let mut upgraded = Replay {
        head: Vec::new(),
        pos: 0,
        inner: Greedy::default(),
    };
    upgraded.write_all(&BIG[..1 << 20]).await.unwrap();
    assert_eq!(upgraded.inner.taken, 1 << 20);
    assert_eq!(upgraded.inner.largest, MAX_WRITE_BYTES);
}

/// A page listener whose host said nothing of its reach (the default is
/// the LAN's) and bound loopback: a page behind a hostile `.local` name
/// is neither served nor upgraded.
#[tokio::test]
async fn a_loopback_connection_is_narrow_on_a_page_listener_left_at_its_default() {
    let o = options();
    assert_eq!(o.reach, Reach::Lan);
    let (addr, mut upgrades, task) = listen(o).await;
    for host in ["evil.local", "evil.local:65080", "10.0.0.7"] {
        let mut c = TcpStream::connect(addr).await.unwrap();
        let head = String::from_utf8(upgrade("/", "")).unwrap();
        let head = head.replacen("Host: 127.0.0.1:65080", &format!("Host: {host}"), 1);
        assert!(head.contains(host), "the helper's Host line changed");
        c.write_all(head.as_bytes()).await.unwrap();
        let got = timeout(Duration::from_secs(2), rest(c))
            .await
            .expect("an upgrade behind a hostile name was handed over");
        assert_eq!(parse_answer(&got).status, 403, "upgrade, {host}");
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(parse_answer(&rest(c).await).status, 403, "file, {host}");
    }
    assert!(upgrades.try_recv().is_err());
    task.abort();
}
