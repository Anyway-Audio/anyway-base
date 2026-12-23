// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A request head read under bounds, and an answer written: no I/O.
//!
//! [`parse_head`] takes the bytes of one whole head (up to and with its
//! empty line) and gives the request and the length of the body that
//! follows, or the status to refuse it with. It reads what this crate's
//! users act on (the method, the target, `Host`, `Origin`, `Content-Type`,
//! the body's length, whether the connection persists, a WebSocket
//! upgrade) and refuses what it will not handle: a chunked body (411), an
//! expectation other than `100-continue` (417), more than one `Host` or
//! none (400), a control character in the request line or in a header's
//! value (400).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// The longest request head read.
pub const MAX_HEAD_BYTES: usize = 8192;
/// The longest request body read.
pub const MAX_BODY_BYTES: usize = 256 * 1024;
/// The most header fields read.
pub const MAX_HEADERS: usize = 64;

/// A request as read, and **not checked**: nothing here says that its
/// `Host` is one the listener serves, that the page behind its `Origin`
/// may make it, or that its peer may be answered. A handler is given a
/// [`crate::guard::Request`], which only [`crate::guard::admit`] makes.
///
/// Its `Debug` leaves out what a log must not hold: the `Authorization`
/// and the value of an `access_token` in the target.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct UncheckedRequest {
    /// The method.
    pub method: String,
    /// The request target (path and query).
    pub target: String,
    /// `Host`.
    pub host: Option<String>,
    /// `Origin`.
    pub origin: Option<String>,
    /// `Content-Type`.
    pub content_type: Option<String>,
    /// `Access-Control-Request-Headers`.
    pub request_headers: Option<String>,
    /// `Authorization`, whose value shows in no `Debug`.
    pub authorization: Option<Secret>,
    /// `Sec-WebSocket-Key`, when the request asks to upgrade to WebSocket
    /// (`Upgrade: websocket`, `Connection: Upgrade`,
    /// `Sec-WebSocket-Version: 13`).
    pub websocket_key: Option<String>,
    /// Whether the connection ends after the answer (`Connection: close`,
    /// or HTTP/1.0 without `keep-alive`).
    pub close: bool,
    /// The client waits for `100 Continue` before it sends the body.
    pub expect_continue: bool,
    /// The body.
    pub body: Vec<u8>,
}

impl core::fmt::Debug for UncheckedRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UncheckedRequest")
            .field("method", &self.method)
            .field("target", &without_token(&self.target))
            .field("host", &self.host)
            .field("origin", &self.origin)
            .field("content_type", &self.content_type)
            .field("request_headers", &self.request_headers)
            .field("authorization", &self.authorization)
            .field("websocket_key", &self.websocket_key)
            .field("close", &self.close)
            .field("expect_continue", &self.expect_continue)
            .field("body", &self.body)
            .finish()
    }
}

/// A text a log must not hold: its `Debug` is `[hidden]`.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// Hides `text`.
    pub fn new(text: String) -> Secret {
        Secret(text)
    }

    /// The text itself.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[hidden]")
    }
}

/// A request target without its `access_token` parameters (RFC 6750
/// section 2.3), whose values are secrets. The parts of a query are told
/// apart at `&` and at `;`, as some servers do.
pub fn without_token(target: &str) -> String {
    let Some((path, query)) = target.split_once('?') else {
        return target.to_string();
    };
    let mut out = path.to_string();
    let mut sep = '?';
    let mut rest = Some(query);
    while let Some(from) = rest {
        let end = from.find(['&', ';']);
        let part = &from[..end.unwrap_or(from.len())];
        if !is_token_parameter(part) {
            out.push(sep);
            out.push_str(part);
            sep = '&';
        }
        rest = end.map(|end| {
            // What stood before a part that stays goes with it.
            if sep != '?' {
                sep = if from[end..].starts_with(';') {
                    ';'
                } else {
                    '&'
                };
            }
            &from[end + 1..]
        });
    }
    out
}

/// Whether a part of a query is named `access_token`, whatever of its name
/// is percent-encoded.
pub(crate) fn is_token_parameter(part: &str) -> bool {
    let name = part.split('=').next().unwrap_or(part).as_bytes();
    let mut plain = Vec::with_capacity(name.len());
    let mut i = 0;
    while let Some(&b) = name.get(i) {
        let hex = |at: usize| name.get(at).and_then(|&b| char::from(b).to_digit(16));
        match (b, hex(i + 1), hex(i + 2)) {
            (b'%', Some(high), Some(low)) => {
                plain.push((high * 16 + low) as u8);
                i += 3;
            }
            _ => {
                plain.push(b);
                i += 1;
            }
        }
    }
    plain.eq_ignore_ascii_case(b"access_token")
}

/// Whether a header's value (after the spaces and tabs around it are
/// dropped) may be acted on, echoed or logged: no control character in
/// it, a tab between words included. A request line needs no such check
/// of its own: the head parser refuses one with a control character or a
/// space inside the target.
pub fn value_is_clean(value: &str) -> bool {
    !value.chars().any(char::is_control)
}

fn has_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|t| t.trim().eq_ignore_ascii_case(token))
}

/// Parses a complete head (through its blank line). `Err` is the status to
/// refuse it with.
pub fn parse_head(head: &[u8]) -> Result<(UncheckedRequest, usize), u16> {
    parse_head_within(head, MAX_BODY_BYTES)
}

/// [`parse_head`], refusing a body longer than `longest`.
pub(crate) fn parse_head_within(
    head: &[u8],
    longest: usize,
) -> Result<(UncheckedRequest, usize), u16> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut parsed = httparse::Request::new(&mut headers);
    match parsed.parse(head) {
        Ok(httparse::Status::Complete(n)) if n == head.len() => {}
        Ok(_) => return Err(400),
        Err(httparse::Error::TooManyHeaders) => return Err(431),
        Err(_) => return Err(400),
    }
    let version = parsed.version.ok_or(400u16)?;
    let target = parsed.path.ok_or(400u16)?;
    // No control character in the request line either. The parser lets
    // bytes above 0x7f through, and U+0080 to U+009F are controls written
    // in two of them.
    let method = parsed.method.ok_or(400u16)?;
    if !target.starts_with('/') || !value_is_clean(target) || !value_is_clean(method) {
        return Err(400);
    }
    let mut r = UncheckedRequest {
        method: method.to_string(),
        target: target.to_string(),
        close: version == 0,
        ..UncheckedRequest::default()
    };
    let (mut hosts, mut length, mut upgrade, mut connection_upgrade, mut ws_version, mut key) =
        (0usize, None::<usize>, false, false, false, None);
    for h in parsed.headers.iter() {
        let value = core::str::from_utf8(h.value)
            .map_err(|_| 400u16)?
            .trim_matches([' ', '\t']);
        // No control character inside a value (a tab between words
        // included): a value may be echoed in an answer or written to a
        // log, and must not carry a line break or a NUL there.
        if !value_is_clean(value) {
            return Err(400);
        }
        let once = |slot: &mut Option<String>| -> Result<(), u16> {
            if slot.replace(value.to_string()).is_some() {
                Err(400)
            } else {
                Ok(())
            }
        };
        match h.name.to_ascii_lowercase().as_str() {
            "host" => {
                hosts += 1;
                r.host = Some(value.to_string());
            }
            "origin" => once(&mut r.origin)?,
            "content-type" => once(&mut r.content_type)?,
            "authorization" => {
                let secret = Secret::new(value.to_string());
                if r.authorization.replace(secret).is_some() {
                    return Err(400);
                }
            }
            "access-control-request-headers" => r.request_headers = Some(value.to_string()),
            "content-length" => {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(400);
                }
                let n: usize = value.parse().map_err(|_| 413u16)?;
                if length.replace(n).is_some_and(|m| m != n) {
                    return Err(400);
                }
            }
            // No chunked bodies: a length is required.
            "transfer-encoding" => return Err(411),
            "connection" => {
                if has_token(value, "close") {
                    r.close = true;
                }
                if has_token(value, "keep-alive") && version == 0 {
                    r.close = false;
                }
                connection_upgrade |= has_token(value, "upgrade");
            }
            "upgrade" => upgrade |= has_token(value, "websocket"),
            // The one expectation there is (RFC 9110 section 10.1.1).
            "expect" => {
                if !value.eq_ignore_ascii_case("100-continue") {
                    return Err(417);
                }
                r.expect_continue = true;
            }
            "sec-websocket-version" => ws_version = value == "13",
            "sec-websocket-key" => once(&mut key)?,
            _ => {}
        }
    }
    // Exactly one Host (RFC 9112 section 3.2), also asked of HTTP/1.0 here.
    if hosts != 1 {
        return Err(400);
    }
    if upgrade && connection_upgrade {
        if !ws_version {
            return Err(426);
        }
        r.websocket_key = Some(key.filter(|k| !k.is_empty()).ok_or(400u16)?);
    }
    let length = length.unwrap_or(0);
    if length > longest {
        return Err(413);
    }
    Ok((r, length))
}

/// An answer: a status, headers and a body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// Header fields, in order. `Content-Length` and `Connection` are
    /// written by [`encode`], not given here.
    pub headers: Vec<(&'static str, String)>,
    /// The body.
    pub body: Vec<u8>,
    /// False for the answer to a `HEAD`: the headers say the body's
    /// length, and the body is not sent.
    pub send_body: bool,
}

impl Response {
    /// An answer with no headers and no body.
    pub fn new(status: u16) -> Response {
        Response {
            status,
            headers: Vec::new(),
            body: Vec::new(),
            send_body: true,
        }
    }

    /// Whether the body itself is sent.
    pub(crate) fn sends_body(&self) -> bool {
        self.send_body && self.status != 204
    }

    /// An error with its reason as plain text.
    pub fn error(status: u16) -> Response {
        let mut r = Response::new(status);
        r.headers
            .push(("Content-Type", "text/plain; charset=utf-8".into()));
        r.body = reason(status).as_bytes().to_vec();
        r
    }
}

/// The reason phrase of a status.
pub fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        417 => "Expectation Failed",
        415 => "Unsupported Media Type",
        423 => "Locked",
        426 => "Upgrade Required",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

/// The bytes of an answer. Header values are the handler's own; a CR or LF
/// in one (there should be none) is written as a space.
pub fn encode(r: &Response, close: bool) -> Vec<u8> {
    let mut out = encode_head(r, close);
    if r.sends_body() {
        out.extend_from_slice(&r.body);
    }
    out
}

/// [`encode`] without the body.
pub(crate) fn encode_head(r: &Response, close: bool) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {} {}\r\n", r.status, reason(r.status)).into_bytes();
    for (name, value) in &r.headers {
        let value: String = value
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if r.status != 204 {
        out.extend_from_slice(format!("Content-Length: {}\r\n", r.body.len()).as_bytes());
    }
    out.extend_from_slice(if close {
        b"Connection: close\r\n\r\n"
    } else {
        b"Connection: keep-alive\r\n\r\n"
    });
    out
}

/// A whole refusal that ends the connection: [`Response::error`], written.
pub fn refusal(status: u16) -> Vec<u8> {
    encode(&Response::error(status), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn head(text: &str) -> Result<(UncheckedRequest, usize), u16> {
        parse_head(text.replace('\n', "\r\n").as_bytes())
    }

    #[test]
    fn a_head_is_read() {
        let (r, n) = head(
            "POST /x-nmos/registration/v1.3/resource?a=b HTTP/1.1\nHost: 192.0.2.1:8010\nContent-Type: application/json\nOrigin: http://desk.example\ncontent-length: 12\n\n",
        )
        .unwrap();
        assert_eq!(
            (r.method.as_str(), r.target.as_str(), n),
            ("POST", "/x-nmos/registration/v1.3/resource?a=b", 12)
        );
        assert_eq!(r.host.as_deref(), Some("192.0.2.1:8010"));
        assert_eq!(r.content_type.as_deref(), Some("application/json"));
        assert_eq!(r.origin.as_deref(), Some("http://desk.example"));
        assert!(!r.close && r.websocket_key.is_none());
        let (r, _) = head("GET / HTTP/1.1\nHost: a\nConnection: close\n\n").unwrap();
        assert!(r.close);
        let (r, _) = head("GET / HTTP/1.0\nHost: a\n\n").unwrap();
        assert!(r.close);
        let (r, _) = head("GET / HTTP/1.0\nHost: a\nConnection: keep-alive\n\n").unwrap();
        assert!(!r.close);
    }

    #[test]
    fn heads_that_are_refused() {
        for (text, want) in [
            ("GET / HTTP/1.1\n\n", 400),
            ("GET / HTTP/1.1\nHost: a\nHost: b\n\n", 400),
            ("GET http://a/ HTTP/1.1\nHost: a\n\n", 400),
            ("GET / HTTP/1.1\nHost: a\nContent-Length: x\n\n", 400),
            (
                "GET / HTTP/1.1\nHost: a\nContent-Length: 1\nContent-Length: 2\n\n",
                400,
            ),
            ("GET / HTTP/1.1\nHost: a\nContent-Length: 99999999\n\n", 413),
            (
                "POST / HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\n\n",
                411,
            ),
            ("GET / HTTP/1.1\nHost: a\nOrigin: a\nOrigin: b\n\n", 400),
            (
                "GET / HTTP/1.1\nHost: a\nUpgrade: websocket\nConnection: Upgrade\n\n",
                426,
            ),
            (
                "GET / HTTP/1.1\nHost: a\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Version: 13\n\n",
                400,
            ),
            ("garbage\n\n", 400),
        ] {
            assert_eq!(head(text).unwrap_err(), want, "{text}");
        }
        let many: String = (0..MAX_HEADERS + 1)
            .map(|i| format!("X-{i}: 1\n"))
            .collect();
        assert_eq!(
            head(&format!("GET / HTTP/1.1\nHost: a\n{many}\n")).unwrap_err(),
            431
        );
    }

    /// The cases of Anyway Route's own reader (its `heads.rs`), which this
    /// one must be at least as strict as: a control character in the
    /// request line, and in a header line.
    #[test]
    fn control_characters_are_refused_in_the_request_line_and_in_values() {
        for line in [
            "GET /x\ny HTTP/1.1",
            "GET /x\ry HTTP/1.1",
            "GET\n /x HTTP/1.1",
            "GET /x\u{0}y HTTP/1.1",
            "GET /x\ty HTTP/1.1",
            "GET /x\u{7f} HTTP/1.1",
            "GET /x y HTTP/1.1",
            "GET  /x HTTP/1.1",
            "G\u{1}T /x HTTP/1.1",
        ] {
            let text = format!("{line}\r\nHost: localhost\r\n\r\n");
            assert_eq!(parse_head(text.as_bytes()).unwrap_err(), 400, "{line:?}");
        }
        for field in [
            "Origin: http://a.example\u{0}",
            "Origin: http://a\u{1b}[31m.example",
            "Origin: http://a.example\rSet-Cookie: x=1",
            "Origin: http://a.example\u{7f}",
            "Origin: http://a\t.example",
            "X-Other: a\u{0}b",
            "Access-Control-Request-Headers: a\u{8}b",
            "Ho\u{0}st: localhost",
            "Bad Name: x",
            ": x",
        ] {
            let text = format!("GET /x HTTP/1.1\r\nHost: localhost\r\n{field}\r\n\r\n");
            assert_eq!(parse_head(text.as_bytes()).unwrap_err(), 400, "{field:?}");
        }
        // A bare line feed ends a line for the parser as CR LF does; what
        // follows is then a field of its own, and must be one.
        let text =
            "GET /x HTTP/1.1\r\nHost: localhost\r\nOrigin: http://a.example\nnot a field\r\n\r\n";
        assert_eq!(parse_head(text.as_bytes()).unwrap_err(), 400);
        // Spaces and tabs around a value are dropped, not refused.
        let text = "GET /x HTTP/1.1\r\nHost: \t localhost \t\r\nOrigin:\thttp://a.example\r\n\r\n";
        let (r, _) = parse_head(text.as_bytes()).unwrap();
        assert_eq!(r.host.as_deref(), Some("localhost"));
        assert_eq!(r.origin.as_deref(), Some("http://a.example"));
    }

    #[test]
    fn a_token_is_read_and_shown_nowhere() {
        let (r, _) = head(
            "GET /ws?a=1&access_token=made-up-1&%61ccess_token=made-up-2&b HTTP/1.1\nHost: a\nAuthorization: Bearer made-up-3\n\n",
        )
        .unwrap();
        assert_eq!(
            r.authorization.as_ref().map(Secret::expose),
            Some("Bearer made-up-3")
        );
        assert_eq!(without_token(&r.target), "/ws?a=1&b");
        assert_eq!(without_token("/ws?access_token=made-up"), "/ws");
        for (target, want) in [
            ("/a?x=1;access_token=s", "/a?x=1"),
            ("/a?access_token=s;x=1", "/a?x=1"),
            ("/a?x=1;y=2&z;w", "/a?x=1;y=2&z;w"),
            ("/a?x=1&access%5Ftoken=s;y=2", "/a?x=1;y=2"),
            ("/a?", "/a?"),
            ("/a?&", "/a?&"),
        ] {
            assert_eq!(without_token(target), want);
        }
        assert!(!format!("{r:?}").contains("made-up"));
        // Two are a request that two readers could read two ways.
        assert_eq!(
            head("GET / HTTP/1.1\nHost: a\nAuthorization: Bearer a\nAuthorization: Bearer b\n\n"),
            Err(400)
        );
    }

    #[test]
    fn a_websocket_request_is_seen() {
        let (r, _) = head(
            "GET /ws HTTP/1.1\nHost: a\nUpgrade: WebSocket\nConnection: keep-alive, Upgrade\nSec-WebSocket-Version: 13\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\n\n",
        )
        .unwrap();
        assert_eq!(r.websocket_key.as_deref(), Some("dGhlIHNhbXBsZSBub25jZQ=="));
    }

    #[test]
    fn answers_are_written() {
        let mut r = Response {
            status: 200,
            headers: vec![
                ("Content-Type", "application/json".into()),
                ("X-A", "a\r\nb".into()),
                ("X-B", "a\u{0}b\u{7f}".into()),
            ],
            body: b"[]".to_vec(),
            send_body: true,
        };
        let text = String::from_utf8(encode(&r, false)).unwrap();
        assert_eq!(
            text,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-A: a  b\r\nX-B: a b \r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n[]"
        );
        r.send_body = false;
        assert!(
            String::from_utf8(encode(&r, true))
                .unwrap()
                .ends_with("Content-Length: 2\r\nConnection: close\r\n\r\n")
        );
        r.status = 204;
        r.headers.clear();
        assert_eq!(
            encode(&r, true),
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
        );
        let text = String::from_utf8(refusal(413)).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 413 Content Too Large\r\n")
                && text.ends_with("Connection: close\r\n\r\nContent Too Large")
        );
    }

    /// Found by the fuzzer: U+009E in the target, two bytes above 0x7f.
    #[test]
    fn a_control_character_in_the_request_line_is_refused() {
        for line in [
            "GET /nmos\u{9e} HTTP/1.1",
            "GET /a\u{85}b HTTP/1.1",
            "GET /a\u{7f} HTTP/1.1",
        ] {
            let head = format!("{line}\r\nHost: 127.0.0.1\r\n\r\n");
            assert_eq!(parse_head(head.as_bytes()).err(), Some(400), "{line:?}");
        }
        // Other text above ASCII is a target like any other.
        let head = "GET /caf\u{e9} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        assert!(parse_head(head.as_bytes()).is_ok());
    }
}
