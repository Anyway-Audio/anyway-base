// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! An answer read from a stream under bounds: for the client, and for the
//! fetching of an authorization server's keys. No deadline of its own: who
//! calls has one for the whole.

use std::prelude::rust_2024::*;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::head::{MAX_HEADERS, value_is_clean, without_token};

/// The longest head of an answer, and the longest trailers.
pub const MAX_ANSWER_HEAD_BYTES: usize = 16 * 1024;
/// The most interim answers (1xx) before the answer itself.
pub(crate) const MAX_INTERIM: usize = 4;
/// The longest line that begins a chunk, with its extensions.
const MAX_CHUNK_LINE: usize = 1024;

/// The head of an answer: its status and its fields, as they came. Its
/// `Debug` leaves out what a log must not hold: the values of fields that
/// carry secrets, and an `access_token` in a link.
#[derive(Clone, PartialEq, Eq)]
pub struct Head {
    /// The status.
    pub status: u16,
    fields: Vec<(String, String)>,
    /// Whether the connection may carry another request after this answer.
    pub(crate) keeps: bool,
    pub(crate) framing: Framing,
}

impl std::fmt::Debug for Head {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Head")
            .field("status", &self.status)
            .field("fields", &Fields(&self.fields))
            .finish_non_exhaustive()
    }
}

/// Header fields for a log: one that may carry a secret shows its name
/// alone.
pub(crate) struct Fields<'a>(pub(crate) &'a [(String, String)]);

impl std::fmt::Debug for Fields<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const SECRET: [&str; 8] = [
            "auth",
            "cookie",
            "token",
            "key",
            "secret",
            "session",
            "password",
            "credential",
        ];
        let mut map = f.debug_map();
        for (name, value) in self.0 {
            let lower = name.to_ascii_lowercase();
            if SECRET.iter().any(|s| lower.contains(s)) {
                map.entry(name, &format_args!("[hidden]"));
            } else {
                map.entry(name, &without_token(value));
            }
        }
        map.finish()
    }
}

/// Where the body ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Framing {
    None,
    Length(usize),
    Chunked,
    /// Where the connection does.
    ToEnd,
}

/// Why no answer was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The connection ended before the first byte of the answer.
    Silent,
    /// It ended inside the answer.
    Cut,
    /// It is not HTTP/1, or not plain where it ends.
    Bad,
    /// The body is longer than asked for.
    TooLarge,
}

impl Head {
    /// The first field of this name, whatever its case.
    #[cfg_attr(not(feature = "client"), allow(dead_code))]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Every field of this name, in order.
    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.fields
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Whether a field that is a list of words has this one.
    pub(crate) fn has_word(&self, name: &str, word: &str) -> bool {
        self.all(name)
            .flat_map(|v| v.split(','))
            .any(|w| w.trim().eq_ignore_ascii_case(word))
    }

    /// Reads a head at the start of `bytes`: it and its length, or `None`
    /// while more must come. `method`: of the request it answers.
    pub(crate) fn parse(bytes: &[u8], method: &str) -> Result<Option<(Head, usize)>, Fault> {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut parsed = httparse::Response::new(&mut headers);
        let end = match parsed.parse(bytes) {
            Ok(httparse::Status::Complete(n)) if n <= MAX_ANSWER_HEAD_BYTES => n,
            Ok(httparse::Status::Partial) if bytes.len() < MAX_ANSWER_HEAD_BYTES => {
                return Ok(None);
            }
            _ => return Err(Fault::Bad),
        };
        // RFC 9110 section 15: 100 to 599. The parser takes any three
        // digits.
        let status = parsed
            .code
            .filter(|c| (100..600).contains(c))
            .ok_or(Fault::Bad)?;
        let old = parsed.version != Some(1);
        let mut fields = Vec::with_capacity(parsed.headers.len());
        for h in parsed.headers.iter() {
            // A device may put any bytes in a field nobody reads: they
            // become U+FFFD, and are no reason to lose the answer.
            let value = String::from_utf8_lossy(h.value);
            let value = value.trim_matches([' ', '\t']);
            // (A tab may stand between two words: RFC 9110 section 5.5.)
            if value.split('\t').any(|part| !value_is_clean(part)) {
                return Err(Fault::Bad);
            }
            fields.push((h.name.to_string(), value.to_string()));
        }
        let mut head = Head {
            status,
            fields,
            keeps: false,
            framing: Framing::None,
        };
        head.framing = head.framing_of(method, old)?;
        head.keeps =
            !old && !head.has_word("connection", "close") && head.framing != Framing::ToEnd;
        Ok(Some((head, end)))
    }

    /// RFC 9112 section 6.3, and nothing that two readers could read two
    /// ways.
    fn framing_of(&self, method: &str, old: bool) -> Result<Framing, Fault> {
        let one = |name: &str| {
            let mut all = self.all(name);
            match (all.next(), all.next()) {
                (v, None) => Ok(v.map(str::to_string)),
                _ => Err(Fault::Bad),
            }
        };
        let (coding, length) = (one("transfer-encoding")?, one("content-length")?);
        let framing = match (coding, length) {
            (Some(coding), None) if coding.eq_ignore_ascii_case("chunked") && !old => {
                Framing::Chunked
            }
            (Some(_), _) => return Err(Fault::Bad),
            (None, Some(length)) => {
                let digits = !length.is_empty() && length.bytes().all(|b| b.is_ascii_digit());
                Framing::Length(length.parse().ok().filter(|_| digits).ok_or(Fault::Bad)?)
            }
            (None, None) => Framing::ToEnd,
        };
        // No answer was asked for in another coding, so none is decoded.
        if self
            .all("content-encoding")
            .any(|v| !v.is_empty() && !v.eq_ignore_ascii_case("identity"))
        {
            return Err(Fault::Bad);
        }
        let none = method == "HEAD" || matches!(self.status, 100..=199 | 204 | 304);
        Ok(if none { Framing::None } else { framing })
    }
}

/// Reads more into `carry`: false at the end of the stream.
async fn more<S: AsyncRead + Unpin>(
    stream: &mut S,
    carry: &mut Vec<u8>,
    most: usize,
) -> Result<bool, Fault> {
    let mut buf = [0u8; 4096];
    let room = most.clamp(1, buf.len());
    match stream.read(&mut buf[..room]).await {
        Ok(0) => Ok(false),
        Ok(n) => {
            carry.extend_from_slice(&buf[..n]);
            Ok(true)
        }
        // An end that TLS did not announce is one of these.
        Err(_) => Err(Fault::Cut),
    }
}

/// Reads the head of the answer to a request of `method`, past any interim
/// ones. `carry` holds what was read past it. `came` is called when the
/// first byte is there.
pub(crate) async fn read_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    carry: &mut Vec<u8>,
    method: &str,
    mut came: impl FnMut(),
) -> Result<Head, Fault> {
    let mut begun = !carry.is_empty();
    if begun {
        came();
    }
    let mut interim = 0;
    // How much was there when the head was last tried. It is tried again
    // when another line has ended, by the parser itself: a search of our
    // own for its end could find another. The lines are few (64 fields),
    // so a head that comes a byte at a time costs no more than that many
    // tries.
    let mut tried = 0;
    loop {
        // An empty line before an answer is no part of HTTP/1.1, and
        // would be a line that costs nothing.
        if carry.first().is_some_and(|b| *b != b'H') {
            return Err(Fault::Bad);
        }
        if carry[tried.min(carry.len())..].contains(&b'\n') || carry.len() >= MAX_ANSWER_HEAD_BYTES
        {
            tried = carry.len();
            if let Some((head, end)) = Head::parse(carry, method)? {
                carry.drain(..end);
                tried = 0;
                // 101 is an answer: to a request to upgrade.
                if !matches!(head.status, 100 | 102..=199) {
                    return Ok(head);
                }
                interim += 1;
                if interim > MAX_INTERIM {
                    return Err(Fault::Bad);
                }
                continue;
            }
        }
        let room = MAX_ANSWER_HEAD_BYTES.saturating_sub(carry.len());
        match more(stream, carry, room).await {
            Ok(true) if !begun => {
                begun = true;
                came();
            }
            Ok(true) => {}
            _ if !begun => return Err(Fault::Silent),
            // The end: it was damaged, or it was cut off.
            _ => return Err(Head::parse(carry, method).err().unwrap_or(Fault::Cut)),
        }
    }
}

/// Reads the body that follows `head`, at most `limit` bytes of it. What
/// was read past it stays in `carry`.
pub(crate) async fn read_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    carry: &mut Vec<u8>,
    head: &Head,
    limit: usize,
) -> Result<Vec<u8>, Fault> {
    let mut body = Vec::new();
    match head.framing {
        Framing::None => {}
        Framing::Length(length) => {
            if length > limit {
                return Err(Fault::TooLarge);
            }
            take(stream, carry, &mut body, length).await?;
        }
        Framing::ToEnd => {
            body = std::mem::take(carry);
            while body.len() <= limit {
                let room = (limit - body.len()).saturating_add(1);
                if !more(stream, &mut body, room).await? {
                    return Ok(body);
                }
            }
            return Err(Fault::TooLarge);
        }
        Framing::Chunked => loop {
            let size = chunk(stream, carry).await?;
            if size == 0 {
                trailers(stream, carry).await?;
                break;
            }
            if size > (limit - body.len()) as u64 {
                return Err(Fault::TooLarge);
            }
            take(stream, carry, &mut body, size as usize).await?;
            let mut end = Vec::with_capacity(2);
            take(stream, carry, &mut end, 2).await?;
            if end != b"\r\n" {
                return Err(Fault::Bad);
            }
        },
    }
    Ok(body)
}

/// Moves `n` bytes to `into`, from `carry` and then the stream. Memory is
/// taken as they come, not as they were announced.
async fn take<S: AsyncRead + Unpin>(
    stream: &mut S,
    carry: &mut Vec<u8>,
    into: &mut Vec<u8>,
    n: usize,
) -> Result<(), Fault> {
    let had = n.min(carry.len());
    into.extend(carry.drain(..had));
    let mut left = n - had;
    while left > 0 {
        let before = into.len();
        if !more(stream, into, left).await? {
            return Err(Fault::Cut);
        }
        left -= into.len() - before;
    }
    Ok(())
}

/// The size of the next chunk (RFC 9112 section 7.1); its extensions are
/// passed over.
async fn chunk<S: AsyncRead + Unpin>(stream: &mut S, carry: &mut Vec<u8>) -> Result<u64, Fault> {
    loop {
        match httparse::parse_chunk_size(carry) {
            Ok(httparse::Status::Complete((end, size))) if end <= MAX_CHUNK_LINE => {
                carry.drain(..end);
                return Ok(size);
            }
            Ok(httparse::Status::Partial) if carry.len() < MAX_CHUNK_LINE => {}
            _ => return Err(Fault::Bad),
        }
        if !more(stream, carry, MAX_CHUNK_LINE - carry.len()).await? {
            return Err(Fault::Cut);
        }
    }
}

/// Passes over the trailers, to the empty line that ends them.
async fn trailers<S: AsyncRead + Unpin>(stream: &mut S, carry: &mut Vec<u8>) -> Result<(), Fault> {
    let mut passed = 0;
    loop {
        while let Some(end) = carry.iter().position(|b| *b == b'\n') {
            let empty = matches!(&carry[..end], b"" | b"\r");
            carry.drain(..=end);
            if empty {
                return Ok(());
            }
            passed += end + 1;
        }
        let room = MAX_ANSWER_HEAD_BYTES
            .checked_sub(passed + carry.len())
            .filter(|room| *room > 0)
            .ok_or(Fault::Bad)?;
        if !more(stream, carry, room).await? {
            return Err(Fault::Cut);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// Reads one whole answer, given to the reader `step` bytes at a time.
    async fn read(text: &[u8], step: usize, limit: usize) -> Result<(u16, Vec<u8>, usize), Fault> {
        let (mut a, mut b) = tokio::io::duplex(step);
        let text = text.to_vec();
        let sent = tokio::spawn(async move {
            let _ = a.write_all(&text).await;
        });
        let mut carry = Vec::new();
        let head = read_head(&mut b, &mut carry, "GET", || ()).await;
        let out = match head {
            Ok(head) => {
                let body = read_body(&mut b, &mut carry, &head, limit).await;
                body.map(|body| (head.status, body, carry.len()))
            }
            Err(e) => Err(e),
        };
        drop(b);
        let _ = sent.await;
        out
    }

    #[tokio::test]
    async fn answers_are_put_together_however_they_are_cut() {
        let head = "HTTP/1.1 200 OK\r\n";
        for (text, want) in [
            (format!("{head}Content-Length: 2\r\n\r\n{{}}"), "{}"),
            (format!("{head}\r\n{{}}"), "{}"),
            (
                format!(
                    "{head}Transfer-Encoding: chunked\r\n\r\n1\r\n{{\r\n1;x=y\r\n}}\r\n0\r\n\r\n"
                ),
                "{}",
            ),
            (
                format!(
                    "{head}Transfer-Encoding: Chunked\r\n\r\nA\r\n0123456789\r\n0\r\nX: y\r\nZ: a\r\n\r\n"
                ),
                "0123456789",
            ),
            (
                format!(
                    "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\n{head}Content-Length: 1\r\n\r\na"
                ),
                "a",
            ),
            (format!("{head}Content-Length: 0\r\n\r\n"), ""),
            ("HTTP/1.1 204 No Content\r\n\r\n".to_string(), ""),
            (
                format!("{head}Server: a\tb\r\nContent-Length: 1\r\n\r\na"),
                "a",
            ),
            (
                format!("{head}X: \u{e9}\r\nContent-Length: 1\r\n\r\na"),
                "a",
            ),
        ] {
            for step in [1, 2, 3, 7, 4096] {
                let (_, body, over) = read(text.as_bytes(), step, 64).await.unwrap();
                assert_eq!(
                    (body.as_slice(), over),
                    (want.as_bytes(), 0),
                    "{text} {step}"
                );
            }
        }
    }

    #[tokio::test]
    async fn what_can_be_read_two_ways_is_refused() {
        let ok = "HTTP/1.1 200 OK\r\n";
        for (text, fault) in [
            (
                format!("{ok}Content-Length: 1\r\nContent-Length: 1\r\n\r\na"),
                Fault::Bad,
            ),
            (
                format!("{ok}Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
                Fault::Bad,
            ),
            (
                format!("{ok}Transfer-Encoding: gzip, chunked\r\n\r\n"),
                Fault::Bad,
            ),
            (
                format!("{ok}Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"),
                Fault::Bad,
            ),
            (
                "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".into(),
                Fault::Bad,
            ),
            (format!("{ok}Content-Length: -1\r\n\r\n"), Fault::Bad),
            (format!("{ok}Content-Length: +1\r\n\r\na"), Fault::Bad),
            (format!("{ok}Content-Length: 1, 1\r\n\r\na"), Fault::Bad),
            (
                format!("{ok}Content-Length: 99999999999999999999999\r\n\r\n"),
                Fault::Bad,
            ),
            (
                format!("{ok}Content-Encoding: gzip\r\nContent-Length: 1\r\n\r\na"),
                Fault::Bad,
            ),
            (format!("{ok}Content-Length: 65\r\n\r\n"), Fault::TooLarge),
            (format!("{ok}\r\n{}", "a".repeat(65)), Fault::TooLarge),
            (
                format!("{ok}Transfer-Encoding: chunked\r\n\r\n41\r\n"),
                Fault::TooLarge,
            ),
            (
                format!(
                    "{ok}Transfer-Encoding: chunked\r\n\r\n40\r\n{}\r\n1\r\n",
                    "a".repeat(64)
                ),
                Fault::TooLarge,
            ),
            (
                format!("{ok}Transfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n"),
                Fault::TooLarge,
            ),
            (
                format!("{ok}Transfer-Encoding: chunked\r\n\r\n1\r\nab\r\n"),
                Fault::Bad,
            ),
            (
                format!(
                    "{ok}Transfer-Encoding: chunked\r\n\r\n1;{}\r\n",
                    "x".repeat(2000)
                ),
                Fault::Bad,
            ),
            (
                format!(
                    "{ok}Transfer-Encoding: chunked\r\n\r\n0\r\n{}",
                    "X: y\r\n".repeat(4000)
                ),
                Fault::Bad,
            ),
            (format!("{ok}Content-Length: 5\r\n\r\nab"), Fault::Cut),
            (
                format!("{ok}Transfer-Encoding: chunked\r\n\r\n5\r\nab"),
                Fault::Cut,
            ),
            (
                format!("{ok}Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n"),
                Fault::Cut,
            ),
            (ok.into(), Fault::Cut),
            (String::new(), Fault::Silent),
            ("nonsense\r\n\r\n".into(), Fault::Bad),
            (
                format!("{ok}X: {}\r\n\r\n", "a".repeat(MAX_ANSWER_HEAD_BYTES)),
                Fault::Bad,
            ),
            (format!("{ok}{}\r\n", "X: y\r\n".repeat(65)), Fault::Bad),
            ("HTTP/1.1 100 Continue\r\n\r\n".repeat(5), Fault::Bad),
            // Found by the fuzz target: read whole and a byte at a time,
            // these ended differently.
            (format!("\r\n\r\n{ok}\r\n"), Fault::Bad),
            (
                format!("{ok}\n\r\nX: y\r\n\r\n{}", "a".repeat(65)),
                Fault::TooLarge,
            ),
            (format!("{ok}X\u{1}"), Fault::Bad),
            ("HTTP/1.1 073 x\r\n\r\n".into(), Fault::Bad),
            ("HTTP/1.1 600 x\r\n\r\n".into(), Fault::Bad),
        ] {
            for step in [1, 4096] {
                assert_eq!(
                    read(text.as_bytes(), step, 64).await,
                    Err(fault),
                    "{text} {step}"
                );
            }
        }
    }

    #[test]
    fn a_body_that_is_not_there_and_a_connection_that_is_kept() {
        let of = |text: &str, method| Head::parse(text.as_bytes(), method).unwrap().unwrap().0;
        let long = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n";
        assert_eq!(of(long, "HEAD").framing, Framing::None);
        assert_eq!(
            of("HTTP/1.1 304 -\r\nContent-Length: 9\r\n\r\n", "GET").framing,
            Framing::None
        );
        assert!(of(long, "GET").keeps);
        assert!(
            !of(
                "HTTP/1.1 200 OK\r\nConnection: x, Close\r\nContent-Length: 9\r\n\r\n",
                "GET"
            )
            .keeps
        );
        assert!(!of("HTTP/1.0 200 OK\r\nContent-Length: 9\r\n\r\n", "GET").keeps);
        assert!(!of("HTTP/1.1 200 OK\r\n\r\n", "GET").keeps);
        let head = of("HTTP/1.1 200 OK\r\nx-a:  b \r\nX-A: c\r\n\r\n", "GET");
        assert_eq!((head.get("X-a"), head.all("x-A").count()), (Some("b"), 2));
    }
}
