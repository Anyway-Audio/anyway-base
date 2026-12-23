// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! `anyway_http::client`: an answer that a server makes up, read whole and
//! a byte at a time (the same must come of both), and a URL out of its
//! text.

#![no_main]

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use anyway_http::client::{read_answer, Error, Url};
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncRead, ReadBuf};

/// The most bytes of body asked for.
const LIMIT: usize = 100;

/// Gives a byte at each read.
struct Drops<'a>(&'a [u8]);

impl AsyncRead for Drops<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some((first, rest)) = self.0.split_first() {
            buf.put_slice(&[*first]);
            self.0 = rest;
        }
        Poll::Ready(Ok(()))
    }
}

fuzz_target!(|data: &[u8]| {
    let run = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    for method in ["GET", "HEAD"] {
        let (mut whole, mut drops) = (data, Drops(data));
        let a = run.block_on(read_answer(&mut whole, method, LIMIT));
        let b = run.block_on(read_answer(&mut drops, method, LIMIT));
        assert_eq!(a, b);
        match a {
            Ok(answer) => {
                assert!(answer.body.len() <= LIMIT);
                assert!(method != "HEAD" || answer.body.is_empty());
                assert_ne!(answer.head.status, 100);
            }
            Err(Error::TooLarge(head)) => assert!(head.status >= 101),
            Err(e) => assert!(matches!(e, Error::Closed | Error::Unreadable)),
        }
    }
    if let Ok(text) = core::str::from_utf8(data) {
        if let Ok(url) = Url::parse(text) {
            // What is written of it is read as the same.
            let again = url.to_string();
            if !text.to_ascii_lowercase().contains("access") && !text.contains('%') {
                assert_eq!(Url::parse(&again).as_ref(), Ok(&url), "{again}");
            }
            assert!(url.target().bytes().all(|b| b.is_ascii_graphic()));
        }
    }
});
