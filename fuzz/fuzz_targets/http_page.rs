// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! `anyway_http::page::serve`: one connection of a page listener, from
//! its first byte to its answer or its hand-over as a WebSocket upgrade.

#![no_main]

use anyway_http::page::{serve, File, WebOptions};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static FILES: &[File] = &[
    File::new(
        "/index.html",
        "text/html; charset=utf-8",
        b"<!doctype html>",
    ),
    File::gzip("/app.js", "text/javascript", b"\x1f\x8b\x08\x00"),
];

fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a runtime")
    })
}

fuzz_target!(|data: &[u8]| {
    // More than the listener's head and something behind it tells nothing new.
    let data = &data[..data.len().min(12 * 1024)];
    runtime().block_on(async {
        let mut options = WebOptions::new(FILES);
        options.ws_protocol = Some("example");
        options.ws_reserved = Some(("example-tls", "not built"));
        let (mut ours, theirs) = tokio::io::duplex(64 * 1024);
        ours.write_all(data).await.expect("room for the request");
        ours.shutdown().await.expect("our side ends");
        let upgrade = serve(theirs, &options).await;
        let handed_over = upgrade.is_some();
        if let Some(upgrade) = &upgrade {
            // The Origin handed to the program is one it may log.
            if let Some(origin) = &upgrade.origin {
                assert!(!origin.chars().any(char::is_control), "{origin:?}");
            }
        }
        drop(upgrade);
        let mut answer = Vec::new();
        ours.read_to_end(&mut answer).await.expect("the answer");
        // An upgrade is handed over unanswered; anything else is one
        // answer or (a client that sent no whole head) nothing.
        if handed_over {
            assert!(answer.is_empty());
        } else if !answer.is_empty() {
            assert!(answer.starts_with(b"HTTP/1.1 "));
            let head_end = answer
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("a whole head");
            let head = &answer[..head_end];
            assert!(!head.iter().any(|&b| b < 0x20 && b != b'\r' && b != b'\n'));
        }
    });
});
