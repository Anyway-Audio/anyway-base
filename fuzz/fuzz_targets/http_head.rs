// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! `anyway_http::head::parse_head`, and `encode` of what it read.

#![no_main]

use anyway_http::guard::{admit, Policy};
use anyway_http::head::{encode, parse_head, Response, MAX_BODY_BYTES};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok((request, length)) = parse_head(data) else {
        return;
    };
    assert!(length <= MAX_BODY_BYTES);
    // Nothing it gives out holds a control character: every value may be
    // echoed in an answer or written to a log.
    let clean = |s: &str| !s.chars().any(char::is_control);
    assert!(clean(&request.method) && clean(&request.target));
    for value in [
        &request.host,
        &request.origin,
        &request.content_type,
        &request.request_headers,
        &request.websocket_key,
    ]
    .into_iter()
    .flatten()
    {
        assert!(clean(value), "{value:?}");
    }
    assert!(request.host.is_some());
    // An answer that echoes the Origin is one head and no more.
    let mut answer = Response::new(200);
    if let Some(origin) = &request.origin {
        answer
            .headers
            .push(("Access-Control-Allow-Origin", origin.clone()));
    }
    let bytes = encode(&answer, request.close);
    let text = core::str::from_utf8(&bytes).expect("an answer is text");
    assert_eq!(text.matches("\r\n\r\n").count(), 1);
    assert!(text.ends_with("\r\n\r\n"));
    // What the guard lets in under the default policy (no page listed):
    // nothing from a page that could change state or open a WebSocket.
    if let Ok(request) = admit(request, &Policy::default(), None) {
        let writes = !matches!(request.method(), "GET" | "HEAD" | "OPTIONS");
        if request.origin().is_some() {
            assert!(!writes && request.websocket_key().is_none());
            assert!(request.read_only());
        }
    }
});
