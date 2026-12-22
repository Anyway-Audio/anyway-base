// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! `anyway_http::authority`: `authority` and `host_allowed`, and the
//! guard's `check` with the same text as `Host` and `Origin`.

#![no_main]

use anyway_http::authority::{authority, host_allowed, HostRule, Key};
use anyway_http::guard::{check, Checked, Cors};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let listed = [String::from("studio.example")];
    let parsed = authority(text);
    let served = host_allowed(text, &HostRule::lan(&listed));
    // A narrow listener serves nothing a LAN listener would not, and no
    // `.local` name; the connection's own address adds only a literal.
    let narrow = host_allowed(text, &HostRule::narrow(&listed));
    assert!(served || !narrow);
    let local = "203.0.113.5".parse().expect("an address");
    let at = host_allowed(text, &HostRule::narrow(&listed).at(local));
    if narrow {
        assert!(at);
        let a = parsed.clone().expect("a served Host is an authority");
        if let Key::Name(name) = &a.host {
            assert!(!name.ends_with(".local") && name != "local");
        }
    }
    if at && !narrow {
        let a = parsed.clone().expect("a served Host is an authority");
        assert!(!matches!(a.host, Key::Name(_)), "{text:?}");
    }
    // What is served was read as an authority, and reads the same again
    // from its own text.
    if served {
        let a = parsed.clone().expect("a served Host is an authority");
        assert!(a.port >= 1);
        let again = authority(&a.text).expect("its host reads again");
        assert_eq!(again.host, a.host);
    }
    if let Some(a) = &parsed {
        // The forms a browser could read as another host never pass.
        assert!(!a.text.contains(['@', '%', '/', '\\', '#', '?', ' ']));
        if let Key::Name(name) = &a.host {
            assert!(!name.is_empty() && !name.ends_with('.'));
        }
    }
    for method in ["GET", "POST", "DELETE"] {
        let request = Checked {
            method,
            host: Some(text),
            origin: Some(text),
            content_type: Some("application/json"),
            websocket: false,
        };
        let refused = check(&request, &Cors::default(), &HostRule::lan(&listed));
        // A WebSocket with an Origin is let in by no policy that lets no
        // page read, and nothing with an Origin where no page may come.
        let upgrade = Checked {
            websocket: true,
            ..request
        };
        if method == "GET" {
            assert!(check(&upgrade, &Cors::default(), &HostRule::lan(&listed)).is_err());
        }
        assert!(check(&request, &Cors::NoPages, &HostRule::lan(&listed)).is_err());
        // No page may write under the default policy, and no Host that is
        // not served is answered.
        if method != "GET" || !served {
            assert!(refused.is_err());
        }
    }
});
