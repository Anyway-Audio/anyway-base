// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! `anyway_http::auth`: an access token and a key set read from bytes
//! that anybody can send, and the claims asked every question.

#![no_main]

use anyway_http::auth::{KeySet, Permission, Unverified, MAX_KEYS};
use base64ct::{Base64UrlUnpadded, Encoding};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The text as a key set.
    let keys = KeySet::parse(data).unwrap_or_default();
    assert!(keys.len() <= MAX_KEYS);
    // As a whole token.
    if let Ok(text) = core::str::from_utf8(data) {
        if let Ok(token) = Unverified::parse(text) {
            ask(&token, &keys);
        }
    }
    // As the claims of one, so that the JSON inside is reached without the
    // fuzzer having to write base64; and as its header.
    let part = Base64UrlUnpadded::encode_string;
    let header = part(br#"{"alg":"RS512"}"#);
    if let Ok(token) = Unverified::parse(&format!("{header}.{}.AAAA", part(data))) {
        ask(&token, &keys);
    }
    let claims = part(br#"{"iss":"a","sub":"b","aud":"*","client_id":"c","exp":9}"#);
    if let Ok(token) = Unverified::parse(&format!("{}.{claims}.AAAA", part(data))) {
        assert!(token.claimed().good_at(8, 0) && !token.claimed().good_at(9, 5));
        ask(&token, &keys);
    }
});

fn ask(token: &Unverified, keys: &KeySet) {
    // Nobody signed it.
    assert!(token.verify(keys).is_none());
    let claims = token.claimed();
    assert!(!claims.good_at(claims.expires, u64::MAX));
    let _ = claims.is_for(["node-1.studio.example", "stage.example", ""]);
    for api in ["connection", "node", ""] {
        // A base path can be read at most, and a path that can be used
        // can only be so by a claim that opens the base path too.
        assert!(!claims.allows(Permission::Write, api, ""));
        for permission in [Permission::Read, Permission::Write] {
            if claims.allows(permission, api, "single/senders/a/staged") {
                assert!(claims.allows(Permission::Read, api, ""));
            }
        }
    }
}
