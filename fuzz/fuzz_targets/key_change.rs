// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A chain of key changes: no panic, what reads is written the same, and a
//! chain never moves a peer it does not start at.
#![no_main]

use anyway_trust::{Fingerprint, Peer, PeerBook, Role, Rotation, Use};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(chain) = Rotation::decode_chain(data) else {
        return;
    };
    let bytes: Vec<u8> = chain.iter().flat_map(Rotation::encode).collect();
    assert_eq!(bytes, data);
    let mut book = PeerBook::new();
    book.approve(Peer {
        key: Fingerprint([7; 32]),
        name: "x".into(),
        r#use: Use::Control { role: Role::Admin },
        added: 0,
        added_by: "x".into(),
        was: Vec::new(),
    })
    .unwrap();
    let before = book.clone();
    let last = chain.last().unwrap().new_key();
    assert!(book.rotate(&last, &chain).is_err());
    assert_eq!(book, before);
});
