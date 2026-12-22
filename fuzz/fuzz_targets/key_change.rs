// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A chain of key changes: no panic, what reads is written the same, and a
//! store follows only a chain that is properly signed from its peer on.
#![no_main]

use anyway_trust::{By, Fingerprint, Nothing, Peer, PeerBook, Rotation, Use};
use libfuzzer_sys::fuzz_target;

fn book(key: Fingerprint) -> PeerBook {
    let mut book = PeerBook::new(Nothing {});
    let control = Use::Control(Nothing {});
    book.approve(Peer::new(key, "x", control, 0, By::ThisMachine))
        .unwrap();
    book
}

fuzz_target!(|data: &[u8]| {
    let nobodys = Fingerprint([7; 32]);
    let mut stranger = book(nobodys);
    assert!(stranger.rotate(&nobodys, data).is_err());
    let Ok(chain) = Rotation::decode_chain(data) else {
        return;
    };
    let bytes: Vec<u8> = chain.iter().flat_map(Rotation::encode).collect();
    assert_eq!(bytes, data);
    let (first, last) = (chain[0].old(), chain.last().unwrap().new_key());
    assert!(stranger.rotate(&last, data).is_err());
    assert_eq!(stranger, book(nobodys));
    let mut peers = book(first);
    if peers.rotate(&last, data).is_ok() {
        assert!(peers.control(&last).is_some());
        assert!(peers.to_json().is_ok());
    }
});
