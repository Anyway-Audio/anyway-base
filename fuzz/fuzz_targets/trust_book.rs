// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The store of approved peers: no panic, and a file that reads is written
//! to one that reads the same.
#![no_main]

use anyway_trust::{PeerBook, MAX_PEERS};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(book) = PeerBook::from_json(data) {
        assert!(book.peers().len() <= MAX_PEERS);
        assert_eq!(PeerBook::from_json(book.to_json().as_bytes()), Ok(book));
    }
});
