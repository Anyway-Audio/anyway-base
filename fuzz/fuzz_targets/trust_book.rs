// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The store of approved peers: no panic, and a file that reads is written
//! to one that reads the same.
#![no_main]

use anyway_trust::{By, PeerBook, MAX_PEERS};
use libfuzzer_sys::fuzz_target;
use serde::{Deserialize, Serialize};

/// A host's part, as Anyway Control writes it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lock: Option<Lock>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Lock {
    by: By,
    at: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Terms {
    role: Role,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    Viewer,
    Operator,
    Admin,
}

type Book = PeerBook<Terms, Settings>;

fuzz_target!(|data: &[u8]| {
    if let Ok(book) = Book::from_json(data) {
        assert!(book.peers().len() <= MAX_PEERS);
        assert_eq!(Book::from_json(book.to_json().as_bytes()), Ok(book));
    }
});
