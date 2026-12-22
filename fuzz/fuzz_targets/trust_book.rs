// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The store of approved peers: no panic, and a file that reads is written
//! to one that reads the same.
#![no_main]

use anyway_trust::{By, PeerBook, MAX_BOOK_BYTES, MAX_PEERS};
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

/// The same from a host that forgot to be strict: what is missing is filled
/// in, what is not known is skipped.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct LooseSettings {
    mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    lock: Option<LooseLock>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct LooseLock {
    by: By,
    #[serde(default)]
    at: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct LooseTerms {
    #[serde(default = "admin")]
    role: Role,
}

fn admin() -> Role {
    Role::Admin
}

fuzz_target!(|data: &[u8]| {
    let strict = Book::from_json(data);
    // A loose host reads no more than a strict one.
    let loose = PeerBook::<LooseTerms, LooseSettings>::from_json(data);
    assert_eq!(strict.is_ok(), loose.is_ok());
    let (Ok(book), Ok(loose)) = (strict, loose) else {
        return;
    };
    assert!(book.peers().len() <= MAX_PEERS);
    for p in book.peers() {
        let role = loose.control(&p.key).map(|t| &t.role);
        assert_eq!(book.control(&p.key).map(|t| &t.role), role);
    }
    match book.to_json() {
        Ok(text) => assert_eq!(Book::from_json(text.as_bytes()), Ok(book)),
        // Only for its length: a compact file grows when it is written.
        Err(_) => assert!(data.len() > MAX_BOOK_BYTES / 4),
    }
});
