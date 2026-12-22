// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! One way to hash and to authenticate several fields: a label for the
//! purpose, then each field behind its length, so that no two lists of
//! fields give the same input.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

fn feed(mut put: impl FnMut(&[u8]), label: &str, fields: &[&[u8]]) {
    for part in core::iter::once(&label.as_bytes()).chain(fields) {
        put(&(part.len() as u64).to_be_bytes());
        put(part);
    }
}

/// SHA-256 over `label` and `fields`.
pub(crate) fn hash(label: &str, fields: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    feed(|b| h.update(b), label, fields);
    h.finalize().into()
}

fn keyed(key: &[u8; 16], label: &str, fields: &[&[u8]]) -> Hmac<Sha256> {
    // HMAC takes a key of any length, so this never takes the default.
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    feed(|b| m.update(b), label, fields);
    m
}

/// HMAC-SHA-256 with `key` over `label` and `fields`.
pub(crate) fn mac(key: &[u8; 16], label: &str, fields: &[&[u8]]) -> [u8; 32] {
    keyed(key, label, fields).finalize().into_bytes().into()
}

/// Whether `tag` is [`mac`] of the same, compared in constant time.
pub(crate) fn mac_ok(key: &[u8; 16], label: &str, fields: &[&[u8]], tag: &[u8; 32]) -> bool {
    keyed(key, label, fields).verify_slice(tag).is_ok()
}
