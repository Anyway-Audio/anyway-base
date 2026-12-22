// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The four pairing messages and typed digits: no panic, and what reads is
//! written the same.
#![no_main]

use anyway_trust::{Challenge, Code, Decision, Hello, MAX_MESSAGE_BYTES, Reveal, name_ok};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = Hello::decode(data) {
        assert_eq!(m.encode(), data);
        assert!(data.len() <= MAX_MESSAGE_BYTES);
    }
    if let Ok(m) = Challenge::decode(data) {
        assert_eq!(m.encode(), data);
    }
    if let Ok(m) = Reveal::decode(data) {
        assert_eq!(m.encode(), data);
    }
    if let Ok(m) = Decision::decode(data) {
        assert_eq!(m.encode(), data);
        assert!(name_ok(&m.name));
    }
    if let Ok(text) = core::str::from_utf8(data) {
        if let Ok(code) = text.parse::<Code>() {
            assert_eq!(code.to_string().parse(), Ok(code));
        }
    }
});
