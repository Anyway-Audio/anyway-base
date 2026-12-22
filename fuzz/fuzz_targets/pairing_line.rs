// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A pasted pairing line: no panic, and a line that reads is written the
//! same (white space aside).
#![no_main]

use anyway_trust::Invite;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    if let Ok(invite) = Invite::from_line(text) {
        let line: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(invite.to_line().as_str(), line);
    }
});
