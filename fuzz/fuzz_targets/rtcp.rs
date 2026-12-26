// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! `anyway_stream_proto::rtcp::Compound::read` and everything it gives.

#![no_main]

use anyway_stream_proto::rtcp::{Compound, Outgoing, MAX_BYTES};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(read) = Compound::read(data) else {
        return;
    };
    // Whole words, a report at the front.
    assert!(data.len() >= 8 && data.len() % 4 == 0);
    let source = data.last_chunk::<4>().map_or(0, |b| u32::from_be_bytes(*b));
    let (info, block) = (read.sender_info(), read.about(source));
    // What was read, written again, reads the same.
    let mut out = [0; MAX_BYTES];
    let mut again = Outgoing::new(read.from(), b"x");
    if let Some(info) = &info {
        again = again.sender(info);
    }
    if let Some(block) = &block {
        again = again.about(block);
    }
    if read.says_goodbye() {
        again = again.goodbye();
    }
    let length = again.write(&mut out);
    let read_again = Compound::read(&out[..length]).expect("what is written reads");
    assert_eq!(read_again.from(), read.from());
    assert_eq!(read_again.sender_info(), info);
    assert_eq!(read_again.about(source), block);
    assert_eq!(read_again.says_goodbye(), read.says_goodbye());
});
