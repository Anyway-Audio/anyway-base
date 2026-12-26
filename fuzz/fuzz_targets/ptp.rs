// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! `anyway_stream_proto::ptp::parse`, with a round trip through `ptp::write`;
//! and `ptp::management::parse` on the same bytes, which must agree with
//! it on the header (the `ptp_management` target goes further); and
//! `ptp::signaling::parse` on them, with every TLV and a round trip
//! through `ptp::signaling::write`.

#![no_main]

use anyway_stream_proto::ptp;
use libfuzzer_sys::fuzz_target;

fn signaling(data: &[u8], m: &ptp::signaling::Signaling<'_>) {
    let (header, message) = ptp::parse(data).expect("its header was read");
    assert_eq!(header, m.header);
    assert_eq!(message, ptp::Message::Other);
    let mut kept = Vec::new();
    for tlv in m.tlvs() {
        kept.extend(tlv);
    }
    let bytes = ptp::signaling::write(&header, m.target, &kept).expect("it fitted before");
    let again = ptp::signaling::parse(&bytes).expect("a written message parses");
    assert_eq!(again.target, m.target);
    assert_eq!(again.header.source, header.source);
    assert_eq!(again.header.flags, header.flags);
    assert!(again.tlvs().eq(kept.into_iter().map(Ok)));
}

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = ptp::management::parse(data) {
        assert_eq!(m.header.message_type, ptp::MANAGEMENT);
    }
    if let Ok(m) = ptp::signaling::parse(data) {
        signaling(data, &m);
    }
    let Ok((header, message)) = ptp::parse(data) else {
        return;
    };
    let _ = header.correction_ns();
    let _ = header.two_step();
    // A message of a type that is not read further has no writer.
    let Some(bytes) = ptp::write(&header, &message) else {
        return;
    };
    let (header_again, message_again) = ptp::parse(&bytes).expect("a written message parses");
    assert_eq!(message_again, message);
    assert_eq!(header_again, header);
});
