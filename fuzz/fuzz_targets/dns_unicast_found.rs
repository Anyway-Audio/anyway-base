// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A browse through DNS servers at a made-up site: the fuzzer chooses the
//! services, how they come and go, the servers' quirks, the limits, and what
//! the servers do before they answer honestly. From then on whoever is there
//! is found and whoever has gone is told as gone, within a stated time. (The
//! target `dns_unicast` has servers that lie, and looks at bounds only.)

#![no_main]

#[path = "../../crates/anyway-dns/tests/support/dns_site.rs"]
mod dns_site;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut bytes = data.iter();
    // (When they are used up: a sequence of their own, or all servers would
    // do the same for ever.)
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut below = |n: u64| {
        let mut one = || match bytes.next() {
            Some(byte) => u64::from(*byte),
            None => {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x >> 20 & 0xff
            }
        };
        let of = if n > 256 { one() << 8 | one() } else { one() };
        of % n
    };
    let site = dns_site::Site::new(&mut below);
    if let Err(why) = site.run(&mut below) {
        panic!("{why}");
    }
});
