// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Any order of requests, reveals, typed codes, refusals and waiting: the
//! approver keeps its bounds, and only the digits of a request that was
//! revealed in its own channel, and in time, approve it.
#![no_main]

use anyway_trust::rand_core::{TryCryptoRng, TryRng};
use anyway_trust::{
    Approver, CODE_LIFE_MS, Channel, Fingerprint, MAX_PENDING, Purpose, REQUEST_BURST,
    REQUEST_REFILL_MS, Requester, ShownCode,
};
use libfuzzer_sys::fuzz_target;

/// A counter: repeatable, and never the same bytes twice.
struct Count(u64);

impl TryRng for Count {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.try_next_u64()? as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 += 1;
        Ok(self.0)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let b = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for Count {}

fuzz_target!(|data: &[u8]| {
    let (mut a, mut rng, mut now, mut taken) = (Approver::new(), Count(0), 0u64, 0u64);
    // What each of eight keys shows, and since when.
    let mut shown: [Option<(ShownCode, u64)>; 8] = [const { None }; 8];
    for op in data.as_chunks::<2>().0 {
        let who = usize::from(op[1] % 8);
        let (at, rt) = (Fingerprint([99; 32]), Fingerprint([who as u8; 32]));
        let channel = |own, peer| Channel {
            own,
            peer,
            exporter: [who as u8; 32],
        };
        match op[0] % 5 {
            0 => {
                let (r, hello) =
                    Requester::start(channel(rt, at), Purpose::Control, "x", None, &mut rng)
                        .unwrap();
                if let Ok((_, challenge)) = a.hello(now, &channel(at, rt), hello, &mut rng) {
                    taken += 1;
                    let (s, reveal) = r.challenge(now, &challenge);
                    a.reveal(now, &channel(at, rt), &reveal).unwrap();
                    shown[who] = Some((s, now));
                }
            }
            1 => now += u64::from(op[1]) * 1_000,
            2 => {
                let Some((s, since)) = &shown[who] else {
                    continue;
                };
                let code = s.code(*since).unwrap();
                if let Ok(ok) = a.approve(now, &code) {
                    assert_eq!(ok.channel.peer, rt);
                    assert!(now - since < CODE_LIFE_MS);
                    shown[who] = None;
                }
            }
            3 => a.closed(&channel(at, rt)),
            _ => {
                if let Some(r) = a.requests(now).first() {
                    assert!(a.deny(r.id));
                }
            }
        }
        assert!(a.requests(now).len() <= MAX_PENDING);
        assert!(taken <= u64::from(REQUEST_BURST) + now / REQUEST_REFILL_MS);
    }
});
