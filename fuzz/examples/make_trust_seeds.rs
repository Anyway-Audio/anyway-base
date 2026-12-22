// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Writes the seed corpora of `anyway-trust`'s targets:
//! `cargo +nightly run --example make_trust_seeds` in `fuzz/`.

use anyway_trust::rand_core::{TryCryptoRng, TryRng};
use anyway_trust::{
    Address, Approver, By, Channel, Decision, DeviceKey, Fingerprint, Outcome, Peer, PeerBook,
    Purpose, Requester, Rotation, Use,
};
use serde_json::{json, Value};
use std::fs;

/// Fixed bytes: the seeds are the same at every run, and no secret.
struct Seed(u8);

impl TryRng for Seed {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(7)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(7)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0 += 1;
        dst.fill(self.0);
        Ok(())
    }
}

impl TryCryptoRng for Seed {}

fn put(target: &str, name: &str, bytes: &[u8]) {
    let dir = format!("corpus/{target}");
    fs::create_dir_all(&dir).unwrap();
    fs::write(format!("{dir}/{name}"), bytes).unwrap();
}

fn main() {
    let mut rng = Seed(0);
    let (at, rt) = (Fingerprint([1; 32]), Fingerprint([2; 32]));
    let mut approver = Approver::new();
    let addresses = vec![
        Address::Ip("192.0.2.7".parse().unwrap(), 50_000),
        Address::Ip("2001:db8::7".parse().unwrap(), 50_000),
        Address::Name("studio.example".into(), 50_001),
    ];
    let (_, line) = approver
        .open_line(0, Purpose::Control, at, addresses, 1_000, &mut rng)
        .unwrap();
    put("pairing_line", "three-addresses", line.to_line().as_bytes());

    let channel = |own, peer| Channel::new(own, peer, [3; 32]);
    for (name, line) in [("hello", None), ("hello-line", Some(&line))] {
        let (r, hello) =
            Requester::start(channel(rt, at), Purpose::Control, "Phone", line, &mut rng).unwrap();
        put("pairing_messages", name, &hello.encode());
        let (_, challenge) = approver
            .hello(0, &channel(at, rt), hello, &mut rng)
            .unwrap();
        put("pairing_messages", "challenge", &challenge.encode());
        let (shown, reveal) = r.challenge(0, &challenge);
        put("pairing_messages", "reveal", &reveal.encode());
        put(
            "pairing_messages",
            "code",
            shown.code(0).unwrap().to_string().as_bytes(),
        );
    }
    let decision = Decision::new(Outcome::Approved, "Hall rack");
    put("pairing_messages", "decision", &decision.encode());
    put(
        "pairing_limits",
        "ask-approve",
        &[0, 1, 2, 1, 0, 2, 1, 200, 2, 2, 0, 3, 3, 3, 0, 4, 4, 0],
    );

    let keys: Vec<DeviceKey> = (0..3).map(|_| DeviceKey::generate(&mut rng)).collect();
    let steps = [
        Rotation::sign(&keys[0], &keys[1]),
        Rotation::sign(&keys[1], &keys[2]),
    ];
    put("key_change", "one", &steps[0].encode());
    let both = [steps[0].encode(), steps[1].encode()].concat();
    put(
        "key_change",
        "two",
        &[steps[0].encode(), steps[1].encode()].concat(),
    );

    // A host's part as Anyway Control writes it.
    let mut book: PeerBook<Value, Value> = PeerBook::new(json!({ "mode": "open" }));
    put("trust_book", "empty", book.to_json().unwrap().as_bytes());
    let uses = [
        Use::Control(json!({ "role": "admin" })),
        Use::Link {},
        Use::Device {},
    ];
    for (n, r#use) in uses.into_iter().enumerate() {
        let key = if n == 0 {
            steps[0].old()
        } else {
            Fingerprint([n as u8; 32])
        };
        let peer = Peer::new(key, "FOH", r#use, 1, By::ThisMachine);
        book.approve(peer).unwrap();
    }
    book.rotate(&steps[1].new_key(), &both).unwrap();
    book.remove(&Fingerprint([1; 32]), 2).unwrap();
    let by = By::Peer {
        name: "FOH".into(),
        key: steps[1].new_key(),
    };
    book.settings = json!({ "mode": "secure", "lock": { "by": by, "at": 3 } });
    put("trust_book", "full", book.to_json().unwrap().as_bytes());
    let newer = book.to_json().unwrap().replace("\"admin\"", "\"steward\"");
    put("trust_book", "newer", newer.as_bytes());
}
