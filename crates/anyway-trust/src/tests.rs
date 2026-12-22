// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

use crate::rand_core::{TryCryptoRng, TryRng};
use crate::*;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::convert::Infallible;
use p256::ecdsa::signature::Signer;
use p256::pkcs8::EncodePrivateKey;
use proptest::prelude::*;

/// Bytes from a counter hashed with a seed: repeatable, for tests only.
pub(crate) struct Seeded(u64, u64);

impl Seeded {
    fn new(seed: u64) -> Seeded {
        Seeded(seed, 0)
    }
}

impl TryRng for Seeded {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.try_next_u64()? as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(32) {
            self.1 += 1;
            let h = crate::hash::hash("test", &[&self.0.to_le_bytes(), &self.1.to_le_bytes()]);
            chunk.copy_from_slice(&h[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for Seeded {}

/// Always the same byte.
struct Fixed(u8);

impl TryRng for Fixed {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from_ne_bytes([self.0; 4]))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(u64::from_ne_bytes([self.0; 8]))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        dst.fill(self.0);
        Ok(())
    }
}

impl TryCryptoRng for Fixed {}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn fp(b: u8) -> Fingerprint {
    Fingerprint([b; 32])
}

/// The two ends of one honest channel: approver's, requester's.
fn channel(approver: Fingerprint, requester: Fingerprint, exporter: u8) -> (Channel, Channel) {
    let exporter = [exporter; 32];
    (
        Channel {
            own: approver,
            peer: requester,
            exporter,
        },
        Channel {
            own: requester,
            peer: approver,
            exporter,
        },
    )
}

/// A whole request up to the shown digits.
fn ask(
    a: &mut Approver,
    now: u64,
    (at, rt): &(Channel, Channel),
    purpose: Purpose,
    line: Option<&Invite>,
    rng: &mut Seeded,
) -> Result<ShownCode, PairingError> {
    let (r, hello) = Requester::start(rt.clone(), purpose, "Kitchen phone", line, rng)?;
    let hello = Hello::decode(&hello.encode()).unwrap();
    let (_, challenge) = a.hello(now, at, hello, rng)?;
    let challenge = Challenge::decode(&challenge.encode()).unwrap();
    let (shown, reveal) = r.challenge(now, &challenge);
    a.reveal(now, at, &Reveal::decode(&reveal.encode()).unwrap())?;
    Ok(shown)
}

fn stranger(
    a: &mut Approver,
    now: u64,
    who: u8,
    rng: &mut Seeded,
) -> Result<ShownCode, PairingError> {
    ask(
        a,
        now,
        &channel(fp(1), fp(who), who),
        Purpose::Control,
        None,
        rng,
    )
}

/// A code that is not `c`.
fn other(c: Code) -> Code {
    let n: u32 = c.to_string().replace(' ', "").parse().unwrap();
    alloc::format!("{:06}", (n + 1) % 1_000_000)
        .parse()
        .unwrap()
}

// ---- Vectors ----

/// The key and signature of RFC 6979 A.2.5 (P-256, SHA-256, "sample"), and
/// the fingerprint of that key computed outside this crate.
#[test]
fn key_vectors() {
    let d = unhex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
    let key = p256::ecdsa::SigningKey::from_slice(&d).unwrap();
    let sig: p256::ecdsa::Signature = key.sign(b"sample");
    let want = unhex(
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716\
         F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
    );
    assert_eq!(sig.to_bytes().to_vec(), want);
    let key = DeviceKey::from_pkcs8_der(key.to_pkcs8_der().unwrap().as_bytes()).unwrap();
    assert_eq!(key.sign(b"sample").to_vec(), want);
    assert!(
        key.public()
            .verify(b"sample", &want.clone().try_into().unwrap())
    );
    let f = key.fingerprint();
    assert_eq!(
        f.to_string(),
        "5a7a78cca4a0f420d9bc62bb669c3c2759e39f723d3ae10dcbe0f0815a07ecd4"
    );
    assert_eq!(f.short(), "5a7a 78cc a4a0 f420");
    assert_eq!(f.to_string().parse(), Ok(f));
    let back = DeviceKey::from_pkcs8_der(&key.to_pkcs8_der()).unwrap();
    assert_eq!(back.fingerprint(), f);
    // The private key never shows in a debug print.
    assert_eq!(alloc::format!("{key:?}"), "DeviceKey(5a7a 78cc a4a0 f420)");
}

/// The digits, the commitment, the line and its proof, against values
/// computed outside this crate from the written protocol
/// (docs/design/pairing.md).
#[test]
fn pairing_vectors() {
    let (at, rt) = channel(fp(0x11), fp(0x22), 0x33);
    let (r, hello) = Requester::start(
        rt.clone(),
        Purpose::Control,
        "Kitchen phone",
        None,
        &mut Fixed(0x55),
    )
    .unwrap();
    let mut want = alloc::vec![1, 1, 1, 13];
    want.extend_from_slice(b"Kitchen phone");
    want.extend(unhex(
        "4020797ab7f719cd891039c043fec7a6f8dd32c8237c41204a30607c8d25db2a",
    ));
    want.push(0);
    assert_eq!(hello.encode(), want);
    let mut a = Approver::new();
    let (_, challenge) = a.hello(0, &at, hello, &mut Fixed(0x44)).unwrap();
    let (shown, reveal) = r.challenge(0, &challenge);
    assert_eq!(shown.code(0).unwrap().to_string(), "755 783");
    a.reveal(0, &at, &reveal).unwrap();
    assert!(a.approve(0, &"755783".parse().unwrap()).is_ok());

    let (_, line) = a
        .open_line(
            0,
            Purpose::Control,
            fp(0x11),
            alloc::vec![
                Address::Ip("192.0.2.7".parse().unwrap(), 50000),
                Address::Name("studio.example".into(), 50001),
            ],
            INVITE_LIFE_MS,
            &mut Fixed(0x66),
        )
        .unwrap();
    assert_eq!(
        line.to_line().as_str(),
        "anyway-pair:IAEBERERERERERERERERERERERERERERERERERERERERERFmZmZmZmZmZmZmZmZmZmZmAgTAAAIHw1ABDnN0dWRpby5leGFtcGxlw1GpFdWI"
    );
    let (_, hello) = Requester::start(
        rt,
        Purpose::Control,
        "Kitchen phone",
        Some(&line),
        &mut Fixed(0x55),
    )
    .unwrap();
    let mut tail = alloc::vec![1];
    tail.extend(unhex("ee5408c71d932bd9"));
    tail.extend(unhex(
        "4791f840599d1897ff1209ba16341122c76dc738941cbdd8a39d6b408a318a46",
    ));
    assert!(hello.encode().ends_with(&tail));
    // The secret never shows in a debug print.
    assert!(!alloc::format!("{line:?}").contains("102"));
}

// ---- The pairing ----

#[test]
fn a_pairing_end_to_end() {
    let (mut a, mut rng) = (Approver::new(), Seeded::new(1));
    let shown = stranger(&mut a, 0, 2, &mut rng).unwrap();
    let [request] = &a.requests(5_000)[..] else {
        panic!("one request")
    };
    assert_eq!(
        (request.name.as_str(), request.fingerprint, request.age_ms),
        ("Kitchen phone", fp(2), 5_000)
    );
    let waiting = Decision::new(Outcome::Waiting, "Hall");
    assert!(shown.decision(5_000, &waiting).unwrap().is_none());
    // As a person types it.
    let typed = shown.code(5_000).unwrap().to_string();
    let ok = a.approve(5_000, &typed.parse().unwrap()).unwrap();
    assert_eq!(ok.channel.peer, fp(2));
    let said = Decision::new(Outcome::Approved, "Hall");
    let said = Decision::decode(&said.encode()).unwrap();
    let pairing = shown.decision(6_000, &said).unwrap().unwrap();
    assert_eq!(pairing.name(), "Hall");
    assert_eq!(pairing.confirm(), (fp(1), "Hall".into(), Purpose::Control));
    // Used up.
    assert_eq!(
        a.approve(6_000, &typed.parse().unwrap()),
        Err(ApproveError::NothingAsks)
    );
}

/// Someone in the middle, with a channel to each side: the two sets of
/// digits differ, the honest side's digits approve nothing, and searching
/// is held to the limits.
#[test]
fn someone_in_the_middle_fails() {
    let mut agreed = 0;
    for seed in 0..500 {
        let (mut a, mut rng) = (Approver::new(), Seeded::new(seed));
        // The phone's channel ends at the attacker, who plays the device
        // with a free choice of nonce, made before the phone opens its
        // commitment.
        let (_, phone) = channel(fp(66), fp(2), 7);
        let (r, _hello) =
            Requester::start(phone, Purpose::Control, "Kitchen phone", None, &mut rng).unwrap();
        let (shown, _reveal) = r.challenge(
            0,
            &Challenge::decode(&[&[2, 1][..], &[9; 32]].concat()).unwrap(),
        );
        // Now it knows the phone's digits, and asks the device as itself
        // under the phone's name, again and again, keeping a request whose
        // digits agree.
        let mut tries = 0;
        let mut now = 0;
        while now < CODE_LIFE_MS {
            let own = channel(fp(1), fp(66), (tries % 251) as u8);
            match ask(&mut a, now, &own, Purpose::Control, None, &mut rng) {
                Ok(mine) => {
                    tries += 1;
                    if mine.code(now) == shown.code(0) {
                        break;
                    }
                }
                Err(e) => {
                    assert_eq!(e, PairingError::Busy);
                    now += 1_000;
                }
            }
        }
        assert!(tries <= 8, "{tries} draws in the life of one code");
        match a.approve(now.min(CODE_LIFE_MS - 1), &shown.code(0).unwrap()) {
            Ok(_) => agreed += 1,
            Err(e) => assert!(matches!(
                e,
                ApproveError::Wrong { .. } | ApproveError::NothingAsks
            )),
        }
    }
    // 500 people paired under attack: 0.4 % of one success expected.
    assert_eq!(agreed, 0);
}

/// The nonce cannot be chosen after the other side's is seen.
#[test]
fn the_commitment_binds() {
    let (mut a, mut rng) = (Approver::new(), Seeded::new(3));
    let (at, rt) = channel(fp(1), fp(2), 9);
    let (r, hello) = Requester::start(rt, Purpose::Control, "x", None, &mut rng).unwrap();
    let (_, challenge) = a.hello(0, &at, hello, &mut rng).unwrap();
    let (shown, _) = r.challenge(0, &challenge);
    let another = Reveal::decode(&[&[3, 1][..], &[1; 32]].concat()).unwrap();
    assert_eq!(a.reveal(0, &at, &another), Err(PairingError::Broken));
    assert!(a.requests(0).is_empty());
    assert_eq!(
        a.approve(0, &shown.code(0).unwrap()),
        Err(ApproveError::NothingAsks)
    );
}

/// Every field that was seen changes the digits.
#[test]
fn the_digits_cover_everything() {
    let code = |at: u8, rt: u8, ex: u8, name: &str, mine: u8, theirs: u8| {
        let (_, c) = channel(fp(at), fp(rt), ex);
        let (r, _) = Requester::start(c, Purpose::Control, name, None, &mut Fixed(mine)).unwrap();
        let ch = Challenge::decode(&[&[2, 1][..], &[theirs; 32]].concat()).unwrap();
        r.challenge(0, &ch).0.code(0).unwrap()
    };
    let base = code(1, 2, 3, "a", 4, 5);
    assert_eq!(base, code(1, 2, 3, "a", 4, 5));
    for changed in [
        code(9, 2, 3, "a", 4, 5),
        code(1, 9, 3, "a", 4, 5),
        code(1, 2, 9, "a", 4, 5),
        code(1, 2, 3, "b", 4, 5),
        code(1, 2, 3, "a", 9, 5),
        code(1, 2, 3, "a", 4, 9),
        code(2, 1, 3, "a", 4, 5),
    ] {
        assert_ne!(base, changed);
    }
}

#[test]
fn wrong_codes_pause_pairing() {
    let (mut a, mut rng) = (Approver::new(), Seeded::new(4));
    let shown = stranger(&mut a, 0, 2, &mut rng).unwrap();
    let right = shown.code(0).unwrap();
    let wrong = other(right);
    assert_eq!(a.approve(0, &wrong), Err(ApproveError::Wrong { left: 2 }));
    assert_eq!(a.approve(0, &wrong), Err(ApproveError::Wrong { left: 1 }));
    assert_eq!(a.approve(0, &wrong), Err(ApproveError::Paused));
    // Even the right one now; and nobody may ask.
    assert_eq!(a.approve(0, &right), Err(ApproveError::Paused));
    assert_eq!(
        stranger(&mut a, 1, 3, &mut rng).unwrap_err(),
        PairingError::Busy
    );
    // After the pause it starts again, from nothing.
    let later = WRONG_CODE_PAUSE_MS;
    assert_eq!(a.approve(later, &right), Err(ApproveError::NothingAsks));
    let shown = stranger(&mut a, later, 3, &mut rng).unwrap();
    assert!(a.approve(later, &shown.code(later).unwrap()).is_ok());
}

/// F3: slips made long ago do not add up with one made today.
#[test]
fn old_slips_are_forgotten() {
    let (mut a, mut rng) = (Approver::new(), Seeded::new(14));
    let month = 30 * 24 * 3_600_000;
    for now in [0, month] {
        let shown = stranger(&mut a, now, 2, &mut rng).unwrap();
        let wrong = other(shown.code(now).unwrap());
        assert_eq!(a.approve(now, &wrong), Err(ApproveError::Wrong { left: 2 }));
        assert_eq!(a.approve(now, &wrong), Err(ApproveError::Wrong { left: 1 }));
    }
}

#[test]
fn a_slip_does_not_cost_the_request() {
    let (mut a, mut rng) = (Approver::new(), Seeded::new(5));
    let shown = stranger(&mut a, 0, 2, &mut rng).unwrap();
    let right = shown.code(0).unwrap();
    assert!(a.approve(0, &other(right)).is_err());
    assert!(a.approve(0, &right).is_ok());
}

#[test]
fn codes_lapse_on_both_sides() {
    let (mut a, mut rng) = (Approver::new(), Seeded::new(6));
    let shown = stranger(&mut a, 0, 2, &mut rng).unwrap();
    let code = shown.code(CODE_LIFE_MS - 1).unwrap();
    assert!(shown.code(CODE_LIFE_MS).is_none());
    assert_eq!(
        a.approve(CODE_LIFE_MS, &code),
        Err(ApproveError::NothingAsks)
    );
    let said = Decision::new(Outcome::Approved, "Hall");
    assert_eq!(
        shown.decision(CODE_LIFE_MS, &said).unwrap_err(),
        PairingError::Lapsed
    );
}

#[test]
fn requests_are_bounded() {
    let (mut a, mut rng) = (Approver::new(), Seeded::new(7));
    for who in 2..6 {
        stranger(&mut a, 0, who, &mut rng).unwrap();
    }
    // Full: a fifth key waits; the same key again replaces its own.
    assert_eq!(
        stranger(&mut a, 0, 6, &mut rng).unwrap_err(),
        PairingError::Busy
    );
    stranger(&mut a, 0, 5, &mut rng).unwrap();
    assert_eq!(a.requests(0).len(), MAX_PENDING);
    // The burst is spent now, whoever asks.
    assert_eq!(
        stranger(&mut a, 0, 5, &mut rng).unwrap_err(),
        PairingError::Busy
    );
    // One with a line still gets in, in the oldest stranger's place.
    let (_, line) = a
        .open_line(
            0,
            Purpose::Control,
            fp(1),
            alloc::vec![Address::Name("a.b".into(), 1)],
            1000,
            &mut rng,
        )
        .unwrap();
    let c = channel(fp(1), fp(9), 9);
    let shown = ask(&mut a, 0, &c, Purpose::Control, Some(&line), &mut rng).unwrap();
    assert!(a.requests(0).iter().all(|r| r.fingerprint != fp(2)));
    assert_eq!(
        a.approve(0, &shown.code(0).unwrap()).unwrap().channel.peer,
        fp(9)
    );
}

#[test]
fn a_line_is_for_one_pairing_and_one_purpose() {
    let (mut a, mut rng) = (Approver::new(), Seeded::new(8));
    let at = alloc::vec![Address::Name("studio.example".into(), 5000)];
    let (_, line) = a
        .open_line(0, Purpose::Link, fp(1), at.clone(), u64::MAX, &mut rng)
        .unwrap();
    let line = Invite::from_line(&line.to_line()).unwrap();
    let c = channel(fp(1), fp(2), 1);
    // A link without a line, a line for another purpose, another device's.
    assert_eq!(
        ask(&mut a, 0, &c, Purpose::Link, None, &mut rng).unwrap_err(),
        PairingError::NeedsLine
    );
    assert_eq!(
        ask(&mut a, 0, &c, Purpose::Control, Some(&line), &mut rng).unwrap_err(),
        PairingError::BadLine
    );
    let elsewhere = channel(fp(3), fp(2), 1);
    assert_eq!(
        ask(&mut a, 0, &elsewhere, Purpose::Link, Some(&line), &mut rng).unwrap_err(),
        PairingError::WrongDevice
    );
    // A proof relayed into another channel does not hold.
    let (_, hello) =
        Requester::start(c.1.clone(), Purpose::Link, "x", Some(&line), &mut rng).unwrap();
    let relayed = channel(fp(1), fp(66), 1).0;
    assert_eq!(
        a.hello(0, &relayed, hello, &mut rng).unwrap_err(),
        PairingError::BadLine
    );
    // Once.
    let shown = ask(&mut a, 0, &c, Purpose::Link, Some(&line), &mut rng).unwrap();
    assert!(a.approve(0, &shown.code(0).unwrap()).is_ok());
    assert_eq!(
        ask(&mut a, 0, &c, Purpose::Link, Some(&line), &mut rng).unwrap_err(),
        PairingError::BadLine
    );
    // Lapsed, however long was asked for.
    let (_, line) = a
        .open_line(0, Purpose::Link, fp(1), at.clone(), u64::MAX, &mut rng)
        .unwrap();
    assert_eq!(
        ask(
            &mut a,
            INVITE_LIFE_MS,
            &c,
            Purpose::Link,
            Some(&line),
            &mut rng
        )
        .unwrap_err(),
        PairingError::BadLine
    );
    // Closed by hand; and spent by five tries.
    let (id, line) = a
        .open_line(
            INVITE_LIFE_MS,
            Purpose::Link,
            fp(1),
            at.clone(),
            1000,
            &mut rng,
        )
        .unwrap();
    assert!(a.close_line(id));
    assert_eq!(
        ask(
            &mut a,
            INVITE_LIFE_MS,
            &c,
            Purpose::Link,
            Some(&line),
            &mut rng
        )
        .unwrap_err(),
        PairingError::BadLine
    );
    let (_, line) = a
        .open_line(INVITE_LIFE_MS, Purpose::Link, fp(1), at, 1000, &mut rng)
        .unwrap();
    for _ in 0..5 {
        ask(
            &mut a,
            INVITE_LIFE_MS,
            &c,
            Purpose::Link,
            Some(&line),
            &mut rng,
        )
        .unwrap();
    }
    assert_eq!(
        ask(
            &mut a,
            INVITE_LIFE_MS,
            &c,
            Purpose::Link,
            Some(&line),
            &mut rng
        )
        .unwrap_err(),
        PairingError::BadLine
    );
}

#[test]
fn a_closed_or_denied_request_is_gone() {
    let (mut a, mut rng) = (Approver::new(), Seeded::new(9));
    let shown = stranger(&mut a, 0, 2, &mut rng).unwrap();
    let c = channel(fp(1), fp(2), 2).0;
    assert!(a.waits(0, &c));
    a.closed(&c);
    assert!(!a.waits(0, &c));
    assert_eq!(
        a.approve(0, &shown.code(0).unwrap()),
        Err(ApproveError::NothingAsks)
    );
    stranger(&mut a, 0, 2, &mut rng).unwrap();
    let id = a.requests(0)[0].id;
    assert!(a.deny(id) && !a.deny(id));
    // A device never pairs with itself.
    assert_eq!(
        stranger(&mut a, 0, 1, &mut rng).unwrap_err(),
        PairingError::Broken
    );
}

#[test]
fn typed_codes_read_as_people_type() {
    for ok in ["482913", "482 913", " 482-913 ", "4 8 2 9 1 3"] {
        assert_eq!(ok.parse::<Code>().unwrap().to_string(), "482 913");
    }
    for bad in ["", "48291", "4829131", "48291a", "+482913", "٤٨٢٩١٣"] {
        assert!(bad.parse::<Code>().is_err(), "{bad}");
    }
    assert_eq!("000007".parse::<Code>().unwrap().to_string(), "000 007");
}

#[test]
fn names_that_mislead_are_refused() {
    for ok in ["Kitchen phone", "Küche 📱", "a"] {
        assert!(name_ok(ok), "{ok}");
    }
    let long = "x".repeat(65);
    for bad in [
        "",
        "  ",
        "a\nb",
        "a\u{202e}b",
        "a\u{200b}",
        "\u{feff}a",
        &long,
    ] {
        assert!(!name_ok(bad), "{bad:?}");
    }
}

// ---- The line ----

#[test]
fn a_line_survives_mail_and_finds_slips() {
    let (_, line) = Approver::new()
        .open_line(
            0,
            Purpose::Link,
            fp(1),
            alloc::vec![Address::Ip("2001:db8::1".parse().unwrap(), 50000)],
            1000,
            &mut Seeded::new(1),
        )
        .unwrap();
    let text = line.to_line();
    let (head, tail) = text.split_at(40);
    assert_eq!(
        Invite::from_line(&alloc::format!("  {head}\r\n {tail}\n")),
        Ok(line)
    );
    assert_eq!(
        Invite::from_line(&text[..text.len() - 1]),
        Err(InviteError::Damaged)
    );
    assert_eq!(
        Invite::from_line("https://example.com"),
        Err(InviteError::NotALine)
    );
    assert_eq!(Invite::from_line("anyway-pair:"), Err(InviteError::Damaged));
    let body = text.strip_prefix("anyway-pair:").unwrap();
    for i in 0..body.len() {
        let mut b: Vec<u8> = body.bytes().collect();
        b[i] = if b[i] == b'A' { b'B' } else { b'A' };
        let t = alloc::format!("anyway-pair:{}", String::from_utf8(b).unwrap());
        assert!(Invite::from_line(&t).is_err(), "slip at {i}");
    }
}

#[test]
fn a_line_has_somewhere_to_call() {
    let mut a = Approver::new();
    let mut open = |addresses| {
        a.open_line(0, Purpose::Link, fp(1), addresses, 1, &mut Seeded::new(1))
            .is_some()
    };
    let name = |n: &str| alloc::vec![Address::Name(n.into(), 1)];
    assert!(open(name("studio.example")));
    assert!(!open(alloc::vec![]));
    assert!(!open(alloc::vec![Address::Name("a".into(), 0)]));
    assert!(!open(alloc::vec![Address::Ip(
        "0.0.0.0".parse().unwrap(),
        1
    )]));
    for bad in ["", ".", "a..b", "-a", "a b", "a/b", "ü", &"a".repeat(64)] {
        assert!(!open(name(bad)), "{bad}");
    }
    assert!(!open(alloc::vec![Address::Name("a".into(), 1); 5]));
}

// ---- The store ----

/// What a host adds: Anyway Control's roles, mode and device lock, as it
/// writes them.
mod host {
    use crate::{By, Fingerprint, Use};
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub(super) enum Role {
        Viewer,
        Operator,
        Admin,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Terms {
        pub(super) role: Role,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub(super) enum Mode {
        Open,
        SecureStrict,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct DeviceLock {
        pub(super) by: By,
        pub(super) at: u64,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Settings {
        pub(super) mode: Mode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub(super) lock: Option<DeviceLock>,
    }

    pub(super) type Book = crate::PeerBook<Terms, Settings>;

    pub(super) fn book() -> Book {
        Book::new(Settings {
            mode: Mode::Open,
            lock: None,
        })
    }

    /// What such a host asks of the store.
    pub(super) trait Roles {
        fn role(&self, key: &Fingerprint) -> Option<Role>;
        fn set_role(&mut self, key: &Fingerprint, role: Role) -> bool;
        fn has_admin(&self) -> bool;
    }

    impl Roles for Book {
        fn role(&self, key: &Fingerprint) -> Option<Role> {
            self.control(key).map(|t| t.role)
        }
        fn set_role(&mut self, key: &Fingerprint, role: Role) -> bool {
            self.control_mut(key).map(|t| t.role = role).is_some()
        }
        fn has_admin(&self) -> bool {
            let admin = Use::Control(Terms { role: Role::Admin });
            self.peers().iter().any(|p| p.r#use == admin)
        }
    }
}

use host::{Book, DeviceLock, Mode, Role, Roles, Terms, book};

fn peer(key: Fingerprint, r#use: Use<Terms>) -> Peer<Terms> {
    Peer::new(key, "FOH laptop", r#use, 1_766_400_000, By::ThisMachine)
}

fn control(role: Role) -> Use<Terms> {
    Use::Control(Terms { role })
}

#[test]
fn the_store_file() {
    let mut b = book();
    assert_eq!(b.settings.mode, Mode::Open);
    b.approve(peer(fp(0x11), control(Role::Admin))).unwrap();
    b.approve(peer(fp(0x22), Use::Link {})).unwrap();
    b.approve(peer(fp(0x33), Use::Device {})).unwrap();
    b.remove(&fp(0x22), 1_766_400_001).unwrap();
    b.settings.mode = Mode::SecureStrict;
    b.settings.lock = Some(DeviceLock {
        by: By::Peer {
            name: "FOH laptop".into(),
            key: fp(0x11),
        },
        at: 5,
    });
    // Pinned: a file written today reads in every later version.
    let want = r#"{
  "anyway_trust": 1,
  "settings": {
    "mode": "secure-strict",
    "lock": {
      "by": {
        "as": "peer",
        "name": "FOH laptop",
        "key": "1111111111111111111111111111111111111111111111111111111111111111"
      },
      "at": 5
    }
  },
  "peers": [
    {
      "key": "1111111111111111111111111111111111111111111111111111111111111111",
      "name": "FOH laptop",
      "use": {"for":"control","role":"admin"},
      "added": 1766400000,
      "added_by": {
        "as": "this-machine"
      }
    },
    {
      "key": "3333333333333333333333333333333333333333333333333333333333333333",
      "name": "FOH laptop",
      "use": {"for":"device"},
      "added": 1766400000,
      "added_by": {
        "as": "this-machine"
      }
    }
  ],
  "removed": [
    {
      "key": "2222222222222222222222222222222222222222222222222222222222222222",
      "at": 1766400001
    }
  ]
}
"#;
    assert_eq!(b.to_json().unwrap(), want);
    assert_eq!(Book::from_json(want.as_bytes()), Ok(b));

    // Nothing doubtful is skipped or taken for less.
    for (from, to) in [
        ("\"control\",", "\"control\"; "),
        ("\"secure-strict\"", "\"off\""),
        (
            "3333333333333333333333333333333333333333333333333333333333333333",
            "1111111111111111111111111111111111111111111111111111111111111111",
        ),
        (
            "2222222222222222222222222222222222222222222222222222222222222222",
            "1111111111111111111111111111111111111111111111111111111111111111",
        ),
        ("3333333333", "333333333"),
        ("\"at\": 5", "\"at\": -5"),
        (
            "\"name\": \"FOH laptop\",\n      \"use\"",
            "\"name\": \"\",\n      \"use\"",
        ),
        ("\"added\"", "\"until\": 1, \"added\""),
        ("\"anyway_trust\": 1", "\"anyway_trust\": 0"),
        ("    \"mode\": \"secure-strict\",\n", ""),
        ("\"settings\": {", "\"settings\": {\"new\": 1, "),
        ("\"settings\"", "\"setting\""),
    ] {
        assert!(want.contains(from), "{from}");
        let bad = want.replacen(from, to, 1);
        assert_eq!(
            Book::from_json(bad.as_bytes()),
            Err(BookError::Damaged),
            "{to}"
        );
    }
    let newer = want.replacen("\"anyway_trust\": 1", "\"anyway_trust\": 2, \"new\": 1", 1);
    assert_eq!(Book::from_json(newer.as_bytes()), Err(BookError::Version));
    assert_eq!(Book::from_json(b""), Err(BookError::Damaged));
    let huge = alloc::vec![b' '; MAX_BOOK_BYTES + 1];
    assert_eq!(Book::from_json(&huge), Err(BookError::Damaged));
}

/// An older version reads a newer one's store: what a peer is approved for
/// that it does not know in every detail gives that peer nothing, leaves
/// the others alone, and is written back as it was.
#[test]
fn an_unknown_use_fails_closed_for_that_peer_only() {
    let mut b = book();
    b.approve(peer(fp(1), control(Role::Admin))).unwrap();
    b.approve(peer(fp(2), control(Role::Admin))).unwrap();
    let file = b.to_json().unwrap();
    let known = r#"{"for":"control","role":"admin"}"#;
    for newer in [
        r#"{"for":"intercom","rooms":[1,2]}"#,
        r#"{"for":"control","role":"steward"}"#,
        r#"{"for":"control","role":"admin","until":9}"#,
        r#"{"for":"control","role":"admin","role":"viewer"}"#,
        r#""control""#,
    ] {
        let file = file.replacen(known, newer, 1);
        let mut b = Book::from_json(file.as_bytes()).expect(newer);
        assert_eq!(b.get(&fp(1)).unwrap().r#use, Use::Unknown {});
        assert_eq!((b.role(&fp(1)), b.role(&fp(2))), (None, Some(Role::Admin)));
        assert_eq!(b.to_json().unwrap(), file);
        // Not turned into something known by the way; removed like any.
        assert!(!b.set_role(&fp(1), Role::Admin));
        assert_eq!(
            b.approve(peer(fp(1), control(Role::Admin))),
            Err(BookError::Taken)
        );
        b.remove(&fp(2), 1);
        assert!(!b.has_admin());
        assert!(b.remove(&fp(1), 1).is_some());
    }
    // Who did it, unknown: nothing hangs on it.
    let by = r#""as": "this-machine""#;
    let file = file.replacen(by, r#""as": "robot", "arm": 2"#, 1);
    let b = Book::from_json(file.as_bytes()).unwrap();
    assert!(matches!(b.peers()[0].added_by, By::Unknown(_)));
    assert_eq!(b.to_json().unwrap(), file);
    assert_eq!(b.role(&fp(1)), Some(Role::Admin));
}

/// F8: a controller may call itself "this computer", and is still shown and
/// kept as the controller it is.
#[test]
fn nobody_passes_for_this_machine_by_name() {
    let mallory = By::Peer {
        name: "this computer".into(),
        key: fp(0x11),
    };
    assert_ne!(mallory, By::ThisMachine);
    assert_eq!(By::ThisMachine.to_string(), "this computer");
    assert_eq!(
        mallory.to_string(),
        "\"this computer\" (1111 1111 1111 1111)"
    );
    let named = By::Other {
        name: "this computer".into(),
    };
    assert_eq!(named.to_string(), "\"this computer\"");
}

/// F7: a pairing for a link gives a link, whatever role is typed with it.
#[test]
fn an_approval_is_for_what_was_asked() {
    let (mut a, mut rng) = (Approver::new(), Seeded::new(15));
    let at = alloc::vec![Address::Name("studio.example".into(), 5000)];
    for (purpose, want) in [
        (Purpose::Link, Use::Link {}),
        (Purpose::Control, control(Role::Admin)),
    ] {
        let (_, line) = a
            .open_line(0, purpose, fp(1), at.clone(), 1000, &mut rng)
            .unwrap();
        let c = channel(fp(1), fp(2), 1);
        let shown = ask(&mut a, 0, &c, purpose, Some(&line), &mut rng).unwrap();
        let ok = a.approve(0, &shown.code(0).unwrap()).unwrap();
        assert_eq!(
            ok.peer(Terms { role: Role::Admin }, 7, By::ThisMachine)
                .r#use,
            want
        );
    }
}

/// F1: a chain from nobody approved here is refused before any signature is
/// looked at (these are not signatures at all), and one that is wrong
/// changes nothing.
#[test]
fn signatures_are_checked_last() {
    let mut rng = Seeded::new(16);
    let k: Vec<DeviceKey> = (0..3).map(|_| DeviceKey::generate(&mut rng)).collect();
    let mut chain = [
        Rotation::sign(&k[0], &k[1]).encode(),
        Rotation::sign(&k[1], &k[2]).encode(),
    ]
    .concat();
    // The second link's, by the old key.
    chain[ROTATION_BYTES + 132..][..64].fill(0);
    let last = k[2].fingerprint();
    let mut b = book();
    assert_eq!(b.rotate(&last, &chain), Err(RotationError::Unknown));
    b.approve(peer(k[0].fingerprint(), control(Role::Admin)))
        .unwrap();
    let before = b.clone();
    assert_eq!(b.rotate(&last, &chain), Err(RotationError::Signature));
    assert_eq!(b, before);
}

/// Where a peer was last seen is kept, as text, and not made up.
#[test]
fn the_last_address_is_kept() {
    let mut b = book();
    b.approve(peer(fp(1), control(Role::Admin))).unwrap();
    assert!(!b.to_json().unwrap().contains("last_address"));
    let at = "192.0.2.7".parse().unwrap();
    assert!(b.saw(&fp(1), at) && !b.saw(&fp(1), at) && !b.saw(&fp(2), at));
    assert!(
        b.to_json()
            .unwrap()
            .contains(r#""last_address": "192.0.2.7""#)
    );
    assert!(b.controller_seen_at(at));
    // Not shown by a debug print, so not by a log of an event either.
    assert!(!alloc::format!("{b:?}{:?}", b.peers()).contains("192.0.2.7"));
    assert_eq!(
        Book::from_json(b.to_json().unwrap().as_bytes()).as_ref(),
        Ok(&b)
    );
    b.remove(&fp(1), 1);
    assert!(!b.controller_seen_at(at));
}

/// A store is empty by default whatever a controller's terms are: terms
/// have no default, as nobody is approved on them unasked.
#[test]
fn an_empty_store_needs_no_default_terms() {
    let b = crate::PeerBook::<Terms, Nothing>::default();
    assert!(b.peers().is_empty());
}

/// Hosts' types that serde reads or writes with something lost.
mod loose {
    use super::*;
    use alloc::collections::BTreeMap;
    use serde::{Deserialize, Serialize};

    /// Skips what it does not know, and fills in what is missing.
    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    #[serde(default)]
    pub(super) struct Forgiving {
        pub(super) role: String,
    }

    /// Not an object as JSON.
    #[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub(super) enum Bare {
        Admin,
        Rooms(u8),
    }

    /// Has a field of the store's own.
    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    pub(super) struct Clash {
        pub(super) r#for: String,
    }

    /// Keeps something back.
    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    pub(super) struct Forgetful {
        #[serde(skip)]
        pub(super) until: u64,
    }

    /// Terms with a [`By`], a map and a wide number.
    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Rich {
        pub(super) by: By,
        pub(super) rooms: BTreeMap<String, u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub(super) until: Option<u64>,
    }
}

fn of<T: Part>(terms: T) -> Peer<T> {
    Peer::new(fp(1), "FOH", Use::Control(terms), 1, By::ThisMachine)
}

/// The store does not trust a host's type to refuse what it does not know:
/// what would not be written back as it was read is not known.
#[test]
fn terms_that_lose_something_are_unknown() {
    type Loose = crate::PeerBook<loose::Forgiving, Nothing>;
    let mut b = Loose::default();
    let role = String::from("admin");
    b.approve(of(loose::Forgiving { role })).unwrap();
    let file = b.to_json().unwrap();
    assert_eq!(Loose::from_json(file.as_bytes()), Ok(b));
    let known = r#"{"for":"control","role":"admin"}"#;
    assert!(file.contains(known));
    for other in [
        r#"{"for":"control","role":"admin","until":99}"#,
        r#"{"for":"control"}"#,
        r#"{"for":"control","role":"admin","for":"link"}"#,
        r#"{"for":"link","role":"admin"}"#,
        r#"{"role":"admin"}"#,
        r#"["control"]"#,
        "null",
    ] {
        let file = file.replacen(known, other, 1);
        let b = Loose::from_json(file.as_bytes()).expect(other);
        assert_eq!(b.get(&fp(1)).unwrap().r#use, Use::Unknown {}, "{other}");
        assert_eq!(b.control(&fp(1)), None);
        assert_eq!(b.to_json().unwrap(), file);
    }
    // The order of fields and the space between them say nothing.
    let same = r#"{ "role": "admin", "for": "control" }"#;
    let b = Loose::from_json(file.replacen(known, same, 1).as_bytes()).unwrap();
    assert!(b.control(&fp(1)).is_some());
}

/// The same for the host's part of the file, where it is damage; and a file
/// without one is damaged whatever the type makes of nothing.
#[test]
fn settings_that_lose_something_are_damage() {
    fn read<S: Part>(settings: &str) -> Result<S, BookError> {
        let file = alloc::format!(r#"{{"anyway_trust":1,{settings}"peers":[]}}"#);
        crate::PeerBook::<Nothing, S>::from_json(file.as_bytes()).map(|b| b.settings)
    }
    let known = read::<loose::Forgiving>(r#""settings":{"role":"x"},"#).unwrap();
    assert_eq!(known.role, "x");
    for bad in [
        r#""settings":{"role":"x","until":99},"#,
        r#""settings":{},"#,
        r#""settings":null,"#,
        "",
    ] {
        assert_eq!(
            read::<loose::Forgiving>(bad),
            Err(BookError::Damaged),
            "{bad}"
        );
    }
    type Maybe = Option<loose::Forgiving>;
    assert_eq!(read::<Maybe>(""), Err(BookError::Damaged));
    assert_eq!(read::<Maybe>(r#""settings":{},"#), Err(BookError::Damaged));
    assert_eq!(read::<Maybe>(r#""settings":null,"#), Ok(None));
    // A key twice, however deep, is not the last of the two.
    type Map = alloc::collections::BTreeMap<String, Option<loose::Rich>>;
    assert!(read::<Map>(r#""settings":{"a":null,"b":null},"#).is_ok());
    assert_eq!(
        read::<Map>(r#""settings":{"a":null,"a":null},"#),
        Err(BookError::Damaged)
    );
}

/// An optional field left out when empty, as the device lock is.
#[test]
fn an_empty_option_may_be_left_out() {
    let mut b = book();
    let text = b.to_json().unwrap();
    assert!(!text.contains("lock"));
    assert_eq!(Book::from_json(text.as_bytes()).as_ref(), Ok(&b));
    for by in [By::ThisMachine, By::Other { name: "a".into() }] {
        b.settings.lock = Some(DeviceLock { by, at: 5 });
        let text = b.to_json().unwrap();
        assert_eq!(Book::from_json(text.as_bytes()).as_ref(), Ok(&b));
    }
    // Set by something a newer version knows.
    let newer = b.to_json().unwrap().replacen("other", "robot", 1);
    let b = Book::from_json(newer.as_bytes()).unwrap();
    assert!(matches!(
        b.settings.lock.as_ref().unwrap().by,
        By::Unknown(_)
    ));
    assert_eq!(b.to_json().unwrap(), newer);
}

/// What would not read back is refused before it is kept.
#[test]
fn a_host_type_that_does_not_read_back_is_refused() {
    fn approve<T: Part>(terms: T) -> Result<(), BookError> {
        let mut b = crate::PeerBook::<T, Nothing>::default();
        let done = b.approve(of(terms));
        assert_eq!(b.peers().is_empty(), done.is_err());
        done
    }
    let refused = Err(BookError::HostPart);
    assert_eq!(approve(loose::Bare::Admin), refused);
    assert_eq!(approve(loose::Bare::Rooms(2)), Ok(()));
    assert_eq!(approve(7_u8), refused);
    assert_eq!(approve(None::<Nothing>), refused);
    let r#for = String::from("x");
    assert_eq!(approve(loose::Clash { r#for }), refused);
    assert_eq!(approve(loose::Forgetful { until: 0 }), Ok(()));
    assert_eq!(approve(loose::Forgetful { until: 9 }), refused);

    // Changed after the approval, or in the settings: when it is written.
    let mut b = crate::PeerBook::<loose::Forgetful, loose::Forgetful>::default();
    b.approve(of(loose::Forgetful { until: 0 })).unwrap();
    assert!(b.to_json().is_ok());
    b.control_mut(&fp(1)).unwrap().until = 9;
    assert_eq!(b.to_json(), Err(BookError::HostPart));
    b.control_mut(&fp(1)).unwrap().until = 0;
    b.settings.until = 9;
    assert_eq!(b.to_json(), Err(BookError::HostPart));
    // Longer than a file that is read.
    let long = "x".repeat(MAX_BOOK_BYTES);
    let b = crate::PeerBook::<Nothing, String>::new(long);
    assert_eq!(b.to_json(), Err(BookError::HostPart));
}

/// Terms may hold what the settings may.
#[test]
fn terms_may_be_rich() {
    type Rich = crate::PeerBook<loose::Rich, Nothing>;
    let mut b = Rich::default();
    b.approve(of(loose::Rich {
        by: By::Other { name: "a".into() },
        rooms: [("x".into(), u64::MAX)].into(),
        until: None,
    }))
    .unwrap();
    let text = b.to_json().unwrap();
    assert_eq!(Rich::from_json(text.as_bytes()), Ok(b));
}

/// Key changes that lead through a key twice, or through one that is
/// another peer's for something unknown, would leave a store that does not
/// read: all of it lost by one approved peer's doing.
#[test]
fn a_chain_cannot_damage_the_store() {
    let mut rng = Seeded::new(17);
    let k: Vec<DeviceKey> = (0..4).map(|_| DeviceKey::generate(&mut rng)).collect();
    let chain = |way: &[usize]| -> Vec<u8> {
        way.windows(2)
            .flat_map(|w| Rotation::sign(&k[w[0]], &k[w[1]]).encode())
            .collect()
    };
    let mut b = book();
    b.approve(peer(k[0].fingerprint(), control(Role::Viewer)))
        .unwrap();
    let before = b.clone();
    let twice = chain(&[0, 1, 2, 1, 3]);
    assert_eq!(
        b.rotate(&k[3].fingerprint(), &twice),
        Err(RotationError::Chain)
    );
    assert_eq!(b, before);

    b.approve(peer(k[1].fingerprint(), Use::Link {})).unwrap();
    let text = b.to_json().unwrap().replacen("\"link\"", "\"new\"", 1);
    let mut b = Book::from_json(text.as_bytes()).unwrap();
    let before = b.clone();
    let through = chain(&[0, 1, 2]);
    assert_eq!(
        b.rotate(&k[2].fingerprint(), &through),
        Err(RotationError::Taken)
    );
    assert_eq!(b, before);
}

/// A host with nothing to add (an audio link's, say) uses the store as it
/// is; another host's file is not taken for its own.
#[test]
fn a_host_with_nothing_to_add() {
    let mut b = crate::PeerBook::<Nothing, Nothing>::default();
    let link = Peer::new(fp(1), "Studio B", Use::Link {}, 1, By::ThisMachine);
    b.approve(link).unwrap();
    assert!(b.to_json().unwrap().contains("\"settings\": {}"));
    let read = crate::PeerBook::<Nothing, Nothing>::from_json(b.to_json().unwrap().as_bytes());
    assert_eq!(read, Ok(b));
    let others =
        crate::PeerBook::<Nothing, Nothing>::from_json(book().to_json().unwrap().as_bytes());
    assert_eq!(others, Err(BookError::Damaged));
}

/// A name that may not be shown is not read as one, in who did something.
#[test]
fn a_hidden_name_in_who_did_it_is_unknown() {
    let mut b = book();
    b.approve(peer(fp(1), control(Role::Admin))).unwrap();
    let by = r#"{"as":"other","name":"a\u202eb"}"#;
    let file = b
        .to_json()
        .unwrap()
        .replacen("{\n        \"as\": \"this-machine\"\n      }", by, 1);
    let read = Book::from_json(file.as_bytes()).unwrap();
    assert!(matches!(read.peers()[0].added_by, By::Unknown(_)));
}

#[test]
fn approving_and_removing() {
    let mut b = book();
    b.approve(peer(fp(1), control(Role::Operator))).unwrap();
    assert!(!b.has_admin());
    assert_eq!(b.role(&fp(1)), Some(Role::Operator));
    assert!(b.set_role(&fp(1), Role::Admin));
    assert!(b.has_admin());
    // A key approved for one thing is not approved for another.
    assert_eq!(b.approve(peer(fp(1), Use::Link {})), Err(BookError::Taken));
    b.approve(peer(fp(2), Use::Link {})).unwrap();
    assert_eq!(b.role(&fp(2)), None);
    assert!(!b.set_role(&fp(2), Role::Admin));
    assert!(b.remove(&fp(1), 7).is_some());
    assert_eq!((b.role(&fp(1)), b.removed_at(&fp(1))), (None, Some(7)));
    assert!(b.remove(&fp(1), 8).is_none());
    b.approve(peer(fp(1), control(Role::Viewer))).unwrap();
    assert_eq!(b.removed_at(&fp(1)), None);
    let mut n = 0u8;
    while b.peers().len() < MAX_PEERS {
        n += 1;
        b.approve(peer(Fingerprint([n; 32]), control(Role::Viewer)))
            .ok();
    }
    assert_eq!(
        b.approve(peer(fp(200), control(Role::Viewer))),
        Err(BookError::Full)
    );
    let mut bad = peer(fp(1), control(Role::Viewer));
    bad.name = "a\u{202e}".into();
    assert_eq!(b.approve(bad), Err(BookError::BadName));
    assert_eq!(Book::from_json(b.to_json().unwrap().as_bytes()), Ok(b));
}

// ---- Rotation ----

#[test]
fn a_key_change_is_followed_and_a_removed_key_is_not() {
    let mut rng = Seeded::new(1);
    let k: Vec<DeviceKey> = (0..4).map(|_| DeviceKey::generate(&mut rng)).collect();
    let f = |i: usize| k[i].fingerprint();
    let step = |a: usize, b: usize| Rotation::sign(&k[a], &k[b]);
    let mut b = book();
    b.approve(peer(f(0), control(Role::Admin))).unwrap();

    let bytes = [step(0, 1).encode(), step(1, 2).encode()].concat();
    let chain = bytes;
    assert_eq!(Rotation::decode_chain(&chain).unwrap().len(), 2);
    // Only in a session that proves the last key.
    assert_eq!(b.rotate(&f(1), &chain), Err(RotationError::NotTheSession));
    assert_eq!(b.rotate(&f(0), &chain), Err(RotationError::NotTheSession));
    b.rotate(&f(2), &chain).unwrap();
    assert_eq!(
        (b.role(&f(0)), b.role(&f(1)), b.role(&f(2))),
        (None, None, Some(Role::Admin))
    );
    // Shown again: nothing to do. A longer one: from where it left off.
    b.rotate(&f(2), &chain).unwrap();
    // A branch off a key already replaced (a thief with an old backup).
    assert_eq!(
        b.rotate(&f(3), &step(0, 3).encode()),
        Err(RotationError::Unknown)
    );
    // Removed by an old key: the new one is out too, and stays out.
    assert!(b.remove(&f(0), 1).is_some());
    assert_eq!(b.role(&f(2)), None);
    assert_eq!(b.rotate(&f(2), &chain), Err(RotationError::Unknown));
    assert_eq!(
        b.rotate(&f(3), &step(2, 3).encode()),
        Err(RotationError::Unknown)
    );

    // Never onto another peer's key.
    let mut b = book();
    b.approve(peer(f(0), control(Role::Admin))).unwrap();
    b.approve(peer(f(1), control(Role::Viewer))).unwrap();
    assert_eq!(
        b.rotate(&f(1), &step(0, 1).encode()),
        Err(RotationError::Taken)
    );
}

#[test]
fn a_key_change_needs_both_signatures() {
    let mut rng = Seeded::new(2);
    let (a, b, c) = (
        DeviceKey::generate(&mut rng),
        DeviceKey::generate(&mut rng),
        DeviceKey::generate(&mut rng),
    );
    let good = Rotation::sign(&a, &b).encode();
    assert_eq!(good.len(), ROTATION_BYTES);
    assert_eq!(Rotation::decode(&good).unwrap().encode(), good);
    // Each half from someone else.
    let other = Rotation::sign(&c, &b).encode();
    for half in [132..196, 196..260] {
        let mut bad = good.clone();
        bad[half.clone()].copy_from_slice(&other[half]);
        assert_eq!(Rotation::decode(&bad), Err(RotationError::Signature));
    }
    // To itself.
    assert_eq!(
        Rotation::decode(&Rotation::sign(&a, &a).encode()),
        Err(RotationError::Signature)
    );
    // Links that do not meet; none; too many.
    let loose = [good.clone(), Rotation::sign(&c, &a).encode()].concat();
    assert_eq!(Rotation::decode_chain(&loose), Err(RotationError::Chain));
    assert_eq!(Rotation::decode_chain(&[]), Err(RotationError::Chain));
    assert_eq!(
        Rotation::decode_chain(&good.repeat(9)),
        Err(RotationError::Chain)
    );
}

// ---- Properties ----

fn any_invite() -> impl Strategy<Value = Invite> {
    let address = prop_oneof![
        (any::<[u8; 4]>(), 1u16..).prop_map(|(a, p)| Address::Ip(a.into(), p)),
        (any::<[u8; 16]>(), 1u16..).prop_map(|(a, p)| Address::Ip(a.into(), p)),
        ("[a-z0-9]{1,20}(\\.[a-z0-9]{1,20}){0,3}", 1u16..).prop_map(|(a, p)| Address::Name(a, p)),
    ];
    let ok =
        |a: &Address| !matches!(a, Address::Ip(ip, _) if ip.is_unspecified() || ip.is_multicast());
    (
        any::<[u8; 32]>(),
        any::<bool>(),
        proptest::collection::vec(address.prop_filter("a host's", ok), 1..=MAX_ADDRESSES),
        any::<u64>(),
    )
        .prop_map(|(d, link, at, seed)| {
            let purpose = if link {
                Purpose::Link
            } else {
                Purpose::Control
            };
            Approver::new()
                .open_line(0, purpose, Fingerprint(d), at, 1, &mut Seeded::new(seed))
                .unwrap()
                .1
        })
}

proptest! {
    #[test]
    fn lines_round_trip(i in any_invite()) {
        let text = i.to_line();
        prop_assert!(text.len() <= MAX_INVITE_CHARS);
        prop_assert_eq!(Invite::from_line(&text), Ok(i));
    }

    /// Any bytes: no panic, and whatever reads writes back the same.
    #[test]
    fn messages_are_canonical(b in proptest::collection::vec(any::<u8>(), 0..200), kind in 0u8..6) {
        let b = [&[kind, 1][..], &b].concat();
        if let Ok(m) = Hello::decode(&b) { prop_assert_eq!(m.encode(), b.clone()); }
        if let Ok(m) = Challenge::decode(&b) { prop_assert_eq!(m.encode(), b.clone()); }
        if let Ok(m) = Reveal::decode(&b) { prop_assert_eq!(m.encode(), b.clone()); }
        if let Ok(m) = Decision::decode(&b) { prop_assert_eq!(m.encode(), b.clone()); }
        let _ = Rotation::decode_chain(&b);
        let _ = Book::from_json(&b);
        let _ = Invite::from_line(&String::from_utf8_lossy(&b));
    }

    #[test]
    fn hellos_round_trip(name in "\\PC{1,16}", seed in any::<u64>()) {
        prop_assume!(name_ok(&name));
        let c = channel(fp(1), fp(2), 3).1;
        let (_, h) = Requester::start(c, Purpose::Control, &name, None, &mut Seeded::new(seed)).unwrap();
        prop_assert!(h.encode().len() <= MAX_MESSAGE_BYTES);
        prop_assert_eq!(Hello::decode(&h.encode()), Ok(h));
    }

    /// Both honest ends always agree, and the digits approve.
    #[test]
    fn honest_ends_agree(seed in any::<u64>(), ex in any::<u8>()) {
        let (mut a, mut rng) = (Approver::new(), Seeded::new(seed));
        let shown = ask(&mut a, 0, &channel(fp(1), fp(2), ex), Purpose::Control, None, &mut rng).unwrap();
        prop_assert!(a.approve(0, &shown.code(0).unwrap()).is_ok());
    }

    /// Any run of approvals, removals and role changes leaves a store that
    /// reads back the same, with nobody in it twice.
    #[test]
    fn the_store_stays_sound(ops in proptest::collection::vec((0u8..4, 0u8..12, 0u8..3), 0..80)) {
        let mut b = book();
        for (op, who, role) in ops {
            let role = [Role::Viewer, Role::Operator, Role::Admin][usize::from(role)];
            match op {
                0 => { let _ = b.approve(peer(fp(who), control(role))); }
                1 => { let _ = b.approve(peer(fp(who), Use::Link {})); }
                2 => { b.set_role(&fp(who), role); }
                _ => {
                    b.remove(&fp(who), 1);
                    prop_assert_eq!(b.role(&fp(who)), None);
                }
            }
            let back = Book::from_json(b.to_json().unwrap().as_bytes());
            prop_assert_eq!(back.as_ref(), Ok(&b));
        }
    }
}
