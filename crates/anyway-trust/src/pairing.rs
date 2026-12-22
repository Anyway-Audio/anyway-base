// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The pairing: a commitment, two nonces and six digits, over a channel
//! that is already encrypted but not yet trusted.
//!
//! The protocol is a short authentication string with a commitment
//! (S. Vaudenay, CRYPTO 2005; the hash commitment of ZRTP, RFC 6189
//! 4.4.1.1; Bluetooth's numeric comparison is of the same family):
//!
//! 1. The requester picks a nonce and sends only its hash ([`Hello`]).
//! 2. The approver answers with a nonce of its own ([`Challenge`]).
//! 3. The requester opens its commitment ([`Reveal`]).
//! 4. Both compute the digits from everything: both keys, the channel's
//!    exporter, the commitment, both nonces, the purpose and the name.
//!
//! Someone in the middle has two channels, so two sets of digits. In each
//! it has to fix its own nonce before it learns the honest side's, so it
//! cannot search for a pair that agrees: each try is one draw in a million.
//! The number of tries is held down by the limits of [`Approver`].

use crate::book::{By, Peer, Role, Use};
use crate::hash::{hash, mac, mac_ok};
use crate::invite::{Address, Invite};
use crate::key::Fingerprint;
use crate::rand_core::CryptoRng;
use crate::wire::{Reader, VERSION, WireError, put_text};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;
use p256::elliptic_curve::Generate;
use subtle::{Choice, ConstantTimeEq};

/// How long the digits are good for, on both sides.
pub const CODE_LIFE_MS: u64 = 120_000;
/// How long a pairing line is good for, at most: 24 hours.
pub const INVITE_LIFE_MS: u64 = 24 * 3_600_000;
/// Requests waiting at once, at most.
pub const MAX_PENDING: usize = 4;
/// Wrong codes typed in a row before every request is dropped and pairing
/// pauses.
pub const MAX_WRONG_CODES: u32 = 3;
/// A wrong code this long after the one before it starts the count anew.
pub const WRONG_CODE_MEMORY_MS: u64 = 600_000;
/// How long pairing pauses then.
pub const WRONG_CODE_PAUSE_MS: u64 = 60_000;
/// Requests taken from strangers (no pairing line) in one burst. With one
/// more every [`REQUEST_REFILL_MS`], an attacker in the middle gets at most
/// 8 draws in the life of one code.
pub const REQUEST_BURST: u32 = 6;
/// The time after which one more request from a stranger is taken.
pub const REQUEST_REFILL_MS: u64 = 60_000;
/// Requests one pairing line may make, at most.
const INVITE_TRIES: u32 = 5;
/// Pairing lines open at once, at most: a newer one replaces the oldest.
const MAX_INVITES: usize = 8;

/// No message of the pairing is longer.
pub const MAX_MESSAGE_BYTES: usize = 160;

const HELLO: u8 = 1;
const CHALLENGE: u8 = 2;
const REVEAL: u8 = 3;
const DECISION: u8 = 4;

const COMMIT: &str = "anyway-trust pair commit v1";
const PROOF: &str = "anyway-trust pair proof v1";
const DIGITS: &str = "anyway-trust pair code v1";

/// What a pairing is for. Part of the digits and of the line's proof, so
/// one made for a link never gives control.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u8)]
pub enum Purpose {
    /// Control of a device (AES70).
    Control = 1,
    /// An audio link between two sites: never a role on the controls.
    Link = 2,
}

impl Purpose {
    pub(crate) fn of(byte: u8) -> Result<Purpose, WireError> {
        match byte {
            1 => Ok(Purpose::Control),
            2 => Ok(Purpose::Link),
            _ => Err(WireError::Value),
        }
    }
}

/// The secure channel a pairing runs in: the keys both ends proved, and
/// 32 bytes only these two ends share (the TLS exporter, RFC 8446 7.5 and
/// RFC 5705, or DTLS's).
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Channel {
    /// This end's key.
    pub own: Fingerprint,
    /// The key the other end proved it holds.
    pub peer: Fingerprint,
    /// The channel's exporter.
    pub exporter: [u8; 32],
}

impl Channel {
    /// See the fields.
    pub fn new(own: Fingerprint, peer: Fingerprint, exporter: [u8; 32]) -> Channel {
        Channel {
            own,
            peer,
            exporter,
        }
    }
}

/// The exporter is not printed.
impl fmt::Debug for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Channel")
            .field("own", &self.own)
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

/// Six digits. Not a secret: they may be read out over any telephone.
/// Compared in constant time all the same.
#[derive(Clone, Copy)]
pub struct Code(u32);

impl Code {
    fn of(hash: [u8; 32]) -> Code {
        let mut first = [0; 8];
        first.copy_from_slice(&hash[..8]);
        // 2^64 is so much more than a million that no code is likelier
        // than another by more than one part in 10^13.
        Code((u64::from_be_bytes(first) % 1_000_000) as u32)
    }
}

impl ConstantTimeEq for Code {
    fn ct_eq(&self, other: &Code) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for Code {
    fn eq(&self, other: &Code) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for Code {}

/// `482 913`.
impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:03} {:03}", self.0 / 1000, self.0 % 1000)
    }
}

impl fmt::Debug for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Code({self})")
    }
}

/// As people type it: six digits, spaces and hyphens anywhere.
impl FromStr for Code {
    type Err = WireError;

    fn from_str(s: &str) -> Result<Code, WireError> {
        let (mut value, mut digits) = (0u32, 0);
        for c in s.chars() {
            match c.to_digit(10) {
                Some(_) if digits == 6 => return Err(WireError::Length),
                Some(d) => {
                    value = value * 10 + d;
                    digits += 1;
                }
                None if c == '-' || c.is_whitespace() => {}
                None => return Err(WireError::Value),
            }
        }
        if digits == 6 {
            Ok(Code(value))
        } else {
            Err(WireError::Length)
        }
    }
}

/// The first message, requester to approver.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Hello {
    purpose: Purpose,
    name: String,
    commit: [u8; 32],
    /// A pairing line's id and the proof that the sender holds it.
    proof: Option<([u8; 8], [u8; 32])>,
}

impl Hello {
    /// The bytes to send.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = alloc::vec![HELLO, VERSION, self.purpose as u8];
        put_text(&mut out, &self.name);
        out.extend_from_slice(&self.commit);
        match &self.proof {
            None => out.push(0),
            Some((id, tag)) => {
                out.push(1);
                out.extend_from_slice(id);
                out.extend_from_slice(tag);
            }
        }
        out
    }

    /// Reads one.
    pub fn decode(bytes: &[u8]) -> Result<Hello, WireError> {
        let mut r = Reader(bytes);
        r.head(HELLO)?;
        let hello = Hello {
            purpose: Purpose::of(r.u8()?)?,
            name: r.name()?,
            commit: r.array()?,
            proof: match r.u8()? {
                0 => None,
                1 => Some((r.array()?, r.array()?)),
                _ => return Err(WireError::Value),
            },
        };
        r.end()?;
        Ok(hello)
    }
}

/// The second message, approver to requester.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge([u8; 32]);

/// The third message, requester to approver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reveal([u8; 32]);

fn encode_nonce(kind: u8, nonce: &[u8; 32]) -> Vec<u8> {
    let mut out = alloc::vec![kind, VERSION];
    out.extend_from_slice(nonce);
    out
}

fn decode_nonce(kind: u8, bytes: &[u8]) -> Result<[u8; 32], WireError> {
    let mut r = Reader(bytes);
    r.head(kind)?;
    let nonce = r.array()?;
    r.end()?;
    Ok(nonce)
}

impl Challenge {
    /// The bytes to send.
    pub fn encode(&self) -> Vec<u8> {
        encode_nonce(CHALLENGE, &self.0)
    }

    /// Reads one.
    pub fn decode(bytes: &[u8]) -> Result<Challenge, WireError> {
        decode_nonce(CHALLENGE, bytes).map(Challenge)
    }
}

impl Reveal {
    /// The bytes to send.
    pub fn encode(&self) -> Vec<u8> {
        encode_nonce(REVEAL, &self.0)
    }

    /// Reads one.
    pub fn decode(bytes: &[u8]) -> Result<Reveal, WireError> {
        decode_nonce(REVEAL, bytes).map(Reveal)
    }
}

/// How a request stands, as the approver says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[repr(u8)]
pub enum Outcome {
    /// Nobody has typed the digits yet.
    Waiting = 0,
    /// Approved.
    Approved = 1,
    /// Refused, lapsed or never asked.
    Refused = 2,
}

/// The last message, approver to requester: the outcome and the device's
/// name.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Decision {
    /// How the request stands.
    pub outcome: Outcome,
    /// The device's own name.
    pub name: String,
}

impl Decision {
    /// `outcome`, said by the device called `name`.
    pub fn new(outcome: Outcome, name: impl Into<String>) -> Decision {
        Decision {
            outcome,
            name: name.into(),
        }
    }

    /// The bytes to send. A name that may not be stored is sent as
    /// `Device`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = alloc::vec![DECISION, VERSION, self.outcome as u8];
        let ok = crate::name_ok(&self.name);
        put_text(&mut out, if ok { &self.name } else { "Device" });
        out
    }

    /// Reads one.
    pub fn decode(bytes: &[u8]) -> Result<Decision, WireError> {
        let mut r = Reader(bytes);
        r.head(DECISION)?;
        let outcome = match r.u8()? {
            0 => Outcome::Waiting,
            1 => Outcome::Approved,
            2 => Outcome::Refused,
            _ => return Err(WireError::Value),
        };
        let name = r.name()?;
        r.end()?;
        Ok(Decision { outcome, name })
    }
}

/// Why a pairing did not go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PairingError {
    /// Too many requests, or a pause after wrong codes: try again later.
    Busy,
    /// This needs a pairing line, and none was given.
    NeedsLine,
    /// The pairing line is used up, lapsed, unknown here or for something
    /// else.
    BadLine,
    /// The device is not the one the pairing line names.
    WrongDevice,
    /// The name may not be used ([`crate::name_ok`]).
    BadName,
    /// The other side did not keep to the protocol, or this message does
    /// not belong here.
    Broken,
    /// The digits lapsed: start again.
    Lapsed,
    /// The other side refused.
    Refused,
}

impl fmt::Display for PairingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PairingError::Busy => "too many requests: try again in a minute",
            PairingError::NeedsLine => "this needs a pairing line",
            PairingError::BadLine => "the pairing line is used, lapsed or not from here",
            PairingError::WrongDevice => "this is not the device the pairing line names",
            PairingError::BadName => "the name is empty, too long or has hidden characters",
            PairingError::Broken => "the other side did not follow the pairing",
            PairingError::Lapsed => "the code lapsed: start again",
            PairingError::Refused => "the other side refused",
        })
    }
}

impl core::error::Error for PairingError {}

/// The digits, from everything both ends saw. `approver` and `requester`
/// name the ends the same way on both sides.
struct Seen<'a> {
    approver: &'a Fingerprint,
    requester: &'a Fingerprint,
    exporter: &'a [u8; 32],
    hello: &'a Hello,
}

impl Seen<'_> {
    fn proof_fields(&self) -> [&[u8]; 6] {
        const CONTROL: &[u8] = &[Purpose::Control as u8];
        const LINK: &[u8] = &[Purpose::Link as u8];
        [
            match self.hello.purpose {
                Purpose::Control => CONTROL,
                Purpose::Link => LINK,
            },
            &self.approver.0,
            &self.requester.0,
            self.exporter,
            self.hello.name.as_bytes(),
            &self.hello.commit,
        ]
    }

    fn code(&self, challenge: &[u8; 32], reveal: &[u8; 32]) -> Code {
        let [a, b, c, d, e, f] = self.proof_fields();
        Code::of(hash(DIGITS, &[a, b, c, d, e, f, challenge, reveal]))
    }
}

/// A request's number on its approver.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RequestId(pub u32);

/// An open pairing line, to close it by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InviteId([u8; 8]);

struct Pending {
    id: RequestId,
    channel: Channel,
    hello: Hello,
    challenge: [u8; 32],
    code: Option<Code>,
    since: u64,
}

struct Open {
    invite: Invite,
    until: u64,
    tries: u32,
}

/// A request waiting for its digits, to show to an admin. It never carries
/// the digits: the admin reads them off the other device.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Request {
    /// Its number.
    pub id: RequestId,
    /// What the asking device calls itself: its own claim.
    pub name: String,
    /// The asking key.
    pub fingerprint: Fingerprint,
    /// What for.
    pub purpose: Purpose,
    /// How long ago it asked.
    pub age_ms: u64,
}

/// A request whose digits were typed right.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Approval {
    /// The request.
    pub request: Request,
    /// The channel it came by.
    pub channel: Channel,
}

impl Approval {
    /// The peer to keep: approved for what it asked for and nothing else,
    /// so `role` counts for control only. `added` and `by`: as
    /// [`Peer::added`] and [`Peer::added_by`].
    pub fn peer(&self, role: Role, added: u64, by: By) -> Peer {
        let r#use = match self.request.purpose {
            Purpose::Control => Use::Control { role },
            Purpose::Link => Use::Link {},
        };
        Peer::new(
            self.request.fingerprint,
            self.request.name.clone(),
            r#use,
            added,
            by,
        )
    }
}

/// Why typed digits approved nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApproveError {
    /// Nobody asks now.
    NothingAsks,
    /// They are no waiting request's: a slip, or someone in the middle.
    /// This many more tries before a pause.
    Wrong { left: u32 },
    /// Too many wrong codes: every request was dropped, and pairing pauses.
    Paused,
}

impl fmt::Display for ApproveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApproveError::NothingAsks => f.write_str("no device asks to pair now"),
            ApproveError::Wrong { left } => write!(
                f,
                "wrong code: if it was typed as shown, someone may be in between ({left} more tries)"
            ),
            ApproveError::Paused => {
                f.write_str("too many wrong codes: pairing pauses for a minute, then start again")
            }
        }
    }
}

impl core::error::Error for ApproveError {}

/// The side that types the digits: the requests waiting, the pairing lines
/// open and the limits. In memory only: a restart forgets all of it. Time
/// is a count of milliseconds that never goes back, given by the caller
/// (not the time of day, which may be wrong).
pub struct Approver {
    pending: Vec<Pending>,
    open: Vec<Open>,
    next: u32,
    tokens: u32,
    refilled: u64,
    /// Wrong codes in a row, and when the last was typed.
    wrong: u32,
    wrong_at: u64,
    paused_until: u64,
}

impl fmt::Debug for Approver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Approver")
            .field("pending", &self.pending.len())
            .field("open_lines", &self.open.len())
            .finish_non_exhaustive()
    }
}

impl Default for Approver {
    fn default() -> Approver {
        Approver::new()
    }
}

impl Approver {
    /// None waiting, no line open.
    pub fn new() -> Approver {
        Approver {
            pending: Vec::new(),
            open: Vec::new(),
            next: 1,
            tokens: REQUEST_BURST,
            refilled: 0,
            wrong: 0,
            wrong_at: 0,
            paused_until: 0,
        }
    }

    fn tidy(&mut self, now: u64) {
        self.pending
            .retain(|p| now.saturating_sub(p.since) < CODE_LIFE_MS);
        self.open.retain(|o| now < o.until && o.tries > 0);
        let more = now.saturating_sub(self.refilled) / REQUEST_REFILL_MS;
        self.refilled += more * REQUEST_REFILL_MS;
        let more = u32::try_from(more).unwrap_or(u32::MAX);
        self.tokens = self.tokens.saturating_add(more).min(REQUEST_BURST);
    }

    /// Opens a pairing line for `device` (this device's key), good for
    /// `life_ms` (at most [`INVITE_LIFE_MS`]), one pairing, and no longer
    /// than this program runs. `None` when an address does not fit in a
    /// line. A ninth line closes the oldest.
    pub fn open_line(
        &mut self,
        now: u64,
        purpose: Purpose,
        device: Fingerprint,
        addresses: Vec<Address>,
        life_ms: u64,
        rng: &mut (impl CryptoRng + ?Sized),
    ) -> Option<(InviteId, Invite)> {
        self.tidy(now);
        let invite = Invite::new(purpose, device, addresses, rng)?;
        if self.open.len() >= MAX_INVITES {
            self.open.remove(0);
        }
        self.open.push(Open {
            invite: invite.clone(),
            until: now.saturating_add(life_ms.min(INVITE_LIFE_MS)),
            tries: INVITE_TRIES,
        });
        Some((InviteId(invite.id()), invite))
    }

    /// Closes a pairing line; whether it was open.
    pub fn close_line(&mut self, id: InviteId) -> bool {
        let before = self.open.len();
        self.open.retain(|o| o.invite.id() != id.0);
        self.open.len() < before
    }

    /// Takes a [`Hello`] from `channel`. A new one from the same key
    /// replaces its last. A link always needs a pairing line.
    pub fn hello(
        &mut self,
        now: u64,
        channel: &Channel,
        hello: Hello,
        rng: &mut (impl CryptoRng + ?Sized),
    ) -> Result<(RequestId, Challenge), PairingError> {
        self.tidy(now);
        if now < self.paused_until {
            return Err(PairingError::Busy);
        }
        if channel.own == channel.peer {
            return Err(PairingError::Broken);
        }
        match &hello.proof {
            Some((id, tag)) => {
                let seen = Seen {
                    approver: &channel.own,
                    requester: &channel.peer,
                    exporter: &channel.exporter,
                    hello: &hello,
                };
                let open = self
                    .open
                    .iter_mut()
                    .find(|o| o.invite.id() == *id)
                    .ok_or(PairingError::BadLine)?;
                let good = open.invite.purpose == hello.purpose
                    && mac_ok(&open.invite.secret, PROOF, &seen.proof_fields(), tag);
                if !good {
                    return Err(PairingError::BadLine);
                }
                open.tries -= 1;
            }
            None if hello.purpose == Purpose::Link => return Err(PairingError::NeedsLine),
            None => self.tokens = self.tokens.checked_sub(1).ok_or(PairingError::Busy)?,
        }
        self.pending.retain(|p| p.channel.peer != channel.peer);
        if self.pending.len() >= MAX_PENDING {
            // One with a line takes the oldest stranger's place, so that
            // strangers cannot keep it out.
            let stranger = self.pending.iter().position(|p| p.hello.proof.is_none());
            match stranger {
                Some(i) if hello.proof.is_some() => drop(self.pending.remove(i)),
                _ => return Err(PairingError::Busy),
            }
        }
        let challenge = <[u8; 32]>::generate_from_rng(rng);
        let id = RequestId(self.next);
        self.next = self.next.wrapping_add(1);
        self.pending.push(Pending {
            id,
            channel: channel.clone(),
            hello,
            challenge,
            code: None,
            since: now,
        });
        Ok((id, Challenge(challenge)))
    }

    /// Takes the [`Reveal`] of `channel`'s request; from then on its digits
    /// can approve it. One that does not open the commitment ends the
    /// request.
    pub fn reveal(
        &mut self,
        now: u64,
        channel: &Channel,
        reveal: &Reveal,
    ) -> Result<RequestId, PairingError> {
        self.tidy(now);
        let i = self
            .pending
            .iter()
            .position(|p| p.channel == *channel)
            .ok_or(PairingError::Lapsed)?;
        let p = &mut self.pending[i];
        if p.code.is_some() || hash(COMMIT, &[&reveal.0]) != p.hello.commit {
            self.pending.remove(i);
            return Err(PairingError::Broken);
        }
        let seen = Seen {
            approver: &p.channel.own,
            requester: &p.channel.peer,
            exporter: &p.channel.exporter,
            hello: &p.hello,
        };
        p.code = Some(seen.code(&p.challenge, &reveal.0));
        Ok(p.id)
    }

    fn show(p: &Pending, now: u64) -> Request {
        Request {
            id: p.id,
            name: p.hello.name.clone(),
            fingerprint: p.channel.peer,
            purpose: p.hello.purpose,
            age_ms: now.saturating_sub(p.since),
        }
    }

    /// The requests whose digits can be typed now, oldest first.
    pub fn requests(&mut self, now: u64) -> Vec<Request> {
        self.tidy(now);
        self.pending
            .iter()
            .filter(|p| p.code.is_some())
            .map(|p| Self::show(p, now))
            .collect()
    }

    /// Whether `channel` has a request waiting.
    pub fn waits(&mut self, now: u64, channel: &Channel) -> bool {
        self.tidy(now);
        self.pending.iter().any(|p| p.channel == *channel)
    }

    /// Approves the request whose digits were typed: call it only for
    /// someone who may approve. The request and its pairing line are used
    /// up.
    pub fn approve(&mut self, now: u64, typed: &Code) -> Result<Approval, ApproveError> {
        self.tidy(now);
        if now < self.paused_until {
            return Err(ApproveError::Paused);
        }
        if self.pending.iter().all(|p| p.code.is_none()) {
            return Err(ApproveError::NothingAsks);
        }
        // Every request is compared, whichever matches.
        let mut matching = Vec::new();
        for (i, p) in self.pending.iter().enumerate() {
            if p.code.is_some_and(|c| c.ct_eq(typed).into()) {
                matching.push(i);
            }
        }
        // Two requests with the same digits: neither is told apart by
        // them, so neither is approved.
        if let [i] = matching[..] {
            let p = self.pending.remove(i);
            self.wrong = 0;
            if let Some((id, _)) = &p.hello.proof {
                self.close_line(InviteId(*id));
            }
            return Ok(Approval {
                request: Self::show(&p, now),
                channel: p.channel,
            });
        }
        if now.saturating_sub(self.wrong_at) >= WRONG_CODE_MEMORY_MS {
            self.wrong = 0;
        }
        self.wrong_at = now;
        self.wrong += 1;
        let left = MAX_WRONG_CODES.saturating_sub(self.wrong);
        if left == 0 {
            self.wrong = 0;
            self.pending.clear();
            self.paused_until = now.saturating_add(WRONG_CODE_PAUSE_MS);
            return Err(ApproveError::Paused);
        }
        Err(ApproveError::Wrong { left })
    }

    /// Refuses a request; whether it was waiting.
    pub fn deny(&mut self, id: RequestId) -> bool {
        let before = self.pending.len();
        self.pending.retain(|p| p.id != id);
        self.pending.len() < before
    }

    /// Drops the request of a channel that closed.
    pub fn closed(&mut self, channel: &Channel) {
        self.pending.retain(|p| p.channel != *channel);
    }
}

/// The side that shows the digits, before the approver's nonce.
pub struct Requester {
    channel: Channel,
    hello: Hello,
    nonce: [u8; 32],
}

impl fmt::Debug for Requester {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Requester").finish_non_exhaustive()
    }
}

/// The digits to show, waiting for the other side.
#[derive(Clone, Debug)]
pub struct ShownCode {
    channel: Channel,
    purpose: Purpose,
    code: Code,
    until: u64,
}

/// Approved, by the other side's word. Whoever is in the middle can say
/// that too, so nothing is trusted until the person says the other screen
/// (or the voice on the telephone) said yes: [`Pairing::confirm`].
#[derive(Clone, Debug)]
#[must_use = "the peer is trusted only after confirm"]
pub struct Pairing {
    peer: Fingerprint,
    name: String,
    purpose: Purpose,
}

impl Requester {
    /// Starts a pairing over `channel` for this device, called `name`:
    /// send the [`Hello`]. With a pairing line, its device must be the one
    /// at the other end.
    pub fn start(
        channel: Channel,
        purpose: Purpose,
        name: &str,
        line: Option<&Invite>,
        rng: &mut (impl CryptoRng + ?Sized),
    ) -> Result<(Requester, Hello), PairingError> {
        if !crate::name_ok(name) {
            return Err(PairingError::BadName);
        }
        if let Some(line) = line {
            if line.device != channel.peer {
                return Err(PairingError::WrongDevice);
            }
            if line.purpose != purpose {
                return Err(PairingError::BadLine);
            }
        }
        let nonce = <[u8; 32]>::generate_from_rng(rng);
        let mut hello = Hello {
            purpose,
            name: String::from(name),
            commit: hash(COMMIT, &[&nonce]),
            proof: None,
        };
        if let Some(line) = line {
            let seen = Seen {
                approver: &channel.peer,
                requester: &channel.own,
                exporter: &channel.exporter,
                hello: &hello,
            };
            let tag = mac(&line.secret, PROOF, &seen.proof_fields());
            hello.proof = Some((line.id(), tag));
        }
        let sent = hello.clone();
        Ok((
            Requester {
                channel,
                hello,
                nonce,
            },
            sent,
        ))
    }

    /// Takes the approver's nonce: show the digits and send the [`Reveal`].
    pub fn challenge(self, now: u64, challenge: &Challenge) -> (ShownCode, Reveal) {
        let seen = Seen {
            approver: &self.channel.peer,
            requester: &self.channel.own,
            exporter: &self.channel.exporter,
            hello: &self.hello,
        };
        let shown = ShownCode {
            code: seen.code(&challenge.0, &self.nonce),
            purpose: self.hello.purpose,
            channel: self.channel,
            until: now.saturating_add(CODE_LIFE_MS),
        };
        (shown, Reveal(self.nonce))
    }
}

impl ShownCode {
    /// The digits, while they are good. Take them off the screen when this
    /// is `None`: old digits give someone in the middle more tries.
    pub fn code(&self, now: u64) -> Option<Code> {
        (now < self.until).then_some(self.code)
    }

    /// Takes the approver's word: `Ok(None)` while it waits.
    pub fn decision(&self, now: u64, decision: &Decision) -> Result<Option<Pairing>, PairingError> {
        match decision.outcome {
            Outcome::Refused => Err(PairingError::Refused),
            _ if now >= self.until => Err(PairingError::Lapsed),
            Outcome::Waiting => Ok(None),
            Outcome::Approved => Ok(Some(Pairing {
                peer: self.channel.peer,
                name: decision.name.clone(),
                purpose: self.purpose,
            })),
        }
    }
}

impl Pairing {
    /// The other side's name, to ask about: "Does Studio A say it
    /// approved?"
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The person says the other side accepted the digits: the key to
    /// pin, its name, and what for.
    pub fn confirm(self) -> (Fingerprint, String, Purpose) {
        (self.peer, self.name, self.purpose)
    }
}
