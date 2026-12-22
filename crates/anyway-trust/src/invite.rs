// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The pairing line: one line of text (or a QR code of it) that says where
//! a device is, which key it holds, and a one-time secret.

use crate::hash::hash;
use crate::key::Fingerprint;
use crate::pairing::Purpose;
use crate::rand_core::CryptoRng;
use crate::wire::{Reader, VERSION, put_text};
use alloc::string::String;
use alloc::vec::Vec;
use base64ct::{Base64UrlUnpadded, Encoding};
use core::fmt;
use core::net::IpAddr;
use p256::elliptic_curve::Generate;
use zeroize::Zeroizing;

/// What every line starts with.
const PREFIX: &str = "anyway-pair:";
const KIND: u8 = 0x20;
const CHECK: &str = "anyway-trust invite check v1";
const ID: &str = "anyway-trust invite id v1";

/// The most addresses one line carries.
pub const MAX_ADDRESSES: usize = 4;

/// The longest line read, white space not counted.
pub const MAX_INVITE_CHARS: usize = 1536;

/// Why a pasted line was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InviteError {
    /// It is not a pairing line.
    NotALine,
    /// It is one, but damaged or cut short: copy it again.
    Damaged,
    /// It was made by a newer version.
    Version,
}

impl fmt::Display for InviteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            InviteError::NotALine => "this is not a pairing line",
            InviteError::Damaged => "the pairing line is damaged or cut short: copy it again",
            InviteError::Version => "the pairing line is from a newer version",
        })
    }
}

impl core::error::Error for InviteError {}

/// Where a device may be reached.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Address {
    /// An IP address and port.
    Ip(IpAddr, u16),
    /// A DNS name (letters, digits, `-` and `.`, at most 253) and port.
    Name(String, u16),
}

fn host_ok(name: &str) -> bool {
    (1..=253).contains(&name.len())
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// A pairing line's content. Its secret keeps strangers from asking; the
/// six digits stop someone who stole the line. Whoever holds it can ring,
/// once, until it lapses; they can't get in without the digits.
#[derive(Clone, PartialEq, Eq)]
pub struct Invite {
    /// What the pairing is for.
    pub purpose: Purpose,
    /// The key of the device that made the line.
    pub device: Fingerprint,
    /// Where it may be reached, first choice first.
    pub addresses: Vec<Address>,
    pub(crate) secret: Zeroizing<[u8; 16]>,
}

/// The secret is not printed.
impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("purpose", &self.purpose)
            .field("device", &self.device)
            .field("addresses", &self.addresses)
            .finish_non_exhaustive()
    }
}

impl Invite {
    /// A line for `device`, with a new secret. `None` with no address,
    /// more than [`MAX_ADDRESSES`], a port of 0 or a name that is not one.
    pub(crate) fn new(
        purpose: Purpose,
        device: Fingerprint,
        addresses: Vec<Address>,
        rng: &mut (impl CryptoRng + ?Sized),
    ) -> Option<Invite> {
        let secret = Zeroizing::new(<[u8; 16]>::generate_from_rng(rng));
        let invite = Invite {
            purpose,
            device,
            addresses,
            secret,
        };
        invite.addresses_ok().then_some(invite)
    }

    fn addresses_ok(&self) -> bool {
        (1..=MAX_ADDRESSES).contains(&self.addresses.len())
            && self.addresses.iter().all(|a| match a {
                Address::Ip(ip, port) => *port != 0 && !ip.is_unspecified() && !ip.is_multicast(),
                Address::Name(name, port) => *port != 0 && host_ok(name),
            })
    }

    /// The secret's public name: what a caller says to be recognised.
    pub(crate) fn id(&self) -> [u8; 8] {
        let h = hash(ID, &[&*self.secret]);
        h[..8].try_into().expect("8 of 32 bytes")
    }

    /// The line to paste or to put in a QR code. It holds the secret: show
    /// it only to who asked for it.
    pub fn to_line(&self) -> Zeroizing<String> {
        let mut b = Zeroizing::new(Vec::with_capacity(256));
        b.extend_from_slice(&[KIND, VERSION, self.purpose as u8]);
        b.extend_from_slice(&self.device.0);
        b.extend_from_slice(&*self.secret);
        b.push(self.addresses.len() as u8);
        for a in &self.addresses {
            let port = match a {
                Address::Ip(IpAddr::V4(ip), port) => {
                    b.push(4);
                    b.extend_from_slice(&ip.octets());
                    port
                }
                Address::Ip(IpAddr::V6(ip), port) => {
                    b.push(6);
                    b.extend_from_slice(&ip.octets());
                    port
                }
                Address::Name(name, port) => {
                    b.push(1);
                    put_text(&mut b, name);
                    port
                }
            };
            b.extend_from_slice(&port.to_be_bytes());
        }
        let check = hash(CHECK, &[&b]);
        b.extend_from_slice(&check[..4]);
        let text = Zeroizing::new(Base64UrlUnpadded::encode_string(&b));
        let mut line = Zeroizing::new(String::with_capacity(PREFIX.len() + text.len()));
        line.push_str(PREFIX);
        line.push_str(&text);
        line
    }

    /// Reads a line as pasted: white space anywhere in it (a mail program's
    /// line breaks) is skipped. The check at its end finds a slip in
    /// copying; it does not prove who made the line.
    pub fn from_line(line: &str) -> Result<Invite, InviteError> {
        // Bounded before anything is copied.
        if line.len() > 4 * MAX_INVITE_CHARS {
            return Err(InviteError::NotALine);
        }
        let mut text = Zeroizing::new(String::with_capacity(line.len()));
        text.extend(line.chars().filter(|c| !c.is_whitespace()));
        let body = text.strip_prefix(PREFIX).ok_or(InviteError::NotALine)?;
        if body.len() > MAX_INVITE_CHARS {
            return Err(InviteError::Damaged);
        }
        let bytes = Base64UrlUnpadded::decode_vec(body)
            .map(Zeroizing::new)
            .map_err(|_| InviteError::Damaged)?;
        let at = bytes.len().checked_sub(4).ok_or(InviteError::Damaged)?;
        let (payload, check) = bytes.split_at(at);
        if hash(CHECK, &[payload])[..4] != *check {
            return Err(InviteError::Damaged);
        }
        if payload.first() == Some(&KIND) && payload.get(1).is_some_and(|&v| v > VERSION) {
            return Err(InviteError::Version);
        }
        Invite::read(payload).map_err(|_| InviteError::Damaged)
    }

    fn read(payload: &[u8]) -> Result<Invite, crate::WireError> {
        use crate::WireError::Value;
        let mut r = Reader(payload);
        r.head(KIND)?;
        let purpose = Purpose::of(r.u8()?)?;
        let device = Fingerprint(r.array()?);
        let secret = Zeroizing::new(r.array()?);
        let count = usize::from(r.u8()?);
        if count > MAX_ADDRESSES {
            return Err(Value);
        }
        let mut addresses = Vec::with_capacity(count);
        for _ in 0..count {
            addresses.push(match r.u8()? {
                4 => Address::Ip(IpAddr::from(r.array::<4>()?), r.u16()?),
                6 => Address::Ip(IpAddr::from(r.array::<16>()?), r.u16()?),
                1 => Address::Name(r.text()?, r.u16()?),
                _ => return Err(Value),
            });
        }
        r.end()?;
        let invite = Invite {
            purpose,
            device,
            addresses,
            secret,
        };
        if invite.addresses_ok() {
            Ok(invite)
        } else {
            Err(Value)
        }
    }
}
