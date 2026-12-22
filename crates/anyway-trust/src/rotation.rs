// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Replacing a device's key without pairing again: the old key names the
//! new one, and the new one says it agrees.

use crate::hash::hash;
use crate::key::{DeviceKey, Fingerprint, PublicKey};
use crate::wire::{Reader, VERSION, WireError};
use alloc::vec::Vec;
use core::fmt;

/// The bytes of one encoded [`Rotation`].
pub const ROTATION_BYTES: usize = 2 + 65 + 65 + 64 + 64;

/// The longest chain of rotations taken at once: a peer that missed more
/// pairs again.
pub const MAX_CHAIN: usize = 8;

const KIND: u8 = 0x10;
const FROM: &str = "anyway-trust rotate from v1";
const TO: &str = "anyway-trust rotate to v1";

/// Why a rotation was not followed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RotationError {
    /// Its bytes do not read.
    Wire(WireError),
    /// A signature is not the key's it names, or it names one key twice.
    Signature,
    /// The chain is empty, too long, comes to a key twice, or a link does
    /// not follow the last.
    Chain,
    /// The chain does not end at the key the session proved it holds.
    NotTheSession,
    /// No key in the chain is a peer's here (it may have been removed).
    Unknown,
    /// The new key is another peer's already.
    Taken,
}

impl fmt::Display for RotationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RotationError::Wire(_) => "the key change does not read",
            RotationError::Signature => "the key change is not signed by both keys",
            RotationError::Chain => "the key changes do not follow each other",
            RotationError::NotTheSession => "the key change is not for the key of this session",
            RotationError::Unknown => "the old key is not one approved here",
            RotationError::Taken => "the new key belongs to another peer",
        })
    }
}

impl core::error::Error for RotationError {}

/// "This key is replaced by that one", signed by both. Public; it grants
/// nothing by itself ([`crate::PeerBook::rotate`] takes it only in a
/// session that proves the new key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rotation {
    old: PublicKey,
    new: PublicKey,
    by_old: [u8; 64],
    by_new: [u8; 64],
}

fn said(label: &str, old: &PublicKey, new: &PublicKey) -> [u8; 32] {
    hash(label, &[&old.point(), &new.point()])
}

impl Rotation {
    /// Signs the change from `old` to `new`.
    pub fn sign(old: &DeviceKey, new: &DeviceKey) -> Rotation {
        let (o, n) = (old.public(), new.public());
        Rotation {
            old: o,
            new: n,
            by_old: old.sign(&said(FROM, &o, &n)),
            by_new: new.sign(&said(TO, &o, &n)),
        }
    }

    /// The key replaced.
    pub fn old(&self) -> Fingerprint {
        self.old.fingerprint()
    }

    /// The key that replaces it.
    pub fn new_key(&self) -> Fingerprint {
        self.new.fingerprint()
    }

    /// Its bytes, [`ROTATION_BYTES`] long.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ROTATION_BYTES);
        out.extend_from_slice(&[KIND, VERSION]);
        out.extend_from_slice(&self.old.point());
        out.extend_from_slice(&self.new.point());
        out.extend_from_slice(&self.by_old);
        out.extend_from_slice(&self.by_new);
        out
    }

    /// Reads one and checks both signatures: a value of this type is
    /// always properly signed.
    pub fn decode(bytes: &[u8]) -> Result<Rotation, RotationError> {
        let bytes = bytes
            .try_into()
            .map_err(|_| RotationError::Wire(WireError::Length))?;
        Link::read(bytes)?.verify()
    }

    /// Reads a chain, oldest first, and checks every signature in it: whole
    /// rotations end to end, each starting at the key the one before ended
    /// at, [`MAX_CHAIN`] at most. For a chain of one's own; one that
    /// someone shows goes to [`crate::PeerBook::rotate`], which first looks
    /// whether it is worth the checking.
    pub fn decode_chain(bytes: &[u8]) -> Result<Vec<Rotation>, RotationError> {
        links(bytes)?.iter().map(Link::verify).collect()
    }
}

/// One rotation as sent, its signatures not checked yet.
pub(crate) struct Link<'a> {
    old: &'a [u8; 65],
    new: &'a [u8; 65],
    by_old: &'a [u8; 64],
    by_new: &'a [u8; 64],
}

impl<'a> Link<'a> {
    fn read(bytes: &'a [u8; ROTATION_BYTES]) -> Result<Link<'a>, RotationError> {
        let mut r = Reader(bytes);
        r.head(KIND).map_err(RotationError::Wire)?;
        fn field<'a, const N: usize>(r: &mut Reader<'a>) -> Result<&'a [u8; N], RotationError> {
            let bytes = r.take(N).map_err(RotationError::Wire)?;
            bytes
                .try_into()
                .map_err(|_| RotationError::Wire(WireError::Length))
        }
        Ok(Link {
            old: field(&mut r)?,
            new: field(&mut r)?,
            by_old: field(&mut r)?,
            by_new: field(&mut r)?,
        })
    }

    /// The key it says is replaced.
    pub(crate) fn old(&self) -> Fingerprint {
        Fingerprint::of_point(self.old)
    }

    /// The key it says replaces it.
    pub(crate) fn new_key(&self) -> Fingerprint {
        Fingerprint::of_point(self.new)
    }

    /// Checks both signatures, the old key's first.
    pub(crate) fn verify(&self) -> Result<Rotation, RotationError> {
        let key = |p| PublicKey::from_point(p).map_err(|_| RotationError::Wire(WireError::Value));
        let (old, new) = (key(self.old)?, key(self.new)?);
        let signed = old != new
            && old.verify(&said(FROM, &old, &new), self.by_old)
            && new.verify(&said(TO, &old, &new), self.by_new);
        if !signed {
            return Err(RotationError::Signature);
        }
        Ok(Rotation {
            old,
            new,
            by_old: *self.by_old,
            by_new: *self.by_new,
        })
    }
}

/// The links of a chain, looked at for their count, form and order only.
pub(crate) fn links(bytes: &[u8]) -> Result<Vec<Link<'_>>, RotationError> {
    let (whole, rest) = bytes.as_chunks::<ROTATION_BYTES>();
    if whole.is_empty() || !rest.is_empty() || whole.len() > MAX_CHAIN {
        return Err(RotationError::Chain);
    }
    let links = whole
        .iter()
        .map(Link::read)
        .collect::<Result<Vec<_>, _>>()?;
    if links.windows(2).any(|w| w[0].new != w[1].old) {
        return Err(RotationError::Chain);
    }
    // No key twice: a peer has each of its keys once.
    let mut keys: Vec<&[u8; 65]> = links.iter().map(|l| l.new).collect();
    keys.push(links[0].old);
    keys.sort_unstable();
    if keys.windows(2).any(|w| w[0] == w[1]) {
        return Err(RotationError::Chain);
    }
    Ok(links)
}
