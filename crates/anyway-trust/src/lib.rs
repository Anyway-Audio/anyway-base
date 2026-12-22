// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

#![doc = include_str!("../README.md")]
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
#[cfg(test)]
extern crate std;

mod book;
mod hash;
mod invite;
mod key;
mod pairing;
mod rotation;
#[cfg(test)]
mod tests;
mod wire;

pub use book::{
    BookError, By, DeviceLock, MAX_BOOK_BYTES, MAX_PEERS, MAX_REMOVED, Mode, Peer, PeerBook,
    Removed, Role, Use, Written,
};
pub use invite::{Address, Invite, InviteError, MAX_ADDRESSES, MAX_INVITE_CHARS};
pub use key::{DeviceKey, Fingerprint, KeyError, PublicKey};
pub use pairing::{
    Approval, ApproveError, Approver, CODE_LIFE_MS, Challenge, Channel, Code, Decision, Hello,
    INVITE_LIFE_MS, InviteId, MAX_MESSAGE_BYTES, MAX_PENDING, MAX_WRONG_CODES, Outcome, Pairing,
    PairingError, Purpose, REQUEST_BURST, REQUEST_REFILL_MS, Request, RequestId, Requester, Reveal,
    ShownCode, WRONG_CODE_MEMORY_MS, WRONG_CODE_PAUSE_MS,
};
pub use rotation::{MAX_CHAIN, ROTATION_BYTES, Rotation, RotationError};
pub use wire::WireError;

/// The random number trait [`DeviceKey::generate`] and the pairing take: a
/// host passes its system's generator.
pub use p256::elliptic_curve::rand_core;

/// Wipes what it holds when dropped: the type private keys are handed out in.
pub use zeroize::Zeroizing;

/// The longest name of a peer or device, in bytes of UTF-8.
pub const MAX_NAME_BYTES: usize = 64;

/// Whether `name` may be stored and shown: 1 to [`MAX_NAME_BYTES`] bytes,
/// no control characters, none that reorder or hide text (a name is shown
/// beside "approve" on an admin's screen), and not only spaces.
pub fn name_ok(name: &str) -> bool {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c,
                '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
    };
    name.len() <= MAX_NAME_BYTES && !name.trim().is_empty() && !name.chars().any(hidden)
}
