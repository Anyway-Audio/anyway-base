// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The store of approved peers: what a device keeps between runs, and the
//! file format it is kept in.

use crate::key::Fingerprint;
use crate::rotation::{MAX_CHAIN, RotationError, links};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::net::IpAddr;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::{RawValue, to_raw_value};

/// The most peers one device approves.
pub const MAX_PEERS: usize = 64;
/// The removed keys remembered; past it the oldest is forgotten (which
/// lets nobody in: a key that is not a peer's is a stranger's).
pub const MAX_REMOVED: usize = 256;
/// The longest file read.
pub const MAX_BOOK_BYTES: usize = 256 * 1024;

/// The file's version.
const VERSION: u32 = 1;

/// What an approved controller may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Role {
    /// Reads.
    Viewer,
    /// Reads and everyday changes.
    Operator,
    /// Everything, pairing others included.
    Admin,
}

/// What a peer is approved for. Never more than one thing: a link's peer
/// has no say over the controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", tag = "for", deny_unknown_fields)]
#[non_exhaustive]
pub enum Use {
    /// It controls this device, with a role.
    Control {
        /// The role.
        role: Role,
    },
    /// It is a device this controller controls.
    Device {},
    /// It is the other end of an audio link.
    Link {},
    /// Something this version does not know, written by a newer one: it
    /// gives nothing. Kept as it was written, for the newer one.
    #[serde(skip)]
    Unknown {},
}

/// Who may change a device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Mode {
    /// Everyone who can reach it, as before secure control.
    #[default]
    Open,
    /// Approved controllers by their role; everyone else reads.
    Secure,
    /// Approved controllers only; nobody else reads either.
    SecureStrict,
}

/// Who made a change: to show and to log, never to decide by. A peer's name
/// is its own claim, so who it is stands beside it, never in the text: a
/// controller that calls itself "this computer" is still a
/// [`By::Peer`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum By {
    /// The device's own machine: its program, or a session from it.
    ThisMachine,
    /// An approved peer.
    Peer {
        /// Its name, as it was then.
        name: String,
        /// Its key then.
        key: Fingerprint,
    },
    /// Anyone else, as the host or the network names them.
    Other {
        /// An address, or the host's name for it.
        name: String,
    },
    /// Something this version does not know, written by a newer one, and
    /// written back as it was.
    Unknown(Written),
}

/// What a newer version wrote, as it wrote it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Written(String);

/// [`By`], for those this version knows.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "as", deny_unknown_fields)]
enum KnownBy {
    ThisMachine {},
    Peer {
        name: String,
        #[serde(with = "hex")]
        key: Fingerprint,
    },
    Other {
        name: String,
    },
}

impl Serialize for By {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let known = match self {
            By::ThisMachine => KnownBy::ThisMachine {},
            By::Peer { name, key } => KnownBy::Peer {
                name: name.clone(),
                key: *key,
            },
            By::Other { name } => KnownBy::Other { name: name.clone() },
            By::Unknown(Written(text)) => {
                let raw = RawValue::from_string(text.clone());
                return raw.map_err(serde::ser::Error::custom)?.serialize(s);
            }
        };
        known.serialize(s)
    }
}

impl<'de> Deserialize<'de> for By {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<By, D::Error> {
        let raw = Box::<RawValue>::deserialize(d)?;
        Ok(match serde_json::from_str(raw.get()) {
            Ok(KnownBy::ThisMachine {}) => By::ThisMachine,
            Ok(KnownBy::Peer { name, key }) => By::Peer { name, key },
            Ok(KnownBy::Other { name }) => By::Other { name },
            Err(_) => By::Unknown(Written(String::from(raw.get()))),
        })
    }
}

impl By {
    fn sound(&self) -> bool {
        match self {
            By::Peer { name, .. } | By::Other { name } => crate::name_ok(name),
            By::ThisMachine | By::Unknown(_) => true,
        }
    }
}

/// For people: a peer's name always has its key beside it, and nothing else
/// has one.
impl fmt::Display for By {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            By::ThisMachine => f.write_str("this computer"),
            By::Peer { name, key } => write!(f, "\"{name}\" ({})", key.short()),
            By::Other { name } => write!(f, "\"{name}\""),
            By::Unknown(_) => f.write_str("unknown"),
        }
    }
}

/// A device lock: operators change nothing until an admin takes it off.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct DeviceLock {
    /// Who set it, to show.
    pub by: By,
    /// When, in seconds since 1970 by this device's clock, to show only.
    pub at: u64,
}

impl DeviceLock {
    /// A lock set by `by`, at `at`.
    pub fn new(by: By, at: u64) -> DeviceLock {
        DeviceLock { by, at }
    }
}

/// An address a peer was seen at. Not printed.
#[derive(Clone, PartialEq, Eq)]
struct SeenAt(IpAddr);

impl fmt::Debug for SeenAt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("(an address)")
    }
}

/// One approved peer.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Peer {
    /// Its key now.
    pub key: Fingerprint,
    /// Its name.
    pub name: String,
    /// What it is approved for.
    pub r#use: Use,
    /// When it was approved, in seconds since 1970 by this device's clock:
    /// to show, never to decide.
    pub added: u64,
    /// Who approved it, to show.
    pub added_by: By,
    /// The keys it had before, oldest first.
    pub was: Vec<Fingerprint>,
    /// The address it was last seen at: only to be compared
    /// ([`PeerBook::controller_seen_at`]).
    seen_at: Option<SeenAt>,
    /// For [`Use::Unknown`], the use as it was written.
    raw: Option<String>,
}

impl Peer {
    /// A peer newly approved: see the fields.
    pub fn new(
        key: Fingerprint,
        name: impl Into<String>,
        r#use: Use,
        added: u64,
        added_by: By,
    ) -> Peer {
        Peer {
            key,
            name: name.into(),
            r#use,
            added,
            added_by,
            was: Vec::new(),
            seen_at: None,
            raw: None,
        }
    }
}

/// A peer as written. What it is approved for is read apart from the rest:
/// one that this version does not know, or not in every detail, gives that
/// peer nothing and leaves the others as they are.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerEntry {
    #[serde(with = "hex")]
    key: Fingerprint,
    name: String,
    r#use: Box<RawValue>,
    added: u64,
    added_by: By,
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "hex_list")]
    was: Vec<Fingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_address: Option<IpAddr>,
}

impl From<PeerEntry> for Peer {
    fn from(e: PeerEntry) -> Peer {
        let text = e.r#use.get();
        let (r#use, raw) = match serde_json::from_str(text) {
            Ok(known) => (known, None),
            Err(_) => (Use::Unknown {}, Some(String::from(text))),
        };
        Peer {
            key: e.key,
            name: e.name,
            r#use,
            added: e.added,
            added_by: e.added_by,
            was: e.was,
            seen_at: e.last_address.map(SeenAt),
            raw,
        }
    }
}

impl From<&Peer> for PeerEntry {
    fn from(p: &Peer) -> PeerEntry {
        let r#use = match &p.raw {
            Some(text) => RawValue::from_string(text.clone()),
            None => to_raw_value(&p.r#use),
        };
        PeerEntry {
            key: p.key,
            name: p.name.clone(),
            // Text that was read as JSON, or a plain enum.
            r#use: r#use.expect("a use has a JSON form"),
            added: p.added,
            added_by: p.added_by.clone(),
            was: p.was.clone(),
            last_address: p.seen_at.as_ref().map(|at| at.0),
        }
    }
}

/// A removed key, remembered so that an admin sees it when it asks again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Removed {
    /// The key.
    #[serde(with = "hex")]
    pub key: Fingerprint,
    /// When, as [`Peer::added`].
    pub at: u64,
}

/// Why the store was not read or not changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BookError {
    /// The file does not read, or breaks a rule: treat every peer as a
    /// stranger, never everyone as approved.
    Damaged,
    /// The file is from a newer version.
    Version,
    /// [`MAX_PEERS`] are approved: remove one first.
    Full,
    /// The name may not be used ([`crate::name_ok`]).
    BadName,
    /// The key is a peer's already, for something else.
    Taken,
}

impl fmt::Display for BookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BookError::Damaged => "the store of approved peers is damaged",
            BookError::Version => "the store of approved peers is from a newer version",
            BookError::Full => "too many approved peers: remove one first",
            BookError::BadName => "the name is empty, too long or has hidden characters",
            BookError::Taken => "this key is approved for something else already",
        })
    }
}

impl core::error::Error for BookError {}

/// The approved peers, the mode and the device lock: one file, replaced
/// whole. Nothing in it is secret, but whoever can write it can approve
/// themselves.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerBook {
    /// Who may change the device.
    pub mode: Mode,
    /// The device lock, when on.
    pub lock: Option<DeviceLock>,
    peers: Vec<Peer>,
    removed: Vec<Removed>,
}

/// The file as written.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    anyway_trust: u32,
    mode: Mode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lock: Option<DeviceLock>,
    peers: Vec<PeerEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    removed: Vec<Removed>,
}

/// The version alone, read first, so that a newer file is told from a
/// damaged one.
#[derive(Deserialize)]
struct Head {
    anyway_trust: u32,
}

impl PeerBook {
    /// Nobody approved, [`Mode::Open`].
    pub fn new() -> PeerBook {
        PeerBook::default()
    }

    /// The approved peers, in the order they were approved.
    pub fn peers(&self) -> &[Peer] {
        &self.peers
    }

    /// The keys removed, oldest first.
    pub fn removed(&self) -> &[Removed] {
        &self.removed
    }

    /// The peer whose key is `key` now. A key it had before does not count.
    pub fn get(&self, key: &Fingerprint) -> Option<&Peer> {
        self.peers.iter().find(|p| p.key == *key)
    }

    /// The role `key` controls this device with; `None` for a stranger, a
    /// link or a device.
    pub fn role(&self, key: &Fingerprint) -> Option<Role> {
        match self.get(key)?.r#use {
            Use::Control { role } => Some(role),
            _ => None,
        }
    }

    /// When `key` was removed, if it was.
    pub fn removed_at(&self, key: &Fingerprint) -> Option<u64> {
        self.removed.iter().find(|r| r.key == *key).map(|r| r.at)
    }

    /// Whether an admin is approved.
    pub fn has_admin(&self) -> bool {
        self.peers
            .iter()
            .any(|p| p.r#use == Use::Control { role: Role::Admin })
    }

    /// Approves `peer`. A key approved already for the same kind of use
    /// takes the new name and role; a removed one is no longer remembered
    /// as removed.
    pub fn approve(&mut self, peer: Peer) -> Result<(), BookError> {
        if !crate::name_ok(&peer.name) || !peer.added_by.sound() {
            return Err(BookError::BadName);
        }
        if peer.r#use == (Use::Unknown {}) {
            return Err(BookError::Taken);
        }
        let held = self
            .peers
            .iter()
            .position(|p| p.key == peer.key || p.was.contains(&peer.key));
        match held {
            Some(i) => {
                let p = &mut self.peers[i];
                let same =
                    core::mem::discriminant(&p.r#use) == core::mem::discriminant(&peer.r#use);
                if p.key != peer.key || !same {
                    return Err(BookError::Taken);
                }
                p.name = peer.name;
                p.r#use = peer.r#use;
            }
            None if self.peers.len() >= MAX_PEERS => return Err(BookError::Full),
            None => {
                self.removed.retain(|r| r.key != peer.key);
                self.peers.push(Peer {
                    was: Vec::new(),
                    raw: None,
                    ..peer
                });
            }
        }
        Ok(())
    }

    /// Notes the address `key`'s peer was seen at; whether that is news. It
    /// is written in the file, for [`PeerBook::controller_seen_at`], and
    /// given out by nothing: where people are is not for a log or a list.
    pub fn saw(&mut self, key: &Fingerprint, at: IpAddr) -> bool {
        let peer = self.peers.iter_mut().find(|p| p.key == *key);
        peer.is_some_and(|p| p.seen_at.replace(SeenAt(at)) != Some(SeenAt(at)))
    }

    /// Whether an approved controller was last seen at `at`: to keep it a
    /// place, never as proof of who is there.
    pub fn controller_seen_at(&self, at: IpAddr) -> bool {
        self.peers
            .iter()
            .any(|p| p.seen_at == Some(SeenAt(at)) && self.role(&p.key).is_some())
    }

    /// Changes the role of an approved controller; whether `key` is one.
    pub fn set_role(&mut self, key: &Fingerprint, role: Role) -> bool {
        let peer = self.peers.iter_mut().find(|p| p.key == *key);
        match peer.map(|p| &mut p.r#use) {
            Some(Use::Control { role: r }) => {
                *r = role;
                true
            }
            _ => false,
        }
    }

    /// Revokes the peer that holds or ever held `key`, so that a thief who
    /// changed a stolen key is cut off by either. It is a stranger at once
    /// and only a new approval lets it in again.
    pub fn remove(&mut self, key: &Fingerprint, now: u64) -> Option<Peer> {
        let i = self
            .peers
            .iter()
            .position(|p| p.key == *key || p.was.contains(key))?;
        let peer = self.peers.remove(i);
        for k in peer.was.iter().chain([&peer.key]) {
            self.removed.push(Removed { key: *k, at: now });
        }
        let over = self.removed.len().saturating_sub(MAX_REMOVED);
        self.removed.drain(..over);
        Some(peer)
    }

    /// Follows a peer's key changes (a chain of [`crate::Rotation`]s, oldest
    /// first, end to end), shown in a session in which the other end proved
    /// the key `session`: the chain must end there, and somewhere in it
    /// start at a peer's key. The old key is a stranger's from then on.
    /// Already followed: no change.
    ///
    /// Anyone may show one, so no signature is looked at until the chain is
    /// known to lead from an approved key to this session's, and then only
    /// from there on, up to the first that is wrong.
    pub fn rotate(&mut self, session: &Fingerprint, chain: &[u8]) -> Result<(), RotationError> {
        let links = links(chain)?;
        let old: Vec<Fingerprint> = links.iter().map(|l| l.old()).collect();
        if links.last().map(|l| l.new_key()) != Some(*session) {
            return Err(RotationError::NotTheSession);
        }
        // One approved for something unknown is not moved: what a move
        // would mean for it is unknown too.
        let known = |p: &Peer| p.r#use != Use::Unknown {};
        let held = |k: &Fingerprint| self.peers.iter().position(|p| p.key == *k && known(p));
        if let Some(p) = self.get(session) {
            // Its own already, or another peer's: only the first is fine.
            let own = old.iter().any(|k| p.was.contains(k));
            return if own {
                Ok(())
            } else {
                Err(RotationError::Taken)
            };
        }
        // The latest link that starts at a peer's key.
        let (from, i) = old
            .iter()
            .enumerate()
            .rev()
            .find_map(|(n, k)| Some((n, held(k)?)))
            .ok_or(RotationError::Unknown)?;
        let used = |k: &Fingerprint| {
            self.removed_at(k).is_some() || self.peers.iter().any(|p| p.was.contains(k))
        };
        if links[from..].iter().any(|l| used(&l.new_key())) {
            return Err(RotationError::Taken);
        }
        for link in &links[from..] {
            link.verify()?;
        }
        let peer = &mut self.peers[i];
        peer.was.extend_from_slice(&old[from..]);
        let over = peer.was.len().saturating_sub(MAX_CHAIN);
        peer.was.drain(..over);
        peer.key = *session;
        Ok(())
    }

    /// The file: JSON, readable by people.
    pub fn to_json(&self) -> String {
        let file = File {
            anyway_trust: VERSION,
            mode: self.mode,
            lock: self.lock.clone(),
            peers: self.peers.iter().map(PeerEntry::from).collect(),
            removed: self.removed.clone(),
        };
        let mut s = serde_json::to_string_pretty(&file).expect("plain data has a JSON form");
        s.push('\n');
        s
    }

    /// Reads the file, strictly: an unknown field, a key twice or a list too
    /// long is [`BookError::Damaged`], never skipped. One exception, so that
    /// going back to an older version costs one peer and not all: what a
    /// peer is approved for, when this version does not know it in every
    /// detail (a new use, a new role, a new condition), is
    /// [`Use::Unknown`], which gives that peer nothing.
    pub fn from_json(bytes: &[u8]) -> Result<PeerBook, BookError> {
        if bytes.len() > MAX_BOOK_BYTES {
            return Err(BookError::Damaged);
        }
        let head: Head = serde_json::from_slice(bytes).map_err(|_| BookError::Damaged)?;
        match head.anyway_trust {
            VERSION => {}
            v if v > VERSION => return Err(BookError::Version),
            _ => return Err(BookError::Damaged),
        }
        let file: File = serde_json::from_slice(bytes).map_err(|_| BookError::Damaged)?;
        let book = PeerBook {
            mode: file.mode,
            lock: file.lock,
            peers: file.peers.into_iter().map(Peer::from).collect(),
            removed: file.removed,
        };
        if book.sound() {
            Ok(book)
        } else {
            Err(BookError::Damaged)
        }
    }

    fn sound(&self) -> bool {
        let names = self
            .peers
            .iter()
            .all(|p| crate::name_ok(&p.name) && p.added_by.sound())
            && self.lock.iter().all(|l| l.by.sound());
        let mut keys: Vec<&Fingerprint> = self
            .peers
            .iter()
            .flat_map(|p| p.was.iter().chain([&p.key]))
            .chain(self.removed.iter().map(|r| &r.key))
            .collect();
        let count = keys.len();
        keys.sort_unstable();
        keys.dedup();
        names
            && keys.len() == count
            && self.peers.len() <= MAX_PEERS
            && self.removed.len() <= MAX_REMOVED
            && self.peers.iter().all(|p| p.was.len() <= MAX_CHAIN)
    }
}

mod hex {
    use super::*;

    pub(super) fn serialize<S: Serializer>(f: &Fingerprint, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(f)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Fingerprint, D::Error> {
        let text = String::deserialize(d)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

mod hex_list {
    use super::*;

    pub(super) fn serialize<S: Serializer>(l: &[Fingerprint], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(l.iter().map(alloc::string::ToString::to_string))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Vec<Fingerprint>, D::Error> {
        Vec::<String>::deserialize(d)?
            .iter()
            .map(|t| t.parse().map_err(serde::de::Error::custom))
            .collect()
    }
}
