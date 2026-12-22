// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The store of approved peers: what a device keeps between runs, and the
//! file format it is kept in.
//!
//! What a controller may do, and what the host itself keeps beside its peers
//! (a mode, a lock), are the host's to define: the store carries them as the
//! types `T` and `S` of [`PeerBook`], and gives them no meaning.

use crate::key::Fingerprint;
use crate::rotation::{MAX_CHAIN, RotationError, links};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::net::IpAddr;
use serde::de::{DeserializeOwned, Error, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;

/// The most peers one device approves.
pub const MAX_PEERS: usize = 64;
/// The removed keys remembered; past it the oldest is forgotten (which
/// lets nobody in: a key that is not a peer's is a stranger's).
pub const MAX_REMOVED: usize = 256;
/// The longest file read.
pub const MAX_BOOK_BYTES: usize = 256 * 1024;

/// The file's version.
const VERSION: u32 = 1;

/// What a host puts in the store as [`PeerBook`]'s `T` or `S`: a type with
/// serde's traits.
///
/// The store does not trust it to be strict. What it reads is written again
/// and compared, as JSON, with what was there: a field it does not know, one
/// it filled in (`#[serde(default)]`), a `null` it leaves out or a number in
/// another form is a difference, and the text counts as not known. So:
///
/// - Give it `#[serde(deny_unknown_fields)]` all the same, to say so.
/// - A `default` is for a field that is left out when it has that value
///   (`skip_serializing_if`), as an `Option` is; a field added later must be
///   one of those, or every older file is refused.
/// - `T` is an object as JSON, with no field `for`: a struct. `S` may be
///   anything, but its part of the file must be there, for an `Option` too.
/// - What is written must read back equal: no `#[serde(skip)]` over
///   something that counts. [`PeerBook::approve`] and [`PeerBook::to_json`]
///   refuse what does not ([`BookError::HostPart`]).
pub trait Part: Clone + PartialEq + fmt::Debug + Serialize + DeserializeOwned {}

impl<P: Clone + PartialEq + fmt::Debug + Serialize + DeserializeOwned> Part for P {}

/// The [`Part`] of a host that has nothing to say there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Nothing {}

/// What a peer is approved for. Never more than one thing: a link's peer
/// has no say over the controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Use<T> {
    /// It controls this device, on the host's terms (a role, say).
    Control(T),
    /// It is a device this controller controls.
    Device {},
    /// It is the other end of an audio link.
    Link {},
    /// Something this version does not know, written by a newer one: it
    /// gives nothing. Kept as it was written, for the newer one.
    Unknown {},
}

impl<T: Part> Use<T> {
    /// As the file has it: an object with `for`, and the host's terms beside
    /// it. `None` for terms that are no object, and for the unknown.
    fn write(&self) -> Option<String> {
        let terms = match self {
            Use::Control(terms) => serde_json::to_string(terms).ok()?,
            Use::Device {} => return Some(String::from(r#"{"for":"device"}"#)),
            Use::Link {} => return Some(String::from(r#"{"for":"link"}"#)),
            Use::Unknown {} => return None,
        };
        let fields = terms.strip_prefix('{')?.strip_suffix('}')?;
        let comma = if fields.is_empty() { "" } else { "," };
        Some(format!(r#"{{"for":"control"{comma}{fields}}}"#))
    }

    /// Reads one; `None` when it is not known in every detail, which is when
    /// it would not be written as it is here.
    fn read(text: &str) -> Option<Use<T>> {
        let mut fields: BTreeMap<String, Box<RawValue>> = serde_json::from_str(text).ok()?;
        let kind: String = serde_json::from_str(fields.remove("for")?.get()).ok()?;
        let known = match kind.as_str() {
            "control" => {
                let terms = serde_json::to_string(&fields).ok()?;
                Use::Control(serde_json::from_str(&terms).ok()?)
            }
            "device" => Use::Device {},
            "link" => Use::Link {},
            _ => return None,
        };
        same(text, &known.write()?).then_some(known)
    }

    /// Whether it reads back as it is.
    fn holds(&self) -> bool {
        self.write().and_then(|text| Use::read(&text)).as_ref() == Some(self)
    }
}

/// Reads the host's part of the file, as [`Use::read`].
fn read_settings<S: Part>(text: &str) -> Option<S> {
    let known: S = serde_json::from_str(text).ok()?;
    same(text, &serde_json::to_string(&known).ok()?).then_some(known)
}

/// Whether two texts are the same JSON, whatever the order of fields and the
/// space between; no for one that has a field twice.
fn same(a: &str, b: &str) -> bool {
    let read = |text| serde_json::from_str::<Json>(text).ok();
    read(a).is_some_and(|a| Some(a) == read(b))
}

/// JSON to compare. `serde_json::Value` takes the last of a field that is
/// there twice; this refuses it.
#[derive(PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    Text(String),
    List(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Json, D::Error> {
        d.deserialize_any(JsonVisitor)
    }
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Json;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON with no field twice")
    }

    fn visit_unit<E: Error>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_bool<E: Error>(self, v: bool) -> Result<Json, E> {
        Ok(Json::Bool(v))
    }

    fn visit_u64<E: Error>(self, v: u64) -> Result<Json, E> {
        Ok(Json::Number(v.into()))
    }

    fn visit_i64<E: Error>(self, v: i64) -> Result<Json, E> {
        Ok(Json::Number(v.into()))
    }

    fn visit_f64<E: Error>(self, v: f64) -> Result<Json, E> {
        let number = serde_json::Number::from_f64(v);
        number.map(Json::Number).ok_or_else(|| E::custom("number"))
    }

    fn visit_str<E: Error>(self, v: &str) -> Result<Json, E> {
        Ok(Json::Text(v.into()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Json, A::Error> {
        let mut list = Vec::new();
        while let Some(v) = seq.next_element()? {
            list.push(v);
        }
        Ok(Json::List(list))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
        let mut object = BTreeMap::new();
        while let Some((k, v)) = map.next_entry()? {
            if object.insert(k, v).is_some() {
                return Err(A::Error::custom("a field twice"));
            }
        }
        Ok(Json::Object(object))
    }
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
            Ok(KnownBy::Peer { name, key }) if crate::name_ok(&name) => By::Peer { name, key },
            Ok(KnownBy::Other { name }) if crate::name_ok(&name) => By::Other { name },
            _ => By::Unknown(Written(String::from(raw.get()))),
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
pub struct Peer<T = Nothing> {
    /// Its key now.
    pub key: Fingerprint,
    /// Its name.
    pub name: String,
    /// What it is approved for.
    pub r#use: Use<T>,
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

impl<T> Peer<T> {
    /// A peer newly approved: see the fields.
    pub fn new(
        key: Fingerprint,
        name: impl Into<String>,
        r#use: Use<T>,
        added: u64,
        added_by: By,
    ) -> Peer<T> {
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

impl<T: Part> From<PeerEntry> for Peer<T> {
    fn from(e: PeerEntry) -> Peer<T> {
        let text = e.r#use.get();
        let (r#use, raw) = match Use::read(text) {
            Some(known) => (known, None),
            None => (Use::Unknown {}, Some(String::from(text))),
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

impl PeerEntry {
    /// `None` when the host's terms have no form in the file.
    fn of<T: Part>(p: &Peer<T>) -> Option<PeerEntry> {
        let r#use = match &p.raw {
            Some(text) => text.clone(),
            None => p.r#use.write()?,
        };
        Some(PeerEntry {
            key: p.key,
            name: p.name.clone(),
            r#use: RawValue::from_string(r#use).ok()?,
            added: p.added,
            added_by: p.added_by.clone(),
            was: p.was.clone(),
            last_address: p.seen_at.as_ref().map(|at| at.0),
        })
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
    /// What the host puts in the store would not read back as it is: see
    /// [`Part`].
    HostPart,
}

impl fmt::Display for BookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BookError::Damaged => "the store of approved peers is damaged",
            BookError::Version => "the store of approved peers is from a newer version",
            BookError::Full => "too many approved peers: remove one first",
            BookError::BadName => "the name is empty, too long or has hidden characters",
            BookError::Taken => "this key is approved for something else already",
            BookError::HostPart => {
                "the store of approved peers would not read back what this program puts in it"
            }
        })
    }
}

impl core::error::Error for BookError {}

/// The approved peers, and what the host keeps with them: one file,
/// replaced whole. Nothing in it is secret, but whoever can write it can
/// approve themselves.
///
/// `T` is what the host says of an approved controller, a role for one
/// ([`Use::Control`]); `S` is the host's own part of the file, a mode or a
/// lock. Both are [`Part`]s, which says what they must do. A `T` that is not
/// known in every detail gives that peer nothing; an `S` that is not, or is
/// missing, makes the file damaged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerBook<T = Nothing, S = Nothing> {
    /// The host's part.
    pub settings: S,
    peers: Vec<Peer<T>>,
    removed: Vec<Removed>,
}

/// Nobody approved, and the host's part at its default (`T` needs none).
impl<T: Part, S: Part + Default> Default for PeerBook<T, S> {
    fn default() -> PeerBook<T, S> {
        PeerBook::new(S::default())
    }
}

/// The file as written.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File<S> {
    anyway_trust: u32,
    settings: S,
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

impl<T: Part, S: Part> PeerBook<T, S> {
    /// Nobody approved, and the host's part.
    pub fn new(settings: S) -> PeerBook<T, S> {
        PeerBook {
            settings,
            peers: Vec::new(),
            removed: Vec::new(),
        }
    }

    /// The approved peers, in the order they were approved.
    pub fn peers(&self) -> &[Peer<T>] {
        &self.peers
    }

    /// The keys removed, oldest first.
    pub fn removed(&self) -> &[Removed] {
        &self.removed
    }

    /// The peer whose key is `key` now. A key it had before does not count.
    pub fn get(&self, key: &Fingerprint) -> Option<&Peer<T>> {
        self.peers.iter().find(|p| p.key == *key)
    }

    /// The terms `key` controls this device on; `None` for a stranger, a
    /// link, a device, or a use not known here.
    pub fn control(&self, key: &Fingerprint) -> Option<&T> {
        match &self.get(key)?.r#use {
            Use::Control(terms) => Some(terms),
            _ => None,
        }
    }

    /// [`PeerBook::control`], to change them.
    pub fn control_mut(&mut self, key: &Fingerprint) -> Option<&mut T> {
        let peer = self.peers.iter_mut().find(|p| p.key == *key)?;
        match &mut peer.r#use {
            Use::Control(terms) => Some(terms),
            _ => None,
        }
    }

    /// When `key` was removed, if it was.
    pub fn removed_at(&self, key: &Fingerprint) -> Option<u64> {
        self.removed.iter().find(|r| r.key == *key).map(|r| r.at)
    }

    /// Approves `peer`. A key approved already for the same kind of use
    /// takes the new name and terms; a removed one is no longer remembered
    /// as removed.
    pub fn approve(&mut self, peer: Peer<T>) -> Result<(), BookError> {
        if !crate::name_ok(&peer.name) || !peer.added_by.sound() {
            return Err(BookError::BadName);
        }
        if peer.r#use == (Use::Unknown {}) {
            return Err(BookError::Taken);
        }
        if !peer.r#use.holds() {
            return Err(BookError::HostPart);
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
            .any(|p| p.seen_at == Some(SeenAt(at)) && self.control(&p.key).is_some())
    }

    /// Revokes the peer that holds or ever held `key`, so that a thief who
    /// changed a stolen key is cut off by either. It is a stranger at once
    /// and only a new approval lets it in again.
    pub fn remove(&mut self, key: &Fingerprint, now: u64) -> Option<Peer<T>> {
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
        let known = |p: &Peer<T>| p.r#use != Use::Unknown {};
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
            let theirs = |p: &Peer<T>| p.key == *k || p.was.contains(k);
            self.removed_at(k).is_some() || self.peers.iter().any(theirs)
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

    /// The file: JSON, readable by people. It is read back before it is
    /// given out; [`BookError::HostPart`] when that is not this store, and
    /// then the file there is stays.
    pub fn to_json(&self) -> Result<String, BookError> {
        let peers = self.peers.iter().map(PeerEntry::of);
        let file = File {
            anyway_trust: VERSION,
            settings: &self.settings,
            peers: peers.collect::<Option<_>>().ok_or(BookError::HostPart)?,
            removed: self.removed.clone(),
        };
        let mut s = serde_json::to_string_pretty(&file).map_err(|_| BookError::HostPart)?;
        s.push('\n');
        match PeerBook::from_json(s.as_bytes()) {
            Ok(back) if back == *self => Ok(s),
            _ => Err(BookError::HostPart),
        }
    }

    /// Reads the file, strictly: an unknown field, a key twice or a list too
    /// long is [`BookError::Damaged`], never skipped. One exception, so that
    /// going back to an older version costs one peer and not all: what a
    /// peer is approved for, when this version does not know it in every
    /// detail (a new use, new terms, a new condition), is
    /// [`Use::Unknown`], which gives that peer nothing.
    pub fn from_json(bytes: &[u8]) -> Result<PeerBook<T, S>, BookError> {
        if bytes.len() > MAX_BOOK_BYTES {
            return Err(BookError::Damaged);
        }
        let head: Head = serde_json::from_slice(bytes).map_err(|_| BookError::Damaged)?;
        match head.anyway_trust {
            VERSION => {}
            v if v > VERSION => return Err(BookError::Version),
            _ => return Err(BookError::Damaged),
        }
        let file: File<Box<RawValue>> =
            serde_json::from_slice(bytes).map_err(|_| BookError::Damaged)?;
        let book = PeerBook {
            settings: read_settings(file.settings.get()).ok_or(BookError::Damaged)?,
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
            .all(|p| crate::name_ok(&p.name) && p.added_by.sound());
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
