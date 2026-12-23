// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Looking up one host's addresses by multicast DNS (RFC 6762): the A and
//! AAAA records of a name such as `amp-1.local`, for a program that was
//! given the name and never browsed for the device. A state machine with
//! no I/O, as the [`browser`](crate::browser) is; `Mdns::lookup` (feature
//! `std`) runs it.
//!
//! **What it can and cannot say.** Multicast DNS has no authentication:
//! anyone on the link can answer to any name, and nothing here can tell who
//! did. What it does is tell all it heard: every address, and that there
//! was more than one ([`HostAddresses::conflict`]). A caller checks each
//! address as one typed in, and before it changes anything on a device,
//! that this is the device it means.
//!
//! Two ways to ask ([`LookupFor`]):
//!
//! * [`LookupFor::Reading`] is done [`SETTLE`] ms after the first answer:
//!   for showing something, or a request that changes nothing. A second
//!   host of the name may not have answered yet, since a host does not
//!   repeat its answer within a second (§6);
//! * [`LookupFor::Changing`] listens [`LISTEN`] ms, past that second, and
//!   asks twice: for a caller that is about to change something. It takes
//!   that long always.
//!
//! How it asks:
//!
//! * One packet asks for both types on every interface in use: 20-120 ms
//!   after the lookup began (§5.2), then a second later and at doubling
//!   intervals, until it is done or the caller's deadline. The same name is
//!   not asked for twice within a second, whoever asks.
//! * An answer counts only once the name was asked for; what was said
//!   before is not taken. What is heard after is kept together for
//!   [`KEPT`] ms from the first answer (or the shortest TTL in it): nothing
//!   replaces an address in that time or makes it last longer, and another
//!   is added to it. Then all of it goes, and the name is asked for anew.
//!   So a device that moved or is gone is known by its old address for 10 s
//!   at most.
//! * The questions ask for multicast answers. The socket shares port 5353
//!   with the system's responder, to which the system may give a unicast
//!   answer instead; RFC 6762 §5.4 and §15.1 have a querier in that place
//!   not set the unicast-response bit.
//! * Everything is bounded by [`LookupLimits`].
//!
//! Not done: queries over IPv6 (AAAA records are asked for over IPv4); a
//! CNAME record is not followed: a name that has only one is not answered
//! to ([`LookupError::NoAnswer`]).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, SocketAddr, SocketAddrV4};

use crate::message::{Message, Question, Record, RecordData, CLASS_IN, TYPE_A, TYPE_AAAA};
use crate::name::Name;
use crate::sd::{IfIndex, Transmit, MDNS_GROUP_V4, MDNS_PORT};

/// How long after the first answer a lookup for reading is done, in ms:
/// hosts answer within 120 ms (RFC 6762 §6), if they do not just have.
pub const SETTLE: u64 = 150;
/// How long a lookup before a change listens, in ms: longer than the second
/// for which a host may not repeat its answer (RFC 6762 §6).
pub const LISTEN: u64 = 1_100;
/// How long what was heard of a name is kept, in ms, from the first answer.
pub const KEPT: u64 = 10_000;
/// The longest a lookup may wait, in ms; a longer wait is cut to it.
pub const LONGEST: u64 = 60_000;
/// At least a second between two questions (RFC 6762 §5.2).
const SECOND: u64 = 1_000;
/// How much longer than its time what was heard is kept for who waits: a
/// second until the question may go, its delay, and [`LISTEN`].
const WAITED_FOR: u64 = 2 * SECOND + LISTEN;
/// Questions without an answer after which a name lets another have its
/// place, if one waits for it.
const TRIES: u32 = 3;

/// What a lookup is for: see the [module documentation](self).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupFor {
    /// To read or show something: quick.
    Reading,
    /// To change something: listens for whoever else has the name.
    ///
    /// The caller must check who answers at the address all the same,
    /// before it changes anything: that it is the device it means, by
    /// something only that device says. A second device is not noticed that
    /// tells nothing but global IPv6 addresses, is on another network, or is
    /// silent; and nobody who forges answers can be told from a device.
    Changing,
}

/// The bounds of [`Lookups`]. Non-exhaustive: start from `default()`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LookupLimits {
    /// Names asked for at once. Default 8. Others wait for a place; a name
    /// that was asked for three times without an answer gives up its place
    /// to one that waits, and waits in turn.
    pub max_names: usize,
    /// Lookups at once, over all names. Default 64. Past it a lookup is
    /// refused ([`LookupError::Busy`]).
    pub max_waiting: usize,
    /// Addresses held for one name. Default 32. Past it, more are left out
    /// ([`HostAddresses::more`]).
    pub max_answers: usize,
}

impl Default for LookupLimits {
    fn default() -> Self {
        LookupLimits {
            max_names: 8,
            max_waiting: 64,
            max_answers: 32,
        }
    }
}

/// An address of a host, and the interface it was told on: the zone of a
/// link-local IPv6 address, and the way to a link-local IPv4 one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub struct HostAddress {
    /// The address. Never unspecified, multicast or broadcast, nor an IPv4
    /// one written as IPv6; loopback only where it was told on loopback.
    /// Otherwise as it was told.
    pub address: IpAddr,
    /// The interface.
    pub interface: IfIndex,
}

/// What a lookup found: all that was told.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct HostAddresses {
    /// The addresses, IPv4 before IPv6, each once an interface; never
    /// empty.
    ///
    /// The same name on two interfaces may be one device with a port on
    /// each, or two devices on two networks: that cannot be told apart
    /// here, and is not a `conflict`.
    pub addresses: Vec<HostAddress>,
    /// There were two IPv4 addresses or two link-local IPv6 addresses on
    /// one interface, or more than are given: two devices with one name
    /// (RFC 6762 §9), one that moved a moment ago, one with two IPv4
    /// addresses, or somebody who forges answers. These look the same.
    /// Choosing one would be a guess: change nothing on the strength of it.
    ///
    /// Several global IPv6 addresses are common for one device and are no
    /// conflict; a second device shows by its own link-local address. **Two
    /// devices that tell nothing but global IPv6 addresses are not
    /// noticed.** Nor is a second one that a browse heard from in the last
    /// 10 s, for [`LookupFor::Reading`]: its record has taken the first
    /// one's place in the browse.
    pub conflict: bool,
    /// There were more than [`LookupLimits::max_answers`]; then `conflict`
    /// too.
    pub more: bool,
    /// The deadline came before a lookup for [`LookupFor::Changing`] had
    /// listened long enough: there may be others.
    pub cut_short: bool,
}

impl HostAddresses {
    /// These, without repeats, and whether they are in conflict. `None` if
    /// there are none.
    pub(crate) fn of(told: impl IntoIterator<Item = HostAddress>) -> Option<Self> {
        let mut addresses: Vec<HostAddress> = told.into_iter().collect();
        addresses.sort_unstable();
        addresses.dedup();
        // A host has one address of each of these on a network, as a rule.
        // Of global IPv6 addresses it often has several.
        let one_each = |a: &&HostAddress| match a.address {
            IpAddr::V4(_) => true,
            IpAddr::V6(a) => a.is_unicast_link_local(),
        };
        let mut kinds: BTreeMap<(IfIndex, bool), usize> = BTreeMap::new();
        for a in addresses.iter().filter(one_each) {
            *kinds.entry((a.interface, a.address.is_ipv4())).or_default() += 1;
        }
        (!addresses.is_empty()).then_some(HostAddresses {
            conflict: kinds.values().any(|n| *n > 1),
            addresses,
            more: false,
            cut_short: false,
        })
    }

    /// Those too that a browse holds of the host.
    #[cfg(feature = "std")]
    pub(crate) fn with(self, held: impl IntoIterator<Item = HostAddress>) -> Self {
        let all = self.addresses.iter().copied().chain(held);
        let conflict = self.conflict;
        match HostAddresses::of(all) {
            Some(both) => HostAddresses {
                conflict: conflict || both.conflict,
                addresses: both.addresses,
                ..self
            },
            None => self,
        }
    }
}

/// Why a lookup gave no address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LookupError {
    /// The name is no host name in `local`: multicast DNS is not asked for
    /// any other (RFC 6762 §3).
    NotLocal,
    /// Nothing answered with an address by the deadline.
    NoAnswer,
    /// A host answered that it has neither an A nor an AAAA record.
    NoAddress,
    /// Too many lookups at once: see [`LookupLimits`]. The name was not
    /// asked for: nothing is known of it.
    Busy,
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LookupError::NotLocal => "not a host name ending in .local",
            LookupError::NoAnswer => "nothing on the network answers to the name",
            LookupError::NoAddress => "the host answers that it has no address",
            LookupError::Busy => "too many names are being looked up at once",
        })
    }
}

impl core::error::Error for LookupError {}

/// Which lookup an outcome is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LookupId(u64);

/// One lookup that waits.
#[derive(Debug, Clone, Copy)]
struct Waiter {
    id: LookupId,
    purpose: LookupFor,
    deadline: u64,
    /// When the name was first asked for after it began to wait.
    asked: Option<u64>,
}

/// What was heard of a name since it was asked for.
#[derive(Debug, Clone, Default)]
struct Heard {
    /// When the first answer came, and when all of it goes.
    first: Option<(u64, u64)>,
    answers: Vec<HostAddress>,
    more: bool,
    /// Somebody said that the name has no address.
    without: bool,
}

/// A name that is asked for, or was a moment ago.
#[derive(Debug)]
struct Asked {
    name: Name,
    waiting: Vec<Waiter>,
    /// It has one of the places.
    placed: bool,
    /// The order it began to wait for a place in.
    queued: u64,
    /// The next question, while somebody waits.
    next_at: u64,
    interval: u64,
    /// When it was last asked.
    last: Option<u64>,
    /// Questions since the last answer, or since it was given its place.
    unanswered: u32,
    /// `None` until it is asked for: then nothing said is taken.
    heard: Option<Heard>,
}

/// Lookups of single host names. See the [module documentation](self).
#[derive(Debug)]
pub struct Lookups {
    limits: LookupLimits,
    /// Those in use, and whether each is loopback.
    interfaces: BTreeMap<IfIndex, bool>,
    names: Vec<Asked>,
    /// The last number given: to a lookup, or to a name that waits for a
    /// place.
    number: u64,
    transmits: VecDeque<Transmit>,
    done: VecDeque<(LookupId, Result<HostAddresses, LookupError>)>,
    random: u64,
    now: u64,
}

impl Lookups {
    /// No lookups yet, on no interface. `seed` is for the random delays.
    pub fn new(limits: LookupLimits, seed: u64) -> Self {
        Lookups {
            limits,
            interfaces: BTreeMap::new(),
            names: Vec::new(),
            number: 0,
            transmits: VecDeque::new(),
            done: VecDeque::new(),
            random: seed | 1,
            now: 0,
        }
    }

    /// Asks on `interface` from now on; `loopback` says whether it is the
    /// loopback interface, where loopback addresses are taken.
    pub fn interface_up(&mut self, interface: IfIndex, loopback: bool) {
        self.interfaces.insert(interface, loopback);
    }

    /// Asks on `interface` no more, and forgets what was told there.
    pub fn interface_down(&mut self, interface: IfIndex) {
        self.interfaces.remove(&interface);
        for heard in self.names.iter_mut().filter_map(|n| n.heard.as_mut()) {
            heard.answers.retain(|a| a.interface != interface);
            if heard.answers.is_empty() {
                *heard = Heard::default();
            }
        }
    }

    /// Looks `name` up until `deadline`, at most [`LONGEST`] from now. The
    /// outcome comes from [`Lookups::poll_done`], by the deadline.
    pub fn start(
        &mut self,
        name: &Name,
        purpose: LookupFor,
        deadline: u64,
        now: u64,
    ) -> Result<LookupId, LookupError> {
        let now = self.clock(now);
        let local = name.labels().last();
        if name.label_count() < 2 || !local.is_some_and(|l| l.eq_ignore_ascii_case(b"local")) {
            return Err(LookupError::NotLocal);
        }
        self.forget(now);
        if self.waiting() >= self.limits.max_waiting {
            return Err(LookupError::Busy);
        }
        self.number += 1;
        let id = LookupId(self.number);
        let first_at = now.saturating_add(self.first_delay());
        let at = self.names.iter().position(|n| n.name == *name);
        let at = at.unwrap_or_else(|| {
            self.names.push(Asked::new(name.clone()));
            self.names.len() - 1
        });
        let asked = &mut self.names[at];
        if asked.waiting.is_empty() {
            asked.queued = id.0;
        }
        // One that joins has the name asked for anew, as soon as may be.
        let paced = asked.last.map_or(0, |last| last.saturating_add(SECOND));
        let soon = first_at.max(paced);
        asked.next_at = match asked.waiting.is_empty() {
            true => soon,
            false => asked.next_at.min(soon),
        };
        asked.interval = SECOND;
        asked.waiting.push(Waiter {
            id,
            purpose,
            deadline: deadline.min(now.saturating_add(LONGEST)),
            asked: None,
        });
        self.place(now);
        Ok(id)
    }

    /// Whoever waited for `id` has gone: it has no outcome, and a name
    /// nobody else waits for is asked for no more.
    pub fn cancel(&mut self, id: LookupId) {
        self.done.retain(|(of, _)| *of != id);
        for asked in &mut self.names {
            asked.waiting.retain(|w| w.id != id);
        }
        self.place(self.now);
    }

    /// Takes a packet that was sent to the group on `interface`; the caller
    /// checks that, as for [`Browser::handle`](crate::browser::Browser::handle).
    pub fn handle(&mut self, interface: IfIndex, from: SocketAddr, bytes: &[u8], now: u64) {
        let now = self.clock(now);
        let Some(&loopback) = self.interfaces.get(&interface) else {
            return;
        };
        if from.port() != MDNS_PORT || self.names.iter().all(|n| n.heard.is_none()) {
            return;
        }
        let Ok(message) = Message::parse(bytes) else {
            return;
        };
        if !message.response || message.opcode != 0 || message.rcode != 0 {
            return;
        }
        self.forget(now);
        let max = self.limits.max_answers;
        let records = message.answers.iter().chain(&message.additionals);
        for record in records.filter(|r| r.class == CLASS_IN) {
            if let Some(asked) = self.names.iter_mut().find(|n| n.name == record.name) {
                asked.take(interface, loopback, record, max, now);
            }
        }
    }

    /// The next packet to send, after running the timers up to `now`. Call
    /// until it gives `None`.
    pub fn poll_transmit(&mut self, now: u64) -> Option<Transmit> {
        let now = self.clock(now);
        self.run(now);
        self.transmits.pop_front()
    }

    /// The next lookup that is done, after [`Lookups::poll_transmit`].
    pub fn poll_done(&mut self) -> Option<(LookupId, Result<HostAddresses, LookupError>)> {
        self.done.pop_front()
    }

    /// When to call [`Lookups::poll_transmit`] next if no packet comes
    /// first; `None` while nobody waits.
    pub fn next_deadline(&self) -> Option<u64> {
        if !self.transmits.is_empty() || !self.done.is_empty() {
            return Some(self.now);
        }
        let ends = |n: &Asked, w: &Waiter| n.done_at(w).unwrap_or(u64::MAX).min(w.deadline);
        let names = self.names.iter().filter(|n| !n.waiting.is_empty());
        let queue = names.clone().any(|n| !n.placed);
        names
            .flat_map(|n| {
                let ask = n.asks().then_some(n.next_at);
                let lets_go = n.tired_at().filter(|_| queue);
                let ends = n.waiting.iter().map(move |w| ends(n, w));
                ends.chain(ask).chain(lets_go)
            })
            .min()
    }

    fn clock(&mut self, now: u64) -> u64 {
        self.now = self.now.max(now);
        self.now
    }

    fn waiting(&self) -> usize {
        self.names.iter().map(|n| n.waiting.len()).sum()
    }

    fn first_delay(&mut self) -> u64 {
        // xorshift64*: so that programs started together ask apart.
        self.random ^= self.random >> 12;
        self.random ^= self.random << 25;
        self.random ^= self.random >> 27;
        20 + self.random.wrapping_mul(0x2545_f491_4f6c_dd1d) % 101
    }

    /// Gives the places: to the names that wait for one, in the order they
    /// began to, those that nobody waits for any more, or that were asked
    /// for in vain [`TRIES`] times and would be again, letting go of theirs.
    fn place(&mut self, now: u64) {
        for asked in &mut self.names {
            asked.placed &= !asked.waiting.is_empty();
        }
        loop {
            let waits = |n: &&mut Asked| !n.placed && !n.waiting.is_empty();
            let placed = self.names.iter().filter(|n| n.placed).count();
            let next = self.names.iter_mut().filter(waits).min_by_key(|n| n.queued);
            let Some(queued) = next.map(|n| n.queued) else {
                return;
            };
            if placed >= self.limits.max_names.max(1) {
                let tired = |n: &&mut Asked| n.tired_at().is_some_and(|at| at <= now);
                let tired = self.names.iter_mut().filter(tired);
                let Some(tired) = tired.min_by_key(|n| n.queued) else {
                    return;
                };
                self.number += 1;
                (tired.placed, tired.queued) = (false, self.number);
            }
            if let Some(next) = self.names.iter_mut().find(|n| n.queued == queued) {
                (next.placed, next.unanswered) = (true, 0);
            }
        }
    }

    /// Drops what was heard once its time is up, and names that nobody
    /// waits for and nothing is known of.
    fn forget(&mut self, now: u64) {
        for asked in &mut self.names {
            let Some(heard) = &asked.heard else {
                continue;
            };
            let over = match heard.first {
                // While somebody waits, long enough for them to be done,
                // whatever life an answer claims.
                Some((_, until)) if !asked.waiting.is_empty() => until.saturating_add(WAITED_FOR),
                Some((_, until)) => until,
                None if asked.waiting.is_empty() => now,
                None => u64::MAX,
            };
            if over <= now {
                asked.heard = None;
            }
        }
        let recent = |n: &Asked| n.last.is_some_and(|l| now < l.saturating_add(SECOND));
        self.names.retain(|n| {
            let heard = n.heard.as_ref().is_some_and(|h| h.first.is_some());
            !n.waiting.is_empty() || recent(n) || heard
        });
        // Of those nobody waits for, the last few.
        let held = self.names.iter().filter(|n| n.waiting.is_empty()).count();
        let mut over = held.saturating_sub(self.limits.max_waiting);
        self.names.retain(|n| {
            let goes = over > 0 && n.waiting.is_empty();
            over -= usize::from(goes);
            !goes
        });
    }

    fn run(&mut self, now: u64) {
        self.forget(now);
        let asked_on = !self.interfaces.is_empty();
        for asked in &mut self.names {
            let ends = |w: &Waiter| {
                let done = asked.done_at(w).is_some_and(|at| at <= now);
                (done || w.deadline <= now).then_some(!done)
            };
            let ended: Vec<(Waiter, bool)> = asked
                .waiting
                .iter()
                .filter_map(|w| Some((*w, ends(w)?)))
                .collect();
            for (waiter, early) in ended {
                let cut_short = early && waiter.purpose == LookupFor::Changing;
                let outcome = match asked.outcome(cut_short) {
                    // It waited for a place all the while.
                    Err(_) if waiter.asked.is_none() && asked_on => Err(LookupError::Busy),
                    outcome => outcome,
                };
                self.done.push_back((waiter.id, outcome));
                asked.waiting.retain(|w| w.id != waiter.id);
            }
        }
        self.place(now);
        for asked in self.names.iter_mut().filter(|n| n.asks()) {
            if asked.next_at > now {
                continue;
            }
            let questions = [TYPE_A, TYPE_AAAA].map(|t| Question::new(asked.name.clone(), t));
            if let Ok(bytes) = Message::query(Vec::from(questions)).write() {
                for interface in self.interfaces.keys() {
                    let to = SocketAddr::V4(SocketAddrV4::new(MDNS_GROUP_V4, MDNS_PORT));
                    self.transmits
                        .push_back(Transmit::new(*interface, to, bytes.clone()));
                }
            }
            asked.last = Some(now);
            asked.unanswered = asked.unanswered.saturating_add(1);
            asked.heard.get_or_insert_default();
            for waiter in &mut asked.waiting {
                waiter.asked.get_or_insert(now);
            }
            asked.next_at = now.saturating_add(asked.interval);
            asked.interval = asked.interval.saturating_mul(2);
        }
    }
}

impl Asked {
    fn new(name: Name) -> Self {
        Asked {
            name,
            waiting: Vec::new(),
            placed: false,
            queued: 0,
            next_at: 0,
            interval: SECOND,
            last: None,
            unanswered: 0,
            heard: None,
        }
    }

    /// Whether there is anybody a question is still sent for: for reading,
    /// one answer is enough.
    fn asks(&self) -> bool {
        let answered = self.heard.as_ref().is_some_and(|h| h.first.is_some());
        let wants = |w: &Waiter| w.purpose == LookupFor::Changing || !answered;
        self.placed && self.waiting.iter().any(wants)
    }

    /// When it lets go of its place, if another waits for one: a second
    /// after the last of [`TRIES`] questions in vain.
    fn tired_at(&self) -> Option<u64> {
        let tried = self.placed && self.unanswered >= TRIES;
        self.last
            .filter(|_| tried)
            .map(|l| l.saturating_add(SECOND))
    }

    /// When `waiter` has heard enough, if anything was heard.
    fn done_at(&self, waiter: &Waiter) -> Option<u64> {
        let (first, _) = self.heard.as_ref()?.first?;
        match waiter.purpose {
            LookupFor::Reading => Some(first.saturating_add(SETTLE)),
            // From its own question on, whatever was heard before.
            LookupFor::Changing => Some(waiter.asked?.max(first).saturating_add(LISTEN)),
        }
    }

    fn take(&mut self, interface: IfIndex, loopback: bool, record: &Record, max: usize, now: u64) {
        // Said without being asked: not taken.
        let Some(heard) = &mut self.heard else {
            return;
        };
        let address = match &record.data {
            RecordData::A(address) => IpAddr::V4(*address),
            RecordData::Aaaa(address) => IpAddr::V6(*address),
            RecordData::Nsec { types, .. } => {
                if !types.contains(&TYPE_A) && !types.contains(&TYPE_AAAA) {
                    heard.without = true;
                    heard.came(now, KEPT);
                    self.unanswered = 0;
                }
                return;
            }
            _ => return,
        };
        if record.ttl == 0 {
            // A goodbye (§10.1), which anyone can send. It takes nothing
            // from who waits; if nobody does, the name is asked for anew.
            if self.waiting.is_empty() {
                self.heard = None;
            }
            return;
        }
        let useless = match address {
            IpAddr::V4(a) => a.octets()[0] == 0 || a.is_multicast() || a.is_broadcast(),
            IpAddr::V6(a) => a.is_unspecified() || a.is_multicast() || a.to_ipv4_mapped().is_some(),
        };
        if useless || (address.is_loopback() && !loopback) {
            return;
        }
        let answer = HostAddress { address, interface };
        if !heard.answers.contains(&answer) {
            if heard.answers.len() < max {
                heard.answers.push(answer);
            } else {
                heard.more = true;
            }
        }
        heard.came(now, u64::from(record.ttl).saturating_mul(1_000).min(KEPT));
        self.unanswered = 0;
    }

    fn outcome(&self, cut_short: bool) -> Result<HostAddresses, LookupError> {
        let Some(heard) = &self.heard else {
            return Err(LookupError::NoAnswer);
        };
        let told = HostAddresses::of(heard.answers.iter().copied());
        let told = told.map(|told| HostAddresses {
            conflict: told.conflict || heard.more,
            more: heard.more,
            cut_short,
            ..told
        });
        told.ok_or(match heard.without {
            true => LookupError::NoAddress,
            false => LookupError::NoAnswer,
        })
    }
}

impl Heard {
    /// An answer came at `now` that lives `life` ms: the first says how long
    /// all is kept, and a later one can only shorten it.
    fn came(&mut self, now: u64, life: u64) {
        let ends = now.saturating_add(life);
        let (first, until) = self.first.unwrap_or((now, ends));
        self.first = Some((first, until.min(ends)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use core::net::{Ipv4Addr, Ipv6Addr};

    const IF1: IfIndex = IfIndex(1);
    const IF2: IfIndex = IfIndex(2);

    fn name(text: &str) -> Name {
        Name::new(text).unwrap()
    }

    /// The host `label` in `local`.
    fn local(label: &str) -> Name {
        name(&alloc::format!("{label}.local"))
    }

    fn host(n: u8) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, n], MDNS_PORT))
    }

    fn v4(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
    }

    /// The first 16 bits of a link-local IPv6 address (RFC 4291 §2.5.6).
    const LINK_LOCAL: u16 = 0xfe80;

    fn v6(n: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n))
    }

    fn lookups() -> Lookups {
        let mut l = Lookups::new(LookupLimits::default(), 7);
        l.interface_up(IF1, false);
        l
    }

    fn record(of: &str, ttl: u32, address: IpAddr) -> Record {
        let data = match address {
            IpAddr::V4(a) => RecordData::A(a),
            IpAddr::V6(a) => RecordData::Aaaa(a),
        };
        let mut record = Record::new(local(of), ttl, data);
        record.cache_flush = true;
        record
    }

    fn response(records: Vec<Record>) -> Vec<u8> {
        let mut message = Message::response();
        message.answers = records;
        message.write().unwrap()
    }

    /// Runs the timers to `until`: when a question went out on each
    /// interface, and what was done.
    #[allow(clippy::type_complexity)]
    fn run(
        l: &mut Lookups,
        from: u64,
        until: u64,
    ) -> (
        Vec<(u64, IfIndex)>,
        Vec<(u64, LookupId, Result<HostAddresses, LookupError>)>,
    ) {
        let (mut now, mut sent, mut done) = (from, Vec::new(), Vec::new());
        while now < until {
            while let Some(t) = l.poll_transmit(now) {
                sent.push((now, t.interface));
            }
            while let Some((id, outcome)) = l.poll_done() {
                done.push((now, id, outcome));
            }
            now = l.next_deadline().map_or(until, |at| at.max(now + 1));
        }
        (sent, done)
    }

    use LookupFor::{Changing, Reading};

    /// Host `n` answers for `amp` with `addresses`.
    fn answer(l: &mut Lookups, interface: IfIndex, n: u8, addresses: &[IpAddr], now: u64) {
        let records = addresses.iter().map(|a| record("amp", 120, *a)).collect();
        l.handle(interface, host(n), &response(records), now);
    }

    fn told(outcome: &Result<HostAddresses, LookupError>) -> (Vec<IpAddr>, bool) {
        let told = outcome.as_ref().unwrap();
        let addresses = told.addresses.iter().map(|a| a.address).collect();
        (addresses, told.conflict)
    }

    #[test]
    fn a_name_is_asked_for_and_its_addresses_given() {
        let mut l = lookups();
        l.interface_up(IF2, false);
        let id = l.start(&local("Amp"), Reading, 5_000, 0).unwrap();
        let packet = loop {
            let now = l.next_deadline().unwrap();
            assert!((20..=120).contains(&now), "{now}");
            if let Some(packet) = l.poll_transmit(now) {
                break packet;
            }
        };
        assert_eq!(packet.to, SocketAddr::from((MDNS_GROUP_V4, MDNS_PORT)));
        let asked = Message::parse(&packet.bytes).unwrap();
        let types: Vec<u16> = asked.questions.iter().map(|q| q.record_type).collect();
        assert_eq!(types, [TYPE_A, TYPE_AAAA]);
        assert!(asked.questions.iter().all(|q| !q.unicast_response));
        assert_eq!(l.poll_transmit(l.now).unwrap().interface, IF2);
        // Another name, another port and an interface not in use say
        // nothing.
        let own = response(vec![record("amp", 120, v4(9))]);
        l.handle(
            IF1,
            host(8),
            &response(vec![record("amp-2", 120, v4(8))]),
            200,
        );
        l.handle(IF1, SocketAddr::from(([192, 0, 2, 9], 5354)), &own, 200);
        l.handle(IfIndex(3), host(9), &own, 200);
        assert!(run(&mut l, 200, 400).1.is_empty());
        answer(&mut l, IF1, 9, &[v6(9), v4(9)], 400);
        let (sent, done) = run(&mut l, 400, 3_000);
        assert!(sent.is_empty(), "for reading, one answer is enough");
        let (when, of, outcome) = &done[0];
        assert_eq!((*when, *of, done.len()), (400 + SETTLE, id, 1));
        assert_eq!(told(outcome), (vec![v4(9), v6(9)], false));
        let outcome = outcome.as_ref().unwrap();
        assert!(outcome.addresses.iter().all(|a| a.interface == IF1));
        assert!(!outcome.more && !outcome.cut_short);
        assert_eq!(l.next_deadline(), None);
    }

    #[test]
    fn a_name_nobody_answers_to_is_asked_for_ever_less_until_the_deadline() {
        let mut l = lookups();
        let id = l.start(&local("gone"), Reading, 9_000, 0).unwrap();
        let (sent, done) = run(&mut l, 0, 20_000);
        let gaps: Vec<u64> = sent.windows(2).map(|w| w[1].0 - w[0].0).collect();
        assert_eq!(gaps, [1_000, 2_000, 4_000]);
        assert_eq!(done, [(9_000, id, Err(LookupError::NoAnswer))]);
        // With no interface too, it ends; and a wait is never for ever.
        let mut l = Lookups::new(LookupLimits::default(), 7);
        let id = l.start(&local("gone"), Changing, u64::MAX, 0).unwrap();
        let (sent, done) = run(&mut l, 0, 100_000);
        assert!(sent.is_empty());
        assert_eq!(done, [(LONGEST, id, Err(LookupError::NoAnswer))]);
    }

    /// What is said before the question is not taken: the name is asked for
    /// all the same, and only what comes then is the answer.
    #[test]
    fn what_was_said_unasked_is_never_the_result() {
        for purpose in [Reading, Changing] {
            let mut l = lookups();
            answer(&mut l, IF1, 66, &[v4(66)], 0);
            l.start(&local("amp"), purpose, 5_000, 1).unwrap();
            answer(&mut l, IF1, 66, &[v4(66)], 2);
            let (sent, done) = run(&mut l, 2, 200);
            assert_eq!((sent.len(), done.len()), (1, 0));
            answer(&mut l, IF1, 1, &[v4(1)], 200);
            assert_eq!(told(&run(&mut l, 200, 4_000).1[0].2), (vec![v4(1)], false));
        }
        // Nor after a lookup that got none.
        let mut l = lookups();
        l.start(&local("amp"), Reading, 500, 0).unwrap();
        assert_eq!(run(&mut l, 0, 600).1.len(), 1);
        answer(&mut l, IF1, 66, &[v4(66)], 610);
        l.start(&local("amp"), Reading, 2_000, 620).unwrap();
        let (sent, done) = run(&mut l, 620, 3_000);
        assert_eq!(
            (sent.len(), done[0].2.clone()),
            (1, Err(LookupError::NoAnswer))
        );
    }

    /// Two addresses of one kind on one network are told, whoever says them
    /// and however; one of each kind, and one on each network, are not a
    /// conflict.
    #[test]
    fn more_than_one_address_is_told_and_not_chosen_between() {
        type Said<'a> = &'a [(IfIndex, u8, &'a [IpAddr])];
        let conflict = |said: Said| {
            let mut l = lookups();
            l.interface_up(IF2, false);
            l.start(&local("amp"), Reading, 5_000, 0).unwrap();
            run(&mut l, 0, 200);
            for (n, (interface, from, addresses)) in said.iter().enumerate() {
                answer(&mut l, *interface, *from, addresses, 200 + n as u64);
            }
            told(&run(&mut l, 210, 1_000).1[0].2)
        };
        let both = vec![v4(1), v4(2)];
        assert_eq!(
            conflict(&[(IF1, 1, &[v4(1)]), (IF1, 2, &[v4(2)])]),
            (both.clone(), true)
        );
        assert_eq!(conflict(&[(IF1, 1, &[v4(1), v4(2)])]), (both.clone(), true));
        assert_eq!(
            conflict(&[(IF1, 1, &[v4(1)]), (IF1, 1, &[v4(2)])]),
            (both, true)
        );
        // An ordinary device has a link-local IPv6 address and some others.
        let own = |n: u16| IpAddr::V6(Ipv6Addr::new(LINK_LOCAL, 0, 0, 0, 0, 0, 0, n));
        let dual = [v4(1), own(1), v6(1), v6(2)];
        assert!(!conflict(&[(IF1, 1, &dual)]).1, "one device");
        assert!(conflict(&[(IF1, 1, &dual), (IF1, 2, &[own(2), v6(3)])]).1);
        assert!(!conflict(&[(IF1, 1, &[own(1)]), (IF2, 1, &[own(2)])]).1);
        assert!(
            !conflict(&[(IF1, 1, &[v4(1)]), (IF1, 2, &[v4(1)])]).1,
            "the same"
        );
        assert!(
            !conflict(&[(IF1, 1, &[v4(1), v6(1)])]).1,
            "one of each kind"
        );
        assert!(
            !conflict(&[(IF1, 1, &[v4(1)]), (IF2, 1, &[v4(2)])]).1,
            "two networks"
        );
    }

    /// Before a change it listens for more than a second and asks twice, so
    /// that a host is heard that was not allowed to repeat its answer.
    #[test]
    fn before_a_change_it_listens_past_the_second_a_host_is_silent_for() {
        let mut l = lookups();
        l.start(&local("amp"), Changing, 5_000, 0).unwrap();
        let (sent, _) = run(&mut l, 0, 130);
        let asked = sent[0].0;
        answer(&mut l, IF1, 66, &[v4(66)], 131);
        let (sent, done) = run(&mut l, 131, asked + 1_010);
        assert_eq!((sent.len(), done.len()), (1, 0), "asked again");
        // The device had just told somebody else.
        answer(&mut l, IF1, 1, &[v4(1)], asked + 1_010);
        let (_, done) = run(&mut l, asked + 1_010, 4_000);
        assert_eq!(
            (done[0].0, told(&done[0].2)),
            (131 + LISTEN, (vec![v4(1), v4(66)], true))
        );
        // One for reading would have had the first alone; that it was quick
        // is said in its documentation. What is kept does not shorten it.
        l.start(&local("amp"), Changing, 9_000, 4_000).unwrap();
        let (sent, done) = run(&mut l, 4_000, 9_000);
        assert!(
            sent.len() >= 2 && done[0].0 >= sent[0].0 + LISTEN,
            "{sent:?}"
        );
        // Too short a deadline: what was heard, and that it was not enough.
        let mut l = lookups();
        l.start(&local("amp"), Changing, 500, 0).unwrap();
        run(&mut l, 0, 200);
        answer(&mut l, IF1, 1, &[v4(1)], 200);
        let done = run(&mut l, 200, 1_000).1;
        assert!(done[0].2.as_ref().unwrap().cut_short);
    }

    /// What was heard is kept for 10 s from the first answer: another
    /// address is told beside it, none replaces it, and no repeat makes it
    /// last longer. Then the name is asked for anew.
    #[test]
    fn what_was_heard_is_kept_for_ten_seconds_and_nothing_replaces_it() {
        let mut l = lookups();
        l.start(&local("amp"), Reading, 5_000, 0).unwrap();
        run(&mut l, 0, 200);
        answer(&mut l, IF1, 1, &[v4(1)], 200);
        assert_eq!(run(&mut l, 200, 1_000).1.len(), 1);
        let read = |l: &mut Lookups, now: u64| {
            l.start(&local("amp"), Reading, now + 900, now).unwrap();
            let (sent, done) = run(l, now, now + 1_000);
            (sent.len(), done[0].2.clone())
        };
        let (sent, outcome) = read(&mut l, 2_000);
        assert_eq!((sent, told(&outcome)), (0, (vec![v4(1)], false)), "at once");
        for now in (4_000..10_000).step_by(500) {
            answer(&mut l, IF1, 66, &[v4(66)], now);
        }
        let (sent, outcome) = read(&mut l, 9_000);
        assert_eq!((sent, told(&outcome)), (0, (vec![v4(1), v4(66)], true)));
        answer(&mut l, IF1, 66, &[v4(66)], 10_190);
        let (sent, outcome) = read(&mut l, 10_210);
        assert_eq!((sent, outcome), (1, Err(LookupError::NoAnswer)), "all gone");
        // A shorter life is not kept beyond it.
        l.start(&local("amp"), Reading, 20_000, 15_000).unwrap();
        run(&mut l, 15_000, 15_200);
        l.handle(
            IF1,
            host(1),
            &response(vec![record("amp", 2, v4(1))]),
            15_200,
        );
        run(&mut l, 15_200, 16_000);
        assert_eq!(read(&mut l, 16_500).0, 0);
        assert_eq!(read(&mut l, 17_600).0, 1);
    }

    /// Anyone can say goodbye for a host, and claim any life for an answer:
    /// nothing is taken from a lookup that runs. When none does, the name is
    /// asked for anew.
    #[test]
    fn a_goodbye_takes_nothing_from_a_lookup_that_runs() {
        let mut l = lookups();
        l.start(&local("amp"), Changing, 5_000, 0).unwrap();
        run(&mut l, 0, 200);
        answer(&mut l, IF1, 1, &[v4(1)], 200);
        l.handle(IF1, host(66), &response(vec![record("amp", 0, v4(1))]), 210);
        l.handle(
            IF1,
            host(66),
            &response(vec![record("amp", 1, v4(66))]),
            220,
        );
        let done = run(&mut l, 220, 3_000).1;
        assert_eq!(told(&done[0].2), (vec![v4(1), v4(66)], true));
        l.start(&local("amp"), Reading, 6_000, 4_000).unwrap();
        run(&mut l, 4_000, 4_200);
        answer(&mut l, IF1, 1, &[v4(1)], 4_200);
        run(&mut l, 4_200, 5_000);
        l.handle(
            IF1,
            host(1),
            &response(vec![record("amp", 0, v4(1))]),
            5_100,
        );
        answer(&mut l, IF1, 66, &[v4(66)], 5_200);
        l.start(&local("amp"), Reading, 7_000, 5_300).unwrap();
        let (sent, done) = run(&mut l, 5_300, 8_000);
        assert!(!sent.is_empty());
        assert_eq!(done[0].2, Err(LookupError::NoAnswer));
    }

    /// One that joins a name whose questions have become rare has it asked
    /// for anew; one that joins at once shares the question.
    #[test]
    fn one_that_joins_has_the_name_asked_for_again() {
        let mut l = lookups();
        l.start(&local("amp"), Reading, 60_000, 0).unwrap();
        let (sent, _) = run(&mut l, 0, 16_000);
        assert_eq!(sent.len(), 5, "after 0, 1, 3, 7 and 15 s");
        l.start(&local("AMP"), Reading, 25_000, 20_000).unwrap();
        l.start(&local("amp"), Reading, 25_000, 20_010).unwrap();
        let (sent, _) = run(&mut l, 20_010, 20_500);
        assert_eq!(sent.len(), 1);
        // And never within a second of the last.
        l.start(&local("amp"), Reading, 25_000, 20_500).unwrap();
        let again = run(&mut l, 20_500, 21_500).0;
        assert!(
            again.len() == 1 && again[0].0 >= sent[0].0 + SECOND,
            "{again:?}"
        );
    }

    /// Eight names that nobody answers to do not keep others from being
    /// asked for: each lets go of its place after three questions, if one
    /// waits for it.
    #[test]
    fn dead_names_let_go_of_their_places() {
        let mut l = lookups();
        for n in 0..8 {
            let dead = local(&alloc::format!("dead{n}"));
            l.start(&dead, Reading, 60_000, 0).unwrap();
        }
        l.start(&local("amp"), Reading, 30_000, 10).unwrap();
        let amp = |l: &Lookups| {
            l.names
                .iter()
                .find(|n| n.name == local("amp"))
                .unwrap()
                .placed
        };
        // One that has not the time to wait is told that it was not asked.
        let short = l.start(&local("late"), Reading, 3_000, 20).unwrap();
        let (_, done) = run(&mut l, 20, 4_000);
        assert_eq!(done, [(3_000, short, Err(LookupError::Busy))]);
        assert!(!amp(&l), "the third question has its second to be answered");
        let (sent, _) = run(&mut l, 4_000, 4_400);
        assert!(amp(&l) && !sent.is_empty());
        assert_eq!(l.names.iter().filter(|n| n.placed).count(), 8);
        answer(&mut l, IF1, 1, &[v4(1)], 4_400);
        assert_eq!(
            told(&run(&mut l, 4_400, 4_700).1[0].2),
            (vec![v4(1)], false)
        );
        // The one that made room has a place again: nobody else waits.
        assert_eq!(l.names.iter().filter(|n| n.placed).count(), 8);
        assert_eq!(
            run(&mut l, 4_700, 70_000).1.len(),
            8,
            "each has its outcome"
        );
    }

    /// Who does not wait any more lets go at once: of the question, and of
    /// the place.
    #[test]
    fn a_lookup_that_is_cancelled_lets_go_at_once() {
        let limits = LookupLimits {
            max_names: 1,
            ..LookupLimits::default()
        };
        let mut l = Lookups::new(limits, 7);
        l.interface_up(IF1, false);
        let first = l.start(&local("dead"), Reading, 60_000, 0).unwrap();
        let second = l.start(&local("dead"), Reading, 60_000, 0).unwrap();
        l.start(&local("amp"), Reading, 5_000, 0).unwrap();
        run(&mut l, 0, 200);
        l.cancel(first);
        assert_eq!(l.names.iter().filter(|n| n.placed).count(), 1);
        assert_eq!(l.names[0].waiting.len(), 1, "the other waits on");
        l.cancel(second);
        let (sent, _) = run(&mut l, 200, 400);
        assert_eq!(sent.len(), 1, "the one that waited is asked for");
        answer(&mut l, IF1, 1, &[v4(1)], 400);
        let done = run(&mut l, 400, 70_000).1;
        assert_eq!((done.len(), told(&done[0].2)), (1, (vec![v4(1)], false)));
    }

    #[test]
    fn a_host_that_says_it_has_no_address_is_believed_unless_one_is_told() {
        let none = || {
            let types = vec![crate::TYPE_TXT];
            let next = local("amp");
            let record = Record::new(local("amp"), 120, RecordData::Nsec { next, types });
            response(vec![record])
        };
        let mut l = lookups();
        l.start(&local("amp"), Reading, 5_000, 0).unwrap();
        run(&mut l, 0, 200);
        l.handle(IF1, host(1), &none(), 200);
        assert_eq!(run(&mut l, 200, 900).1[0].2, Err(LookupError::NoAddress));
        let mut l = lookups();
        l.start(&local("amp"), Reading, 5_000, 0).unwrap();
        run(&mut l, 0, 200);
        l.handle(IF1, host(1), &none(), 200);
        answer(&mut l, IF1, 2, &[v4(2)], 250);
        assert_eq!(told(&run(&mut l, 250, 900).1[0].2), (vec![v4(2)], false));
    }

    #[test]
    fn what_is_no_name_here_is_refused_and_so_are_too_many_at_once() {
        let mut l = lookups();
        for not in ["amp.example", "local", "local.example"] {
            let refused = l.start(&name(not), Reading, 9, 0);
            assert_eq!(refused, Err(LookupError::NotLocal), "{not}");
        }
        for n in 0..64 {
            let of = local(&alloc::format!("a{}", n % 20));
            l.start(&of, Reading, 9_000, 0).unwrap();
        }
        let busy = l.start(&local("a1"), Reading, 9_000, 0);
        assert_eq!(busy, Err(LookupError::Busy));
        assert_eq!(run(&mut l, 0, 10_000).1.len(), 64, "each has its outcome");
        assert!(l.start(&local("b"), Reading, 12_000, 11_000).is_ok());
    }

    /// Addresses that lead nowhere, or to this computer, are not given:
    /// loopback only from loopback itself.
    #[test]
    fn addresses_that_lead_nowhere_are_left_out() {
        let bad = [
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.251",
            "255.255.255.255",
            "127.0.0.1",
            "::",
            "::1",
        ];
        let bad = bad
            .iter()
            .chain(&["ff02::fb", "::ffff:127.0.0.1", "::ffff:192.0.2.1"]);
        for address in bad {
            let address: IpAddr = address.parse().unwrap();
            let mut l = lookups();
            l.interface_up(IF2, true);
            l.start(&local("amp"), Reading, 5_000, 0).unwrap();
            run(&mut l, 0, 200);
            answer(&mut l, IF1, 1, &[address], 200);
            assert!(run(&mut l, 200, 900).1.is_empty(), "{address}");
            answer(&mut l, IF2, 1, &[address], 900);
            let mapped = matches!(address, IpAddr::V6(a) if a.to_ipv4_mapped().is_some());
            let own = address.is_loopback() && !mapped;
            assert_eq!(
                run(&mut l, 900, 950 + SETTLE).1.len(),
                usize::from(own),
                "{address}"
            );
        }
    }

    /// A hostile host: a thousand addresses for the name, and answers for
    /// names nobody asked for. What is held is bounded, and that there were
    /// more is said.
    #[test]
    fn what_a_hostile_host_can_make_it_hold_is_bounded() {
        let mut l = lookups();
        l.start(&local("amp"), Reading, 5_000, 0).unwrap();
        run(&mut l, 0, 200);
        for n in 0..1_000u16 {
            let other = record(&alloc::format!("x{n}"), 120, v4(1));
            l.handle(IF1, host(n as u8), &response(vec![other]), 200);
            answer(&mut l, IF1, n as u8, &[v6(n + 1)], 200);
        }
        assert_eq!(l.names.len(), 1);
        let outcome = run(&mut l, 200, 2_000).1.remove(0).2.unwrap();
        assert!(outcome.more && outcome.conflict);
        assert_eq!(outcome.addresses.len(), 32);
        // One kind of each only, but the last did not fit: told all the same.
        let limits = LookupLimits {
            max_answers: 1,
            ..LookupLimits::default()
        };
        let mut l = Lookups::new(limits, 7);
        l.interface_up(IF1, false);
        l.start(&local("amp"), Reading, 5_000, 0).unwrap();
        run(&mut l, 0, 200);
        answer(&mut l, IF1, 1, &[v4(1), v6(1)], 200);
        let outcome = run(&mut l, 200, 2_000).1.remove(0).2.unwrap();
        assert!(outcome.more && outcome.conflict);
        // Names that were asked for are not kept without end.
        for n in 0..500u64 {
            let now = 10_000 + n * 5;
            let of = alloc::format!("y{n}");
            l.start(&local(&of), Reading, now + 1, now).unwrap();
            run(&mut l, now, now + 5);
        }
        assert!(l.names.len() <= 64 + 1, "{}", l.names.len());
        assert!(l.next_deadline().is_none());
    }
}
