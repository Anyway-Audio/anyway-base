// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Looking up one host's addresses by multicast DNS (RFC 6762): the A and
//! AAAA records of a name such as `amp-1.local`, for a program that was
//! given the name and never browsed for the device. A state machine with
//! no I/O, as the [`browser`](crate::browser) is; `Mdns::lookup` (feature
//! `std`) runs it.
//!
//! * One packet asks for both types on every interface in use: after 20-120
//!   ms (§5.2), then a second later and at doubling intervals, until the
//!   caller's deadline. The same name is not asked twice within a second,
//!   whoever asks, and what was answered is kept for [`KEPT`] ms at most
//!   (its TTL if that is shorter).
//! * [`SETTLE`] ms after the first answer the lookup is done: by then a
//!   second host that answers to the same name has been heard.
//! * **Two hosts with one name are told, not chosen between**: see
//!   [`HostAddresses::conflict`].
//! * The questions ask for multicast answers. The socket shares port 5353
//!   with the system's responder, to which the system may give a unicast
//!   answer instead; RFC 6762 §5.4 and §15.1 have a querier in that place
//!   not set the unicast-response bit.
//! * Everything is bounded by [`LookupLimits`], and every packet is taken
//!   as hostile. Nothing here says that an address is the right one:
//!   multicast DNS has no authentication, and anyone on the link can
//!   answer. A caller checks each address as it would one typed in.
//!
//! Not done: queries over IPv6 (AAAA records are asked for over IPv4).

use alloc::collections::{BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, SocketAddr, SocketAddrV4};

use crate::message::{Message, Question, Record, RecordData, CLASS_IN, TYPE_A, TYPE_AAAA};
use crate::name::Name;
use crate::sd::{IfIndex, Transmit, MDNS_GROUP_V4, MDNS_PORT};

/// How long after the first answer a lookup is done, in ms: a second host
/// of the name answers within 120 ms (RFC 6762 §6).
pub const SETTLE: u64 = 150;
/// How long an answer is kept for the next lookup of the name, in ms, if
/// its TTL is not shorter.
pub const KEPT: u64 = 10_000;
/// The longest a lookup may wait, in ms; a longer wait is cut to it.
pub const LONGEST: u64 = 60_000;
/// At least a second between two questions (RFC 6762 §5.2).
const SECOND: u64 = 1_000;

/// The bounds of [`Lookups`]. Non-exhaustive: start from `default()`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LookupLimits {
    /// Names asked for at once. Default 8. Past it a lookup is refused
    /// ([`LookupError::Busy`]).
    pub max_names: usize,
    /// Lookups waiting at once, over all names. Default 64. Past it, as
    /// above.
    pub max_waiting: usize,
    /// Answers held for one name: an address on an interface from a host.
    /// Default 32. Past it, more are left out ([`HostAddresses::more`]).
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
    /// The address. Never unspecified, multicast or broadcast; otherwise
    /// as it was told: loopback and foreign addresses too.
    pub address: IpAddr,
    /// The interface.
    pub interface: IfIndex,
}

/// What a lookup found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct HostAddresses {
    /// The addresses, IPv4 before IPv6, each once an interface; never
    /// empty.
    ///
    /// The same name on two interfaces may be one device with a port on
    /// each, or two devices on two networks: that cannot be told apart
    /// here.
    pub addresses: Vec<HostAddress>,
    /// Two hosts on one interface answered to the name with addresses that
    /// have none in common: two devices with one name (RFC 6762 §9), or
    /// one device with two ports on one network, which looks the same. The
    /// addresses of both are given; choosing one would be a guess.
    pub conflict: bool,
    /// There were more than [`LookupLimits::max_answers`].
    pub more: bool,
}

/// Why a lookup gave no address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LookupError {
    /// The name is no host name in `local`: multicast DNS is not asked for
    /// any other (RFC 6762 §3).
    NotLocal,
    /// Nothing answered by the deadline.
    NoAnswer,
    /// The host answered that it has neither an A nor an AAAA record.
    NoAddress,
    /// Too many lookups at once: see [`LookupLimits`].
    Busy,
}

impl HostAddresses {
    /// `told`, by a browse that holds them: IPv4 only.
    #[cfg(feature = "std")]
    pub(crate) fn held(
        told: impl IntoIterator<Item = (IfIndex, core::net::Ipv4Addr)>,
    ) -> Option<Self> {
        let told = told.into_iter().map(|(interface, address)| HostAddress {
            address: IpAddr::V4(address),
            interface,
        });
        let mut addresses: Vec<HostAddress> = told.collect();
        addresses.sort_unstable();
        addresses.dedup();
        (!addresses.is_empty()).then_some(HostAddresses {
            addresses,
            conflict: false,
            more: false,
        })
    }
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

/// An answer held: `from` told `address` on `interface`.
#[derive(Debug, Clone, Copy)]
struct Answer {
    interface: IfIndex,
    from: IpAddr,
    address: IpAddr,
    received: u64,
    expires: u64,
}

/// A name asked for, or answered or asked for a moment ago.
#[derive(Debug)]
struct Asked {
    name: Name,
    waiting: Vec<(LookupId, u64)>,
    /// The next question, while somebody waits.
    next_at: u64,
    interval: u64,
    /// When it was last asked.
    last: Option<u64>,
    /// When the first answer of those held came.
    first: Option<u64>,
    answers: Vec<Answer>,
    more: bool,
    /// Hosts that said they have neither record: interface and sender.
    without: Vec<(IfIndex, IpAddr)>,
}

/// Lookups of single host names. See the [module documentation](self).
#[derive(Debug)]
pub struct Lookups {
    limits: LookupLimits,
    interfaces: BTreeSet<IfIndex>,
    names: Vec<Asked>,
    next_id: u64,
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
            interfaces: BTreeSet::new(),
            names: Vec::new(),
            next_id: 0,
            transmits: VecDeque::new(),
            done: VecDeque::new(),
            random: seed | 1,
            now: 0,
        }
    }

    /// Asks on `interface` from now on.
    pub fn interface_up(&mut self, interface: IfIndex) {
        self.interfaces.insert(interface);
    }

    /// Asks on `interface` no more, and forgets what was told there.
    pub fn interface_down(&mut self, interface: IfIndex) {
        self.interfaces.remove(&interface);
        for asked in &mut self.names {
            asked.answers.retain(|a| a.interface != interface);
            asked.without.retain(|(at, _)| *at != interface);
            asked.heard();
        }
    }

    /// Looks `name` up until `deadline`, at most [`LONGEST`] from now. The
    /// outcome comes from [`Lookups::poll_done`], by the deadline.
    pub fn start(&mut self, name: &Name, deadline: u64, now: u64) -> Result<LookupId, LookupError> {
        let now = self.clock(now);
        let local = name.labels().last();
        if name.label_count() < 2 || !local.is_some_and(|l| l.eq_ignore_ascii_case(b"local")) {
            return Err(LookupError::NotLocal);
        }
        self.forget(now);
        let waiting: usize = self.names.iter().map(|n| n.waiting.len()).sum();
        let active = self.names.iter().filter(|n| !n.waiting.is_empty()).count();
        let at = self.names.iter().position(|n| n.name == *name);
        let joins = at.is_some_and(|at| !self.names[at].waiting.is_empty());
        if waiting >= self.limits.max_waiting || (!joins && active >= self.limits.max_names) {
            return Err(LookupError::Busy);
        }
        let first_at = now.saturating_add(self.first_delay());
        let at = at.unwrap_or_else(|| {
            self.names.push(Asked::new(name.clone()));
            self.names.len() - 1
        });
        let asked = &mut self.names[at];
        if !joins {
            let paced = asked.last.map_or(0, |last| last.saturating_add(SECOND));
            asked.next_at = first_at.max(paced);
            asked.interval = SECOND;
        }
        self.next_id += 1;
        let id = LookupId(self.next_id);
        asked
            .waiting
            .push((id, deadline.min(now.saturating_add(LONGEST))));
        Ok(id)
    }

    /// Takes a packet that was sent to the group on `interface`; the caller
    /// checks that, as for [`Browser::handle`](crate::browser::Browser::handle).
    pub fn handle(&mut self, interface: IfIndex, from: SocketAddr, bytes: &[u8], now: u64) {
        let now = self.clock(now);
        if from.port() != MDNS_PORT
            || !self.interfaces.contains(&interface)
            || self.names.is_empty()
        {
            return;
        }
        let Ok(message) = Message::parse(bytes) else {
            return;
        };
        if !message.response || message.opcode != 0 || message.rcode != 0 {
            return;
        }
        let max = self.limits.max_answers;
        let records = message.answers.iter().chain(&message.additionals);
        for record in records.filter(|r| r.class == CLASS_IN) {
            if let Some(asked) = self.names.iter_mut().find(|n| n.name == record.name) {
                asked.take(interface, from.ip(), record, max, now);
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
        let waiting = self.names.iter().filter(|n| !n.waiting.is_empty());
        waiting
            .flat_map(|n| {
                let settled = n.first.map(|first| first.saturating_add(SETTLE));
                let ask = settled.is_none().then_some(n.next_at);
                let deadlines = n.waiting.iter().map(|(_, deadline)| *deadline);
                deadlines.chain(settled).chain(ask)
            })
            .min()
    }

    fn clock(&mut self, now: u64) -> u64 {
        self.now = self.now.max(now);
        self.now
    }

    fn first_delay(&mut self) -> u64 {
        // xorshift64*: so that programs started together ask apart.
        self.random ^= self.random >> 12;
        self.random ^= self.random << 25;
        self.random ^= self.random >> 27;
        20 + self.random.wrapping_mul(0x2545_f491_4f6c_dd1d) % 101
    }

    /// Drops what is out of date, and names nobody waits for that hold
    /// nothing and may be asked for again.
    fn forget(&mut self, now: u64) {
        for asked in &mut self.names {
            asked.answers.retain(|a| a.expires > now);
            asked.heard();
        }
        self.names.retain(|n| {
            let recent = n.last.is_some_and(|l| now < l.saturating_add(SECOND));
            !n.waiting.is_empty() || recent || !n.answers.is_empty()
        });
        // Of those nobody waits for, the last few.
        let held = self.names.iter().filter(|n| n.waiting.is_empty()).count();
        let mut over = held.saturating_sub(4 * self.limits.max_names);
        self.names.retain(|n| {
            let goes = over > 0 && n.waiting.is_empty();
            over -= usize::from(goes);
            !goes
        });
    }

    fn run(&mut self, now: u64) {
        for asked in self.names.iter_mut().filter(|n| !n.waiting.is_empty()) {
            let settled = asked
                .first
                .is_some_and(|first| now >= first.saturating_add(SETTLE));
            let outcome = asked.outcome();
            let done = &mut self.done;
            asked.waiting.retain(|(id, deadline)| {
                let ends = settled || *deadline <= now;
                if ends {
                    done.push_back((*id, outcome.clone()));
                }
                !ends
            });
            if settled {
                // What a host has not got is not kept: it may have by the
                // next lookup.
                asked.without.clear();
                asked.heard();
            }
            if asked.waiting.is_empty() || asked.first.is_some() || asked.next_at > now {
                continue;
            }
            let types = [TYPE_A, TYPE_AAAA];
            let questions = types.map(|t| Question::new(asked.name.clone(), t));
            if let Ok(bytes) = Message::query(Vec::from(questions)).write() {
                for interface in &self.interfaces {
                    let to = SocketAddr::V4(SocketAddrV4::new(MDNS_GROUP_V4, MDNS_PORT));
                    self.transmits
                        .push_back(Transmit::new(*interface, to, bytes.clone()));
                }
            }
            asked.last = Some(now);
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
            next_at: 0,
            interval: SECOND,
            last: None,
            first: None,
            answers: Vec::new(),
            more: false,
            without: Vec::new(),
        }
    }

    /// Whether anything is heard still, after something went.
    fn heard(&mut self) {
        if self.answers.is_empty() && self.without.is_empty() {
            self.first = None;
            self.more = false;
        }
    }

    fn take(&mut self, interface: IfIndex, from: IpAddr, record: &Record, max: usize, now: u64) {
        let address = match &record.data {
            RecordData::A(address) => IpAddr::V4(*address),
            RecordData::Aaaa(address) => IpAddr::V6(*address),
            RecordData::Nsec { types, .. } => {
                let none = !types.contains(&TYPE_A) && !types.contains(&TYPE_AAAA);
                let host = (interface, from);
                if none && self.without.len() < max && !self.without.contains(&host) {
                    self.without.push(host);
                    self.first.get_or_insert(now);
                }
                return;
            }
            _ => return,
        };
        let held = |a: &Answer| a.interface == interface && a.address == address;
        if record.ttl == 0 {
            // A goodbye (§10.1).
            self.answers.retain(|a| !held(a));
            self.heard();
            return;
        }
        if record.cache_flush {
            // It replaces those of its kind told more than a second ago
            // (§10.2).
            self.answers.retain(|a| {
                a.interface != interface
                    || a.address.is_ipv4() != address.is_ipv4()
                    || now.saturating_sub(a.received) <= SECOND
            });
        }
        let useless = match address {
            IpAddr::V4(a) => a.is_unspecified() || a.is_multicast() || a.is_broadcast(),
            IpAddr::V6(a) => a.is_unspecified() || a.is_multicast(),
        };
        if useless {
            self.heard();
            return;
        }
        let kept = u64::from(record.ttl).saturating_mul(1_000).min(KEPT);
        let answer = Answer {
            interface,
            from,
            address,
            received: now,
            expires: now.saturating_add(kept),
        };
        let room = self.answers.len() < max;
        match self.answers.iter_mut().find(|a| held(a) && a.from == from) {
            Some(same) => *same = answer,
            None if room => self.answers.push(answer),
            None => self.more = true,
        }
        self.first.get_or_insert(now);
    }

    fn outcome(&self) -> Result<HostAddresses, LookupError> {
        if self.answers.is_empty() {
            return Err(match self.without.is_empty() {
                true => LookupError::NoAnswer,
                false => LookupError::NoAddress,
            });
        }
        let mut addresses: Vec<HostAddress> = self
            .answers
            .iter()
            .map(|a| HostAddress {
                address: a.address,
                interface: a.interface,
            })
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        Ok(HostAddresses {
            addresses,
            conflict: self.conflict(),
            more: self.more,
        })
    }

    /// Whether two hosts on one interface told addresses of one kind with
    /// none in common.
    fn conflict(&self) -> bool {
        let told = |by: &Answer| -> BTreeSet<IpAddr> {
            let of = self.answers.iter().filter(|a| {
                (a.interface, a.from) == (by.interface, by.from)
                    && a.address.is_ipv4() == by.address.is_ipv4()
            });
            of.map(|a| a.address).collect()
        };
        self.answers.iter().enumerate().any(|(at, a)| {
            self.answers[at + 1..].iter().any(|b| {
                a.interface == b.interface
                    && a.from != b.from
                    && a.address.is_ipv4() == b.address.is_ipv4()
                    && told(a).is_disjoint(&told(b))
            })
        })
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

    fn v6(n: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n))
    }

    fn lookups() -> Lookups {
        let mut l = Lookups::new(LookupLimits::default(), 7);
        l.interface_up(IF1);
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

    fn at(addresses: &[(IpAddr, IfIndex)]) -> Vec<HostAddress> {
        let of = addresses.iter();
        of.map(|&(address, interface)| HostAddress { address, interface })
            .collect()
    }

    #[test]
    fn a_name_is_asked_for_and_its_addresses_given() {
        let mut l = lookups();
        l.interface_up(IF2);
        let id = l.start(&local("Amp-1"), 5_000, 0).unwrap();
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
        // Another name, a query, another port and an interface not in use
        // say nothing.
        let own = response(vec![record("amp-1", 120, v4(9))]);
        l.handle(
            IF1,
            host(8),
            &response(vec![record("amp-2", 120, v4(8))]),
            200,
        );
        l.handle(IF1, SocketAddr::from(([192, 0, 2, 9], 5354)), &own, 200);
        l.handle(IfIndex(3), host(9), &own, 200);
        assert!(run(&mut l, 200, 400).1.is_empty());
        let both = vec![record("AMP-1", 120, v6(9)), record("amp-1", 120, v4(9))];
        l.handle(IF1, host(9), &response(both), 400);
        let (sent, done) = run(&mut l, 400, 3_000);
        assert!(sent.is_empty());
        let (when, of, outcome) = &done[0];
        assert_eq!((*when, *of, done.len()), (400 + SETTLE, id, 1));
        let outcome = outcome.clone().unwrap();
        assert_eq!(outcome.addresses, at(&[(v4(9), IF1), (v6(9), IF1)]));
        assert!(!outcome.conflict && !outcome.more);
        assert_eq!(l.next_deadline(), None);
    }

    #[test]
    fn a_name_nobody_answers_to_is_asked_for_ever_less_until_the_deadline() {
        let mut l = lookups();
        let id = l.start(&local("gone"), 9_000, 0).unwrap();
        let (sent, done) = run(&mut l, 0, 20_000);
        let gaps: Vec<u64> = sent.windows(2).map(|w| w[1].0 - w[0].0).collect();
        assert_eq!(gaps, [1_000, 2_000, 4_000]);
        assert_eq!(done, [(9_000, id, Err(LookupError::NoAnswer))]);
        // With no interface too, it ends; and a wait is never for ever.
        let mut l = Lookups::new(LookupLimits::default(), 7);
        let id = l.start(&local("gone"), u64::MAX, 0).unwrap();
        let (sent, done) = run(&mut l, 0, 100_000);
        assert!(sent.is_empty());
        assert_eq!(done, [(LONGEST, id, Err(LookupError::NoAnswer))]);
    }

    /// Two hosts that answer to one name are told, with the addresses of
    /// both; a host that is heard twice, a second one that says the same,
    /// and one name on two networks are no conflict.
    #[test]
    fn two_hosts_of_one_name_are_told_and_not_chosen_between() {
        let told = |answers: &[(IfIndex, u8, IpAddr)]| {
            let mut l = lookups();
            l.interface_up(IF2);
            l.start(&local("amp"), 5_000, 0).unwrap();
            for (n, (interface, from, address)) in answers.iter().enumerate() {
                let packet = response(vec![record("amp", 120, *address)]);
                l.handle(*interface, host(*from), &packet, 200 + n as u64);
            }
            let outcome = run(&mut l, 210, 1_000).1.remove(0).2.unwrap();
            (outcome.addresses, outcome.conflict)
        };
        let two = [(IF1, 1, v4(1)), (IF1, 2, v4(2))];
        assert_eq!(told(&two), (at(&[(v4(1), IF1), (v4(2), IF1)]), true));
        assert!(!told(&[(IF1, 1, v4(1)), (IF1, 1, v4(2))]).1, "one host");
        assert!(
            !told(&[(IF1, 1, v4(1)), (IF1, 2, v4(1))]).1,
            "a proxy for it"
        );
        assert!(!told(&[(IF1, 1, v4(1)), (IF2, 2, v4(2))]).1, "two networks");
        assert!(!told(&[(IF1, 1, v4(1)), (IF1, 2, v6(2))]).1, "two kinds");
        // Both ports of one host, each telling both addresses.
        let both = [
            (IF1, 1, v4(1)),
            (IF1, 1, v4(2)),
            (IF1, 2, v4(1)),
            (IF1, 2, v4(2)),
        ];
        assert!(!told(&both).1);
    }

    #[test]
    fn an_answer_is_kept_for_a_moment_and_a_name_asked_once_a_second() {
        let mut l = lookups();
        l.start(&local("amp"), 5_000, 0).unwrap();
        run(&mut l, 0, 200);
        l.handle(
            IF1,
            host(1),
            &response(vec![record("amp", 120, v4(1))]),
            200,
        );
        assert_eq!(run(&mut l, 200, 1_000).1.len(), 1);
        // Within 10 s: at once, and nothing is asked.
        l.start(&local("amp"), 9_900, 5_000).unwrap();
        let (sent, done) = run(&mut l, 5_000, 5_001);
        assert!(sent.is_empty());
        assert_eq!(done[0].2.as_ref().unwrap().addresses, at(&[(v4(1), IF1)]));
        // It moved meanwhile, and says so; and then it says goodbye.
        l.handle(
            IF1,
            host(2),
            &response(vec![record("amp", 120, v4(2))]),
            6_000,
        );
        l.start(&local("amp"), 9_900, 6_500).unwrap();
        let moved = run(&mut l, 6_500, 6_501).1.remove(0).2.unwrap();
        assert_eq!(
            (moved.addresses, moved.conflict),
            (at(&[(v4(2), IF1)]), false)
        );
        l.handle(
            IF1,
            host(2),
            &response(vec![record("amp", 0, v4(2))]),
            7_000,
        );
        l.start(&local("amp"), 7_500, 7_001).unwrap();
        let (sent, done) = run(&mut l, 7_001, 8_000);
        assert_eq!(
            (sent.len(), done[0].2.clone()),
            (1, Err(LookupError::NoAnswer))
        );
        // Asked again soon after, by another: not within the second.
        let asked = sent[0].0;
        l.start(&local("amp"), 20_000, 7_600).unwrap();
        l.start(&local("AMP"), 20_000, 7_610).unwrap();
        let (sent, _) = run(&mut l, 7_610, 8_900);
        assert_eq!(sent.len(), 1, "one question for both");
        assert!(sent[0].0 >= asked + 1_000);
        // An answer with a short life is not kept beyond it.
        l.handle(
            IF1,
            host(1),
            &response(vec![record("amp", 1, v4(1))]),
            8_900,
        );
        assert_eq!(run(&mut l, 8_900, 9_800).1.len(), 2);
        l.start(&local("amp"), 10_500, 10_000).unwrap();
        assert_eq!(
            run(&mut l, 10_000, 11_000).1[0].2,
            Err(LookupError::NoAnswer)
        );
    }

    #[test]
    fn a_host_that_says_it_has_no_address_is_believed_unless_another_has() {
        let none = || {
            let types = vec![crate::TYPE_TXT];
            let next = local("amp");
            Record::new(local("amp"), 120, RecordData::Nsec { next, types })
        };
        let mut l = lookups();
        l.start(&local("amp"), 5_000, 0).unwrap();
        l.handle(IF1, host(1), &response(vec![none()]), 200);
        assert_eq!(run(&mut l, 200, 900).1[0].2, Err(LookupError::NoAddress));
        l.start(&local("amp"), 5_000, 1_000).unwrap();
        l.handle(IF1, host(1), &response(vec![none()]), 1_100);
        l.handle(
            IF1,
            host(2),
            &response(vec![record("amp", 120, v4(2))]),
            1_150,
        );
        let outcome = run(&mut l, 1_150, 2_000).1.remove(0).2.unwrap();
        assert_eq!(outcome.addresses, at(&[(v4(2), IF1)]));
    }

    #[test]
    fn what_is_no_name_here_is_refused_and_so_are_too_many_at_once() {
        let mut l = lookups();
        for not in ["amp.example", "local", "local.example"] {
            assert_eq!(
                l.start(&name(not), 9, 0),
                Err(LookupError::NotLocal),
                "{not}"
            );
        }
        for n in 0..8 {
            l.start(&local(&alloc::format!("a{n}")), 9_000, 0).unwrap();
        }
        assert_eq!(l.start(&local("b"), 9_000, 0), Err(LookupError::Busy));
        for _ in 8..64 {
            l.start(&local("A1"), 9_000, 0).unwrap();
        }
        assert_eq!(l.start(&local("a1"), 9_000, 0), Err(LookupError::Busy));
        assert_eq!(run(&mut l, 0, 10_000).1.len(), 64, "each has its outcome");
        assert!(l.start(&local("b"), 12_000, 11_000).is_ok());
    }

    /// A hostile host: a thousand addresses for the name, useless ones, and
    /// answers for names nobody asked for. What is held is bounded, and
    /// that there were more is said.
    #[test]
    fn what_a_hostile_host_can_make_it_hold_is_bounded() {
        let mut l = lookups();
        l.start(&local("amp"), 5_000, 0).unwrap();
        for bad in [[0, 0, 0, 0], [224, 0, 0, 251], [255, 255, 255, 255]] {
            let address = IpAddr::V4(Ipv4Addr::from(bad));
            l.handle(
                IF1,
                host(9),
                &response(vec![record("amp", 120, address)]),
                100,
            );
        }
        assert!(
            run(&mut l, 100, 900).1.is_empty(),
            "none of them is an address"
        );
        for n in 0..1_000u16 {
            let records = vec![
                record("amp", 120, v6(n + 1)),
                record(&alloc::format!("x{n}"), 120, v4(1)),
            ];
            l.handle(IF1, host(n as u8), &response(records), 900);
        }
        assert_eq!((l.names.len(), l.names[0].answers.len()), (1, 32));
        let outcome = run(&mut l, 900, 2_000).1.remove(0).2.unwrap();
        assert!(outcome.more && outcome.conflict);
        assert_eq!(outcome.addresses.len(), 32);
        // Names that were asked for are not kept without end.
        for n in 0..200u64 {
            let now = 10_000 + n * 10;
            let of = alloc::format!("y{n}");
            l.start(&local(&of), now + 1, now).unwrap();
            l.handle(IF1, host(1), &response(vec![record(&of, 120, v4(1))]), now);
            run(&mut l, now, now + 5);
        }
        assert!(l.names.len() <= 8 * 4 + 1, "{}", l.names.len());
    }
}
