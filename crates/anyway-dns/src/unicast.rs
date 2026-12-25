// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Browsing for a service through DNS servers (RFC 6763 in the domains a
//! network is set up with, "wide-area" DNS-SD), for one that is not
//! announced by multicast DNS: `_nmos-query._tcp.example.com`. A state
//! machine with no I/O, as the [`browser`](crate::browser) is.
//!
//! **What it can and cannot say.** DNSSEC is not checked: the server, and
//! whoever sits between, can say anything. What is found is a candidate
//! and no more; a caller checks each address as one typed in, and who
//! answers there. Somebody who is not between has to guess: an answer is
//! taken once, only for a question that is open, from the server that was
//! asked, by a random number and the very question it repeats. The caller
//! gives the random numbers, and asks each question over UDP from a port
//! of its own ([`Ask`]).
//!
//! How it asks:
//!
//! * In rounds: the list (PTR), of each instance SRV and TXT, of each host
//!   A and AAAA, one question a message. When a round is over, what changed
//!   is told.
//! * An answer is believed about the name and type that were asked, and
//!   about nothing else: what a server adds unasked is asked for by itself.
//! * One question about a name is open at a time.
//! * A question that gets no answer within [`UnicastLimits::answer_within`]
//!   is asked again, then of the next server. One whose answer was cut
//!   short is asked over TCP.
//! * The next round is due when the shortest-lived record of this one
//!   ends, not sooner than [`UnicastLimits::soonest`] nor later than
//!   [`UnicastLimits::latest`]. A time to live of 0 says "for this answer
//!   only" (RFC 1035 §3.2.1; dnsmasq gives it to all its own names), and
//!   not, as in multicast DNS, that it is gone: the record counts, and is
//!   asked for again after `soonest`.
//! * A list that came says who has gone. While no server answers, or there
//!   is none, what was found stays and is marked
//!   ([`DomainService::unconfirmed_since`]): the server may be out, or this
//!   computer in another network, where its address is somebody else's.
//! * A domain is asked only of the servers it came with
//!   ([`DnsNetwork`]): a VPN's not of the café's router.
//! * What is private stays near. A domain that means something on this
//!   network only (`studio`, `studio.home.arpa`, `corp.internal`,
//!   `fritz.box`), with all names in it and any host under it, is not asked
//!   of a server on the internet; and nothing under `local` of any: see
//!   [`UnicastBrowser::ask_private_names_anywhere`].
//! * Everything is bounded by [`UnicastLimits`].
//!
//! Not done: CNAME records are not followed (the host of an SRV record may
//! not be one, RFC 2782). Of several SRV records the one of the lowest
//! priority counts, of those the first.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};

use crate::message::{
    Edns, Message, Question, RecordData, Txt, TYPE_A, TYPE_AAAA, TYPE_PTR, TYPE_SRV, TYPE_TXT,
};
use crate::name::Name;
use crate::sd::ServiceType;

/// What a DNS server may send over UDP: what fits every network's packets.
const UDP_PAYLOAD: u16 = 1_232;

/// The bounds of a [`UnicastBrowser`]. Times in ms. Non-exhaustive: start
/// from `default()`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnicastLimits {
    /// Servers asked for one domain, the first ones given. Default 3.
    pub max_servers: usize,
    /// Domains browsed, the first ones given. Default 4.
    pub max_domains: usize,
    /// Instances taken of one domain. Default 64. More are left out and
    /// counted ([`UnicastBrowser::dropped`]).
    pub max_instances: usize,
    /// Addresses of one host. Default 8.
    pub max_addresses: usize,
    /// The longest TXT record, in bytes. Default 1,300.
    pub max_txt_len: usize,
    /// Questions open at once. Default 8.
    pub at_once: usize,
    /// How long an answer is waited for. Default 2,000.
    pub answer_within: u64,
    /// How often each server is asked one question. Default 2.
    pub tries: u32,
    /// The least time between two rounds, whatever the records say. Default
    /// 30,000.
    pub soonest: u64,
    /// The most, and the time when there is none. Default 300,000.
    pub latest: u64,
    /// The time until the next round when no server answered. Default
    /// 5,000: a computer may start before its network. Twice as long after
    /// each more such round.
    pub after_silence: u64,
    /// The most that grows to. Default 60,000.
    pub max_silence: u64,
    /// Events that wait to be taken. Default 256. One more, and they are
    /// all left out for one [`UnicastEvent::EventsDropped`].
    pub max_events: usize,
}

impl Default for UnicastLimits {
    fn default() -> Self {
        UnicastLimits {
            max_servers: 3,
            max_domains: 4,
            max_instances: 64,
            max_addresses: 8,
            max_txt_len: 1_300,
            at_once: 8,
            answer_within: 2_000,
            tries: 2,
            soonest: 30_000,
            latest: 300_000,
            after_silence: 5_000,
            max_silence: 60_000,
            max_events: 256,
        }
    }
}

/// The longest time that a limit may be: a year, in ms.
const LONGEST: u64 = 366 * 86_400_000;

impl UnicastLimits {
    /// Whether they can all hold at once.
    fn check(&self) -> Result<(), UnicastError> {
        let counts = [
            self.max_servers,
            self.max_domains,
            self.max_instances,
            self.max_addresses,
            self.at_once,
            self.max_events,
            self.tries as usize,
        ];
        let times = [
            self.answer_within,
            self.soonest,
            self.latest,
            self.after_silence,
            self.max_silence,
        ];
        let good = counts.iter().all(|n| *n > 0)
            && times.iter().all(|t| (1..=LONGEST).contains(t))
            && self.soonest <= self.latest
            && self.after_silence <= self.max_silence;
        good.then_some(()).ok_or(UnicastError::BadLimits)
    }
}

/// Why a browse cannot be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnicastError {
    /// The service is no type of one: two labels that start with `_`
    /// (`_nmos-query._tcp`).
    BadService,
    /// The limits contradict each other (a least time above the most), or
    /// one is 0, or a time is above a year.
    BadLimits,
}

impl core::fmt::Display for UnicastError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            UnicastError::BadService => "not a service type (_service._tcp)",
            UnicastError::BadLimits => "limits that contradict each other",
        })
    }
}

impl core::error::Error for UnicastError {}

/// DNS servers, and the domains that they are for: as one network, or one
/// VPN, gave them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DnsNetwork {
    /// The servers, the preferred first.
    pub servers: Vec<SocketAddr>,
    /// The domains to look in. Of a network without any, nothing is asked.
    pub domains: Vec<Name>,
}

impl DnsNetwork {
    /// These servers, for these domains.
    pub fn new(servers: Vec<SocketAddr>, domains: Vec<Name>) -> Self {
        DnsNetwork { servers, domains }
    }
}

/// A question to put to a server.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ask {
    /// For [`UnicastBrowser::answer`] and [`UnicastBrowser::failed`].
    pub id: AskId,
    /// Whom to ask. Over UDP: from a socket of its own, on a port the
    /// system picks.
    pub server: SocketAddr,
    /// Over TCP (each message behind its length, RFC 1035 §4.2.2).
    pub over_tcp: bool,
    /// The message.
    pub query: Vec<u8>,
}

/// Which question an answer is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AskId(u64);

/// An instance of the service, as a domain has it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DomainService {
    /// The instance's full name.
    pub name: Name,
    /// Its own label, as text. Somebody else's.
    pub instance: String,
    /// The domain it was found in.
    pub domain: Name,
    /// The host its SRV record names.
    pub host: Name,
    /// The host's addresses, in ascending order, at least one. None that is
    /// no host's in any subnet: loopback, link-local IPv6 (the zone is not
    /// known), unspecified, multicast, broadcast.
    pub addresses: Vec<IpAddr>,
    /// The port.
    pub port: u16,
    /// Its TXT record.
    pub txt: Txt,
    /// The server that gave the list it is in.
    pub server: SocketAddr,
    /// Since when (on the caller's clock) nobody has confirmed it: no server
    /// of its domain answers any more, or there are others now, or none.
    /// It may be there all the same. But this computer may be in another
    /// network, and its address somebody else's: do not call it as if it
    /// were known.
    pub unconfirmed_since: Option<u64>,
}

/// An instance that is listed, and not whole: a person's zone is half made,
/// or nobody answered about a part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Incomplete {
    /// The instance's full name.
    pub name: Name,
    /// The first thing that is missing.
    pub missing: Missing,
}

/// What an instance lacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Missing {
    /// The SRV record: its host and port.
    Srv,
    /// The TXT record.
    Txt,
    /// An address of its host that a host can have.
    Address,
}

/// What a round changed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnicastEvent {
    /// New.
    Found(DomainService),
    /// Something of it is another; or it is not confirmed any more, or is
    /// again.
    Updated(DomainService),
    /// It is in the domain's list no more, or the domain is not browsed any
    /// more.
    #[non_exhaustive]
    Lost {
        /// Its full name.
        name: Name,
        /// The domain it was found in.
        domain: Name,
    },
    /// More came than [`UnicastLimits::max_events`] while nobody took them,
    /// and they were left out: read [`UnicastBrowser::services`] anew.
    EventsDropped,
}

/// How it stands with a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DomainState {
    /// The first round is not over.
    Asking,
    /// The last round found so many.
    Has(usize),
    /// So many are listed, and not one of them is whole:
    /// [`UnicastBrowser::incomplete`] says what they lack.
    Incomplete(usize),
    /// A server said that there is none.
    Nothing,
    /// No server answered in the last round.
    Silent,
    /// Nothing is asked: there is no server for it, or it means something on
    /// this network only and all its servers are on the internet.
    NotAsked,
}

/// An instance while a round finds out about it.
#[derive(Debug, Clone)]
struct Listed {
    name: Name,
    /// Port and host; the priority it was chosen by.
    srv: Option<(u16, u16, Name)>,
    txt: Option<Txt>,
    /// A question about it, or its host, got no answer.
    unsure: bool,
}

#[derive(Debug, Clone)]
struct Host {
    name: Name,
    addresses: Vec<IpAddr>,
    /// Nobody answered about its IPv4, or its IPv6 addresses.
    unsure: [bool; 2],
}

#[derive(Debug, Clone, Default)]
struct Round {
    /// The place of the server asked now.
    server: usize,
    /// Who gave the list.
    list_from: Option<SocketAddr>,
    queue: VecDeque<Question>,
    open: usize,
    listed: Vec<Listed>,
    hosts: Vec<Host>,
    ttl: Option<u32>,
}

#[derive(Debug, Clone)]
struct Domain {
    name: Name,
    /// Those that may be asked about it.
    servers: Vec<SocketAddr>,
    service: ServiceType,
    state: DomainState,
    round: Option<Round>,
    next_at: u64,
    found: Vec<DomainService>,
    incomplete: Vec<Incomplete>,
    /// Rounds without any answer, in a row.
    silent: u32,
}

#[derive(Debug, Clone)]
struct Open {
    id: AskId,
    number: u16,
    domain: Name,
    question: Question,
    server: usize,
    addr: SocketAddr,
    over_tcp: bool,
    /// Without the OPT record: an old server refused it.
    plain: bool,
    tries: u32,
    until: u64,
}

/// Browses for one service through DNS servers. See the
/// [module documentation](self).
#[derive(Debug, Clone)]
pub struct UnicastBrowser {
    service: String,
    limits: UnicastLimits,
    domains: Vec<Domain>,
    open: Vec<Open>,
    /// Questions to be put again, before any new one.
    again: VecDeque<Open>,
    next: u64,
    events: VecDeque<UnicastEvent>,
    dropped: u64,
    anywhere: bool,
}

/// Whether a server is on this computer or in a private network: what is
/// asked of it does not go to the internet by itself. Where it passes a
/// question on to is not known here: the router of a café is near, and some
/// providers have their servers in 100.64/10.
fn is_near(server: IpAddr) -> bool {
    match server {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            let shared = a == 100 && b & 0xc0 == 64;
            ip.is_private() || ip.is_loopback() || ip.is_link_local() || shared
        }
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => is_near(v4.into()),
            None => ip.is_loopback() || ip.is_unicast_link_local() || ip.is_unique_local(),
        },
    }
}

fn ends_in(name: &Name, end: &[&str]) -> bool {
    let labels: Vec<&[u8]> = name.labels().collect();
    let is = |(a, b): (&&[u8], &&str)| a.eq_ignore_ascii_case(b.as_bytes());
    labels.len() >= end.len() && labels.iter().rev().zip(end.iter().rev()).all(is)
}

/// Whether a name means something on a private network only: one without a
/// dot, those reserved for it (RFC 6761, RFC 8375 `home.arpa`, ICANN's
/// `internal`), and those that networks use all the same (RFC 6762
/// Appendix G; `fritz.box` and `mshome.net`, which AVM's routers and Windows
/// give).
fn is_private(name: &Name) -> bool {
    const ENDS: [&str; 10] = [
        "internal",
        "intranet",
        "private",
        "corp",
        "home",
        "lan",
        "localdomain",
        "localhost",
        "test",
        "invalid",
    ];
    let one = name.labels().count() < 2;
    let two = [["home", "arpa"], ["fritz", "box"], ["mshome", "net"]];
    one || two.iter().any(|end| ends_in(name, end)) || ENDS.iter().any(|end| ends_in(name, &[end]))
}

/// Whether a name is `parent`, or under it.
fn is_under(name: &Name, parent: &Name) -> bool {
    let (name, parent): (Vec<_>, Vec<_>) = (name.labels().collect(), parent.labels().collect());
    let mut both = name.iter().rev().zip(parent.iter().rev());
    name.len() >= parent.len() && both.all(|(n, p)| n.eq_ignore_ascii_case(p))
}

fn is_a_host(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_multicast() && !ip.is_loopback() && !matches!(ip.octets()[0], 0 | 240..)
        }
        IpAddr::V6(ip) => {
            !ip.is_multicast()
                && !ip.is_unicast_link_local()
                && ip.segments()[..6] != [0; 6]
                && ip.to_ipv4_mapped().is_none()
        }
    }
}

impl UnicastBrowser {
    /// For `service` (`_nmos-query._tcp`), with no server and no domain yet.
    pub fn new(service: &str, limits: UnicastLimits) -> Result<Self, UnicastError> {
        ServiceType::new(service, "example").map_err(|_| UnicastError::BadService)?;
        limits.check()?;
        Ok(UnicastBrowser {
            service: service.into(),
            limits,
            domains: Vec::new(),
            open: Vec::new(),
            again: VecDeque::new(),
            next: 0,
            events: VecDeque::new(),
            dropped: 0,
            anywhere: false,
        })
    }

    /// Whether names of a private network may be asked of servers on the
    /// internet too: `true` for a person who named both the server and the
    /// domain. Off by default, or a laptop that has its office's domain and
    /// a public resolver would tell that resolver what it looks for there.
    /// To be set before [`set_network`](Self::set_network).
    pub fn ask_private_names_anywhere(&mut self, yes: bool) {
        self.anywhere = yes;
    }

    /// Whether a server may be asked about a name that came up in a domain
    /// it may be asked about.
    fn may_ask(&self, server: SocketAddr, name: &Name) -> bool {
        // (`local` is multicast DNS's, RFC 6762 §3: a record can name a host
        // under it all the same.)
        let private = |name: &Name| {
            is_private(name)
                || self
                    .domains
                    .iter()
                    .any(|d| is_private(&d.name) && is_under(name, &d.name))
        };
        !ends_in(name, &["local"]) && (self.anywhere || is_near(server.ip()) || !private(name))
    }

    /// The first server of a domain, from `from` on, that may be asked about
    /// a name.
    fn server_for(&self, d: &Domain, from: usize, name: &Name) -> Option<usize> {
        let after = d.servers.iter().enumerate().skip(from);
        let mut may = after.filter(|(_, s)| self.may_ask(**s, name));
        may.next().map(|(at, _)| at)
    }

    /// The servers and domains there are now. What did not change goes on; a
    /// new domain, or one whose servers are others, is asked at once. A
    /// domain that several networks have is asked of the servers of each, in
    /// this order. `local` and what is under it is left out: that is
    /// multicast DNS's (RFC 6762 §3).
    pub fn set_network(&mut self, now: u64, networks: &[DnsNetwork]) {
        let mut wanted: Vec<(Name, Vec<SocketAddr>)> = Vec::new();
        for network in networks {
            for name in &network.domains {
                if name.is_root() || ends_in(name, &["local"]) {
                    continue;
                }
                let at = match wanted.iter().position(|(d, _)| d == name) {
                    Some(at) => at,
                    None if wanted.len() >= self.limits.max_domains => continue,
                    None => {
                        wanted.push((name.clone(), Vec::new()));
                        wanted.len() - 1
                    }
                };
                let private = is_private(name) && !self.anywhere;
                let servers = &mut wanted[at].1;
                for s in network
                    .servers
                    .iter()
                    .filter(|s| !private || is_near(s.ip()))
                {
                    if servers.len() < self.limits.max_servers && !servers.contains(s) {
                        servers.push(*s);
                    }
                }
            }
        }
        for d in core::mem::take(&mut self.domains) {
            if wanted.iter().any(|(name, _)| *name == d.name) {
                self.domains.push(d);
                continue;
            }
            for f in d.found {
                let (name, domain) = (f.name, f.domain);
                self.tell(UnicastEvent::Lost { name, domain });
            }
        }
        let mut changed = Vec::new();
        for (name, servers) in wanted {
            let state = if servers.is_empty() {
                DomainState::NotAsked
            } else {
                DomainState::Asking
            };
            if let Some(at) = self.domains.iter().position(|d| d.name == name) {
                let d = &mut self.domains[at];
                if d.servers != servers {
                    // (What the ones before said nobody confirms now.)
                    (d.servers, d.state) = (servers, state);
                    (d.round, d.next_at, d.silent) = (None, now, 0);
                    d.incomplete.clear();
                    self.doubt(now, at);
                    changed.push(name);
                }
                continue;
            }
            // (A domain the two together are too long for has none.)
            let Ok(service) = ServiceType::new(&self.service, &text(&name)) else {
                continue;
            };
            self.domains.push(Domain {
                name,
                servers,
                service,
                state,
                round: None,
                next_at: now,
                found: Vec::new(),
                incomplete: Vec::new(),
                silent: 0,
            });
        }
        self.open.retain(|o| !changed.contains(&o.domain));
        self.again.retain(|o| !changed.contains(&o.domain));
        let domains = &self.domains;
        let has = |o: &Open| domains.iter().any(|d| d.name == o.domain);
        self.open.retain(has);
        self.again.retain(has);
    }

    /// What was found in a domain is not confirmed from now on.
    fn doubt(&mut self, now: u64, at: usize) {
        let mut doubted = Vec::new();
        for f in &mut self.domains[at].found {
            if f.unconfirmed_since.is_none() {
                f.unconfirmed_since = Some(now);
                doubted.push(f.clone());
            }
        }
        for f in doubted {
            self.tell(UnicastEvent::Updated(f));
        }
    }

    /// Bounded: whoever takes no events reads the list.
    fn tell(&mut self, event: UnicastEvent) {
        if self.events.len() >= self.limits.max_events {
            self.events.clear();
            self.events.push_back(UnicastEvent::EventsDropped);
        }
        self.events.push_back(event);
    }

    /// The next question to put at `now`, if one is due. `random` gives
    /// numbers that nobody can guess (the system's).
    pub fn poll_ask(&mut self, now: u64, random: &mut dyn FnMut() -> u16) -> Option<Ask> {
        self.handle_timeout(now);
        if self.open.len() >= self.limits.at_once {
            return None;
        }
        let again = (self.again.iter()).position(|o| !self.is_open(&o.question.name));
        if let Some(o) = again.and_then(|at| self.again.remove(at)) {
            return Some(self.put(now, o, random));
        }
        for at in 0..self.domains.len() {
            let d = &mut self.domains[at];
            let name = d.name.clone();
            if d.servers.is_empty() {
                continue;
            }
            if d.round.is_none() && now >= d.next_at {
                let list = Question::new(d.service.browse_name().clone(), TYPE_PTR);
                d.round = Some(Round {
                    queue: [list].into(),
                    ..Round::default()
                });
            }
            while let Some((question, server)) = self.next_question(at) {
                let Some(server) = server else {
                    // (A host that no server here may be asked about: it
                    // has no address.)
                    self.end_rounds(now);
                    continue;
                };
                let o = Open {
                    id: AskId(0),
                    number: 0,
                    domain: name,
                    question,
                    server,
                    addr: self.domains[at].servers[server],
                    over_tcp: false,
                    plain: false,
                    tries: 1,
                    until: 0,
                };
                return Some(self.put(now, o, random));
            }
        }
        None
    }

    /// Takes the next question of a domain that may be put now, with the
    /// server for it; `None` for the server: none may be asked.
    fn next_question(&mut self, at: usize) -> Option<(Question, Option<usize>)> {
        let round = self.domains[at].round.as_ref()?;
        let (place, from) = (self.askable(round)?, round.server);
        let round = self.domains[at].round.as_mut()?;
        let question = round.queue.remove(place)?;
        let server = self.server_for(&self.domains[at], from, &question.name);
        if server.is_some() {
            self.domains[at].round.as_mut()?.open += 1;
        }
        Some((question, server))
    }

    /// Whether a question about this name is open. No second one is asked
    /// meanwhile: each more would give whoever guesses another chance.
    fn is_open(&self, name: &Name) -> bool {
        self.open.iter().any(|o| o.question.name == *name)
    }

    /// The first question of a round that may be asked now.
    fn askable(&self, round: &Round) -> Option<usize> {
        round.queue.iter().position(|q| !self.is_open(&q.name))
    }

    fn put(&mut self, now: u64, mut o: Open, random: &mut dyn FnMut() -> u16) -> Ask {
        self.next += 1;
        o.id = AskId(self.next);
        o.number = random();
        o.until = now.saturating_add(self.limits.answer_within);
        let mut message = Message::query([o.question.clone()].into());
        message.id = o.number;
        message.recursion_desired = true;
        message.edns = (!o.plain).then(|| Edns::new(UDP_PAYLOAD));
        let ask = Ask {
            id: o.id,
            server: o.addr,
            over_tcp: o.over_tcp,
            // (One name that was read or checked is always written.)
            query: message.write().unwrap_or_default(),
        };
        self.open.push(o);
        ask
    }

    /// A message that came for this question from `from`. `false`: it is no
    /// answer to it, and the real one is still waited for.
    pub fn answer(&mut self, now: u64, id: AskId, from: SocketAddr, bytes: &[u8]) -> bool {
        let Some(at) = self.open.iter().position(|o| o.id == id) else {
            return false;
        };
        let o = &self.open[at];
        let Ok(message) = Message::parse(bytes) else {
            return false;
        };
        let [question] = message.questions.as_slice() else {
            return false;
        };
        let repeats = question.name == o.question.name
            && question.record_type == o.question.record_type
            && question.class == o.question.class;
        if from != o.addr
            || !message.response
            || message.opcode != 0
            || message.id != o.number
            || !repeats
        {
            return false;
        }
        let mut o = self.open.swap_remove(at);
        let more = message.edns.as_ref().map_or(0, |e| e.extended_rcode);
        match message.rcode {
            _ if more != 0 => self.no_answer(o),
            // It does not know the OPT record (RFC 6891 §7).
            1 if !o.plain => {
                o.plain = true;
                self.again.push_back(o);
            }
            0 if message.truncated && !o.over_tcp => {
                o.over_tcp = true;
                self.again.push_back(o);
            }
            0 if message.truncated => self.no_answer(o),
            // "No such name" is an answer.
            0 | 3 => self.answered(&o, &message),
            _ => self.no_answer(o),
        }
        self.end_rounds(now);
        true
    }

    /// The question could not be put, or its connection ended.
    pub fn failed(&mut self, now: u64, id: AskId) {
        if let Some(at) = self.open.iter().position(|o| o.id == id) {
            let o = self.open.swap_remove(at);
            self.no_answer(o);
            self.end_rounds(now);
        }
    }

    /// Lets time pass: questions whose answer did not come are asked again.
    pub fn handle_timeout(&mut self, now: u64) {
        while let Some(at) = self.open.iter().position(|o| now >= o.until) {
            let o = self.open.swap_remove(at);
            self.no_answer(o);
        }
        self.end_rounds(now);
    }

    /// When to call [`poll_ask`](Self::poll_ask) next, if nothing comes.
    pub fn next_deadline(&self, now: u64) -> Option<u64> {
        let room = self.open.len() < self.limits.at_once;
        let asks = self
            .domains
            .iter()
            .filter(|d| room && !d.servers.is_empty())
            .filter_map(|d| match &d.round {
                None => Some(d.next_at.max(now)),
                Some(r) => self.askable(r).map(|_| now),
            });
        let mut again = self.again.iter().filter(|_| room);
        let again = again
            .any(|o| !self.is_open(&o.question.name))
            .then_some(now);
        let open = self.open.iter().map(|o| o.until);
        asks.chain(again).chain(open).min()
    }

    /// The next thing that changed.
    pub fn poll_event(&mut self) -> Option<UnicastEvent> {
        self.events.pop_front()
    }

    /// How it stands with each domain.
    pub fn domains(&self) -> impl Iterator<Item = (&Name, DomainState)> {
        self.domains.iter().map(|d| (&d.name, d.state))
    }

    /// All that is found now.
    pub fn services(&self) -> impl Iterator<Item = &DomainService> {
        self.domains.iter().flat_map(|d| &d.found)
    }

    /// Those that are listed and not whole, by the last round.
    pub fn incomplete(&self) -> impl Iterator<Item = &Incomplete> {
        self.domains.iter().flat_map(|d| &d.incomplete)
    }

    /// Instances, addresses and TXT records left out at a bound.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// The same server once more, then the next; then nobody.
    fn no_answer(&mut self, mut o: Open) {
        let Some(at) = self.domains.iter().position(|d| d.name == o.domain) else {
            return;
        };
        let Some(place) = self.domains[at].round.as_ref().map(|r| r.server) else {
            return;
        };
        if o.tries < self.limits.tries && o.server >= place {
            o.tries += 1;
            self.again.push_back(o);
            return;
        }
        // (Another question may have found that server silent already.)
        let d = &self.domains[at];
        let next = self.server_for(d, (o.server + 1).max(place), &o.question.name);
        let next = next.map(|n| (n, d.servers[n]));
        let Some(round) = self.domains[at].round.as_mut() else {
            return;
        };
        if let Some((next, addr)) = next {
            round.server = next;
            (o.server, o.addr) = (next, addr);
            (o.tries, o.over_tcp, o.plain) = (1, false, false);
            self.again.push_back(o);
            return;
        }
        round.open -= 1;
        let name = &o.question.name;
        for l in &mut round.listed {
            l.unsure |= l.name == *name;
        }
        for h in &mut round.hosts {
            let v6 = usize::from(o.question.record_type == TYPE_AAAA);
            h.unsure[v6] |= h.name == *name;
        }
    }

    fn answered(&mut self, o: &Open, message: &Message) {
        let limits = &self.limits;
        let Some(d) = self.domains.iter_mut().find(|d| d.name == o.domain) else {
            return;
        };
        let (parent, Some(round)) = (d.service.instance_parent(), d.round.as_mut()) else {
            return;
        };
        round.open -= 1;
        let answers = message.answers.iter().filter(|r| o.question.answered_by(r));
        for r in answers.clone() {
            round.ttl = Some(round.ttl.map_or(r.ttl, |t| t.min(r.ttl)));
        }
        if o.question.record_type == TYPE_PTR {
            round.list_from = Some(o.addr);
        }
        for r in answers {
            match &r.data {
                RecordData::Ptr(name) => {
                    if !name.is_instance_of(parent) || round.listed.iter().any(|l| l.name == *name)
                    {
                        continue;
                    }
                    if round.listed.len() >= limits.max_instances {
                        self.dropped += 1;
                        continue;
                    }
                    round.listed.push(Listed {
                        name: name.clone(),
                        srv: None,
                        txt: None,
                        unsure: false,
                    });
                    for kind in [TYPE_SRV, TYPE_TXT] {
                        round.queue.push_back(Question::new(name.clone(), kind));
                    }
                }
                RecordData::Srv {
                    priority,
                    port,
                    target,
                    ..
                } => {
                    // (A host of "." says that the service is not there,
                    // RFC 2782.)
                    let l = round.listed.iter_mut().find(|l| l.name == r.name);
                    let Some(l) = l.filter(|_| *port != 0 && !target.is_root()) else {
                        continue;
                    };
                    if l.srv.as_ref().is_none_or(|(best, ..)| priority < best) {
                        l.srv = Some((*priority, *port, target.clone()));
                    }
                }
                RecordData::Txt(txt) => {
                    let size: usize = txt.strings().map(|s| s.len() + 1).sum();
                    let l = round.listed.iter_mut().find(|l| l.name == r.name);
                    match l {
                        Some(l) if l.txt.is_none() && size <= limits.max_txt_len => {
                            l.txt = Some(txt.clone());
                        }
                        Some(l) if l.txt.is_none() => self.dropped += 1,
                        _ => {}
                    }
                }
                RecordData::A(_) | RecordData::Aaaa(_) => {
                    let ip = match r.data {
                        RecordData::A(ip) => IpAddr::V4(ip),
                        RecordData::Aaaa(ip) => IpAddr::V6(ip),
                        _ => continue,
                    };
                    let host = round.hosts.iter_mut().find(|h| h.name == r.name);
                    let Some(host) = host.filter(|h| is_a_host(ip) && !h.addresses.contains(&ip))
                    else {
                        continue;
                    };
                    if host.addresses.len() >= limits.max_addresses {
                        self.dropped += 1;
                    } else {
                        host.addresses.push(ip);
                    }
                }
                _ => {}
            }
        }
        if o.question.record_type == TYPE_SRV {
            let l = round.listed.iter().find(|l| l.name == o.question.name);
            let host = l.and_then(|l| l.srv.as_ref()).map(|(.., host)| host);
            if let Some(host) = host.filter(|h| !round.hosts.iter().any(|o| o.name == **h)) {
                for kind in [TYPE_A, TYPE_AAAA] {
                    round.queue.push_back(Question::new(host.clone(), kind));
                }
                round.hosts.push(Host {
                    name: host.clone(),
                    addresses: Vec::new(),
                    unsure: [false; 2],
                });
            }
        }
    }

    /// Ends every round that has nothing more to ask, and tells what
    /// changed.
    fn end_rounds(&mut self, now: u64) {
        for at in 0..self.domains.len() {
            let limits = &self.limits;
            let d = &mut self.domains[at];
            let over = |r: &Round| r.queue.is_empty() && r.open == 0;
            let Some(round) = d.round.take_if(|r| over(r)) else {
                continue;
            };
            let Some(server) = round.list_from else {
                d.state = DomainState::Silent;
                let longer = 1u64 << d.silent.min(16);
                let wait = limits.after_silence.saturating_mul(longer);
                d.next_at = now.saturating_add(wait.min(limits.max_silence));
                d.silent = d.silent.saturating_add(1);
                self.doubt(now, at);
                continue;
            };
            d.silent = 0;
            // (No record says how long: there is none.)
            let ttl = round.ttl.map_or(limits.latest, |s| u64::from(s) * 1_000);
            d.next_at = now.saturating_add(ttl.clamp(limits.soonest, limits.latest));
            let mut found = Vec::new();
            let mut incomplete = Vec::new();
            for l in round.listed {
                let host = l
                    .srv
                    .as_ref()
                    .and_then(|(.., name)| round.hosts.iter().find(|h| h.name == *name));
                let silent = host.map_or([false; 2], |h| h.unsure);
                let unsure = l.unsure || silent != [false; 2];
                let mut addresses = host.map(|h| h.addresses.clone()).unwrap_or_default();
                let before = d.found.iter().find(|f| f.name == l.name && unsure);
                // Some servers fail for IPv6 only (RFC 4074): that holds back
                // nothing else. What was known of it stays beside the rest.
                if !addresses.is_empty() {
                    let same = |f: &&DomainService| host.is_some_and(|h| h.name == f.host);
                    let old = before.filter(same).into_iter().flat_map(|f| &f.addresses);
                    for a in old.filter(|a| silent[usize::from(a.is_ipv6())]) {
                        // (One it says now as well is there already.)
                        if addresses.contains(a) {
                            continue;
                        }
                        if addresses.len() < limits.max_addresses {
                            addresses.push(*a);
                        } else {
                            self.dropped += 1;
                        }
                    }
                }
                addresses.sort_unstable();
                addresses.dedup();
                let whole = match (l.srv, l.txt) {
                    (None, _) => Err(Missing::Srv),
                    (_, None) => Err(Missing::Txt),
                    _ if addresses.is_empty() => Err(Missing::Address),
                    (Some((_, port, host)), Some(txt)) => {
                        let label = l.name.first_label().unwrap_or(&[]);
                        Ok(DomainService {
                            instance: String::from_utf8_lossy(label).into_owned(),
                            name: l.name.clone(),
                            domain: d.name.clone(),
                            host,
                            addresses,
                            port,
                            txt,
                            server,
                            unconfirmed_since: None,
                        })
                    }
                };
                match (before, whole) {
                    (_, Ok(service)) => found.push(service),
                    // Of one that is listed, and of which nobody answered
                    // about something it needs, what was known stays, not
                    // confirmed.
                    (Some(before), Err(_)) => {
                        let mut before = before.clone();
                        before.unconfirmed_since.get_or_insert(now);
                        found.push(before);
                    }
                    (None, Err(missing)) => incomplete.push(Incomplete {
                        name: l.name,
                        missing,
                    }),
                }
            }
            let mut events = Vec::new();
            for f in &d.found {
                if !found.iter().any(|new| new.name == f.name) {
                    let (name, domain) = (f.name.clone(), d.name.clone());
                    events.push(UnicastEvent::Lost { name, domain });
                }
            }
            for new in &found {
                match d.found.iter().find(|f| f.name == new.name) {
                    None => events.push(UnicastEvent::Found(new.clone())),
                    Some(old) if old != new => events.push(UnicastEvent::Updated(new.clone())),
                    Some(_) => {}
                }
            }
            d.state = match (found.len(), incomplete.len()) {
                (0, 0) => DomainState::Nothing,
                (0, n) => DomainState::Incomplete(n),
                (n, _) => DomainState::Has(n),
            };
            (d.found, d.incomplete) = (found, incomplete);
            for event in events {
                self.tell(event);
            }
        }
    }
}

/// A name as [`Name::new`] reads it.
fn text(name: &Name) -> String {
    alloc::format!("{name}")
}
