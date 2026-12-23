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
//!   [`UnicastLimits::latest`].
//! * A list that came says who has gone. When no server answers, what was
//!   found stays until its records end.
//! * A name that means something on this network only (`studio.home.arpa`,
//!   `corp.internal`, `lan`) is not asked of a server on the internet, and
//!   one under `local` of none: see [`UnicastBrowser::ask_private_names_anywhere`].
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
    /// Servers used, the first ones given. Default 3.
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
    /// The least time between two rounds. Default 30,000.
    pub soonest: u64,
    /// The most, and the time when there is none. Default 300,000.
    pub latest: u64,
    /// The time until the next round when no server answered. Default
    /// 5,000: a computer may start before its network. Twice as long after
    /// each more such round.
    pub after_silence: u64,
    /// The most that grows to. Default 60,000.
    pub max_silence: u64,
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
        }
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
}

/// What a round changed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnicastEvent {
    /// New.
    Found(DomainService),
    /// Something of it is another.
    Updated(DomainService),
    /// It is in the domain's list no more, or its records ended, or the
    /// domain is not browsed any more.
    Lost {
        /// Its full name.
        name: Name,
    },
}

/// How it stands with a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DomainState {
    /// The first round is not over.
    Asking,
    /// The last round found so many.
    Has(usize),
    /// A server said that there is none.
    None,
    /// No server answered in the last round.
    Silent,
    /// Not asked: its name means something on this network only, and all
    /// the servers are on the internet.
    Kept,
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
    unsure: bool,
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
    service: ServiceType,
    state: DomainState,
    round: Option<Round>,
    next_at: u64,
    found: Vec<DomainService>,
    /// Rounds without any answer, in a row.
    silent: u32,
    /// Until when what was found stands with no server answering.
    stands_until: u64,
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
    servers: Vec<SocketAddr>,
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
/// asked of it does not go to the internet by itself. (Where it passes a
/// question on to is not known here.)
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
/// Appendix G).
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
    one || ends_in(name, &["home", "arpa"]) || ENDS.iter().any(|end| ends_in(name, &[end]))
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
    pub fn new(service: &str, limits: UnicastLimits) -> Self {
        UnicastBrowser {
            service: service.into(),
            limits,
            servers: Vec::new(),
            domains: Vec::new(),
            open: Vec::new(),
            again: VecDeque::new(),
            next: 0,
            events: VecDeque::new(),
            dropped: 0,
            anywhere: false,
        }
    }

    /// Whether names of a private network may be asked of servers on the
    /// internet too: `true` for a person who named both the server and the
    /// domain. Off by default, or a laptop that has its office's domain and
    /// a public resolver would tell that resolver what it looks for there.
    /// To be set before [`set_network`](Self::set_network).
    pub fn ask_private_names_anywhere(&mut self, yes: bool) {
        self.anywhere = yes;
    }

    /// Whether a server may be asked about a name.
    fn may_ask(&self, server: SocketAddr, name: &Name) -> bool {
        // (`local` is multicast DNS's, RFC 6762 §3: a record can name a host
        // under it all the same.)
        !ends_in(name, &["local"]) && (self.anywhere || is_near(server.ip()) || !is_private(name))
    }

    /// The first server from `from` on that may be asked about a name.
    fn server_for(&self, from: usize, name: &Name) -> Option<usize> {
        let after = self.servers.iter().enumerate().skip(from);
        let mut may = after.filter(|(_, s)| self.may_ask(**s, name));
        may.next().map(|(at, _)| at)
    }

    /// The servers and domains the network has now. What did not change
    /// goes on; a new server, or a new domain, is asked at once. `local` and
    /// what is under it is left out: that is multicast DNS's (RFC 6762 §3).
    pub fn set_network(&mut self, now: u64, servers: &[SocketAddr], domains: &[Name]) {
        let mut some: Vec<SocketAddr> = Vec::new();
        for s in servers {
            if !some.contains(s) && some.len() < self.limits.max_servers {
                some.push(*s);
            }
        }
        let moved = some != self.servers;
        self.servers = some;
        let mut wanted: Vec<Name> = Vec::new();
        for d in domains {
            let last = d.labels().last();
            let local = last.is_none_or(|l| l.eq_ignore_ascii_case(b"local"));
            if !local && !wanted.contains(d) && wanted.len() < self.limits.max_domains {
                wanted.push(d.clone());
            }
        }
        for d in core::mem::take(&mut self.domains) {
            if wanted.contains(&d.name) {
                self.domains.push(d);
            } else {
                for f in d.found {
                    self.events.push_back(UnicastEvent::Lost { name: f.name });
                }
            }
        }
        for name in wanted {
            if self.domains.iter().any(|d| d.name == name) {
                continue;
            }
            // (A domain the two together are too long for has none.)
            let Ok(service) = ServiceType::new(&self.service, &text(&name)) else {
                continue;
            };
            self.domains.push(Domain {
                name,
                service,
                state: DomainState::Asking,
                round: None,
                next_at: now,
                found: Vec::new(),
                silent: 0,
                stands_until: 0,
            });
        }
        if moved {
            self.open.clear();
            self.again.clear();
            for d in &mut self.domains {
                d.round = None;
                d.next_at = now;
            }
        }
        let domains = &self.domains;
        let has = |o: &Open| domains.iter().any(|d| d.name == o.domain);
        self.open.retain(has);
        self.again.retain(has);
    }

    /// The next question to put at `now`, if one is due. `random` gives
    /// numbers that nobody can guess (the system's).
    pub fn poll_ask(&mut self, now: u64, random: &mut dyn FnMut() -> u16) -> Option<Ask> {
        self.handle_timeout(now);
        if self.servers.is_empty() || self.open.len() >= self.limits.at_once {
            return None;
        }
        let again = (self.again.iter()).position(|o| !self.is_open(&o.question.name));
        if let Some(o) = again.and_then(|at| self.again.remove(at)) {
            return Some(self.put(now, o, random));
        }
        for at in 0..self.domains.len() {
            let d = &mut self.domains[at];
            let name = d.name.clone();
            if d.round.is_none() && now >= d.next_at {
                let Some(server) = self.server_for(0, &name) else {
                    // (Another server, and it is looked at again.)
                    let d = &mut self.domains[at];
                    d.state = DomainState::Kept;
                    d.next_at = u64::MAX;
                    for f in d.found.drain(..) {
                        self.events.push_back(UnicastEvent::Lost { name: f.name });
                    }
                    continue;
                };
                let d = &mut self.domains[at];
                let list = Question::new(d.service.browse_name().clone(), TYPE_PTR);
                d.round = Some(Round {
                    queue: [list].into(),
                    server,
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
                    addr: self.servers[server],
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
        let server = self.server_for(from, &question.name);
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
        o.until = now + self.limits.answer_within;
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
        for d in &mut self.domains {
            if d.state == DomainState::Silent && now >= d.stands_until {
                for f in d.found.drain(..) {
                    self.events.push_back(UnicastEvent::Lost { name: f.name });
                }
            }
        }
        self.end_rounds(now);
    }

    /// When to call [`poll_ask`](Self::poll_ask) next, if nothing comes.
    pub fn next_deadline(&self, now: u64) -> Option<u64> {
        if self.servers.is_empty() {
            return None;
        }
        let room = self.open.len() < self.limits.at_once;
        let asks = self
            .domains
            .iter()
            .filter(|_| room)
            .filter_map(|d| match &d.round {
                None => Some(d.next_at.max(now)),
                Some(r) => self.askable(r).map(|_| now),
            });
        let mut again = self.again.iter().filter(|_| room);
        let again = again
            .any(|o| !self.is_open(&o.question.name))
            .then_some(now);
        let stands = self
            .domains
            .iter()
            .filter(|d| d.state == DomainState::Silent && !d.found.is_empty())
            .map(|d| d.stands_until);
        let open = self.open.iter().map(|o| o.until);
        asks.chain(again).chain(stands).chain(open).min()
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

    /// Instances, addresses and TXT records left out at a bound.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// The same server once more, then the next; then nobody.
    fn no_answer(&mut self, mut o: Open) {
        let Some(round) = self
            .domains
            .iter_mut()
            .find(|d| d.name == o.domain)
            .and_then(|d| d.round.as_mut())
        else {
            return;
        };
        if o.tries < self.limits.tries && o.server >= round.server {
            o.tries += 1;
            self.again.push_back(o);
            return;
        }
        // (Another question may have found that server silent already.)
        let next = (o.server + 1).max(round.server);
        let next = self.server_for(next, &o.question.name);
        let round = self
            .domains
            .iter_mut()
            .find(|d| d.name == o.domain)
            .and_then(|d| d.round.as_mut());
        let Some(round) = round else { return };
        if let Some((next, addr)) = next.and_then(|n| Some((n, self.servers.get(n)?))) {
            round.server = next;
            o.server = next;
            o.addr = *addr;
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
            h.unsure |= h.name == *name;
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
        let answers = message
            .answers
            .iter()
            .filter(|r| o.question.answered_by(r) && r.ttl > 0);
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
                    unsure: false,
                });
            }
        }
    }

    /// Ends every round that has nothing more to ask, and tells what
    /// changed.
    fn end_rounds(&mut self, now: u64) {
        let limits = &self.limits;
        for d in &mut self.domains {
            let over = |r: &Round| r.queue.is_empty() && r.open == 0;
            let Some(round) = d.round.take_if(|r| over(r)) else {
                continue;
            };
            let Some(server) = round.list_from else {
                // Nobody answered: what was found stands for a while.
                d.state = DomainState::Silent;
                let longer = 1u64 << d.silent.min(16);
                let wait = limits.after_silence.saturating_mul(longer);
                d.next_at = now + wait.min(limits.max_silence);
                d.silent += 1;
                continue;
            };
            d.silent = 0;
            let mut found = Vec::new();
            for l in round.listed {
                let host = l
                    .srv
                    .as_ref()
                    .and_then(|(.., name)| round.hosts.iter().find(|h| h.name == *name));
                let unsure = l.unsure || host.is_some_and(|h| h.unsure);
                let addresses = host.map(|h| h.addresses.clone()).unwrap_or_default();
                let whole = match (l.srv, l.txt) {
                    (Some((_, port, host)), Some(txt)) if !addresses.is_empty() => {
                        let mut addresses = addresses;
                        addresses.sort_unstable();
                        let label = l.name.first_label().unwrap_or(&[]);
                        Some(DomainService {
                            instance: String::from_utf8_lossy(label).into_owned(),
                            name: l.name.clone(),
                            domain: d.name.clone(),
                            host,
                            addresses,
                            port,
                            txt,
                            server,
                        })
                    }
                    _ => None,
                };
                // Of one that is listed and of which not all was answered,
                // what was known stays.
                let before = || d.found.iter().find(|f| f.name == l.name).cloned();
                let service = if unsure { before().or(whole) } else { whole };
                found.extend(service);
            }
            for f in &d.found {
                if !found.iter().any(|new| new.name == f.name) {
                    let name = f.name.clone();
                    self.events.push_back(UnicastEvent::Lost { name });
                }
            }
            for new in &found {
                match d.found.iter().find(|f| f.name == new.name) {
                    None => self.events.push_back(UnicastEvent::Found(new.clone())),
                    Some(old) if old != new => {
                        self.events.push_back(UnicastEvent::Updated(new.clone()));
                    }
                    Some(_) => {}
                }
            }
            d.found = found;
            d.state = match d.found.len() {
                0 => DomainState::None,
                n => DomainState::Has(n),
            };
            let ttl = round.ttl.map_or(limits.latest, |s| u64::from(s) * 1_000);
            d.next_at = now + ttl.clamp(limits.soonest, limits.latest);
            d.stands_until = now + ttl.clamp(2 * limits.latest, 3_600_000.max(2 * limits.latest));
        }
    }
}

/// A name as [`Name::new`] reads it.
fn text(name: &Name) -> String {
    alloc::format!("{name}")
}
