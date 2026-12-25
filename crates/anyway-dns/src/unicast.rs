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
//!   is told, all at once: so a caller that takes the best has them all to
//!   choose from. Of a round that takes longer than one answer may (somebody
//!   is silent), each that is whole is told as it comes.
//! * A list is asked for again when it is due, whether all in it were asked
//!   about or not. What is being asked about then goes on, and of the others
//!   those who have waited longest come first. So names that are dead, or a
//!   server that is slow, keep nobody out for ever.
//! * An answer is believed about the name and type that were asked, and
//!   about nothing else: what a server adds unasked is asked for by itself.
//! * One question about a name is open at a time.
//! * A question that gets no answer within [`UnicastLimits::answer_within`]
//!   is asked again, then of the next server, at the end of those before it
//!   that were not asked. One whose answer was cut short is asked over TCP.
//! * The next round is due when the shortest-lived record of this one
//!   ends, not sooner than [`UnicastLimits::soonest`] nor later than
//!   [`UnicastLimits::latest`]. A time to live of 0 says "for this answer
//!   only" (RFC 1035 §3.2.1; dnsmasq gives it to all its own names), and
//!   not, as in multicast DNS, that it is gone: the record counts, and is
//!   asked for again after `soonest`.
//! * A list that came says who has gone. While no server answers, or there
//!   is none, or a record of the list cannot be read, what was found stays
//!   and is marked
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
    self, Edns, Message, Question, Record, RecordData, Txt, TYPE_A, TYPE_AAAA, TYPE_PTR, TYPE_SRV,
    TYPE_TXT,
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

/// So many questions for one type that a server answers with an error, one
/// after the other, are its own fault and not the names'.
const ERRORS: usize = 16;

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
    /// of its domain answers any more, or there are others now, or none; or
    /// it is missing from a list that could not be read whole.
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
    /// A question about it got no answer.
    unsure: bool,
    /// Questions about it that are not settled: answered, or given up.
    left: u8,
    /// The first of them was put.
    begun: bool,
    /// A server that might know was not asked: it comes first next time.
    passed_over: bool,
    /// It was looked at when nothing more was to be learned about it.
    told: bool,
}

#[derive(Debug, Clone)]
struct Host {
    name: Name,
    addresses: Vec<IpAddr>,
    /// Nobody answered about its IPv4, or its IPv6 addresses.
    unsure: [bool; 2],
    /// Nobody said anything about one of the two.
    silent: bool,
    /// Questions about it that are not settled.
    left: u8,
    /// What is known of it is from the round before.
    old: bool,
}

impl Host {
    fn new(name: Name) -> Host {
        Host {
            name,
            addresses: Vec::new(),
            unsure: [false; 2],
            silent: false,
            left: 2,
            old: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Round {
    /// The place of the server asked now.
    server: usize,
    /// Who gave the list.
    list_from: Option<SocketAddr>,
    /// Nobody gave one.
    no_list: bool,
    /// The one before ended because its list was due: what it was asking
    /// about goes on in this one.
    cut: bool,
    /// Something was asked since the list came. Before that a round is not
    /// ended, or with short limits it would ask for lists and nothing else.
    asked: bool,
    queue: VecDeque<Question>,
    open: usize,
    listed: Vec<Listed>,
    hosts: Vec<Host>,
    ttl: Option<u32>,
    /// From when on each that is whole is told by itself.
    tell_at: u64,
    /// When the list came.
    list_at: u64,
    /// When it is due again, whether all were asked about or not.
    until: u64,
    /// A record of the list could not be read: who is not in it may be there.
    part: bool,
    /// Who is not in the list any more was told.
    gone_told: bool,
}

impl Round {
    /// The next one, begun because the list is due before all were asked about.
    /// Those that are being asked about are kept, and their questions, or
    /// where answers are slow nobody would ever be whole.
    fn go_on(self, list: Question, tell_at: u64) -> Round {
        let on = |l: &&Listed| l.begun && !self.is_settled(l);
        let listed: Vec<Listed> = self.listed.iter().filter(on).cloned().collect();
        let mut next = Round {
            cut: true,
            queue: self.queue,
            open: self.open,
            hosts: self.hosts,
            listed,
            ttl: self.ttl,
            tell_at,
            until: u64::MAX,
            ..Round::default()
        };
        next.hosts.iter_mut().for_each(|h| h.old = true);
        next.keep_listed();
        next.queue.push_front(list);
        next
    }

    /// Leaves out the hosts and questions of those that are listed no more.
    fn keep_listed(&mut self) {
        let listed = &self.listed;
        self.hosts.retain(|h| {
            let of = |l: &Listed| l.srv.as_ref().is_some_and(|(.., host)| *host == h.name);
            listed.iter().any(of)
        });
        let queue = core::mem::take(&mut self.queue);
        self.queue = queue.into_iter().filter(|q| self.is_about(q)).collect();
    }

    /// Whether a question is about one that is listed, or its host.
    fn is_about(&self, question: &Question) -> bool {
        match question.record_type {
            TYPE_SRV | TYPE_TXT => self.listed.iter().any(|l| l.name == question.name),
            _ => self.hosts.iter().any(|h| h.name == question.name),
        }
    }

    /// The place of the question for the list, while that is still to be put.
    fn list_waits(&self) -> Option<usize> {
        self.queue.iter().position(|q| q.record_type == TYPE_PTR)
    }

    /// Whether an instance would not be found without an answer to this: a
    /// host that has an address is, without the other family's.
    fn needs(&self, question: &Question) -> bool {
        let host = self.hosts.iter().find(|h| h.name == question.name);
        let is_address = matches!(question.record_type, TYPE_A | TYPE_AAAA);
        !is_address || host.is_some_and(|h| h.addresses.is_empty())
    }

    /// When to ask for the list again: when the shortest-lived record ends,
    /// within the limits. No record says how long: there is none. One that
    /// could not be read may be anything: soon.
    fn due(&self, limits: &UnicastLimits) -> u64 {
        let ttl = self.ttl.map_or(limits.latest, |s| u64::from(s) * 1_000);
        let ttl = if self.part { 0 } else { ttl };
        let after = ttl.clamp(limits.soonest, limits.latest);
        self.list_at.saturating_add(after)
    }

    /// A question is answered, or given up (`unsure`).
    fn settle(&mut self, question: &Question, unsure: bool) {
        for l in &mut self.listed {
            if l.name == question.name && matches!(question.record_type, TYPE_SRV | TYPE_TXT) {
                l.left = l.left.saturating_sub(1);
                l.unsure |= unsure;
            }
        }
        for h in &mut self.hosts {
            if h.name == question.name && matches!(question.record_type, TYPE_A | TYPE_AAAA) {
                h.left = h.left.saturating_sub(1);
                h.unsure[usize::from(question.record_type == TYPE_AAAA)] |= unsure;
            }
        }
    }

    /// Nobody said anything to this question: what else there is to ask about
    /// an instance is given up, or many that are dead would hold back all
    /// others. A host's IPv6 addresses are asked for all the same, once: some
    /// servers are silent about the family that a host does not have.
    fn give_up(&mut self, question: &Question) {
        let name = &question.name;
        if matches!(question.record_type, TYPE_A | TYPE_AAAA) {
            let host = self.hosts.iter_mut().find(|h| h.name == *name);
            host.into_iter().for_each(|h| h.silent = true);
            return;
        }
        while let Some(at) = self.queue.iter().position(|q| q.name == *name) {
            if let Some(question) = self.queue.remove(at) {
                self.settle(&question, true);
            }
        }
    }

    /// An instance, or those at a host, of this name.
    fn pass_over(&mut self, name: &Name) {
        for l in &mut self.listed {
            let at = l.srv.as_ref().is_some_and(|(.., host)| host == name);
            l.passed_over |= at || l.name == *name;
        }
    }

    fn host_of(&self, l: &Listed) -> Option<&Host> {
        let (.., name) = l.srv.as_ref()?;
        self.hosts.iter().find(|h| h.name == *name)
    }

    /// Whether nothing more is to be learned about it.
    fn is_settled(&self, l: &Listed) -> bool {
        l.left == 0 && self.host_of(l).is_none_or(|h| h.left == 0)
    }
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
    /// Since when each that is listed waits to be asked about: when it was
    /// listed first, or nothing more was to be learned about it.
    /// And whether it was passed over last time.
    waits: Vec<(Name, u64, bool)>,
    /// The servers that were asked for the IPv6 addresses of a host that has
    /// others, and whether they ever answered such a question.
    v6: Vec<(usize, bool)>,
    /// How many questions for records of a type a server answered with an
    /// error, one after the other.
    errors: Vec<(usize, u16, usize)>,
}

impl Domain {
    /// The question for its list.
    fn list(&self) -> Question {
        Question::new(self.service.browse_name().clone(), TYPE_PTR)
    }

    /// Whether it is due, or being asked about, for longer than one answer
    /// may take.
    fn is_late(&self, now: u64, within: u64) -> bool {
        let at = match &self.round {
            Some(round) => round.tell_at,
            None => self.next_at.saturating_add(within),
        };
        !self.servers.is_empty() && now >= at
    }

    /// What a round knows of one that is listed. Of `before`, what was found
    /// earlier, stays what nobody answered about.
    fn judge(
        &self,
        l: &Listed,
        round: &Round,
        server: SocketAddr,
        no_txt: bool,
        max_addresses: usize,
        dropped: &mut u64,
    ) -> Result<DomainService, Missing> {
        let host = round.host_of(l);
        let silent = host.map_or([false; 2], |h| h.unsure);
        let mut addresses = host.map(|h| h.addresses.clone()).unwrap_or_default();
        let before = self.found.iter().find(|f| f.name == l.name);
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
                if addresses.len() < max_addresses {
                    addresses.push(*a);
                } else {
                    *dropped += 1;
                }
            }
        }
        addresses.sort_unstable();
        addresses.dedup();
        let (_, port, host) = l.srv.clone().ok_or(Missing::Srv)?;
        let txt = match &l.txt {
            Some(txt) => txt.clone(),
            None if no_txt => Txt::default(),
            None => return Err(Missing::Txt),
        };
        if addresses.is_empty() {
            return Err(Missing::Address);
        }
        let label = l.name.first_label().unwrap_or(&[]);
        Ok(DomainService {
            instance: String::from_utf8_lossy(label).into_owned(),
            name: l.name.clone(),
            domain: self.name.clone(),
            host,
            addresses,
            port,
            txt,
            server,
            unconfirmed_since: None,
        })
    }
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
    /// The servers that did not answer it.
    failed: Vec<usize>,
    /// It is back at one that others were asked instead of.
    back: bool,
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
    /// Whose turn it is, where a domain takes long.
    turn: usize,
    next: u64,
    events: VecDeque<UnicastEvent>,
    dropped: u64,
    anywhere: bool,
    no_txt: bool,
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
    /// Only those of a subtype (RFC 6763 §7.1): with its whole name,
    /// `_ravenna_session._sub._rtsp._tcp`.
    pub fn new(service: &str, limits: UnicastLimits) -> Result<Self, UnicastError> {
        service_type(service, "example").ok_or(UnicastError::BadService)?;
        limits.check()?;
        Ok(UnicastBrowser {
            service: service.into(),
            limits,
            domains: Vec::new(),
            open: Vec::new(),
            again: VecDeque::new(),
            turn: 0,
            next: 0,
            events: VecDeque::new(),
            dropped: 0,
            anywhere: false,
            no_txt: false,
        })
    }

    /// Whether TXT records are left out: not asked for, each instance's being
    /// empty, and none the less whole without. For a service that says
    /// nothing in it, whose zones may have none, though RFC 6763 §6 asks for
    /// it. Off by default: one without is a zone half made
    /// ([`Missing::Txt`]). To be set before
    /// [`set_network`](Self::set_network).
    pub fn leave_txt_out(&mut self, yes: bool) {
        self.no_txt = yes;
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
                    d.v6.clear();
                    d.errors.clear();
                    self.doubt(now, at);
                    changed.push(name);
                }
                continue;
            }
            // (A domain the two together are too long for has none.)
            let Some(service) = service_type(&self.service, &text(&name)) else {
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
                waits: Vec::new(),
                v6: Vec::new(),
                errors: Vec::new(),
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
        // A list that is due comes before what else is asked meanwhile.
        let due = |d: &Domain| {
            d.round
                .as_ref()
                .is_some_and(|r| r.cut && r.list_waits().is_some())
        };
        if let Some(at) = self.domains.iter().position(due) {
            return self.ask_of(at, now, random);
        }
        let again = (self.again.iter()).position(|o| !self.is_open(&o.question.name));
        if let Some(o) = again.and_then(|at| self.again.remove(at)) {
            return Some(self.put(now, o, random));
        }
        // One domain after the other; in turns where one takes long, or its
        // dead names would keep the others from ever being asked about.
        let count = self.domains.len();
        let within = self.limits.answer_within;
        let late = self.domains.iter().any(|d| d.is_late(now, within));
        let first = if late { self.turn } else { 0 };
        for n in 0..count {
            let at = (first + n) % count;
            if let Some(ask) = self.ask_of(at, now, random) {
                self.turn = (at + 1) % count;
                return Some(ask);
            }
        }
        None
    }

    /// The next question about a domain, if one may be put now.
    fn ask_of(&mut self, at: usize, now: u64, random: &mut dyn FnMut() -> u16) -> Option<Ask> {
        loop {
            let d = &mut self.domains[at];
            if d.servers.is_empty() {
                return None;
            }
            if d.round.is_none() && now >= d.next_at {
                d.round = Some(Round {
                    queue: [d.list()].into(),
                    tell_at: now.saturating_add(self.limits.answer_within),
                    until: u64::MAX,
                    ..Round::default()
                });
            }
            let (question, server, tries) = self.next_question(at)?;
            let Some(server) = server else {
                // (A host that no server here may be asked about: it has no
                // address. That may end the round when its list is due
                // again: the same domain once more.)
                self.end_rounds(now);
                continue;
            };
            let d = &self.domains[at];
            let o = Open {
                id: AskId(0),
                number: 0,
                domain: d.name.clone(),
                question,
                server,
                addr: d.servers[server],
                over_tcp: false,
                plain: false,
                failed: Vec::new(),
                back: false,
                tries,
                until: 0,
            };
            return Some(self.put(now, o, random));
        }
    }

    /// Takes the next question of a domain that may be put now, with the
    /// server for it (`None`: none may be asked) and which try it is.
    fn next_question(&mut self, at: usize) -> Option<(Question, Option<usize>, u32)> {
        let round = self.domains[at].round.as_ref()?;
        let (place, from) = (self.askable(round)?, round.server);
        let round = self.domains[at].round.as_mut()?;
        let question = round.queue.remove(place)?;
        let server = self.server_for(&self.domains[at], from, &question.name);
        let round = self.domains[at].round.as_mut()?;
        let mut tries = 1;
        match question.record_type {
            TYPE_SRV => {
                let l = round.listed.iter_mut().find(|l| l.name == question.name);
                l.into_iter().for_each(|l| l.begun = true);
            }
            TYPE_A | TYPE_AAAA => {
                let mut hosts = round.hosts.iter();
                if hosts.any(|h| h.silent && h.name == question.name) {
                    tries = self.limits.tries;
                }
            }
            _ => {}
        }
        if server.is_some() {
            round.open += 1;
        } else {
            round.settle(&question, false);
        }
        Some((question, server, tries))
    }

    /// Whether a question about this name is open. No second one is asked
    /// meanwhile: each more would give whoever guesses another chance.
    fn is_open(&self, name: &Name) -> bool {
        self.open.iter().any(|o| o.question.name == *name)
    }

    /// Whether a question is still open: its answer would be taken. Whoever
    /// puts the questions may close the socket of one that is not. (Its time
    /// may be over, or its domain or server another now.)
    pub fn awaits(&self, id: AskId) -> bool {
        self.open.iter().any(|o| o.id == id)
    }

    /// The first question of a round that may be asked now: the list, and
    /// nothing else until it has come.
    fn askable(&self, round: &Round) -> Option<usize> {
        if round.list_from.is_none() {
            return round.list_waits();
        }
        round.queue.iter().position(|q| !self.is_open(&q.name))
    }

    fn put(&mut self, now: u64, mut o: Open, random: &mut dyn FnMut() -> u16) -> Ask {
        let d = self.domains.iter_mut().find(|d| d.name == o.domain);
        if let Some(round) = d.and_then(|d| d.round.as_mut()) {
            round.asked = round.list_from.is_some();
        }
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
            _ if more != 0 => self.no_answer(o, false),
            // It does not know the OPT record (RFC 6891 §7).
            1 if !o.plain => {
                o.plain = true;
                self.again.push_back(o);
            }
            0 if message.truncated && !o.over_tcp => {
                o.over_tcp = true;
                self.again.push_back(o);
            }
            0 if message.truncated => self.no_answer(o, false),
            // "No such name" is an answer.
            0 | 3 => {
                let part = message.skipped > 0 && message::leaves_out(bytes, &o.question);
                self.answered(now, &o, &message, part);
            }
            _ => self.no_answer(o, false),
        }
        self.end_rounds(now);
        true
    }

    /// The question could not be put, or its connection ended.
    pub fn failed(&mut self, now: u64, id: AskId) {
        if let Some(at) = self.open.iter().position(|o| o.id == id) {
            let o = self.open.swap_remove(at);
            self.no_answer(o, false);
            self.end_rounds(now);
        }
    }

    /// Lets time pass: questions whose answer did not come are asked again.
    pub fn handle_timeout(&mut self, now: u64) {
        while let Some(at) = self.open.iter().position(|o| now >= o.until) {
            let o = self.open.swap_remove(at);
            self.no_answer(o, true);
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
        let rounds = self.domains.iter().filter_map(|d| d.round.as_ref());
        let rounds = rounds.filter(|r| r.list_from.is_some()).flat_map(|r| {
            let tell = (now < r.tell_at).then_some(r.tell_at);
            tell.into_iter().chain(r.asked.then_some(r.until))
        });
        asks.chain(again).chain(open).chain(rounds).min()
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

    /// The same server once more, then the next, at last those before it that
    /// were passed over; then nobody. `silent`: it said nothing at all, for
    /// as long as an answer is waited for.
    fn no_answer(&mut self, mut o: Open, silent: bool) {
        let Some(at) = self.domains.iter().position(|d| d.name == o.domain) else {
            return;
        };
        let d = &self.domains[at];
        let Some(round) = d.round.as_ref() else {
            return;
        };
        let place = round.server;
        if o.tries < self.limits.tries && (o.back || o.server >= place) {
            o.tries += 1;
            self.again.push_back(o);
            return;
        }
        o.failed.push(o.server);
        let mut left = (0..d.servers.len())
            .filter(|n| !o.failed.contains(n) && self.may_ask(d.servers[*n], &o.question.name));
        // (Another question may have found that server silent already.)
        let mut next = left.clone().find(|n| *n >= place);
        // Those behind may be dead, and the one before only have nothing to
        // say about the name that led to them.
        // (Not for IPv6 addresses beside others: some answer about none.)
        let needs = round.needs(&o.question);
        // (Nor of one that answers with errors only: where all do, that would
        // be three times the questions, at once, for somebody's servers.)
        let back = next.is_none();
        let kind = o.question.record_type;
        let mut passed_over = false;
        if back {
            next = left.find(|n| {
                let fails = |e: &(usize, u16, usize)| (e.0, e.1) == (*n, kind) && e.2 >= ERRORS;
                let error = d.errors.iter().any(fails);
                passed_over |= needs && error;
                !error && (needs || !d.v6.contains(&(*n, false)))
            });
        }
        let next = next.map(|n| (n, d.servers[n]));
        let d = &mut self.domains[at];
        if !silent {
            let mut known = d.errors.iter_mut();
            match known.find(|e| (e.0, e.1) == (o.server, kind)) {
                Some(e) => e.2 = e.2.saturating_add(1),
                None => d.errors.push((o.server, kind, 1)),
            }
        }
        if !needs && !d.v6.iter().any(|(n, _)| *n == o.server) {
            d.v6.push((o.server, false));
        }
        let Some(round) = d.round.as_mut() else {
            return;
        };
        if let Some((next, addr)) = next {
            // (Who gives this round's list is for the list to find out.)
            let is_list = o.question.record_type == TYPE_PTR;
            if !back && (is_list || round.list_from.is_some()) {
                round.server = next;
            }
            (o.server, o.addr, o.back) = (next, addr, back);
            (o.tries, o.over_tcp, o.plain) = (1, false, false);
            self.again.push_back(o);
            return;
        }
        round.open -= 1;
        round.no_list |= o.question.record_type == TYPE_PTR;
        if passed_over {
            round.pass_over(&o.question.name);
        }
        round.settle(&o.question, true);
        if silent {
            round.give_up(&o.question);
        }
    }

    fn answered(&mut self, now: u64, o: &Open, message: &Message, part: bool) {
        let kinds: &[u16] = if self.no_txt {
            &[TYPE_SRV]
        } else {
            &[TYPE_SRV, TYPE_TXT]
        };
        let limits = &self.limits;
        let Some(d) = self.domains.iter_mut().find(|d| d.name == o.domain) else {
            return;
        };
        let (parent, Some(round)) = (d.service.instance_parent(), d.round.as_mut()) else {
            return;
        };
        round.open -= 1;
        round.settle(&o.question, false);
        let answered = (o.server, o.question.record_type);
        d.errors.retain(|e| (e.0, e.1) != answered);
        if o.question.record_type == TYPE_AAAA && !d.v6.contains(&(o.server, true)) {
            d.v6.retain(|(n, _)| *n != o.server);
            d.v6.push((o.server, true));
        }
        if o.back && round.list_from.is_some() {
            round.server = o.server;
        }
        let answers = message.answers.iter().filter(|r| o.question.answered_by(r));
        let ttl = answers.clone().map(|r| r.ttl).min();
        let before = core::mem::replace(&mut round.ttl, ttl);
        let is_list = o.question.record_type == TYPE_PTR;
        if is_list {
            round.list_from = Some(o.addr);
            (round.part, round.list_at) = (part, now);
            round.until = round.due(limits);
            // Of those that are still being asked about, who is listed now.
            round.listed.retain(|l| {
                let is = |r: &Record| matches!(&r.data, RecordData::Ptr(name) if *name == l.name);
                answers.clone().any(is)
            });
            round.keep_listed();
            self.open.retain(|open| {
                let stays = open.domain != o.domain || round.is_about(&open.question);
                round.open -= usize::from(!stays);
                stays
            });
            self.again.retain(|open| {
                let stays = open.domain != o.domain || round.is_about(&open.question);
                round.open -= usize::from(!stays);
                stays
            });
        }
        round.ttl = before.into_iter().chain(ttl).min();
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
                        left: if self.no_txt { 1 } else { 2 },
                        begun: false,
                        passed_over: false,
                        told: false,
                    });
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
        if is_list {
            // Those who have waited longest come first: where many are dead
            // the list is due again before all were asked about.
            let wait = |l: &Listed| {
                let known = d.waits.iter().find(|w| w.0 == l.name);
                known.cloned().unwrap_or((l.name.clone(), now, false))
            };
            let mut waits: Vec<_> = round.listed.iter().map(wait).collect();
            waits.sort_by_key(|w| w.1);
            let begun = |name: &Name| round.listed.iter().any(|l| l.begun && l.name == *name);
            let new: Vec<&Name> = waits.iter().map(|w| &w.0).filter(|n| !begun(n)).collect();
            for name in new {
                for kind in kinds {
                    round.queue.push_back(Question::new(name.clone(), *kind));
                }
            }
            d.waits = waits;
        }
        if o.question.record_type == TYPE_SRV {
            let l = round.listed.iter().find(|l| l.name == o.question.name);
            let host = l.and_then(|l| l.srv.as_ref()).map(|(.., host)| host);
            if let Some(host) = host.cloned() {
                let new = Host::new(host.clone());
                match round.hosts.iter_mut().find(|h| h.name == host) {
                    Some(known) if known.old && known.left == 0 => *known = new,
                    Some(_) => return,
                    None => round.hosts.push(new),
                }
                // (First: one that answers is found before the next is asked
                // about.)
                for kind in [TYPE_AAAA, TYPE_A] {
                    let question = Question::new(host.clone(), kind);
                    round.queue.push_front(question);
                }
            }
        }
    }

    /// Ends every round that has nothing more to ask, or whose list is due
    /// again, and tells what changed. Of one that takes longer than an answer
    /// may, each that is whole is told as it comes.
    fn end_rounds(&mut self, now: u64) {
        for at in 0..self.domains.len() {
            let limits = &self.limits;
            let d = &mut self.domains[at];
            let Some(round) = d.round.as_ref() else {
                continue;
            };
            let over = round.queue.is_empty() && round.open == 0;
            let due = now >= round.until && round.asked;
            if !over && !due && !round.no_list {
                if now >= round.tell_at {
                    self.tell_whole(at);
                }
                continue;
            }
            let Some(mut round) = d.round.take() else {
                continue;
            };
            let Some(server) = round.list_from else {
                d.state = DomainState::Silent;
                let longer = 1u64 << d.silent.min(16);
                let wait = limits.after_silence.saturating_mul(longer);
                d.next_at = now.saturating_add(wait.min(limits.max_silence));
                d.silent = d.silent.saturating_add(1);
                let name = &d.name;
                self.open.retain(|o| o.domain != *name);
                self.again.retain(|o| o.domain != *name);
                self.doubt(now, at);
                continue;
            };
            d.silent = 0;
            if over && now < round.tell_at {
                // (All answered well: the records are as new as the last.)
                round.list_at = now;
            }
            d.next_at = round.due(limits).max(now);
            for l in round.listed.iter().filter(|l| round.is_settled(l)) {
                let Some(w) = d.waits.iter_mut().find(|w| w.0 == l.name) else {
                    continue;
                };
                // (Once: else a few would be first for ever.)
                w.2 = l.passed_over && !w.2;
                if !w.2 {
                    w.1 = now;
                }
            }
            let mut found = Vec::new();
            let mut incomplete = Vec::new();
            let mut waiting = false;
            for l in &round.listed {
                let before = d.found.iter().find(|f| f.name == l.name);
                let unsure = l.unsure || round.host_of(l).is_some_and(|h| h.unsure != [false; 2]);
                if !round.is_settled(l) {
                    // It goes on, or has its turn, in the next round: nothing is known against
                    // what was found before.
                    waiting = true;
                    found.extend(before.cloned());
                    continue;
                }
                let most = limits.max_addresses;
                let judged = d.judge(l, &round, server, self.no_txt, most, &mut self.dropped);
                match (before, judged) {
                    (_, Ok(service)) => found.push(service),
                    // Of one that is listed, and of which nobody answered
                    // about something it needs, what was known stays, not
                    // confirmed.
                    (Some(before), Err(_)) if unsure => {
                        let mut before = before.clone();
                        before.unconfirmed_since.get_or_insert(now);
                        found.push(before);
                    }
                    (_, Err(missing)) => incomplete.push(Incomplete {
                        name: l.name.clone(),
                        missing,
                    }),
                }
            }
            let mut events = Vec::new();
            for f in &d.found {
                if found.iter().any(|new| new.name == f.name) {
                    continue;
                }
                let is_listed = round.listed.iter().any(|l| l.name == f.name);
                if round.part && !is_listed && found.len() < limits.max_instances {
                    let mut kept = f.clone();
                    kept.unconfirmed_since.get_or_insert(now);
                    found.push(kept);
                    continue;
                }
                let (name, domain) = (f.name.clone(), d.name.clone());
                events.push(UnicastEvent::Lost { name, domain });
            }
            for new in &found {
                match d.found.iter().find(|f| f.name == new.name) {
                    None => events.push(UnicastEvent::Found(new.clone())),
                    Some(old) if old != new => events.push(UnicastEvent::Updated(new.clone())),
                    Some(_) => {}
                }
            }
            d.state = match (found.len(), incomplete.len()) {
                (0, 0) if waiting => DomainState::Asking,
                (0, 0) => DomainState::Nothing,
                (0, n) => DomainState::Incomplete(n),
                (n, _) => DomainState::Has(n),
            };
            (d.found, d.incomplete) = (found, incomplete);
            if !over {
                let tell_at = now.saturating_add(limits.answer_within);
                d.round = Some(round.go_on(d.list(), tell_at));
            }
            for event in events {
                self.tell(event);
            }
        }
    }

    /// Tells, of a round that is not over, who has gone and who is whole.
    fn tell_whole(&mut self, at: usize) {
        let d = &mut self.domains[at];
        let Some(mut round) = d.round.take() else {
            return;
        };
        let mut events = Vec::new();
        if let Some(server) = round.list_from {
            if !round.part && !core::mem::replace(&mut round.gone_told, true) {
                let is_listed = |f: &DomainService| round.listed.iter().any(|l| l.name == f.name);
                let (stay, gone) = d.found.drain(..).partition(is_listed);
                d.found = stay;
                events.extend(gone.into_iter().map(|f: DomainService| {
                    let (name, domain) = (f.name, f.domain);
                    UnicastEvent::Lost { name, domain }
                }));
            }
            // (Each once: many may be listed, and this is asked at every turn.)
            for n in 0..round.listed.len() {
                let l = &round.listed[n];
                if l.told || !round.is_settled(l) {
                    continue;
                }
                // (What is left out is counted when the round ends.)
                let most = self.limits.max_addresses;
                let judged = d.judge(l, &round, server, self.no_txt, most, &mut 0);
                round.listed[n].told = true;
                let Ok(new) = judged else {
                    continue;
                };
                let room = d.found.len() < self.limits.max_instances;
                match d.found.iter_mut().find(|f| f.name == new.name) {
                    None if !room => {}
                    None => {
                        events.push(UnicastEvent::Found(new.clone()));
                        d.found.push(new);
                    }
                    Some(old) if *old != new => {
                        events.push(UnicastEvent::Updated(new.clone()));
                        *old = new;
                    }
                    Some(_) => {}
                }
            }
            if !d.found.is_empty() {
                d.state = DomainState::Has(d.found.len());
            }
        }
        d.round = Some(round);
        for event in events {
            self.tell(event);
        }
    }
}

/// `_service._tcp`, or `_subtype._sub._service._tcp`, in a domain.
fn service_type(service: &str, domain: &str) -> Option<ServiceType> {
    match service.split_once("._sub.") {
        None => ServiceType::new(service, domain).ok(),
        Some((subtype, _)) if subtype.is_empty() || subtype.contains(['.', '\\']) => None,
        Some((subtype, service)) => ServiceType::new(service, domain)
            .and_then(|t| t.with_subtype(subtype))
            .ok(),
    }
}

/// A name as [`Name::new`] reads it.
fn text(name: &Name) -> String {
    alloc::format!("{name}")
}
