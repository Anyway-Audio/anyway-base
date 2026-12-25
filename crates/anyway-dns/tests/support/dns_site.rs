// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A made-up site for the browse through DNS servers: random services that
//! come, move and go, and random servers. After a time in which they may say
//! anything they answer honestly, each with its quirks: slow, dead, silent
//! about one address family or about what is not there, cut short over UDP,
//! records of other types in any section. Then **who is there is found, where
//! it is, and who has gone is told as gone, each within a time**
//! ([`Site::found_within`], [`Site::gone_within`]).
//!
//! Used by `tests/unicast.rs` with random numbers and by the fuzz target
//! `dns_unicast_found` with the fuzzer's bytes.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use anyway_dns::unicast::{
    AskId, DnsNetwork, DomainService, UnicastBrowser, UnicastEvent, UnicastLimits,
};
use anyway_dns::{
    Message, Name, Record, RecordData, Txt, TYPE_A, TYPE_AAAA, TYPE_PTR, TYPE_SRV, TYPE_TXT,
};

const DOMAINS: [&str; 2] = ["example.com", "example.org"];

/// Gives a number below the one it is given.
pub type Below<'a> = &'a mut dyn FnMut(u64) -> u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Live,
    /// Listed, and nobody says anything about its service.
    Silent,
    /// Nobody says anything about its host.
    SilentHost,
    /// There is no record of its service.
    Half,
    /// All servers answer SERVFAIL about its service.
    Error,
}

#[derive(Debug, Clone)]
struct Service {
    kind: Kind,
    host: u64,
    since: u64,
}

#[derive(Debug, Clone, Default)]
struct Server {
    dead: bool,
    latency: u64,
    /// It does not answer about A (0) or AAAA (1).
    without: Option<usize>,
    /// It says so (SERVFAIL), instead of nothing.
    says_so: bool,
    /// It says nothing about what is not there, instead of that it is not.
    quiet: bool,
    /// UDP answers of more than so many records are cut short.
    cut_over: usize,
    /// NS, SOA and CNAME records, in each of three sections.
    more: u64,
}

/// What came of a run: the longest times, and those that were allowed.
#[derive(Debug, Clone, Default)]
pub struct Outcome {
    pub found_after: u64,
    pub found_within: u64,
    pub gone_after: u64,
    pub gone_within: u64,
    pub asked: usize,
}

pub struct Site {
    limits: UnicastLimits,
    no_txt: bool,
    domains: usize,
    servers: Vec<Server>,
    services: BTreeMap<(usize, u64), Service>,
    gone: BTreeMap<(usize, u64), u64>,
    /// Of each host its addresses, by family, and since when.
    hosts: BTreeMap<u64, ([Option<u8>; 2], u64)>,
    ttl: u32,
    max_ttl: u32,
    /// A domain had no service at a time: no record says how long.
    none: bool,
    honest_from: u64,
    next_id: u64,
    /// The most that were listed at once, and how many of those cost a
    /// time-out for each server.
    most: (u64, u64),
}

fn service_name(domain: usize, id: u64) -> String {
    format!("s{id}._x._tcp.{}", DOMAINS[domain])
}

fn number(text: &str) -> u64 {
    let digits: String = text[1..].chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap_or(u64::MAX)
}

fn ip(family: usize, last: u8, host: u64) -> IpAddr {
    let host = host as u16;
    match family {
        0 => [198, 18, host as u8, last].into(),
        _ => [0x2001, 0xdb8, 0, 0, 0, 0, host, last.into()].into(),
    }
}

impl Site {
    pub fn new(below: Below<'_>) -> Site {
        let mut limits = UnicastLimits::default();
        if below(4) == 3 {
            limits.soonest = [100, 1_000, 5_000][below(3) as usize];
            limits.latest = [limits.soonest.max(2_000), 300_000][below(2) as usize];
            limits.at_once = [8, 1, 2, 16][below(4) as usize];
        }
        let count = 1 + below(3) as usize;
        let mut servers: Vec<Server> = (0..count)
            .map(|_| Server {
                dead: below(4) == 3,
                latency: [1, 5, 60, 300, 700, 1_500, 1_900][below(7) as usize],
                without: [None, None, Some(1), Some(0)][below(4) as usize],
                says_so: below(3) == 2,
                quiet: below(3) == 2,
                cut_over: [usize::MAX, 3, 0][below(3) as usize],
                more: below(4) / 3 * below(512),
            })
            .collect();
        let good = below(count as u64) as usize;
        servers[good].dead = false;
        // One of the families at least all answer about, the same one.
        let without = servers[good].without;
        for s in &mut servers {
            s.without = s.without.and(without);
        }
        let mut site = Site {
            limits,
            no_txt: below(3) == 2,
            domains: 1 + below(4) as usize / 3,
            servers,
            services: BTreeMap::new(),
            gone: BTreeMap::new(),
            hosts: BTreeMap::new(),
            ttl: 0,
            max_ttl: 0,
            none: false,
            honest_from: [0, 0, 40_000, 400_000][below(4) as usize],
            next_id: 0,
            most: (0, 0),
        };
        site.new_ttl(below);
        for domain in 0..site.domains {
            let shared = below(4) == 3;
            let bad = [0, 0, 20, 60, 95][below(5) as usize];
            for _ in 0..[1, 2, 8, 30, 50, 64][below(6) as usize] {
                site.add(domain, 0, shared, bad, below);
            }
        }
        site
    }

    fn new_ttl(&mut self, below: Below<'_>) {
        self.ttl = [120, 0, 1, 40, 9_000][below(5) as usize];
        self.max_ttl = self.max_ttl.max(self.ttl);
    }

    fn add(&mut self, domain: usize, now: u64, shared: bool, bad: u64, below: Below<'_>) {
        if self.services.keys().filter(|k| k.0 == domain).count() >= 64 {
            return;
        }
        let id = self.next_id;
        self.next_id += 1;
        let kind = match below(100) {
            n if n >= bad => Kind::Live,
            _ => [Kind::Silent, Kind::SilentHost, Kind::Half, Kind::Error][below(4) as usize],
        };
        let host = if shared && kind == Kind::Live {
            1_000 + id % 3
        } else {
            id
        };
        let (family, last) = (below(4), 1 + below(250) as u8);
        let v4 = (family != 3).then_some(last);
        let v6 = (family > 1).then_some(last);
        self.hosts.entry(host).or_insert(([v4, v6], now));
        let since = now;
        let service = Service { kind, host, since };
        self.services.insert((domain, id), service);
        let at_once = self.services.len() as u64;
        let bad = self.services.values().filter(|s| s.kind != Kind::Live);
        self.most = (
            self.most.0.max(at_once),
            self.most.1.max(bad.count() as u64),
        );
    }

    /// Some come, some go, some move.
    fn change(&mut self, now: u64, below: Below<'_>) {
        if below(3) == 0 {
            self.new_ttl(below);
        }
        for _ in 0..1 + below(6) {
            let what = below(3);
            if what == 0 {
                self.add(below(self.domains as u64) as usize, now, false, 20, below);
                continue;
            }
            if self.services.is_empty() {
                continue;
            }
            let at = below(self.services.len() as u64) as usize;
            let key = *self.services.keys().nth(at).unwrap();
            if what == 1 {
                self.services.remove(&key);
                self.gone.insert(key, now);
                self.none |= !self.services.keys().any(|k| k.0 == key.0);
            } else {
                let host = self.services[&key].host;
                let (addresses, since) = self.hosts.get_mut(&host).unwrap();
                for a in addresses.iter_mut().flatten() {
                    *a = *a % 250 + 1;
                }
                *since = now;
            }
        }
    }

    /// How long a list may be missing after it is due: each server silent
    /// twice, once a question that was open has made room.
    fn list_within(&self) -> u64 {
        let one = self.limits.answer_within * u64::from(self.limits.tries);
        let dead = self.servers.iter().take_while(|s| s.dead).count() as u64;
        let slow = self.servers.iter().map(|s| s.latency).max().unwrap_or(0);
        // (Cut short, and asked for again over TCP.)
        (dead + 1) * one + 2 * slow
    }

    /// How long the records may be believed, or a server that said that
    /// there is none, or the servers not be asked after they were all silent.
    fn rest(&self) -> u64 {
        let l = &self.limits;
        let ttl = u64::from(self.max_ttl) * 1_000;
        if self.none || self.honest_from > 0 {
            return l.latest.max(l.max_silence);
        }
        ttl.clamp(l.soonest, l.latest)
    }

    /// The time within which one that is there is found where it is: until
    /// the list is asked for again, and twice the time that it takes to ask
    /// about all that are listed, `at_once` at a time (it may have been asked
    /// about just before).
    pub fn found_within(&self) -> u64 {
        let l = &self.limits;
        let one = l.answer_within * u64::from(l.tries);
        let servers = self.servers.len() as u64;
        let slow = self.servers.iter().map(|s| s.latency).max().unwrap_or(0);
        let odd = |s: &Server| s.dead || s.quiet || s.without.is_some();
        // Four questions about each, each perhaps over TCP again; a time-out
        // of every server for one that is silent, and for a family that is.
        let mut each = 4 * 2 * slow;
        if self.servers.iter().any(odd) {
            each += (servers + 1) * one;
        }
        let work = self.most.0 * each + self.most.1 * (servers + 1) * 2 * one;
        let turns = work / l.at_once as u64 + (servers + 1) * one * 2;
        // While a list is asked for nothing new is begun: short limits spend
        // much of the time on that. Each list is followed by at least one
        // question for every one that may be open.
        let list = self.list_within();
        let lists = (turns / l.soonest + 1).min(self.most.0 * 4 * 2 / l.at_once as u64 + 2);
        self.rest() + self.domains as u64 * list + 2 * (turns + lists * list)
    }

    /// The time within which one that has gone is told as gone: the list is
    /// due, comes, and a round that takes long tells it after one more
    /// time-out.
    pub fn gone_within(&self) -> u64 {
        let one = self.limits.answer_within * u64::from(self.limits.tries);
        self.rest() + self.domains as u64 * (self.list_within() + one) + one
    }

    /// The answer of a server, and when. `None`: none.
    fn answer(
        &self,
        now: u64,
        server: usize,
        over_tcp: bool,
        query: &[u8],
        below: Below<'_>,
    ) -> Option<(u64, Vec<u8>)> {
        let s = &self.servers[server];
        let mut m = Message::parse(query).unwrap();
        (m.response, m.edns) = (true, None);
        let question = m.questions[0].clone();
        let text = question.name.to_string();
        let domain = usize::from(text.trim_end_matches('.').ends_with(DOMAINS[1]));
        let owner = question.name.clone();
        let mut add = |data| m.answers.push(Record::new(owner.clone(), self.ttl, data));
        let service = self.services.get(&(domain, number(&text)));
        let mut silent = false;
        match question.record_type {
            TYPE_PTR => {
                for (_, id) in self.services.keys().filter(|k| k.0 == domain) {
                    add(RecordData::Ptr(name(&service_name(domain, *id))));
                }
            }
            TYPE_SRV | TYPE_TXT => match service {
                Some(one) if one.kind == Kind::Silent => silent = true,
                Some(one) if one.kind == Kind::Error => m.rcode = 2,
                Some(one) if question.record_type == TYPE_SRV && one.kind != Kind::Half => {
                    let target = name(&format!("h{}.example.net", one.host));
                    let (priority, weight, port) = (0, 0, 80);
                    add(RecordData::Srv {
                        priority,
                        weight,
                        port,
                        target,
                    });
                }
                Some(_) if question.record_type == TYPE_TXT => {
                    add(RecordData::Txt(Txt::new(["a=b"]).unwrap()));
                }
                _ => {}
            },
            kind => {
                let family = usize::from(kind == TYPE_AAAA);
                assert!(family == 1 || kind == TYPE_A);
                let host = number(&text);
                let of = |s: &&Service| s.host == host;
                let dead = self.services.values().find(of);
                silent = dead.is_some_and(|s| s.kind == Kind::SilentHost);
                let last = self.hosts.get(&host).and_then(|(a, _)| a[family]);
                match last.map(|last| ip(family, last, host)) {
                    Some(IpAddr::V4(ip)) => add(RecordData::A(ip)),
                    Some(IpAddr::V6(ip)) => add(RecordData::Aaaa(ip)),
                    None => {}
                }
                if s.without == Some(family) {
                    m.answers.clear();
                    m.rcode = 2;
                    silent |= !s.says_so;
                }
            }
        }
        if m.answers.is_empty() && m.rcode == 0 && question.record_type != TYPE_PTR {
            m.rcode = if service.is_some() { 0 } else { 3 };
            silent |= s.quiet;
        }
        if silent || s.dead {
            return None;
        }
        let mut spoil = false;
        if now < self.honest_from {
            match below(8) {
                0 | 1 => return None,
                2 => (m.rcode, m.answers) = (2, Vec::new()),
                3 => (m.rcode, m.answers) = (3, Vec::new()),
                4 => m.truncated = true,
                5 => spoil = !m.answers.is_empty(),
                _ => {}
            }
        }
        if !over_tcp && m.answers.len() > s.cut_over {
            m.answers.truncate(s.cut_over);
            m.truncated = true;
        }
        let mut bytes = m.write().unwrap();
        if spoil && !m.answers.is_empty() && matches!(question.record_type, TYPE_PTR) {
            // Its last name ends in a pointer past the message's end.
            let end = bytes.len();
            bytes[end - 2..].copy_from_slice(&[0xff, 0xff]);
        }
        add_records(&mut bytes, s.more);
        Some((now + s.latency, bytes))
    }

    /// Runs it. The error says who was not found, or not told as gone, in
    /// time.
    pub fn run(mut self, below: Below<'_>) -> Result<Outcome, String> {
        let mut b = UnicastBrowser::new("_x._tcp", self.limits.clone()).unwrap();
        b.leave_txt_out(self.no_txt);
        let addr = |n: usize| SocketAddr::from(([192, 0, 2, n as u8], 53));
        let servers = (0..self.servers.len()).map(addr).collect();
        let domains = DOMAINS[..self.domains].iter().map(|d| name(d)).collect();
        b.set_network(0, &[DnsNetwork::new(servers, domains)]);
        let mut changes = below(4);
        let mut change_at = self.honest_from + self.some_time(below);
        let mut out = Outcome::default();
        let mut coming: Vec<(u64, AskId, SocketAddr, Vec<u8>)> = Vec::new();
        let mut has: BTreeMap<(usize, u64), DomainService> = BTreeMap::new();
        let (mut now, mut number_of_ask) = (0u64, 0u16);
        let mut looked = 0;
        loop {
            let mut random = || {
                number_of_ask = number_of_ask.wrapping_mul(31).wrapping_add(7);
                number_of_ask
            };
            while let Some(ask) = b.poll_ask(now, &mut random) {
                out.asked += 1;
                let IpAddr::V4(ip) = ask.server.ip() else {
                    unreachable!()
                };
                let server = usize::from(ip.octets()[3]);
                let answer = self.answer(now, server, ask.over_tcp, &ask.query, below);
                if let Some((at, bytes)) = answer {
                    coming.push((at, ask.id, ask.server, bytes));
                }
            }
            while let Some(event) = b.poll_event() {
                let key = |n: &Name| {
                    let text = n.to_string();
                    let second = text.trim_end_matches('.').ends_with(DOMAINS[1]);
                    (usize::from(second), number(&text))
                };
                match event {
                    UnicastEvent::Found(s) => {
                        let new = has.insert(key(&s.name), s);
                        assert!(new.is_none(), "found twice");
                    }
                    UnicastEvent::Updated(s) => {
                        let old = has.insert(key(&s.name), s);
                        assert!(old.is_some(), "updated and never found");
                    }
                    UnicastEvent::Lost { name, .. } => {
                        assert!(has.remove(&key(&name)).is_some(), "lost twice");
                    }
                    other => panic!("{other:?}"),
                }
            }
            if now >= looked + 500 || changes == 0 {
                looked = now;
                self.look(now, &has, &mut out)?;
            }
            if changes == 0 && now >= change_at {
                return Ok(out);
            }
            let deadline = b.next_deadline(now).unwrap_or(u64::MAX);
            assert!(deadline > now, "it would spin");
            let answer = coming.iter().map(|c| c.0).min().unwrap_or(u64::MAX);
            now = deadline.min(answer).min(change_at).min(looked + 20_000);
            if now >= change_at && changes > 0 {
                self.change(now, below);
                changes -= 1;
                let last = self.found_within().max(self.gone_within()) + 1_000;
                change_at = now
                    + if changes > 0 {
                        self.some_time(below)
                    } else {
                        last
                    };
            }
            let mut n = 0;
            while n < coming.len() {
                if coming[n].0 > now {
                    n += 1;
                    continue;
                }
                let (_, id, from, bytes) = coming.remove(n);
                b.answer(now, id, from, &bytes);
            }
        }
    }

    fn some_time(&self, below: Below<'_>) -> u64 {
        [5_000, 31_000, 200_000, 700_000][below(4) as usize]
    }

    /// Whether all that is due is so.
    fn look(
        &self,
        now: u64,
        has: &BTreeMap<(usize, u64), DomainService>,
        out: &mut Outcome,
    ) -> Result<(), String> {
        (out.found_within, out.gone_within) = (self.found_within(), self.gone_within());
        let after = |since: u64| now.saturating_sub(since.max(self.honest_from));
        for (key, s) in &self.services {
            let (addresses, moved) = &self.hosts[&s.host];
            // What all servers that live answer about has to be known. Of
            // what only some do, enough to reach it: an IPv6 address is not
            // asked of every server where there is an IPv4 one.
            let answer = |family: usize| {
                let mut live = self.servers.iter().filter(|s| !s.dead);
                (
                    live.clone().all(|s| s.without != Some(family)),
                    live.any(|s| s.without != Some(family)),
                )
            };
            let of = |f: usize| addresses[f].map(|last| ip(f, last, s.host));
            let all: Vec<IpAddr> = (0..2).filter(|f| answer(*f).0).filter_map(of).collect();
            let want: Vec<IpAddr> = (0..2).filter(|f| answer(*f).1).filter_map(of).collect();
            if s.kind != Kind::Live {
                assert!(!has.contains_key(key), "nobody said where it is");
                continue;
            }
            let good = has.get(key).is_some_and(|f| {
                all.iter().all(|ip| f.addresses.contains(ip))
                    && want.iter().any(|ip| f.addresses.contains(ip))
                    && f.unconfirmed_since.is_none()
            });
            if want.is_empty() || good {
                continue;
            }
            let waits = after(s.since.max(*moved));
            out.found_after = out.found_after.max(waits);
            if waits > self.found_within() {
                let known = has.get(key).map(|f| (&f.addresses, f.unconfirmed_since));
                return Err(format!(
                    "{} is not found (known: {known:?}, right: {want:?}) after {} s at {} s: {self}",
                    service_name(key.0, key.1),
                    waits / 1_000,
                    now / 1_000,
                ));
            }
        }
        for key in has.keys().filter(|k| !self.services.contains_key(k)) {
            let waits = after(self.gone[key]);
            out.gone_after = out.gone_after.max(waits);
            if waits > self.gone_within() {
                return Err(format!(
                    "{} is not told as gone after {} s at {} s: {self}",
                    service_name(key.0, key.1),
                    waits / 1_000,
                    now / 1_000,
                ));
            }
        }
        Ok(())
    }
}

impl std::fmt::Display for Site {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?} listed (all, dead), {} domains, ttl {}, honest from {} s, txt left out {}, \
             soonest {}, latest {}, at once {}, {:?}",
            self.most,
            self.domains,
            self.ttl,
            self.honest_from / 1_000,
            self.no_txt,
            self.limits.soonest,
            self.limits.latest,
            self.limits.at_once,
            self.servers
        )
    }
}

fn name(text: &str) -> Name {
    Name::new(text).unwrap()
}

/// NS, SOA and CNAME records at the end of each section, by the bits of
/// `which`. (This crate reads none of them, and writes none.)
fn add_records(bytes: &mut Vec<u8>, which: u64) {
    const OWNER: &[u8] = b"\x07example\x03com\x00";
    for section in 0..3 {
        for (n, kind) in [2u8, 6, 5].into_iter().enumerate() {
            if which >> (3 * section + n) & 1 == 0 {
                continue;
            }
            let mut data = [b"\x02ns", OWNER].concat();
            if kind == 6 {
                data.extend([b"\x04root", OWNER, &[0; 20]].concat());
            }
            bytes.extend([OWNER, &[0, kind, 0, 1, 0, 0, 0, 120]].concat());
            bytes.extend((data.len() as u16).to_be_bytes());
            bytes.extend(data);
            let at = 6 + 2 * section;
            let count = u16::from_be_bytes([bytes[at], bytes[at + 1]]) + 1;
            bytes[at..at + 2].copy_from_slice(&count.to_be_bytes());
        }
    }
}
