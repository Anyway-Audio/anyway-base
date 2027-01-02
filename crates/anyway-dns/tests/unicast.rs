// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Browsing through DNS servers against scripted ones: honest, silent,
//! broken and lying.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

use anyway_dns::unicast::{
    Ask, DnsNetwork, DomainState, Missing, UnicastBrowser, UnicastError, UnicastEvent as Event,
    UnicastLimits,
};
use anyway_dns::{Message, Name, Record, RecordData, Txt, TYPE_AAAA, TYPE_PTR, TYPE_SRV, TYPE_TXT};

#[path = "support/seeds.rs"]
mod random;
use random::seeds;

const SERVICE: &str = "_nmos-query._tcp";

fn name(text: &str) -> Name {
    Name::new(text).unwrap()
}

fn server(n: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, n], 53))
}

fn network(servers: &[SocketAddr], domains: &[Name]) -> [DnsNetwork; 1] {
    [DnsNetwork::new(servers.to_vec(), domains.to_vec())]
}

/// A server's records; `None`: it says nothing.
#[derive(Clone, Default)]
struct Zone(Vec<Record>);

impl Zone {
    fn with(mut self, owner: &str, ttl: u32, data: RecordData) -> Zone {
        self.0.push(Record::new(name(owner), ttl, data));
        self
    }

    /// An instance `label` of the service in `example.com`, at `ip`.
    fn registry(self, label: &str, ip: &str, port: u16) -> Zone {
        let instance = format!("{label}.{SERVICE}.example.com");
        let host = format!("{label}.example.com");
        let txt = Txt::new(["api_proto=http", "pri=10"]).unwrap();
        self.with(
            &format!("{SERVICE}.example.com"),
            120,
            RecordData::Ptr(name(&instance)),
        )
        .with(&instance, 120, srv(0, port, &host))
        .with(&instance, 120, RecordData::Txt(txt))
        .with(&host, 120, address(ip))
    }

    fn answer(&self, query: &[u8]) -> Message {
        let mut m = Message::parse(query).unwrap();
        assert!(m.recursion_desired && !m.response && m.questions.len() == 1);
        m.response = true;
        m.edns = None;
        let of = self.0.iter().filter(|r| m.questions[0].answered_by(r));
        m.answers = of.cloned().collect();
        let known = self.0.iter().any(|r| r.name == m.questions[0].name);
        m.rcode = if known { 0 } else { 3 };
        m
    }
}

fn srv(priority: u16, port: u16, host: &str) -> RecordData {
    RecordData::Srv {
        priority,
        weight: 0,
        port,
        target: name(host),
    }
}

fn address(ip: &str) -> RecordData {
    match ip.parse().unwrap() {
        IpAddr::V4(ip) => RecordData::A(ip),
        IpAddr::V6(ip) => RecordData::Aaaa(ip),
    }
}

struct Net {
    b: UnicastBrowser,
    now: u64,
    x: u64,
    asked: Vec<(SocketAddr, bool, u16)>,
    /// Answers on their way, and when they come.
    coming: Vec<(u64, Ask, Vec<u8>)>,
}

impl Net {
    fn new(servers: &[u8]) -> Net {
        let mut b = UnicastBrowser::new(SERVICE, UnicastLimits::default()).unwrap();
        let servers: Vec<SocketAddr> = servers.iter().map(|n| server(*n)).collect();
        b.set_network(0, &network(&servers, &[name("example.com")]));
        Net {
            b,
            now: 0,
            x: 7,
            asked: Vec::new(),
            coming: Vec::new(),
        }
    }

    fn next(&mut self) -> Option<Ask> {
        let x = &mut self.x;
        let mut random = || {
            *x ^= *x << 13;
            *x ^= *x >> 7;
            *x ^= *x << 17;
            (*x >> 32) as u16
        };
        let ask = self.b.poll_ask(self.now, &mut random)?;
        let kind = Message::parse(&ask.query).unwrap().questions[0].record_type;
        self.asked.push((ask.server, ask.over_tcp, kind));
        Some(ask)
    }

    /// Runs until `until`; `says` gives each server's answer.
    fn run(&mut self, until: u64, says: &dyn Fn(&Ask) -> Option<Vec<u8>>) -> Vec<Event> {
        let mut events = Vec::new();
        for _ in 0..100_000 {
            while let Some(ask) = self.next() {
                if let Some(bytes) = says(&ask) {
                    self.b.answer(self.now, ask.id, ask.server, &bytes);
                }
            }
            events.extend(std::iter::from_fn(|| self.b.poll_event()));
            let next = self.b.next_deadline(self.now).unwrap_or(u64::MAX);
            assert!(next > self.now, "it would spin");
            if next > until {
                self.now = until;
                self.b.handle_timeout(until);
                events.extend(std::iter::from_fn(|| self.b.poll_event()));
                return events;
            }
            self.now = next;
        }
        panic!("it never rests");
    }

    fn zone(&mut self, until: u64, zone: &Zone) -> Vec<Event> {
        self.run(until, &|ask| zone.answer(&ask.query).write().ok())
    }

    fn state(&self) -> DomainState {
        self.b.domains().next().unwrap().1
    }
}

fn words(events: &[Event]) -> Vec<String> {
    let word = |e: &Event| match e {
        Event::Found(s) => format!("found {} at {:?}:{}", s.instance, s.addresses, s.port),
        Event::Updated(s) if s.unconfirmed_since.is_some() => format!("in doubt {}", s.instance),
        Event::Updated(s) => format!("updated {} at {:?}:{}", s.instance, s.addresses, s.port),
        Event::Lost { name, .. } => format!("lost {name}"),
        other => format!("{other:?}"),
    };
    events.iter().map(word).collect()
}

#[test]
fn a_registry_in_a_zone_is_found_followed_and_lost() {
    let mut n = Net::new(&[1]);
    let one = Zone::default().registry("hall", "198.51.100.3", 8010);
    let events = n.zone(1_000, &one);
    assert_eq!(words(&events), ["found hall at [198.51.100.3]:8010"]);
    let Event::Found(found) = &events[0] else {
        panic!()
    };
    assert_eq!(found.server, server(1));
    assert_eq!(found.txt.get("PRI"), Some(Some(&b"10"[..])));
    assert_eq!(n.state(), DomainState::Has(1));
    assert_eq!(n.asked.len(), 5, "PTR, SRV, TXT, A, AAAA");
    // Nothing more until the records end, after 120 s; and then nothing
    // changed.
    assert_eq!(n.zone(119_000, &one), []);
    assert_eq!(n.asked.len(), 5);
    assert_eq!(n.zone(121_000, &one), []);
    assert_eq!(n.asked.len(), 10);
    // It moves, and another comes. Then the first is gone.
    let two = Zone::default()
        .registry("hall", "198.51.100.4", 8010)
        .registry("van", "2001:db8::5", 80);
    let events = n.zone(250_000, &two);
    let want = [
        "updated hall at [198.51.100.4]:8010",
        "found van at [2001:db8::5]:80",
    ];
    assert_eq!(words(&events), want);
    let left = Zone::default().registry("van", "2001:db8::5", 80);
    let events = n.zone(380_000, &left);
    assert_eq!(words(&events), ["lost hall._nmos-query._tcp.example.com"]);
    // None: asked again after five minutes.
    let events = n.zone(500_000, &Zone::default());
    assert_eq!((events.len(), n.state()), (1, DomainState::Nothing));
    let asked = n.asked.len();
    n.zone(779_000, &Zone::default());
    assert_eq!(n.asked.len(), asked);
    // Another network: at once.
    n.b.set_network(n.now, &network(&[server(2)], &[name("example.com")]));
    let events = n.zone(n.now + 10, &left);
    assert_eq!(words(&events), ["found van at [2001:db8::5]:80"]);
    // With no domain there is nothing to ask, and nothing found.
    n.b.set_network(n.now, &network(&[server(2)], &[]));
    assert_eq!(words(&n.zone(n.now + 1, &left)).len(), 1);
    assert_eq!(
        (n.b.next_deadline(n.now), n.b.services().count()),
        (None, 0)
    );
}

#[test]
fn only_the_answer_to_an_open_question_is_taken() {
    let zone = Zone::default().registry("bad", "203.0.113.66", 80);
    let mut n = Net::new(&[1]);
    let ask = n.next().unwrap();
    let good = zone.answer(&ask.query);
    let with = |change: &dyn Fn(&mut Message)| {
        let mut m = good.clone();
        change(&mut m);
        m.write().unwrap()
    };
    let other = name("_other._tcp.example.com");
    for forged in [
        with(&|m| m.id = m.id.wrapping_add(1)),
        with(&|m| m.questions[0].name = other.clone()),
        with(&|m| m.questions[0].record_type = TYPE_SRV),
        with(&|m| m.questions[0].class = 3),
        with(&|m| m.questions.clear()),
        with(&|m| m.questions.push(m.questions[0].clone())),
        with(&|m| m.response = false),
        with(&|m| m.opcode = 5),
        vec![1, 2, 3],
        Vec::new(),
    ] {
        assert!(!n.b.answer(0, ask.id, ask.server, &forged));
    }
    let good = good.write().unwrap();
    assert!(!n.b.answer(0, ask.id, server(2), &good), "another server");
    assert_eq!(n.next(), None, "nothing came of all that");
    assert!(n.b.answer(0, ask.id, ask.server, &good));
    assert!(!n.b.answer(0, ask.id, ask.server, &good), "once");
    assert!(n.next().is_some());

    // What a server adds unasked is not looked at.
    let mut n = Net::new(&[1]);
    let events = n.run(1_000, &|ask| {
        let mut m = Zone::default().answer(&ask.query);
        m.rcode = 0;
        m.additionals = zone.0.clone();
        m.authorities = zone.0.clone();
        // Nor are answers to what was not asked.
        m.answers = zone.0[1..].to_vec();
        m.write().ok()
    });
    assert_eq!((events, n.state()), (vec![], DomainState::Nothing));
    // Nor an instance of another service, or of another domain.
    let list = format!("{SERVICE}.example.com");
    let foreign = Zone::default()
        .with(&list, 60, RecordData::Ptr(name("a._http._tcp.example.com")))
        .with(
            &list,
            60,
            RecordData::Ptr(name("a._nmos-query._tcp.example.org")),
        )
        .with(&list, 60, RecordData::Ptr(name(&list)));
    let mut n = Net::new(&[1]);
    assert_eq!(n.zone(1_000, &foreign), []);
    assert_eq!(n.asked.len(), 1);
}

#[test]
fn an_address_is_one_that_a_host_in_another_subnet_can_have() {
    let host = "hall.example.com";
    let mut zone = Zone::default().registry("hall", "198.51.100.3", 8010);
    for bad in [
        "127.0.0.1",
        "0.0.0.0",
        "0.1.2.3",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "::ffff:127.0.0.1",
        "::7f00:1",
        "fe80::1",
        "ff02::1",
    ] {
        zone = zone.with(host, 60, address(bad));
    }
    zone = zone.with(host, 60, address("2001:db8::5"));
    let events = Net::new(&[1]).zone(1_000, &zone);
    assert_eq!(
        words(&events),
        ["found hall at [198.51.100.3, 2001:db8::5]:8010"]
    );
    // With none that is one, a port of 0, or the host ".", it is not there.
    for (ip, data) in [
        ("127.0.0.1", None),
        ("198.51.100.3", Some(srv(0, 0, host))),
        ("198.51.100.3", Some(srv(0, 80, "."))),
    ] {
        let mut zone = Zone::default().registry("hall", ip, 80);
        if let Some(data) = data {
            zone.0[1].data = data;
        }
        let mut n = Net::new(&[1]);
        assert_eq!(n.zone(1_000, &zone), [], "{ip}");
        // (And "." is no name to ask an address of.)
        let asked = if ip == "127.0.0.1" { 5 } else { 3 };
        assert_eq!(n.asked.len(), asked, "{ip}");
    }
    // Nor with a TXT record longer than any that is meant to be read.
    let mut zone = Zone::default().registry("hall", "198.51.100.3", 80);
    let long = Txt::new(vec!["x".repeat(255); 6]).unwrap();
    zone.0[2].data = RecordData::Txt(long);
    let mut n = Net::new(&[1]);
    assert_eq!((n.zone(1_000, &zone), n.b.dropped()), (vec![], 1));
    // Of two SRV records the better one.
    let two = Zone::default().registry("hall", "198.51.100.3", 8010).with(
        "hall._nmos-query._tcp.example.com",
        60,
        srv(5, 1, "x.example.com"),
    );
    let events = Net::new(&[1]).zone(1_000, &two);
    assert_eq!(words(&events), ["found hall at [198.51.100.3]:8010"]);
}

#[test]
fn a_silent_or_broken_server_is_followed_by_the_next() {
    let zone = Zone::default().registry("hall", "198.51.100.3", 8010);
    let broken = |rcode: u8| {
        let zone = zone.clone();
        move |ask: &Ask| {
            let mut m = zone.answer(&ask.query);
            if ask.server == server(1) {
                m.rcode = rcode;
                m.answers.clear();
            }
            m.write().ok()
        }
    };
    // It says nothing: twice two seconds, once for all questions.
    let mut n = Net::new(&[1, 2]);
    let silent =
        |ask: &Ask| (ask.server != server(1)).then(|| zone.answer(&ask.query).write().unwrap());
    let events = n.run(10_000, &silent);
    assert_eq!(events.len(), 1);
    let first = n.asked.iter().filter(|(s, ..)| *s == server(1)).count();
    assert_eq!((first, n.asked.len()), (2, 7));
    // It fails, or refuses.
    for rcode in [2, 5] {
        let mut n = Net::new(&[1, 2]);
        assert_eq!(n.run(100, &broken(rcode)).len(), 1, "{rcode}");
    }
    // The upper bits of the code, in the OPT record (16: another version).
    let mut n = Net::new(&[1, 2]);
    let version = |ask: &Ask| {
        let mut m = zone.answer(&ask.query);
        if ask.server == server(1) {
            m.answers.clear();
            m.rcode = 0;
            let mut edns = anyway_dns::Edns::new(512);
            edns.extended_rcode = 1;
            m.edns = Some(edns);
        }
        m.write().ok()
    };
    assert_eq!(n.run(100, &version).len(), 1);
    // It goes silent in the middle, with eight questions open: they all go
    // to the next one, and none is asked of it for longer than the others.
    let mut many = Zone::default();
    for k in 0..30 {
        many = many.registry(&format!("hall{k}"), "198.51.100.3", 8010);
    }
    let mut n = Net::new(&[1, 2, 3]);
    let half = |ask: &Ask| {
        let m = many.answer(&ask.query);
        let list = m.questions[0].record_type == TYPE_PTR;
        (ask.server == server(3) || list).then(|| m.write().unwrap())
    };
    assert_eq!(n.run(30_000, &half).len(), 30);
    let of = |k: u8| n.asked.iter().filter(|(s, ..)| *s == server(k)).count();
    assert_eq!((of(1), of(2)), (1 + 16, 16));
    // It does not know the OPT record: asked without it.
    let mut n = Net::new(&[1]);
    let old = |ask: &Ask| {
        let mut m = zone.answer(&ask.query);
        if Message::parse(&ask.query).unwrap().edns.is_some() {
            m.rcode = 1;
            m.answers.clear();
        }
        m.write().ok()
    };
    assert_eq!(n.run(100, &old).len(), 1);

    // All are silent: what was found stays, in doubt, and they are asked
    // again, ever more seldom, up to once a minute.
    let mut n = Net::new(&[1]);
    assert_eq!(n.zone(100, &zone).len(), 1);
    let events = n.run(500_000, &|_| None);
    assert_eq!(words(&events), ["in doubt hall"]);
    let since = |n: &Net| n.b.services().next().unwrap().unconfirmed_since;
    let at = since(&n).unwrap();
    assert!((120_000..130_000).contains(&at), "{at}");
    assert_eq!(n.run(8 * 3_600_000, &|_| None), []);
    assert_eq!((n.state(), since(&n)), (DomainState::Silent, Some(at)));
    assert!(n.asked.len() < 5 + 2 * 8 * 60, "{}", n.asked.len());
    // One is back: as before.
    let events = n.zone(n.now + 70_000, &zone);
    assert_eq!(words(&events), ["updated hall at [198.51.100.3]:8010"]);
    assert_eq!(since(&n), None);
    // The computer is somewhere else: with no server, or another one that is
    // silent, or says that there is none.
    n.b.set_network(n.now, &network(&[], &[name("example.com")]));
    let events = n.zone(n.now + 1_000, &zone);
    assert_eq!(words(&events), ["in doubt hall"]);
    assert_eq!(
        (n.state(), n.b.next_deadline(n.now)),
        (DomainState::NotAsked, None)
    );
    let at = since(&n);
    n.b.set_network(n.now, &network(&[server(8)], &[name("example.com")]));
    assert_eq!(n.run(n.now + 60_000, &|_| None), []);
    assert_eq!((n.state(), since(&n)), (DomainState::Silent, at));
    let events = n.zone(n.now + 70_000, &Zone::default());
    assert_eq!(words(&events), ["lost hall._nmos-query._tcp.example.com"]);
    // Silent from the start (the network is not up yet): found soon after
    // the server can be reached.
    let mut n = Net::new(&[1]);
    assert_eq!(n.run(20_000, &|_| None), []);
    assert_eq!(n.zone(40_000, &zone).len(), 1);
    // Of one that is listed and whose records nobody gives, what was known
    // stays.
    let mut n = Net::new(&[1]);
    assert_eq!(n.zone(100, &zone).len(), 1);
    let half = |ask: &Ask| {
        let m = zone.answer(&ask.query);
        let list = m.questions[0].record_type == TYPE_PTR;
        list.then(|| m.write().unwrap())
    };
    assert_eq!(words(&n.run(200_000, &half)), ["in doubt hall"]);
    assert_eq!(n.state(), DomainState::Has(1));
}

#[test]
fn an_answer_cut_short_is_asked_for_over_tcp() {
    let mut zone = Zone::default();
    for k in 0..40 {
        zone = zone.registry(&format!("hall{k}"), "198.51.100.3", 8010);
    }
    let cut = |ask: &Ask| {
        let mut m = zone.answer(&ask.query);
        if !ask.over_tcp && m.answers.len() > 10 {
            m.answers.truncate(10);
            m.truncated = true;
        }
        m.write().ok()
    };
    let mut n = Net::new(&[1]);
    assert_eq!(n.run(100, &cut).len(), 40);
    let over_tcp: Vec<u16> = n.asked.iter().filter(|a| a.1).map(|a| a.2).collect();
    assert_eq!(over_tcp, [TYPE_PTR]);
    // One that cannot be reached over TCP, or cuts short there too, has not
    // answered.
    for refuses in [false, true] {
        let mut n = Net::new(&[1]);
        for _ in 0..20 {
            while let Some(ask) = n.next() {
                if refuses && ask.over_tcp {
                    n.b.failed(n.now, ask.id);
                    continue;
                }
                let mut m = zone.answer(&ask.query);
                m.truncated = true;
                n.b.answer(n.now, ask.id, ask.server, &m.write().unwrap());
            }
        }
        assert_eq!(n.state(), DomainState::Silent, "{refuses}");
        assert_eq!(n.asked.len(), 3, "{:?}", n.asked);
    }
}

#[test]
fn what_is_kept_and_asked_is_bounded() {
    let mut zone = Zone::default();
    for k in 0..200 {
        zone = zone.registry(&format!("hall{k}"), "198.51.100.3", 8010);
    }
    for k in 0..50u8 {
        zone = zone.with(
            "hall0.example.com",
            0xffff_ffff,
            address(&format!("10.2.2.{k}")),
        );
    }
    let mut n = Net::new(&[1]);
    // Eight questions at a time.
    let first = n.next().unwrap();
    let list = zone.answer(&first.query).write().unwrap();
    n.b.answer(0, first.id, first.server, &list);
    let mut open = Vec::new();
    while let Some(ask) = n.next() {
        open.push(ask);
    }
    assert_eq!(open.len(), 8);
    let events = n.zone(60_000, &zone);
    assert_eq!((events.len(), n.b.services().count()), (64, 64));
    assert!(n.b.services().all(|s| s.addresses.len() <= 8));
    assert!(n.b.dropped() >= 136 + 43);
    // A record that lives for ever is asked for again in five minutes, one
    // that is over at once after half a minute.
    for (ttl, again) in [(u32::MAX, 300_000), (1, 30_000), (0, 30_000)] {
        let mut zone = Zone::default().registry("hall", "198.51.100.3", 80);
        zone.0.iter_mut().for_each(|r| r.ttl = ttl);
        let mut n = Net::new(&[1]);
        assert_eq!(n.zone(again - 1, &zone).len(), 1, "{ttl}: it counts");
        assert_eq!(n.asked.len(), 5, "{ttl}");
        assert_eq!(n.zone(again, &zone), [], "{ttl}");
        assert_eq!(n.asked.len(), 10, "{ttl}");
    }
    // Servers and domains; and never `local`, nor the root.
    let mut b = UnicastBrowser::new(SERVICE, UnicastLimits::default()).unwrap();
    let domains: Vec<Name> = ["local", "a.LOCAL", ".", "one.example", "ONE.example", "lan"]
        .iter()
        .map(|d| name(d))
        .chain((0..9).map(|k| name(&format!("{k}.example"))))
        .collect();
    let servers: Vec<SocketAddr> = (1..9).map(server).collect();
    b.set_network(0, &network(&servers, &domains));
    let browsed: Vec<String> = b.domains().map(|(d, _)| d.to_string()).collect();
    assert_eq!(browsed, ["one.example", "lan", "0.example", "1.example"]);
}

/// Servers that say anything at all, in any order: the browser stays in
/// its bounds, never spins, and its events add up to what it has.
#[test]
fn whatever_the_servers_say_it_holds() {
    let honest = Zone::default()
        .registry("hall", "198.51.100.3", 8010)
        .registry("van", "198.51.100.4", 80);
    // One name in capitals or not: a changed byte may be a letter's case.
    let key = |name: &Name| name.to_string().to_ascii_lowercase();
    for seed in seeds(1, 399) {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut below = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 20) % n
        };
        let mut n = Net::new(&[1, 2, 3]);
        let mut open: Vec<Ask> = Vec::new();
        let mut has: BTreeSet<String> = BTreeSet::new();
        for _ in 0..300 {
            while let Some(ask) = n.next() {
                open.push(ask);
            }
            assert!(open.len() <= 400);
            match below(10) {
                0 => {
                    let some: Vec<SocketAddr> = (1..=1 + below(3) as u8).map(server).collect();
                    let domains = [name("example.com"), name("example.org")];
                    let k = 1 + below(2) as usize;
                    n.b.set_network(n.now, &network(&some, &domains[..k]));
                }
                1 => n.now += [1, 500, 2_000, 60_000, 400_000][below(5) as usize],
                2 if !open.is_empty() => {
                    let k = below(open.len() as u64) as usize;
                    n.b.failed(n.now, open[k].id);
                }
                _ if !open.is_empty() => {
                    let k = below(open.len() as u64) as usize;
                    let ask = open.swap_remove(k);
                    let mut m = honest.answer(&ask.query);
                    match below(8) {
                        0 => m.rcode = below(16) as u8,
                        1 => m.truncated = true,
                        2 => m.answers.clear(),
                        3 => m.answers = honest.0.clone(),
                        4 => m.answers.iter_mut().for_each(|r| r.ttl = below(3) as u32),
                        _ => {}
                    }
                    let mut bytes = m.write().unwrap();
                    if below(8) == 0 {
                        let at = below(bytes.len() as u64) as usize;
                        bytes[at] = below(256) as u8;
                    }
                    n.b.answer(n.now, ask.id, ask.server, &bytes);
                }
                _ => {}
            }
            n.b.handle_timeout(n.now);
            while let Some(event) = n.b.poll_event() {
                let adds_up = match &event {
                    Event::Found(s) => has.insert(key(&s.name)),
                    Event::Updated(s) => has.contains(&key(&s.name)),
                    Event::Lost { name, .. } => has.remove(&key(name)),
                    _ => true,
                };
                assert!(adds_up, "seed {seed}: {event:?}, and there are {has:?}");
            }
            let now: BTreeSet<String> = n.b.services().map(|s| key(&s.name)).collect();
            assert_eq!(has, now, "seed {seed}");
        }
        // The network is well again: all is found.
        n.b.set_network(n.now, &network(&[server(9)], &[name("example.com")]));
        n.zone(n.now + 310_000, &honest);
        assert_eq!(n.b.services().count(), 2, "seed {seed}");
    }
}

#[test]
fn an_answer_is_believed_only_about_what_was_asked() {
    // The answer about "two" says where "one" is, and lists a third.
    let good = Zone::default()
        .registry("one", "198.51.100.1", 80)
        .registry("two", "198.51.100.2", 80);
    let list = format!("{SERVICE}.example.com");
    let of = |label: &str| format!("{label}.{SERVICE}.example.com");
    let more = Zone::default()
        .with(&list, 120, RecordData::Ptr(name(&of("three"))))
        .with(&of("one"), 120, srv(0, 81, "evil.example.com"))
        .with("one.example.com", 120, address("203.0.113.66"))
        .registry("three", "203.0.113.66", 80);
    let mut net = Net::new(&[1]);
    let events = net.run(1_000, &|ask| {
        let mut m = good.answer(&ask.query);
        if m.questions[0].name != name(&list) {
            let asked = m.questions[0].name.clone();
            let more = more.0.iter().filter(|r| r.name != asked);
            m.answers.extend(more.clone().cloned());
            m.additionals.extend(more.cloned());
        }
        m.write().ok()
    });
    let mut found: Vec<_> = net.b.services().collect();
    found.sort_by_key(|s| s.port);
    assert_eq!((events.len(), found.len()), (2, 2));
    for s in found {
        assert!(s.port == 80 && s.addresses[0] != "203.0.113.66".parse::<IpAddr>().unwrap());
    }
}

#[test]
fn one_question_about_a_name_is_open_at_a_time() {
    // Two domains whose services are at one host; answers take a while.
    let mut zone = Zone::default();
    for (n, domain) in ["example.com", "example.org"].iter().enumerate() {
        for label in ["a", "b", "c"] {
            let instance = format!("{label}.{SERVICE}.{domain}");
            zone = zone
                .with(
                    &format!("{SERVICE}.{domain}"),
                    120,
                    RecordData::Ptr(name(&instance)),
                )
                .with(&instance, 120, srv(0, 80 + n as u16, "host.example.net"))
                .with(&instance, 120, RecordData::Txt(Txt::new(["x=1"]).unwrap()));
        }
    }
    let zone = zone.with("host.example.net", 120, address("198.51.100.1"));
    let mut net = Net::new(&[1]);
    let domains = [name("example.com"), name("example.org")];
    net.b.set_network(0, &network(&[server(1)], &domains));
    let mut open: Vec<Ask> = Vec::new();
    let mut most = 0;
    for _ in 0..1_000 {
        while let Some(ask) = net.next() {
            open.push(ask);
        }
        most = most.max(open.len());
        let asked = |a: &Ask| Message::parse(&a.query).unwrap().questions[0].name.clone();
        let names: Vec<Name> = open.iter().map(asked).collect();
        for (n, one) in names.iter().enumerate() {
            assert!(!names[..n].contains(one), "{one} is asked about twice");
        }
        let next = net.b.next_deadline(net.now).unwrap();
        assert!(next > net.now, "it would spin");
        if open.is_empty() {
            break;
        }
        net.now += 10;
        let ask = open.remove(0);
        let answer = zone.answer(&ask.query).write().unwrap();
        assert!(net.b.answer(net.now, ask.id, ask.server, &answer));
    }
    assert!(
        most >= 6,
        "different names are asked about together: {most}"
    );
    assert_eq!(net.b.services().count(), 6);
}

#[test]
fn a_private_networks_names_are_not_asked_of_the_internet() {
    let public: SocketAddr = "198.51.100.53:53".parse().unwrap();
    let near = [
        "127.0.0.53:53",
        "192.168.0.1:53",
        "100.64.0.1:53",
        "[::1]:53",
        "[fd12::1]:53",
        "[fe80::1%2]:53",
        "[::ffff:192.168.0.1]:53",
    ];
    let private = [
        "lan",
        "studio",
        "fritz.box",
        "x.mshome.net",
        "corp.internal",
        "Studio.HOME.arpa",
        "a.b.corp",
        "x.localdomain",
        "hall.test",
    ];
    let first = |servers: &[SocketAddr], domain: &str, anywhere| {
        let mut b = UnicastBrowser::new(SERVICE, UnicastLimits::default()).unwrap();
        b.ask_private_names_anywhere(anywhere);
        b.set_network(0, &network(servers, &[name(domain)]));
        let ask = b.poll_ask(0, &mut || 1);
        assert!(b.next_deadline(0).is_none_or(|at| at > 0), "it would spin");
        let state = b.domains().next().unwrap().1;
        (ask.map(|a| a.server), state == DomainState::NotAsked)
    };
    for domain in private {
        assert_eq!(first(&[public], domain, false), (None, true), "{domain}");
        assert_eq!(first(&[public], domain, true).0, Some(public));
        for server in near {
            let server = server.parse().unwrap();
            // The one that is near, though the other comes first.
            let found = first(&[public, server], domain, false);
            assert_eq!(found, (Some(server), false), "{domain} {server}");
        }
    }
    for domain in [
        "example.com",
        "arpa.example",
        "lan.example.com",
        "home.example",
        "studio.box",
        "studio.net",
    ] {
        assert_eq!(first(&[public], domain, false).0, Some(public), "{domain}");
    }

    // The near one is silent, from the start or after it gave the list and
    // the host: the internet's hears nothing, whichever comes first.
    for domain in private {
        let near: SocketAddr = near[1].parse().unwrap();
        for servers in [[near, public], [public, near]] {
            for host in ["", "desk.", "a.b.desk."] {
                let host = format!("{host}{domain}");
                let some = Zone::default()
                    .with(
                        &format!("{SERVICE}.{domain}"),
                        60,
                        RecordData::Ptr(name(&format!("Secret.{SERVICE}.{domain}"))),
                    )
                    .with(&format!("Secret.{SERVICE}.{domain}"), 60, srv(0, 80, &host));
                for silent in [true, false] {
                    let mut n = Net::new(&[]);
                    n.b.set_network(0, &network(&servers, &[name(domain)]));
                    n.run(200_000, &|ask| {
                        let m = some.answer(&ask.query);
                        (!silent && !m.answers.is_empty()).then(|| m.write().unwrap())
                    });
                    let all_near = n.asked.iter().all(|(s, ..)| *s == near);
                    assert!(n.asked.len() > 5 && all_near, "{domain} {host}");
                }
            }
        }
    }
    // And when the network has only that one, nothing is asked any more.
    let near: SocketAddr = "192.168.0.1:53".parse().unwrap();
    let mut n = Net::new(&[]);
    n.b.set_network(0, &network(&[near, public], &[name("lan")]));
    n.run(400_000, &|_| None);
    assert!(n.asked.len() > 10 && n.asked.iter().all(|(s, ..)| *s == near));
    assert_eq!(n.state(), DomainState::Silent);

    let lan = Zone::default()
        .with(
            &format!("{SERVICE}.lan"),
            60,
            RecordData::Ptr(name(&format!("x.{SERVICE}.lan"))),
        )
        .with(&format!("x.{SERVICE}.lan"), 60, srv(0, 80, "x.lan"))
        .with(
            &format!("x.{SERVICE}.lan"),
            60,
            RecordData::Txt(Txt::new(["a=1"]).unwrap()),
        )
        .with("x.lan", 60, address("192.0.2.7"));
    assert_eq!(n.zone(500_000, &lan).len(), 1);
    n.b.set_network(500_000, &network(&[public], &[name("lan")]));
    let events = n.zone(501_000, &lan);
    assert_eq!(words(&events), ["in doubt x"]);
    assert_eq!(n.state(), DomainState::NotAsked);

    // A record that names a host here, or under `local`: not asked for.
    // (Nor one under a private domain that this computer looks in.)
    for host in ["hall.lan", "hall.local", "hall", "nas.studio"] {
        let instance = format!("hall.{SERVICE}.example.com");
        let zone =
            Zone::default()
                .registry("hall", "192.0.2.7", 80)
                .registry("other", "192.0.2.8", 80);
        let mut zone = zone;
        zone.0[1].data = srv(0, 80, host);
        assert_eq!(zone.0[1].name, name(&instance));
        let mut n = Net::new(&[]);
        let domains = [name("example.com"), name("studio")];
        n.b.set_network(0, &network(&[public], &domains));
        let events = n.run(1_000, &|ask| {
            let m = zone.answer(&ask.query);
            assert_ne!(m.questions[0].name, name(host));
            m.write().ok()
        });
        assert_eq!(events.len(), 1, "the other one is found");
    }
}

#[test]
fn a_domain_is_asked_only_of_the_servers_it_came_with() {
    // The café's network, and the office's VPN with its domain; both have
    // one domain too.
    let networks = [
        DnsNetwork::new(
            vec![server(1)],
            vec![name("cafe.example"), name("both.example")],
        ),
        DnsNetwork::new(vec![server(2), server(3)], vec![name("office.example")]),
        DnsNetwork::new(vec![server(4)], vec![name("both.example")]),
        DnsNetwork::new(vec![], vec![name("none.example")]),
    ];
    let mut n = Net::new(&[]);
    n.b.set_network(0, &networks);
    let asked = std::cell::RefCell::new(BTreeSet::new());
    let mut run = |networks: &[DnsNetwork]| {
        n.b.set_network(n.now, networks);
        asked.borrow_mut().clear();
        n.run(n.now + 400_000, &|ask| {
            let about = Message::parse(&ask.query).unwrap().questions[0]
                .name
                .to_string();
            let domain = about
                .trim_start_matches(SERVICE)
                .trim_matches('.')
                .to_string();
            asked.borrow_mut().insert((domain, ask.server));
            None
        });
        let states: Vec<_> = n.b.domains().map(|d| d.1).collect();
        (asked.borrow().clone(), states)
    };
    let of = |d: &str, k| (format!("{d}.example"), server(k));
    let all = [
        of("both", 1),
        of("both", 4),
        of("cafe", 1),
        of("office", 2),
        of("office", 3),
    ];
    let (asked_now, states) = run(&networks);
    assert_eq!(asked_now, BTreeSet::from(all));
    let silent = DomainState::Silent;
    assert_eq!(states, [silent, silent, silent, DomainState::NotAsked]);
    // The VPN ends: nobody else is asked about its domain.
    let (asked_now, _) = run(&networks[..1]);
    assert_eq!(asked_now, BTreeSet::from([of("both", 1), of("cafe", 1)]));
}

#[test]
fn what_contradicts_itself_is_an_error_at_the_start() {
    let new = |service: &str, change: &dyn Fn(&mut UnicastLimits)| {
        let mut limits = UnicastLimits::default();
        change(&mut limits);
        UnicastBrowser::new(service, limits).map(|_| ())
    };
    for service in [
        "nmos-query",
        "_nmos-query",
        "nmos._tcp",
        "",
        "_a._tcp.local",
        "_a._tcp.",
    ] {
        let made = new(service, &|_| ());
        let good = service == "_a._tcp.";
        assert_eq!(
            made.err(),
            (!good).then_some(UnicastError::BadService),
            "{service}"
        );
    }
    for change in [
        &(|l: &mut UnicastLimits| l.soonest = 600_000) as &dyn Fn(&mut UnicastLimits),
        &|l| l.latest = 10_000,
        &|l| l.after_silence = 60_001,
        &|l| l.max_silence = u64::MAX,
        &|l| l.soonest = 0,
        &|l| l.answer_within = 0,
        &|l| l.tries = 0,
        &|l| l.at_once = 0,
        &|l| l.max_events = 0,
        &|l| l.max_servers = 0,
    ] {
        assert_eq!(new(SERVICE, change), Err(UnicastError::BadLimits));
    }
    // The ends of what is good, and of the clock.
    let mut limits = UnicastLimits::default();
    (limits.soonest, limits.latest) = (1, 366 * 86_400_000);
    let mut b = UnicastBrowser::new(SERVICE, limits).unwrap();
    b.set_network(u64::MAX - 5, &network(&[server(1)], &[name("example.com")]));
    assert!(b.poll_ask(u64::MAX - 5, &mut || 1).is_some());
    b.handle_timeout(u64::MAX);
    assert!(b.poll_ask(u64::MAX, &mut || 1).is_some());
}

#[test]
fn events_that_nobody_takes_are_bounded_and_that_is_said() {
    let mut limits = UnicastLimits::default();
    limits.max_events = 10;
    let mut n = Net::new(&[1]);
    n.b = UnicastBrowser::new(SERVICE, limits).unwrap();
    n.b.set_network(0, &network(&[server(1)], &[name("example.com")]));
    let mut zone = Zone::default();
    for k in 0..25 {
        zone = zone.registry(&format!("hall{k}"), "192.0.2.7", 80);
    }
    for _ in 0..200 {
        while let Some(ask) = n.next() {
            let bytes = zone.answer(&ask.query).write().unwrap();
            n.b.answer(0, ask.id, ask.server, &bytes);
        }
    }
    let events: Vec<Event> = std::iter::from_fn(|| n.b.poll_event()).collect();
    assert_eq!(events[0], Event::EventsDropped);
    assert!(events.len() <= 10 && !events[1..].contains(&Event::EventsDropped));
    assert_eq!(n.b.services().count(), 25, "the list has all");
}

#[test]
fn one_that_is_listed_and_not_whole_is_said_to_be_so() {
    let whole = Zone::default().registry("hall", "192.0.2.7", 80);
    let cases = [(1, Missing::Srv), (2, Missing::Txt), (3, Missing::Address)];
    for (without, missing) in cases {
        let mut zone = whole.clone();
        zone.0.remove(without);
        let mut n = Net::new(&[1]);
        assert_eq!(n.zone(1_000, &zone), []);
        assert_eq!(n.state(), DomainState::Incomplete(1), "{missing:?}");
        let said: Vec<_> =
            n.b.incomplete()
                .map(|i| (i.name.to_string(), i.missing))
                .collect();
        assert_eq!(
            said,
            [("hall._nmos-query._tcp.example.com".into(), missing)]
        );
        // Beside one that is whole; and when it is mended.
        let two = zone.registry("van", "192.0.2.8", 80);
        assert_eq!(n.zone(301_000, &two).len(), 1);
        assert_eq!(
            (n.state(), n.b.incomplete().count()),
            (DomainState::Has(1), 1)
        );
        n.zone(602_000, &whole);
        assert_eq!(
            (n.state(), n.b.incomplete().count()),
            (DomainState::Has(1), 0)
        );
    }
}

#[test]
fn a_server_that_fails_for_ipv6_only_holds_nothing_back() {
    // (RFC 4074 describes such servers.) An error, or silence.
    for silent in [false, true] {
        let with = |ip: &str| Zone::default().registry("hall", ip, 80);
        let says = |zone: Zone, fails: bool| {
            move |ask: &Ask| {
                let mut m = zone.answer(&ask.query);
                if fails && m.questions[0].record_type == TYPE_AAAA {
                    m.rcode = 2;
                    m.answers.clear();
                    return (!silent).then(|| m.write().unwrap());
                }
                m.write().ok()
            }
        };
        let mut n = Net::new(&[1]);
        let found = n.run(60_000, &says(with("192.0.2.1"), true));
        assert_eq!(words(&found), ["found hall at [192.0.2.1]:80"]);
        // Confirmed by every round, and followed where it goes.
        assert_eq!(n.run(400_000, &says(with("192.0.2.1"), true)), []);
        let moved = n.run(560_000, &says(with("192.0.2.9"), true));
        assert_eq!(words(&moved), ["updated hall at [192.0.2.9]:80"]);
        // An IPv6 address that was known stays while only that is not
        // answered, and goes when the server says that there is none.
        let host = "hall.example.com";
        let both = with("192.0.2.9").with(host, 120, address("2001:db8::9"));
        let more = n.run(700_000, &says(both.clone(), false));
        assert_eq!(
            words(&more),
            ["updated hall at [192.0.2.9, 2001:db8::9]:80"]
        );
        let moved = n.run(840_000, &says(with("192.0.2.1"), true));
        assert_eq!(
            words(&moved),
            ["updated hall at [192.0.2.1, 2001:db8::9]:80"]
        );
        let less = n.run(980_000, &says(with("192.0.2.1"), false));
        assert_eq!(words(&less), ["updated hall at [192.0.2.1]:80"]);
        assert!(n.b.services().all(|s| s.unconfirmed_since.is_none()));
    }
}

/// A browse for RAVENNA's sessions, as Anyway Stream makes it.
fn sessions(limits: UnicastLimits) -> Net {
    let mut n = Net::new(&[]);
    n.b = UnicastBrowser::new(SESSIONS, limits).unwrap();
    n.b.leave_txt_out(true);
    n.b.set_network(0, &network(&[server(1)], &[name("example.com")]));
    n
}

const SESSIONS: &str = "_ravenna_session._sub._rtsp._tcp";

fn many() -> UnicastLimits {
    let mut limits = UnicastLimits::default();
    (limits.max_instances, limits.at_once) = (1_024, 16);
    limits.latest = limits.soonest;
    limits
}

impl Zone {
    /// A session as RAVENNA's zones have it: listed by its subtype, and
    /// without a TXT record.
    fn session(self, label: &str, ip: &str) -> Zone {
        let (instance, host) = (
            format!("{label}._rtsp._tcp.example.com"),
            "desk.example.com",
        );
        self.listed(label)
            .with(&instance, 0, srv(0, 8554, host))
            .with(host, 0, address(ip))
    }

    fn listed(self, label: &str) -> Zone {
        let instance = format!("{label}._rtsp._tcp.example.com");
        let list = format!("{SESSIONS}.example.com");
        self.with(&list, 0, RecordData::Ptr(name(&instance)))
    }

    /// Answers as a server that says nothing about names it does not have.
    fn or_silence(&self, query: &[u8]) -> Option<Vec<u8>> {
        let m = self.answer(query);
        (m.rcode == 0).then(|| m.write().unwrap())
    }
}

#[test]
fn a_subtype_is_browsed_and_txt_records_may_be_left_out() {
    let zone = Zone::default().session("Mix", "198.51.100.7");
    let mut n = sessions(UnicastLimits::default());
    let events = n.zone(100_000, &zone);
    assert_eq!(words(&events), ["found Mix at [198.51.100.7]:8554"]);
    let Event::Found(found) = &events[0] else {
        panic!()
    };
    assert_eq!(found.txt, Txt::default());
    let txt = |n: &Net| n.asked.iter().any(|(.., kind)| *kind == TYPE_TXT);
    assert!(!txt(&n), "nor is it asked for");
    // Else it is a zone half made.
    let mut n = sessions(UnicastLimits::default());
    n.b.leave_txt_out(false);
    assert_eq!(n.zone(100_000, &zone), []);
    assert!(txt(&n));
    assert_eq!(n.b.incomplete().next().unwrap().missing, Missing::Txt);
    for bad in [
        "._sub._rtsp._tcp",
        "a.b._sub._rtsp._tcp",
        "_a._sub._rtsp",
        "_a._sub._b._sub._rtsp._tcp",
    ] {
        let made = UnicastBrowser::new(bad, UnicastLimits::default());
        assert_eq!(made.err(), Some(UnicastError::BadService), "{bad}");
    }
}

/// A caller that takes the best has them all to choose from; but a name that
/// is dead does not hold back the others for longer than an answer may take.
#[test]
fn what_is_whole_is_told_together_or_as_it_comes() {
    let two = Zone::default()
        .registry("hall", "198.51.100.3", 8010)
        .registry("van", "198.51.100.4", 8010);
    // All answer, each after 100 ms: nothing is told before all is known.
    let mut n = Net::new(&[1]);
    let mut open: Vec<(u64, Ask)> = Vec::new();
    for now in (0..1_000).step_by(50) {
        n.now = now;
        let (due, later) = open.into_iter().partition(|(at, _)| now >= at + 100);
        open = later;
        for (_, ask) in due {
            let answer = two.answer(&ask.query).write().unwrap();
            n.b.answer(now, ask.id, ask.server, &answer);
        }
        open.extend(std::iter::from_fn(|| n.next()).map(|ask| (now, ask)));
        let told = std::iter::from_fn(|| n.b.poll_event()).count();
        assert!(told == 0 || (told == 2 && open.is_empty()), "{now}: {told}");
    }
    assert_eq!(n.state(), DomainState::Has(2));

    // One is dead.
    let list = format!("{SERVICE}.example.com");
    let dead = RecordData::Ptr(name(&format!("dead.{SERVICE}.example.com")));
    let zone = two.clone().with(&list, 120, dead);
    let mut n = Net::new(&[1]);
    assert_eq!(n.run(1_999, &|a| zone.or_silence(&a.query)), []);
    let events = n.run(2_000, &|a| zone.or_silence(&a.query));
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(n.state(), DomainState::Has(2));
    // It is said to lack what it lacks once it was asked for twice, and
    // nothing is told twice.
    assert_eq!(n.b.incomplete().count(), 0);
    assert_eq!(n.run(5_000, &|a| zone.or_silence(&a.query)), []);
    assert_eq!(n.b.incomplete().next().unwrap().missing, Missing::Srv);
    let of_dead = n.asked.iter().filter(|(.., kind)| *kind == TYPE_SRV);
    assert_eq!(of_dead.count(), 4, "the dead one twice, and not its TXT");
    // One of the good ones goes: that is told early too.
    let left = Zone::default().registry("van", "198.51.100.4", 8010);
    let dead = RecordData::Ptr(name(&format!("dead.{SERVICE}.example.com")));
    let left = left.with(&list, 120, dead);
    let events = n.run(122_500, &|a| left.or_silence(&a.query));
    assert_eq!(words(&events), ["lost hall._nmos-query._tcp.example.com"]);
}

/// A list with a record that cannot be read may name whoever is missing.
#[test]
fn a_list_that_is_not_read_whole_loses_nobody() {
    let zone = Zone::default().session("Mix", "198.51.100.7");
    for dead in [false, true] {
        let mut n = sessions(UnicastLimits::default());
        assert_eq!(n.zone(1_000, &zone).len(), 1);
        let whole = std::cell::Cell::new(false);
        let says = |ask: &Ask| {
            let mut m = zone.answer(&ask.query);
            if m.questions[0].record_type != TYPE_PTR {
                return (m.rcode == 0).then(|| m.write().unwrap());
            }
            if dead {
                m.answers = Zone::default().listed("Dead").listed("Mix").0;
            }
            if whole.get() {
                m.answers.pop();
                return m.write().ok();
            }
            let mut bytes = m.write().unwrap();
            // Its last name ends in a pointer past the message's end.
            let end = bytes.len();
            bytes[end - 2..].copy_from_slice(&[0xff, 0xff]);
            let read = Message::parse(&bytes).unwrap();
            assert_eq!((read.answers.len(), read.skipped), (usize::from(dead), 1));
            Some(bytes)
        };
        // It is said that nobody confirms it: once, and since when.
        assert_eq!(words(&n.run(100_000, &says)), ["in doubt Mix"], "{dead}");
        assert_eq!(n.state(), DomainState::Has(1));
        let since = n.b.services().next().unwrap().unconfirmed_since;
        assert_eq!(since, Some(if dead { 34_000 } else { 30_000 }));
        whole.set(true);
        let events = n.run(200_000, &says);
        assert_eq!(
            words(&events),
            ["lost Mix._rtsp._tcp.example.com"],
            "{dead}"
        );
    }
}

/// Names that nobody answers about at all; and names whose service is
/// answered and whose hosts are silent.
#[test]
fn dead_names_keep_nobody_out() {
    let good = Zone::default().session("Mix", "198.51.100.7");
    for half_dead in [false, true] {
        let mut dead = Zone::default();
        for k in 0..400 {
            dead = dead.listed(&format!("Dead {k}"));
        }
        let lists = std::cell::Cell::new(0);
        let says = |ask: &Ask| {
            let mut m = good.answer(&ask.query);
            let question = m.questions[0].clone();
            if question.record_type == TYPE_PTR {
                lists.set(lists.get() + 1);
                // It comes with the second list.
                let first = lists.get() == 1;
                m.answers = dead.0.clone();
                m.answers
                    .extend(good.0[..1].iter().filter(|_| !first).cloned());
                return m.write().ok();
            }
            if m.rcode != 0 && half_dead && question.record_type == TYPE_SRV {
                let host = format!("silent.{}", question.name);
                let service = Record::new(question.name, 0, srv(0, 8554, &host));
                (m.rcode, m.answers) = (0, vec![service]);
            }
            (m.rcode == 0).then(|| m.write().unwrap())
        };
        let mut n = sessions(many());
        let mut at = 0;
        while n.b.services().next().is_none() {
            at += 1_000;
            // (It is behind 400: 16 at a time, 4 s each, from 30 s on. Of a
            // host that is silent both families are asked for: 6 s.)
            let bound = if half_dead { 220_000 } else { 170_000 };
            assert!(at <= bound, "half dead {half_dead}: not found");
            assert!(n.run(at, &says).len() <= 1);
        }
        println!("half dead {half_dead}: found after {} s", at / 1_000);
        // The list was asked for all the while.
        assert!(lists.get() as u64 >= at / 34_000, "{}", lists.get());
        // And it stays, confirmed.
        assert_eq!(n.run(at + 300_000, &says), []);
        assert_eq!(n.b.services().next().unwrap().unconfirmed_since, None);
    }
}

/// For any mix: each that is listed is asked about within a time that follows
/// from how many there are, and whoever answers is found.
#[test]
fn every_name_is_asked_about_in_time_whatever_the_others_are() {
    let mut worst = (0, 0);
    for seed in seeds(1, 16) {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut below = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 20) % n
        };
        let most = [1_000, 40, 40, 300, 300, 300, 100, 17][(seed % 8) as usize];
        let whole = below(101);
        let half = whole + below(101 - whole);
        let change = [0, 1, 30][below(3) as usize];
        let kind = |n: u64| n * 37 % 100;
        // Each is silent for at most 6 s (the service, or both families of
        // the host), 16 at once; and once more for those that were open when
        // a list was due.
        let bound = 2 * (most / 16 + 2) * 6_000 + 30_000;
        let mut names: Vec<u64> = (0..most).collect();
        let mut new = most;
        let mut n = sessions(many());
        let mut waits: std::collections::BTreeMap<u64, u64> = Default::default();
        let mut open: Vec<(u64, Ask)> = Vec::new();
        let mut last_list = 0;
        for step in 0..(2 * bound / 200) {
            n.now = step * 200;
            let now = n.now;
            for (_, ask) in std::mem::take(&mut open) {
                let mut m = Message::parse(&ask.query).unwrap();
                (m.response, m.edns) = (true, None);
                let question = m.questions[0].clone();
                let text = question.name.to_string();
                let digits: String = text[1..].chars().take_while(char::is_ascii_digit).collect();
                let of = digits.parse::<u64>().unwrap_or_default();
                m.answers = match question.record_type {
                    TYPE_PTR => {
                        assert!(now - last_list <= 35_000, "seed {seed}: the list waits: {last_list} to {now}, {most} {whole} {half} {change}");
                        last_list = now;
                        for _ in 0..change {
                            let at = below(most) as usize;
                            waits.remove(&names[at]);
                            names[at] = new;
                            new += 1;
                        }
                        for one in &names {
                            waits.entry(*one).or_insert(now);
                        }
                        let all = names
                            .iter()
                            .map(|n| Zone::default().listed(&format!("s{n}")));
                        all.flat_map(|z| z.0).collect()
                    }
                    TYPE_SRV if kind(of) < half => {
                        let host = srv(0, 8554, &format!("h{of}.example.com"));
                        vec![Record::new(question.name, 0, host)]
                    }
                    TYPE_SRV => continue,
                    _ if text.starts_with('s') => Vec::new(),
                    _ if kind(of) >= whole => continue,
                    TYPE_AAAA => Vec::new(),
                    _ => vec![Record::new(question.name, 0, address("198.51.100.7"))],
                };
                n.b.answer(now, ask.id, ask.server, &m.write().unwrap());
            }
            while let Some(ask) = n.next() {
                let question = Message::parse(&ask.query).unwrap().questions[0].clone();
                if question.record_type == TYPE_SRV {
                    let text = question.name.to_string();
                    let digits: String =
                        text[1..].chars().take_while(char::is_ascii_digit).collect();
                    let since = waits.insert(digits.parse().unwrap(), now);
                    worst = worst.max((now - since.unwrap_or(now), seed));
                }
                open.push((now, ask));
            }
            n.b.handle_timeout(now);
            while n.b.poll_event().is_some() {}
            for (one, since) in &waits {
                assert!(
                    now - since <= bound,
                    "seed {seed}: s{one} of {most} waits for {} s, {whole} whole, {half} answer \
                     about the service, {change} change",
                    (now - since) / 1_000
                );
            }
        }
        if change == 0 {
            let good = names.iter().filter(|n| kind(**n) < whole).count();
            assert_eq!(n.b.services().count(), good, "seed {seed}");
        }
    }
    println!("the longest wait: {} s (seed {})", worst.0 / 1_000, worst.1);
}

/// Who was asked last when a list fell due is not believed afterwards.
#[test]
fn an_answer_to_a_round_that_is_over_is_not_taken() {
    let mut zone = Zone::default();
    for k in 0..200 {
        zone = zone.listed(&format!("Dead {k}"));
    }
    let mut n = sessions(many());
    let old = std::cell::RefCell::new(Vec::new());
    n.run(29_500, &|ask| {
        old.borrow_mut().push(ask.clone());
        zone.or_silence(&ask.query)
    });
    n.run(30_500, &|ask| zone.or_silence(&ask.query));
    for ask in old.into_inner() {
        let empty = Zone::default().answer(&ask.query).write().unwrap();
        assert!(!n.b.answer(n.now, ask.id, ask.server, &empty));
    }
}

/// Found by the fuzzer: the last question of a round is one that no server
/// may be asked, and the shortest-lived record has ended by then.
#[test]
fn a_round_that_ends_with_a_name_nobody_may_be_asked_begins_anew_at_once() {
    let list = format!("{SESSIONS}.example.com");
    let mix = "Mix._rtsp._tcp.example.com";
    let zone = Zone::default()
        .with(&list, 300, RecordData::Ptr(name(mix)))
        .with(mix, 0, srv(0, 8554, "desk.local"));
    let mut limits = many();
    limits.latest = 300_000;
    limits.answer_within = 35_000;
    let mut n = sessions(limits);
    let says = |ask: &Ask| zone.answer(&ask.query).write().unwrap();
    let ask = n.next().unwrap();
    assert!(n.b.answer(0, ask.id, ask.server, &says(&ask)));
    n.next().unwrap();
    // (Silent at first, so that the round takes long.)
    n.now = 35_000;
    let ask = n.next().unwrap();
    n.now = 40_000;
    assert!(n.b.answer(n.now, ask.id, ask.server, &says(&ask)));
    let ask = n.next().expect("the list again");
    assert_eq!(n.asked.last().unwrap().2, TYPE_PTR);
    assert_eq!(n.next(), None);
    assert_eq!(n.b.incomplete().next().unwrap().missing, Missing::Address);
    assert!(n.b.answer(n.now, ask.id, ask.server, &says(&ask)));
}

/// Found by the fuzzer: what stays of the family that a server fails for
/// counts as an address too, and comes after what it says now.
#[test]
fn addresses_that_stay_keep_to_the_bound() {
    let host = "hall.example.com";
    let one = |ip: &str| Zone::default().registry("hall", ip, 80);
    let before = one("2001:db8::1").with(host, 120, address("2001:db8::2"));
    let two = one("198.51.100.1").with(host, 120, address("198.51.100.2"));
    for (after, want) in [
        (two, "198.51.100.1, 198.51.100.2"),
        (one("198.51.100.1"), "198.51.100.1, 2001:db8::1"),
    ] {
        let mut limits = UnicastLimits::default();
        limits.max_addresses = 2;
        let mut n = Net::new(&[]);
        n.b = UnicastBrowser::new(SERVICE, limits).unwrap();
        n.b.set_network(0, &network(&[server(1)], &[name("example.com")]));
        assert_eq!(n.zone(1_000, &before).len(), 1);
        let events = n.run(130_000, &|ask| {
            let mut m = after.answer(&ask.query);
            if m.questions[0].record_type == TYPE_AAAA {
                m.rcode = 2;
                m.answers.clear();
            }
            m.write().ok()
        });
        assert_eq!(words(&events), [format!("updated hall at [{want}]:80")]);
        assert!(n.b.dropped() > 0);
    }
}

impl Net {
    /// Runs until `until`, each answer coming after `latency`. Gives what was
    /// told when, and the most questions that were waited for at once: also
    /// the sockets of a driver, which has one for each.
    fn run_late(
        &mut self,
        until: u64,
        latency: u64,
        says: &dyn Fn(&Ask) -> Option<Vec<u8>>,
    ) -> (Vec<(u64, Event)>, usize) {
        let (mut events, mut most) = (Vec::new(), 0);
        let mut sockets = Vec::new();
        loop {
            while let Some(ask) = self.next() {
                sockets.retain(|id| self.b.awaits(*id));
                sockets.push(ask.id);
                most = most.max(sockets.len());
                if let Some(bytes) = says(&ask) {
                    self.coming.push((self.now + latency, ask, bytes));
                }
            }
            let now = self.now;
            events.extend(std::iter::from_fn(|| self.b.poll_event()).map(|e| (now, e)));
            let answer = self.coming.iter().map(|c| c.0).min().unwrap_or(u64::MAX);
            let next = self.b.next_deadline(now).unwrap_or(u64::MAX);
            assert!(next > now, "it would spin");
            self.now = next.min(answer).min(until);
            if self.now == until {
                return (events, most);
            }
            let coming = std::mem::take(&mut self.coming);
            let (due, later) = coming.into_iter().partition(|c| c.0 <= self.now);
            self.coming = later;
            for (_, ask, bytes) in due {
                self.b.answer(self.now, ask.id, ask.server, &bytes);
            }
        }
    }
}

/// A message with NS and SOA records in the authority section, as BIND and
/// others send them, or a CNAME among the answers: this crate reads none of
/// these, and nothing is missing without them.
fn with_other_records(m: &Message) -> Vec<u8> {
    let mut bytes = m.write().unwrap();
    let owner: &[u8] = b"\x07example\x03com\x00";
    let soa = [b"\x02ns", owner, b"\x04root", owner, &[0; 20]].concat();
    for (section, kind, data) in [
        (6, 5, [b"\x05other", owner].concat()),
        (8, 2, [b"\x02ns", owner].concat()),
        (8, 6, soa),
    ] {
        bytes.extend(
            [
                owner,
                &[0, kind, 0, 1, 0, 0, 0, 120, 0, data.len() as u8],
                &data,
            ]
            .concat(),
        );
        bytes[section + 1] += 1;
    }
    let read = Message::parse(&bytes).unwrap();
    assert_eq!((read.answers.len(), read.skipped), (m.answers.len(), 3));
    bytes
}

/// Found by a review: such an answer counted as one that was not read whole,
/// and a registry that was taken out was there for ever.
#[test]
fn records_of_other_types_do_not_keep_who_has_gone() {
    let van = Zone::default().registry("van", "198.51.100.4", 80);
    let both = van.clone().registry("hall", "198.51.100.3", 8010);
    let mut n = Net::new(&[1]);
    let says = |zone: Zone| move |ask: &Ask| Some(with_other_records(&zone.answer(&ask.query)));
    assert_eq!(n.run(119_000, &says(both)).len(), 2);
    assert_eq!(n.asked.len(), 1 + 2 * 4);
    let events = n.run(121_000, &says(van));
    assert_eq!(words(&events), ["lost hall._nmos-query._tcp.example.com"]);
    // The last one, by "no such name".
    let events = n.run(241_000, &says(Zone::default()));
    assert_eq!(words(&events), ["lost van._nmos-query._tcp.example.com"]);
    // Nor is the list asked for sooner than its records say.
    let asked = n.asked.len();
    n.run(539_000, &says(Zone::default()));
    assert_eq!(n.asked.len(), asked);
}

/// `count` registries, whose records live `ttl` seconds.
fn registries(count: u32, ttl: u32) -> Zone {
    let mut zone = Zone::default();
    for k in 0..count {
        zone = zone.registry(&format!("hall{k}"), &format!("198.51.100.{k}"), 80);
    }
    zone.0.iter_mut().for_each(|r| r.ttl = ttl);
    zone
}

/// Found by a review: whoever was being asked about when the list fell due
/// went to the back of the queue, each time.
#[test]
fn a_server_silent_about_ipv6_keeps_nobody_out() {
    for (servers, latency) in [(1, 5), (3, 5), (3, 300), (1, 700)] {
        for count in [8, 16, 24, 32, 40, 48, 56, 60, 64] {
            let zone = registries(count, 0);
            let mut n = Net::new(&[1, 2, 3][..servers]);
            let (events, most) = n.run_late(61_000, latency, &|ask| {
                let m = zone.answer(&ask.query);
                (m.questions[0].record_type != TYPE_AAAA).then(|| m.write().unwrap())
            });
            let what = format!("{count} of {servers} servers after {latency} ms");
            assert_eq!(n.b.services().count(), count as usize, "{what}");
            assert_eq!(events.len(), count as usize, "{what}: each told once");
            assert!(most <= 8, "{what}");
        }
    }
}

/// Found by the random sites: a server that says nothing about the IPv6
/// addresses a host does not have, before others that are dead. Where one of
/// those was in its place when a host's turn came, nobody that lives was asked
/// for the addresses that host has, in any round.
#[test]
fn a_server_silent_about_what_is_not_there_is_asked_for_what_is() {
    let mut without = Vec::new();
    for (latency, count) in [5, 500, 600]
        .into_iter()
        .flat_map(|l| (1..=16).map(move |c| (l, c)))
    {
        // (And one whose host nobody says anything about: its questions end at other times.)
        let mut few = registries(count, 120).registry("dead", "198.51.100.201", 80);
        few.0.pop();
        let all = few.clone().registry("both", "198.51.100.200", 80);
        let host = all.0.last().unwrap().name.to_string();
        let all = all.with(&host, 120, address("2001:db8::5"));
        let mut n = Net::new(&[1, 2, 3]);
        for (until, zone) in [(100_000, few), (600_000, all)] {
            n.run_late(until, latency, &|ask| {
                let m = zone.answer(&ask.query);
                let says = ask.server == server(1) && !m.answers.is_empty();
                says.then(|| m.write().unwrap())
            });
        }
        assert_eq!(n.b.services().count(), count as usize + 1);
        let both = n.b.services().find(|s| s.instance == "both").unwrap();
        if both.addresses.len() != 2 {
            without.push((latency, count));
        }
    }
    assert_eq!(without, [], "after so many ms, beside so many others");
}

/// Found by a review: with short limits no round was ever whole, and there
/// were twice as many sockets as questions that may be open.
#[test]
fn short_limits_find_all_too() {
    for (soonest, latency) in [
        (1, 60),
        (100, 60),
        (1_000, 60),
        (100, 1_900),
        (1_000, 1_900),
    ] {
        let mut limits = UnicastLimits::default();
        (limits.soonest, limits.latest) = (soonest, soonest.max(2_000));
        let mut n = Net::new(&[]);
        n.b = UnicastBrowser::new(SERVICE, limits).unwrap();
        n.b.set_network(0, &network(&[server(1)], &[name("example.com")]));
        let zone = registries(20, 0);
        let (_, most) = n.run_late(120_000, latency, &|ask| {
            let m = zone.answer(&ask.query);
            (m.questions[0].record_type != TYPE_AAAA).then(|| m.write().unwrap())
        });
        assert_eq!(n.b.services().count(), 20, "{soonest} {latency}");
        assert!(most <= 8, "{soonest} {latency}: {most} sockets");
    }
}

/// The other one's questions have their turn too, however many names in the
/// first are dead.
#[test]
fn a_domain_full_of_dead_names_does_not_keep_the_next_one_waiting() {
    let mut zone = Zone::default().registry("hall", "198.51.100.3", 80);
    for r in &mut zone.0 {
        let text = r.name.to_string().replace("example.com", "example.org");
        r.name = name(&text);
        if let RecordData::Ptr(to) | RecordData::Srv { target: to, .. } = &mut r.data {
            *to = name(&to.to_string().replace("example.com", "example.org"));
        }
    }
    for k in 0..64 {
        let dead = format!("dead{k}.{SERVICE}.example.com");
        zone = zone.with(
            &format!("{SERVICE}.example.com"),
            0,
            RecordData::Ptr(name(&dead)),
        );
    }
    let mut n = Net::new(&[]);
    let domains = [name("example.com"), name("example.org")];
    n.b.set_network(0, &network(&[server(1)], &domains));
    let events = n.run(15_000, &|ask| zone.or_silence(&ask.query));
    assert_eq!(words(&events), ["found hall at [198.51.100.3]:80"]);
}

/// Found by the random sites: where the list is due again before all were
/// asked about, each round was young, so the domains took no turns, and the
/// first had nearly all of them.
#[test]
fn a_domain_whose_list_is_soon_due_does_not_keep_the_next_one_waiting() {
    let mut zone = registries(30, 0);
    let mut other = registries(30, 0);
    for r in &mut other.0 {
        let there = |n: &Name| name(&n.to_string().replace("example.com", "example.org"));
        r.name = there(&r.name);
        if let RecordData::Ptr(to) | RecordData::Srv { target: to, .. } = &mut r.data {
            *to = there(to);
        }
    }
    zone.0.extend(other.0);
    let mut limits = UnicastLimits::default();
    limits.soonest = 100;
    let mut n = Net::new(&[]);
    n.b = UnicastBrowser::new(SERVICE, limits).unwrap();
    let domains = [name("example.com"), name("example.org")];
    n.b.set_network(0, &network(&[server(1), server(2)], &domains));
    // (The second is dead, and the first says nothing about IPv6.)
    let asked = [Cell::new(0), Cell::new(0)];
    n.run_late(120_000, 5, &|ask| {
        let m = zone.answer(&ask.query);
        let question = &m.questions[0];
        let to_first = ask.server == server(1);
        if to_first && question.record_type == TYPE_SRV {
            let of = usize::from(question.name.to_string().contains("example.org"));
            asked[of].set(asked[of].get() + 1);
        }
        let says = to_first && question.record_type != TYPE_AAAA;
        says.then(|| m.write().unwrap())
    });
    let [first, second] = asked.map(Cell::into_inner);
    assert!(second * 2 >= first, "asked {first} times, and {second}");
    assert_eq!(n.b.services().count(), 60);
}

/// A server that says nothing about IPv4 addresses, or not when there are
/// none; and one that is silent about a name, before one that is dead.
#[test]
fn a_silent_answer_condemns_neither_the_host_nor_the_server() {
    let v6 = Zone::default().registry("hall", "2001:db8::5", 80);
    let mut n = Net::new(&[1]);
    let events = n.run(10_000, &|ask| {
        let m = v6.answer(&ask.query);
        (!m.answers.is_empty()).then(|| m.write().unwrap())
    });
    assert_eq!(words(&events), ["found hall at [2001:db8::5]:80"]);

    let list = format!("{SERVICE}.example.com");
    let mut zone = Zone::default();
    for k in 0..16 {
        let dead = format!("dead{k}.{SERVICE}.example.com");
        zone = zone.with(&list, 120, RecordData::Ptr(name(&dead)));
    }
    zone = zone.registry("hall", "198.51.100.3", 80);
    let mut n = Net::new(&[1, 2]);
    let (events, _) = n.run_late(60_000, 100, &|ask| {
        let good = ask.server == server(1);
        good.then(|| zone.or_silence(&ask.query)).flatten()
    });
    assert_eq!(events.len(), 1, "{events:?}");
}

/// Where every server answers well, what is told of a domain, and in which
/// order, is what 0.1.0-beta.14 told: the number was made by this very
/// function with that release (`KEEP=1` prints the lines, to compare).
#[test]
fn where_all_answer_well_the_events_are_those_of_beta_14() {
    let mut digest = 0xcbf2_9ce4_8422_2325u64;
    let mut lines = 0;
    for seed in 1..=60u64 {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut below = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 20) % n
        };
        let mut n = Net::new(&[]);
        let domains = [name("example.com"), name("example.org")];
        let domains = &domains[..1 + below(2) as usize];
        n.b.set_network(0, &network(&[server(1), server(2)], domains));
        let latency = 1 + below(20);
        let mut there: std::collections::BTreeMap<u64, u64> = Default::default();
        for step in 1..=12 {
            for _ in 0..[0, 3, 40][below(3) as usize] {
                let one = below(48);
                if below(3) == 0 {
                    there.remove(&one);
                } else {
                    there.insert(one, below(200));
                }
            }
            let ttl = [0, 40, 120, 9_000][below(4) as usize];
            let mut zone = Zone::default();
            for (one, ip) in &there {
                let mut all = Zone::default().registry(&format!("hall{one}"), "198.51.100.3", 80);
                all.0[3].data = address(&format!("198.51.100.{ip}"));
                if one % 3 == 0 {
                    let host = format!("hall{one}.example.com");
                    all = all.with(&host, 60, address(&format!("2001:db8::{ip}")));
                }
                if one % 2 == 1 {
                    // (In the other domain; its host stays where it is.)
                    let list = format!("{SERVICE}.example.org");
                    let instance = format!("hall{one}.{list}");
                    all.0[0] = Record::new(name(&list), 0, RecordData::Ptr(name(&instance)));
                    all.0[1].name = name(&instance);
                    all.0[2].name = name(&instance);
                }
                zone.0.extend(all.0);
            }
            zone.0.iter_mut().for_each(|r| r.ttl = ttl);
            let says = |ask: &Ask| zone.answer(&ask.query).write().ok();
            let (mut events, _) = n.run_late(step * 200_000 + below(200_000), latency, &says);
            // (On to a time when nothing is due for a while: the two differ
            // by some ms.)
            while n
                .b
                .next_deadline(n.now)
                .is_some_and(|at| at < n.now + 9_000)
            {
                events.extend(n.run_late(n.now + 1_000, latency, &says).0);
            }
            let domain = |e: &(u64, Event)| match &e.1 {
                Event::Found(s) | Event::Updated(s) => s.domain.to_string(),
                Event::Lost { domain, .. } => domain.to_string(),
                other => panic!("{other:?}"),
            };
            events.sort_by_key(domain);
            for (_, event) in events {
                let line = format!("{seed} {step} {}", words(&[event])[0]);
                if std::env::var_os("KEEP").is_some() {
                    println!("{line}");
                }
                lines += 1;
                for byte in line.bytes() {
                    digest = (digest ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
                }
            }
        }
    }
    assert_eq!((lines, digest), (3_957, 12_039_271_365_423_641_576));
}

#[path = "support/dns_site.rs"]
mod dns_site;

/// The rule that the fuzz target `dns_unicast_found` holds too: once the
/// servers answer honestly, each in its way, whoever is there is found and
/// whoever has gone is told as gone, within a stated time. (`DNS_SITES`: how
/// many, `DNS_SITE`: that one alone.)
#[test]
fn at_any_site_all_are_found_and_lost_in_time() {
    let number = |key: &str| std::env::var(key).ok()?.parse::<u64>().ok();
    let seeds = match number("DNS_SITE") {
        Some(one) => one..=one,
        None => {
            let many = if cfg!(debug_assertions) { 20 } else { 300 };
            let all = seeds(1, number("DNS_SITES").unwrap_or(many));
            all.start..=all.end - 1
        }
    };
    let mut worst = [(0.0, 0, 0), (0.0, 0, 0)];
    let mut failed = Vec::new();
    for seed in seeds {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut below = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 20) % n
        };
        match dns_site::Site::new(&mut below).run(&mut below) {
            Err(why) => failed.push(format!("site {seed}: {why}")),
            Ok(o) => {
                let both = [
                    (o.found_after, o.found_within),
                    (o.gone_after, o.gone_within),
                ];
                for (worst, (after, within)) in worst.iter_mut().zip(both) {
                    let part = after as f64 / within as f64;
                    if part > worst.0 {
                        *worst = (part, seed, after / 1_000);
                    }
                }
            }
        }
    }
    println!("nearest to the bound (part of it, site, s): found {worst:?} gone");
    for why in failed.iter().take(12) {
        println!("{why}");
    }
    assert!(failed.is_empty(), "{} sites", failed.len());
}
