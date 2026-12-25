// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Browsing through DNS servers against scripted ones: honest, silent,
//! broken and lying.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

use anyway_dns::unicast::{
    Ask, DnsNetwork, DomainState, Missing, UnicastBrowser, UnicastError, UnicastEvent as Event,
    UnicastLimits,
};
use anyway_dns::{Message, Name, Record, RecordData, Txt, TYPE_AAAA, TYPE_PTR, TYPE_SRV};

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
    for seed in 1..400u64 {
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
                assert!(match event {
                    Event::Found(s) => has.insert(s.name.to_string()),
                    Event::Updated(s) => has.contains(&s.name.to_string()),
                    Event::Lost { name, .. } => has.remove(&name.to_string()),
                    _ => true,
                });
            }
            let now: BTreeSet<String> = n.b.services().map(|s| s.name.to_string()).collect();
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
