// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! DNS servers that say anything, to a browse through them: answers made of
//! the fuzzer's records or its bytes, late, twice, cut short, from another
//! server, while the servers and domains change. What is held stays in its
//! bounds, what is told adds up to it, each address is one that a host can
//! have, and it never asks without end.

#![no_main]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use anyway_dns::unicast::{Ask, DnsNetwork, UnicastBrowser, UnicastEvent, UnicastLimits};
use anyway_dns::{Message, Name, Record, RecordData, Txt, TYPE_A, TYPE_PTR, TYPE_SRV, TYPE_TXT};
use libfuzzer_sys::fuzz_target;

struct Script<'a>(&'a [u8]);

impl Script<'_> {
    fn byte(&mut self) -> u8 {
        let Some((first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        *first
    }
}

fn server(n: u8) -> SocketAddr {
    match n % 4 {
        // One of this computer's own: the others are on the internet.
        2 => SocketAddr::from(([127, 0, 0, 53], 53)),
        n => SocketAddr::from(([192, 0, 2, n], 53)),
    }
}

fn name(n: u8) -> Name {
    let text = match n % 14 {
        0 => "_x._tcp.example.com",
        1 => "a._x._tcp.example.com",
        2 => "b._x._tcp.example.com",
        3 => "A._X._tcp.EXAMPLE.com",
        4 => "a._y._tcp.example.com",
        5 => "_x._tcp.example.org",
        6 => "a._x._tcp.example.org",
        7 => "h1.example.com",
        8 => "h2.lan",
        9 => ".",
        10 => "h1.local",
        11 => "example.com",
        12 => "c._x._tcp.example.com",
        _ => "d._x._tcp.example.com",
    };
    Name::new(text).unwrap()
}

/// A record; mostly of the type that was asked for.
fn record(s: &mut Script<'_>, asked: u16) -> Record {
    let (owner, kind) = (name(s.byte()), s.byte());
    let ttl = [0, 1, 60, 86_400, u32::MAX][usize::from(kind >> 4) % 5];
    let kind = match asked {
        _ if kind & 8 != 0 => kind & 7,
        TYPE_PTR => 0,
        TYPE_SRV => 3,
        TYPE_TXT => 5,
        TYPE_A => 6,
        _ => 7,
    };
    let data = match kind {
        0..=2 => RecordData::Ptr(name(s.byte())),
        3 | 4 => RecordData::Srv {
            priority: u16::from(s.byte()),
            weight: 0,
            port: u16::from(s.byte()),
            target: name(s.byte()),
        },
        5 => RecordData::Txt(
            Txt::new([[b'x'; 200].as_slice(); 8][..usize::from(s.byte() % 8)].iter()).unwrap(),
        ),
        6 => {
            let first = [198, 127, 0, 224, 240, 192, 172, 100][usize::from(s.byte() % 8)];
            RecordData::A([first, 0, 0, s.byte()].into())
        }
        _ => {
            let mut ip = [0; 16];
            (ip[0], ip[1], ip[10], ip[11]) = (s.byte(), s.byte(), s.byte(), s.byte());
            (ip[12], ip[15]) = (s.byte(), 1);
            RecordData::Aaaa(Ipv6Addr::from(ip))
        }
    };
    Record::new(owner, ttl, data)
}

fuzz_target!(|data: &[u8]| {
    let mut s = Script(data);
    let mut limits = UnicastLimits::default();
    limits.max_instances = 2;
    limits.max_addresses = 2;
    // (By the input's length, so that the inputs kept mean what they did.)
    if data.len() & 2 != 0 {
        limits.latest = limits.soonest;
    }
    let mut b = UnicastBrowser::new("_x._tcp", limits).unwrap();
    b.leave_txt_out(data.len() & 1 != 0);
    let domains = ["example.com", "example.org", "studio.lan"].map(|d| Name::new(d).unwrap());
    let first = DnsNetwork::new([server(1), server(2)].into(), domains[..1].to_vec());
    let mut networks = vec![first];
    b.set_network(0, &networks);
    let (mut now, mut number) = (0u64, 0u16);
    let mut open: Vec<Ask> = Vec::new();
    let mut has: BTreeSet<String> = BTreeSet::new();
    let mut asked = 0;
    while !s.0.is_empty() {
        let mut random = || {
            number = number.wrapping_mul(31).wrapping_add(7);
            number
        };
        while let Some(ask) = b.poll_ask(now, &mut random) {
            assert!(!ask.query.is_empty());
            let question = Message::parse(&ask.query).unwrap().questions[0].clone();
            let about = question.name.to_string();
            let about = about.trim_end_matches('.').to_ascii_lowercase();
            assert!(!about.ends_with("local"), "that is multicast DNS's");
            // (Another domain's record may name such a host.)
            let list = question.record_type == TYPE_PTR;
            if let Some(domain) = about.strip_prefix("_x._tcp.").filter(|_| list) {
                let is =
                    |n: &&DnsNetwork| n.domains.iter().any(|d| d.to_string().starts_with(domain));
                let of = networks
                    .iter()
                    .filter(is)
                    .any(|n| n.servers.contains(&ask.server));
                assert!(of, "{domain} is asked of another network's server");
            }
            assert!(
                ask.server.ip().is_loopback() || !about.ends_with("lan"),
                "{about} is told"
            );
            asked += 1;
            assert!(asked < 100_000, "questions without end");
            open.push(ask);
        }
        assert!(
            b.next_deadline(now).is_none_or(|at| at > now),
            "it would spin"
        );
        match s.byte() % 8 {
            0 => now += [1, 700, 2_000, 30_000, 700_000][usize::from(s.byte() % 5)],
            1 => {
                let how = s.byte();
                // (Each domain in one of two networks, or in both.)
                networks = (0..2)
                    .map(|n| {
                        let some = how >> (4 * n);
                        let servers = (0..some & 3).map(|k| server(k + n)).collect();
                        let from = usize::from(some >> 2 & 3).min(3);
                        DnsNetwork::new(servers, domains[from..].to_vec())
                    })
                    .collect();
                b.set_network(now, &networks);
            }
            2 if !open.is_empty() => {
                let n = usize::from(s.byte()) % open.len();
                b.failed(now, open.swap_remove(n).id);
            }
            _ if !open.is_empty() => {
                let n = usize::from(s.byte()) % open.len();
                let ask = open[n].clone();
                let how = s.byte();
                if how & 1 == 0 {
                    open.swap_remove(n);
                }
                let mut m = Message::parse(&ask.query).unwrap();
                m.response = true;
                m.edns = None;
                m.truncated = how & 0b1110 == 0b1110;
                m.rcode = if how & 0xf0 == 0xf0 { s.byte() & 15 } else { 0 };
                for _ in 0..how >> 5 {
                    let mut r = record(&mut s, m.questions[0].record_type);
                    if s.byte() & 3 != 0 {
                        r.name = m.questions[0].name.clone();
                    }
                    m.answers.push(r);
                }
                let mut bytes = m.write().unwrap_or_default();
                if how & 0x10 != 0 && !bytes.is_empty() {
                    let at = (usize::from(s.byte()) * 256 + usize::from(s.byte())) % bytes.len();
                    bytes[at] = s.byte();
                }
                let from = if s.byte() == 0xff {
                    server(3)
                } else {
                    ask.server
                };
                b.answer(now, ask.id, from, &bytes);
            }
            _ => {}
        }
        b.handle_timeout(now);
        while let Some(event) = b.poll_event() {
            assert!(match event {
                UnicastEvent::Found(s) => has.insert(s.name.to_string().to_lowercase()),
                UnicastEvent::Updated(s) => has.contains(&s.name.to_string().to_lowercase()),
                UnicastEvent::Lost { name, .. } => has.remove(&name.to_string().to_lowercase()),
                _ => true,
            });
        }
        let mut held = BTreeSet::new();
        for one in b.services() {
            assert!(held.insert(one.name.to_string().to_lowercase()));
            assert!((1..=2).contains(&one.addresses.len()) && one.port != 0);
            assert!(one.txt.strings().map(|t| t.len() + 1).sum::<usize>() <= 1_300);
            for ip in &one.addresses {
                let ip = ip.to_canonical();
                assert!(!ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast());
                assert!(!matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local()));
            }
        }
        assert_eq!(held, has);
        assert!(held.len() <= 4);
        // (Those that nobody waits for any more.)
        if open.len() > 64 {
            open.drain(..32);
        }
    }
});
