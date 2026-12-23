// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! What a browser holds at its limits, counted by an allocator that keeps
//! per-thread totals: the worst case at the defaults and at
//! `BrowseLimits::small()`, against the bounds `BrowseLimits` states.
//! Each test counts on its own thread.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use anyway_dns::browser::{BrowseLimits, Browser, IfIndex, ServiceType};
use anyway_dns::{Message, Name, Record, RecordData, Txt};

struct Counting;

thread_local! {
    static LIVE: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = LIVE.try_with(|live| {
            live.set(live.get() + layout.size());
            let _ = PEAK.try_with(|peak| peak.set(peak.get().max(live.get())));
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let _ = LIVE.try_with(|live| live.set(live.get().saturating_sub(layout.size())));
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn live() -> usize {
    LIVE.with(Cell::get)
}

const IF1: IfIndex = IfIndex(1);

/// Labels of `size` bytes, different for each `seed`, to make a name of
/// exactly `total` bytes in full before `suffix`.
fn long_name(seed: usize, total: usize, suffix: &str) -> Name {
    let suffix = Name::new(suffix).unwrap();
    let mut left = total - suffix.wire_len();
    let mut labels: Vec<Vec<u8>> = Vec::new();
    let mut n = seed;
    while left > 1 {
        let size = (left - 1).min(63);
        let mut label = vec![b'a'; size];
        for byte in label.iter_mut().take(8) {
            *byte = b'a' + (n % 26) as u8;
            n /= 26;
        }
        n = seed + labels.len() + 1;
        labels.push(label);
        left -= size + 1;
    }
    let mut all: Vec<&[u8]> = labels.iter().map(Vec::as_slice).collect();
    all.extend(suffix.labels());
    Name::from_labels(all).unwrap()
}

/// A browser at its limits: as many types as allowed, with names as
/// long as names go; every instance with as many SRV records (each to a
/// host of its own, with as many addresses as allowed) and TXT records
/// (each as long as allowed) as it may hold. Returns the bytes held.
fn fill(limits: BrowseLimits) -> (usize, Browser) {
    let before = live();
    let domain = long_name(0, 255 - 1 - 64 - 9, "local");
    let types: Vec<ServiceType> = (0..limits.max_services)
        .map(|t| {
            let service = format!("_s{:02}._tcp", t);
            ServiceType::new(&service, &domain.to_string()).unwrap()
        })
        .collect();
    let first = types[0].clone();
    let mut browser = Browser::new(types, limits.clone());
    let base = live() - before;
    browser.interface_up(IF1, &[Ipv4Addr::new(192, 0, 2, 1)], 0);
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 5353);
    let parent = first.instance_parent().clone();
    let mut hosts = 0usize;
    for i in 0..limits.max_instances {
        let label = format!("{:0>63}", i);
        let instance = Name::instance(&label, &parent).unwrap();
        assert!(instance.wire_len() >= 250, "{}", instance.wire_len());
        let mut message = Message::response();
        message.answers.push(Record::new(
            first.browse_name().clone(),
            4500,
            RecordData::Ptr(instance.clone()),
        ));
        for s in 0..limits.max_records_per_set {
            let host = long_name(1000 + hosts, 255, "local");
            hosts += 1;
            let mut srv = Record::new(
                instance.clone(),
                4500,
                RecordData::Srv {
                    priority: 0,
                    weight: 0,
                    port: 30000,
                    target: host.clone(),
                },
            );
            srv.cache_flush = false;
            message.answers.push(srv);
            // One string per 256 bytes, up to the TXT limit.
            let mut strings = Vec::new();
            let mut left = limits.max_txt_len;
            while left > 1 {
                let size = (left - 1).min(255);
                strings.push(vec![b'k' + (s as u8 % 8); size]);
                left -= size + 1;
            }
            strings[0][0] = b'0' + s as u8;
            message.answers.push(Record::new(
                instance.clone(),
                4500,
                RecordData::Txt(Txt::new(&strings).unwrap()),
            ));
            for a in 0..limits.max_addresses_per_host {
                message.answers.push(Record::new(
                    host.clone(),
                    4500,
                    RecordData::A(Ipv4Addr::new(10, (i % 250) as u8, s as u8, a as u8)),
                ));
            }
        }
        let bytes = message.write().unwrap();
        browser.handle(IF1, from, &bytes, 1);
    }
    while browser.poll_transmit(1).is_some() {}
    assert_eq!(browser.instances().count(), limits.max_instances);
    assert_eq!(browser.dropped(), Default::default());
    let held = live() - before;
    eprintln!("browser_bytes: types and empty browser {base} bytes, full {held} bytes");
    (held, browser)
}

/// The bounds `BrowseLimits` states, for these limits: what the tables
/// hold, and what the two queues hold.
fn bound(limits: &BrowseLimits) -> (usize, usize) {
    let per_set = 840 + limits.max_txt_len + 72 * limits.max_addresses_per_host;
    let tables = 4096
        + 1000 * limits.max_services
        + 64 * limits.max_interfaces
        + (limits.max_instances + (limits.max_resolving / 4).max(1))
            * (1100 + limits.max_records_per_set * per_set);
    let queues = 300 * limits.max_events + (limits.max_message_len + 64) * limits.max_transmits;
    (tables, queues)
}

#[test]
fn default_worst_case_within_stated_bound() {
    let limits = BrowseLimits::default();
    let (held, mut browser) = fill(limits.clone());
    let (tables, queues) = bound(&limits);
    eprintln!("browser_bytes: default limits, stated bound {tables} + {queues} bytes");
    assert!(held <= tables, "{held} > {tables}");
    // Pinned: within 5 % of the bound, so the bound stays honest.
    assert!(
        held * 100 >= tables * 95,
        "{held} far below {tables}: lower the bound"
    );
    // The events of 256 instances found: one small entry each, no copies.
    let before = live();
    let mut found = 0;
    while browser.poll_event().is_some() {
        found += 1;
    }
    assert_eq!(found, limits.max_instances);
    // What was told is kept to compare with: its record serials and
    // addresses, at most 64 bytes an instance here (in the bound).
    assert!(live() <= before + 64 * found, "{}", live() - before);
    // Losing them all queues 256 `Lost`: within 300 bytes each.
    let before = live();
    browser.interface_down(IF1, 2);
    let after = live();
    let mut lost = 0;
    let queued = after;
    while browser.poll_event().is_some() {
        lost += 1;
    }
    assert_eq!(lost, 256);
    let freed = before - after;
    eprintln!(
        "browser_bytes: interface down freed {freed} bytes, queued Lost events left {} bytes",
        queued.saturating_sub(live())
    );
    assert!(queued.saturating_sub(live()) <= 256 * 300);
}

#[test]
fn small_worst_case_within_stated_bound() {
    let limits = BrowseLimits::small();
    let (held, _browser) = fill(limits.clone());
    let (tables, queues) = bound(&limits);
    eprintln!("browser_bytes: small limits, stated bound {tables} + {queues} bytes");
    assert!(held <= tables, "{held} > {tables}");
    // Just past a doubling of a table that would grow so.
    let mut limits = BrowseLimits::small();
    limits.max_instances = 129;
    let (held, _browser) = fill(limits.clone());
    assert!(held <= bound(&limits).0, "{held}");
}

/// The cap bounds what is really held, whatever came before: many small
/// names that grow the tables, all withdrawn, then a few large ones; three
/// times over. And a count left open does not let a queue grow.
#[test]
fn the_cap_bounds_what_is_held_after_the_tables_have_grown() {
    const CAP: usize = 1_000_000;
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 5353);
    let oca = ServiceType::new("_oca._tcp", "local").unwrap();
    let mut limits = BrowseLimits::default();
    limits.max_instances = usize::MAX;
    limits.max_bytes = CAP;
    let before = live();
    let mut browser = Browser::new(vec![oca.clone()], limits);
    browser.interface_up(IF1, &[], 0);
    let mut now = 1;
    let mut most = 0;
    let mut check = |browser: &mut Browser, now: u64| {
        while browser.poll_event().is_some() {}
        while browser.poll_transmit(now).is_some() {}
        most = most.max(live() - before);
        assert!(browser.held().bytes <= CAP);
    };
    let of = |label: &str| Name::instance(label, oca.instance_parent()).unwrap();
    for _ in 0..3 {
        for ttl in [4500, 0] {
            for packet in 0..30 {
                let mut names = Message::response();
                names.answers = (0..90)
                    .map(|i| RecordData::Ptr(of(&format!("{packet}-{i}"))))
                    .map(|data| Record::new(oca.browse_name().clone(), ttl, data))
                    .collect();
                browser.handle(IF1, from, &names.write().unwrap(), now);
                check(&mut browser, now);
            }
        }
        now += 2_000;
        check(&mut browser, now);
        assert_eq!(browser.held().instances, 0);
        for i in 0..400 {
            let (name, host) = (of(&format!("{i:0>63}")), long_name(1000 + i, 255, "local"));
            let srv = RecordData::Srv {
                priority: 0,
                weight: 0,
                port: 1,
                target: host.clone(),
            };
            let txt = Txt::new(vec![vec![b'x'; 255]; 5]).unwrap();
            let mut message = Message::response();
            message.answers = vec![
                Record::new(oca.browse_name().clone(), 1, RecordData::Ptr(name.clone())),
                Record::new(name.clone(), 1, srv),
                Record::new(name, 1, RecordData::Txt(txt)),
                Record::new(host, 1, RecordData::A(Ipv4Addr::new(192, 0, 2, 1))),
            ];
            browser.handle(IF1, from, &message.write().unwrap(), now);
            check(&mut browser, now);
        }
        now += 2_000;
        check(&mut browser, now);
    }
    println!("held at most {most} of {CAP}");
    assert!(most <= CAP + 4096, "{most}");
    assert!(most >= CAP * 4 / 5, "{most}: the reckoning is far off");
}

/// The bytes a browser says it holds are never less than it does, however
/// short or long the names and texts, and however its tables have grown
/// (just past a doubling is the worst): else `max_bytes` would bound
/// nothing. Nor far more, for records of a usual size.
#[test]
fn the_bytes_told_are_never_less_than_those_held() {
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 5353);
    let oca = ServiceType::new("_oca._tcp", "local").unwrap();
    let texts: [(&str, Vec<Vec<u8>>); 4] = [
        ("one empty string", vec![Vec::new()]),
        ("400 short strings", vec![b"a".to_vec(); 400]),
        (
            "usual",
            vec![
                b"txtvers=1".to_vec(),
                b"protovers=1".to_vec(),
                vec![b'x'; 60],
            ],
        ),
        ("long", vec![vec![b'x'; 255]; 5]),
    ];
    for (what, strings) in texts {
        for (label, host) in [(4, 14), (30, 40), (63, 255)] {
            for n in [1usize, 5, 9, 129, 257, 1_025] {
                let mut limits = BrowseLimits::default();
                limits.max_instances = 2_000;
                let mut browser = Browser::new(vec![oca.clone()], limits);
                browser.interface_up(IF1, &[Ipv4Addr::new(192, 0, 2, 1)], 0);
                while browser.poll_transmit(1).is_some() {}
                let before = live();
                for i in 0..n {
                    let name =
                        Name::instance(&format!("{i:0>label$}"), oca.instance_parent()).unwrap();
                    let host = long_name(1000 + i, host, "local");
                    let rr = |name: &Name, data| Record::new(name.clone(), 4500, data);
                    let mut message = Message::response();
                    message.answers = vec![
                        rr(oca.browse_name(), RecordData::Ptr(name.clone())),
                        rr(
                            &name,
                            RecordData::Srv {
                                priority: 0,
                                weight: 0,
                                port: 1,
                                target: host.clone(),
                            },
                        ),
                        rr(&name, RecordData::Txt(Txt::new(&strings).unwrap())),
                        rr(&host, RecordData::A(Ipv4Addr::new(192, 0, 2, 1))),
                    ];
                    let bytes = message.write().unwrap();
                    browser.handle(IF1, from, &bytes, 1);
                }
                while browser.poll_event().is_some() {}
                while browser.poll_transmit(1).is_some() {}
                assert_eq!(browser.instances().count(), n);
                let (held, told) = (live() - before, browser.held().bytes);
                println!("{what}, label {label}, {n}: held {held}, told {told}");
                assert!(
                    told + 4096 >= held,
                    "{what}, label {label}, {n}: held {held}, told {told}"
                );
                if what == "usual" && label == 30 && n > 100 {
                    assert!(told < 2 * held, "{n}: held {held}, told {told}");
                }
            }
        }
    }
}
