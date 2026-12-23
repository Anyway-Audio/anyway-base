// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! `driver::DnsBrowse` on real sockets, against a DNS server of the tests'
//! own on loopback. No multicast, and no question leaves this computer: the
//! server and the domain are given in every test.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyway_dns::driver::{DnsBrowse, DnsBrowseConfig};
use anyway_dns::unicast::{DomainState, UnicastEvent};
use anyway_dns::{Message, Name, Record, RecordData, Txt};

const SERVICE: &str = "_nmos-query._tcp";
const LONG: Duration = Duration::from_secs(20);

fn name(text: &str) -> Name {
    Name::new(text).unwrap()
}

/// `count` registries in example.com, all at one host.
fn zone(count: usize) -> Vec<Record> {
    let list = name(&format!("{SERVICE}.example.com"));
    let host = name("host.example.com");
    let mut all = vec![Record::new(
        host.clone(),
        60,
        RecordData::A(Ipv4Addr::new(198, 51, 100, 3)),
    )];
    for n in 0..count {
        let one = name(&format!("hall{n}.{SERVICE}.example.com"));
        let srv = RecordData::Srv {
            priority: 0,
            weight: 0,
            port: 8010,
            target: host.clone(),
        };
        all.push(Record::new(list.clone(), 60, RecordData::Ptr(one.clone())));
        all.push(Record::new(one.clone(), 60, srv));
        let txt = Txt::new(["pri=10"]).unwrap();
        all.push(Record::new(one, 60, RecordData::Txt(txt)));
    }
    all
}

fn answer(zone: &[Record], query: &[u8]) -> Message {
    let mut m = Message::parse(query).unwrap();
    (m.response, m.edns) = (true, None);
    let of = zone.iter().filter(|r| m.questions[0].answered_by(r));
    m.answers = of.cloned().collect();
    m
}

fn browse(server: SocketAddr) -> DnsBrowse {
    let mut config = DnsBrowseConfig::default();
    config.servers = Some(vec![server]);
    config.domains = Some(vec![name("example.com")]);
    DnsBrowse::start(SERVICE, config).unwrap()
}

/// A UDP socket and a TCP listener on one loopback port.
fn both() -> (UdpSocket, TcpListener) {
    loop {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        if let Ok(tcp) = TcpListener::bind(udp.local_addr().unwrap()) {
            return (udp, tcp);
        }
    }
}

#[test]
fn a_registry_is_found_each_question_from_a_port_of_its_own() {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let at = server.local_addr().unwrap();
    let ports = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&ports);
    std::thread::spawn(move || {
        let other = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (good, mut buf) = (zone(1), [0; 2048]);
        while let Ok((length, from)) = server.recv_from(&mut buf) {
            seen.lock().unwrap().push(from.port());
            let mut m = answer(&good, &buf[..length]);
            // First somebody else, who knows the port and the number; then
            // the server itself with the wrong number, and with nonsense.
            let mut forged = m.clone();
            forged.answers.clear();
            other.send_to(&forged.write().unwrap(), from).unwrap();
            forged.id = forged.id.wrapping_add(1);
            server.send_to(&forged.write().unwrap(), from).unwrap();
            server.send_to(b"nonsense", from).unwrap();
            m.answers.reverse();
            server.send_to(&m.write().unwrap(), from).unwrap();
        }
    });
    let browse = browse(at);
    let Some(UnicastEvent::Found(found)) = browse.recv_timeout(LONG) else {
        panic!("{:?}", browse.state())
    };
    assert_eq!((found.instance.as_str(), found.port), ("hall0", 8010));
    assert_eq!(found.addresses, [Ipv4Addr::new(198, 51, 100, 3)]);
    assert_eq!(found.server, at);
    let state = browse.state();
    assert_eq!(state.domains, [(name("example.com"), DomainState::Has(1))]);
    assert_eq!((state.services.len(), state.trouble), (1, None));
    // PTR, SRV, TXT, A and AAAA.
    let ports = ports.lock().unwrap().clone();
    assert_eq!(ports.len(), 5);
    assert_eq!(ports.iter().collect::<HashSet<_>>().len(), 5, "{ports:?}");
    let from = Instant::now();
    drop(browse);
    assert!(from.elapsed() < Duration::from_secs(1), "it stops at once");
}

#[test]
fn a_long_list_comes_over_tcp_and_a_stalled_one_holds_up_nobody() {
    let (udp, tcp) = both();
    let at = udp.local_addr().unwrap();
    let all = zone(40);
    let short = all.clone();
    std::thread::spawn(move || {
        let mut buf = [0; 2048];
        while let Ok((length, from)) = udp.recv_from(&mut buf) {
            let mut m = answer(&short, &buf[..length]);
            // The list does not fit; and of one SRV it says so too.
            let of = m.questions[0].name.to_string();
            m.truncated = m.answers.len() > 1
                || (of.starts_with("hall7.")
                    && matches!(m.answers[0].data, RecordData::Srv { .. }));
            if m.truncated {
                m.answers.clear();
            }
            udp.send_to(&m.write().unwrap(), from).unwrap();
        }
    });
    std::thread::spawn(move || {
        for stream in tcp.incoming() {
            let (mut stream, all) = (stream.unwrap(), all.clone());
            std::thread::spawn(move || {
                let mut length = [0; 2];
                stream.read_exact(&mut length).unwrap();
                let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
                stream.read_exact(&mut query).unwrap();
                let m = answer(&all, &query);
                if m.answers.len() == 1 {
                    // (Held, unanswered.)
                    std::thread::sleep(Duration::from_secs(60));
                }
                let bytes = m.write().unwrap();
                let length = u16::try_from(bytes.len()).unwrap().to_be_bytes();
                // In two pieces.
                stream.write_all(&length).unwrap();
                stream.write_all(&bytes[..9]).unwrap();
                std::thread::sleep(Duration::from_millis(50));
                stream.write_all(&bytes[9..]).unwrap();
            });
        }
    });
    let browse = browse(at);
    let from = Instant::now();
    let mut found = 0;
    while found < 39 {
        let event = browse.recv_timeout(LONG);
        assert!(matches!(event, Some(UnicastEvent::Found(_))), "{event:?}");
        found += 1;
    }
    // The stalled one ran out twice, 2 s each time.
    assert!(from.elapsed() < Duration::from_secs(8));
    assert_eq!(browse.next_event(), None);
}

#[test]
fn nobody_there_is_silent_and_no_domain_asks_nothing() {
    // (The port was free a moment ago.)
    let free = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let at = free.local_addr().unwrap();
    drop(free);
    let nobody = browse(at);
    let from = Instant::now();
    while nobody.state().domains != [(name("example.com"), DomainState::Silent)] {
        assert!(from.elapsed() < LONG, "{:?}", nobody.state());
        std::thread::sleep(Duration::from_millis(20));
    }
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut config = DnsBrowseConfig::default();
    config.servers = Some(vec![server.local_addr().unwrap()]);
    config.domains = Some(Vec::new());
    let browse = DnsBrowse::start(SERVICE, config).unwrap();
    assert!(server.recv_from(&mut [0; 512]).is_err(), "nothing is asked");
    assert!(browse.state().domains.is_empty());
}

#[test]
fn a_mistake_is_said_at_the_start_and_events_that_nobody_takes_are_bounded() {
    let mut bad = DnsBrowseConfig::default();
    bad.limits.soonest = 600_000;
    for made in [
        DnsBrowse::start("nmos-query", DnsBrowseConfig::default()),
        DnsBrowse::start(SERVICE, bad),
    ] {
        assert_eq!(made.err().unwrap().kind(), std::io::ErrorKind::InvalidInput);
    }
    for max_events in [2, 256] {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut config = DnsBrowseConfig::default();
        config.servers = Some(vec![server.local_addr().unwrap()]);
        config.domains = Some(vec![name("example.com")]);
        (config.limits.max_instances, config.limits.max_events) = (80, max_events);
        std::thread::spawn(move || {
            let (zone, mut buf) = (zone(80), [0; 2048]);
            while let Ok((length, from)) = server.recv_from(&mut buf) {
                let m = answer(&zone, &buf[..length]);
                server.send_to(&m.write().unwrap(), from).unwrap();
            }
        });
        let browse = DnsBrowse::start(SERVICE, config).unwrap();
        let from = Instant::now();
        while browse.state().services.len() < 80 {
            assert!(from.elapsed() < LONG, "{:?}", browse.state());
            std::thread::sleep(Duration::from_millis(20));
        }
        let state = browse.state();
        assert!(browse.is_running() && state.trouble.is_none() && state.incomplete.is_empty());
        let events: Vec<_> =
            std::iter::from_fn(|| browse.recv_timeout(Duration::from_secs(1))).collect();
        // (Those that did not fit in the channel come soon after the others.)
        let dropped = events.contains(&UnicastEvent::EventsDropped);
        match max_events {
            2 => assert!(dropped && events.len() < 70, "{}", events.len()),
            _ => assert!(!dropped && events.len() == 80, "{}", events.len()),
        }
    }
}

/// A real dnsmasq as it comes: it gives its own names a time to live of 0.
/// In a namespace of its own, with `dnsmasq` installed:
///
/// ```sh
/// unshare -rn sh -c 'ip link set lo up; cargo test -p anyway-dns --features std \
///   --test unicast_driver -- --ignored --exact a_registry_in_a_real_dnsmasq_is_found'
/// ```
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs dnsmasq, and a network namespace of its own"]
fn a_registry_in_a_real_dnsmasq_is_found() {
    let routes = std::fs::read_to_string("/proc/net/route").unwrap();
    assert!(routes.lines().count() <= 1, "not in a namespace of its own");
    let mut dnsmasq = std::process::Command::new("dnsmasq")
        .args([
            "--no-daemon",
            "--conf-file=/dev/null",
            "--no-resolv",
            "--no-hosts",
        ])
        .args([
            "--port=5300",
            "--listen-address=127.0.0.1",
            "--bind-interfaces",
        ])
        .args([
            "--user=root",
            "--group=root",
            "--pid-file=",
            "--local=/site.example/",
        ])
        .arg("--ptr-record=_nmos-query._tcp.site.example,hall._nmos-query._tcp.site.example")
        .arg("--srv-host=hall._nmos-query._tcp.site.example,host.site.example,8010")
        .arg("--txt-record=hall._nmos-query._tcp.site.example,api_proto=http,pri=10")
        .arg("--host-record=host.site.example,192.0.2.7")
        .spawn()
        .expect("dnsmasq is installed");
    let mut config = DnsBrowseConfig::default();
    config.servers = Some(vec!["127.0.0.1:5300".parse().unwrap()]);
    config.domains = Some(vec![name("site.example")]);
    let browse = DnsBrowse::start(SERVICE, config).unwrap();
    let event = browse.recv_timeout(LONG);
    let state = browse.state();
    dnsmasq.kill().unwrap();
    dnsmasq.wait().unwrap();
    let Some(UnicastEvent::Found(found)) = event else {
        panic!("{event:?}, {state:?}");
    };
    assert_eq!(found.addresses, [Ipv4Addr::new(192, 0, 2, 7)]);
    assert_eq!(found.txt.get("pri"), Some(Some(&b"10"[..])));
}

const ROLE: &str = "ANYWAY_DNS_LATE_SERVER";

/// The DNS server in the other namespace: what the test below starts. By
/// itself it does nothing.
#[test]
#[ignore = "part of the test below"]
fn the_server() {
    if std::env::var_os(ROLE).is_none() {
        return;
    }
    let dns = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 5300)).unwrap();
    println!("ready");
    let (zone, mut buf) = (zone(1), [0; 2048]);
    while let Ok((length, from)) = dns.recv_from(&mut buf) {
        let m = answer(&zone, &buf[..length]);
        dns.send_to(&m.write().unwrap(), from).unwrap();
    }
}

/// A computer that starts before its network, in a namespace of its own:
///
/// ```sh
/// cargo test -p anyway-dns --features std --test unicast_driver --no-run
/// unshare -rn cargo test -p anyway-dns --features std --test unicast_driver -- \
///   --ignored --nocapture --exact a_browse_started_before_the_network_finds_it_later
/// ```
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs a network namespace of its own"]
fn a_browse_started_before_the_network_finds_it_later() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    let routes = std::fs::read_to_string("/proc/net/route").unwrap();
    assert!(
        routes.lines().count() <= 1,
        "not in a namespace of its own: this machine has a network"
    );
    let browse = browse("192.0.2.1:5300".parse().unwrap());
    std::thread::sleep(Duration::from_secs(3));
    let state = browse.state();
    assert!(state.trouble.is_some(), "{state:?}");
    let mut other = Command::new("unshare")
        .arg("-n")
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--nocapture", "--exact", "the_server"])
        .env(ROLE, "1")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = BufReader::new(other.stdout.take().unwrap()).lines();
    while !said.next().expect("it began").unwrap().contains("ready") {}
    let pid = other.id();
    let up = format!(
        "ip link add late0 type veth peer name eth0 netns {pid}
         nsenter --net=/proc/{pid}/ns/net sh -ec 'ip addr add 192.0.2.1/24 dev eth0; ip link set eth0 up'
         ip addr add 192.0.2.2/24 dev late0; ip link set late0 up"
    );
    let done = Command::new("sh").args(["-ec", &up]).status();
    assert!(done.unwrap().success());
    let from = Instant::now();
    let event = browse.recv_timeout(Duration::from_secs(40));
    assert!(matches!(event, Some(UnicastEvent::Found(_))), "{event:?}");
    println!(
        "found {:.1} s after the network came",
        from.elapsed().as_secs_f32()
    );
    assert_eq!(browse.state().trouble, None);
    other.kill().unwrap();
    other.wait().unwrap();
}
