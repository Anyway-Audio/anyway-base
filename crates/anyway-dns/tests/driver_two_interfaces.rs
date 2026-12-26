// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A computer with an interface in each of two networks: a driver on each
//! finds, and is found by, what is in its own network and nothing else,
//! whatever else on the computer shares port 5353: the other driver, a
//! second program, the system's responder. And the system's responder goes
//! on hearing what it did.
//!
//! Linux only, ignored by default, and does nothing unless
//! `ANYWAY_STREAM_MDNS_TWO_INTERFACES=PID_A,PID_B` names a process in the
//! network namespace of each network's device. `scripts/two-interfaces.sh`
//! makes them and runs this. With `ANYWAY_STREAM_MDNS_BESIDE=COMMAND` the
//! system's responder is started so, answering for the computer's name.

#![cfg(target_os = "linux")]

#[path = "support/env_alias.rs"]
mod env_alias;

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyway_dns::browser::BrowseEvent;
use anyway_dns::driver::{BrowseHandle, InterfaceChoice, Mdns, MdnsConfig, Registration};
use anyway_dns::responder::ServiceSpec;
use anyway_dns::sd::ServiceType;

const HERE_A: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const HERE_B: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);
const DEVICE_A: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const DEVICE_B: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);

/// How long everything has to be found.
const WITHIN: Duration = Duration::from_secs(6);

fn service() -> ServiceType {
    ServiceType::new("_anyway-test._tcp", "local").unwrap()
}

/// Runs `make` in the network namespace of process `pid`: the sockets and
/// threads it makes stay there.
fn inside<T: Send>(pid: u32, make: impl FnOnce() -> T + Send) -> T {
    use std::os::fd::AsRawFd;
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let there = std::fs::File::open(format!("/proc/{pid}/ns/net")).unwrap();
                // SAFETY: an open namespace file; only this thread moves.
                let done = unsafe { libc::setns(there.as_raw_fd(), libc::CLONE_NEWNET) };
                assert_eq!(done, 0, "{}", std::io::Error::last_os_error());
                make()
            })
            .join()
            .unwrap()
    })
}

/// A driver on one interface that offers a service and browses for them.
struct Party {
    mdns: Mdns,
    browse: BrowseHandle,
    _offered: Registration,
    found: BTreeSet<String>,
}

impl Party {
    fn on(address: Ipv4Addr, name: &str) -> Party {
        let mut config = MdnsConfig::default();
        config.interfaces = InterfaceChoice::Addresses(vec![address]);
        let mdns = Mdns::start(config).expect("a driver");
        Party {
            browse: mdns.browse(vec![service()]).unwrap(),
            _offered: mdns
                .register(ServiceSpec::new(name, service(), 5004))
                .unwrap(),
            mdns,
            found: BTreeSet::new(),
        }
    }

    fn look(&mut self) {
        while let Some(event) = self.browse.next_event() {
            if let BrowseEvent::Found(info) = event {
                self.found.insert(info.instance);
            }
        }
    }
}

/// Another program: a driver of its own on one interface.
struct Program(Child);

impl Program {
    fn on(address: Ipv4Addr) -> Program {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "second_program", "--nocapture"])
            .env("ANYWAY_STREAM_MDNS_SECOND_PROGRAM", address.to_string())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Program(child)
    }

    /// What it found, once it is done.
    fn found(mut self) -> BTreeSet<String> {
        let out = BufReader::new(self.0.stdout.take().unwrap());
        let found = out
            .lines()
            .map_while(Result::ok)
            .filter_map(|line| line.strip_prefix("found ").map(str::to_string))
            .collect();
        let _ = self.0.wait();
        found
    }
}

/// Not a test: [`Program`]'s part.
#[test]
#[ignore = "a part of the other"]
fn second_program() {
    let Ok(address) = env_alias::var("ANYWAY_STREAM_MDNS_SECOND_PROGRAM") else {
        return;
    };
    let mut party = Party::on(address.parse().unwrap(), "second program");
    let until = Instant::now() + WITHIN;
    println!();
    while Instant::now() < until {
        party.look();
        std::thread::sleep(Duration::from_millis(20));
    }
    for name in &party.found {
        println!("found {name}");
    }
}

/// The system's responder, stopped when dropped.
struct Responder(Child);

impl Responder {
    fn start(command: &str) -> Responder {
        let quiet = || Stdio::null();
        let child = Command::new("sh")
            .args(["-c", command])
            .stdout(quiet())
            .stderr(quiet())
            .spawn()
            .unwrap();
        Responder(child)
    }
}

impl Drop for Responder {
    fn drop(&mut self) {
        // SAFETY: a signal to a child not waited for yet.
        unsafe { libc::kill(self.0.id() as libc::pid_t, libc::SIGTERM) };
        let _ = self.0.wait();
    }
}

/// How many of ten questions for the computer's own name, which only the
/// system's responder answers for, are answered: asked by the device in the
/// first network, at `to`.
fn answers(pid: u32, to: Ipv4Addr) -> usize {
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    let host = host.trim();
    let mut question = vec![0, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, host.len() as u8];
    question.extend(host.as_bytes());
    question.extend(b"\x05local\0\0\x01\0\x01");
    let socket = inside(pid, || UdpSocket::bind((DEVICE_A, 0)).unwrap());
    socket
        .set_read_timeout(Some(Duration::from_millis(700)))
        .unwrap();
    (0..10)
        .filter(|_| {
            socket.send_to(&question, (to, 5353)).unwrap();
            let mut answer = [0; 1500];
            // Answered with a record at least (ANCOUNT).
            socket
                .recv(&mut answer)
                .is_ok_and(|n| n > 12 && answer[7] > 0)
        })
        .count()
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|name| name.to_string()).collect()
}

#[test]
#[ignore = "needs namespaces: scripts/two-interfaces.sh"]
fn a_driver_on_each_interface_hears_its_own_network_only_and_all_of_it() {
    let Ok(pids) = env_alias::var("ANYWAY_STREAM_MDNS_TWO_INTERFACES") else {
        eprintln!("skipped: run scripts/two-interfaces.sh");
        return;
    };
    let pids: Vec<u32> = pids.split(',').map(|pid| pid.parse().unwrap()).collect();
    let beside = env_alias::var("ANYWAY_STREAM_MDNS_BESIDE").unwrap_or_default();
    let mut wrong = Vec::new();
    // Which socket the system picks, where it picks one, goes by their
    // order: each order is tried, the system's responder first and last.
    for (order, responder_first) in [("A B", true), ("B A", false)] {
        let started = |now: bool| (now && !beside.is_empty()).then(|| Responder::start(&beside));
        let mut responder = started(responder_first);
        std::thread::sleep(Duration::from_secs(1));
        let mut here = Vec::new();
        for which in order.split(' ') {
            here.push(match which {
                "A" => (Party::on(HERE_A, "here in A"), "A"),
                _ => (Party::on(HERE_B, "here in B"), "B"),
            });
        }
        let second = Program::on(HERE_A);
        responder = responder.or_else(|| started(true));
        let mut far = [
            inside(pids[0], || Party::on(DEVICE_A, "device in A")),
            inside(pids[1], || Party::on(DEVICE_B, "device in B")),
        ];
        let until = Instant::now() + WITHIN;
        while Instant::now() < until {
            here.iter_mut().for_each(|(party, _)| party.look());
            far.iter_mut().for_each(Party::look);
            std::thread::sleep(Duration::from_millis(20));
        }
        let in_a = names(&["here in A", "device in A", "second program"]);
        let in_b = names(&["here in B", "device in B"]);
        for (party, network) in &here {
            let want = if *network == "A" { &in_a } else { &in_b };
            let astray = party.mdns.stats().unwrap().wrong_interface;
            println!(
                "measured, order {order}: here in {network} found {:?}, {astray} packets of the \
                 other network",
                party.found
            );
            if party.found != *want || astray > 0 {
                wrong.push(format!("{order}: here in {network}"));
            }
        }
        for (party, want) in far.iter().zip([&in_a, &in_b]) {
            println!("measured, order {order}: a device found {:?}", party.found);
            if party.found != *want {
                wrong.push(format!("{order}: a device, not {want:?}"));
            }
        }
        // While the others are still there.
        if responder.is_some() {
            let got = [answers(pids[0], GROUP), answers(pids[0], HERE_A)];
            println!(
                "measured, order {order}: the system's responder answered {got:?} of 10, asked by \
                 multicast and by unicast"
            );
            if got != [10, 10] {
                wrong.push(format!("{order}: the system's responder {got:?}"));
            }
        }
        let found = second.found();
        println!("measured, order {order}: the second program found {found:?}");
        if found != in_a {
            wrong.push(format!("{order}: the second program"));
        }
        drop(responder);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
