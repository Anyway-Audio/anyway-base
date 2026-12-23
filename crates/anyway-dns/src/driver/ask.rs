// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A [`UnicastBrowser`] on real sockets, run by one thread.
//!
//! Each question goes out from a UDP socket of its own, on a port the
//! system picks, connected, so that it hears that server alone: whoever
//! would answer in the server's name has to guess that port and the
//! question's random number, for each question anew. An answer that was cut
//! short is asked for over TCP, on a short-lived thread for each (at most
//! [`UnicastLimits::at_once`]), so that a server that stalls holds up
//! nobody.

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::system::system_dns;
use crate::name::Name;
use crate::unicast::{
    Ask, DomainService, DomainState, UnicastBrowser, UnicastEvent, UnicastLimits,
};

/// How often the system is asked again for its servers and domains.
const LOOK_AGAIN: Duration = Duration::from_secs(30);
/// How often the sockets of open questions are looked at.
const HEAR_EVERY: Duration = Duration::from_millis(10);
/// The longest answer over UDP that is read: more than was asked for.
const MOST_BYTES: usize = 4_096;
/// Packets read of one socket in one turn: what is no answer is passed
/// over, but not for ever.
const PACKETS: usize = 64;

/// How a service is looked for through DNS servers. Non-exhaustive: start
/// from `default()`.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct DnsBrowseConfig {
    /// The servers to ask; `None`: the system's own ([`system_dns`]), as
    /// they are at the time.
    pub servers: Option<Vec<SocketAddr>>,
    /// The domains to look in; `None`: the system's own search domains.
    pub domains: Option<Vec<Name>>,
    /// The bounds.
    pub limits: UnicastLimits,
}

/// How it stands now ([`DnsBrowse::state`]).
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct DnsBrowseState {
    /// Each domain that is looked in, and what came of it. Empty where
    /// neither the system nor the caller names one: then nothing is asked.
    pub domains: Vec<(Name, DomainState)>,
    /// All that is found.
    pub services: Vec<DomainService>,
    /// Why no question can go out now, in the system's words: no way to a
    /// server (the network is not up yet), or its servers cannot be read.
    /// It goes on trying.
    pub trouble: Option<String>,
    /// What was left out at a bound ([`UnicastBrowser::dropped`]).
    pub dropped: u64,
}

/// A browse for one service through DNS servers. Stops when dropped.
#[derive(Debug)]
pub struct DnsBrowse {
    events: Receiver<UnicastEvent>,
    state: Arc<Mutex<DnsBrowseState>>,
    /// Dropped to stop the thread.
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl DnsBrowse {
    /// Looks for `service` (`_nmos-query._tcp`). It starts without a
    /// network too, and asks until there is one. Nothing is sent to a
    /// multicast group.
    pub fn start(service: &str, config: DnsBrowseConfig) -> io::Result<DnsBrowse> {
        let (told, events) = mpsc::channel();
        let (stop, stopped) = mpsc::channel();
        let state = Arc::new(Mutex::new(DnsBrowseState::default()));
        let mut browser = UnicastBrowser::new(service, config.limits.clone());
        // A person's own word for both is enough.
        let named = config.servers.is_some() && config.domains.is_some();
        browser.ask_private_names_anywhere(named);
        let mut run = Run {
            browser,
            config,
            open: Vec::new(),
            random: Random(RandomState::new(), 0),
            told,
            state: Arc::clone(&state),
            began: Instant::now(),
            trouble: [None, None],
        };
        let thread = std::thread::Builder::new()
            .name("dns-browse".into())
            .spawn(move || run.run(&stopped))?;
        Ok(DnsBrowse {
            events,
            state,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    /// The next event, if one is waiting. Never waits.
    pub fn next_event(&self) -> Option<UnicastEvent> {
        self.events.try_recv().ok()
    }

    /// The next event, waiting for it at most `wait`.
    pub fn recv_timeout(&self, wait: Duration) -> Option<UnicastEvent> {
        self.events.recv_timeout(wait).ok()
    }

    /// How it stands now.
    pub fn state(&self) -> DnsBrowseState {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.clone()
    }
}

impl Drop for DnsBrowse {
    fn drop(&mut self) {
        self.stop = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Numbers that nobody can foretell: a count, through a keyed hash
/// (SipHash) whose key the system's random source gave.
struct Random(RandomState, u64);

impl Random {
    fn next(&mut self) -> u16 {
        self.1 += 1;
        self.0.hash_one(self.1) as u16
    }
}

/// Where the answer to an open question comes from.
enum Way {
    Udp(UdpSocket),
    Tcp(Receiver<Option<Vec<u8>>>),
}

struct Run {
    browser: UnicastBrowser,
    config: DnsBrowseConfig,
    open: Vec<(Ask, Way, Instant)>,
    random: Random,
    told: Sender<UnicastEvent>,
    state: Arc<Mutex<DnsBrowseState>>,
    began: Instant,
    /// Of reading the system's servers, and of sending.
    trouble: [Option<String>; 2],
}

impl Run {
    fn now(&self) -> u64 {
        u64::try_from(self.began.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn run(&mut self, stopped: &Receiver<()>) {
        let mut look_at = Instant::now();
        loop {
            if Instant::now() >= look_at {
                self.look();
                look_at = Instant::now() + LOOK_AGAIN;
            }
            while let Some(ask) = {
                let (now, random) = (self.now(), &mut self.random);
                self.browser.poll_ask(now, &mut || random.next())
            } {
                self.put(ask);
            }
            self.hear();
            let now = self.now();
            self.browser.handle_timeout(now);
            self.tell();
            let due = self.browser.next_deadline(self.now());
            let due = due.map_or(LOOK_AGAIN, |at| {
                Duration::from_millis(at.saturating_sub(self.now()))
            });
            let mut wait = due.min(look_at.saturating_duration_since(Instant::now()));
            if !self.open.is_empty() {
                wait = wait.min(HEAR_EVERY);
            }
            match stopped.recv_timeout(wait) {
                Err(RecvTimeoutError::Timeout) => {}
                _ => return,
            }
        }
    }

    /// The servers and domains there are now.
    fn look(&mut self) {
        let given = (self.config.servers.clone(), self.config.domains.clone());
        let (servers, domains) = match given {
            (Some(servers), Some(domains)) => (servers, domains),
            (servers, domains) => {
                let system = match system_dns() {
                    Ok(system) => system,
                    Err(e) => {
                        self.trouble[0] = Some(e.to_string());
                        return;
                    }
                };
                self.trouble[0] = None;
                (
                    servers.unwrap_or(system.servers),
                    domains.unwrap_or(system.domains),
                )
            }
        };
        let now = self.now();
        self.browser.set_network(now, &servers, &domains);
    }

    fn put(&mut self, ask: Ask) {
        let way = if ask.over_tcp {
            over_tcp(&ask, self.config.limits.answer_within)
        } else {
            question_socket(ask.server).and_then(|socket| {
                socket.send(&ask.query)?;
                Ok(Way::Udp(socket))
            })
        };
        match way {
            Ok(way) => {
                self.trouble[1] = None;
                let ends = Duration::from_millis(self.config.limits.answer_within);
                self.open.push((ask, way, Instant::now() + ends));
            }
            Err(e) => {
                self.trouble[1] = Some(alloc::format!("{}: {e}", ask.server));
                let now = self.now();
                self.browser.failed(now, ask.id);
            }
        }
    }

    fn hear(&mut self) {
        let mut buf = [0; MOST_BYTES];
        let now = self.now();
        let browser = &mut self.browser;
        self.open.retain(|(ask, way, ends)| {
            match way {
                Way::Udp(socket) => {
                    for _ in 0..PACKETS {
                        match socket.recv(&mut buf) {
                            // (`false`: no answer to it. The real one may
                            // still come.)
                            Ok(length) => {
                                if browser.answer(now, ask.id, ask.server, &buf[..length]) {
                                    return false;
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            // Nobody listens there (Windows calls it a
                            // reset).
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::ConnectionRefused
                                        | io::ErrorKind::ConnectionReset
                                ) =>
                            {
                                browser.failed(now, ask.id);
                                return false;
                            }
                            // (One packet's error: longer than the buffer.)
                            Err(_) => {}
                        }
                    }
                }
                Way::Tcp(answer) => match answer.try_recv() {
                    Ok(Some(bytes)) if browser.answer(now, ask.id, ask.server, &bytes) => {
                        return false;
                    }
                    Err(mpsc::TryRecvError::Empty) => {}
                    _ => {
                        browser.failed(now, ask.id);
                        return false;
                    }
                },
            }
            Instant::now() < *ends
        });
    }

    fn tell(&mut self) {
        while let Some(event) = self.browser.poll_event() {
            // (Nobody listens any more: it is being dropped.)
            let _ = self.told.send(event);
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let domains = self.browser.domains();
        state.domains = domains.map(|(name, s)| (name.clone(), s)).collect();
        state.services = self.browser.services().cloned().collect();
        state.trouble = self.trouble.iter().flatten().next().cloned();
        state.dropped = self.browser.dropped();
    }
}

/// A socket for one question.
fn question_socket(server: SocketAddr) -> io::Result<UdpSocket> {
    let any: IpAddr = match server {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0))?;
    socket.connect(server)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn over_tcp(ask: &Ask, within: u64) -> io::Result<Way> {
    let (give, answer) = mpsc::sync_channel(1);
    let (server, query) = (ask.server, ask.query.clone());
    std::thread::Builder::new()
        .name("dns-tcp".into())
        .spawn(move || {
            let answer = ask_over_tcp(server, &query, Duration::from_millis(within));
            let _ = give.send(answer.ok());
        })?;
    Ok(Way::Tcp(answer))
}

/// Each message follows its length (RFC 1035 §4.2.2). `within` is for all
/// of it, however slowly it comes.
fn ask_over_tcp(server: SocketAddr, query: &[u8], within: Duration) -> io::Result<Vec<u8>> {
    let ends = Instant::now() + within;
    let left = || {
        let left = ends.saturating_duration_since(Instant::now());
        (!left.is_zero())
            .then_some(left)
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    };
    let mut stream = TcpStream::connect_timeout(&server, left()?)?;
    stream.set_write_timeout(Some(left()?))?;
    let length = u16::try_from(query.len()).map_err(io::Error::other)?;
    stream.write_all(&[&length.to_be_bytes(), query].concat())?;
    let mut read = |buf: &mut [u8]| -> io::Result<()> {
        let mut filled = 0;
        while filled < buf.len() {
            stream.set_read_timeout(Some(left()?))?;
            match stream.read(&mut buf[filled..]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    };
    let mut length = [0; 2];
    read(&mut length)?;
    let mut answer = alloc::vec![0; usize::from(u16::from_be_bytes(length))];
    read(&mut answer)?;
    Ok(answer)
}
