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
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError};
use std::sync::{Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::system::system_dns;
use crate::name::Name;
use crate::unicast::{
    Ask, DnsNetwork, DomainService, DomainState, Incomplete, UnicastBrowser, UnicastEvent,
    UnicastLimits,
};

/// How often the system is asked again for its servers and domains.
const LOOK_AGAIN: Duration = Duration::from_secs(30);
/// How often the sockets of open questions are looked at.
const HEAR_EVERY: Duration = Duration::from_millis(10);
/// How often a full channel is looked at, for the events that wait.
const TELL_AGAIN: Duration = Duration::from_millis(100);
/// The longest answer over UDP that is read: more than was asked for.
const MOST_BYTES: usize = 4_096;
/// Events that wait in the channel; more wait in the browser, bounded by
/// [`UnicastLimits::max_events`].
const EVENTS: usize = 64;
/// Packets read of one socket in one turn: what is no answer is passed
/// over, but not for ever.
const PACKETS: usize = 64;

/// How a service is looked for through DNS servers. Non-exhaustive: start
/// from `default()`.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct DnsBrowseConfig {
    /// The servers to ask; `None`: the system's own ([`system_dns`]), as
    /// they are at the time, each about the domains it is for. A server
    /// given without domains is asked about all of the system's.
    pub servers: Option<Vec<SocketAddr>>,
    /// The domains to look in; `None`: the system's own search domains.
    /// One given without servers is asked of those that the system has for
    /// it, or of the only ones there are. Where there are several and none
    /// is for it, it is not asked, and [`DnsBrowseState::trouble`] says so.
    pub domains: Option<Vec<Name>>,
    /// Whether TXT records are left out
    /// ([`UnicastBrowser::leave_txt_out`]). Default: no.
    pub no_txt: bool,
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
    /// What is listed and not whole.
    pub incomplete: Vec<Incomplete>,
    /// The time of this state, on the clock of
    /// [`DomainService::unconfirmed_since`]: ms since the browse began.
    pub at: u64,
    /// Why not all that should be can be asked now: no way to a server (the
    /// network is not up yet), the system's servers cannot be read, no
    /// server is known for a domain; or the browse has failed. But for the
    /// last ([`DnsBrowse::is_running`]) it goes on trying.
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
    /// Looks for `service` (`_nmos-query._tcp`, or with a subtype
    /// `_ravenna_session._sub._rtsp._tcp`). It starts without a
    /// network too, and asks until there is one. Nothing is sent to a
    /// multicast group. Events that nobody takes are left out from some
    /// number on, and [`UnicastEvent::EventsDropped`] says so.
    ///
    /// # Errors
    ///
    /// `InvalidInput`: [`UnicastBrowser::new`]'s. Or no thread can be made.
    pub fn start(service: &str, config: DnsBrowseConfig) -> io::Result<DnsBrowse> {
        let mut browser = UnicastBrowser::new(service, config.limits.clone())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let (told, events) = mpsc::sync_channel(EVENTS);
        let (stop, stopped) = mpsc::channel();
        let state = Arc::new(Mutex::new(DnsBrowseState::default()));
        // A person's own word for both is enough.
        let named = config.servers.is_some() && config.domains.is_some();
        browser.ask_private_names_anywhere(named);
        browser.leave_txt_out(config.no_txt);
        let mut run = Run {
            browser,
            config,
            open: Vec::new(),
            random: Random(RandomState::new(), 0),
            told,
            waiting: None,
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
        let mut state = state.clone();
        if !self.is_running() {
            state.trouble = Some("the browse has failed and asks nothing more".into());
        }
        state
    }

    /// Whether it still asks. It ends by itself only by a fault of its own:
    /// start another.
    pub fn is_running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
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
    told: SyncSender<UnicastEvent>,
    /// The next event, while the channel is full.
    waiting: Option<UnicastEvent>,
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
            if self.waiting.is_some() {
                wait = wait.min(TELL_AGAIN);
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
        self.trouble[0] = None;
        let networks = if let (Some(servers), Some(domains)) = given {
            [DnsNetwork::new(servers, domains)].into()
        } else {
            match system_dns() {
                Ok(system) => {
                    let (networks, trouble) = networks(given.0, given.1, system);
                    self.trouble[0] = trouble;
                    networks
                }
                Err(e) => {
                    self.trouble[0] = Some(e.to_string());
                    return;
                }
            }
        };
        let now = self.now();
        self.browser.set_network(now, &networks);
    }

    fn put(&mut self, ask: Ask) {
        // (Those that the browse waits for no more: or there would be more
        // sockets than questions that may be open at once.)
        let browser = &self.browser;
        self.open.retain(|(ask, ..)| browser.awaits(ask.id));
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
        // The state first: who is told of a service finds it there.
        let at = self.now();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let domains = self.browser.domains();
        state.domains = domains.map(|(name, s)| (name.clone(), s)).collect();
        state.services = self.browser.services().cloned().collect();
        state.incomplete = self.browser.incomplete().cloned().collect();
        state.at = at;
        state.trouble = self.trouble.iter().flatten().next().cloned();
        state.dropped = self.browser.dropped();
        drop(state);
        while let Some(event) = self.waiting.take().or_else(|| self.browser.poll_event()) {
            // (Or nobody listens any more: it is being dropped.)
            if let Err(TrySendError::Full(event)) = self.told.try_send(event) {
                self.waiting = Some(event);
                break;
            }
        }
    }
}

/// Which servers are asked about which domains, where a person named only
/// the one or the other, or neither; and what cannot be asked.
fn networks(
    servers: Option<Vec<SocketAddr>>,
    domains: Option<Vec<Name>>,
    system: Vec<DnsNetwork>,
) -> (Vec<DnsNetwork>, Option<String>) {
    if let Some(servers) = servers {
        let own = system.into_iter().flat_map(|n| n.domains).collect();
        return ([DnsNetwork::new(servers, own)].into(), None);
    }
    let Some(domains) = domains else {
        return (system, None);
    };
    let mut trouble = None;
    let mut with: Vec<&DnsNetwork> = system.iter().filter(|n| !n.servers.is_empty()).collect();
    with.dedup_by(|a, b| a.servers == b.servers);
    let mut all = Vec::new();
    for domain in domains {
        let of = system.iter().filter(|n| n.domains.contains(&domain));
        let mut servers: Vec<SocketAddr> = of.flat_map(|n| n.servers.iter().copied()).collect();
        if let ([only], true) = (with.as_slice(), servers.is_empty()) {
            servers.clone_from(&only.servers);
        }
        // (Not asked, rather than asked of a network it is not of.)
        if servers.is_empty() && !with.is_empty() {
            trouble = Some(alloc::format!(
                "which DNS server is for {domain} is not known: name one"
            ));
        }
        all.push(DnsNetwork::new(servers, [domain].into()));
    }
    (all, trouble)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_domain_is_asked_of_the_servers_it_is_for_and_of_no_others() {
        let at = |n: u8| SocketAddr::from(([192, 0, 2, n], 53));
        let name = |text: &str| Name::new(text).unwrap();
        let network = |n: &[u8], d: &[&str]| {
            let servers = n.iter().map(|n| at(*n)).collect();
            DnsNetwork::new(servers, d.iter().map(|d| name(d)).collect())
        };
        // A café's network, and a VPN with its office's domain.
        let cafe = network(&[1], &[]);
        let vpn = network(&[2, 3], &["office.example"]);
        let system = || [cafe.clone(), vpn.clone()].to_vec();
        assert_eq!(networks(None, None, system()), (system(), None));
        // A server that a person named is asked about what is looked in.
        let named = networks(Some([at(9)].into()), None, system());
        assert_eq!(named, ([network(&[9], &["office.example"])].into(), None));
        // A domain: of its own servers; and of none that may not know it.
        let of = |d: &str, system| networks(None, Some([name(d)].into()), system);
        assert_eq!(of("Office.example", system()).0[0].servers, vpn.servers);
        let (all, trouble) = of("hall.example", system());
        assert!(all[0].servers.is_empty() && trouble.unwrap().contains("hall.example"));
        // Where there is one set of servers, there is nothing to choose.
        let twice = [cafe.clone(), network(&[], &["x.example"]), cafe.clone()];
        let (all, trouble) = of("hall.example", twice.to_vec());
        assert_eq!((&all[0].servers, trouble), (&cafe.servers, None));
        assert_eq!(of("hall.example", Vec::new()).1, None);
    }

    /// Regression (dbb43753): `Found` came a moment before the state had the
    /// service. While somebody holds the state no event is told, so whoever
    /// is told finds it there.
    #[test]
    fn who_is_told_of_a_service_finds_it_in_the_state() {
        use crate::{Message, Record, RecordData, Txt};
        let name = |text: &str| Name::new(text).unwrap();
        let server = SocketAddr::from(([192, 0, 2, 1], 53));
        let (list, one, host) = (
            name("_x._tcp.example.com"),
            name("hall._x._tcp.example.com"),
            name("host.example.com"),
        );
        let srv = RecordData::Srv {
            priority: 0,
            weight: 0,
            port: 8010,
            target: host.clone(),
        };
        let zone = [
            Record::new(list, 60, RecordData::Ptr(one.clone())),
            Record::new(one.clone(), 60, srv),
            Record::new(one, 60, RecordData::Txt(Txt::new(["pri=1"]).unwrap())),
            Record::new(host, 60, RecordData::A([198, 51, 100, 3].into())),
        ];

        let config = DnsBrowseConfig::default();
        let mut browser = UnicastBrowser::new("_x._tcp", config.limits.clone()).unwrap();
        let network = DnsNetwork::new([server].into(), [name("example.com")].into());
        browser.set_network(0, &[network]);
        let mut number = 0;
        while let Some(ask) = browser.poll_ask(0, &mut || {
            number += 1;
            number
        }) {
            let mut m = Message::parse(&ask.query).unwrap();
            (m.response, m.edns) = (true, None);
            let its = zone.iter().filter(|r| m.questions[0].answered_by(r));
            m.answers = its.cloned().collect();
            browser.answer(0, ask.id, server, &m.write().unwrap());
        }
        assert_eq!(browser.services().count(), 1);

        let (told, events) = mpsc::sync_channel(EVENTS);
        let state = Arc::new(Mutex::new(DnsBrowseState::default()));
        let mut run = Run {
            browser,
            config,
            open: Vec::new(),
            random: Random(RandomState::new(), 0),
            told,
            waiting: None,
            state: Arc::clone(&state),
            began: Instant::now(),
            trouble: [None, None],
        };
        let held = state.lock().unwrap();
        let telling = std::thread::spawn(move || run.tell());
        let early = events.recv_timeout(Duration::from_millis(300));
        assert!(early.is_err(), "told before the state had it: {early:?}");
        drop(held);
        let event = events.recv_timeout(Duration::from_secs(20)).unwrap();
        assert!(matches!(event, UnicastEvent::Found(_)), "{event:?}");
        assert_eq!(state.lock().unwrap().services.len(), 1);
        telling.join().unwrap();
    }
}
