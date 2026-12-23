// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! How many TLS handshakes begin in a second, and whose turn it is: the
//! rule is in [`crate::tls`]'s documentation.

use std::collections::HashMap;
use std::net::IpAddr;
use std::prelude::rust_2024::*;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::prefix::{canonical, one_host};

/// How long an address that was served is known.
const KNOWN_FOR: Duration = Duration::from_secs(600);
/// The most addresses known, and the most whose last turn is remembered.
const MAX_KNOWN: usize = 256;
const MAX_REMEMBERED: usize = 2048;
/// Of so many turns one goes to a stranger first, so that those who are
/// known do not keep everybody else out.
const STRANGERS_TURN: u64 = 4;

/// How many handshakes' times are kept, and the bounds of the patience
/// worked out from them.
const TIMES_KEPT: usize = 15;
const PATIENCE: (Duration, Duration) = (Duration::from_millis(250), Duration::from_secs(2));

/// So many a second, and so many at once after a quiet time.
struct Budget {
    left: f64,
    as_of: Instant,
}

struct Waiter {
    id: u64,
    ip: IpAddr,
    tell: oneshot::Sender<()>,
}

struct State {
    per_second: f64,
    at_once: f64,
    /// The budget of this machine itself (loopback), and everybody
    /// else's: neither can use up the other's.
    budgets: [Budget; 2],
    /// Oldest first.
    waiting: Vec<Waiter>,
    next: u64,
    /// When each address was last served.
    known: HashMap<IpAddr, Instant>,
    /// The number of the last turn each address had.
    turns: HashMap<IpAddr, u64>,
    given: u64,
    /// How long the latest handshakes took from their turn on, oldest
    /// first.
    took: Vec<Duration>,
    /// A task gives the turns out while somebody waits.
    driven: bool,
}

fn share(ip: IpAddr) -> usize {
    usize::from(!ip.is_loopback())
}

impl State {
    fn known(&self, ip: IpAddr, now: Instant) -> bool {
        let fresh = |t: &Instant| now.saturating_duration_since(*t) < KNOWN_FOR;
        ip.is_loopback() || self.known.get(&ip).is_some_and(fresh)
    }

    /// What is left of a budget now.
    fn left(&mut self, share: usize, now: Instant) -> f64 {
        let budget = &mut self.budgets[share];
        let passed = now.saturating_duration_since(budget.as_of).as_secs_f64();
        budget.left = (budget.left + passed * self.per_second).min(self.at_once);
        budget.as_of = now;
        budget.left
    }

    fn spend(&mut self, ip: IpAddr) {
        self.budgets[share(ip)].left -= 1.0;
        self.given += 1;
        if self.turns.len() >= MAX_REMEMBERED {
            // The older half: they are as good as new.
            let from = self.given.saturating_sub(MAX_REMEMBERED as u64 / 2);
            self.turns.retain(|_, n| *n >= from);
        }
        self.turns.insert(ip, self.given);
        self.turns.insert(one_host(ip), self.given);
    }

    /// Whose turn it is among the waiting of a share: those who are known
    /// first (but for the strangers' turn), of them the address that has
    /// not had one for the longest, of its connections the oldest.
    fn whose(&self, of: usize, now: Instant) -> Option<usize> {
        let strangers = self.given % STRANGERS_TURN == STRANGERS_TURN - 1;
        let order = |w: &Waiter| {
            // An IPv6 /64 takes turns with other addresses as 16 of them
            // ([`one_host`]), and in it its addresses with each other: a
            // host can give itself as many of these as it likes.
            let last = |ip: &IpAddr| self.turns.get(ip).copied().unwrap_or(0);
            let known = self.known(w.ip, now);
            (known == strangers, last(&one_host(w.ip)), last(&w.ip), w.id)
        };
        let waiting = self.waiting.iter().enumerate();
        let ours = waiting.filter(|(_, w)| share(w.ip) == of);
        ours.min_by_key(|(_, w)| order(w)).map(|(i, _)| i)
    }

    /// Gives out what turns there are: when the next one is due, or `None`
    /// when nobody waits.
    fn give(&mut self, now: Instant) -> Option<Instant> {
        let mut due: Option<Instant> = None;
        for of in 0..self.budgets.len() {
            while let Some(i) = self.whose(of, now) {
                let left = self.left(of, now);
                if left < 1.0 {
                    let wait = Duration::from_secs_f64((1.0 - left) / self.per_second);
                    // A little over, so that it is there then.
                    let at = now + wait + Duration::from_millis(1);
                    due = Some(due.map_or(at, |d| d.min(at)));
                    break;
                }
                let waiter = self.waiting.remove(i);
                // One that has gone costs nothing.
                if waiter.tell.send(()).is_ok() {
                    self.spend(waiter.ip);
                }
            }
        }
        due
    }
}

/// The turns of one [`crate::tls::Tls`].
#[derive(Clone)]
pub(crate) struct Turns(Arc<Mutex<State>>);

impl Turns {
    pub(crate) fn new(per_second: u32, at_once: u32) -> Turns {
        let at_once = f64::from(at_once.max(1));
        let budget = || Budget {
            left: at_once,
            as_of: Instant::now(),
        };
        Turns(Arc::new(Mutex::new(State {
            per_second: f64::from(per_second.max(1)),
            at_once,
            budgets: [budget(), budget()],
            waiting: Vec::new(),
            next: 0,
            known: HashMap::new(),
            turns: HashMap::new(),
            given: 0,
            took: Vec::new(),
            driven: false,
        })))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `ip` finished a handshake and had a good request answered.
    pub(crate) fn served(&self, ip: IpAddr) {
        let (ip, now) = (canonical(ip), Instant::now());
        let mut state = self.state();
        if state.known.len() >= MAX_KNOWN && !state.known.contains_key(&ip) {
            let oldest = state.known.iter().min_by_key(|(_, t)| **t);
            if let Some(oldest) = oldest.map(|(ip, _)| *ip) {
                state.known.remove(&oldest);
            }
        }
        state.known.insert(ip, now);
    }

    /// A handshake was done, so long after its turn.
    pub(crate) fn took(&self, time: Duration) {
        let mut state = self.state();
        if state.took.len() >= TIMES_KEPT {
            state.took.remove(0);
        }
        state.took.push(time);
    }

    /// How long the rest of a handshake may take before the client is
    /// slow: four times what the latest took (the median, the device's own
    /// work in it), within bounds; the most there is while none is known.
    pub(crate) fn patience(&self) -> Duration {
        let mut took = self.state().took.clone();
        took.sort_unstable();
        let median = took.get(took.len() / 2);
        let (least, most) = PATIENCE;
        median.map_or(most, |m| m.saturating_mul(4).clamp(least, most))
    }

    /// Whether `ip` was served lately, or is this machine.
    pub(crate) fn knows(&self, ip: IpAddr) -> bool {
        self.state().known(canonical(ip), Instant::now())
    }

    /// Waits until a handshake with `ip` may begin.
    pub(crate) async fn turn(&self, ip: IpAddr) {
        let ip = canonical(ip);
        let (id, told) = {
            let mut state = self.state();
            let now = Instant::now();
            let queue = state.waiting.iter().any(|w| share(w.ip) == share(ip));
            if !queue && state.left(share(ip), now) >= 1.0 {
                state.spend(ip);
                return;
            }
            let id = state.next;
            state.next += 1;
            let (tell, told) = oneshot::channel();
            state.waiting.push(Waiter { id, ip, tell });
            if !std::mem::replace(&mut state.driven, true) {
                tokio::spawn(drive(Driver {
                    turns: self.clone(),
                    done: false,
                }));
            }
            (id, told)
        };
        let _waits = Waits { turns: self, id };
        let _ = told.await;
    }
}

/// Somebody waiting: out of the queue when it no longer does.
struct Waits<'a> {
    turns: &'a Turns,
    id: u64,
}

impl Drop for Waits<'_> {
    fn drop(&mut self) {
        self.turns.state().waiting.retain(|w| w.id != self.id);
    }
}

/// Who gives the turns out. However its task ends, the next who waits
/// begins another.
struct Driver {
    turns: Turns,
    /// It has said so itself, and another may have begun since.
    done: bool,
}

impl Drop for Driver {
    fn drop(&mut self) {
        if !self.done {
            self.turns.state().driven = false;
        }
    }
}

async fn drive(mut driver: Driver) {
    loop {
        let due = {
            let mut state = driver.turns.state();
            let due = state.give(Instant::now());
            if due.is_none() {
                // Under the lock, so that nobody joins between.
                state.driven = false;
            }
            due
        };
        match due {
            Some(due) => tokio::time::sleep_until(due).await,
            None => {
                driver.done = true;
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    type Log = Arc<Mutex<Vec<(IpAddr, u128)>>>;

    /// Asks for a turn for each, in this order, and notes who got one when
    /// (in milliseconds).
    async fn all_ask(turns: &Turns, who: impl IntoIterator<Item = IpAddr>) -> Vec<(IpAddr, u128)> {
        let (log, start) = (Log::default(), Instant::now());
        let mut tasks = Vec::new();
        for ip in who {
            let (turns, log) = (turns.clone(), log.clone());
            tasks.push(tokio::spawn(async move {
                turns.turn(ip).await;
                log.lock().unwrap().push((ip, start.elapsed().as_millis()));
            }));
            tokio::task::yield_now().await;
        }
        for task in tasks {
            task.await.unwrap();
        }
        let log = log.lock().unwrap();
        log.clone()
    }

    fn who(log: &[(IpAddr, u128)]) -> Vec<IpAddr> {
        log.iter().map(|(ip, _)| *ip).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn so_many_at_once_and_so_many_a_second() {
        let turns = Turns::new(10, 20);
        let log = all_ask(&turns, [ip(1); 30]).await;
        assert!(log[..20].iter().all(|(_, at)| *at == 0));
        for (n, (_, at)) in log[20..].iter().enumerate() {
            let due = 100 * (n as u128 + 1);
            assert!((due..due + 30).contains(at), "{n}: {at}");
        }
        // After a quiet time as many at once again, and no more.
        tokio::time::sleep(Duration::from_secs(3600)).await;
        let log = all_ask(&turns, [ip(1); 21]).await;
        assert_eq!(log.iter().filter(|(_, at)| *at == 0).count(), 20);
    }

    #[tokio::test(start_paused = true)]
    async fn addresses_take_turns() {
        let turns = Turns::new(10, 1);
        let mut asks = vec![ip(1); 9];
        asks.extend([ip(2), ip(3), ip(2)]);
        let log = who(&all_ask(&turns, asks).await);
        // The first at once; then those that had none before those that did.
        assert_eq!(log[..6], [1, 2, 3, 1, 2, 1].map(ip));
    }

    #[tokio::test(start_paused = true)]
    async fn who_was_served_goes_first_but_not_always() {
        let turns = Turns::new(10, 1);
        turns.served(ip(200));
        assert!(turns.knows(ip(200)) && !turns.knows(ip(1)));
        // A crowd of strangers, each its own address, and then the one
        // that is known, five times.
        let asks = (1..=100).chain([200; 5]).map(ip);
        let log = who(&all_ask(&turns, asks).await);
        let at: Vec<usize> = (0..log.len()).filter(|&i| log[i] == ip(200)).collect();
        assert!(at.iter().all(|&i| i < 8), "{at:?}");
        assert!(log[1..8].iter().any(|i| *i != ip(200)));
        // Known for a while, not for ever.
        tokio::time::sleep(KNOWN_FOR).await;
        assert!(!turns.knows(ip(200)));
    }

    #[tokio::test(start_paused = true)]
    async fn this_machine_has_a_share_of_its_own() {
        let turns = Turns::new(10, 2);
        let local = IpAddr::from([127, 0, 0, 1]);
        let mut asks: Vec<_> = (1..=50).map(ip).collect();
        asks.extend([local, "::1".parse().unwrap()]);
        let log = all_ask(&turns, asks).await;
        let at = |of: IpAddr| log.iter().find(|(ip, _)| *ip == of).unwrap().1;
        assert_eq!((at(local), at("::1".parse().unwrap())), (0, 0));
    }

    /// A host with IPv6 addresses without end takes turns as 16.
    #[tokio::test(start_paused = true)]
    async fn an_ipv6_subnet_is_sixteen_among_the_others() {
        let turns = Turns::new(10, 1);
        let six = |net: u16, n: u16| IpAddr::from([0x2001, 0xdb8, 0, net, 0, 0, 0, n]);
        let mut asks: Vec<_> = (0..100).map(|n| six(1, n)).collect();
        asks.extend([ip(1), six(2, 1)]);
        let log = who(&all_ask(&turns, asks).await);
        let at = |of: IpAddr| log.iter().position(|ip| *ip == of).unwrap();
        assert!(at(ip(1)) <= 16 && at(six(2, 1)) <= 17, "{log:?}");
    }

    #[tokio::test]
    async fn a_client_is_given_what_handshakes_take_here() {
        let turns = Turns::new(10, 1);
        let ms = Duration::from_millis;
        assert_eq!(turns.patience(), ms(2000));
        for (took, want) in [(2, 250), (100, 400), (3000, 2000), (1, 250)] {
            for _ in 0..TIMES_KEPT {
                turns.took(ms(took));
            }
            assert_eq!(turns.patience(), ms(want), "{took}");
        }
        // A few that are slow change nothing.
        for _ in 0..TIMES_KEPT / 2 {
            turns.took(ms(5000));
        }
        assert_eq!(turns.patience(), ms(250));
        assert_eq!(turns.state().took.len(), TIMES_KEPT);
    }

    #[tokio::test(start_paused = true)]
    async fn who_leaves_costs_nothing_and_what_is_kept_is_bounded() {
        let turns = Turns::new(10, 1);
        turns.turn(ip(1)).await;
        let left: Vec<_> = (0..50)
            .map(|_| {
                let turns = turns.clone();
                tokio::spawn(async move { turns.turn(ip(2)).await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(1)).await;
        for task in left {
            task.abort();
            let _ = task.await;
        }
        assert!(turns.state().waiting.is_empty());
        let log = all_ask(&turns, [ip(3)]).await;
        assert!(log[0].1 <= 110, "{log:?}");
        for n in 0..10_000u32 {
            let ip = IpAddr::from(n.to_be_bytes());
            turns.served(ip);
            let mut state = turns.state();
            state.spend(ip);
            assert!(state.known.len() <= MAX_KNOWN && state.turns.len() <= MAX_REMEMBERED + 1);
        }
        // Nobody waits: nobody drives.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!turns.state().driven);
        assert_eq!(Arc::strong_count(&turns.0), 1);
    }

    /// The shape (`docs/design/http-tls.md`): a new client's turn comes
    /// before that of every stranger that has had one, so to keep it out
    /// takes as many addresses that had none as there are turns in the time
    /// it waits.
    #[tokio::test(start_paused = true)]
    async fn shape_of_a_turn() {
        let turns = Turns::new(10, 1);
        let far = |n: u32| IpAddr::from([198, 18, (n >> 8) as u8, n as u8]);
        // A thousand that had their turn, and ask again.
        for n in 0..1000 {
            turns.state().spend(far(n));
        }
        let asks: Vec<_> = (0..1000).map(far).chain([ip(1)]).collect();
        let (log, start) = (Log::default(), Instant::now());
        for of in asks {
            let (turns, log) = (turns.clone(), log.clone());
            tokio::spawn(async move {
                turns.turn(of).await;
                log.lock().unwrap().push((of, start.elapsed().as_millis()));
            });
        }
        // 1000 turns were spent: it takes as long until there is one.
        tokio::time::sleep(Duration::from_secs(101)).await;
        assert_eq!(log.lock().unwrap()[0].0, ip(1));

        // A hundred that had none, before it: 10 s, as long as it is given.
        let turns = Turns::new(10, 1);
        let log = all_ask(&turns, (0..100).map(far).chain([ip(1)])).await;
        let at = log.iter().find(|(of, _)| *of == ip(1)).unwrap().1;
        assert!((10_000..10_300).contains(&at), "{at}");
    }

    /// An honest site: fifty clients in one /64 that ask at once, beside ten
    /// addresses that never stop asking.
    #[tokio::test(start_paused = true)]
    async fn an_honest_site_in_one_ipv6_subnet() {
        let turns = Turns::new(10, 20);
        for n in 0..10 {
            for _ in 0..30 {
                let turns = turns.clone();
                tokio::spawn(async move {
                    loop {
                        turns.turn(ip(n)).await;
                    }
                });
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        let six = |n: u16| IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, n]);
        let log = all_ask(&turns, (1..=50).map(six)).await;
        let last = log.iter().map(|(_, at)| *at).max().unwrap();
        assert!(last < 10_000, "{last}");
    }
}
