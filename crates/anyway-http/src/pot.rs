// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! So many bytes that all connections of a server share, for the bodies of
//! requests or for answers: the rule is in [`crate::limits`]'s
//! documentation.

use std::collections::HashMap;
use std::net::IpAddr;
use std::prelude::rust_2024::*;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::{Instant, timeout_at};

use crate::prefix::one_host;

/// How long nothing may move before a holder gives way to another.
const STOPPED: Duration = Duration::from_secs(1);
/// How long it may take in all before it does, after those that stopped.
const SLOW: Duration = Duration::from_secs(2);
/// How long to wait for one that gives way to be gone.
const GONE_WITHIN: Duration = Duration::from_secs(1);

struct Holder {
    id: u64,
    host: IpAddr,
    bytes: usize,
    /// Since when it moves, and when it last did; `None` when it is done
    /// with that, and gives way to nobody.
    moves: Option<(Instant, Instant)>,
    /// It was told to go: its bytes count until it has.
    leaving: bool,
    leave: Arc<Notify>,
}

struct State {
    total: usize,
    /// What one host may have of it.
    share: usize,
    holders: Vec<Holder>,
    next: u64,
}

/// What became of a wish for more.
#[derive(Debug, PartialEq, Eq)]
enum Grown {
    Yes,
    /// Others have been told to go: ask again when one has.
    Wait,
    No,
}

impl State {
    fn grow(&mut self, id: u64, to: usize, now: Instant) -> Grown {
        let Some(me) = self.holders.iter_mut().find(|h| h.id == id) else {
            return Grown::No;
        };
        if me.bytes == 0 && me.moves.is_some() {
            // It begins now: before, there was nothing to be slow with.
            me.moves = Some((now, now));
        }
        let (host, more) = (me.host, to.saturating_sub(me.bytes));
        let mut wait = false;
        // First its host's share, then what all have.
        for (limit, only) in [(self.share, true), (self.total, false)] {
            let of = |h: &&Holder| !only || h.host == host;
            let held: usize = self.holders.iter().filter(of).map(|h| h.bytes).sum();
            let going = self.holders.iter().filter(of).filter(|h| h.leaving);
            let going: usize = going.map(|h| h.bytes).sum();
            if held + more <= limit {
                continue;
            }
            wait = true;
            if held - going + more > limit && !self.one_gives_way(id, only.then_some(host), now) {
                return Grown::No;
            }
        }
        if wait {
            return Grown::Wait;
        }
        if let Some(me) = self.holders.iter_mut().find(|h| h.id == id) {
            me.bytes += more;
        }
        Grown::Yes
    }

    /// Tells the slowest to go, of `host` only if there is one: one that
    /// has stopped before one that is slow, of the host that has the most.
    /// A slow one only of a host that has no less than who asks.
    fn one_gives_way(&mut self, not: u64, host: Option<IpAddr>, now: Instant) -> bool {
        let mut hosts: HashMap<IpAddr, usize> = HashMap::new();
        for h in &self.holders {
            *hosts.entry(h.host).or_default() += h.bytes;
        }
        let asks = self.holders.iter().find(|h| h.id == not);
        let mine = asks.map_or(0, |h| hosts.get(&h.host).copied().unwrap_or(0));
        let long = |since: Instant, time| now.saturating_duration_since(since) >= time;
        let slowest = self
            .holders
            .iter_mut()
            .filter(|h| h.id != not && !h.leaving && h.bytes > 0)
            .filter(|h| host.is_none_or(|host| h.host == host))
            .filter_map(|h| {
                let (begun, last) = h.moves?;
                let stopped = long(last, STOPPED);
                let from = if stopped { last } else { begun };
                let all = hosts.get(&h.host).copied().unwrap_or(0);
                let order = (stopped, all, std::cmp::Reverse((from, h.id)));
                (stopped || long(begun, SLOW) && all >= mine).then_some((order, h))
            })
            .max_by_key(|(order, _)| *order);
        let Some((_, slowest)) = slowest else {
            return false;
        };
        slowest.leaving = true;
        // Kept if it is not listening for it just now.
        slowest.leave.notify_one();
        true
    }
}

/// The bytes, and who has them.
#[derive(Clone)]
pub(crate) struct Pot {
    state: Arc<Mutex<State>>,
    /// Told when a holder has gone.
    freed: Arc<Notify>,
}

impl Pot {
    /// `total` bytes, of which one may take `one`: both at least that much.
    /// A host may have a quarter, and what one may take at least.
    pub(crate) fn new(total: usize, one: usize) -> Pot {
        let total = total.max(one);
        Pot {
            state: Arc::new(Mutex::new(State {
                total,
                share: (total / 4).max(one),
                holders: Vec::new(),
                next: 0,
            })),
            freed: Arc::new(Notify::new()),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A holder for `ip`, of nothing yet.
    pub(crate) fn hold(&self, ip: IpAddr) -> Hold {
        let mut state = self.state();
        let id = state.next;
        state.next += 1;
        let (now, leave) = (Instant::now(), Arc::new(Notify::new()));
        state.holders.push(Holder {
            id,
            host: one_host(ip),
            bytes: 0,
            moves: Some((now, now)),
            leaving: false,
            leave: leave.clone(),
        });
        drop(state);
        Hold {
            pot: self.clone(),
            id,
            leave,
        }
    }

    /// The bytes held now.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.state().holders.iter().map(|h| h.bytes).sum()
    }
}

/// Bytes held of a [`Pot`], given back when it is dropped.
pub(crate) struct Hold {
    pot: Pot,
    id: u64,
    leave: Arc<Notify>,
}

impl Hold {
    /// Holds `to` bytes from now, if there are as many: waits, for a moment
    /// only, for one that gives way. False: there are not.
    pub(crate) async fn grow(&self, to: usize) -> bool {
        let until = Instant::now() + GONE_WITHIN;
        loop {
            let mut freed = std::pin::pin!(self.pot.freed.notified());
            // From now, so that none is missed between the look and the
            // wait.
            freed.as_mut().enable();
            let grown = self.pot.state().grow(self.id, to, Instant::now());
            match grown {
                Grown::Yes => return true,
                Grown::No => return false,
                Grown::Wait => {}
            }
            if timeout_at(until, freed).await.is_err() {
                return false;
            }
        }
    }

    /// Something moved.
    pub(crate) fn moved(&self) {
        let now = Instant::now();
        let mut state = self.pot.state();
        if let Some(h) = state.holders.iter_mut().find(|h| h.id == self.id)
            && let Some((_, last)) = &mut h.moves
        {
            *last = now;
        }
    }

    /// Holds only `to` bytes from now, and gives the rest back.
    pub(crate) fn shrink(&self, to: usize) {
        let mut state = self.pot.state();
        if let Some(me) = state.holders.iter_mut().find(|h| h.id == self.id) {
            me.bytes = me.bytes.min(to);
        }
        drop(state);
        self.pot.freed.notify_waiters();
    }

    /// Nothing moves any more: it gives way to nobody until it is dropped.
    /// False: it was told to go before; who waits for that looks for
    /// another.
    pub(crate) fn settle(&self) -> bool {
        let mut state = self.pot.state();
        let me = state.holders.iter_mut().find(|h| h.id == self.id);
        let told = me.is_some_and(|h| {
            h.moves = None;
            std::mem::take(&mut h.leaving)
        });
        drop(state);
        if told {
            self.pot.freed.notify_waiters();
        }
        !told
    }

    /// Resolves when it has to go.
    pub(crate) async fn wanted(&self) {
        self.leave.notified().await;
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.pot.state().holders.retain(|h| h.id != self.id);
        self.pot.freed.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    async fn pause(ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_has_a_quarter_and_all_together_the_whole() {
        let pot = Pot::new(800, 100);
        let one = pot.hold(ip(1));
        assert!(one.grow(100).await && one.grow(100).await);
        assert_eq!(pot.held(), 100);
        let two = pot.hold(ip(1));
        assert!(two.grow(100).await);
        // Its quarter, to the byte.
        let more = pot.hold(ip(1));
        assert!(!more.grow(1).await);
        drop(two);
        assert!(more.grow(100).await && !more.grow(101).await);
        // Four hosts have it all.
        let others: Vec<_> = (2..=4)
            .flat_map(|n| [pot.hold(ip(n)), pot.hold(ip(n))])
            .collect();
        for other in &others {
            assert!(other.grow(100).await);
        }
        let last = pot.hold(ip(5));
        assert_eq!(pot.held(), 800);
        assert!(!last.grow(1).await);
        drop((one, more, others, last));
        assert_eq!(pot.held(), 0);
        assert!(pot.state().holders.is_empty());
        // One may always have what one may take.
        let small = Pot::new(10, 100);
        assert!(small.hold(ip(1)).grow(100).await);
    }

    /// A holder in a task, which goes when it is told to: whether it was.
    fn held(
        pot: &Pot,
        ip: IpAddr,
        bytes: usize,
        every: Option<u64>,
    ) -> tokio::task::JoinHandle<()> {
        let hold = pot.hold(ip);
        tokio::spawn(async move {
            assert!(hold.grow(bytes).await);
            let mut wanted = std::pin::pin!(hold.wanted());
            loop {
                let next = Instant::now() + Duration::from_millis(every.unwrap_or(1 << 40));
                if timeout_at(next, wanted.as_mut()).await.is_ok() {
                    return;
                }
                hold.moved();
            }
        })
    }

    #[tokio::test(start_paused = true)]
    async fn the_slowest_gives_way() {
        let pot = Pot::new(400, 100);
        // One that moves, though slowly, and three that have stopped.
        let slow = held(&pot, ip(1), 100, Some(300));
        pause(1).await;
        let stopped: Vec<_> = (2..=4).map(|n| held(&pot, ip(n), 100, None)).collect();
        pause(900).await;
        // Nobody has been slow for long enough.
        let hold = |n| pot.hold(ip(n));
        assert!(!hold(9).grow(100).await);
        pause(200).await;
        let (a, b, c, d) = (hold(5), hold(6), hold(7), hold(8));
        for one in [&a, &b, &c] {
            assert!(one.grow(100).await);
        }
        // Never more than there is, while they went.
        assert_eq!(pot.held(), 400);
        assert!(stopped.iter().all(|s| s.is_finished()) && !slow.is_finished());
        // Those that go on do last, after two seconds.
        assert!(!d.grow(100).await);
        pause(1000).await;
        for one in [&a, &b, &c] {
            one.moved();
        }
        assert!(d.grow(100).await && slow.is_finished());
        // One that is done gives way to nobody.
        assert!([&a, &b, &c, &d].iter().all(|h| h.settle()));
        pause(60_000).await;
        assert!(!hold(9).grow(1).await);
    }

    /// The shape, at the usual limits: four hosts can take it all, three
    /// cannot. Those that stop let others in after a second, those that are
    /// slow after two, and those that never are keep others out.
    #[tokio::test(start_paused = true)]
    async fn shape_of_the_bytes() {
        let limits = crate::limits::Limits::default();
        for (total, one) in [
            (limits.bodies, limits.body),
            (limits.answers, limits.one_answer()),
        ] {
            let part = total / 4 / 10;
            for (hosts, every, waits) in [
                (3, None, 0),
                (4, None, 1000),
                (4, Some(900), 2000),
                (4, Some(100), 2000),
            ] {
                let pot = Pot::new(total, one);
                for n in 0..hosts * 10 {
                    held(&pot, ip(1 + n % hosts), part, every);
                }
                pause(1).await;
                let gets_in = async || pot.hold(ip(9)).grow(part).await;
                if waits > 0 {
                    pause(waits - 100).await;
                    assert!(!gets_in().await, "{hosts} {every:?}");
                    pause(200).await;
                }
                assert!(gets_in().await, "{hosts} {every:?}");
            }
            // Never slow: each is whole in time, and the next one begins.
            let pot = Pot::new(total, one);
            for n in 0..40 {
                let pot = pot.clone();
                tokio::spawn(async move {
                    loop {
                        let hold = pot.hold(ip(1 + n % 4));
                        if hold.grow(part).await {
                            pause(500 + 10 * u64::from(n)).await;
                        }
                        drop(hold);
                    }
                });
            }
            pause(1).await;
            for _ in 0..20 {
                assert!(!pot.hold(ip(9)).grow(part).await);
                pause(507).await;
            }
        }
    }

    /// An honest site of 50 clients in one IPv6 /64, each with six
    /// connections at once: bodies of 16 KiB each, answers of 12 kB, or one
    /// of either that is as large as 64 KiB for each client.
    #[tokio::test(start_paused = true)]
    async fn an_honest_site_has_its_bytes() {
        let limits = crate::limits::Limits::default();
        let client = |n: u16| IpAddr::from([0x2001, 0xdb8, 0, 1, 0x5054, 0xff, 0xfe00, n]);
        for (total, one, each) in [
            (limits.bodies, limits.body, 16 << 10),
            (limits.answers, limits.one_answer(), 12_000),
        ] {
            for (connections, bytes) in [(6, each), (1, 64 << 10)] {
                let pot = Pot::new(total, one);
                let mut all = Vec::new();
                for n in 0..50 * connections {
                    let hold = pot.hold(client(100 + n % 50));
                    assert!(hold.grow(bytes).await, "{n} of {bytes}");
                    all.push(hold);
                }
            }
        }
    }

    /// A machine with IPv6 addresses without end is sixteen hosts, and may
    /// have it all: only its slowness lets others in.
    #[tokio::test(start_paused = true)]
    async fn shape_of_the_bytes_from_one_subnet() {
        let pot = Pot::new(1600, 100);
        let six = |n: u16| IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, n]);
        for n in 0..16 {
            held(&pot, six(n), 100, None);
        }
        pause(1).await;
        assert!(!pot.hold(ip(9)).grow(1).await);
        pause(1000).await;
        assert!(pot.hold(ip(9)).grow(100).await);
    }

    /// Room taken before it is known how much is needed: the rest is there
    /// for others at once, also for one that waits.
    #[tokio::test(start_paused = true)]
    async fn the_rest_is_given_back() {
        let pot = Pot::new(200, 100);
        let (one, two) = (pot.hold(ip(1)), pot.hold(ip(2)));
        assert!(one.grow(100).await && one.settle());
        assert!(two.grow(100).await && two.settle());
        assert!(!pot.hold(ip(3)).grow(1).await);
        one.shrink(30);
        assert_eq!(pot.held(), 130);
        assert!(pot.hold(ip(3)).grow(70).await);
        // Never more than was held.
        one.shrink(100);
        assert_eq!(pot.held(), 130);
    }

    /// The time a connection was idle is not its body's.
    #[tokio::test(start_paused = true)]
    async fn an_idle_connection_is_not_slow() {
        let pot = Pot::new(200, 100);
        let kept = pot.hold(ip(1));
        pause(10_000).await;
        assert!(kept.grow(100).await && pot.hold(ip(2)).grow(100).await);
        let other = pot.hold(ip(2));
        assert!(other.grow(100).await);
        assert!(!pot.hold(ip(3)).grow(100).await);
        assert!(kept.settle() && other.settle());
    }

    /// A slow body of a host that has little is not taken by one that has
    /// more; one that has stopped is.
    #[tokio::test(start_paused = true)]
    async fn who_has_more_takes_nothing_slow() {
        let pot = Pot::new(800, 100);
        let little = held(&pot, ip(1), 50, Some(500));
        let done: Vec<_> = (2..=5)
            .flat_map(|n| [pot.hold(ip(n)), pot.hold(ip(n))])
            .collect();
        for hold in &done[..7] {
            assert!(hold.grow(100).await && hold.settle());
        }
        assert!(done[7].grow(50).await && done[7].settle());
        pause(3000).await;
        assert!(!done[7].grow(100).await && !little.is_finished());
        assert!(pot.hold(ip(6)).grow(50).await && little.is_finished());
    }

    /// One that was told to go and is whole by then: another goes.
    #[tokio::test(start_paused = true)]
    async fn who_is_whole_in_time_stays() {
        let pot = Pot::new(200, 100);
        let whole = pot.hold(ip(1));
        assert!(whole.grow(100).await);
        pause(1).await;
        let other = held(&pot, ip(2), 100, None);
        pause(1500).await;
        let (new, settled) = (pot.hold(ip(3)), async {
            pause(100).await;
            whole.settle()
        });
        let (got, stays) = tokio::join!(new.grow(100), settled);
        assert!(got && !stays && other.is_finished());
        assert_eq!(pot.held(), 200);
    }

    /// One told to go that does not: the newcomer is refused, not kept.
    #[tokio::test(start_paused = true)]
    async fn who_waits_does_not_wait_for_ever() {
        let pot = Pot::new(100, 100);
        let stuck = pot.hold(ip(1));
        assert!(stuck.grow(100).await);
        pause(1500).await;
        let start = Instant::now();
        assert!(!pot.hold(ip(2)).grow(100).await);
        assert_eq!(start.elapsed(), GONE_WITHIN);
        assert!(!stuck.settle());
    }
}
