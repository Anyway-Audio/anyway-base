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

/// The least rate at which a body must come, or an answer be taken, in bytes
/// a second: the page listener's.
const LEAST_RATE: u64 = 16 * 1024;
/// How far behind that rate one may be before it gives way to another.
const BEHIND: Duration = Duration::from_secs(2);
/// How long the client of a change may take nothing of its answer, once the
/// beginning is sent, before that gives way.
const STOPPED: Duration = Duration::from_secs(1);
/// How long who has no more than a share waits for others to end, before
/// those give way that have more than theirs.
const PATIENCE: Duration = Duration::from_millis(500);
/// How often who waits looks again: what was quick may be slow by now.
const LOOK: Duration = Duration::from_millis(50);

/// When a holder gives way.
#[derive(Clone, Copy, Debug)]
enum Way {
    /// Not at all: nothing moves, it is being worked on.
    Never,
    /// When it is behind the least rate: `paid` is until when it is not.
    Paced { paid: Instant },
    /// As that, and when nothing has moved for [`STOPPED`].
    Told { paid: Instant, last: Instant },
}

struct Holder {
    id: u64,
    host: IpAddr,
    bytes: usize,
    way: Way,
    /// When it began: of those that have more than their share the latest
    /// goes first.
    begun: Instant,
    /// It was told to go: its bytes count until it has.
    leaving: bool,
    leave: Arc<Notify>,
}

impl Holder {
    /// How far behind it is, if that is far enough to give way.
    fn slow(&self, now: Instant) -> Option<Duration> {
        let since = |at: Instant| now.saturating_duration_since(at);
        match self.way {
            Way::Never => None,
            Way::Paced { paid } => Some(since(paid)).filter(|b| *b >= BEHIND),
            Way::Told { paid, last } => {
                let long = since(last) >= STOPPED || since(paid) >= BEHIND;
                long.then(|| since(last).max(since(paid)))
            }
        }
    }
}

/// One that waits for room.
struct Waiter {
    id: u64,
    host: IpAddr,
    more: usize,
}

struct State {
    total: usize,
    /// What one host may have of it when others want some.
    share: usize,
    /// How long what came at once may pay for.
    credit: Duration,
    holders: Vec<Holder>,
    waiting: Vec<Waiter>,
    next: u64,
}

impl State {
    fn of(&self, host: IpAddr) -> usize {
        let of = self.holders.iter().filter(|h| h.host == host);
        of.map(|h| h.bytes).sum()
    }

    fn holder(&mut self, id: u64) -> Option<&mut Holder> {
        self.holders.iter_mut().find(|h| h.id == id)
    }

    /// Whether `id` has `to` bytes now. If not, one that has to may have
    /// been told to go: to be asked again.
    fn grow(&mut self, id: u64, to: usize, since: Instant, now: Instant) -> bool {
        let Some(me) = self.holder(id) else {
            return false;
        };
        let (host, more) = (me.host, to.saturating_sub(me.bytes));
        let over = self.of(host) + more > self.share;
        // Who has more than a share leaves what there is to who has not.
        let others = |w: &Waiter| w.host != host && self.of(w.host) + w.more <= self.share;
        if over && self.waiting.iter().any(others) {
            return false;
        }
        let held: usize = self.holders.iter().map(|h| h.bytes).sum();
        if held + more <= self.total {
            let Some(me) = self.holder(id) else {
                return false;
            };
            if me.bytes == 0 {
                me.begun = now;
            }
            me.bytes += more;
            if let Way::Paced { paid } = &mut me.way {
                // Until now it had nothing to be slow with, or no room.
                *paid = now.max(*paid);
            }
            return true;
        }
        let going = self.holders.iter().filter(|h| h.leaving);
        let going: usize = going.map(|h| h.bytes).sum();
        if held - going + more > self.total {
            let patient = !over && now.saturating_duration_since(since) >= PATIENCE;
            self.one_gives_way(id, patient, now);
        }
        false
    }

    /// Tells one to go: one that is slow, of the host that has the most; if
    /// there is none and `also_quick`, the latest of the host that has the
    /// most, where that is more than its share.
    fn one_gives_way(&mut self, not: u64, also_quick: bool, now: Instant) {
        let mut hosts: HashMap<IpAddr, usize> = HashMap::new();
        for h in self.holders.iter().filter(|h| !h.leaving) {
            *hosts.entry(h.host).or_default() += h.bytes;
        }
        let of = |h: &Holder| hosts.get(&h.host).copied().unwrap_or(0);
        let share = self.share;
        let may = |h: &&mut Holder| h.id != not && !h.leaving && h.bytes > 0;
        let goes = self
            .holders
            .iter_mut()
            .filter(may)
            .filter_map(|h| {
                let slow = h.slow(now);
                let quick = also_quick && of(h) > share && !matches!(h.way, Way::Never);
                (slow.is_some() || quick).then(|| ((slow.is_some(), of(h), slow, h.begun, h.id), h))
            })
            .max_by_key(|(order, _)| *order);
        if let Some((_, goes)) = goes {
            goes.leaving = true;
            // Kept if it is not listening for it just now.
            goes.leave.notify_one();
        }
    }
}

/// The bytes, and who has them.
#[derive(Clone)]
pub(crate) struct Pot {
    state: Arc<Mutex<State>>,
    /// Told when there may be room.
    freed: Arc<Notify>,
}

impl Pot {
    /// `total` bytes, of which a host may have `share` when others want
    /// some. What is moved at once pays for at most `credit` of not moving.
    pub(crate) fn new(total: usize, share: usize, credit: Duration) -> Pot {
        Pot {
            state: Arc::new(Mutex::new(State {
                total,
                share,
                credit,
                holders: Vec::new(),
                waiting: Vec::new(),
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
            way: Way::Paced { paid: now },
            begun: now,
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

/// One that waits, until it does no longer.
struct Waits<'a>(&'a Hold);

impl Drop for Waits<'_> {
    fn drop(&mut self) {
        self.0.pot.state().waiting.retain(|w| w.id != self.0.id);
        // Who left the room to it need not any more.
        self.0.pot.freed.notify_waiters();
    }
}

impl Hold {
    /// Holds `to` bytes from now, waiting for them for as long as `within`.
    /// False: there were not so many.
    pub(crate) async fn grow(&self, to: usize, within: Duration) -> bool {
        let since = Instant::now();
        let mut waits = None;
        loop {
            let mut freed = std::pin::pin!(self.pot.freed.notified());
            // From now, so that none is missed between the look and the
            // wait.
            freed.as_mut().enable();
            let now = Instant::now();
            {
                let mut state = self.pot.state();
                if state.grow(self.id, to, since, now) {
                    break;
                }
                if to > state.total || now >= since + within {
                    return false;
                }
                if waits.is_none()
                    && let Some(me) = state.holder(self.id)
                {
                    let (id, host) = (me.id, me.host);
                    let more = to.saturating_sub(me.bytes);
                    state.waiting.push(Waiter { id, host, more });
                    waits = Some(Waits(self));
                }
            }
            let _ = timeout_at((now + LOOK).min(since + within), freed).await;
        }
        true
    }

    /// So many bytes moved.
    pub(crate) fn moved(&self, bytes: usize) {
        let now = Instant::now();
        let mut state = self.pot.state();
        let most = now + state.credit;
        let pays = Duration::from_micros(bytes as u64 * 1_000_000 / LEAST_RATE);
        let Some(h) = state.holder(self.id) else {
            return;
        };
        match &mut h.way {
            Way::Never => {}
            Way::Paced { paid } => *paid = (*paid + pays).min(most),
            Way::Told { paid, last } => {
                *paid = (*paid + pays).min(most);
                *last = now;
            }
        }
    }

    /// Until when what has moved pays for: from then on it is behind.
    pub(crate) fn paid(&self) -> Instant {
        let now = Instant::now();
        match self.pot.state().holder(self.id).map(|h| h.way) {
            Some(Way::Paced { paid } | Way::Told { paid, .. }) => paid,
            _ => now,
        }
    }

    /// Holds only `to` bytes from now, and gives the rest back.
    pub(crate) fn shrink(&self, to: usize) {
        let mut state = self.pot.state();
        if let Some(me) = state.holder(self.id) {
            me.bytes = me.bytes.min(to);
        }
        drop(state);
        self.pot.freed.notify_waiters();
    }

    fn set(&self, way: Way) {
        let mut state = self.pot.state();
        let Some(me) = state.holder(self.id) else {
            return;
        };
        me.way = way;
        let told = matches!(way, Way::Never) && std::mem::take(&mut me.leaving);
        drop(state);
        if told {
            // Who waits for that looks for another.
            self.pot.freed.notify_waiters();
        }
    }

    /// Nothing moves any more: it gives way to nobody until it is dropped,
    /// also when it was told to go before.
    pub(crate) fn settle(&self) {
        self.set(Way::Never);
    }

    /// The beginning of the answer to a change is sent: from now it gives
    /// way when its client takes nothing more.
    pub(crate) fn told(&self) {
        let now = Instant::now();
        self.set(Way::Told {
            paid: now,
            last: now,
        });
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
    use crate::limits::Limits;

    const SECOND: Duration = Duration::from_secs(1);
    const CREDIT: Duration = Duration::from_secs(4);

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    async fn pause(ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    fn pot(total: usize) -> Pot {
        Pot::new(total, total / 4, CREDIT)
    }

    /// A holder in a task, which goes when it is told to. Every 100 ms so
    /// many bytes of its move.
    fn held(pot: &Pot, ip: IpAddr, bytes: usize, moves: usize) -> tokio::task::JoinHandle<()> {
        let hold = pot.hold(ip);
        tokio::spawn(async move {
            assert!(hold.grow(bytes, Duration::ZERO).await);
            let mut wanted = std::pin::pin!(hold.wanted());
            loop {
                let next = Instant::now() + Duration::from_millis(100);
                if timeout_at(next, wanted.as_mut()).await.is_ok() {
                    return;
                }
                if moves > 0 {
                    hold.moved(moves);
                }
            }
        })
    }

    /// Bytes in 100 ms, a little over and a little under the least rate.
    const ENOUGH: usize = 1_700;
    const TOO_FEW: usize = 1_200;

    /// Alone, a host may have all of it.
    #[tokio::test(start_paused = true)]
    async fn a_share_counts_only_when_others_want_some() {
        let pot = pot(800);
        let all: Vec<_> = (0..8).map(|_| pot.hold(ip(1))).collect();
        for one in &all {
            assert!(one.grow(100, SECOND).await);
        }
        assert_eq!(pot.held(), 800);
        // Its own next one waits its time.
        let from = Instant::now();
        let more = pot.hold(ip(1));
        assert!(!more.grow(100, SECOND).await);
        assert_eq!(from.elapsed(), SECOND);
        // One gives its bytes back: it has them then.
        let (got, ()) = tokio::join!(more.grow(100, SECOND), async {
            pause(300).await;
            all[0].shrink(0);
        });
        assert!(got && pot.held() == 800);
        // More than there is at all: at once.
        let from = Instant::now();
        assert!(!pot.hold(ip(2)).grow(801, SECOND).await);
        assert_eq!(from.elapsed(), Duration::ZERO);
        drop((all, more));
        assert_eq!(pot.held(), 0);
        let state = pot.state();
        assert!(state.holders.is_empty() && state.waiting.is_empty());
    }

    /// What frees goes to who has less than a share; and one that has more
    /// gives way, though quick, once the other has waited a while.
    #[tokio::test(start_paused = true)]
    async fn who_has_more_than_a_share_goes_first() {
        let pot = pot(800);
        let much: Vec<_> = (0..6).map(|_| held(&pot, ip(1), 100, ENOUGH)).collect();
        let fair: Vec<_> = (0..2).map(|_| held(&pot, ip(2), 100, ENOUGH)).collect();
        pause(1).await;
        let from = Instant::now();
        let new = pot.hold(ip(3));
        assert!(new.grow(100, SECOND).await);
        assert!(from.elapsed() >= PATIENCE && from.elapsed() < SECOND);
        // The latest of the one that has the most, and no other.
        let gone: Vec<_> = much.iter().map(|m| m.is_finished()).collect();
        assert_eq!(gone, [false, false, false, false, false, true]);
        assert!(!fair.iter().any(|f| f.is_finished()));

        // Room for one, and two wait: the host with much came first.
        let (one, other) = (pot.hold(ip(1)), pot.hold(ip(4)));
        let first = async {
            let got = one.grow(100, SECOND).await;
            (got, Instant::now())
        };
        let second = async {
            pause(50).await;
            let got = other.grow(100, SECOND).await;
            (got, Instant::now())
        };
        let frees = async {
            pause(200).await;
            new.shrink(0);
        };
        let ((_, a), (got, b), ()) = tokio::join!(first, second, frees);
        assert!(got && b < a);
    }

    /// Four hosts that have no more than their share, and are not slow, keep
    /// what they have.
    #[tokio::test(start_paused = true)]
    async fn who_is_quick_and_fair_stays() {
        let pot = pot(800);
        let all: Vec<_> = (0..8)
            .map(|n| held(&pot, ip(1 + n % 4), 100, ENOUGH))
            .collect();
        pause(30_000).await;
        assert!(!pot.hold(ip(9)).grow(100, SECOND).await);
        assert!(!all.iter().any(|a| a.is_finished()));
    }

    /// Slow is what is behind the least rate, not what takes long.
    #[tokio::test(start_paused = true)]
    async fn the_slow_give_way() {
        let pot = pot(400);
        let slow = held(&pot, ip(1), 100, TOO_FEW);
        let rest: Vec<_> = (2..=4).map(|n| held(&pot, ip(n), 100, ENOUGH)).collect();
        pause(3000).await;
        assert!(!pot.hold(ip(9)).grow(100, SECOND).await);
        assert!(!slow.is_finished());
        // A quarter short of the rate for 8 s is 2 s behind.
        pause(5000).await;
        assert!(pot.hold(ip(9)).grow(100, SECOND).await);
        assert!(slow.is_finished() && !rest.iter().any(|r| r.is_finished()));
    }

    /// What came at once pays for a while of nothing, and not for long.
    #[tokio::test(start_paused = true)]
    async fn what_was_quick_may_rest() {
        let pot = pot(100);
        let hold = pot.hold(ip(1));
        // Idle before: that is not the answer's.
        pause(10_000).await;
        assert!(hold.grow(100, SECOND).await);
        hold.moved(10_000_000);
        assert_eq!(hold.paid(), Instant::now() + CREDIT);
        let goes = tokio::spawn(async move { hold.wanted().await });
        pause(4500).await;
        assert!(!pot.hold(ip(2)).grow(100, SECOND).await);
        pause(1000).await;
        assert!(pot.hold(ip(2)).grow(100, SECOND).await && goes.is_finished());
    }

    /// What is worked on gives way to nobody, and the answer to a change
    /// once its beginning is sent and its client takes nothing for a second.
    #[tokio::test(start_paused = true)]
    async fn a_change_gives_way_when_it_was_told() {
        let pot = pot(100);
        let hold = pot.hold(ip(1));
        assert!(hold.grow(100, SECOND).await);
        hold.settle();
        pause(60_000).await;
        assert!(!pot.hold(ip(2)).grow(100, SECOND).await);
        hold.told();
        pause(900).await;
        assert!(!pot.hold(ip(2)).grow(100, Duration::ZERO).await);
        hold.moved(1);
        pause(900).await;
        assert!(!pot.hold(ip(2)).grow(100, Duration::ZERO).await);
        let goes = tokio::spawn(async move { hold.wanted().await });
        assert!(pot.hold(ip(2)).grow(100, SECOND).await && goes.is_finished());
    }

    /// One that was told to go and is whole by then: another goes.
    #[tokio::test(start_paused = true)]
    async fn who_is_whole_in_time_stays() {
        let pot = pot(200);
        let whole = pot.hold(ip(1));
        assert!(whole.grow(100, SECOND).await);
        pause(1).await;
        let other = held(&pot, ip(2), 100, 0);
        pause(2500).await;
        let new = pot.hold(ip(3));
        let (got, ()) = tokio::join!(new.grow(100, SECOND), async {
            pause(100).await;
            whole.settle();
        });
        assert!(got && other.is_finished());
        assert_eq!(pot.held(), 200);
    }

    /// The shape, at the usual limits: four hosts that take their share and
    /// keep to the least rate keep others out; three cannot, nor four that
    /// do not, nor one alone.
    #[tokio::test(start_paused = true)]
    async fn shape_of_the_bytes() {
        let limits = Limits::default();
        for pot in [Limits::bodies_pot, Limits::reads_pot] {
            for (hosts, moves, gets_in) in [
                (1, ENOUGH, true),
                (3, ENOUGH, true),
                (4, ENOUGH, false),
                (4, TOO_FEW, true),
                (4, 0, true),
            ] {
                let pot = pot(&limits);
                let part = pot.state().share / 10;
                let all: Vec<_> = (0..40)
                    .map(|n| held(&pot, ip(1 + n % hosts), part, moves))
                    .collect();
                pause(9000).await;
                assert!(!all.iter().any(|a| a.is_finished()));
                let got = pot.hold(ip(9)).grow(part, SECOND).await;
                assert_eq!(got, gets_in, "{hosts} {moves}");
            }
        }
    }

    /// A machine with IPv6 addresses without end is sixteen hosts, and may
    /// have it all: only its slowness lets others in.
    #[tokio::test(start_paused = true)]
    async fn shape_of_the_bytes_from_one_subnet() {
        let six = |n: u16| IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, n]);
        for (moves, gets_in) in [(ENOUGH, false), (0, true)] {
            let pot = pot(1600);
            for n in 0..16 {
                held(&pot, six(n), 100, moves);
            }
            pause(3000).await;
            assert_eq!(pot.hold(ip(9)).grow(100, SECOND).await, gets_in);
        }
    }

    /// An honest site of 50 clients in one IPv6 /64, each with six
    /// connections at once: bodies of 16 KiB each, answers of 12 kB, or one
    /// of either that is as large as 64 KiB for each client.
    #[tokio::test(start_paused = true)]
    async fn an_honest_site_has_its_bytes() {
        let limits = Limits::default();
        let client = |n: u16| IpAddr::from([0x2001, 0xdb8, 0, 1, 0x5054, 0xff, 0xfe00, n]);
        for (new, each) in [
            (limits.bodies_pot(), 16 << 10),
            (limits.reads_pot(), 12_000),
        ] {
            for (connections, bytes) in [(6, each), (1, 64 << 10)] {
                let mut all = Vec::new();
                for n in 0..50 * connections {
                    let hold = new.hold(client(100 + n % 50));
                    assert!(hold.grow(bytes, Duration::ZERO).await, "{n} of {bytes}");
                    all.push(hold);
                }
            }
        }
    }

    /// One told to go that does not: the newcomer is refused, not kept.
    #[tokio::test(start_paused = true)]
    async fn who_waits_does_not_wait_for_ever() {
        let pot = pot(100);
        let stuck = pot.hold(ip(1));
        assert!(stuck.grow(100, SECOND).await);
        pause(2500).await;
        let start = Instant::now();
        assert!(!pot.hold(ip(2)).grow(100, SECOND).await);
        assert_eq!(start.elapsed(), SECOND);
    }
}
