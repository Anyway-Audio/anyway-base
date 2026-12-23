// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The seats of an API listener that are taken, and who gives one up when
//! there is none left: the rule is in [`crate::api`]'s documentation.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::net::IpAddr;
use std::prelude::rust_2024::*;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use crate::prefix::{canonical, ipv6_subnet, neighbours, one_host};
use crate::seats::{SeatLimits, Seats};

/// When a connection may be closed for a newcomer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Eviction {
    /// How long it must have waited for a request.
    pub(crate) after: Duration,
    /// The most in one second for one newcomer's address; none at 0.
    pub(crate) per_second: u32,
    /// The seats that only loopback gets; `None`: a few, by the total.
    pub(crate) loopback: Option<usize>,
}

/// An address that holds so many seats (or as many as one may, if that is
/// fewer) holds many: a client has its handful.
const MANY: usize = 8;
/// The evictions of all newcomers together, for each that one address has.
const ALL_TOGETHER: u32 = 16;
/// The seats of loopback's own, when nobody says how many, and never more
/// than one in so many.
const LOOPBACK_SEATS: usize = 4;
const LOOPBACK_SHARE: usize = 8;

/// What a connection does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Doing {
    /// It waits for a request, of which nothing has come.
    Idle(Instant),
    /// A request comes: since when, and when the last of it that counts
    /// came ([`Seat::arriving`]).
    Arriving(Instant, Instant),
    /// It has one, whole.
    Busy,
    /// It is a WebSocket.
    Open,
    /// It has had its last answer, and waits for its client to close.
    Ending,
}

/// How many seats WebSockets may hold.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sockets {
    /// In all; `None`: half of the seats. Loopback's are counted apart, so
    /// that nobody else's keep the machine's own out.
    pub(crate) most: Option<usize>,
    /// Of one address. One IPv6 /64 has half of all.
    pub(crate) per_address: usize,
}

/// Which of the limits on WebSockets is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SocketLimit {
    /// That of one address.
    Address,
    /// That of one IPv6 /64.
    Subnet,
    /// That of all together.
    All,
}

/// One connection's seat.
struct Entry {
    id: u64,
    ip: IpAddr,
    doing: Doing,
    leave: Arc<Notify>,
}

/// So many evictions are left, as of a time.
#[derive(Clone, Copy)]
struct Budget(f64, Instant);

impl Budget {
    /// What there is now, where so many a second come back and no more are
    /// kept.
    fn left(of: Option<Budget>, per_second: f64, now: Instant) -> f64 {
        let Some(Budget(left, then)) = of else {
            return per_second;
        };
        let passed = now.saturating_duration_since(then).as_secs_f64();
        (left + passed * per_second).min(per_second)
    }
}

#[derive(Default)]
struct Table {
    seats: Seats,
    entries: Vec<Entry>,
    next: u64,
    /// The evictions left to all newcomers together, those whose address
    /// holds no seat apart from the others: who comes back for more does
    /// not use up what is for who has none. And those left to each address
    /// (an IPv6 /64 is one) that had one lately.
    all: [Option<Budget>; 2],
    each: HashMap<IpAddr, Budget>,
}

impl Table {
    /// The seats held from loopback.
    fn local(&self) -> usize {
        self.entries.iter().filter(|e| e.ip.is_loopback()).count()
    }

    /// Takes a seat if there is one, of those that are not loopback's own
    /// unless `ip` is.
    fn free(&mut self, ip: IpAddr, limits: &SeatLimits, own: usize) -> bool {
        let others = self.seats.total() - self.local();
        (ip.is_loopback() || others < limits.total - own) && self.seats.take(ip, limits)
    }

    /// A seat for a newcomer from `ip`, and whether another gave it up.
    fn take(
        &mut self,
        ip: IpAddr,
        limits: &SeatLimits,
        rule: &Eviction,
        now: Instant,
    ) -> Option<(u64, Arc<Notify>, bool)> {
        let ip = canonical(ip);
        let few = LOOPBACK_SEATS.min(limits.total / LOOPBACK_SHARE);
        // One at least is everybody's.
        let own = rule.loopback.unwrap_or(few);
        let own = own.min(limits.total.saturating_sub(1));
        let mut evicted = false;
        if !self.free(ip, limits, own) {
            let gone = self.gives_up(ip, limits, rule, own, now)?;
            let entry = self.entries.remove(gone);
            evicted = entry.doing != Doing::Ending;
            self.seats.leave(entry.ip);
            // Kept if the connection is not listening for it just now.
            entry.leave.notify_one();
            if !self.free(ip, limits, own) {
                return None;
            }
        }
        let id = self.next;
        self.next += 1;
        let leave = Arc::new(Notify::new());
        self.entries.push(Entry {
            id,
            ip,
            doing: Doing::Idle(now),
            leave: leave.clone(),
        });
        Some((id, leave, evicted))
    }

    /// Gives back the seat of a connection that ends; nothing when it was
    /// given to another already.
    fn leave(&mut self, id: u64) {
        if let Some(i) = self.entries.iter().position(|e| e.id == id) {
            let entry = self.entries.remove(i);
            self.seats.leave(entry.ip);
        }
    }

    /// Makes a WebSocket of a connection, if there may be one more.
    fn open(&mut self, id: u64, limits: &SeatLimits, sockets: &Sockets) -> Result<(), SocketLimit> {
        let Some(i) = self.entries.iter().position(|e| e.id == id) else {
            // Its seat has just gone to another.
            return Err(SocketLimit::All);
        };
        let ip = self.entries[i].ip;
        let most = sockets.most.unwrap_or(limits.total / 2);
        let open = |of: &dyn Fn(IpAddr) -> bool| {
            let open = self.entries.iter().filter(|e| e.doing == Doing::Open);
            open.filter(|e| of(e.ip)).count()
        };
        if open(&|of| of == ip) >= sockets.per_address {
            return Err(SocketLimit::Address);
        }
        if open(&|of| of.is_loopback() == ip.is_loopback()) >= most {
            return Err(SocketLimit::All);
        }
        // Never fewer than one address may have.
        let subnet = (most / 2).max(sockets.per_address);
        if ipv6_subnet(ip).is_some() && open(&|of| neighbours(of, ip)) >= subnet {
            return Err(SocketLimit::Subnet);
        }
        self.entries[i].doing = Doing::Open;
        Ok(())
    }

    /// The entry that gives its seat up to a newcomer from `ip`, if one
    /// must and may.
    fn gives_up(
        &mut self,
        ip: IpAddr,
        limits: &SeatLimits,
        rule: &Eviction,
        own: usize,
        now: Instant,
    ) -> Option<usize> {
        let mine = self.seats.held(ip);
        let ending = |e: &Entry| e.doing == Doing::Ending;
        if mine >= limits.per_address {
            // Only one of its own helps.
            let own = |e: &Entry| e.ip == ip && ending(e);
            return self.entries.iter().position(own);
        }
        let many = MANY.min(limits.per_address);
        // With the newcomer's /64 full, only one of that /64 helps.
        let subnet = ipv6_subnet(ip);
        let same = |e: &Entry| subnet.is_some() && ipv6_subnet(e.ip) == subnet;
        let in_subnet = self.entries.iter().filter(|e| same(e)).count();
        let subnet_full = subnet.is_some() && in_subnet >= limits.per_ipv6_subnet;
        // With the others' seats full, only one of the others' helps them;
        // and loopback's own few are never theirs.
        let local = self.local();
        let others_full = self.seats.total() - local >= limits.total - own;
        let helps = |e: &Entry| {
            (!subnet_full || same(e))
                && (ip.is_loopback() || !e.ip.is_loopback() || (!others_full && local > own))
        };
        // One that has had its last answer: at once, whoever asks.
        if let Some(i) = self.entries.iter().position(|e| ending(e) && helps(e)) {
            return Some(i);
        }
        if rule.per_second == 0 {
            return None;
        }
        // Hosts are weighed against each other ([`one_host`]); within the
        // newcomer's own /64 its addresses are.
        let mut hosts = HashMap::new();
        for e in &self.entries {
            *hosts.entry(one_host(e.ip)).or_insert(0usize) += 1;
        }
        let of_host = |ip: IpAddr| hosts.get(&one_host(ip)).copied().unwrap_or(0);
        let weigh = |e: &Entry| match neighbours(e.ip, ip) {
            true => (self.seats.held(e.ip), mine),
            false => (of_host(e.ip), of_host(ip)),
        };
        let since = now.checked_sub(rule.after)?;
        let (gone, weight) = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| helps(e))
            .filter_map(|(i, e)| {
                let (weight, mine) = weigh(e);
                // First those that wait; then those whose request has
                // begun and stopped, which would hold a seat for the price
                // of a byte; last those whose request comes, but slowly:
                // who sends a byte now and then could else hold it as long
                // as the reader lets him, and come back.
                let old = |from: Instant| from <= since;
                let (rank, from) = match e.doing {
                    Doing::Idle(from) if old(from) => (2, from),
                    Doing::Arriving(_, last) if old(last) => (1, last),
                    Doing::Arriving(begun, _) if old(begun + rule.after) => (0, begun),
                    _ => return None,
                };
                // Two more than the newcomer's, or the newcomer could be
                // thrown out in its turn, and a host's only connection by
                // any stranger.
                let held = self.seats.held(e.ip);
                let order = (rank, weight, held, Reverse((from, i)));
                (weight >= mine + 2).then_some((order, i, weight))
            })
            .max_by_key(|&(order, ..)| order)
            .map(|(_, i, weight)| (i, weight))?;
        // What one of many costs its host is little: free. Else who has
        // a few could lose them as fast as anybody comes.
        (weight >= many || self.pay(ip, mine == 0, rule, now)).then_some(gone)
    }

    /// Takes one from the budget of the newcomer's address and from that of
    /// all together who hold no seat, or some, as it does, if there is one
    /// in both.
    fn pay(&mut self, ip: IpAddr, none: bool, rule: &Eviction, now: Instant) -> bool {
        let of_all = usize::from(none);
        let one = f64::from(rule.per_second);
        let together = f64::from(rule.per_second.saturating_mul(ALL_TOGETHER));
        // Whose last was a second ago has all of it again: forgotten. So
        // no more are kept than twice what all together may in a second.
        let lately = |b: &Budget| now.saturating_duration_since(b.1) < Duration::from_secs(1);
        self.each.retain(|_, b| lately(b));
        let key = one_host(ip);
        let mine = Budget::left(self.each.get(&key).copied(), one, now);
        let all = Budget::left(self.all[of_all], together, now);
        if mine < 1.0 || all < 1.0 {
            return false;
        }
        self.each.insert(key, Budget(mine - 1.0, now));
        self.all[of_all] = Some(Budget(all - 1.0, now));
        true
    }
}

/// The seats of one listener.
#[derive(Clone, Default)]
pub(crate) struct Places(Arc<Mutex<Table>>);

impl Places {
    fn table(&self) -> MutexGuard<'_, Table> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A seat for a connection from `ip`, and whether another connection
    /// was closed for it.
    pub(crate) fn take(
        &self,
        ip: IpAddr,
        limits: &SeatLimits,
        rule: &Eviction,
    ) -> Option<(Seat, bool)> {
        let taken = self.table().take(ip, limits, rule, Instant::now());
        let (id, leave, evicted) = taken?;
        let places = self.clone();
        Some((Seat { places, id, leave }, evicted))
    }
}

/// A seat taken, given back when it is dropped.
pub(crate) struct Seat {
    places: Places,
    id: u64,
    leave: Arc<Notify>,
}

impl Seat {
    fn set(&self, doing: Doing) {
        let mut table = self.places.table();
        if let Some(e) = table.entries.iter_mut().find(|e| e.id == self.id) {
            e.doing = doing;
        }
    }

    /// The connection waits for a request from now.
    pub(crate) fn idle(&self) {
        self.set(Doing::Idle(Instant::now()));
    }

    /// Some of a request came: its first byte, or, with its head whole,
    /// some of its body. Not more of a head, which an honest client sends
    /// in one go.
    pub(crate) fn arriving(&self) {
        let (mut table, now) = (self.places.table(), Instant::now());
        if let Some(e) = table.entries.iter_mut().find(|e| e.id == self.id) {
            let begun = match e.doing {
                Doing::Arriving(begun, _) => begun,
                _ => now,
            };
            e.doing = Doing::Arriving(begun, now);
        }
    }

    /// It has one, whole: it is not closed for another.
    pub(crate) fn busy(&self) {
        self.set(Doing::Busy);
    }

    /// It has had its last answer: its seat is any newcomer's.
    pub(crate) fn ends(&self) {
        self.set(Doing::Ending);
    }

    /// It becomes a WebSocket, and keeps its seat until it ends; or which
    /// limit keeps it from that.
    pub(crate) fn open(&self, limits: &SeatLimits, sockets: &Sockets) -> Result<(), SocketLimit> {
        self.places.table().open(self.id, limits, sockets)
    }

    /// Resolves when the seat was given to another.
    pub(crate) async fn wanted(&self) {
        self.leave.notified().await;
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        let mut table = self.places.table();
        table.leave(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: SeatLimits = SeatLimits {
        per_address: 4,
        per_ipv6_subnet: 6,
        total: 8,
    };
    const RULE: Eviction = Eviction {
        after: Duration::from_secs(1),
        per_second: 2,
        loopback: Some(0),
    };

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    /// A table to ask at times in milliseconds.
    struct At(Table, Instant, SeatLimits, Eviction);

    impl At {
        fn new() -> At {
            // Late enough that `after` can be taken from it.
            let start = Instant::now() + Duration::from_secs(60);
            At(Table::default(), start, LIMITS, RULE)
        }

        /// The newcomer's id, if it got a seat.
        fn take(&mut self, ip: IpAddr, ms: u64) -> Option<u64> {
            let now = self.1 + Duration::from_millis(ms);
            Some(self.0.take(ip, &self.2, &self.3, now)?.0)
        }

        fn ids(&self) -> Vec<u64> {
            self.0.entries.iter().map(|e| e.id).collect()
        }

        fn leave(&mut self, id: Option<u64>) {
            if let Some(id) = id {
                self.0.leave(id);
            }
        }

        fn busy(&mut self, id: u64) {
            let e = self.0.entries.iter_mut().find(|e| e.id == id);
            e.unwrap().doing = Doing::Busy;
        }
    }

    #[tokio::test]
    async fn the_longest_idle_of_the_address_with_the_most_gives_way() {
        let mut t = At::new();
        // Two addresses hold all eight.
        for ms in 0..8 {
            assert!(t.take(ip(1 + (ms % 2) as u8), ms).is_some());
        }
        // Too soon: they may be about to ask.
        assert_eq!(t.take(ip(3), 900), None);
        // Its own address's share is its own matter.
        assert_eq!(t.take(ip(1), 2000), None);
        // The longest idle that has no request.
        t.busy(0);
        assert_eq!(t.take(ip(3), 2000), Some(8));
        assert_eq!(t.ids(), [0, 2, 3, 4, 5, 6, 7, 8]);
        // .1 still has the most.
        assert_eq!(t.take(ip(3), 2001), Some(9));
        assert_eq!(t.ids(), [0, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(t.0.seats.total(), 8);
    }

    #[tokio::test]
    async fn an_only_connection_is_nobodys_to_take() {
        let mut t = At::new();
        for n in 1..=8 {
            assert!(t.take(ip(n), 0).is_some());
        }
        // However many strangers come, and however long it has waited.
        for n in 9..=200 {
            assert_eq!(t.take(ip(n), 10_000 + u64::from(n) * 1000), None);
        }
        assert_eq!(t.ids(), (0..8).collect::<Vec<_>>());
    }

    /// Of addresses that hold a few, each newcomer's address takes so many
    /// a second, and all together so many times that.
    #[tokio::test]
    async fn only_so_many_give_way_in_a_second() {
        let mut t = At::new();
        t.2 = SeatLimits {
            per_address: 64,
            per_ipv6_subnet: 64,
            total: 100,
        };
        for n in 0..100 {
            t.take(ip(n / 5), 0);
        }
        // Two at once, and one more each half second.
        assert!(t.take(ip(100), 5000).is_some() && t.take(ip(100), 5000).is_some());
        assert_eq!(t.take(ip(100), 5499), None);
        // Another address has its own; an IPv6 /64 has sixteen, by parts.
        assert!(t.take(ip(101), 5499).is_some());
        let six = |n: u16| IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, n]);
        assert!(t.take(six(1), 5499).is_some() && t.take(six(17), 5499).is_some());
        assert_eq!(t.take(six(33), 5499), None);
        assert!(t.take(ip(100), 5500).is_some());
        // All together: 32, of which most came back since.
        let came = (0..100).filter(|n| t.take(ip(102 + n), 5500).is_some());
        let came = came.count();
        assert!((28..=32).contains(&came), "{came}");
        // Who holds one already asks from another purse.
        assert!(t.take(ip(110), 5500).is_some());
        assert_eq!(t.take(ip(250), 5501), None);
        assert!(t.0.each.len() <= 40);
        t.take(ip(251), 7000);
        assert_eq!(t.0.each.len(), 1);
    }

    /// One byte and then silence holds no seat.
    #[tokio::test]
    async fn a_request_begun_is_no_way_to_keep_seats() {
        let begun = |t: &mut At| {
            let from = t.1;
            for e in &mut t.0.entries {
                e.doing = Doing::Arriving(from, from);
            }
        };
        let mut t = full(64);
        begun(&mut t);
        assert_eq!(t.take(ip(200), 900), None);
        for n in 0..100 {
            assert!(t.take(ip(100 + n), 2000).is_some(), "{n}");
        }
        // Of an address with a few too, once nothing more has come of it for
        // a while.
        let mut t = full(7);
        begun(&mut t);
        assert_eq!(t.take(ip(200), 900), None);
        assert!(t.take(ip(200), 4000).is_some());
        // While its body comes it is left alone for two seconds, whoever's
        // it is.
        for each in [7, 64] {
            let mut t = full(each);
            for e in &mut t.0.entries {
                e.doing = Doing::Arriving(t.1, t.1 + Duration::from_millis(1500));
            }
            assert_eq!(t.take(ip(200), 1999), None, "{each}");
            assert!(t.take(ip(200), 2000).is_some(), "{each}");
        }
        // One that waits goes first, though its address has fewer.
        let mut t = full(64);
        begun(&mut t);
        t.0.entries[500].doing = Doing::Idle(t.1);
        assert!(t.take(ip(200), 5000).is_some());
        assert_eq!(t.ids().iter().find(|id| **id == 500), None);
    }

    #[tokio::test]
    async fn a_full_ipv6_subnet_gives_way_among_itself() {
        let six = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut t = At::new();
        // The longest idle of all, in no /64.
        for _ in 0..2 {
            t.take(ip(1), 0);
        }
        for _ in 0..3 {
            t.take(six("2001:db8::1"), 1);
            t.take(six("2001:db8::2"), 2);
        }
        assert_eq!(t.take(six("2001:db8::3"), 5000), Some(8));
        assert_eq!(t.ids(), [0, 1, 3, 4, 5, 6, 7, 8]);
    }

    /// A listener at its defaults, every seat held by a connection that
    /// waits, `each` of an address.
    fn full(each: u32) -> At {
        let mut t = At::new();
        t.2 = SeatLimits::default();
        t.3.per_second = crate::api::EVICTIONS_PER_SECOND;
        t.3.loopback = None;
        for n in 0..512u32 {
            t.take(ip((n / each) as u8), 0);
        }
        t
    }

    /// Eight addresses hold everything, or more of them with fewer each;
    /// strangers come from fresh addresses, twenty a second, and time out after 15 s; an honest
    /// newcomer comes once a second.
    #[tokio::test]
    async fn strangers_do_not_use_up_an_honest_newcomers_turn() {
        for each in [64, 7] {
            assert_eq!(lost_among_strangers(full(each)), 0, "{each}");
        }
    }

    fn lost_among_strangers(mut t: At) -> u32 {
        let (mut lost, mut there) = (0, std::collections::VecDeque::new());
        for n in 0..1200u32 {
            let ms = 2000 + u64::from(n) * 50;
            let stranger = IpAddr::from([198, 18, (n >> 8) as u8, n as u8]);
            there.push_back(t.take(stranger, ms));
            if there.len() > 300 {
                t.leave(there.pop_front().flatten());
            }
            if n % 20 == 19 {
                let came = t.take(ip(150 + (n / 20) as u8), ms);
                lost += u32::from(came.is_none());
                t.leave(came);
            }
        }
        lost
    }

    /// 73 addresses with seven connections each, every one of which sends a
    /// byte and stops, or sends one now and then, and comes back 20 ms after
    /// it was closed; and an honest newcomer ten times a second, each from
    /// an address of its own.
    #[tokio::test]
    async fn who_sends_little_keeps_nobody_out() {
        for now_and_then in [false, true] {
            let mut t = full(7);
            for e in &mut t.0.entries {
                e.doing = Doing::Arriving(t.1, t.1);
            }
            let theirs = t.0.entries.iter().map(|e| (e.ip, Some(e.id)));
            let mut theirs: Vec<(IpAddr, Option<u64>)> = theirs.collect();
            let mut lost = 0;
            for step in 0..500u64 {
                let ms = 2000 + 20 * step;
                for (ip, id) in &mut theirs {
                    let there = |id: &u64| t.0.entries.iter().any(|e| e.id == *id);
                    if !id.as_ref().is_some_and(there) {
                        *id = t.take(*ip, ms);
                    }
                }
                let now = t.1 + Duration::from_millis(ms);
                for e in &mut t.0.entries {
                    e.doing = match e.doing {
                        Doing::Arriving(begun, _) if now_and_then => Doing::Arriving(begun, now),
                        Doing::Idle(_) => Doing::Arriving(now, now),
                        as_it_is => as_it_is,
                    };
                }
                if step % 5 == 0 {
                    let came = t.take(ip(150 + (step / 5) as u8), ms);
                    lost += u32::from(came.is_none());
                    t.leave(came);
                }
            }
            assert_eq!(lost, 0, "{now_and_then}");
        }
    }

    #[tokio::test]
    async fn loopback_has_seats_of_its_own() {
        let local = IpAddr::from([127, 0, 0, 1]);
        // As many addresses as there are seats, one connection each.
        let mut t = At::new();
        t.2 = SeatLimits::default();
        t.3.loopback = None;
        for n in 0..600u32 {
            t.take(IpAddr::from([198, 18, (n >> 8) as u8, n as u8]), 0);
        }
        let held = t.0.seats.total();
        for ms in 0..4 {
            assert!(t.take(local, 10_000 + ms).is_some(), "{ms}");
        }
        assert_eq!((held, t.0.seats.total()), (508, 512));
        // Nor does a stranger get one back from it.
        for n in 0..50 {
            assert_eq!(t.take(ip(n), 20_000), None);
        }
    }

    #[tokio::test]
    async fn a_seat_given_to_another_is_not_given_back_twice() {
        let places = Places::default();
        let limits = SeatLimits { total: 2, ..LIMITS };
        let rule = Eviction {
            after: Duration::ZERO,
            ..RULE
        };
        let take = |n| places.take(ip(n), &limits, &rule);
        let (first, _) = take(1).unwrap();
        let (second, _) = take(1).unwrap();
        let (third, evicted) = take(2).unwrap();
        assert!(evicted);
        first.wanted().await;
        drop(first);
        assert_eq!(places.table().seats.total(), 2);
        drop((second, third));
        assert!(places.table().seats.is_empty());
    }

    /// The shape (`docs/design/http-tls.md`): to keep a new client out takes
    /// as many addresses as there are seats; one fewer, and it gets in.
    #[tokio::test]
    async fn shape_of_a_seat() {
        let far = |n: u32| IpAddr::from([198, 18, (n >> 8) as u8, n as u8]);
        for (addresses, gets_in) in [(508, false), (507, true)] {
            let mut t = At::new();
            t.2 = SeatLimits::default();
            t.3.loopback = None;
            for n in 0..508 {
                assert!(t.take(far(n % addresses), 0).is_some());
            }
            assert_eq!(t.take(ip(1), 5000).is_some(), gets_in, "{addresses}");
        }
        // With all the WebSockets there may be, which are taken from nobody:
        // 16 addresses hold these, and one seat each the rest.
        for (others, gets_in) in [(252, false), (251, true)] {
            let mut t = At::new();
            t.2 = SeatLimits::default();
            t.3.loopback = None;
            for n in 0..256 {
                let id = t.take(far(n / 16), 0).unwrap();
                assert!(t.0.open(id, &t.2, &SOCKETS).is_ok());
            }
            for n in 0..252 {
                assert!(t.take(far(1000 + n % others), 0).is_some());
            }
            assert_eq!(t.take(ip(1), 5000).is_some(), gets_in, "{others}");
        }
    }

    const SOCKETS: Sockets = Sockets {
        most: None,
        per_address: 16,
    };

    /// The shape: 16 addresses keep others' WebSockets out, 15 do not, and
    /// loopback's own are not kept out by any.
    #[tokio::test]
    async fn shape_of_a_websocket() {
        let mut t = At::new();
        t.2 = SeatLimits::default();
        t.3.loopback = None;
        let mut open = |ip: IpAddr| {
            let id = t.take(ip, 0).unwrap();
            (id, t.0.open(id, &t.2, &SOCKETS).is_ok())
        };
        for n in 0..15 {
            assert!((0..16).all(|_| open(ip(n)).1));
            // Its seventeenth is one too many, though others have room.
            assert!(!open(ip(n)).1, "{n}");
        }
        assert!(open(ip(100)).1);
        assert!((0..15).all(|_| open(ip(15)).1));
        // 256: half of the seats.
        let (id, more) = open(ip(101));
        assert!(!more);
        let local = IpAddr::from([127, 0, 0, 1]);
        assert!((0..16).all(|_| open(local).1) && !open(local).1);
        // One ends, and there is room for one.
        let theirs = t.0.entries.iter().find(|e| e.ip == ip(100)).unwrap().id;
        t.0.leave(theirs);
        assert!(t.0.open(id, &t.2, &SOCKETS).is_ok());
        assert!(!t.0.open(theirs, &t.2, &SOCKETS).is_ok());
    }

    /// The shape: one machine that gives itself all the IPv6 addresses it
    /// may have seats for, of two prefixes, keeps nobody of another out, by
    /// seats or by WebSockets; only new clients of the same /64.
    #[tokio::test]
    async fn shape_of_a_machine_with_ipv6() {
        let six = |net: u16, n: u16| IpAddr::from([0x2001, 0xdb8, 0, net, 0, 0, 0, n]);
        let mut t = At::new();
        t.2 = SeatLimits::default();
        t.3.loopback = None;
        for n in 0..256 {
            for net in [1, 2] {
                t.take(six(net, n), 0);
            }
        }
        assert_eq!(t.0.seats.total(), 508);
        let came = t.take(ip(1), 5000);
        assert!(came.is_some() && t.take(six(3, 1), 5000).is_some());
        assert_eq!(t.take(six(1, 999), 5000), None);
        // Twice as many at once as a browser opens: the /64 holds many,
        // though each of its addresses has one.
        assert!((0..12).all(|_| t.take(ip(2), 5000).is_some()));
        assert!(t.0.open(came.unwrap(), &t.2, &SOCKETS).is_ok());
        let open = |t: &mut At, net| {
            let theirs = |e: &&Entry| ipv6_subnet(e.ip) == ipv6_subnet(six(net, 0));
            let ids: Vec<u64> = t.0.entries.iter().filter(theirs).map(|e| e.id).collect();
            let limits = t.2;
            ids.iter()
                .filter(|id| t.0.open(**id, &limits, &SOCKETS).is_ok())
                .count()
        };
        assert_eq!((open(&mut t, 1), open(&mut t, 2)), (128, 127));
    }

    /// An honest site: fifty pages and controllers in one /64, which open
    /// six connections each at once, and two WebSockets.
    #[tokio::test]
    async fn an_honest_site_in_one_ipv6_subnet() {
        let six = |n: u16| IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, n]);
        let mut t = At::new();
        t.2 = SeatLimits::default();
        t.3.loopback = None;
        let mut open = 0;
        for client in 1..=50 {
            let ids: Vec<_> = (0..6).filter_map(|_| t.take(six(client), 0)).collect();
            assert_eq!(ids.len(), 6, "{client}");
            open += ids[..2]
                .iter()
                .filter(|id| t.0.open(**id, &t.2, &SOCKETS).is_ok())
                .count();
        }
        assert_eq!(open, 100);
        // Beside a crowd that fills the rest, which is the one to give way.
        for n in 0..508 {
            t.take(ip((n % 4) as u8), 1);
        }
        assert_eq!(t.0.seats.total(), 508);
        for client in 51..=100 {
            assert!(t.take(six(client), 5000).is_some(), "{client}");
        }
        let site = |e: &&Entry| e.ip.is_ipv6();
        assert_eq!(t.0.entries.iter().filter(site).count(), 350);
    }
}
