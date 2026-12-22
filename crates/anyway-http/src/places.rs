// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The seats of an API listener that are taken, and who gives one up when
//! there is none left: the rule is in [`crate::api`]'s documentation.

use std::cmp::Reverse;
use std::net::IpAddr;
use std::prelude::rust_2024::*;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use crate::prefix::ipv6_subnet;
use crate::seats::{SeatLimits, Seats};

/// When a connection may be closed for a newcomer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Eviction {
    /// How long it must have waited for a request.
    pub(crate) after: Duration,
    /// The most in one second; none at 0.
    pub(crate) per_second: u32,
}

/// One connection's seat.
struct Entry {
    id: u64,
    ip: IpAddr,
    /// Since when it has waited for a request; `None` while it has one.
    idle: Option<Instant>,
    leave: Arc<Notify>,
}

#[derive(Default)]
struct Table {
    seats: Seats,
    entries: Vec<Entry>,
    next: u64,
    /// The evictions there is room for, as of the time beside it.
    budget: Option<(f64, Instant)>,
}

impl Table {
    /// A seat for a newcomer from `ip`, and whether another gave it up.
    fn take(
        &mut self,
        ip: IpAddr,
        limits: &SeatLimits,
        rule: &Eviction,
        now: Instant,
    ) -> Option<(u64, Arc<Notify>, bool)> {
        let mut evicted = false;
        if !self.seats.take(ip, limits) {
            let gone = self.gives_up(ip, limits, rule, now)?;
            let entry = self.entries.remove(gone);
            self.seats.leave(entry.ip);
            // Kept if the connection is not listening for it just now.
            entry.leave.notify_one();
            evicted = true;
            if !self.seats.take(ip, limits) {
                return None;
            }
        }
        let id = self.next;
        self.next += 1;
        let leave = Arc::new(Notify::new());
        self.entries.push(Entry {
            id,
            ip,
            idle: Some(now),
            leave: leave.clone(),
        });
        Some((id, leave, evicted))
    }

    /// The entry that gives its seat up to a newcomer from `ip`, if one
    /// must and the budget has room.
    fn gives_up(
        &mut self,
        ip: IpAddr,
        limits: &SeatLimits,
        rule: &Eviction,
        now: Instant,
    ) -> Option<usize> {
        let mine = self.seats.held(ip);
        if mine >= limits.per_address {
            return None;
        }
        // With the newcomer's /64 full, only one of that /64 helps.
        let subnet = ipv6_subnet(ip);
        let same = |e: &Entry| subnet.is_some() && ipv6_subnet(e.ip) == subnet;
        let in_subnet = self.entries.iter().filter(|e| same(e)).count();
        let subnet_full = subnet.is_some() && in_subnet >= limits.per_ipv6_subnet;
        let since = now.checked_sub(rule.after)?;
        let gone = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| !subnet_full || same(e))
            .filter_map(|(i, e)| Some((i, self.seats.held(e.ip), e.idle?)))
            // Two more than the newcomer's address, or the newcomer could
            // be thrown out in its turn, and an address's only
            // connection by any stranger.
            .filter(|&(_, held, idle)| idle <= since && held >= mine + 2)
            .max_by_key(|&(i, held, idle)| (held, Reverse((idle, i))))
            .map(|(i, _, _)| i)?;
        let most = f64::from(rule.per_second);
        let left = match self.budget {
            None => most,
            Some((left, then)) => {
                let passed = now.saturating_duration_since(then).as_secs_f64();
                (left + passed * most).min(most)
            }
        };
        if left < 1.0 {
            // Not written down: the time since the last one still counts.
            return None;
        }
        self.budget = Some((left - 1.0, now));
        Some(gone)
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
    fn set(&self, idle: Option<Instant>) {
        let mut table = self.places.table();
        if let Some(e) = table.entries.iter_mut().find(|e| e.id == self.id) {
            e.idle = idle;
        }
    }

    /// The connection waits for a request from now.
    pub(crate) fn idle(&self) {
        self.set(Some(Instant::now()));
    }

    /// It has one, whole: it is not closed for another.
    pub(crate) fn busy(&self) {
        self.set(None);
    }

    /// Resolves when the seat was given to another.
    pub(crate) async fn wanted(&self) {
        self.leave.notified().await;
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        let mut table = self.places.table();
        // Gone already when it was given to another.
        if let Some(i) = table.entries.iter().position(|e| e.id == self.id) {
            let entry = table.entries.remove(i);
            table.seats.leave(entry.ip);
        }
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
    };

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    /// A table to ask at times in milliseconds.
    struct At(Table, Instant);

    impl At {
        fn new() -> At {
            // Late enough that `after` can be taken from it.
            At(Table::default(), Instant::now() + Duration::from_secs(60))
        }

        /// The newcomer's id, if it got a seat.
        fn take(&mut self, ip: IpAddr, ms: u64) -> Option<u64> {
            let now = self.1 + Duration::from_millis(ms);
            Some(self.0.take(ip, &LIMITS, &RULE, now)?.0)
        }

        fn ids(&self) -> Vec<u64> {
            self.0.entries.iter().map(|e| e.id).collect()
        }

        fn busy(&mut self, id: u64) {
            let e = self.0.entries.iter_mut().find(|e| e.id == id);
            e.unwrap().idle = None;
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

    #[tokio::test]
    async fn only_so_many_give_way_in_a_second() {
        let mut t = At::new();
        for n in 0..8 {
            t.take(ip(1 + n % 2), 0);
        }
        assert!(t.take(ip(3), 5000).is_some() && t.take(ip(4), 5000).is_some());
        for ms in 5000..5500 {
            assert_eq!(t.take(ip(5), ms), None);
        }
        assert!(t.take(ip(5), 5500).is_some());
        assert_eq!(t.take(ip(6), 5501), None);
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
}
