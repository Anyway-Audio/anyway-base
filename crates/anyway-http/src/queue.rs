// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Bytes that all connections of a server share, and the one queue for
//! them: a server has one for the bodies of requests, and one for its
//! service's calls, where a place among those that run is waited for
//! together with the room for the answer. The rule is in
//! [`crate::api::Limits`]' documentation.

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
/// How far behind that rate one may be before it gives way to who waits.
const BEHIND: Duration = Duration::from_secs(2);
/// How long who waits leaves those that are not slow, before the host that
/// has the most gives way.
const PATIENCE: Duration = Duration::from_millis(500);
/// How long room is waited for, from when it is what is missing. A place is
/// waited for as long as calls end.
const ROOM_WITHIN: Duration = Duration::from_secs(2);
/// The most addresses whose last turn is remembered.
const MAX_REMEMBERED: usize = 1024;

/// What there is.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Rules {
    /// The bytes.
    pub(crate) total: usize,
    /// How many of them reads may have.
    pub(crate) reads: usize,
    /// How many places.
    pub(crate) places: usize,
    /// How long what moved at once pays for.
    pub(crate) credit: Duration,
}

/// What a holder asks for.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Want {
    /// So many bytes, with those it has.
    pub(crate) bytes: usize,
    /// And a place.
    pub(crate) place: bool,
    /// It changes nothing: it may have only what is for reads.
    pub(crate) read: bool,
}

/// Why a holder did not get what it asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// There was no room for [`ROOM_WITHIN`].
    NoRoom,
    /// As who asked said ([`Hold::get`]).
    Hangs,
}

struct Holder {
    id: u64,
    host: IpAddr,
    bytes: usize,
    place: bool,
    read: bool,
    /// Until when what moved pays for; `None`: nothing moves, it is being
    /// worked on, and gives way to nobody.
    paid: Option<Instant>,
    /// When it began: the latest of a host goes first.
    begun: Instant,
    /// It was told to go: its bytes count until it has.
    leaving: bool,
    leave: Arc<Notify>,
    /// What became of what it waited for, until it has read it.
    answer: Option<Result<(), Refused>>,
}

impl Holder {
    /// How far behind it is, if that is far enough to give way.
    fn slow(&self, now: Instant) -> Option<Duration> {
        let behind = now.saturating_duration_since(self.paid?);
        (behind >= BEHIND).then_some(behind)
    }
}

struct Waiter {
    /// Its holder's.
    id: u64,
    host: IpAddr,
    want: Want,
    /// Since when it is room that it waits for, and not a place.
    short: Option<Instant>,
    /// It has its answer, or the queue's timer is its to keep.
    wake: Arc<Notify>,
}

/// What is held now, added up once for all that wait.
struct Sums {
    /// Of everybody, and of those that read.
    all: usize,
    reads: usize,
    /// What each holder has of that.
    own: HashMap<u64, (usize, bool)>,
}

struct State {
    rules: Rules,
    holders: Vec<Holder>,
    /// Oldest first.
    waiting: Vec<Waiter>,
    next: u64,
    /// The number of the last turn each address had.
    turns: HashMap<IpAddr, u64>,
    given: u64,
    /// When time alone may change something, and the waiter that wakes up
    /// for it: the others sleep until they are told.
    timer: Option<(u64, Instant)>,
    /// Since when each waiter has lacked room, for the tests: apart from
    /// [`Waiter::short`], which they check.
    #[cfg(test)]
    lacked: HashMap<u64, Instant>,
}

impl State {
    fn sum(&self, of: impl Fn(&&Holder) -> bool) -> usize {
        self.holders.iter().filter(of).map(|h| h.bytes).sum()
    }

    fn holder(&mut self, id: u64) -> Option<&mut Holder> {
        self.holders.iter_mut().find(|h| h.id == id)
    }

    fn place_free(&self) -> bool {
        self.holders.iter().filter(|h| h.place).count() < self.rules.places
    }

    /// Whose turn it is: the address that has had none for the longest, of
    /// its requests the oldest; those that have more than a quarter of all
    /// after the others.
    fn in_order(&self) -> Vec<usize> {
        let mut hosts: HashMap<IpAddr, usize> = HashMap::new();
        for h in &self.holders {
            *hosts.entry(h.host).or_default() += h.bytes;
        }
        let much = |w: &Waiter| {
            hosts
                .get(&w.host)
                .is_some_and(|n| *n > self.rules.total / 4)
        };
        let last = |w: &Waiter| self.turns.get(&w.host).copied().unwrap_or(0);
        let turn = |w: &Waiter| (much(w), last(w));
        let mut order: Vec<usize> = (0..self.waiting.len()).collect();
        order.sort_by_cached_key(|&i| (turn(&self.waiting[i]), i));
        order
    }

    /// Gives what there is to those that wait, in their order, and refuses
    /// those that have waited for room for too long. Nobody overtakes: where
    /// one finds no room, those after it wait too, and holders may be told
    /// to go for it. Only a read that finds none keeps no change waiting.
    fn serve(&mut self, now: Instant) {
        loop {
            while self.serve_one(now) {}
            // Who is refused may have been in others' way.
            let late = |w: &Waiter| w.short.is_some_and(|at| now >= at + ROOM_WITHIN);
            let Some(i) = self.waiting.iter().position(late) else {
                break;
            };
            self.answer(i, Err(Refused::NoRoom));
        }
        self.set_timer(now);
        #[cfg(test)]
        self.note_lacks(now);
    }

    /// Serves the first that can be, if one can. Notes since when the others
    /// wait for room: who lacks it itself, whether or not a place is free,
    /// so that places that are always taken do not hide it; and who could
    /// begin but for one before it that lacks it. Who lacks only a place
    /// does not.
    fn serve_one(&mut self, now: Instant) -> bool {
        let place = self.place_free();
        let held = self.sums(|_| true);
        let (mut read_stuck, mut change_stuck) = (false, false);
        for i in self.in_order() {
            let want = self.waiting[i].want;
            let behind = change_stuck || want.read && read_stuck;
            if self.lacks(i, &held) > 0 {
                self.waiting[i].short.get_or_insert(now);
                // Those that go will leave so much: is that enough?
                while !behind
                    && self.lacks(i, &self.sums(|h| !h.leaving)) > 0
                    && self.one_goes(i, now)
                {}
                match want.read {
                    true => read_stuck = true,
                    false => change_stuck = true,
                }
            } else if want.place && !place {
                self.waiting[i].short = None;
            } else if behind {
                self.waiting[i].short.get_or_insert(now);
            } else {
                self.grant(i, now);
                return true;
            }
        }
        false
    }

    /// Sets the timer for when who waits may be served or refused though
    /// nobody gives anything back.
    fn set_timer(&mut self, now: Instant) {
        let short = || self.waiting.iter().filter_map(|w| w.short);
        let refused = short().map(|at| at + ROOM_WITHIN);
        let patient = short().map(|at| at + PATIENCE);
        let going = |h: &&Holder| !h.leaving && h.bytes > 0;
        let slow = self.holders.iter().filter(going).filter_map(|h| h.paid);
        let slow = slow.map(|paid| paid + BEHIND);
        let at = refused.chain(patient).chain(slow).filter(|at| *at > now);
        // Nobody waits for room: nothing to wake up for.
        let at = at.min().filter(|_| short().next().is_some());
        let timer = self.waiting.first().map(|w| w.id).zip(at);
        if timer != self.timer {
            self.timer = timer;
            if timer.is_some()
                && let Some(w) = self.waiting.first()
            {
                w.wake.notify_one();
            }
        }
    }

    /// Ends the wait of one.
    fn answer(&mut self, waiter: usize, answer: Result<(), Refused>) {
        let Waiter { id, wake, .. } = self.waiting.remove(waiter);
        if let Some(me) = self.holder(id) {
            me.answer = Some(answer);
        }
        wake.notify_one();
    }

    fn sums(&self, counts: impl Fn(&&Holder) -> bool) -> Sums {
        let mut sums = Sums {
            all: 0,
            reads: 0,
            own: HashMap::new(),
        };
        for h in self.holders.iter().filter(|h| h.bytes > 0).filter(counts) {
            sums.all += h.bytes;
            sums.reads += if h.read { h.bytes } else { 0 };
            sums.own.insert(h.id, (h.bytes, h.read));
        }
        sums
    }

    /// How much there is too little for a waiter, where so much is held.
    fn lacks(&self, waiter: usize, held: &Sums) -> usize {
        let Waiter { id, want, .. } = &self.waiting[waiter];
        // What it has is in what it wants.
        let (own, reads) = held.own.get(id).copied().unwrap_or((0, false));
        let all = held.all - own + want.bytes;
        let lacks = all.saturating_sub(self.rules.total);
        if !want.read {
            return lacks;
        }
        let reads = held.reads - if reads { own } else { 0 } + want.bytes;
        lacks.max(reads.saturating_sub(self.rules.reads))
    }

    fn grant(&mut self, waiter: usize, now: Instant) {
        let Waiter { id, host, want, .. } = self.waiting[waiter];
        self.given += 1;
        if self.turns.len() >= MAX_REMEMBERED {
            // The older half: they are as good as new.
            let from = self.given.saturating_sub(MAX_REMEMBERED as u64 / 2);
            self.turns.retain(|_, n| *n >= from);
        }
        self.turns.insert(host, self.given);
        if let Some(me) = self.holder(id) {
            if me.bytes == 0 {
                me.begun = now;
            }
            (me.bytes, me.place, me.read) = (want.bytes, want.place, want.read);
            // Until now it had nothing to be slow with, or no room.
            let paid = me.paid.map(|paid| paid.max(now));
            me.paid = paid.filter(|_| !want.place);
        }
        self.answer(waiter, Ok(()));
    }

    /// Tells one to go for a waiter: one that is slow; if there is none and
    /// it has waited a while, the latest of the host that has the most,
    /// where that is more than a quarter of what is full and than the
    /// waiter's would have.
    fn one_goes(&mut self, waiter: usize, now: Instant) -> bool {
        let Waiter {
            id,
            host,
            want,
            short,
            ..
        } = self.waiting[waiter];
        let mut hosts: HashMap<IpAddr, usize> = HashMap::new();
        for h in self.holders.iter().filter(|h| !h.leaving) {
            *hosts.entry(h.host).or_default() += h.bytes;
        }
        let of = |host: IpAddr| hosts.get(&host).copied().unwrap_or(0);
        let patient = short.is_some_and(|at| now >= at + PATIENCE);
        // Where only the reads' part is full, only a read helps.
        let full = self.sum(|h| h.id != id && !h.leaving) + want.bytes > self.rules.total;
        let part = if full {
            self.rules.total
        } else {
            self.rules.reads
        };
        let much = (part / 4).max(of(host) + want.bytes);
        let goes = self
            .holders
            .iter_mut()
            .filter(|h| h.id != id && !h.leaving && h.bytes > 0 && h.paid.is_some())
            .filter(|h| full || h.read)
            .filter_map(|h| {
                let (slow, all) = (h.slow(now), of(h.host));
                let order = (slow.is_some(), all, slow, h.begun, h.id);
                (slow.is_some() || patient && all > much).then_some((order, h))
            })
            .max_by_key(|(order, _)| *order);
        let Some((_, goes)) = goes else {
            return false;
        };
        goes.leaving = true;
        goes.leave.notify_one();
        true
    }
}

/// The bytes and places, who has them, and who waits.
#[derive(Clone)]
pub(crate) struct Queue(Arc<Mutex<State>>);

impl Queue {
    pub(crate) fn new(rules: Rules) -> Queue {
        Queue(Arc::new(Mutex::new(State {
            rules,
            holders: Vec::new(),
            waiting: Vec::new(),
            next: 0,
            turns: HashMap::new(),
            given: 0,
            timer: None,
            #[cfg(test)]
            lacked: HashMap::new(),
        })))
    }

    pub(crate) fn set(&self, rules: Rules) {
        self.state().rules = rules;
    }

    pub(crate) fn places(&self) -> usize {
        self.state().rules.places
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Changes something and gives what is free by then to those that wait.
    fn change(&self, change: impl FnOnce(&mut State, Instant)) {
        let mut state = self.state();
        let now = Instant::now();
        change(&mut state, now);
        state.serve(now);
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
            place: false,
            read: false,
            paid: Some(now),
            begun: now,
            leaving: false,
            leave: leave.clone(),
            answer: None,
        });
        drop(state);
        Hold {
            queue: self.clone(),
            id,
            leave,
        }
    }

    /// The bytes held now, and how many wait.
    #[cfg(test)]
    pub(crate) fn held(&self) -> (usize, usize) {
        let state = self.state();
        (state.sum(|_| true), state.waiting.len())
    }
}

/// What a connection holds of a [`Queue`], given back when it is dropped.
pub(crate) struct Hold {
    queue: Queue,
    id: u64,
    leave: Arc<Notify>,
}

/// One that waits, until it does no longer.
struct Waits<'a>(&'a Hold);

impl Drop for Waits<'_> {
    fn drop(&mut self) {
        let id = self.0.id;
        let mut state = self.0.queue.state();
        let before = state.waiting.len();
        state.waiting.retain(|w| w.id != id);
        if state.waiting.len() < before {
            // It went unserved: others may have waited behind it.
            state.serve(Instant::now());
        }
    }
}

impl Hold {
    /// Gets what it wants, waiting for it in turn. `hangs` says when to ask
    /// it again whether to wait at all, or `None`: not any longer.
    pub(crate) async fn get(
        &self,
        want: Want,
        hangs: impl Fn(Instant) -> Option<Instant>,
    ) -> Result<(), Refused> {
        let wake = Arc::new(Notify::new());
        {
            let mut state = self.queue.state();
            let rules = state.rules;
            let host = state.holder(self.id).map(|h| h.host);
            let (Some(host), true) = (
                host,
                want.bytes <= if want.read { rules.reads } else { rules.total },
            ) else {
                return Err(Refused::NoRoom);
            };
            state.waiting.push(Waiter {
                id: self.id,
                host,
                want,
                short: None,
                wake: wake.clone(),
            });
            state.serve(Instant::now());
        }
        let _waits = Waits(self);
        loop {
            let now = Instant::now();
            let timer = {
                let mut state = self.queue.state();
                let mine = |s: &State| s.timer.filter(|t| t.0 == self.id).map(|t| t.1);
                if mine(&state).is_some_and(|at| at <= now) {
                    state.serve(now);
                }
                if let Some(answer) = state.holder(self.id).and_then(|h| h.answer.take()) {
                    return answer;
                }
                mine(&state)
            };
            let look = hangs(now).ok_or(Refused::Hangs)?;
            let at = timer.map_or(look, |at| at.min(look));
            let _ = timeout_at(at, wake.notified()).await;
        }
    }

    /// [`Hold::get`] of bytes only.
    pub(crate) async fn grow(&self, bytes: usize) -> bool {
        let want = Want {
            bytes,
            place: false,
            read: false,
        };
        // It is told when it has waited for long enough.
        let never = |now| Some(now + 2 * ROOM_WITHIN);
        self.get(want, never).await.is_ok()
    }

    /// So many bytes moved.
    pub(crate) fn moved(&self, bytes: usize) {
        let now = Instant::now();
        let mut state = self.queue.state();
        let most = now + state.rules.credit;
        let pays = Duration::from_micros(bytes as u64 * 1_000_000 / LEAST_RATE);
        if let Some(paid) = state.holder(self.id).and_then(|h| h.paid.as_mut()) {
            *paid = (*paid + pays).min(most);
        }
    }

    /// Until when what has moved pays for: from then on it is behind.
    pub(crate) fn paid(&self) -> Instant {
        let paid = self.queue.state().holder(self.id).and_then(|h| h.paid);
        paid.unwrap_or_else(Instant::now)
    }

    /// What it was held for is made, takes `bytes`, and begins to move: its
    /// place and the rest are given back.
    pub(crate) fn made(&self, bytes: usize) {
        self.queue.change(|state, now| {
            if let Some(me) = state.holder(self.id) {
                (me.bytes, me.place) = (bytes, false);
                (me.paid, me.begun) = (Some(now), now);
            }
        });
    }

    /// Nothing moves any more: it gives way to nobody until it is dropped,
    /// also when it was told to go before.
    pub(crate) fn settle(&self) {
        self.queue.change(|state, _| {
            if let Some(me) = state.holder(self.id) {
                (me.paid, me.leaving) = (None, false);
            }
        });
    }

    /// Resolves when it has to go.
    pub(crate) async fn wanted(&self) {
        // A call kept from before it was settled is not one now.
        while !self
            .queue
            .state()
            .holder(self.id)
            .is_some_and(|h| h.leaving)
        {
            self.leave.notified().await;
        }
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.queue
            .change(|state, _| state.holders.retain(|h| h.id != self.id));
    }
}

#[cfg(test)]
#[path = "queue_tests.rs"]
mod tests;
