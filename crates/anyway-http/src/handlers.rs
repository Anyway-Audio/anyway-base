// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The answers of an API's service being worked out, on blocking threads:
//! how many at once, whose turn it is, and which have been at it too long. The rule is in
//! [`crate::api`]'s documentation.

use std::collections::HashMap;
use std::net::IpAddr;
use std::prelude::rust_2024::*;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::{Instant, timeout_at};

use crate::prefix::one_host;

/// The most addresses whose last turn is remembered.
const MAX_REMEMBERED: usize = 1024;

/// A call to the service that has run for long.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SlowHandler {
    /// The method of its request.
    pub method: String,
    /// The path of its request, without the query: its first 256 bytes, if
    /// it is longer.
    pub path: String,
    /// For how long it has run.
    pub running: Duration,
}

/// The path of a target as it is told to a program: without the query, and
/// not longer than [`TOLD_PATH_BYTES`], as one is kept for every request
/// that waits.
pub(crate) fn told_path(target: &str) -> String {
    let path = target.split('?').next().unwrap_or("");
    let end = (0..=TOLD_PATH_BYTES.min(path.len())).rev();
    let end = end.into_iter().find(|&i| path.is_char_boundary(i));
    path[..end.unwrap_or(0)].to_string()
}

/// The longest path that is told.
const TOLD_PATH_BYTES: usize = 256;

type Report = dyn Fn(&[SlowHandler]) + Send + Sync;

struct Call {
    id: u64,
    method: String,
    path: String,
    since: Instant,
}

/// A request that waits for its turn.
struct Waiter {
    id: u64,
    ip: IpAddr,
    method: String,
    path: String,
    tell: oneshot::Sender<Turn>,
}

struct Calls {
    most: usize,
    now: Vec<Call>,
    /// Oldest first.
    waiting: Vec<Waiter>,
    next: u64,
    /// The number of the last turn each address had.
    turns: HashMap<IpAddr, u64>,
    given: u64,
    /// From when on a call is slow.
    after: Duration,
    /// The slow ones that have ended.
    ended: u64,
    /// It was said that every place is taken by a slow one, and none has
    /// ended since.
    told: bool,
}

impl Calls {
    /// Whose turn it is of those that wait: the address that has not had
    /// one for the longest, of its requests the oldest.
    fn whose(&self) -> Option<usize> {
        let last = |w: &Waiter| self.turns.get(&w.ip).copied().unwrap_or(0);
        let waiting = self.waiting.iter().enumerate();
        let first = waiting.min_by_key(|(_, w)| (last(w), w.id));
        first.map(|(i, _)| i)
    }
}

/// The calls of one server.
#[derive(Clone)]
pub(crate) struct Handlers {
    calls: Arc<Mutex<Calls>>,
    report: Option<Arc<Report>>,
}

fn lock(calls: &Mutex<Calls>) -> MutexGuard<'_, Calls> {
    calls.lock().unwrap_or_else(|e| e.into_inner())
}

/// Notes a call of `ip` as begun.
fn begin(
    all: &Arc<Mutex<Calls>>,
    calls: &mut Calls,
    ip: IpAddr,
    method: String,
    path: String,
) -> Turn {
    let id = calls.next;
    calls.next += 1;
    calls.given += 1;
    if calls.turns.len() >= MAX_REMEMBERED {
        // The older half: they are as good as new.
        let from = calls.given.saturating_sub(MAX_REMEMBERED as u64 / 2);
        calls.turns.retain(|_, n| *n >= from);
    }
    calls.turns.insert(ip, calls.given);
    calls.now.push(Call {
        id,
        method,
        path,
        since: Instant::now(),
    });
    Turn {
        calls: all.clone(),
        id,
    }
}

impl Handlers {
    pub(crate) fn new(most: usize, after: Duration) -> Handlers {
        Handlers {
            calls: Arc::new(Mutex::new(Calls {
                most,
                now: Vec::new(),
                waiting: Vec::new(),
                next: 0,
                turns: HashMap::new(),
                given: 0,
                after,
                ended: 0,
                told: false,
            })),
            report: None,
        }
    }

    pub(crate) fn set_most(&mut self, most: usize) {
        self.calls().most = most.max(1);
    }

    pub(crate) fn set_slow(&mut self, after: Duration, report: Arc<Report>) {
        self.calls().after = after;
        self.report = Some(report);
    }

    fn calls(&self) -> MutexGuard<'_, Calls> {
        lock(&self.calls)
    }

    /// How many slow ones run now, and how many there have been in all.
    pub(crate) fn slow(&self) -> (u64, u64) {
        let calls = self.calls();
        let slow = |c: &&Call| c.since.elapsed() >= calls.after;
        let now = calls.now.iter().filter(slow).count() as u64;
        (now, now + calls.ended)
    }

    /// A turn for a call that `ip` asks for, waiting for one, addresses in
    /// turn (an IPv6 /64 is one); `None` as soon as every turn is held by a
    /// slow call, since then nobody knows when one ends.
    pub(crate) async fn turn(&self, ip: IpAddr, method: &str, path: &str) -> Option<Turn> {
        let ip = one_host(ip);
        let (method, path) = (method.to_string(), path.to_string());
        let (id, mut told) = {
            let mut calls = self.calls();
            if calls.now.len() < calls.most && calls.waiting.is_empty() {
                return Some(begin(&self.calls, &mut calls, ip, method, path));
            }
            let id = calls.next;
            calls.next += 1;
            let (tell, told) = oneshot::channel();
            calls.waiting.push(Waiter {
                id,
                ip,
                method,
                path,
                tell,
            });
            (id, told)
        };
        let _waits = Waits { of: self, id };
        loop {
            let look = self.all_slow_at()?;
            if let Ok(turn) = timeout_at(look, &mut told).await {
                return turn.ok();
            }
        }
    }

    /// When every turn would be held by a slow call if none ended; `None`
    /// when that is so now, which is reported, once.
    fn all_slow_at(&self) -> Option<Instant> {
        let mut calls = self.calls();
        let now = Instant::now();
        let last = calls.now.iter().map(|c| c.since).max();
        let last = last.filter(|_| calls.now.len() >= calls.most);
        let Some(last) = last else {
            // One has just ended, or is about to begin.
            return Some(now + Duration::from_millis(10));
        };
        // Past what the clock can count: never.
        let at = last.checked_add(calls.after);
        let at = at.unwrap_or(now + Duration::from_secs(3600));
        if at > now {
            return Some(at);
        }
        if !std::mem::replace(&mut calls.told, true)
            && let Some(report) = &self.report
        {
            let slow = |c: &Call| SlowHandler {
                method: c.method.clone(),
                path: c.path.clone(),
                running: now.saturating_duration_since(c.since),
            };
            let slow: Vec<_> = calls.now.iter().map(slow).collect();
            // Not under the lock: it is the program's.
            drop(calls);
            report(&slow);
        }
        None
    }
}

/// A request waiting: out of the queue when it no longer does.
struct Waits<'a> {
    of: &'a Handlers,
    id: u64,
}

impl Drop for Waits<'_> {
    fn drop(&mut self) {
        self.of.calls().waiting.retain(|w| w.id != self.id);
    }
}

/// A call's turn, held by the thread it runs on until it ends, however it
/// ends, and also when nobody waits for it any more. Then it is the next
/// one's.
pub(crate) struct Turn {
    calls: Arc<Mutex<Calls>>,
    id: u64,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut calls = lock(&self.calls);
        if let Some(i) = calls.now.iter().position(|c| c.id == self.id) {
            let call = calls.now.remove(i);
            calls.ended += u64::from(call.since.elapsed() >= calls.after);
            calls.told = false;
        }
        if calls.now.len() < calls.most
            && let Some(i) = calls.whose()
        {
            let w = calls.waiting.remove(i);
            let turn = begin(&self.calls, &mut calls, w.ip, w.method, w.path);
            // Not under the lock: one that has just gone gives the turn
            // back here, which passes it on in its turn.
            drop(calls);
            let _ = w.tell.send(turn);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    #[tokio::test(start_paused = true)]
    async fn who_waits_is_told_once_every_turn_is_a_slow_ones() {
        let said = Arc::new(Mutex::new(Vec::new()));
        let mut h = Handlers::new(2, Duration::MAX);
        let log = said.clone();
        let report = move |slow: &[SlowHandler]| log.lock().unwrap().push(slow.to_vec());
        h.set_slow(Duration::from_secs(5), Arc::new(report));
        let start = Instant::now();
        let a = h.turn(ip(1), "PATCH", "/a").await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        let b = h.turn(ip(1), "GET", "/b").await.unwrap();
        // Waits, and gives up when the later of the two is slow.
        assert!(h.turn(ip(1), "GET", "/c").await.is_none());
        assert_eq!(start.elapsed(), Duration::from_secs(8));
        // The next at once, and nothing is said again.
        assert!(h.turn(ip(1), "GET", "/d").await.is_none());
        assert_eq!(start.elapsed(), Duration::from_secs(8));
        assert_eq!(h.slow(), (2, 2));
        let first = |method: &str, path: &str, s| SlowHandler {
            method: method.into(),
            path: path.into(),
            running: Duration::from_secs(s),
        };
        let wanted = vec![first("PATCH", "/a", 8), first("GET", "/b", 5)];
        assert_eq!(*said.lock().unwrap(), [wanted]);
        // One ends: there is a turn again, and a next time is said.
        drop(a);
        assert_eq!(h.slow(), (1, 2));
        let e = h.turn(ip(1), "GET", "/e").await.unwrap();
        assert!(h.turn(ip(1), "GET", "/f").await.is_none());
        assert_eq!(said.lock().unwrap().len(), 2);
        drop((b, e));
        assert_eq!(h.slow(), (0, 3));
    }

    #[tokio::test(start_paused = true)]
    async fn quick_calls_are_waited_for() {
        let h = Handlers::new(1, Duration::from_secs(5));
        // Longer together than one may take, each quick.
        let one = |n: u64| {
            let h = h.clone();
            async move {
                let turn = h.turn(ip(1), "GET", "/").await;
                tokio::time::sleep(Duration::from_secs(4)).await;
                turn.map(|_| n)
            }
        };
        let all = tokio::join!(one(1), one(2), one(3), one(4));
        assert_eq!(all, (Some(1), Some(2), Some(3), Some(4)));
        assert_eq!(h.slow(), (0, 0));
    }

    /// One address asks for much at once, others for a little after it.
    #[tokio::test(start_paused = true)]
    async fn addresses_take_turns() {
        let h = Handlers::new(2, Duration::from_secs(3600));
        let done = Arc::new(Mutex::new(Vec::new()));
        let mut all = Vec::new();
        for n in [1, 1, 1, 1, 1, 1, 1, 1, 2, 3, 2] {
            let (h, done) = (h.clone(), done.clone());
            all.push(tokio::spawn(async move {
                let turn = h.turn(ip(n), "GET", "/").await.unwrap();
                done.lock().unwrap().push(n);
                tokio::time::sleep(Duration::from_secs(1)).await;
                drop(turn);
            }));
            tokio::task::yield_now().await;
        }
        for one in all {
            one.await.unwrap();
        }
        assert_eq!(done.lock().unwrap()[..7], [1, 1, 2, 3, 1, 2, 1]);
        let calls = h.calls();
        assert!(calls.now.is_empty() && calls.waiting.is_empty());
    }

    /// Requests that go while they wait, or as their turn comes, lose no
    /// turn.
    #[tokio::test(start_paused = true)]
    async fn who_leaves_loses_no_turn() {
        let h = Handlers::new(1, Duration::from_secs(3600));
        for at_once in [false, true] {
            let first = h.turn(ip(1), "GET", "/").await.unwrap();
            let gone: Vec<_> = (0..20)
                .map(|n| {
                    let h = h.clone();
                    tokio::spawn(async move { h.turn(ip(n), "GET", "/").await.map(drop) })
                })
                .collect();
            tokio::time::sleep(Duration::from_millis(1)).await;
            if at_once {
                // The turn is sent before the task that waits is ended.
                drop(first);
                gone.iter().for_each(|t| t.abort());
            } else {
                gone.iter().for_each(|t| t.abort());
                tokio::time::sleep(Duration::from_millis(1)).await;
                drop(first);
            }
            for one in gone {
                let _ = one.await;
            }
            assert!(h.calls().now.is_empty() && h.calls().waiting.is_empty());
            assert!(h.turn(ip(9), "GET", "/").await.is_some());
        }
        for n in 0..5000u32 {
            let ip = IpAddr::from(n.to_be_bytes());
            drop(h.turn(ip, "GET", "/").await);
        }
        assert!(h.calls().turns.len() <= MAX_REMEMBERED);
    }

    /// The shape (`docs/design/http-tls.md`): one address that asks for
    /// much makes a new client wait for one quick answer; one that may ask
    /// for what never ends takes every place, and that is said at once.
    #[tokio::test(start_paused = true)]
    async fn shape_of_a_handler_place() {
        let h = Handlers::new(16, Duration::from_secs(5));
        let mut busy = Vec::new();
        for _ in 0..500 {
            let h = h.clone();
            busy.push(tokio::spawn(async move {
                let _turn = h.turn(ip(1), "GET", "/quick").await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }));
            tokio::task::yield_now().await;
        }
        let start = Instant::now();
        assert!(h.turn(ip(2), "GET", "/").await.is_some());
        assert!(start.elapsed() <= Duration::from_millis(110));
        for one in busy {
            one.await.unwrap();
        }

        let mut held = Vec::new();
        for _ in 0..16 {
            held.push(h.turn(ip(1), "GET", "/never").await.unwrap());
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        let start = Instant::now();
        assert!(h.turn(ip(2), "GET", "/").await.is_none());
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}
