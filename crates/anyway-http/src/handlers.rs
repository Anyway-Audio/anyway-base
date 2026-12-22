// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The answers of an API's service being worked out, on blocking threads:
//! how many at once, and which have been at it too long. The rule is in
//! [`crate::api`]'s documentation.

use std::prelude::rust_2024::*;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout_at};

/// A call to the service that has run for long.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SlowHandler {
    /// The method of its request.
    pub method: String,
    /// The path of its request, without the query.
    pub path: String,
    /// For how long it has run.
    pub running: Duration,
}

type Report = dyn Fn(&[SlowHandler]) + Send + Sync;

struct Call {
    id: u64,
    method: String,
    path: String,
    since: Instant,
}

struct Calls {
    now: Vec<Call>,
    next: u64,
    /// From when on a call is slow.
    after: Duration,
    /// The slow ones that have ended.
    ended: u64,
    /// It was said that every place is taken by a slow one, and none has
    /// ended since.
    told: bool,
}

/// The calls of one server.
#[derive(Clone)]
pub(crate) struct Handlers {
    calls: Arc<Mutex<Calls>>,
    turns: Arc<Semaphore>,
    most: usize,
    report: Option<Arc<Report>>,
}

impl Handlers {
    pub(crate) fn new(most: usize, after: Duration) -> Handlers {
        Handlers {
            calls: Arc::new(Mutex::new(Calls {
                now: Vec::new(),
                next: 0,
                after,
                ended: 0,
                told: false,
            })),
            turns: Arc::new(Semaphore::new(most)),
            most,
            report: None,
        }
    }

    /// Before the server runs: the turns are made anew.
    pub(crate) fn set_most(&mut self, most: usize) {
        // More than this a semaphore does not take, nor a machine.
        self.most = most.clamp(1, Semaphore::MAX_PERMITS);
        self.turns = Arc::new(Semaphore::new(self.most));
    }

    pub(crate) fn set_slow(&mut self, after: Duration, report: Arc<Report>) {
        self.calls().after = after;
        self.report = Some(report);
    }

    fn calls(&self) -> MutexGuard<'_, Calls> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// How many slow ones run now, and how many there have been in all.
    pub(crate) fn slow(&self) -> (u64, u64) {
        let calls = self.calls();
        let slow = |c: &&Call| c.since.elapsed() >= calls.after;
        let now = calls.now.iter().filter(slow).count() as u64;
        (now, now + calls.ended)
    }

    /// A turn for a call, waiting for one; `None` as soon as every turn is
    /// held by a slow call, since then nobody knows when one ends.
    pub(crate) async fn turn(&self, method: &str, path: &str) -> Option<Turn> {
        // One place in the queue, kept while the calls are looked at.
        let mut turn = std::pin::pin!(self.turns.clone().acquire_owned());
        let mut look = Instant::now();
        loop {
            if let Ok(permit) = timeout_at(look, turn.as_mut()).await {
                // Never closed.
                return Some(self.begin(permit.ok()?, method, path));
            }
            look = self.all_slow_at()?;
        }
    }

    fn begin(&self, permit: OwnedSemaphorePermit, method: &str, path: &str) -> Turn {
        let mut calls = self.calls();
        let id = calls.next;
        calls.next += 1;
        calls.now.push(Call {
            id,
            method: method.to_string(),
            path: path.to_string(),
            since: Instant::now(),
        });
        Turn {
            calls: self.calls.clone(),
            id,
            _permit: permit,
        }
    }

    /// When every turn would be held by a slow call if none ended; `None`
    /// when that is so now, which is reported, once.
    fn all_slow_at(&self) -> Option<Instant> {
        let mut calls = self.calls();
        let now = Instant::now();
        let last = calls.now.iter().map(|c| c.since).max();
        let last = last.filter(|_| calls.now.len() >= self.most);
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

/// A call's turn, held by the thread it runs on until it ends, however it
/// ends, and also when nobody waits for it any more.
pub(crate) struct Turn {
    calls: Arc<Mutex<Calls>>,
    id: u64,
    _permit: OwnedSemaphorePermit,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut calls = self.calls.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = calls.now.iter().position(|c| c.id == self.id) {
            let call = calls.now.remove(i);
            calls.ended += u64::from(call.since.elapsed() >= calls.after);
            calls.told = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn who_waits_is_told_once_every_turn_is_a_slow_ones() {
        let said = Arc::new(Mutex::new(Vec::new()));
        let mut h = Handlers::new(2, Duration::MAX);
        let log = said.clone();
        let report = move |slow: &[SlowHandler]| log.lock().unwrap().push(slow.to_vec());
        h.set_slow(Duration::from_secs(5), Arc::new(report));
        let start = Instant::now();
        let a = h.turn("PATCH", "/a").await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        let b = h.turn("GET", "/b").await.unwrap();
        // Waits, and gives up when the later of the two is slow.
        assert!(h.turn("GET", "/c").await.is_none());
        assert_eq!(start.elapsed(), Duration::from_secs(8));
        // The next at once, and nothing is said again.
        assert!(h.turn("GET", "/d").await.is_none());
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
        let e = h.turn("GET", "/e").await.unwrap();
        assert!(h.turn("GET", "/f").await.is_none());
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
                let turn = h.turn("GET", "/").await;
                tokio::time::sleep(Duration::from_secs(4)).await;
                turn.map(|_| n)
            }
        };
        let all = tokio::join!(one(1), one(2), one(3), one(4));
        assert_eq!(all, (Some(1), Some(2), Some(3), Some(4)));
        assert_eq!(h.slow(), (0, 0));
    }
}
