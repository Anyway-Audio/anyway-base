// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The calls of an API's service, on blocking threads: each has its place
//! and the room for its answer from the one [`Queue`], and those that have
//! been at it too long are known. The rule is in [`crate::api`]'s
//! documentation.

use std::net::IpAddr;
use std::prelude::rust_2024::*;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::time::Instant;

use crate::queue::{Hold, Queue, Refused, Rules, Want};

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

struct Running {
    id: u64,
    method: String,
    path: String,
    since: Instant,
}

/// The calls that run, for [`Handlers::slow`] and the report.
struct Book {
    now: Vec<Running>,
    next: u64,
    /// From when on a call is slow.
    after: Duration,
    /// The slow ones that have ended.
    ended: u64,
    /// It was said that every place is taken by a slow one, and none has
    /// ended since.
    told: bool,
}

fn lock(book: &Mutex<Book>) -> MutexGuard<'_, Book> {
    book.lock().unwrap_or_else(|e| e.into_inner())
}

/// The calls of one server.
#[derive(Clone)]
pub(crate) struct Handlers {
    queue: Queue,
    book: Arc<Mutex<Book>>,
    report: Option<Arc<Report>>,
}

impl Handlers {
    pub(crate) fn new(rules: Rules, after: Duration) -> Handlers {
        Handlers {
            queue: Queue::new(rules),
            book: Arc::new(Mutex::new(Book {
                now: Vec::new(),
                next: 0,
                after,
                ended: 0,
                told: false,
            })),
            report: None,
        }
    }

    pub(crate) fn set(&self, rules: Rules) {
        self.queue.set(rules);
    }

    pub(crate) fn set_slow(&mut self, after: Duration, report: Arc<Report>) {
        lock(&self.book).after = after;
        self.report = Some(report);
    }

    /// How many slow ones run now, and how many there have been in all.
    pub(crate) fn slow(&self) -> (u64, u64) {
        let book = lock(&self.book);
        let slow = |c: &&Running| c.since.elapsed() >= book.after;
        let now = book.now.iter().filter(slow).count() as u64;
        (now, now + book.ended)
    }

    /// A place for a call that `ip` asks for, and `bytes` for its answer,
    /// waiting for both in turn; an error as soon as every place is held by
    /// a slow call, since then nobody knows when one ends.
    pub(crate) async fn call(
        &self,
        ip: IpAddr,
        (method, path): (&str, &str),
        bytes: usize,
        read: bool,
    ) -> Result<Call, Refused> {
        let hold = self.queue.hold(ip);
        let want = Want {
            bytes,
            place: true,
            read,
        };
        hold.get(want, |now| self.all_slow_at(now)).await?;
        let mut book = lock(&self.book);
        let id = book.next;
        book.next += 1;
        book.now.push(Running {
            id,
            method: method.into(),
            path: path.into(),
            since: Instant::now(),
        });
        drop(book);
        Ok(Call {
            running: On {
                book: self.book.clone(),
                id,
            },
            hold,
        })
    }

    /// When every place would be held by a slow call if none ended; `None`
    /// when that is so now, which is reported, once.
    fn all_slow_at(&self, now: Instant) -> Option<Instant> {
        // Past what the clock can count: never.
        let never = now + Duration::from_secs(3600);
        let mut book = lock(&self.book);
        // One that begins now is slow no sooner.
        let soonest = now.checked_add(book.after).unwrap_or(never);
        let most = self.queue.places();
        let last = book.now.iter().map(|c| c.since).max();
        let Some(last) = last.filter(|_| book.now.len() >= most) else {
            return Some(soonest);
        };
        let at = last.checked_add(book.after).unwrap_or(never);
        if at > now {
            return Some(at);
        }
        if !std::mem::replace(&mut book.told, true)
            && let Some(report) = &self.report
        {
            let slow = |c: &Running| SlowHandler {
                method: c.method.clone(),
                path: c.path.clone(),
                running: now.saturating_duration_since(c.since),
            };
            let slow: Vec<_> = book.now.iter().map(slow).collect();
            // Not under the lock: it is the program's.
            drop(book);
            report(&slow);
        }
        None
    }
}

/// That a call runs, in the book until it ends.
struct On {
    book: Arc<Mutex<Book>>,
    id: u64,
}

impl Drop for On {
    fn drop(&mut self) {
        let mut book = lock(&self.book);
        if let Some(i) = book.now.iter().position(|c| c.id == self.id) {
            let call = book.now.remove(i);
            book.ended += u64::from(call.since.elapsed() >= book.after);
            book.told = false;
        }
    }
}

/// A call: its place and the room for its answer, held by the thread it runs
/// on until it ends, however it ends, and also when nobody waits for it any
/// more.
pub(crate) struct Call {
    // Before the place it held is another's.
    running: On,
    hold: Hold,
}

impl Call {
    /// It has ended, and its answer takes `bytes`: what is held for that
    /// until it is sent.
    pub(crate) fn made(self, bytes: usize) -> Hold {
        drop(self.running);
        self.hold.made(bytes);
        self.hold
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;

    /// So many places, and room for everything.
    fn places(most: usize, after: Duration) -> Handlers {
        let limits = Limits {
            handlers: most,
            ..Limits::default()
        };
        Handlers::new(limits.calls(), after)
    }

    async fn turn(h: &Handlers, ip: IpAddr, method: &str, path: &str) -> Option<Call> {
        h.call(ip, (method, path), 0, false).await.ok()
    }

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    #[tokio::test(start_paused = true)]
    async fn who_waits_is_told_once_every_turn_is_a_slow_ones() {
        let said = Arc::new(Mutex::new(Vec::new()));
        let mut h = places(2, Duration::MAX);
        let log = said.clone();
        let report = move |slow: &[SlowHandler]| log.lock().unwrap().push(slow.to_vec());
        h.set_slow(Duration::from_secs(5), Arc::new(report));
        let start = Instant::now();
        let a = turn(&h, ip(1), "PATCH", "/a").await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        let b = turn(&h, ip(1), "GET", "/b").await.unwrap();
        // Waits, and gives up when the later of the two is slow.
        assert!(turn(&h, ip(1), "GET", "/c").await.is_none());
        assert_eq!(start.elapsed(), Duration::from_secs(8));
        // The next at once, and nothing is said again.
        assert!(turn(&h, ip(1), "GET", "/d").await.is_none());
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
        let e = turn(&h, ip(1), "GET", "/e").await.unwrap();
        assert!(turn(&h, ip(1), "GET", "/f").await.is_none());
        assert_eq!(said.lock().unwrap().len(), 2);
        drop((b, e));
        assert_eq!(h.slow(), (0, 3));
    }

    #[tokio::test(start_paused = true)]
    async fn quick_calls_are_waited_for() {
        let h = places(1, Duration::from_secs(5));
        // Longer together than one may take, each quick.
        let one = |n: u64| {
            let h = h.clone();
            async move {
                let turn = turn(&h, ip(1), "GET", "/").await;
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
        let h = places(2, Duration::from_secs(3600));
        let done = Arc::new(Mutex::new(Vec::new()));
        let mut all = Vec::new();
        for n in [1, 1, 1, 1, 1, 1, 1, 1, 2, 3, 2] {
            let (h, done) = (h.clone(), done.clone());
            all.push(tokio::spawn(async move {
                let turn = turn(&h, ip(n), "GET", "/").await.unwrap();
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
        assert!(lock(&h.book).now.is_empty() && h.queue.held() == (0, 0));
    }

    /// Requests that go while they wait, or as their turn comes, lose no
    /// turn.
    #[tokio::test(start_paused = true)]
    async fn who_leaves_loses_no_turn() {
        let h = places(1, Duration::from_secs(3600));
        for at_once in [false, true] {
            let first = turn(&h, ip(1), "GET", "/").await.unwrap();
            let gone: Vec<_> = (0..20)
                .map(|n| {
                    let h = h.clone();
                    tokio::spawn(async move { turn(&h, ip(n), "GET", "/").await.map(drop) })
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
            assert!(lock(&h.book).now.is_empty() && h.queue.held() == (0, 0));
            assert!(turn(&h, ip(9), "GET", "/").await.is_some());
        }
    }

    /// The shape (`docs/design/http-tls.md`): one address that asks for
    /// much makes a new client wait for one quick answer; one that may ask
    /// for what never ends takes every place, and that is said at once.
    #[tokio::test(start_paused = true)]
    async fn shape_of_a_handler_place() {
        let h = places(16, Duration::from_secs(5));
        let mut busy = Vec::new();
        for _ in 0..500 {
            let h = h.clone();
            busy.push(tokio::spawn(async move {
                let _turn = turn(&h, ip(1), "GET", "/quick").await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }));
            tokio::task::yield_now().await;
        }
        let start = Instant::now();
        assert!(turn(&h, ip(2), "GET", "/").await.is_some());
        assert!(start.elapsed() <= Duration::from_millis(110));
        for one in busy {
            one.await.unwrap();
        }

        let mut held = Vec::new();
        for _ in 0..16 {
            held.push(turn(&h, ip(1), "GET", "/never").await.unwrap());
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        let start = Instant::now();
        assert!(turn(&h, ip(2), "GET", "/").await.is_none());
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}
