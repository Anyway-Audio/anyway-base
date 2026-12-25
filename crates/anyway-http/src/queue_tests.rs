// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

use super::*;
use crate::limits::Limits;
use tokio::task::JoinHandle;

const CREDIT: Duration = Duration::from_secs(4);

fn ip(n: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, n])
}

async fn pause(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

/// So many bytes, three quarters of them for reads, and places enough.
fn queue(total: usize) -> Queue {
    Queue::new(Rules {
        total,
        reads: total / 4 * 3,
        places: 1000,
        credit: CREDIT,
    })
}

const READ: Want = Want {
    bytes: 100,
    place: false,
    read: true,
};
const CHANGE: Want = Want {
    read: false,
    ..READ
};

/// Never: it is told when to stop waiting.
fn ever(now: Instant) -> Option<Instant> {
    Some(now + Duration::from_secs(3600))
}

async fn gets(hold: &Hold, want: Want) -> bool {
    hold.get(want, ever).await.is_ok()
}

/// A holder in a task, which goes when it is told to. Every 100 ms so many
/// bytes of its move.
fn held(queue: &Queue, ip: IpAddr, want: Want, moves: usize) -> JoinHandle<()> {
    let hold = queue.hold(ip);
    tokio::spawn(async move {
        assert!(gets(&hold, want).await);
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

/// Alone, a host may have all of it; one more waits its time.
#[tokio::test(start_paused = true)]
async fn one_host_may_have_all_there_is() {
    let queue = queue(800);
    let all: Vec<_> = (0..8).map(|_| queue.hold(ip(1))).collect();
    for one in &all {
        assert!(gets(one, CHANGE).await);
    }
    assert_eq!(queue.held(), (800, 0));
    let from = Instant::now();
    let more = queue.hold(ip(1));
    assert!(!gets(&more, CHANGE).await);
    assert_eq!(from.elapsed(), ROOM_WITHIN);
    // One gives its bytes back: it has them then.
    let from = Instant::now();
    let (got, ()) = tokio::join!(gets(&more, CHANGE), async {
        pause(300).await;
        all[0].made(20);
    });
    assert!(!got, "80 are not enough");
    let from = from.elapsed();
    assert_eq!(from, ROOM_WITHIN);
    let (got, ()) = tokio::join!(gets(&more, CHANGE), async {
        pause(300).await;
        all[1].made(0);
    });
    assert!(got && queue.held() == (720, 0));
    // More than there is at all: at once, and nobody goes for it.
    let from = Instant::now();
    let much = Want {
        bytes: 801,
        ..CHANGE
    };
    assert!(!gets(&queue.hold(ip(2)), much).await);
    assert_eq!(from.elapsed(), Duration::ZERO);
    drop((all, more));
    assert_eq!(queue.held(), (0, 0));
    assert!(queue.state().holders.is_empty());
}

/// Addresses take turns, each with its oldest, and nobody overtakes: a
/// large one is not passed by small ones that would fit.
#[tokio::test(start_paused = true)]
async fn nobody_overtakes() {
    let queue = queue(1000);
    let first = queue.hold(ip(1));
    let all = Want {
        bytes: 1000,
        ..CHANGE
    };
    assert!(gets(&first, all).await);
    let done = Arc::new(Mutex::new(Vec::new()));
    let mut waiting = Vec::new();
    for (n, bytes) in [(1, 901), (1, 902), (2, 1000), (3, 903), (2, 904)] {
        let (queue, done) = (queue.clone(), done.clone());
        waiting.push(tokio::spawn(async move {
            let hold = queue.hold(ip(n));
            let want = Want { bytes, ..CHANGE };
            assert!(gets(&hold, want).await);
            hold.settle();
            done.lock().unwrap().push(bytes);
            pause(100).await;
        }));
        tokio::task::yield_now().await;
    }
    // Room for all but the one whose turn it is.
    first.made(50);
    pause(50).await;
    assert!(done.lock().unwrap().is_empty());
    drop(first);
    for one in waiting {
        one.await.unwrap();
    }
    assert_eq!(*done.lock().unwrap(), [1000, 903, 901, 904, 902]);
}

/// One that holds a lot and wants more keeps nobody waiting who wants a
/// little, though its turn is older: nothing was given to it since.
#[tokio::test(start_paused = true)]
async fn who_has_much_is_served_last() {
    let queue = queue(1000);
    let all: Vec<_> = (0..9).map(|_| queue.hold(ip(1))).collect();
    for one in &all {
        assert!(gets(one, CHANGE).await);
    }
    let little = async {
        for _ in 0..20 {
            let from = Instant::now();
            let want = Want { bytes: 2, ..CHANGE };
            assert!(gets(&queue.hold(ip(2)), want).await);
            assert_eq!(from.elapsed(), Duration::ZERO);
            pause(50).await;
        }
    };
    // More than there is, whoever goes of the others.
    let want = Want {
        bytes: 250,
        ..CHANGE
    };
    let (grown, ()) = tokio::join!(gets(&all[0], want), little);
    assert!(!grown);
}

/// The review's: 257 KiB among many of 64 KiB that never stop.
#[tokio::test(start_paused = true)]
async fn a_large_one_gets_in_among_small_ones() {
    for hosts in [4, 5, 8, 12] {
        let queue = queue(1_500_000);
        for n in 0..hosts * 5 {
            let queue = queue.clone();
            tokio::spawn(async move {
                loop {
                    let hold = queue.hold(ip(20 + n % hosts));
                    let bytes = 65_536;
                    if gets(&hold, Want { bytes, ..CHANGE }).await {
                        hold.settle();
                        pause(20 + u64::from(n) % 7).await;
                    }
                }
            });
        }
        pause(500).await;
        for _ in 0..30 {
            let from = Instant::now();
            let bytes = 263_168;
            assert!(gets(&queue.hold(ip(9)), Want { bytes, ..CHANGE }).await);
            assert!(from.elapsed() <= Duration::from_millis(60), "{hosts}");
            pause(30).await;
        }
    }
}

/// Reads have three quarters. One that waits for more keeps other reads
/// waiting, and no change.
#[tokio::test(start_paused = true)]
async fn a_change_does_not_wait_behind_a_read() {
    let queue = queue(800);
    let reads: Vec<_> = (0..6).map(|_| queue.hold(ip(1))).collect();
    for one in &reads {
        assert!(gets(one, READ).await);
        one.settle();
    }
    let more = queue.clone();
    let waits = tokio::spawn(async move { gets(&more.hold(ip(2)), READ).await });
    pause(1).await;
    assert_eq!(queue.held(), (600, 1));
    let from = Instant::now();
    let changes = [queue.hold(ip(1)), queue.hold(ip(1))];
    for one in &changes {
        assert!(gets(one, CHANGE).await);
    }
    assert_eq!(from.elapsed(), Duration::ZERO);
    assert_eq!(queue.held(), (800, 1));
    drop(changes);
    assert!(!waits.await.unwrap());
    // No more than is for reads, at once.
    let much = Want { bytes: 601, ..READ };
    assert!(!gets(&queue.hold(ip(3)), much).await);

    // For a read with only the reads' part full, no change need go.
    drop(reads);
    let slow = held(&queue, ip(1), CHANGE, 0);
    let read: Vec<_> = (0..6).map(|_| held(&queue, ip(2), READ, 0)).collect();
    pause(3000).await;
    assert!(gets(&queue.hold(ip(3)), READ).await);
    assert!(!slow.is_finished());
    assert_eq!(read.iter().filter(|r| r.is_finished()).count(), 1);
}

/// A place and the room come together, and one that has no place yet holds
/// none of the room.
#[tokio::test(start_paused = true)]
async fn a_place_and_the_room_come_together() {
    let queue = queue(1000);
    let mut rules = queue.state().rules;
    rules.places = 2;
    queue.set(rules);
    let call = Want {
        place: true,
        ..CHANGE
    };
    let (a, b, c) = (queue.hold(ip(1)), queue.hold(ip(1)), queue.hold(ip(1)));
    assert!(gets(&a, call).await && gets(&b, call).await);
    let from = Instant::now();
    // Longer than room is waited for: it is a place it waits for.
    let (got, ()) = tokio::join!(gets(&c, call), async {
        pause(5000).await;
        assert_eq!(queue.held(), (200, 1));
        a.made(30);
    });
    assert!(got && from.elapsed() == Duration::from_secs(5));
    assert_eq!(queue.held(), (230, 0));
    // Who asked says that it need not wait.
    let never = queue.hold(ip(1)).get(call, |_| None).await;
    assert_eq!(never, Err(Refused::Hangs));
    assert_eq!(queue.held(), (230, 0));
}

/// The host that has the most gives way, though quick, once another has
/// waited a while: its latest, and no more than is needed.
#[tokio::test(start_paused = true)]
async fn who_has_the_most_gives_way() {
    let queue = queue(800);
    let much: Vec<_> = (0..6)
        .map(|_| held(&queue, ip(1), CHANGE, ENOUGH))
        .collect();
    let fair: Vec<_> = (0..2)
        .map(|_| held(&queue, ip(2), CHANGE, ENOUGH))
        .collect();
    pause(1).await;
    let from = Instant::now();
    assert!(gets(&queue.hold(ip(3)), CHANGE).await);
    let waited = from.elapsed();
    assert!(waited == PATIENCE, "{waited:?}");
    let gone: Vec<_> = much.iter().map(|m| m.is_finished()).collect();
    assert_eq!(gone, [false, false, false, false, false, true]);
    assert!(!fair.iter().any(|f| f.is_finished()));
    // Not for one of its own.
    let own = held(&queue, ip(1), CHANGE, ENOUGH);
    pause(1).await;
    assert!(!own.is_finished() && !gets(&queue.hold(ip(1)), CHANGE).await);
}

/// Slow is what is behind the least rate, not what takes long.
#[tokio::test(start_paused = true)]
async fn the_slow_give_way() {
    let queue = queue(400);
    let slow = held(&queue, ip(1), CHANGE, TOO_FEW);
    let rest: Vec<_> = (2..=4)
        .map(|n| held(&queue, ip(n), CHANGE, ENOUGH))
        .collect();
    pause(3000).await;
    assert!(!gets(&queue.hold(ip(9)), CHANGE).await);
    assert!(!slow.is_finished());
    // A quarter short of the rate for 8 s is 2 s behind.
    pause(4000).await;
    assert!(gets(&queue.hold(ip(9)), CHANGE).await);
    assert!(slow.is_finished() && !rest.iter().any(|r| r.is_finished()));
}

/// What came at once pays for a while of nothing, and not for long.
#[tokio::test(start_paused = true)]
async fn what_was_quick_may_rest() {
    let queue = queue(100);
    let hold = queue.hold(ip(1));
    // Idle before: that is not the answer's.
    pause(10_000).await;
    assert!(gets(&hold, CHANGE).await);
    hold.moved(10_000_000);
    assert_eq!(hold.paid(), Instant::now() + CREDIT);
    let goes = tokio::spawn(async move { hold.wanted().await });
    pause(3500).await;
    assert!(!gets(&queue.hold(ip(2)), CHANGE).await);
    pause(400).await;
    assert!(gets(&queue.hold(ip(2)), CHANGE).await && goes.is_finished());
}

/// One that was told to go and is whole by then stays, and another goes. It
/// is not told again later by what it was told before.
#[tokio::test(start_paused = true)]
async fn who_is_whole_in_time_stays() {
    let queue = queue(200);
    let whole = queue.hold(ip(1));
    assert!(gets(&whole, CHANGE).await);
    pause(1).await;
    let other = held(&queue, ip(2), CHANGE, 0);
    pause(2500).await;
    let new = queue.hold(ip(3));
    let (got, ()) = tokio::join!(gets(&new, CHANGE), async {
        pause(100).await;
        whole.settle();
    });
    assert!(got && other.is_finished());
    assert_eq!(queue.held(), (200, 0));
    whole.made(100);
    let soon = Instant::now() + Duration::from_secs(1);
    assert!(timeout_at(soon, whole.wanted()).await.is_err());
}

/// The shape, at the usual limits: four hosts that have a quarter each and
/// keep to the least rate keep others out; three cannot, nor four that do
/// not, nor one alone.
#[tokio::test(start_paused = true)]
async fn shape_of_the_bytes() {
    let limits = Limits::default();
    for (rules, read) in [
        (limits.uploads(), false),
        (limits.calls(), false),
        (limits.calls(), true),
    ] {
        let all_there_is = if read { rules.reads } else { rules.total };
        for (hosts, moves, gets_in) in [
            (1, ENOUGH, true),
            (3, ENOUGH, true),
            (4, ENOUGH, false),
            (4, TOO_FEW, true),
            (4, 0, true),
        ] {
            let queue = Queue::new(rules);
            let want = Want {
                bytes: all_there_is / 40,
                place: false,
                read,
            };
            let all: Vec<_> = (0..40)
                .map(|n| held(&queue, ip(1 + n % hosts), want, moves))
                .collect();
            pause(9000).await;
            assert!(!all.iter().any(|a| a.is_finished()));
            let got = gets(&queue.hold(ip(9)), want).await;
            assert_eq!(got, gets_in, "{hosts} {moves}");
        }
    }
}

/// A machine with IPv6 addresses without end is sixteen hosts, and may have
/// it all: only its slowness lets others in.
#[tokio::test(start_paused = true)]
async fn shape_of_the_bytes_from_one_subnet() {
    let six = |n: u16| IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, n]);
    for (moves, gets_in) in [(ENOUGH, false), (0, true)] {
        let queue = queue(1600);
        for n in 0..16 {
            held(&queue, six(n), CHANGE, moves);
        }
        pause(3000).await;
        assert_eq!(gets(&queue.hold(ip(9)), CHANGE).await, gets_in);
    }
}

/// An honest site of 50 clients in one IPv6 /64, each with six connections
/// at once: bodies of 16 KiB and answers of 50 kB, or for each client one
/// body of 64 KiB and one answer of 250 kB.
#[tokio::test(start_paused = true)]
async fn an_honest_site_has_its_bytes() {
    let limits = Limits::default();
    let client = |n: u16| IpAddr::from([0x2001, 0xdb8, 0, 1, 0x5054, 0xff, 0xfe00, n]);
    for (rules, read, each, one) in [
        (limits.uploads(), false, 16 << 10, 64 << 10),
        (limits.calls(), true, 50_000, 250_000),
    ] {
        for (connections, bytes) in [(6, each), (1, one)] {
            let queue = Queue::new(rules);
            let mut all = Vec::new();
            let from = Instant::now();
            for n in 0..50 * connections {
                let hold = queue.hold(client(100 + n % 50));
                let want = Want {
                    bytes,
                    place: false,
                    read,
                };
                assert!(gets(&hold, want).await, "{n} of {bytes}");
                all.push(hold);
            }
            assert_eq!(from.elapsed(), Duration::ZERO);
        }
    }
}

/// The review's: no wake-up is lost, whoever goes away while it waits or as
/// it is given what it waited for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_is_forgotten() {
    let queue = queue(1000);
    let mut all = tokio::task::JoinSet::new();
    for n in 0..60u32 {
        let queue = queue.clone();
        all.spawn(async move {
            for r in 0..50 {
                let hold = queue.hold(ip((n % 20) as u8));
                let get = hold.get(CHANGE, ever);
                if (n + r) % 3 == 0 {
                    let soon = u64::from((n * 31 + r * 17) % 3000);
                    let _ = tokio::time::timeout(Duration::from_micros(soon), get).await;
                } else {
                    assert_eq!(get.await, Ok(()));
                    assert!(queue.held().0 <= 1000);
                    tokio::task::yield_now().await;
                }
            }
        });
    }
    while let Some(one) = all.join_next().await {
        one.unwrap();
    }
    assert_eq!(queue.held(), (0, 0));
    for n in 0..3000u32 {
        let hold = queue.hold(IpAddr::from(n.to_be_bytes()));
        assert!(gets(&hold, CHANGE).await);
    }
    assert!(queue.state().turns.len() <= MAX_REMEMBERED);
}

/// The review's: a hundred honest clients, a body of 256 KiB each, at once
/// and at 100 Mbit/s: all are taken, as each has all its room or none.
#[tokio::test(start_paused = true)]
async fn bodies_that_come_at_once_do_not_block_each_other() {
    let queue = Queue::new(Limits::default().uploads());
    let mut all = tokio::task::JoinSet::new();
    let from = Instant::now();
    for n in 0..100 {
        let queue = queue.clone();
        all.spawn(async move {
            let hold = queue.hold(ip(n));
            assert!(hold.grow(262_144).await);
            pause(21).await;
            hold.settle();
            pause(5).await;
        });
    }
    while let Some(one) = all.join_next().await {
        one.unwrap();
    }
    // Thirty at a time.
    assert!(from.elapsed() <= Duration::from_millis(4 * 27));
}

/// The time to wait for a place is not counted as time to wait for room,
/// and one behind another that is refused is served.
#[tokio::test(start_paused = true)]
async fn room_is_waited_for_from_when_it_lacks() {
    let queue = Queue::new(Rules {
        total: 1000,
        reads: 750,
        places: 1,
        credit: CREDIT,
    });
    let call = |bytes, read| Want {
        bytes,
        place: true,
        read,
    };
    let runs = queue.hold(ip(1));
    runs.get(call(100, false), ever).await.unwrap();
    let mut all = Vec::new();
    for (n, bytes) in [(2, 700), (3, 700), (4, 10)] {
        let queue = queue.clone();
        all.push(tokio::spawn(async move {
            let hold = queue.hold(ip(n));
            let got = hold.get(call(bytes, true), ever).await;
            let at = Instant::now();
            if n == 2 {
                // Begins to be sent at once, and is not slow.
                hold.made(bytes);
                for _ in 0..40 {
                    pause(100).await;
                    hold.moved(8192);
                }
            }
            (got, at)
        }));
        pause(1).await;
    }
    // Longer than room is waited for: there is room for each of them.
    pause(3000).await;
    let freed = Instant::now();
    drop(runs);
    let mut ends = Vec::new();
    for one in all {
        ends.push(one.await.unwrap());
    }
    // The first has all the room for reads, and is over its quarter: it is
    // told to go for the second, and does not.
    assert_eq!(ends[0], (Ok(()), freed));
    assert_eq!(ends[1], (Err(Refused::NoRoom), freed + ROOM_WITHIN));
    assert_eq!(ends[2], (Ok(()), freed + ROOM_WITHIN));
}

/// The review's: many small reads that never stop, and a large change that
/// finds no room: no read passes it.
#[tokio::test(start_paused = true)]
async fn no_read_passes_a_change() {
    let queue = Queue::new(Rules {
        total: 1_100_000,
        reads: 825_000,
        places: 1000,
        credit: CREDIT,
    });
    let other = queue.hold(ip(1));
    let bytes = 200_000;
    assert!(gets(&other, Want { bytes, ..CHANGE }).await);
    other.settle();
    for n in 0..100 {
        let queue = queue.clone();
        tokio::spawn(async move {
            loop {
                let hold = queue.hold(ip(10 + n));
                let bytes = 12_000;
                if gets(&hold, Want { bytes, ..READ }).await {
                    hold.settle();
                    pause(100 + u64::from(n)).await;
                }
            }
        });
    }
    pause(500).await;
    for _ in 0..20 {
        let from = Instant::now();
        assert!(gets(&queue.hold(ip(5)), Want { bytes, ..CHANGE }).await);
        assert!(from.elapsed() < Duration::from_millis(250));
        pause(10).await;
    }
}

/// The review's: who waits sleeps. One of them wakes up for all, and only
/// when time changes something.
#[tokio::test(start_paused = true)]
async fn waiting_costs_nothing() {
    let queue = queue(1000);
    let full: Vec<_> = (0..10).map(|n| queue.hold(ip(n))).collect();
    for one in &full {
        assert!(gets(one, CHANGE).await);
        one.settle();
    }
    let woken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut all = Vec::new();
    for n in 0..200 {
        let (queue, woken) = (queue.clone(), woken.clone());
        all.push(tokio::spawn(async move {
            let hold = queue.hold(ip(50 + n));
            let mut get = std::pin::pin!(gets(&hold, CHANGE));
            std::future::poll_fn(|cx| {
                woken.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                get.as_mut().poll(cx)
            })
            .await
        }));
    }
    let from = Instant::now();
    for one in all {
        assert!(!one.await.unwrap());
    }
    assert_eq!(from.elapsed(), ROOM_WITHIN);
    // Once to ask and once to be told, and a few for the timer.
    let woken = woken.load(std::sync::atomic::Ordering::Relaxed);
    assert!(woken <= 2 * 200 + 10, "{woken}");
}

/// The review's: a read that finds no room, while every place is always kept
/// busy by short changes, has its answer after two seconds: that no place
/// is free either does not start them again. And others are told to go for
/// it, place or no place.
#[tokio::test(start_paused = true)]
async fn busy_places_do_not_hide_that_room_lacks() {
    for (busy, places) in [(0, 1), (3, 1), (6, 2)] {
        for goes in [false, true] {
            let queue = Queue::new(Rules {
                total: 1000,
                reads: 750,
                places,
                credit: Duration::ZERO,
            });
            let call = |bytes, read| Want {
                bytes,
                place: true,
                read,
            };
            // One host has all the room for reads, and is not slow.
            let mut much = Vec::new();
            for _ in 0..3 {
                let hold = queue.hold(ip(1));
                hold.get(call(250, true), ever).await.unwrap();
                hold.made(250);
                much.push(tokio::spawn(async move {
                    loop {
                        let next = Instant::now() + Duration::from_millis(100);
                        if goes && timeout_at(next, hold.wanted()).await.is_ok() {
                            return;
                        }
                        tokio::time::sleep_until(next).await;
                        hold.moved(8192);
                    }
                }));
            }
            for n in 0..busy {
                let queue = queue.clone();
                tokio::spawn(async move {
                    loop {
                        let hold = queue.hold(ip(10 + n));
                        if hold.get(call(10, false), ever).await.is_ok() {
                            pause(50).await;
                        }
                    }
                });
            }
            pause(20).await;
            let hold = queue.hold(ip(5));
            let from = Instant::now();
            let get = hold.get(call(100, true), ever);
            let got = tokio::time::timeout(5 * ROOM_WITHIN, get).await;
            let got = got.expect("no answer");
            let took = from.elapsed();
            if goes {
                assert_eq!(got, Ok(()), "{busy}");
                // And then its turn of a place.
                assert!(took <= PATIENCE + Duration::from_millis(400), "{took:?}");
                assert_eq!(much.iter().filter(|m| m.is_finished()).count(), 1);
            } else {
                assert_eq!((got, took), (Err(Refused::NoRoom), ROOM_WITHIN), "{busy}");
            }
        }
    }
}

struct Rng(u64);

impl Rng {
    fn n(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

impl State {
    /// After each turn of the queue, from the bytes alone.
    pub(super) fn note_lacks(&mut self, now: Instant) {
        let held = self.sums(|_| true);
        let lacks = |i: &usize| self.lacks(*i, &held) > 0;
        let lacking = (0..self.waiting.len()).filter(lacks);
        let lacking: Vec<u64> = lacking.map(|i| self.waiting[i].id).collect();
        self.lacked.retain(|id, _| lacking.contains(id));
        for id in lacking {
            self.lacked.entry(id).or_insert(now);
        }
    }
}

/// What must be so at any time.
fn check(queue: &Queue, seed: u64) {
    let slack = Duration::from_millis(3);
    let state = queue.state();
    let now = Instant::now();
    let first = state.waiting.first().map(|w| w.id);
    assert!(state.timer.is_none_or(|t| Some(t.0) == first), "{seed}");
    for w in &state.waiting {
        if let Some(&since) = state.lacked.get(&w.id) {
            assert!(now - since <= ROOM_WITHIN + slack, "{seed}: too late");
            assert!(w.short.is_some_and(|at| at <= since), "{seed}: not known");
        }
        if let Some(short) = w.short {
            let timer = state.timer.map(|t| t.1);
            let timer = timer.unwrap_or_else(|| std::panic!("{seed}: no timer"));
            assert!(timer <= short + ROOM_WITHIN, "{seed}: a late timer");
            assert!(now <= timer + slack, "{seed}: a timer missed");
        }
    }
}

async fn random_run(seed: u64) {
    let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let calls = r.n(2) == 0;
    let queue = Queue::new(Rules {
        total: 100,
        reads: if calls { 75 } else { 100 },
        places: if calls {
            1 + r.n(3) as usize
        } else {
            usize::MAX
        },
        credit: Duration::from_secs(r.n(5)),
    });
    let n = 3 + r.n(12);
    let mut tasks = Vec::new();
    for _ in 0..n {
        let queue = queue.clone();
        let mut r = Rng(r.n(u64::MAX - 1) | 1);
        tasks.push(tokio::spawn(async move {
            pause(r.n(3000)).await;
            let want = Want {
                bytes: 1 + r.n(75) as usize,
                place: calls,
                read: calls && r.n(2) == 0,
            };
            let hold = queue.hold(ip(1 + r.n(5) as u8));
            let from = Instant::now();
            // Some are told that the service hangs, or go, at any time.
            let hangs = (r.n(4) == 0).then(|| from + Duration::from_millis(r.n(2500)));
            let leaves = if r.n(3) == 0 { r.n(2600) } else { 1 << 30 };
            let get = hold.get(want, |now| match hangs {
                Some(at) => (now < at).then_some(at),
                None => ever(now),
            });
            let got = tokio::time::timeout(Duration::from_millis(leaves), get).await;
            if got != Ok(Ok(())) {
                return;
            }
            if calls {
                pause(r.n(400)).await;
                hold.made(1 + r.n(want.bytes as u64) as usize);
            }
            let (deaf, stubborn, settles) = (r.n(4) == 0, r.n(6) == 0, r.n(6) == 0);
            let end = Instant::now() + Duration::from_millis(r.n(6000));
            while Instant::now() < end {
                let next = Instant::now() + Duration::from_millis(1 + r.n(300));
                let told = timeout_at(next.min(end), hold.wanted()).await.is_ok();
                if told && !stubborn {
                    return;
                }
                tokio::time::sleep_until(next.min(end)).await;
                if !deaf {
                    hold.moved(r.n(8192) as usize);
                }
                if settles && r.n(4) == 0 {
                    hold.settle();
                }
            }
        }));
    }
    // And some are ended from outside.
    let from = Instant::now();
    let ends: Vec<_> = (0..r.n(5))
        .map(|_| (Duration::from_millis(r.n(6000)), r.n(n) as usize))
        .collect();
    while tasks.iter().any(|t| !t.is_finished()) {
        pause(1 + r.n(60)).await;
        for &(at, i) in &ends {
            if from.elapsed() >= at {
                tasks[i].abort();
            }
        }
        check(&queue, seed);
        assert!(from.elapsed() < Duration::from_secs(90), "{seed}: for ever");
    }
    for one in tasks {
        assert!(one.await.map_or_else(|e| e.is_cancelled(), |()| true));
    }
    let state = queue.state();
    assert!(state.waiting.is_empty() && state.holders.is_empty() && state.timer.is_none());
}

/// The seeds of a random test: `runs` from `first` on; or those given,
/// `ANYWAY_TEST_RUNS` from `ANYWAY_TEST_SEED` on (each night's are new ones; a
/// failure names its seed).
fn seeds(first: u64, runs: u64) -> std::ops::Range<u64> {
    let given = |name| Some(std::env::var(name).ok()?.parse::<u64>().expect("a number"));
    let first = given("ANYWAY_TEST_SEED").unwrap_or(first);
    first..first + given("ANYWAY_TEST_RUNS").unwrap_or(runs)
}

/// The review's: whoever comes, goes, stops or is ended, at whatever time.
/// `RUNS` for more of them.
#[test]
fn random_waits() {
    let runs = std::env::var("RUNS").ok().and_then(|r| r.parse().ok());
    let runs: u64 = runs.unwrap_or(400);
    let threads: Vec<_> = (0..4)
        .map(|t| {
            std::thread::spawn(move || {
                for seed in seeds(1, runs).skip(t).step_by(4) {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_time()
                        .start_paused(true)
                        .build()
                        .unwrap();
                    runtime.block_on(random_run(seed));
                }
            })
        })
        .collect();
    for one in threads {
        one.join().unwrap();
    }
}
