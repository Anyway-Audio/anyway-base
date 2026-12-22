// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A measured value over time, in bounded memory: its spread, a thinned
//! series to draw, and the jumps in it (a level that moved and stayed).
//! Used for PTP path delay, where a jump is a change of the path.

#[allow(unused_imports)]
use alloc::{vec, vec::Vec};
use serde::{Deserialize, Serialize};

use crate::stats::{Acc, Spread};

/// Points kept to draw: when full, every other one is dropped and from
/// then on half as many are taken.
pub const SERIES_POINTS: usize = 240;
/// The samples a level is taken over: a jump is the newest
/// [`LEVEL_SAMPLES`] against the [`LEVEL_SAMPLES`] before them.
pub const LEVEL_SAMPLES: usize = 8;
/// Of the newest [`LEVEL_SAMPLES`], how many must have moved the same
/// way for a jump: fewer are outliers (a queued packet), not a new level.
pub const JUMP_MOVED: usize = 6;
/// Jumps kept one by one; the count covers them all.
pub const JUMPS_MAX: usize = 32;

/// One point of a series.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Point {
    /// When, on the clock the packets were stamped by.
    pub at_ns: i64,
    /// The value, in nanoseconds.
    pub value_ns: i64,
}

/// A level that moved and stayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Jump {
    /// When the first sample at the new level was seen.
    pub at_ns: i64,
    /// The level before (the median of the samples before the jump).
    pub from_ns: i64,
    /// The level after.
    pub to_ns: i64,
}

/// What a series of samples has shown.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SeriesReport {
    /// Count, least, mean, greatest and deviation of every sample.
    pub spread: Spread,
    /// The samples thinned to at most [`SERIES_POINTS`], evenly.
    pub points: Vec<Point>,
    /// How many times the level jumped.
    pub jump_count: u64,
    /// Those jumps, the first [`JUMPS_MAX`] of them.
    pub jumps: Vec<Jump>,
}

/// A value sampled over time.
#[derive(Debug, Clone)]
pub(crate) struct Series {
    /// A move of the level smaller than this is never a jump.
    least_jump_ns: i64,
    acc: Acc,
    points: Vec<Point>,
    /// One sample in this many is kept in `points`.
    stride: u64,
    taken: u64,
    /// The newest samples, oldest first: up to twice [`LEVEL_SAMPLES`].
    recent: Vec<Point>,
    jumps: Vec<Jump>,
    jump_count: u64,
}

fn median(values: &mut [i64]) -> i64 {
    values.sort_unstable();
    let n = values.len();
    if n % 2 == 1 {
        values[n / 2]
    } else {
        // The mean of the middle two, without overflow.
        let (a, b) = (values[n / 2 - 1], values[n / 2]);
        a / 2 + b / 2 + (a % 2 + b % 2) / 2
    }
}

impl Series {
    /// A series in which the level must move by `least_jump_ns`, and by
    /// more than the samples before scatter, to count as a jump.
    pub(crate) fn new(least_jump_ns: i64) -> Series {
        Series {
            least_jump_ns,
            acc: Acc::default(),
            points: Vec::new(),
            stride: 1,
            taken: 0,
            recent: Vec::with_capacity(2 * LEVEL_SAMPLES),
            jumps: Vec::new(),
            jump_count: 0,
        }
    }

    pub(crate) fn count(&self) -> u64 {
        self.acc.count()
    }

    pub(crate) fn add(&mut self, at_ns: i64, value_ns: i64) {
        self.acc.add(value_ns);
        let point = Point { at_ns, value_ns };
        if self.taken.is_multiple_of(self.stride) {
            if self.points.len() == SERIES_POINTS {
                let mut n = 0;
                self.points.retain(|_| {
                    n += 1;
                    n % 2 == 1
                });
                self.stride *= 2;
            }
            if self.taken.is_multiple_of(self.stride) {
                self.points.push(point);
            }
        }
        self.taken += 1;
        if self.recent.len() == 2 * LEVEL_SAMPLES {
            self.recent.remove(0);
        }
        self.recent.push(point);
        if self.recent.len() == 2 * LEVEL_SAMPLES {
            self.judge();
        }
    }

    /// Holds the newest half of `recent` against the older half.
    fn judge(&mut self) {
        let mut old = [0i64; LEVEL_SAMPLES];
        let mut new = [0i64; LEVEL_SAMPLES];
        for (i, p) in self.recent.iter().enumerate() {
            if i < LEVEL_SAMPLES {
                old[i] = p.value_ns;
            } else {
                new[i - LEVEL_SAMPLES] = p.value_ns;
            }
        }
        old.sort_unstable();
        // The scatter before: the middle half's width (the interquartile
        // range), which a queued packet or two does not widen.
        let scatter = old[LEVEL_SAMPLES * 3 / 4].saturating_sub(old[LEVEL_SAMPLES / 4]);
        let bound = self.least_jump_ns.max(scatter.saturating_mul(3));
        let before = median(&mut old);
        let up = new
            .iter()
            .filter(|v| v.saturating_sub(before) > bound)
            .count();
        let down = new
            .iter()
            .filter(|v| before.saturating_sub(**v) > bound)
            .count();
        if up < JUMP_MOVED && down < JUMP_MOVED {
            return;
        }
        let rising = up >= JUMP_MOVED;
        let at_ns = self.recent[LEVEL_SAMPLES..]
            .iter()
            .find(|p| {
                if rising {
                    p.value_ns.saturating_sub(before) > bound
                } else {
                    before.saturating_sub(p.value_ns) > bound
                }
            })
            .map_or(self.recent[LEVEL_SAMPLES].at_ns, |p| p.at_ns);
        self.jump_count += 1;
        if self.jumps.len() < JUMPS_MAX {
            self.jumps.push(Jump {
                at_ns,
                from_ns: before,
                to_ns: median(&mut new),
            });
        }
        // The new level is the one later samples are held against.
        self.recent.drain(..LEVEL_SAMPLES);
    }

    pub(crate) fn report(&self) -> SeriesReport {
        SeriesReport {
            spread: self.acc.spread(),
            points: self.points.clone(),
            jump_count: self.jump_count,
            jumps: self.jumps.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: i64 = 1_000_000;

    fn series(values: impl IntoIterator<Item = i64>) -> SeriesReport {
        let mut s = Series::new(1_000);
        for (i, v) in values.into_iter().enumerate() {
            s.add(i as i64 * 125 * MS, v);
        }
        s.report()
    }

    #[test]
    fn a_steady_value_with_scatter_and_outliers_has_no_jump() {
        // 20 us with +-300 ns of scatter, and one sample in 9 held up in
        // a queue for 150 us.
        let r = series((0..400).map(|i| {
            let scatter = [0, 300, -200, 100, -300, 200, -100][i % 7];
            20_000 + scatter + if i % 9 == 4 { 150_000 } else { 0 }
        }));
        assert_eq!(r.jump_count, 0, "{:?}", r.jumps);
        assert_eq!(r.spread.count, 400);
        assert_eq!(r.spread.min_ns, 19_700);
    }

    #[test]
    fn a_level_that_moves_and_stays_is_one_jump_with_its_time_and_size() {
        let r = series((0..200).map(|i| {
            let scatter = [0, 300, -200, 100, -300, 200, -100][i % 7];
            scatter + if i < 100 { 20_000 } else { 95_000 }
        }));
        assert_eq!(r.jump_count, 1, "{:?}", r.jumps);
        let jump = r.jumps[0];
        assert_eq!(jump.at_ns, 100 * 125 * MS);
        assert!((jump.from_ns - 20_000).abs() <= 300, "{jump:?}");
        assert!((jump.to_ns - 95_000).abs() <= 300, "{jump:?}");
    }

    #[test]
    fn a_move_back_is_a_second_jump_and_a_move_within_the_scatter_is_none() {
        let r = series((0..300).map(|i| match i {
            0..100 => 20_000,
            100..200 => 5_000,
            _ => 20_000,
        }));
        assert_eq!(r.jump_count, 2);
        assert_eq!((r.jumps[1].from_ns, r.jumps[1].to_ns), (5_000, 20_000));
        // Scatter of +-40 us: a move of 30 us is not told from it.
        let r = series((0..300).map(|i| {
            let scatter = [0, 40_000, -40_000, 20_000, -20_000][i % 5];
            100_000 + scatter + if i >= 150 { 30_000 } else { 0 }
        }));
        assert_eq!(r.jump_count, 0, "{:?}", r.jumps);
        // A move smaller than the least jump is none either.
        let r = series((0..100).map(|i| if i < 50 { 20_000 } else { 20_900 }));
        assert_eq!(r.jump_count, 0);
    }

    #[test]
    fn the_points_kept_are_bounded_and_span_the_whole_series() {
        let r = series((0..100_000).map(|i| i64::from(i % 3)));
        assert!(r.points.len() <= SERIES_POINTS);
        assert!(r.points.len() > SERIES_POINTS / 2);
        assert_eq!(r.points[0].at_ns, 0);
        let last = r.points.last().unwrap().at_ns;
        assert!(last > 99_000 * 125 * MS, "{last}");
        assert!(r.points.windows(2).all(|w| w[0].at_ns < w[1].at_ns));
        let mut s = Series::new(1);
        for i in 0..10_000i64 {
            s.add(i, if i % 40 < 20 { i64::MIN } else { i64::MAX });
        }
        assert!(s.report().jumps.len() <= JUMPS_MAX);
    }
}
