// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! What the width of a clock reading's bracket says of the clock.
//!
//! A card's clock is read between two readings of the system clock. On a
//! Raspberry Pi 5 the narrowest bracket stays within 20 ns of its usual
//! width for minutes, then is 55 to 75 ns narrower for some five seconds.
//! The free clock's rate starts to move at about that moment: by some 75
//! ppb over six seconds, most of it gone again a minute or so later (nine
//! such moments checked, in two bench sessions, 2026-12-21 and 22). So the
//! narrow bracket is no false step to be doubted. Its first reading is a
//! warning, some seconds before a servo that reads once a second can tell
//! the change from the noise: [`BracketWatch`] gives it, and
//! [`crate::Servo::expect_change`] takes it.

/// Readings remembered for the usual width.
pub const REMEMBERED: usize = 64;
/// The least drop from the usual width that is a warning, ns; or a
/// twenty-fifth of the usual width, if that is more.
pub const LEAST_DROP_NS: i64 = 40;
/// Warnings among the readings remembered beyond which widths are taken to
/// scatter by nature, and nothing is a warning.
const MOST_WARNINGS: usize = 16;

/// Watches the widths of a clock's brackets. No allocation.
#[derive(Clone, Debug)]
pub struct BracketWatch {
    widths: [i64; REMEMBERED],
    filled: usize,
    next: usize,
}

impl Default for BracketWatch {
    fn default() -> Self {
        BracketWatch {
            widths: [0; REMEMBERED],
            filled: 0,
            next: 0,
        }
    }
}

impl BracketWatch {
    /// Takes one reading's width; whether it is a warning that the clock's
    /// rate is about to move. Never one within the first eight readings,
    /// for a width of 0 (clocks latched together), or where such drops are
    /// common.
    pub fn warns(&mut self, width_ns: i64) -> bool {
        if width_ns <= 0 {
            return false;
        }
        let mut sorted = self.widths;
        let seen = &mut sorted[..self.filled];
        seen.sort_unstable();
        let warns = seen.len() >= 8 && {
            let usual = seen[seen.len() / 2];
            let limit = usual - LEAST_DROP_NS.max(usual / 25);
            width_ns <= limit && seen.partition_point(|w| *w <= limit) < MOST_WARNINGS
        };
        self.widths[self.next] = width_ns;
        self.next = (self.next + 1) % REMEMBERED;
        self.filled = (self.filled + 1).min(REMEMBERED);
        warns
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_drop_warns_and_the_usual_scatter_does_not() {
        let mut w = BracketWatch::default();
        for i in 0..200 {
            let width = [1055, 1055, 1037, 1056, 1055, 1055, 1055, 1018][i % 8];
            assert!(!w.warns(width), "{i}");
        }
        for _ in 0..5 {
            assert!(w.warns(1000));
        }
        assert!(!w.warns(1055));
    }

    #[test]
    fn nothing_is_a_warning_at_first_or_where_widths_scatter() {
        let mut w = BracketWatch::default();
        assert!(!(0..8).any(|i| w.warns(if i == 7 { 500 } else { 1055 })));
        // A card whose reads take 1 to 3 µs at random.
        let mut w = BracketWatch::default();
        let late = (0..2_000_u64)
            .filter(|i| w.warns(1_000 + (i * 7_919 % 2_000) as i64) && *i > 100)
            .count();
        assert_eq!(late, 0);
        // Clocks latched together have no width.
        assert!(!(0..100).any(|_| w.warns(0)));
    }

    #[test]
    fn a_new_usual_width_is_learnt() {
        let mut w = BracketWatch::default();
        for _ in 0..100 {
            w.warns(1055);
        }
        let warned = (0..100).filter(|_| w.warns(900)).count();
        assert_eq!(warned, MOST_WARNINGS);
        assert!(!w.warns(900));
    }
}
