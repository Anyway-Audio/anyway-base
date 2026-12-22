// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A servo that picks its own bandwidth: a bank of two-state Kalman
//! filters, each assuming a different wander of the clock, and steering
//! from whichever has lately predicted the readings best.
//!
//! Why: a single filter must be told how much the clock wanders. Told
//! too little, it trusts its frequency too long and the offset drifts
//! away when the clock's frequency moves; told too much, it follows the
//! reading noise as PI does. The recorded runs of a Raspberry Pi 5's
//! system clock have both: quiet stretches, and moments when the
//! frequency changes by tens of ppb in seconds. This servo has a lower RMS
//! than PI in all six of the first bench session's runs, replayed. On the
//! modelled clock it is within 4 % of a Kalman filter told the true model.
//! See `RESULTS.md`, "The system clock", which says also what those runs
//! cannot show: the servo's settings were chosen on them. It is no
//! program's default until a run it was not tuned on supports it.
//!
//! How (no allocation, `no_std`):
//!
//! * The servo keeps the phase it put in itself (its frequency changes
//!   and steps), so the filters see the clock as if unsteered, and all of
//!   them see the same readings whatever is chosen.
//! * Filter `i` models random-walk frequency noise of
//!   `rwfm_min_adev_1s × 2^i` at 1 s (`q = 3 (1e9 σ)²` ppb²/s, as
//!   [`crate::KalmanServo`]), from 10⁻¹¹ to 3 × 10⁻⁷ by default: from an
//!   OCXO to ten times a Pi running hot. A clock that wanders more than
//!   that is followed no better than by PI, and less evenly.
//! * Each filter's one-step prediction error is averaged (exponentially,
//!   over `select_time_s`, 32 s, or 16 readings if that is longer); the
//!   filter with the smallest is followed. This is the textbook choice
//!   between models by their prediction error; the clock's wander may
//!   change, and the choice follows it within tens of seconds.
//! * Warned that the clock's rate is about to move
//!   ([`Servo::expect_change`], from the width of a reading's bracket:
//!   [`crate::bracket`]), it follows a filter of at least
//!   `warned_rwfm_adev_1s` for `warned_for_s`, without waiting for the
//!   prediction errors to show it.
//! * The reading noise is estimated from the last 128 second differences
//!   of the unsteered phase, which wander does not reach at these
//!   intervals, those far beyond their median left out. A stated noise
//!   (`measurement_std_ns`) is used until there are five of them, and not
//!   after.
//! * Stamps with a coarse tick give the same offset again and again, and
//!   second differences of 0: the noise is at least the tick's own, from
//!   the least distance between one offset and the next.
//! * A reading further from the prediction than `gate_sigma` standard
//!   deviations is passed over, unless it is the `gate_max_run`th in a row
//!   on the same side: then the clock has moved. How far the run drifted
//!   is a jump of its rate, the rest a step; what the filters know
//!   otherwise stays. So a real jump is followed eight readings late.
//!   There is no quicker rule: each one tried took some run of bad
//!   readings for a jump.
//! * What it does worse than [`crate::KalmanServo`]: two to seven bad
//!   readings in a row of about 5 to 30 times the noise can get in, and
//!   put it up to 3 µs off where the Kalman servo is 0.1 to 1 µs off
//!   (`RESULTS.md`, "Outliers").
//! * Steering: the frequency is set to cancel the chosen filter's rate
//!   and remove its offset over `steer_intervals` intervals (1: all of it
//!   by the next reading, as the estimate is already filtered).
//! * Steps follow the [`StepPolicy`], on the chosen filter's offset.

use crate::math::{abs, sqrt};
use crate::{Decision, Estimate, Sample, Servo, ServoKind, ServoState, StampSource, StepPolicy};

/// The number of filters in the bank.
pub const FILTERS: usize = 16;

/// The adaptive servo's settings.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AdaptiveConfig {
    /// Steps and the frequency limit (the same as the other servos').
    pub steps: StepPolicy,
    /// The first filter's random-walk frequency noise, Allan deviation at
    /// 1 s; each next filter's is twice the one before.
    pub rwfm_min_adev_1s: f64,
    /// The time over which each filter's prediction error is averaged, s
    /// (an exponential average with this time constant).
    pub select_time_s: f64,
    /// After a warning that the clock's rate is about to move
    /// ([`Servo::expect_change`]), no filter with less random-walk frequency
    /// noise than this (Allan deviation at 1 s) is followed ...
    pub warned_rwfm_adev_1s: f64,
    /// ... for this long, s.
    pub warned_for_s: f64,
    /// The time over which an offset is steered out, in intervals.
    pub steer_intervals: f64,
    /// Readings beyond this many standard deviations are not used ...
    pub gate_sigma: f64,
    /// ... unless this many come in a row on one side: then the reference
    /// or the clock has really stepped. (A jump of the rate, told by
    /// readings that move away in proportion to time, is taken after
    /// three.)
    pub gate_max_run: u32,
    /// The reading noise to start from, one standard deviation, ns;
    /// `None` for the stamp source's (20 ns hardware and PPS, 5 µs
    /// software). After five readings or so it is estimated from the
    /// readings alone, whatever is stated here.
    pub measurement_std_ns: Option<f64>,
}

impl Default for AdaptiveConfig {
    fn default() -> Self {
        AdaptiveConfig {
            steps: StepPolicy::default(),
            rwfm_min_adev_1s: 1e-11,
            select_time_s: 32.0,
            warned_rwfm_adev_1s: 1e-8,
            warned_for_s: 10.0,
            steer_intervals: 1.0,
            gate_sigma: 6.0,
            gate_max_run: 8,
            measurement_std_ns: None,
        }
    }
}

/// The smallest reading variance it will believe, ns² (0.5 ns).
const R_FLOOR: f64 = 0.25;
/// The filter followed until there are readings to choose by: as wide as a
/// crystal can be (2 × 10⁻⁸ at 1 s with the default first filter).
const CRYSTAL: usize = 11;
/// Second differences the reading noise is estimated from.
const DIFFERENCES: usize = 128;
/// Of those, before the estimate is used at all.
const FEWEST_DIFFERENCES: usize = 5;
/// The median of a squared standard normal value.
const MEDIAN_SQUARE: f64 = 0.454_936;
/// The mean of a squared standard normal value among those within 3.
const MEAN_SQUARE_WITHIN_3: f64 = 0.973_34;
/// The most one reading counts in the average that chooses the filter.
const MOST_WEIGHT: f64 = 1.0 / 16.0;
/// The frequency's variance before the first estimate, ppb² (100 ppm).
const P11_START: f64 = 1e10;

#[derive(Clone, Copy, Debug, Default)]
struct Filter {
    /// Unsteered phase (ns) and its rate (ppb) relative to the frequency
    /// set when the servo started.
    theta: f64,
    omega: f64,
    p: [[f64; 2]; 2],
    /// The averaged squared prediction error, ns².
    err: f64,
    /// Its random-walk FM, ppb²/s.
    q: f64,
}

impl Filter {
    fn predict(&mut self, dt: f64) {
        self.theta += self.omega * dt;
        let p = self.p;
        let q = self.q;
        let p00 = p[0][0] + 2.0 * dt * p[0][1] + dt * dt * p[1][1] + q * dt * dt * dt / 3.0;
        let p01 = p[0][1] + dt * p[1][1] + q * dt * dt / 2.0;
        let p11 = p[1][1] + q * dt;
        self.p = [[p00, p01], [p01, p11]];
    }

    fn update(&mut self, nu: f64, r: f64) {
        let p = self.p;
        let s = p[0][0] + r;
        let k0 = p[0][0] / s;
        let k1 = p[0][1] / s;
        self.theta += k0 * nu;
        self.omega += k1 * nu;
        // Joseph form, kept symmetric and positive.
        let a = 1.0 - k0;
        let p00 = a * a * p[0][0] + k0 * k0 * r;
        let p01 = a * (p[0][1] - k1 * p[0][0]) + k0 * k1 * r;
        let p11 = p[1][1] - 2.0 * k1 * p[0][1] + k1 * k1 * p[0][0] + k1 * k1 * r;
        self.p = [[p00.max(0.0), p01], [p01, p11.max(1e-12)]];
    }

    /// The variance of the phase `t` seconds on with no reading, the clock
    /// wandering with `q`.
    fn variance_after(&self, t: f64, q: f64) -> f64 {
        let p = self.p;
        p[0][0] + 2.0 * t * p[0][1] + t * t * p[1][1] + q * t * t * t / 3.0
    }

    /// The clock has moved by `nu` from what was predicted, and its rate
    /// by `rate`: the uncertainty is widened in that direction, so that the
    /// next update takes the move for what it is and leaves the rest of
    /// what is known alone.
    fn moved(&mut self, nu: f64, rate: f64) {
        self.p[0][0] += nu * nu;
        self.p[0][1] += nu * rate;
        self.p[1][0] = self.p[0][1];
        self.p[1][1] += rate * rate;
    }
}

/// The adaptive servo. See the module documentation.
#[derive(Clone, Debug)]
pub struct AdaptiveServo {
    cfg: AdaptiveConfig,
    source: StampSource,
    interval_s: f64,
    /// The frequency set now, and the one set when it started, ppb.
    freq: f64,
    freq0: f64,
    /// The phase the servo put in since it started, ns.
    control: f64,
    filters: [Filter; FILTERS],
    chosen: usize,
    r: f64,
    count: u64,
    last_local: i64,
    stepped_ns: f64,
    /// The last two unsteered phases and the interval between them.
    u1: f64,
    u2: f64,
    dt1: f64,
    /// How long a warning still holds, s.
    warned_s: f64,
    /// The squared second differences seen last, each brought to one
    /// reading's variance, and how many there are.
    differences: [f64; DIFFERENCES],
    seen: usize,
    /// The last offset, and the least distance between two in a row that
    /// were not the same: among the last few, and in the 128 before.
    last_offset: f64,
    tick: [f64; 2],
    /// The readings gated in a row, all on one side: how many, how far off
    /// the first was, and how long ago.
    gated_run: u32,
    run_first: f64,
    run_s: f64,
    gated: u64,
    rejected: u64,
}

/// What the gate makes of a reading.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Verdict {
    /// Within it.
    Use,
    /// An outlier, as far as can be told: not used.
    PassOver,
    /// The last of a run that is no outlier: the clock or the reference
    /// has moved, and its rate by this much, ppb.
    Moved(f64),
}

fn sq(x: f64) -> f64 {
    x * x
}

impl AdaptiveServo {
    /// A servo for stamps from `source`, with the frequency now set on the
    /// clock (`current_freq_ppb`).
    pub fn new(cfg: AdaptiveConfig, source: StampSource, current_freq_ppb: f64) -> Self {
        let mut s = AdaptiveServo {
            cfg,
            source,
            interval_s: 1.0,
            freq: current_freq_ppb,
            freq0: current_freq_ppb,
            control: 0.0,
            filters: [Filter::default(); FILTERS],
            chosen: CRYSTAL,
            r: Self::default_r(&cfg, source),
            count: 0,
            last_local: 0,
            stepped_ns: 0.0,
            u1: 0.0,
            u2: 0.0,
            dt1: 0.0,
            warned_s: 0.0,
            differences: [0.0; DIFFERENCES],
            seen: 0,
            last_offset: 0.0,
            tick: [f64::INFINITY; 2],
            gated_run: 0,
            run_first: 0.0,
            run_s: 0.0,
            gated: 0,
            rejected: 0,
        };
        let mut sigma = cfg.rwfm_min_adev_1s;
        for f in s.filters.iter_mut() {
            f.q = 3.0 * sq(1e9 * sigma);
            sigma *= 2.0;
        }
        s
    }

    fn default_r(cfg: &AdaptiveConfig, source: StampSource) -> f64 {
        let sd = cfg.measurement_std_ns.unwrap_or(match source {
            StampSource::Hardware | StampSource::Pps => 20.0,
            StampSource::Software | StampSource::Unknown => 5_000.0,
        });
        (sd * sd).max(R_FLOOR)
    }

    /// The reading noise it believes now, one standard deviation, ns.
    pub fn measurement_std_ns(&self) -> f64 {
        sqrt(self.r)
    }

    /// The filter followed now: its random-walk FM, Allan deviation at 1 s.
    pub fn chosen_rwfm_adev_1s(&self) -> f64 {
        sqrt(self.filters[self.chosen].q / 3.0) * 1e-9
    }

    /// Readings not used because they fell outside the gate.
    pub fn gated(&self) -> u64 {
        self.gated
    }

    /// Samples refused because their offset was not a finite number.
    pub fn rejected(&self) -> u64 {
        self.rejected
    }

    fn start(&mut self, s: &Sample) {
        self.freq0 = self.freq;
        self.control = 0.0;
        let u = s.offset_ns;
        for f in self.filters.iter_mut() {
            f.theta = u;
            f.omega = 0.0;
            f.p = [[self.r, 0.0], [0.0, P11_START]];
            f.err = 0.0;
        }
        self.chosen = CRYSTAL;
        self.count = 1;
        self.last_local = s.local_ns;
        self.stepped_ns = 0.0;
        self.u2 = u;
        self.dt1 = 0.0;
        self.seen = 0;
        self.last_offset = s.offset_ns;
        self.tick = [f64::INFINITY; 2];
        self.gated_run = 0;
    }

    fn hold(&self, state: ServoState) -> Decision {
        Decision {
            state,
            freq_ppb: self.freq,
            step_ns: 0.0,
        }
    }

    /// The reading noise from the unsteered phase's second differences:
    /// for white phase noise of variance R, readings `dt1` then `dt2`
    /// apart, `u2 - u1 - (u1 - u0) dt2/dt1` has variance
    /// `R (1 + (1 + ρ)² + ρ²)`, ρ = dt2/dt1.
    ///
    /// Those far beyond what their median allows are left out: an outlier
    /// is in three of them, and however large it is, it moves the median by
    /// a few ranks only. An
    /// estimate that outliers could raise would open the gate that keeps
    /// them out.
    fn learn_r(&mut self, u: f64, dt2: f64) {
        if self.count < 3 || self.dt1 <= 0.0 {
            return;
        }
        let rho = dt2 / self.dt1;
        let d2 = u - self.u2 - (self.u2 - self.u1) * rho;
        let one = d2 * d2 / (1.0 + sq(1.0 + rho) + sq(rho));
        if !one.is_finite() {
            return;
        }
        self.differences[self.seen % DIFFERENCES] = one;
        self.seen += 1;
        if self.seen < FEWEST_DIFFERENCES {
            return;
        }
        let mut held = self.differences;
        let held = &mut held[..self.seen.min(DIFFERENCES)];
        let (_, median, _) = held.select_nth_unstable_by(held.len() / 2, |a, b| a.total_cmp(b));
        // The median tells which to leave out; the mean of the rest is the
        // steadier figure.
        let limit = 9.0 * *median / MEDIAN_SQUARE;
        let (mut sum, mut n) = (0.0, 0.0);
        for x in held.iter().filter(|x| **x <= limit) {
            sum += x;
            n += 1.0;
        }
        self.r = (sum / n / MEAN_SQUARE_WITHIN_3)
            .max(R_FLOOR)
            .max(self.coarse());
    }

    /// Notes how far a reading's offset is from the last's: stamps with a
    /// coarse tick give no offsets closer together than that, unless they
    /// are the same.
    fn learn_tick(&mut self, offset_ns: f64) {
        let apart = abs(offset_ns - self.last_offset);
        self.last_offset = offset_ns;
        if self.count % DIFFERENCES as u64 == 0 {
            self.tick = [f64::INFINITY, self.tick[0]];
        }
        if apart > 0.0 {
            self.tick[0] = self.tick[0].min(apart);
        }
    }

    /// The variance of a reading for the tick alone, ns². With offsets that
    /// are most often the same, the second differences are 0 and say
    /// nothing. For fine stamps this is next to nothing.
    fn coarse(&self) -> f64 {
        let tick = self.tick[0].min(self.tick[1]);
        if tick.is_finite() {
            // An even spread over one tick.
            tick * tick / 12.0
        } else {
            0.0
        }
    }

    /// Whether a reading at `u`, `dt` after the last, is to be used.
    fn judge(&mut self, u: f64, dt: f64) -> Verdict {
        if self.count < 4 && self.seen == 0 {
            // The second reading: there is no rate to hold it against.
            return Verdict::Use;
        }
        let mut by = self.filters[self.chosen];
        by.predict(dt);
        let nu = u - by.theta;
        if sq(nu) <= sq(self.cfg.gate_sigma) * (by.p[0][0] + self.r) {
            self.gated_run = 0;
            return Verdict::Use;
        }
        if self.gated_run > 0 && (nu > 0.0) != (self.run_first > 0.0) {
            // On the other side: not one move.
            self.gated_run = 0;
        }
        self.gated_run += 1;
        if self.gated_run == 1 {
            self.run_first = nu;
            self.run_s = 0.0;
        } else {
            self.run_s += dt;
        }
        if self.gated_run >= self.cfg.gate_max_run.max(2) {
            self.gated_run = 0;
            return Verdict::Moved((nu - self.run_first) / self.run_s);
        }
        self.gated += 1;
        Verdict::PassOver
    }
}

impl Servo for AdaptiveServo {
    fn sample(&mut self, s: &Sample) -> Decision {
        // Past what a count of nanoseconds holds, it is no clock's, and its
        // square need not be a number.
        if !s.is_finite() || abs(s.offset_ns) > i64::MAX as f64 {
            self.rejected += 1;
            return self.hold(ServoState::Unlocked);
        }
        if s.source != self.source && self.count == 0 {
            self.source = s.source;
            self.r = Self::default_r(&self.cfg, s.source);
        }
        if self.count == 0 {
            self.start(s);
            return self.hold(ServoState::Unlocked);
        }
        let dt_ns = (s.local_ns.saturating_sub(self.last_local)) as f64 - self.stepped_ns;
        if dt_ns.is_nan() || dt_ns <= 0.0 {
            // A sample from the past, or a clock stepped by someone else.
            self.start(s);
            return self.hold(ServoState::Unlocked);
        }
        let dt = dt_ns * 1e-9;
        self.last_local = s.local_ns;
        self.stepped_ns = 0.0;
        // The phase this servo put in over the interval.
        self.control += (self.freq - self.freq0) * dt;
        let u = s.offset_ns - self.control;
        self.count += 1;
        self.learn_tick(s.offset_ns);
        self.learn_r(u, dt);
        self.u1 = self.u2;
        self.u2 = u;
        self.dt1 = dt;

        let verdict = self.judge(u, dt);
        let alpha = (dt / self.cfg.select_time_s.max(dt)).min(MOST_WEIGHT);
        let r = self.r;
        let first = self.count == 2;
        for f in self.filters.iter_mut() {
            f.predict(dt);
            let nu = u - f.theta;
            match verdict {
                Verdict::PassOver => continue,
                Verdict::Moved(rate) => {
                    // No filter foresees a jump: it says nothing of which
                    // is the better one.
                    f.moved(nu, rate);
                }
                Verdict::Use if first => f.err = nu * nu,
                Verdict::Use => f.err += alpha * (nu * nu - f.err),
            }
            f.update(nu, r);
        }
        if self.count > 3 {
            let mut best = 0;
            for (i, f) in self.filters.iter().enumerate() {
                if f.err < self.filters[best].err {
                    best = i;
                }
            }
            if self.warned_s > 0.0 {
                let q = 3.0 * sq(1e9 * self.cfg.warned_rwfm_adev_1s);
                while best + 1 < FILTERS && self.filters[best].q < q {
                    best += 1;
                }
            }
            self.chosen = best;
        }
        self.warned_s = (self.warned_s - dt).max(0.0);
        let f = self.filters[self.chosen];
        let mut offset = f.theta + self.control;

        let steps = self.cfg.steps;
        let mut state = ServoState::Locked;
        let mut step_ns = 0.0;
        let big_first = first
            && steps.first_step_threshold_ns > 0.0
            && abs(offset) > steps.first_step_threshold_ns;
        let big_later =
            !first && steps.step_threshold_ns > 0.0 && abs(offset) > steps.step_threshold_ns;
        if big_first || big_later {
            state = ServoState::Jump;
            step_ns = -offset;
            self.control += step_ns;
            self.stepped_ns = step_ns;
            offset = 0.0;
        }
        let tau = (self.cfg.steer_intervals * self.interval_s).max(1e-6);
        let m = steps.max_freq_ppb;
        self.freq = (self.freq0 - f.omega - offset / tau).clamp(-m, m);
        Decision {
            state,
            freq_ppb: self.freq,
            step_ns,
        }
    }

    fn set_interval(&mut self, interval_s: f64) {
        if interval_s > 0.0 {
            self.interval_s = interval_s;
        }
    }

    fn expect_change(&mut self) {
        self.warned_s = self.cfg.warned_for_s;
    }

    fn reset(&mut self) {
        self.count = 0;
        self.warned_s = 0.0;
        self.r = Self::default_r(&self.cfg, self.source);
    }

    fn freq_ppb(&self) -> f64 {
        self.freq
    }

    fn holdover_freq_ppb(&self) -> f64 {
        if self.count < 2 {
            return self.freq;
        }
        let m = self.cfg.steps.max_freq_ppb;
        (self.freq0 - self.filters[self.chosen].omega).clamp(-m, m)
    }

    fn enter_holdover(&mut self) -> f64 {
        self.freq = self.holdover_freq_ppb();
        self.freq
    }

    fn estimate(&self) -> Option<Estimate> {
        if self.count == 0 {
            return None;
        }
        let f = &self.filters[self.chosen];
        Some(Estimate {
            offset_ns: f.theta + self.control,
            freq_error_ppb: f.omega + (self.freq - self.freq0),
            offset_std_ns: Some(sqrt(f.p[0][0])),
            freq_std_ppb: Some(sqrt(f.p[1][1])),
        })
    }

    fn uncertainty(&self, elapsed_s: f64) -> Option<f64> {
        if self.count < 2 {
            return None;
        }
        // The clock may wander more than the filter followed says, as the
        // choice is made on a short time: the next one's wander is stated.
        let next = (self.chosen + 1).min(FILTERS - 1);
        Some(sqrt(
            self.filters[self.chosen].variance_after(elapsed_s.max(0.0), self.filters[next].q),
        ))
    }

    fn kind(&self) -> ServoKind {
        ServoKind::Adaptive
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::sim::Rng;

    fn servo() -> AdaptiveServo {
        let mut s = AdaptiveServo::new(AdaptiveConfig::default(), StampSource::Hardware, 0.0);
        s.set_interval(1.0);
        s
    }

    /// Runs a clock `fast_ppb` fast, `start_ns` ahead, with white reading
    /// noise and random-walk FM, for `n` one-second readings; returns the
    /// true offsets after each reading's decision.
    fn run(
        s: &mut AdaptiveServo,
        n: usize,
        fast_ppb: f64,
        start_ns: f64,
        noise: f64,
        rw: f64,
    ) -> Vec<f64> {
        let mut rng = Rng::new(9);
        let (mut theta, mut y, mut freq) = (start_ns, fast_ppb, 0.0);
        let mut out = Vec::new();
        for i in 0..n {
            let d = s.sample(&Sample {
                local_ns: i as i64 * 1_000_000_000,
                offset_ns: theta + noise * rng.gauss(),
                delay_ns: None,
                source: StampSource::Hardware,
            });
            if d.state == ServoState::Jump {
                theta += d.step_ns;
            }
            freq = d.freq_ppb;
            theta += y + freq;
            y += rw * rng.gauss();
            out.push(theta);
        }
        let _ = freq;
        out
    }

    #[test]
    fn steps_then_learns_the_frequency() {
        let mut s = servo();
        let th = run(&mut s, 60, 25_000.0, 400_000.0, 0.0, 0.0);
        assert!(th[1].abs() < 1.0, "stepped and slewed at once: {}", th[1]);
        assert!(th[59].abs() < 1.0, "{}", th[59]);
        assert!((s.freq_ppb() + 25_000.0).abs() < 0.1, "{}", s.freq_ppb());
        assert!(s.uncertainty(1000.0).unwrap() > s.uncertainty(10.0).unwrap());
    }

    #[test]
    fn learns_the_reading_noise_and_a_quiet_clock() {
        let mut s = servo();
        run(&mut s, 2000, 1_000.0, 0.0, 18.0, 0.0);
        let sd = s.measurement_std_ns();
        assert!((sd - 18.0).abs() < 3.0, "{sd}");
        // A clock that does not wander: one of the two quietest models.
        assert!(
            s.chosen_rwfm_adev_1s() < 2.5e-11,
            "{}",
            s.chosen_rwfm_adev_1s()
        );
    }

    #[test]
    fn follows_a_clock_that_wanders() {
        let mut s = servo();
        // 1.75 × 10⁻⁹ at 1 s: a random walk of √3 × 1.75 ppb per second.
        run(&mut s, 2000, 1_000.0, 0.0, 18.0, 3.0_f64.sqrt() * 1.75);
        let a = s.chosen_rwfm_adev_1s();
        assert!((2e-10..2e-8).contains(&a), "{a}");
    }

    #[test]
    fn a_rogue_reading_is_passed_over_but_a_real_move_is_followed() {
        let mut s = servo();
        let mut rng = Rng::new(4);
        let mut theta = 0.0;
        let mut out = |s: &mut AdaptiveServo, i: i64, extra: f64, theta: &mut f64| {
            let d = s.sample(&Sample {
                local_ns: i * 1_000_000_000,
                offset_ns: *theta + extra + 10.0 * rng.gauss(),
                delay_ns: None,
                source: StampSource::Hardware,
            });
            *theta += d.freq_ppb;
        };
        for i in 0..200 {
            out(&mut s, i, 0.0, &mut theta);
        }
        out(&mut s, 200, 5_000.0, &mut theta);
        assert_eq!(s.gated(), 1);
        assert!(theta.abs() < 60.0, "{theta}");
        // A real 2 µs move of the reference: followed after the gate's run.
        for i in 201..260 {
            out(&mut s, i, 2_000.0, &mut theta);
        }
        assert!((theta + 2_000.0).abs() < 60.0, "{theta}");
    }

    /// A rate that moves 80 ppb over six seconds: followed more closely with
    /// the warning than without, and no differently before it.
    #[test]
    fn a_warning_makes_it_follow_a_change_of_rate_sooner() {
        let worst = |warn: bool| {
            let mut s = servo();
            let mut rng = Rng::new(11);
            let (mut theta, mut y) = (0.0_f64, 0.0);
            let mut worst = 0.0_f64;
            for i in 0..330 {
                if warn && (300..305).contains(&i) {
                    s.expect_change();
                }
                let d = s.sample(&Sample {
                    local_ns: i * 1_000_000_000,
                    offset_ns: theta + 18.0 * rng.gauss(),
                    delay_ns: None,
                    source: StampSource::Hardware,
                });
                if (302..308).contains(&i) {
                    y -= 80.0 / 6.0;
                }
                theta += y + d.freq_ppb;
                if i >= 300 {
                    worst = worst.max(theta.abs());
                }
            }
            worst
        };
        let (warned, not) = (worst(true), worst(false));
        assert!(warned < 0.75 * not, "warned {warned}, not {not}");
    }

    #[test]
    fn holdover_keeps_the_learnt_rate() {
        let mut s = servo();
        run(&mut s, 300, 12_345.0, 0.0, 5.0, 0.0);
        let h = s.enter_holdover();
        assert!((h + 12_345.0).abs() < 0.5, "{h}");
        assert_eq!(s.freq_ppb(), h);
        assert_eq!(s.kind(), ServoKind::Adaptive);
    }

    /// The true offsets of a clock 15 ppm fast that wanders as a Raspberry
    /// Pi's does, read once an interval with 18 ns of noise and what
    /// `extra` adds, under `s`.
    fn loop_with(
        s: &mut dyn Servo,
        n: usize,
        dt: f64,
        seed: u64,
        mut extra: impl FnMut(usize, &mut Rng) -> f64,
    ) -> Vec<f64> {
        let (mut clock, mut read) = (Rng::new(seed), Rng::new(seed ^ 999));
        s.set_interval(dt);
        let (mut theta, mut y, mut freq, mut stepped) = (300.0, 15_000.0, 0.0, 0.0);
        let mut out = Vec::new();
        for k in 0..n {
            let noise = 18.0 * read.gauss() + extra(k, &mut read);
            let d = s.sample(&Sample {
                local_ns: (k as f64 * dt * 1e9 + stepped) as i64,
                offset_ns: theta + noise,
                delay_ns: None,
                source: StampSource::Hardware,
            });
            theta += d.step_ns;
            stepped += d.step_ns;
            freq = if d.freq_ppb.is_finite() {
                d.freq_ppb
            } else {
                freq
            };
            out.push(theta);
            theta += (y + freq) * dt;
            y += 1.75 * 3.0_f64.sqrt() * dt.sqrt() * clock.gauss();
        }
        out
    }

    fn rms(x: &[f64]) -> f64 {
        (x.iter().map(|v| v * v).sum::<f64>() / x.len() as f64).sqrt()
    }

    /// The Kalman servo with this clock's model, to be held against.
    fn kalman() -> crate::KalmanServo {
        crate::KalmanServo::new(
            crate::KalmanConfig {
                wfm_adev_1s: 1e-9,
                rwfm_adev_1s: 3e-9,
                ..Default::default()
            },
            StampSource::Hardware,
            0.0,
        )
    }

    /// Outliers now and then, for good: they must not widen the gate that
    /// keeps them out. (Before, 2 % of 1 µs gave 52 ns RMS where the Kalman
    /// servo has 18, and of 10 µs 156.)
    #[test]
    fn repeated_outliers_do_not_open_the_gate() {
        for (share, size, dt) in [
            (0.02, 5e2, 1.0),
            (0.02, 1e3, 1.0),
            (0.02, 1e4, 1.0),
            (0.05, 1e3, 0.125),
            (0.05, 1e6, 1.0),
        ] {
            let mut worst: f64 = 0.0;
            for seed in 0..4 {
                let run = |s: &mut dyn Servo| {
                    let o = loop_with(s, 4_000, dt, seed, |k, r| {
                        let hit = r.chance(share);
                        if k > 300 && hit {
                            size
                        } else {
                            0.0
                        }
                    });
                    rms(&o[1_000..])
                };
                let (a, k) = (run(&mut servo()), run(&mut kalman()));
                worst = worst.max(a / k);
            }
            assert!(
                worst < 1.3,
                "{share} of {size} ns at {dt} s: {worst} times the Kalman servo's"
            );
        }
    }

    /// A few bad readings in a row are not a move of the clock, and leave
    /// nothing behind. (Before, the fourth was taken whole: 45 µs off, and
    /// a quarter of an hour to be back within 200 ns.)
    #[test]
    fn a_run_of_outliers_is_passed_over() {
        for run in 1..=6 {
            for (size, seed) in [5e2, 1e3, 1e4, 1e6]
                .into_iter()
                .flat_map(|z| [(z, 1), (z, 2), (z, 3)])
            {
                let mut s = servo();
                let o = loop_with(&mut s, 2_000, 1.0, seed, |k, _| {
                    if (1_500..1_500 + run).contains(&k) {
                        size
                    } else {
                        0.0
                    }
                });
                let worst = o[1_500..].iter().fold(0.0_f64, |a, x| a.max(x.abs()));
                assert!(worst < 200.0, "{run} readings {size} ns off: {worst} ns");
            }
        }
    }

    /// An outlier before the servo has settled. (Before, no gate for the
    /// first 20 readings: one of 1 ms at the fifth cost 270 to 485 µs for a
    /// minute.)
    #[test]
    fn an_early_outlier_is_passed_over() {
        for at in 3..25 {
            for seed in 0..4 {
                let mut s = servo();
                let o = loop_with(
                    &mut s,
                    200,
                    1.0,
                    seed,
                    |k, _| {
                        if k == at {
                            1e6
                        } else {
                            0.0
                        }
                    },
                );
                let worst = o[at..].iter().fold(0.0_f64, |a, x| a.max(x.abs()));
                assert!(worst < 400.0, "at reading {at}: {worst} ns");
            }
        }
    }

    /// Good readings at the start are all used: a filter chosen on a few
    /// of them is too sure of its rate to say which are good.
    #[test]
    fn no_good_reading_is_passed_over_at_the_start() {
        let mut passed = 0;
        for seed in 0..400 {
            let mut s = servo();
            loop_with(&mut s, 20, 0.25, seed, |_, _| 0.0);
            passed += s.gated();
        }
        assert!(passed <= 4, "{passed} of 8000");
    }

    /// A real step of the reference is followed, by a slew, and leaves the
    /// learnt rate as it was; so is a real jump of the rate.
    #[test]
    fn a_real_step_and_a_real_jump_of_the_rate_are_followed() {
        let mut s = servo();
        let o = loop_with(&mut s, 700, 1.0, 5, |k, _| if k >= 500 { 1e5 } else { 0.0 });
        // The reading is 100 µs up for good: the clock goes 100 µs down.
        assert!((o[530] + 1e5).abs() < 200.0, "{}", o[530]);
        // A clock whose rate jumps by 2 ppm at once.
        let (mut s, mut rng) = (servo(), Rng::new(3));
        let (mut theta, mut y, mut worst_late) = (0.0, 1_000.0, 0.0_f64);
        for i in 0..400 {
            if i == 300 {
                y += 2_000.0;
            }
            let d = s.sample(&Sample {
                local_ns: i * 1_000_000_000,
                offset_ns: theta + 18.0 * rng.gauss(),
                delay_ns: None,
                source: StampSource::Hardware,
            });
            theta += y + d.freq_ppb;
            if i >= 320 {
                worst_late = worst_late.max(theta.abs());
            }
        }
        assert!(worst_late < 200.0, "{worst_late}");
    }

    /// Runs of bad readings that rise, as while a queue fills, or that are
    /// of any size: shorter than eight they are never taken for a move of
    /// the clock. (With a rule that took three in proportion for a jump of
    /// the rate, 18, 36 and 54 µs moved it by 198 µs.) What gets in is a
    /// first one or two near the gate, and that costs microseconds.
    #[test]
    fn rising_and_uneven_runs_are_passed_over() {
        let mut worst: f64 = 0.0;
        for dt in [1.0, 0.125] {
            for size in [90.0, 180.0, 540.0, 1.8e3, 1.8e4] {
                for run in 2..=7 {
                    for (rises, seed) in [(true, 1), (true, 2), (false, 3), (false, 4)] {
                        let mut s = servo();
                        let o = loop_with(&mut s, 600, dt, seed, |k, r| {
                            let shape = r.gauss().abs() + 0.3;
                            match k.checked_sub(400) {
                                Some(j) if j < run && rises => size * (j + 1) as f64,
                                Some(j) if j < run => size * shape,
                                _ => 0.0,
                            }
                        });
                        worst = o[400..].iter().fold(worst, |a, x| a.max(x.abs()));
                    }
                }
            }
        }
        assert!(worst < 4_000.0, "{worst} ns");
    }

    /// Bad readings on either side in turn are not one move of the clock,
    /// however many.
    #[test]
    fn a_run_on_both_sides_is_no_step() {
        let mut s = servo();
        let o = loop_with(&mut s, 600, 1.0, 1, |k, _| match k.checked_sub(400) {
            Some(j) if j < 12 => 1e6 * [1.0, -1.0][j % 2],
            _ => 0.0,
        });
        let worst = o[400..].iter().fold(0.0_f64, |a, x| a.max(x.abs()));
        assert!(worst < 500.0, "{worst} ns");
    }

    /// An offset no clock can have does not spoil the servo.
    #[test]
    fn an_absurd_offset_is_refused() {
        for offset_ns in [1e160, -1e300, 1e30] {
            let mut s = servo();
            for k in 0..40 {
                let d = s.sample(&Sample {
                    local_ns: k * 1_000_000_000,
                    offset_ns: if k % 7 == 3 { offset_ns } else { 5.0 },
                    delay_ns: None,
                    source: StampSource::Hardware,
                });
                assert!(d.freq_ppb.is_finite() && d.freq_ppb.abs() < 1e4, "{d:?}");
            }
        }
    }

    /// Stamps with a coarse tick give the same offset again and again: the
    /// second differences are mostly 0, and the noise is the tick's, not
    /// none. (Before, half the readings were gated, and the error was twice
    /// the Kalman servo's or more.)
    #[test]
    fn coarse_stamps_are_not_taken_for_perfect_ones() {
        for (tick, dt) in [(8.0, 0.125), (40.0, 1.0), (1_000.0, 0.125), (1_000.0, 1.0)] {
            let run = |s: &mut dyn Servo| {
                let (mut clock, mut read) = (Rng::new(7), Rng::new(8));
                s.set_interval(dt);
                let (mut theta, mut y, mut sum) = (0.0_f64, 500.0, 0.0);
                for k in 0..4_000 {
                    let read_at = theta + 0.1 * tick * read.gauss();
                    let d = s.sample(&Sample {
                        local_ns: (k as f64 * dt * 1e9) as i64,
                        offset_ns: (read_at / tick).round() * tick,
                        delay_ns: None,
                        source: StampSource::Hardware,
                    });
                    theta += (y + d.freq_ppb) * dt;
                    y += 1.75 * 3.0_f64.sqrt() * dt.sqrt() * clock.gauss();
                    if k >= 1_000 {
                        sum += theta * theta;
                    }
                }
                (sum / 3_000.0_f64).sqrt()
            };
            let mut s = servo();
            let (a, k) = (run(&mut s), run(&mut kalman()));
            assert!(s.gated() < 40, "{tick} ns at {dt} s: {} gated", s.gated());
            assert!(a < 1.25 * k, "{tick} ns at {dt} s: {a} against {k}");
        }
    }

    /// The bound stated in holdover covers the error, whatever the clock's
    /// wander: three standard deviations hold 98 % of the time or more.
    #[test]
    fn the_holdover_bound_holds() {
        for (rw, wfm) in [(0.01, 0.0), (0.3, 0.3), (1.75, 0.0), (3.0, 1.0)] {
            let (mut held, runs) = (0, 300);
            for seed in 0..runs {
                let (mut clock, mut read) = (Rng::new(seed), Rng::new(seed ^ 777));
                let mut s = servo();
                let (mut theta, mut y, mut freq) = (0.0, 0.0, 0.0);
                let mut run = |theta: &mut f64, freq: f64| {
                    *theta += y + freq + wfm * clock.gauss();
                    y += rw * 3.0_f64.sqrt() * clock.gauss();
                };
                for k in 0..600 {
                    if k > 0 {
                        run(&mut theta, freq);
                    }
                    freq = s
                        .sample(&Sample {
                            local_ns: k * 1_000_000_000,
                            offset_ns: theta + 18.0 * read.gauss(),
                            delay_ns: None,
                            source: StampSource::Hardware,
                        })
                        .freq_ppb;
                }
                let start = s.estimate().unwrap().offset_ns;
                freq = s.enter_holdover();
                for _ in 0..600 {
                    run(&mut theta, freq);
                }
                if (theta - start).abs() <= 3.0 * s.uncertainty(600.0).unwrap() {
                    held += 1;
                }
            }
            assert!(
                held * 100 >= 98 * runs,
                "wander {rw}, {wfm}: {held} of {runs}"
            );
        }
    }

    /// Readings far apart: the choice of filter must not hang on one of
    /// them. (Before, at 256 s: twice the Kalman servo's RMS.)
    #[test]
    fn long_intervals_are_steered_as_well_as_the_kalman_servo_does() {
        for dt in [32.0, 64.0, 256.0] {
            let (mut a, mut k) = (0.0, 0.0);
            for seed in 0..6 {
                a += rms(&loop_with(&mut servo(), 1_500, dt, seed, |_, _| 0.0)[200..]);
                k += rms(&loop_with(&mut kalman(), 1_500, dt, seed, |_, _| 0.0)[200..]);
            }
            assert!(a < 1.25 * k, "{dt} s: {a} against {k}");
        }
    }

    #[test]
    fn a_nan_is_refused() {
        let mut s = servo();
        let d = s.sample(&Sample {
            local_ns: 0,
            offset_ns: f64::NAN,
            delay_ns: None,
            source: StampSource::Hardware,
        });
        assert_eq!(d.state, ServoState::Unlocked);
        assert_eq!(s.rejected(), 1);
        assert!(s.estimate().is_none());
    }
}
