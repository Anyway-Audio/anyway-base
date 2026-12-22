// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The default servo: a Kalman filter on the clock's offset and frequency,
//! steering the frequency so the offset decays over a set time.
//!
//! Design references: the Rust PTP study (section 5.3), the textbook
//! two-state clock model (white and random-walk frequency noise, whose
//! process noise follows from the oscillator's Allan deviation), and the
//! published design of Statime's Kalman filter (`statime/src/filters/
//! kalman.rs`, Apache-2.0 OR MIT, and Tweede golf's note on estimating
//! measurement noise for clock-steering Kalman filters). The ideas taken
//! from Statime are a Kalman filter in place of PI, a measurement noise
//! estimated from the data, and steering from the filtered state; the
//! code here is written new and copies none of theirs.
//!
//! The model (seconds `t`, nanoseconds, ppb):
//!
//! * state `x = [theta, omega]`: local minus leader (ns), and how much
//!   faster the local clock runs (ppb, with the adjustment set now);
//! * `theta' = theta + omega * dt`; `omega' = omega` plus noise;
//! * process noise for white FM `q1` (ns²/s) and random-walk FM `q2`
//!   (ppb²/s): `Q = [[q1 dt + q2 dt³/3, q2 dt²/2], [q2 dt²/2, q2 dt]]`,
//!   with `q1 = (1e9 σ_wfm(1 s))²` and `q2 = 3 (1e9 σ_rwfm(1 s))²`;
//! * measurement `z = theta + v`, `v` of variance `R`.
//!
//! What it adds to a plain filter:
//!
//! * `R` is estimated from the innovations (`E[ν²] = P_θθ + R`), so no
//!   tuning per NIC or network is needed;
//! * an innovation beyond `gate_sigma` standard deviations is not used
//!   (packet delay variation, a rogue sample);
//! * a two-sided CUSUM of the clipped, normalised innovations tells a real
//!   change (a leader step, a path change, a frequency moving faster than
//!   modelled: a temperature step) from noise: eight far-off samples in a
//!   row, or a steady one-sigma bias for about 56. Then the offset's and
//!   the frequency's variances are widened by what was seen, the process
//!   noise is raised fourfold (relaxing back over about 512 samples), and
//!   the filter follows, or steps if the step policy says so;
//! * the variance it holds is the uncertainty to announce, and in holdover
//!   it grows as the model says ([`Servo::uncertainty`]), with the
//!   frequency's variance taken as the larger of the filter's and the
//!   frequency estimate's own scatter (packet delay variation through the
//!   delay median is not white noise, and the filter alone would be too
//!   sure of the frequency).

use crate::math::{abs, sqrt};
use crate::{
    Decision, Estimate, Filtered, Sample, Servo, ServoKind, ServoState, StampSource, StepPolicy,
};

/// The Kalman servo's settings.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct KalmanConfig {
    /// Steps and the frequency limit (the same as the PI servo's).
    pub steps: StepPolicy,
    /// The local oscillator's white frequency noise, as its Allan deviation
    /// at 1 s (a fraction). A starting value; the process noise adapts.
    pub wfm_adev_1s: f64,
    /// The local oscillator's random-walk frequency noise, as its Allan
    /// deviation at 1 s (a fraction). A starting value; it adapts.
    pub rwfm_adev_1s: f64,
    /// Scale the process noise from the innovations (on by default).
    pub adapt_process_noise: bool,
    /// The measurement noise to start from, one standard deviation in ns;
    /// `None` for the stamp source's default (20 ns hardware and PPS, 5 µs
    /// software). It adapts.
    pub measurement_std_ns: Option<f64>,
    /// Innovations beyond this many standard deviations are not used.
    pub gate_sigma: f64,
    /// The level at which the CUSUM of normalised innovations (each
    /// clipped to `gate_sigma`, less a slack of 0.5) calls a real change:
    /// 28 is eight far-off samples in a row, or a steady bias of one
    /// standard deviation for about 56.
    pub change_threshold: f64,
    /// The time over which an offset is steered out, in sync intervals.
    pub steer_intervals: f64,
    /// The uncertainty of the frequency before the first estimate, ppb.
    pub initial_freq_std_ppb: f64,
    /// The samples' noise is not known beforehand (NTP's: microseconds on
    /// a LAN, milliseconds from a public server), so learn it both ways,
    /// quickly:
    ///
    /// * from samples outside the gate too, each held to the gate. Without
    ///   this a servo that assumes too little throws out sample after
    ///   sample and never finds out why.
    /// * down as well: when the samples come much closer to the prediction
    ///   than the noise assumed would have them (over about
    ///   `QUIET_SAMPLES`), it is halved. A noise once told or learnt too
    ///   large would otherwise make it sluggish for hundreds of samples.
    ///
    /// Off for PTP and a PHC, whose stamps' noise is known well enough:
    /// there it makes the servo slower after a real change.
    pub unknown_noise: bool,
}

impl KalmanConfig {
    /// The settings for an NTP client: polls of 16 s to 1024 s, and noise
    /// not known beforehand. The oscillator model is the caller's to set,
    /// and [`Servo::set_measurement_std`] is worth calling with the jitter
    /// of the first burst.
    ///
    /// What it cannot do: tell a lie that never changes from the truth. If
    /// every sample is 10 ms off from some moment, it follows within
    /// some ten samples, as any servo must. Samples that are 10 ms off one time
    /// in ten are thrown out, but raise the noise it assumes: at 1024 s
    /// polls the error grows from 0.21 to 0.44 ms RMS, at 64 s from 23 to
    /// 28 µs (simulated). Choosing whom to believe is the NTP client's
    /// work, before the servo.
    pub fn ntp() -> Self {
        KalmanConfig {
            steer_intervals: 2.0,
            unknown_noise: true,
            ..KalmanConfig::default()
        }
    }
}

impl Default for KalmanConfig {
    fn default() -> Self {
        KalmanConfig {
            steps: StepPolicy::default(),
            wfm_adev_1s: 3e-10,
            rwfm_adev_1s: 3e-11,
            adapt_process_noise: true,
            measurement_std_ns: None,
            gate_sigma: 4.0,
            change_threshold: 28.0,
            steer_intervals: 4.0,
            initial_freq_std_ppb: 100_000.0,
            unknown_noise: false,
        }
    }
}

/// The smallest measurement variance it will believe, ns² (0.5 ns).
const R_FLOOR: f64 = 0.25;
/// The most the process noise is raised to, as a multiple of the
/// configured.
const Q_SCALE_MAX: f64 = 1e4;
/// With `unknown_noise`: the noise is halved when the squared prediction
/// error, over what it is expected to be, averages less than this ...
const QUIET_SHARE: f64 = 0.5;
/// ... over about this many samples.
/// Over 8 it halves too readily when the noise has heavy tails, and then
/// states less uncertainty than it has.
const QUIET_SAMPLES: f64 = 16.0;
/// The CUSUM's slack, in standard deviations.
const CUSUM_SLACK: f64 = 0.5;
/// A filtered sample ([`Servo::set_filtered`]) more than so many standard
/// deviations from the state is news: it and the next few, up to
/// [`FILTERED_TAKEN`], are taken as they are. In simulations with a PTP
/// follower fewer deviations made a steady clock less smooth, and more
/// followed a slewed leader later.
const FILTERED_NEWS: f64 = 6.0;
const FILTERED_TAKEN: u32 = 8;
/// While they are, an offset more than so many of its own standard
/// deviations is steered out in so many intervals.
const FILTERED_FAR: f64 = 2.0;
const FILTERED_STEER_INTERVALS: f64 = 1.5;
/// A filter's output hardly changes from one sample to the next, being of
/// mostly the same measurements, so each rate counts for one in so many.
const FILTERED_SHARED: f64 = 16.0;

/// The Kalman servo. See the module documentation.
#[derive(Clone, Debug)]
pub struct KalmanServo {
    cfg: KalmanConfig,
    source: StampSource,
    interval_s: f64,
    /// The frequency adjustment set now, ppb (positive = faster).
    freq: f64,
    started: bool,
    theta: f64,
    omega: f64,
    p: [[f64; 2]; 2],
    r: f64,
    q_scale: f64,
    count: u64,
    first_update: bool,
    last_local: i64,
    /// Steps asked for since `last_local`, ns, to take out of the next dt.
    stepped_ns: f64,
    cusum_hi: f64,
    cusum_lo: f64,
    hi_len: u32,
    lo_len: u32,
    bias: f64,
    /// The average that [`QUIET_SHARE`] is held against; 1 is as expected.
    share: f64,
    /// The noise the caller measured, one standard deviation, ns.
    told: Option<f64>,
    /// See [`Servo::set_filtered`].
    filtered: Option<Filtered>,
    /// Filtered samples still to be taken as they are.
    news_for: u32,
    /// The errors stated of the last sample's offset, ns, and rate, ppb, if
    /// it was a filtered one: they are the same way off for many samples in
    /// a row, so the filter cannot average them away, nor see them.
    stated: (f64, f64),
    gated: u64,
    rejected: u64,
    /// The measurement variance it started from, ns²: the floor of the
    /// estimate is a hundredth of it.
    r_config: f64,
    /// A slow average of the free oscillator's estimated frequency, and
    /// the variance of the estimate around it (ppb, ppb²).
    y_mean: f64,
    y_var: f64,
}

impl KalmanServo {
    /// A servo for stamps from `source`, with the frequency now set on the
    /// clock (`current_freq_ppb`).
    pub fn new(cfg: KalmanConfig, source: StampSource, current_freq_ppb: f64) -> Self {
        KalmanServo {
            cfg,
            source,
            interval_s: 1.0,
            freq: current_freq_ppb,
            started: false,
            theta: 0.0,
            omega: 0.0,
            p: [[0.0; 2]; 2],
            r: Self::default_r(&cfg, source),
            q_scale: 1.0,
            count: 0,
            first_update: true,
            last_local: 0,
            stepped_ns: 0.0,
            cusum_hi: 0.0,
            cusum_lo: 0.0,
            hi_len: 0,
            lo_len: 0,
            bias: 0.0,
            share: 1.0,
            told: None,
            filtered: None,
            news_for: 0,
            stated: (0.0, 0.0),
            gated: 0,
            rejected: 0,
            r_config: Self::default_r(&cfg, source),
            y_mean: 0.0,
            y_var: 0.0,
        }
    }

    fn default_r(cfg: &KalmanConfig, source: StampSource) -> f64 {
        let sd = cfg.measurement_std_ns.unwrap_or(match source {
            StampSource::Hardware | StampSource::Pps => 20.0,
            StampSource::Software | StampSource::Unknown => 5_000.0,
        });
        (sd * sd).max(R_FLOOR)
    }

    /// The measurement variance to start from: what the caller measured, or
    /// the stamp source's.
    fn first_r(&self) -> f64 {
        self.told.map_or(self.r_config, |sd| sq(sd).max(R_FLOOR))
    }

    /// The measurement noise it believes now, one standard deviation, ns.
    pub fn measurement_std_ns(&self) -> f64 {
        sqrt(self.r)
    }

    /// The process-noise scale it has adapted to (1 = as configured).
    pub fn process_noise_scale(&self) -> f64 {
        self.q_scale
    }

    /// Samples not used because they fell outside the gate.
    pub fn gated(&self) -> u64 {
        self.gated
    }

    /// Samples refused because their offset or delay was not a finite
    /// number (NaN or infinite).
    pub fn rejected(&self) -> u64 {
        self.rejected
    }

    /// The lowest measurement variance the estimate may reach, ns².
    fn r_floor(&self) -> f64 {
        (self.r_config / 100.0).max(R_FLOOR)
    }

    fn q(&self, dt: f64) -> [[f64; 2]; 2] {
        let q1 = sq(1e9 * self.cfg.wfm_adev_1s) * self.q_scale;
        let q2 = 3.0 * sq(1e9 * self.cfg.rwfm_adev_1s) * self.q_scale;
        [
            [q1 * dt + q2 * dt * dt * dt / 3.0, q2 * dt * dt / 2.0],
            [q2 * dt * dt / 2.0, q2 * dt],
        ]
    }

    fn predict(&mut self, dt: f64) {
        self.theta += self.omega * dt;
        let p = self.p;
        let q = self.q(dt);
        let p00 = p[0][0] + 2.0 * dt * p[0][1] + dt * dt * p[1][1] + q[0][0];
        let p01 = p[0][1] + dt * p[1][1] + q[0][1];
        let p11 = p[1][1] + q[1][1];
        self.p = [[p00, p01], [p01, p11]];
    }

    fn update(&mut self, nu: f64) {
        let p = self.p;
        let s = p[0][0] + self.r;
        let k0 = p[0][0] / s;
        let k1 = p[0][1] / s;
        self.theta += k0 * nu;
        self.omega += k1 * nu;
        // Joseph form, kept symmetric and positive.
        let a = 1.0 - k0;
        let p00 = a * a * p[0][0] + k0 * k0 * self.r;
        let p01 = a * (p[0][1] - k1 * p[0][0]) + k0 * k1 * self.r;
        let p11 = p[1][1] - 2.0 * k1 * p[0][1] + k1 * k1 * p[0][0] + k1 * k1 * self.r;
        self.p = [[p00.max(0.0), p01], [p01, p11.max(1e-12)]];
    }

    /// Whether a filtered sample says something the state does not hold: the
    /// first one, or an offset or a rate further from it than their errors
    /// explain. While it does not, the state is the better of the two, being
    /// of many samples: taking each as it is made the clock 10 to 45 times
    /// less steady from one second to the next.
    fn is_news(&self, s: &Sample, f: &Filtered) -> bool {
        let dt = (s.local_ns.saturating_sub(self.last_local) as f64 - self.stepped_ns) * 1e-9;
        if !self.started || dt <= 0.0 {
            return true;
        }
        let (offset, freq) = (sq(f.offset_std_ns), sq(f.freq_std_ppb));
        let moved = s.offset_ns - (self.theta + self.omega * dt);
        let turned = self.freq - f.freq_ppb - self.omega;
        sq(moved) > sq(FILTERED_NEWS) * (offset + self.p[0][0] + self.r)
            || sq(turned) > sq(FILTERED_NEWS) * (freq + self.p[1][1])
    }

    /// Takes a sample that is filtered already, and the rate that comes with
    /// it, as the state.
    fn take(&mut self, s: &Sample, f: Filtered) -> Decision {
        if !self.started {
            self.start(s);
        } else {
            self.count += 1;
        }
        self.last_local = s.local_ns;
        self.stepped_ns = 0.0;
        self.theta = s.offset_ns;
        self.omega = self.freq - f.freq_ppb;
        // The end of a line and its slope are off together.
        let (offset, freq) = (f.offset_std_ns, f.freq_std_ppb);
        self.p = [
            [sq(offset) + R_FLOOR, offset * freq],
            [offset * freq, sq(freq).max(1e-12)],
        ];
        self.cusum_hi = 0.0;
        self.cusum_lo = 0.0;
        self.hi_len = 0;
        self.lo_len = 0;
        self.scatter();
        let first = core::mem::take(&mut self.first_update);
        // An offset its own error does not explain is steered out sooner:
        // while the reference's rate goes on changing, the rate given is
        // always a little behind, and the offset it leaves is in
        // proportion to the time taken to steer it out.
        let intervals = if abs(self.theta) > FILTERED_FAR * offset {
            FILTERED_STEER_INTERVALS.min(self.cfg.steer_intervals)
        } else {
            self.cfg.steer_intervals
        };
        self.decide(first, true, intervals)
    }

    /// The scatter of the frequency estimate, for an honest holdover
    /// bound: packet delay variation filtered through the delay median
    /// is not white, so P can be more sure of the frequency than the
    /// estimate's own wandering says it should be.
    fn scatter(&mut self) {
        let y = self.omega - self.freq;
        if self.count <= 4 {
            self.y_mean = y;
            self.y_var = 0.0;
        } else {
            let a = 1.0 / ((self.count - 4) as f64).min(1024.0);
            self.y_mean += (y - self.y_mean) * a;
            self.y_var += (sq(y - self.y_mean) - self.y_var) * a;
        }
    }

    /// Steps on the same rules as the PI servo: at the first decision, and
    /// later on a confirmed change; then steers.
    fn decide(&mut self, first: bool, confirmed_change: bool, intervals: f64) -> Decision {
        let steps = self.cfg.steps;
        let mut state = ServoState::Locked;
        let mut step_ns = 0.0;
        let big_first = first
            && steps.first_step_threshold_ns > 0.0
            && abs(self.theta) > steps.first_step_threshold_ns;
        let big_later = (confirmed_change || first)
            && steps.step_threshold_ns > 0.0
            && abs(self.theta) > steps.step_threshold_ns;
        if big_first || big_later {
            state = ServoState::Jump;
            step_ns = -self.theta;
            self.theta = 0.0;
            self.stepped_ns = step_ns;
        }
        self.steer(state, step_ns, intervals)
    }

    /// The rate error measured by itself: `rate`, ppb, of variance `var`.
    fn update_rate(&mut self, rate: f64, var: f64) {
        let nu = rate - self.omega;
        let p = self.p;
        let s = p[1][1] + var;
        let (k0, k1) = (p[0][1] / s, p[1][1] / s);
        self.theta += k0 * nu;
        self.omega += k1 * nu;
        self.p = [
            [(p[0][0] - k0 * p[0][1]).max(0.0), p[0][1] * (1.0 - k1)],
            [p[0][1] * (1.0 - k1), (p[1][1] * (1.0 - k1)).max(1e-12)],
        ];
    }

    fn start(&mut self, s: &Sample) {
        self.started = true;
        self.theta = s.offset_ns;
        self.omega = 0.0;
        let f0 = self.cfg.initial_freq_std_ppb;
        self.p = [[self.r, 0.0], [0.0, f0 * f0]];
        self.count = 1;
        self.last_local = s.local_ns;
        self.stepped_ns = 0.0;
        self.cusum_hi = 0.0;
        self.cusum_lo = 0.0;
        self.hi_len = 0;
        self.lo_len = 0;
        self.bias = 0.0;
    }

    fn steer(&mut self, state: ServoState, step_ns: f64, intervals: f64) -> Decision {
        let tau = (intervals * self.interval_s).max(self.interval_s);
        let m = self.cfg.steps.max_freq_ppb;
        let target = self.freq - self.omega - self.theta / tau;
        let new = target.clamp(-m, m);
        self.omega += new - self.freq;
        self.freq = new;
        Decision {
            state,
            freq_ppb: new,
            step_ns,
        }
    }
}

fn sq(x: f64) -> f64 {
    x * x
}

impl Servo for KalmanServo {
    fn sample(&mut self, s: &Sample) -> Decision {
        if !s.is_finite() {
            // One NaN or infinity would poison the state for good: refuse
            // it, keep the frequency, count it.
            self.rejected += 1;
            return Decision {
                state: ServoState::Unlocked,
                freq_ppb: self.freq,
                step_ns: 0.0,
            };
        }
        if s.source != self.source && self.count == 0 {
            self.source = s.source;
            self.r_config = Self::default_r(&self.cfg, s.source);
            self.r = self.first_r();
        }
        let mut fuse = None;
        self.stated = (0.0, 0.0);
        if let Some(filtered) = self.filtered.take() {
            self.stated = (filtered.offset_std_ns, filtered.freq_std_ppb);
            if self.is_news(s, &filtered) {
                self.news_for = FILTERED_TAKEN;
            }
            if self.news_for > 0 {
                self.news_for -= 1;
                return self.take(s, filtered);
            }
            fuse = Some(filtered);
        }
        if !self.started {
            self.start(s);
            return Decision {
                state: ServoState::Unlocked,
                freq_ppb: self.freq,
                step_ns: 0.0,
            };
        }
        let dt_ns = (s.local_ns.saturating_sub(self.last_local)) as f64 - self.stepped_ns;
        if dt_ns.is_nan() || dt_ns <= 0.0 {
            // A sample from the past (or a clock stepped by someone else).
            self.start(s);
            return Decision {
                state: ServoState::Unlocked,
                freq_ppb: self.freq,
                step_ns: 0.0,
            };
        }
        self.last_local = s.local_ns;
        self.stepped_ns = 0.0;
        let dt = dt_ns * 1e-9;
        self.predict(dt);
        self.count += 1;
        if let Some(f) = fuse {
            let var = FILTERED_SHARED * sq(f.freq_std_ppb);
            self.update_rate(self.freq - f.freq_ppb, var);
        }

        let z = s.offset_ns;
        let nu = z - self.theta;
        let p_prior = self.p[0][0];
        let sv = p_prior + self.r;

        let g = self.cfg.gate_sigma;
        let u = nu / sqrt(sv);
        let uc = u.clamp(-g, g);
        let mut use_it = true;
        let mut confirmed_change = false;
        if self.count > 3 {
            // A two-sided CUSUM of the (clipped) normalised innovations:
            // noise keeps it near zero; a real move of the offset, or a
            // frequency the model does not expect, makes it climb.
            self.cusum_hi = (self.cusum_hi + uc - CUSUM_SLACK).max(0.0);
            self.cusum_lo = (self.cusum_lo - uc - CUSUM_SLACK).max(0.0);
            self.hi_len = if self.cusum_hi > 0.0 {
                self.hi_len + 1
            } else {
                0
            };
            self.lo_len = if self.cusum_lo > 0.0 {
                self.lo_len + 1
            } else {
                0
            };
            let h = self.cfg.change_threshold;
            if self.cusum_hi > h || self.cusum_lo > h {
                // Not noise. Widen the offset's variance by the move, and
                // the frequency's by a sixteenth of the move's square over
                // the time it took to show: a leader or path step leaves
                // the frequency as it was (widening it fully made the
                // filter wander for ten seconds after one), a frequency
                // change is learnt from the next samples with the raised
                // process noise.
                confirmed_change = true;
                let len = self.hi_len.max(self.lo_len).max(1) as f64;
                self.p[0][0] += nu * nu;
                self.p[1][1] += sq(nu / (len * dt)) / 16.0;
                self.cusum_hi = 0.0;
                self.cusum_lo = 0.0;
                self.hi_len = 0;
                self.lo_len = 0;
                self.bias = 0.0;
                if self.cfg.adapt_process_noise {
                    self.q_scale = (self.q_scale * 4.0).min(Q_SCALE_MAX);
                }
            } else if u * u > g * g {
                // Outside the gate: packet delay variation, a rogue sample.
                use_it = false;
                self.gated += 1;
            }
        }

        // A raised process noise relaxes back to the configured one over
        // about 512 samples once the change is followed.
        if self.cfg.adapt_process_noise && !confirmed_change {
            self.q_scale = 1.0 + (self.q_scale - 1.0) * (1.0 - 1.0 / 512.0);
        }

        if (use_it || self.cfg.unknown_noise) && !confirmed_change && self.count > 3 {
            // Measurement noise from the innovations.
            // At most 1/16 per sample at first (one small innovation
            // must not set R to its floor and gate the good samples
            // after it), down to 1/128.
            let alpha = 1.0 / ((self.count - 3) as f64).clamp(16.0, 128.0);
            // One outside the gate counts as one on it: enough to
            // double R's variance or so each time, not to believe a
            // rogue sample.
            let r_obs = (nu * nu).min(g * g * sv) - p_prior;
            self.r = ((1.0 - alpha) * self.r + alpha * r_obs).max(self.r_floor());
            if self.cfg.unknown_noise {
                self.share += ((nu * nu / sv).min(4.0) - self.share) / QUIET_SAMPLES;
                if self.share < QUIET_SHARE {
                    self.r = (self.r / 2.0).max(self.r_floor());
                    self.share = (self.share * 2.0).min(1.0);
                }
            }
        }
        if use_it {
            self.update(nu);
        }

        self.scatter();
        // The first decision is at the second sample.
        let first = self.first_update && self.count >= 2;
        if first {
            self.first_update = false;
        }
        self.decide(first, confirmed_change, self.cfg.steer_intervals)
    }

    fn set_interval(&mut self, interval_s: f64) {
        if interval_s > 0.0 {
            self.interval_s = interval_s;
        }
    }

    fn set_measurement_std(&mut self, std_ns: f64) {
        // What the caller measured is where to start; from then on the
        // innovations say. It is no floor.
        if std_ns.is_finite() && std_ns > 0.0 {
            self.told = Some(std_ns);
            if !self.started {
                self.r = self.first_r();
            }
        }
    }

    fn set_filtered(&mut self, filtered: Filtered) {
        self.filtered = filtered.is_usable().then_some(filtered);
    }

    fn reset(&mut self) {
        self.filtered = None;
        self.news_for = 0;
        self.started = false;
        self.count = 0;
        self.q_scale = 1.0;
        self.r_config = Self::default_r(&self.cfg, self.source);
        self.r = self.first_r();
        self.share = 1.0;
    }

    fn freq_ppb(&self) -> f64 {
        self.freq
    }

    fn enter_holdover(&mut self) -> f64 {
        // Set the holdover frequency in the model too: the rate error it
        // estimates becomes zero (less any part the limit keeps), so that
        // when samples return its prediction matches the clock.
        let new = self.holdover_freq_ppb();
        self.omega += new - self.freq;
        self.freq = new;
        new
    }

    fn holdover_freq_ppb(&self) -> f64 {
        // The frequency that makes the estimated rate error zero: the one
        // set now less the part steering the last offset out.
        let m = self.cfg.steps.max_freq_ppb;
        (self.freq - self.omega).clamp(-m, m)
    }

    fn estimate(&self) -> Option<Estimate> {
        if !self.started {
            return None;
        }
        Some(Estimate {
            offset_ns: self.theta,
            freq_error_ppb: self.omega,
            offset_std_ns: Some(sqrt(self.p[0][0]).max(self.stated.0)),
            freq_std_ppb: Some(sqrt(self.p[1][1]).max(self.stated.1)),
        })
    }

    fn uncertainty(&self, elapsed_s: f64) -> Option<f64> {
        if !self.started || self.count < 2 {
            return None;
        }
        let t = elapsed_s.max(0.0);
        let p = self.p;
        let q = self.q(t);
        // The frequency's variance: the filter's, or the estimate's own
        // scatter if that is larger.
        let p11 = p[1][1].max(self.y_var);
        let own = p[0][0] + 2.0 * t * p[0][1] + t * t * p11;
        // No better than the filtered sample it was of.
        let stated = self.stated.0 + t * self.stated.1;
        Some(sqrt(own.max(sq(stated)) + q[0][0]))
    }

    fn kind(&self) -> ServoKind {
        ServoKind::Kalman
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    #[test]
    fn learns_a_frequency_and_steers_it_out() {
        let mut k = KalmanServo::new(KalmanConfig::default(), StampSource::Hardware, 0.0);
        k.set_interval(1.0);
        // A clock 25 ppm fast, 5 µs ahead, perfect measurements.
        let mut theta = 5_000.0;
        let mut freq = 0.0;
        for i in 0..200 {
            let d = k.sample(&Sample {
                local_ns: i * 1_000_000_000,
                offset_ns: theta,
                delay_ns: None,
                source: StampSource::Hardware,
            });
            if d.state == ServoState::Jump {
                theta += d.step_ns;
            }
            freq = d.freq_ppb;
            theta += (25_000.0 + freq) * 1.0;
        }
        assert!((freq + 25_000.0).abs() < 1.0, "{freq}");
        assert!(theta.abs() < 5.0, "{theta}");
        assert!(k.uncertainty(0.0).unwrap() < 20.0);
        // In holdover the bound grows.
        assert!(k.uncertainty(1000.0).unwrap() > k.uncertainty(10.0).unwrap());
    }

    fn filtered(freq_ppb: f64) -> Filtered {
        Filtered {
            freq_ppb,
            freq_std_ppb: 100.0,
            offset_std_ns: 500.0,
        }
    }

    /// The offset of a clock whose reference's rate wants `wanted(i)` ppb
    /// of it at each second `i`, given to `k` with that rate.
    fn followed(k: &mut KalmanServo, from: i64, n: i64, wanted: impl Fn(i64) -> f64) -> Vec<f64> {
        let mut theta = 0.0;
        (from..from + n)
            .map(|i| {
                k.set_filtered(filtered(wanted(i)));
                let d = k.sample(&Sample {
                    local_ns: i * 1_000_000_000,
                    offset_ns: theta,
                    delay_ns: None,
                    source: StampSource::Software,
                });
                assert_ne!(d.state, ServoState::Unlocked);
                theta += d.step_ns + d.freq_ppb - wanted(i + 1);
                theta
            })
            .collect()
    }

    /// The rate that comes with a filtered sample is taken, not learnt:
    /// from the first one, and when it changes.
    #[test]
    fn a_filtered_rate_is_followed_from_the_first_sample() {
        let mut k = KalmanServo::new(KalmanConfig::default(), StampSource::Software, 0.0);
        let steady = followed(&mut k, 0, 10, |_| -25_000.0);
        assert!(steady.iter().all(|e| e.abs() < 1.0), "{steady:?}");
        assert!((k.freq_ppb() + 25_000.0).abs() < 1.0);
        // Slewed by 179 ppm: one interval of it, then steered out.
        let slewed = followed(&mut k, 10, 20, |i| {
            -25_000.0 + if i > 12 { 179_000.0 } else { 0.0 }
        });
        assert!((slewed[2].abs() - 179_000.0).abs() < 1.0, "{slewed:?}");
        // To within what the sample is good to, in five intervals.
        assert!(slewed[7].abs() < 1_000.0, "{slewed:?}");
    }

    /// A filter's output wavers slowly; while it does by no more than its
    /// errors, the clock does not go after each sample.
    #[test]
    fn a_filtered_reference_that_wavers_is_smoothed() {
        let mut k = KalmanServo::new(KalmanConfig::default(), StampSource::Software, 0.0);
        let mut theta = 0.0;
        let (mut last, mut clock, mut reference) = (0.0, 0.0f64, 0.0f64);
        for i in 0..400i64 {
            let wavers = |i: i64| 400.0 * (i as f64 * 0.9).sin();
            k.set_filtered(filtered(50.0 * (i as f64 * 0.9).cos()));
            let d = k.sample(&Sample {
                local_ns: i * 1_000_000_000,
                offset_ns: theta - wavers(i),
                delay_ns: None,
                source: StampSource::Software,
            });
            theta += d.freq_ppb;
            if i > 100 {
                clock = clock.max((theta - last).abs());
                reference = reference.max((wavers(i + 1) - wavers(i)).abs());
            }
            last = theta;
        }
        assert!(clock < reference / 5.0, "{clock} {reference}");
    }

    /// A large offset is a step at once, and the frequency stays.
    #[test]
    fn a_filtered_step_is_taken_at_once() {
        let mut k = KalmanServo::new(KalmanConfig::default(), StampSource::Software, 0.0);
        k.cfg.steps.step_threshold_ns = 128e6;
        followed(&mut k, 0, 5, |_| 7_000.0);
        k.set_filtered(filtered(7_000.0));
        let d = k.sample(&Sample {
            local_ns: 5_000_000_000,
            offset_ns: 3e9,
            delay_ns: None,
            source: StampSource::Software,
        });
        assert_eq!((d.state, d.step_ns), (ServoState::Jump, -3e9));
        assert!((d.freq_ppb - 7_000.0).abs() < 1.0, "{d:?}");
    }

    /// The bound afterwards is what the caller stated, and grows with the
    /// error of the rate it stated.
    #[test]
    fn what_was_stated_of_a_filtered_sample_is_the_holdover_bound() {
        let mut k = KalmanServo::new(KalmanConfig::default(), StampSource::Software, 0.0);
        followed(&mut k, 0, 50, |_| 0.0);
        let bound = |t| k.uncertainty(t).unwrap();
        assert!((500.0..600.0).contains(&bound(0.0)), "{}", bound(0.0));
        assert!((6_500.0..7_500.0).contains(&bound(60.0)), "{}", bound(60.0));
    }

    /// One that is not a number is not used, and the next sample is an
    /// ordinary one.
    #[test]
    fn a_filtered_sample_holds_once_and_must_be_finite() {
        let mut k = KalmanServo::new(KalmanConfig::default(), StampSource::Software, 0.0);
        let sample = |i: i64| Sample {
            local_ns: i * 1_000_000_000,
            offset_ns: 0.0,
            delay_ns: None,
            source: StampSource::Software,
        };
        k.set_filtered(filtered(f64::NAN));
        assert_eq!(k.sample(&sample(0)).state, ServoState::Unlocked);
        k.set_filtered(filtered(5_000.0));
        k.reset();
        assert_eq!(k.sample(&sample(1)).state, ServoState::Unlocked);
        k.reset();
        k.set_filtered(filtered(5_000.0));
        assert!((k.sample(&sample(2)).freq_ppb - 5_000.0).abs() < 1.0);
        assert!(k.filtered.is_none());
    }

    /// A clock `freq_err_ppb` fast, measured every `dt_s` with white
    /// noise of `noise_ns`, steered by `k` for `n` samples: the true
    /// errors after the first `skip`.
    fn steer_loop(
        k: &mut KalmanServo,
        seed: u64,
        n: usize,
        dt_s: f64,
        noise_ns: f64,
        freq_err_ppb: f64,
    ) -> (Vec<f64>, f64) {
        let mut rng = crate::sim::Rng::new(seed);
        k.set_interval(dt_s);
        let mut theta = 3_000.0;
        let mut freq = 0.0;
        let mut errs = Vec::new();
        for i in 0..n {
            let d = k.sample(&Sample {
                local_ns: (i as f64 * dt_s * 1e9) as i64,
                offset_ns: theta + noise_ns * rng.gauss(),
                delay_ns: None,
                source: StampSource::Hardware,
            });
            if d.state == ServoState::Jump {
                theta += d.step_ns;
            }
            freq = d.freq_ppb;
            theta += (freq_err_ppb + freq) * dt_s;
            errs.push(theta);
        }
        (errs, freq)
    }

    #[test]
    fn one_small_early_innovation_does_not_collapse_the_measurement_noise() {
        // Measurement noise of 30 ns, the configured guess 20 ns: over 60
        // seeds no run may gate more than 1 % of its samples or end with
        // an RMS error above the noise. (With the noise estimate's first
        // step weighted 1, one small innovation set it to its floor and
        // the gate then refused good samples in a third of the seeds.)
        for seed in 0..60 {
            let mut k = KalmanServo::new(KalmanConfig::default(), StampSource::Hardware, 0.0);
            let (errs, _) = steer_loop(&mut k, seed, 4_000, 0.125, 30.0, 12_000.0);
            let tail = &errs[800..];
            let rms = (tail.iter().map(|e| e * e).sum::<f64>() / tail.len() as f64).sqrt();
            assert!(k.gated() < 40, "seed {seed}: {} gated", k.gated());
            assert!(rms < 30.0, "seed {seed}: RMS {rms:.1} ns");
            let r = k.measurement_std_ns();
            assert!(
                r > 15.0 && r < 45.0,
                "seed {seed}: noise estimate {r:.1} ns"
            );
        }
    }

    #[test]
    fn a_non_finite_sample_is_refused_and_changes_nothing() {
        let mut k = KalmanServo::new(KalmanConfig::default(), StampSource::Hardware, 0.0);
        let (_, freq) = steer_loop(&mut k, 1, 400, 0.125, 10.0, 5_000.0);
        let before = k.estimate().unwrap();
        for bad in [
            Sample {
                local_ns: 401 * 125_000_000,
                offset_ns: f64::NAN,
                delay_ns: None,
                source: StampSource::Hardware,
            },
            Sample {
                local_ns: 402 * 125_000_000,
                offset_ns: f64::INFINITY,
                delay_ns: None,
                source: StampSource::Hardware,
            },
            Sample {
                local_ns: 403 * 125_000_000,
                offset_ns: 0.0,
                delay_ns: Some(f64::NAN),
                source: StampSource::Hardware,
            },
        ] {
            let d = k.sample(&bad);
            assert_eq!(d.state, ServoState::Unlocked);
            assert_eq!(d.freq_ppb, freq);
        }
        assert_eq!(k.rejected(), 3);
        assert_eq!(k.estimate().unwrap(), before);
        // And it goes on steering with good samples.
        let d = k.sample(&Sample {
            local_ns: 404 * 125_000_000,
            offset_ns: before.offset_ns,
            delay_ns: None,
            source: StampSource::Hardware,
        });
        assert_eq!(d.state, ServoState::Locked);
        assert!(d.freq_ppb.is_finite());
        assert!(k.estimate().unwrap().offset_ns.is_finite());
    }

    #[test]
    fn entering_holdover_sets_the_models_frequency_to_the_one_applied() {
        // Steer a large offset out (so the frequency set holds a large
        // steering part, omega = -theta/tau), then lose the samples.
        let mut k = KalmanServo::new(
            KalmanConfig {
                steps: StepPolicy {
                    first_step_threshold_ns: 0.0,
                    ..StepPolicy::default()
                },
                ..KalmanConfig::default()
            },
            StampSource::Hardware,
            0.0,
        );
        k.set_interval(0.125);
        // 15 µs off with no step allowed: a dozen samples in, most of the
        // frequency set is still steering that offset out.
        let mut theta = 15_000.0;
        let mut t = 0i64;
        let mut freq = 0.0;
        let dt = 125_000_000i64;
        for _ in 0..12 {
            let d = k.sample(&Sample {
                local_ns: t,
                offset_ns: theta,
                delay_ns: None,
                source: StampSource::Hardware,
            });
            freq = d.freq_ppb;
            theta += (2_000.0 + freq) * 0.125;
            t += dt;
        }
        let omega = k.estimate().unwrap().freq_error_ppb;
        assert!(
            omega.abs() > 100.0,
            "the test needs a large steering part: {omega}"
        );
        let hold = k.enter_holdover();
        assert_eq!(k.freq_ppb(), hold);
        assert!((hold - (freq - omega)).abs() < 1e-9);
        let e = k.estimate().unwrap();
        assert!(
            e.freq_error_ppb.abs() < 1e-9,
            "model rate error {}",
            e.freq_error_ppb
        );
        // 60 s without samples at the holdover frequency, then samples
        // again: the model's prediction matches the clock (no gated
        // samples, no change detected, offset still small).
        for _ in 0..480 {
            theta += (2_000.0 + hold) * 0.125;
            t += dt;
        }
        let gated = k.gated();
        for _ in 0..40 {
            let d = k.sample(&Sample {
                local_ns: t,
                offset_ns: theta,
                delay_ns: None,
                source: StampSource::Hardware,
            });
            theta += (2_000.0 + d.freq_ppb) * 0.125;
            t += dt;
        }
        assert_eq!(k.gated(), gated, "samples after holdover were refused");
        assert!(theta.abs() < 200.0, "{theta}");
    }

    #[test]
    fn steps_on_the_first_decision_when_far() {
        let mut k = KalmanServo::new(KalmanConfig::default(), StampSource::Hardware, 0.0);
        let s = |t: i64, o: f64| Sample {
            local_ns: t,
            offset_ns: o,
            delay_ns: None,
            source: StampSource::Hardware,
        };
        assert_eq!(k.sample(&s(0, 1e6)).state, ServoState::Unlocked);
        let d = k.sample(&s(1_000_000_000, 1e6));
        assert_eq!(d.state, ServoState::Jump);
        assert!((d.step_ns + 1e6).abs() < 100.0, "{}", d.step_ns);
    }

    /// A clock 15 ppm off, read every 64 s with noise of `noise(k)` ns:
    /// the RMS error over the readings from `from` on, ns.
    fn ntp_rms(k: &mut KalmanServo, noise: impl Fn(u32) -> f64, n: u32, from: u32) -> f64 {
        k.set_interval(64.0);
        let mut x = 12_345u32;
        let (mut clock, mut sum) = (0.0f64, 0.0);
        for i in 0..n {
            // Twelve uniform numbers, near enough a Gaussian.
            let mut g = -6.0;
            for _ in 0..12 {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                g += f64::from(x >> 8) / f64::from(1u32 << 24);
            }
            let d = k.sample(&Sample {
                local_ns: i64::from(i) * 64_000_000_000,
                offset_ns: clock + g * noise(i),
                delay_ns: None,
                source: StampSource::Software,
            });
            clock += d.step_ns + (d.freq_ppb + 15_000.0) * 64.0;
            if i >= from {
                sum += clock * clock;
            }
        }
        (sum / f64::from(n - from)).sqrt()
    }

    #[test]
    fn a_noise_told_too_large_is_unlearnt() {
        let servo = || KalmanServo::new(KalmanConfig::ntp(), StampSource::Software, 0.0);
        let mut right = servo();
        right.set_measurement_std(30_000.0);
        let want = ntp_rms(&mut right, |_| 30_000.0, 400, 100);
        let mut wrong = servo();
        wrong.set_measurement_std(3_000_000.0);
        let got = ntp_rms(&mut wrong, |_| 30_000.0, 400, 100);
        assert!(got < 1.2 * want, "{got} ns, {want} told right");
        assert!(
            wrong.measurement_std_ns() < 60_000.0,
            "{}",
            wrong.measurement_std_ns()
        );
    }

    #[test]
    fn the_noise_told_outlives_a_reset_and_another_source() {
        let mut k = KalmanServo::new(KalmanConfig::ntp(), StampSource::Hardware, 0.0);
        k.set_measurement_std(2_000_000.0);
        let s = |i: i64| Sample {
            local_ns: i * 64_000_000_000,
            offset_ns: 0.0,
            delay_ns: None,
            source: StampSource::Software,
        };
        k.sample(&s(0));
        assert_eq!(k.measurement_std_ns(), 2_000_000.0);
        for i in 1..40 {
            k.sample(&s(i));
        }
        assert!(k.measurement_std_ns() < 1_000_000.0, "it learns");
        // The last figure told is the one to start again from.
        k.set_measurement_std(1_500_000.0);
        assert!(k.measurement_std_ns() < 1_000_000.0, "only a start");
        k.reset();
        assert_eq!(k.measurement_std_ns(), 1_500_000.0);
    }
}
