// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The system clock kept in step with a reference, with no I/O:
//! [`SysSync`] takes readings of the reference against the system clock
//! ([`Reading`]) and answers with [`Action`]s for the system clock and a
//! [`SysStatus`]. The reference is a PHC (the reading's `phc_ns`), a PTP
//! follower's time, an NTP server's ([`Method::Ntp`]) or a pulse per
//! second ([`Method::Pps`]); the names say PHC, as it was first written
//! for one.
//!
//! The offset handed to the servo is the system clock less the PHC's
//! time on the system clock's timescale (UTC): on a PHC that keeps TAI,
//! the PHC less TAI − UTC. Positive: the system clock is ahead.
//!
//! A reading brackets the PHC's time between two readings of the system
//! clock ([`best_of`] takes the narrowest of several brackets and its
//! middle), or has the card latch both at once (`PTP_SYS_OFFSET_PRECISE`,
//! a window of 0).

use anyway_ptp_servo::{Filtered, Sample, Servo, ServoKind, ServoState, StampSource, StepPolicy};

use crate::utc_offset::UtcOffset;
use crate::{make_servo_tuned, Action, Oscillator, Recent, Timescale, Tuning};

/// How a reading was made. More may come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Method {
    /// `PTP_SYS_OFFSET_PRECISE`: the card latched both clocks together.
    Precise,
    /// `PTP_SYS_OFFSET_EXTENDED`: system clock read by the driver just
    /// before and after the card's clock.
    Extended,
    /// `PTP_SYS_OFFSET`: system clock read by the kernel around the
    /// driver's read of the card's clock.
    Basic,
    /// A PTP follower's time (Stream's `phc_tools::ptp_sys`): the time it has fitted
    /// to the leader's Syncs, on the local clock, read between two
    /// readings of the local clock around one of the system clock.
    Follower,
    /// An NTP exchange (RFC 5905 section 8): `phc_ns` is the server's
    /// time at `sys_ns`, from the exchange's offset, and `window_ns` its
    /// round-trip delay (the offset is known to within half of it).
    Ntp,
    /// A pulse per second stamped on the system clock: `phc_ns` is the
    /// second it marks.
    Pps,
}

impl Method {
    /// A short name for a status line.
    pub fn name(self) -> &'static str {
        match self {
            Method::Precise => "precise",
            Method::Extended => "extended",
            Method::Basic => "basic",
            Method::Follower => "ptp",
            Method::Ntp => "ntp",
            Method::Pps => "pps",
        }
    }
}

/// One reading of the PHC against the system clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// The system clock's time (`CLOCK_REALTIME`), ns since 1970.
    pub sys_ns: i64,
    /// The PHC's time at the same instant, ns.
    pub phc_ns: i64,
    /// The width of the bracket of system clock readings, ns (0 when
    /// latched together).
    pub window_ns: i64,
    /// How it was made.
    pub method: Method,
}

/// The narrowest of several brackets `(system before, PHC, system
/// after)`, as a reading at the bracket's middle. `None` with none, or
/// with none whose system readings are in order.
pub fn best_of(brackets: &[(i64, i64, i64)], method: Method) -> Option<Reading> {
    brackets
        .iter()
        .filter(|(before, _, after)| after >= before)
        .min_by_key(|(before, _, after)| after - before)
        .map(|&(before, phc, after)| Reading {
            sys_ns: before + (after - before) / 2,
            phc_ns: phc,
            window_ns: after - before,
            method,
        })
}

/// A reading's offset: the system clock less the PHC's time on UTC
/// (the PHC less TAI − UTC when it keeps TAI), ns. Positive: the system
/// clock is ahead.
pub fn system_minus_phc(r: &Reading, timescale: Timescale, utc_offset: &UtcOffset) -> i64 {
    let phc_utc = match timescale {
        Timescale::Tai => r.phc_ns - utc_offset.ns(),
        Timescale::Utc => r.phc_ns,
    };
    r.sys_ns - phc_utc
}

/// How it runs. Start from [`SysConfig::default`] or [`SysConfig::ntp`]
/// and set the fields that differ (more may come).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SysConfig {
    /// TAI − UTC and its source (used when the PHC keeps TAI).
    pub utc_offset: UtcOffset,
    /// The PHC's timescale.
    pub timescale: Timescale,
    /// The servo.
    pub servo: ServoKind,
    /// The system clock's oscillator, for the Kalman servo's model.
    pub oscillator: Oscillator,
    /// Its step thresholds (as phc2sys: a first step beyond 20 µs).
    pub steps: StepPolicy,
    /// Seconds between readings.
    pub interval_s: f64,
    /// Locked: the last [`SysConfig::locked_count`] offsets within this,
    /// ns, and the servo locked.
    pub locked_within_ns: f64,
    /// The most that noisy readings ([`SysSync::set_noise`]) may widen
    /// [`SysConfig::locked_within_ns`] to, ns.
    pub locked_within_max_ns: f64,
    /// See [`SysConfig::locked_within_ns`].
    pub locked_count: usize,
    /// Readings failing for this long, counted from the first that failed,
    /// s: holdover. [`SysSync::set_interval`] changes it in proportion.
    pub holdover_after_s: f64,
    /// How the readings are stamped, for the servo's starting
    /// measurement noise: hardware (a PHC read against the system clock,
    /// the default) or software (NTP over a kernel-stamped socket).
    pub source: StampSource,
    /// The Kalman servo's settings for the readings' rate.
    pub tuning: Tuning,
}

impl Default for SysConfig {
    fn default() -> Self {
        SysConfig {
            utc_offset: UtcOffset::built_in(),
            timescale: Timescale::Tai,
            servo: ServoKind::Kalman,
            oscillator: Oscillator::CRYSTAL,
            steps: StepPolicy {
                // CLOCK_REALTIME takes at most 500 ppm (the kernel's
                // MAXFREQ).
                max_freq_ppb: 500_000.0,
                ..StepPolicy::default()
            },
            interval_s: 1.0,
            locked_within_ns: 2_000.0,
            locked_within_max_ns: 2_000.0,
            locked_count: 4,
            holdover_after_s: 3.0,
            source: StampSource::Hardware,
            tuning: Tuning::Ptp,
        }
    }
}

impl SysConfig {
    /// The settings for an NTP client polling every `poll_s` seconds: the
    /// system clock's own timescale (UTC), software stamps, the servo set
    /// for NTP's polls ([`Tuning::Ntp`]), a step only on the first
    /// decision and only past 125 ms (NTP's step threshold, RFC 5905
    /// section 11.2.3 `STEPT`), locked within 1 ms (up to
    /// 5 when the readings are noisy), and holdover at the
    /// third poll in a row without an answer, whatever the interval
    /// becomes ([`SysSync::set_interval`]).
    pub fn ntp(poll_s: f64) -> SysConfig {
        let d = SysConfig::default();
        SysConfig {
            timescale: Timescale::Utc,
            steps: StepPolicy {
                first_step_threshold_ns: 125_000_000.0,
                step_threshold_ns: 0.0,
                ..d.steps
            },
            interval_s: poll_s,
            locked_within_ns: 1_000_000.0,
            locked_within_max_ns: 5_000_000.0,
            // The third is two polls after the first; half a poll of
            // slack for when it is noticed.
            holdover_after_s: 1.5 * poll_s,
            source: StampSource::Software,
            tuning: Tuning::Ntp,
            ..d
        }
    }
}

/// Where it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SysState {
    /// No reading yet.
    Starting,
    /// Pulling the system clock in.
    Locking,
    /// In step with the PHC.
    Locked,
    /// Readings failing: the system clock runs on the holdover frequency.
    Holdover,
}

impl SysState {
    /// A short name for a status line.
    pub fn name(self) -> &'static str {
        match self {
            SysState::Starting => "starting",
            SysState::Locking => "locking",
            SysState::Locked => "locked",
            SysState::Holdover => "holdover",
        }
    }
}

/// The state for a status line.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SysStatus {
    /// Where it is.
    pub state: SysState,
    /// The last offset, system clock − PHC (on UTC), ns.
    pub offset_ns: Option<f64>,
    /// How far off it is estimated to be, ns: say it beside the state.
    /// See [`SysSync::estimated_error_ns`].
    pub estimated_error_ns: Option<f64>,
    /// Mean and standard deviation of the last offsets, ns.
    pub mean_ns: Option<f64>,
    /// See [`SysStatus::mean_ns`].
    pub std_ns: Option<f64>,
    /// The frequency adjustment set on the system clock, ppb.
    pub freq_ppb: f64,
    /// The last reading's window and method.
    pub window_ns: Option<i64>,
    /// See [`SysStatus::window_ns`].
    pub method: Option<Method>,
    /// TAI − UTC in use and its source.
    pub utc_offset: UtcOffset,
    /// Readings taken, steps asked, readings that failed.
    pub readings: u64,
    /// See [`SysStatus::readings`].
    pub steps: u64,
    /// See [`SysStatus::readings`].
    pub failures: u64,
    /// Readings passed over at a leap second.
    pub passed_over: u64,
}

/// The discipline. See the module's documentation.
pub struct SysSync {
    cfg: SysConfig,
    servo: Box<dyn Servo + Send>,
    state: SysState,
    recent: Recent,
    offset_ns: Option<f64>,
    last: Option<Reading>,
    readings: u64,
    steps: u64,
    failures: u64,
    passed_over: u64,
    failing_since_s: Option<f64>,
    noise_ns: f64,
}

impl SysSync {
    /// A discipline, the system clock's frequency adjustment set now being
    /// `current_freq_ppb`.
    pub fn new(cfg: SysConfig, current_freq_ppb: f64) -> Self {
        let mut servo = make_servo_tuned(
            cfg.servo,
            cfg.steps,
            cfg.source,
            cfg.oscillator,
            current_freq_ppb,
            cfg.tuning,
        );
        servo.set_interval(cfg.interval_s);
        SysSync {
            cfg,
            servo,
            state: SysState::Starting,
            recent: Recent::default(),
            offset_ns: None,
            last: None,
            readings: 0,
            steps: 0,
            failures: 0,
            passed_over: 0,
            failing_since_s: None,
            noise_ns: 0.0,
        }
    }

    /// The offset of a reading: system clock − PHC on UTC, ns.
    pub fn offset_of(&self, r: &Reading) -> i64 {
        system_minus_phc(r, self.cfg.timescale, &self.cfg.utc_offset)
    }

    /// Takes a reading; returns what to do to the system clock, in order.
    pub fn reading(&mut self, r: Reading) -> Vec<Action> {
        self.readings += 1;
        self.failing_since_s = None;
        let offset = self.offset_of(&r);
        self.last = Some(r);
        if self.state == SysState::Holdover {
            self.state = SysState::Locking;
        }
        let d = self.servo.sample(&Sample {
            local_ns: r.sys_ns,
            offset_ns: offset as f64,
            delay_ns: None,
            source: self.cfg.source,
        });
        let mut actions = Vec::new();
        let mut after = offset as f64;
        if d.state == ServoState::Jump && d.step_ns != 0.0 {
            let by = d.step_ns.round() as i64;
            actions.push(Action::Step(by));
            self.steps += 1;
            self.recent.clear();
            after += by as f64;
        }
        actions.push(Action::SetFrequency(d.freq_ppb));
        self.offset_ns = Some(offset as f64);
        self.recent.push(after);
        let n = self.cfg.locked_count;
        let within = self.lock_window_ns();
        let tight = self.recent.len() >= n && self.recent.last(n).all(|o| o.abs() <= within);
        self.state = if tight && d.state == ServoState::Locked && self.sure(self.cfg.interval_s) {
            SysState::Locked
        } else {
            SysState::Locking
        };
        actions
    }

    /// A reading failed at time `now_s` (any steady count of seconds).
    /// Returns the holdover frequency to set when it is time to.
    pub fn failed(&mut self, now_s: f64) -> Vec<Action> {
        self.failures += 1;
        let since = *self.failing_since_s.get_or_insert(now_s);
        if self.state != SysState::Holdover
            && self.state != SysState::Starting
            && now_s - since >= self.cfg.holdover_after_s
        {
            self.state = SysState::Holdover;
            return vec![Action::SetFrequency(self.servo.enter_holdover())];
        }
        Vec::new()
    }

    /// The status at the last reading.
    pub fn status(&self) -> SysStatus {
        self.status_after(0.0)
    }

    /// The status `elapsed_s` seconds after the last reading: the
    /// estimated error grows, and "locked" ends when it passes
    /// [`SysConfig::locked_within_max_ns`] (with noisy readings; see
    /// [`SysSync::set_noise`]).
    pub fn status_after(&self, elapsed_s: f64) -> SysStatus {
        SysStatus {
            state: match self.state {
                SysState::Locked if !self.sure(elapsed_s) => SysState::Locking,
                state => state,
            },
            estimated_error_ns: self.estimated_error_ns(elapsed_s),
            offset_ns: self.offset_ns,
            mean_ns: self.recent.mean(),
            std_ns: self.recent.std(),
            freq_ppb: self.servo.freq_ppb(),
            window_ns: self.last.map(|r| r.window_ns),
            method: self.last.map(|r| r.method),
            utc_offset: self.cfg.utc_offset.clone(),
            readings: self.readings,
            steps: self.steps,
            failures: self.failures,
            passed_over: self.passed_over,
        }
    }

    /// Takes a reading with TAI − UTC as it was at the reading's PHC time
    /// (`utc_offset`; see [`crate::utc_offset::LeapTable::at_tai`]). The
    /// system clock is never stepped for a leap second here: the kernel
    /// inserts or deletes it, armed beforehand. A reading where the figure
    /// changed (of a PHC on TAI; on UTC the figure is not used), or
    /// `near_leap` (within a second or two of a leap second's
    /// edge, where the two clocks' readings may straddle it), is passed
    /// over on either timescale, so that the servo never sees the second.
    pub fn reading_with(
        &mut self,
        r: Reading,
        utc_offset: UtcOffset,
        near_leap: bool,
    ) -> Vec<Action> {
        let changed = utc_offset.seconds != self.cfg.utc_offset.seconds;
        self.cfg.utc_offset = utc_offset;
        if near_leap || (changed && self.cfg.timescale == Timescale::Tai) {
            self.passed_over += 1;
            return Vec::new();
        }
        self.reading(r)
    }

    /// Starts the servo afresh, as for a new reference (a new leader):
    /// everything learnt is forgotten but the frequency set now, and the
    /// next decision is a first one (a step past the first threshold).
    pub fn restart(&mut self) {
        let freq = self.servo.freq_ppb();
        self.servo = make_servo_tuned(
            self.cfg.servo,
            self.cfg.steps,
            self.cfg.source,
            self.cfg.oscillator,
            freq,
            self.cfg.tuning,
        );
        self.servo.set_interval(self.cfg.interval_s);
        self.recent.clear();
        self.offset_ns = None;
        self.failing_since_s = None;
        if self.state != SysState::Starting {
            self.state = SysState::Locking;
        }
    }

    /// The next reading's offset comes from a filter that knows the
    /// reference's rate too (see [`anyway_ptp_servo::Servo::set_filtered`]).
    /// A PTP follower is one: it measures the leader's rate against the
    /// oscillator the system clock runs on, which is the adjustment the
    /// system clock needs.
    pub fn set_filtered(&mut self, filtered: Filtered) {
        self.servo.set_filtered(filtered);
    }

    /// The time between readings changed (NTP's poll interval, say), s.
    /// [`SysConfig::holdover_after_s`] keeps to the same number of
    /// readings.
    pub fn set_interval(&mut self, interval_s: f64) {
        if self.cfg.interval_s > 0.0 && interval_s > 0.0 {
            self.cfg.holdover_after_s *= interval_s / self.cfg.interval_s;
        }
        self.cfg.interval_s = interval_s;
        self.servo.set_interval(interval_s);
    }

    /// How close to the reference the last offsets have to be for "locked",
    /// ns: three standard deviations of the readings' noise, but at least
    /// [`SysConfig::locked_within_ns`] and at most
    /// [`SysConfig::locked_within_max_ns`].
    pub fn lock_window_ns(&self) -> f64 {
        let least = self.cfg.locked_within_ns;
        let most = self.cfg.locked_within_max_ns.max(least);
        (3.0 * self.noise_ns).clamp(least, most)
    }

    /// How noisy the readings are, one standard deviation in ns, as the
    /// caller measures it: an NTP client's jitter, say. The servo starts
    /// from what it is told before the first reading (and again after a
    /// reset) and then learns for itself; the last figure also sets
    /// [`SysSync::lock_window_ns`].
    pub fn set_noise(&mut self, std_ns: f64) {
        if std_ns.is_finite() && std_ns >= 0.0 {
            self.noise_ns = std_ns;
            self.servo.set_measurement_std(std_ns);
        }
    }

    /// The time between readings, s.
    pub fn interval_s(&self) -> f64 {
        self.cfg.interval_s
    }

    /// Whether the estimated error allows "locked": with noisy readings
    /// ([`SysSync::set_noise`]) it has to stay within
    /// [`SysConfig::locked_within_max_ns`], `elapsed_s` after the last one.
    /// Readings can agree by luck before the servo knows its frequency.
    /// PI gives no estimate, so with it only the readings are judged.
    fn sure(&self, elapsed_s: f64) -> bool {
        self.noise_ns == 0.0
            || self.servo.kind() == ServoKind::Pi
            || self
                .estimated_error_ns(elapsed_s)
                .is_some_and(|e| e <= self.cfg.locked_within_max_ns)
    }

    /// How far the clock is estimated to be from the reference, ns,
    /// `elapsed_s` seconds after the last reading: what the servo believes
    /// it is off by, and three standard deviations of that belief, which
    /// grow until the next reading. `None` before there is enough to say,
    /// and always with a servo that has no model of its own error (PI):
    /// the offsets alone say too little.
    ///
    /// Say it beside [`SysState::Locked`]: the word alone does not tell a
    /// microsecond from a few milliseconds. It is an estimate, not a
    /// bound. In 3,600 simulated NTP runs (a LAN, the internet, a public
    /// pool, a false server) the clock was further off, while "locked", for
    /// 0.24 % of the time on the worst path, for 7 % of the worst run, and
    /// by 0.8 ms at the most. And it is only of what the readings show: an
    /// error they all share (a longer way out than back, servers that are
    /// all wrong) is not in it. The bound is the reference's to state (NTP's
    /// root distance).
    pub fn estimated_error_ns(&self, elapsed_s: f64) -> Option<f64> {
        if self.recent.is_empty() {
            return None;
        }
        let e = self.servo.estimate()?;
        let sd = self.servo.uncertainty(elapsed_s)?;
        Some(e.offset_ns.abs() + 3.0 * sd)
    }

    /// The configuration's step policy.
    pub fn steps(&self) -> StepPolicy {
        self.cfg.steps
    }

    /// Passes over a reading (counted with those passed over at a leap
    /// second): one that straddles a step this program made, say.
    pub fn pass_over(&mut self) {
        self.passed_over += 1;
    }

    /// The frequency to leave set when it stops: the holdover frequency.
    pub fn leave(&mut self) -> f64 {
        self.servo.enter_holdover()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ntp_reading(at_s: f64, offset_ns: i64) -> Reading {
        let sys_ns = 1_797_900_000_000_000_000 + (at_s * 1e9) as i64;
        Reading {
            sys_ns,
            phc_ns: sys_ns - offset_ns,
            window_ns: 0,
            method: Method::Ntp,
        }
    }

    /// Two public-pool runs on a Raspberry Pi (2026-12-22): seconds from
    /// the first update, and what the servers' newest samples said then,
    /// combined, less the Pi's own well-kept clock, µs. The first made the
    /// servo throw out 16 readings of 21 and leave by 18 ms.
    const POOL_C: [(i32, i32); 21] = [
        (0, 4315),
        (64, 4270),
        (128, 2533),
        (192, 4606),
        (256, 7895),
        (320, 5644),
        (384, 4919),
        (448, 5680),
        (640, 6617),
        (768, 1679),
        (896, 4998),
        (1025, 3921),
        (1153, 5986),
        (1280, 5024),
        (1408, 5459),
        (1536, 4318),
        (1664, 4945),
        (1920, 11138),
        (2176, 7798),
        (2432, 7396),
        (2688, 4033),
    ];
    const POOL_B: [(i32, i32); 25] = [
        (0, 5762),
        (64, 5385),
        (128, 5670),
        (192, 4881),
        (256, 4089),
        (320, 5634),
        (384, 4724),
        (448, 6345),
        (640, 5136),
        (768, 5434),
        (896, 4705),
        (1024, 5073),
        (1151, 6092),
        (1279, 5597),
        (1407, 5109),
        (1536, 4880),
        (1664, 5140),
        (1920, 5054),
        (2176, 4554),
        (2432, 5140),
        (2688, 3672),
        (2944, 4261),
        (3200, 4968),
        (3455, 3966),
        (4224, 4719),
    ];

    /// Runs the discipline over a trace, on a clock `ppm` fast by itself:
    /// the largest error from the servers' mean from reading `from` on, ms.
    fn over(trace: &[(i32, i32)], ppm: f64, noise_ns: Option<f64>, from: usize) -> f64 {
        let mut sync = SysSync::new(SysConfig::ntp(64.0), 0.0);
        if let Some(n) = noise_ns {
            sync.set_noise(n);
        }
        let mean = trace.iter().map(|r| f64::from(r.1)).sum::<f64>() / trace.len() as f64;
        let (mut clock_ns, mut freq, mut last_s, mut worst) = (0.0, 0.0, 0.0, 0.0f64);
        for (k, &(at, server_us)) in trace.iter().enumerate() {
            let at = f64::from(at);
            clock_ns += (freq + ppm * 1e3) * (at - last_s);
            last_s = at;
            if k >= from {
                worst = worst.max((clock_ns - mean * 1e3).abs() / 1e6);
            }
            let next = trace.get(k + 1).map_or(64.0, |r| f64::from(r.0) - at);
            sync.set_interval(next);
            for a in sync.reading(ntp_reading(
                at,
                (clock_ns - f64::from(server_us) * 1e3) as i64,
            )) {
                match a {
                    Action::Step(by) => clock_ns += by as f64,
                    Action::SetFrequency(f) => freq = f,
                }
            }
        }
        worst
    }

    #[test]
    fn a_public_pool_s_noise_does_not_make_it_deaf() {
        for ppm in [0.0, 15.0, -15.0] {
            let c = over(&POOL_C, ppm, Some(2.9e6), 5);
            let b = over(&POOL_B, ppm, Some(3.0e6), 5);
            assert!(c < 3.0, "{ppm} ppm: {c} ms");
            assert!(b < 3.0, "{ppm} ppm: {b} ms");
        }
    }

    /// Run C as it went, the old servo steering: seconds, the offset the
    /// servers gave, and the filters' jitter, µs. The clock was 18 ms off
    /// at the end.
    const RUN_C: [(i32, i32, i32); 21] = [
        (0, 4316, 2912),
        (64, 4271, 2595),
        (128, 444, 6575),
        (192, 3088, 6365),
        (256, 7127, 6683),
        (320, 5716, 6489),
        (384, 5876, 6469),
        (448, 7544, 6752),
        (640, 11252, 8144),
        (768, 8171, 3713),
        (896, 13347, 3836),
        (1025, 14128, 4543),
        (1153, 10987, 9667),
        (1280, 8352, 9619),
        (1408, 8881, 9622),
        (1536, 8715, 9013),
        (1664, 10981, 8932),
        (1920, 20560, 10493),
        (2176, 20772, 11834),
        (2432, 24006, 12545),
        (2688, 24318, 10778),
    ];

    /// Noise may widen "locked", not without end: a clock that far off is
    /// not in step, however noisy the readings are said to be.
    #[test]
    fn noise_never_makes_a_clock_milliseconds_off_locked() {
        let mut sync = SysSync::new(SysConfig::ntp(64.0), 0.0);
        for (at, off_us, jitter_us) in RUN_C {
            sync.set_noise(f64::from(jitter_us) * 1e3);
            sync.reading(ntp_reading(f64::from(at), -i64::from(off_us) * 1000));
            if off_us > 5_000 {
                assert_ne!(
                    sync.status().state,
                    SysState::Locked,
                    "at {at} s: {off_us} us"
                );
            }
        }
        // A clock within the noise of a public pool is.
        let mut sync = SysSync::new(SysConfig::ntp(64.0), 0.0);
        sync.set_noise(2e6);
        for k in 0..60 {
            let off = if k % 2 == 0 { 3_000_000 } else { -3_000_000 };
            sync.reading(ntp_reading(f64::from(k) * 64.0, off));
        }
        assert_eq!(sync.status().state, SysState::Locked);
        // PTP's window is what it was, whatever noise is told.
        let mut sync = SysSync::new(SysConfig::default(), 0.0);
        sync.set_noise(1e6);
        assert_eq!(sync.lock_window_ns(), 2_000.0);
    }

    /// The figure to say beside "locked".
    #[test]
    fn the_estimated_error_is_small_when_locked_and_grows_without_readings() {
        let mut sync = SysSync::new(SysConfig::ntp(64.0), 0.0);
        assert_eq!(sync.estimated_error_ns(0.0), None);
        // Offsets of +2 and -2 ms: they agree within the window from the
        // third on, before the frequency is known to better than ppm.
        let mut locked_at = None;
        for k in 0..60 {
            sync.set_noise(2e6);
            let off = if k % 2 == 0 { 2_000_000 } else { -2_000_000 };
            sync.reading(ntp_reading(f64::from(k) * 64.0, off));
            if sync.status().state == SysState::Locked {
                locked_at.get_or_insert(k);
                let e = sync.estimated_error_ns(64.0).unwrap();
                assert!(e <= 5e6, "reading {k}: locked, within {e} ns");
            }
        }
        assert!(locked_at.is_some_and(|k| k > 3), "{locked_at:?}");
        let (now, hour) = (
            sync.estimated_error_ns(0.0),
            sync.estimated_error_ns(3600.0),
        );
        assert!(hour > now, "{hour:?} {now:?}");
        // "Locked" does not outlive it.
        assert_eq!(sync.status_after(64.0).state, SysState::Locked);
        let late = sync.status_after(86_400.0);
        assert_eq!(late.state, SysState::Locking);
        assert!(late.estimated_error_ns.unwrap() > 5e6);

        // PI has no model of its error, so it gives no figure, and "locked"
        // is of the readings alone.
        let mut cfg = SysConfig::ntp(64.0);
        cfg.servo = ServoKind::Pi;
        let mut sync = SysSync::new(cfg, 0.0);
        for k in 0..8 {
            sync.set_noise(1e6);
            sync.reading(ntp_reading(f64::from(k) * 64.0, 1_000));
        }
        let st = sync.status_after(64.0);
        assert_eq!((st.state, st.estimated_error_ns), (SysState::Locked, None));
    }

    /// Microseconds for two days, and then milliseconds: it finds out by
    /// itself, and still follows the clock's own frequency when it changes.
    #[test]
    fn noise_that_grows_is_learnt() {
        let mut sync = SysSync::new(SysConfig::ntp(256.0), 0.0);
        sync.set_noise(20_000.0);
        let (mut clock_ns, mut freq, mut late) = (0.0f64, 0.0, Vec::new());
        let mut x = 1u32;
        for k in 0..1000 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let u = f64::from(x >> 8) / f64::from(1 << 24) - 0.5;
            let noise = u * if k < 600 { 60e3 } else { 10e6 };
            let ppm = if k < 700 { 10.0 } else { 13.0 };
            for a in sync.reading(ntp_reading(f64::from(k) * 256.0, (clock_ns + noise) as i64)) {
                match a {
                    Action::Step(by) => clock_ns += by as f64,
                    Action::SetFrequency(f) => freq = f,
                }
            }
            clock_ns += (freq + ppm * 1e3) * 256.0;
            if k >= 750 {
                late.push(clock_ns / 1e6);
            }
        }
        let rms = (late.iter().map(|e| e * e).sum::<f64>() / late.len() as f64).sqrt();
        assert!(rms < 2.0, "{rms} ms");
    }

    #[test]
    fn holdover_comes_at_the_third_missed_poll_at_any_interval() {
        for (first, then) in [(64.0, 64.0), (64.0, 1024.0), (1024.0, 64.0), (64.0, 16.0)] {
            let mut sync = SysSync::new(SysConfig::ntp(first), 0.0);
            sync.set_interval(then);
            for i in 0..4 {
                sync.reading(ntp_reading(f64::from(i) * then, 1_000));
            }
            let missed: Vec<bool> = (4..8)
                .map(|i| {
                    sync.failed(f64::from(i) * then);
                    sync.status().state == SysState::Holdover
                })
                .collect();
            assert_eq!(missed, [false, false, true, true], "{first} to {then}");
        }
        // The default's figure is kept until the interval changes.
        let mut sync = SysSync::new(SysConfig::default(), 0.0);
        sync.set_interval(1.0);
        assert_eq!(sync.cfg.holdover_after_s, 3.0);
    }

    #[test]
    fn a_reading_near_a_leap_second_is_passed_over_on_utc_too() {
        let mut sync = SysSync::new(SysConfig::ntp(64.0), 0.0);
        for i in 0..8 {
            sync.reading(ntp_reading(f64::from(i) * 64.0, 0));
        }
        let before = sync.status().freq_ppb;
        // One clock has the leap second, the other not yet.
        let a = sync.reading_with(
            ntp_reading(8.0 * 64.0, 1_000_000_000),
            UtcOffset::built_in(),
            true,
        );
        assert!(a.is_empty(), "{a:?}");
        assert_eq!(sync.status().passed_over, 1);
        assert_eq!(sync.status().freq_ppb, before);
        // A new TAI - UTC figure means nothing to a UTC reference.
        let mut later = UtcOffset::built_in();
        later.seconds += 1;
        assert!(!sync
            .reading_with(ntp_reading(9.0 * 64.0, 0), later, false)
            .is_empty());
    }

    #[test]
    fn the_narrowest_bracket_is_taken_at_its_middle() {
        let r = best_of(
            &[(100, 5_000, 180), (200, 6_000, 210), (300, 7_000, 250)],
            Method::Extended,
        )
        .unwrap();
        assert_eq!(
            r,
            Reading {
                sys_ns: 205,
                phc_ns: 6_000,
                window_ns: 10,
                method: Method::Extended
            }
        );
        assert_eq!(best_of(&[], Method::Basic), None);
        // Only a bracket out of order: nothing.
        assert_eq!(best_of(&[(300, 7_000, 250)], Method::Basic), None);
    }

    #[test]
    fn the_system_clock_s_servo_models_the_oscillator_given() {
        // The same readings (a steady clock, the PHC on TAI) into two
        // syncs that differ only in the oscillator: the servo's bound
        // 60 s on is the model's.
        let bound = |oscillator| {
            let mut sync = SysSync::new(
                SysConfig {
                    oscillator,
                    ..SysConfig::default()
                },
                0.0,
            );
            for i in 0..60_i64 {
                let t = 1_000_000_000_000 + i * 1_000_000_000;
                sync.reading(Reading {
                    sys_ns: t,
                    phc_ns: t + 37_000_000_000 + (i % 3) * 10,
                    window_ns: 0,
                    method: Method::Precise,
                });
            }
            sync.servo.uncertainty(60.0).unwrap()
        };
        let crystal = bound(Oscillator::CRYSTAL);
        let ocxo = bound(Oscillator::OCXO);
        assert!(ocxo < crystal / 2.0, "OCXO {ocxo} ns, crystal {crystal} ns");
        assert_eq!(SysConfig::default().oscillator, Oscillator::CRYSTAL);
    }

    #[test]
    fn offsets_have_the_system_clock_ahead_positive() {
        let sync = SysSync::new(SysConfig::default(), 0.0);
        let r = Reading {
            sys_ns: 1_000_000_000_000,
            phc_ns: 1_000_000_000_000 + 37_000_000_000 - 500,
            window_ns: 0,
            method: Method::Precise,
        };
        assert_eq!(sync.offset_of(&r), 500);
        let utc = SysSync::new(
            SysConfig {
                timescale: Timescale::Utc,
                ..SysConfig::default()
            },
            0.0,
        );
        assert_eq!(utc.offset_of(&r), 500 - 37_000_000_000);
    }

    #[test]
    fn a_fast_system_clock_is_stepped_then_locked() {
        for kind in [ServoKind::Pi, ServoKind::Kalman] {
            let mut sync = SysSync::new(
                SysConfig {
                    servo: kind,
                    ..SysConfig::default()
                },
                0.0,
            );
            let tai = 37_000_000_000_i64;
            let mut phc = 1_800_000_000_000_000_000_i64 + tai;
            let mut err = 3_000_000.0_f64; // 3 ms ahead
            let mut freq = 0.0_f64;
            let mut seed = 7_u64;
            let mut last = Vec::new();
            for i in 0..120 {
                phc += 1_000_000_000;
                // 25 ppm fast, less the frequency set.
                err += 25_000.0 + freq;
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let jitter = ((seed >> 33) % 41) as f64 - 20.0;
                let sys = phc - tai + (err + jitter).round() as i64;
                for a in sync.reading(Reading {
                    sys_ns: sys,
                    phc_ns: phc,
                    window_ns: 60,
                    method: Method::Extended,
                }) {
                    match a {
                        Action::Step(by) => err += by as f64,
                        Action::SetFrequency(f) => freq = f,
                    }
                }
                if i >= 90 {
                    last.push(err);
                }
            }
            let s = sync.status();
            assert_eq!(s.state, SysState::Locked, "{kind:?}: {s:?}");
            assert!(s.steps >= 1, "{kind:?}");
            assert!(
                (freq + 25_000.0).abs() < 50.0,
                "{kind:?}: frequency {freq} ppb"
            );
            let worst = last.iter().map(|e| e.abs()).fold(0.0, f64::max);
            assert!(worst < 200.0, "{kind:?}: {worst} ns");
        }
    }

    #[test]
    fn the_kernel_s_leap_second_is_not_seen_by_the_servo() {
        use crate::utc_offset::LeapTable;
        // A leap second inserted at L: TAI − UTC 37 → 38.
        const NS: i64 = 1_000_000_000;
        let l = 2_000_000_000_i64;
        let table = LeapTable {
            entries: vec![(0, 37), (l, 38)],
            expires_unix: i64::MAX,
        };
        for kind in [ServoKind::Pi, ServoKind::Kalman] {
            let mut sync = SysSync::new(
                SysConfig {
                    servo: kind,
                    interval_s: 0.25,
                    utc_offset: UtcOffset::given(37),
                    ..SysConfig::default()
                },
                0.0,
            );
            // Readings every 250 ms from 60 s before to 60 s after; the
            // system clock on time, the kernel setting it back a
            // second at L.
            let mut phc = (l - 60 + 37) * NS;
            let mut steps = 0;
            let mut worst_freq = 0.0_f64;
            while phc < (l + 60 + 38) * NS {
                phc += NS / 4;
                let tai = phc.div_euclid(NS);
                let utc_true = phc - i64::from(table.at_tai(tai).unwrap()) * NS;
                let r = Reading {
                    sys_ns: utc_true,
                    phc_ns: phc,
                    window_ns: 50,
                    method: Method::Precise,
                };
                let o = UtcOffset::from_table_at_tai("f", &table, tai).unwrap();
                for a in sync.reading_with(r, o, table.near_leap(tai, 2)) {
                    match a {
                        Action::Step(by) => {
                            steps += 1;
                            assert!(by.abs() < NS / 2, "{kind:?}: a step of {by}");
                        }
                        Action::SetFrequency(f) => worst_freq = worst_freq.max(f.abs()),
                    }
                }
                if let Some(off) = sync.status().offset_ns {
                    assert!(off.abs() < 1e6, "{kind:?}: the servo saw {off} ns");
                }
            }
            let st = sync.status();
            assert_eq!(st.utc_offset.seconds, 38);
            assert!(st.passed_over >= 16, "{kind:?}: {}", st.passed_over);
            assert!(steps <= 1, "{kind:?}: only the first step, if any");
            assert!(worst_freq < 100.0, "{kind:?}: {worst_freq} ppb");
        }
    }

    /// |offset| median and 99th percentile after 60 s of a 600 s run on a
    /// crystal-like clock: random-walk FM of `rw_ppb` at 1 s and white
    /// reading noise of `noise_ns`, both servos as made here.
    fn wandering_clock(kind: ServoKind, rw_ppb: f64, noise_ns: f64, seed: u64) -> (f64, f64) {
        let mut sync = SysSync::new(
            SysConfig {
                servo: kind,
                utc_offset: UtcOffset::given(0),
                ..SysConfig::default()
            },
            0.0,
        );
        let mut seed = seed;
        let mut gauss = move || {
            // Box-Muller on a 64-bit LCG.
            let mut u = || {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                ((seed >> 11) as f64 + 0.5) / (1u64 << 53) as f64
            };
            let (a, b) = (u(), u());
            (-2.0 * a.ln()).sqrt() * (2.0 * std::f64::consts::PI * b).cos()
        };
        let (mut x, mut y, mut f) = (0.0_f64, -22_400.0_f64, 22_400.0_f64);
        let mut phc = 1_800_000_000_000_000_000_i64;
        let mut errs = Vec::new();
        for k in 0..600 {
            phc += 1_000_000_000;
            let r = Reading {
                sys_ns: phc + (x + noise_ns * gauss()).round() as i64,
                phc_ns: phc,
                window_ns: 1_000,
                method: Method::Extended,
            };
            for a in sync.reading(r) {
                match a {
                    Action::Step(by) => x += by as f64,
                    Action::SetFrequency(v) => f = v,
                }
            }
            if k >= 60 {
                errs.push(x.abs());
            }
            x += y + f;
            y += (3.0 * rw_ppb * rw_ppb).sqrt() * gauss();
        }
        errs.sort_by(f64::total_cmp);
        (errs[errs.len() / 2], errs[errs.len() * 99 / 100])
    }

    #[test]
    fn a_wandering_crystal_is_followed_as_closely_as_by_pi() {
        // The noise measured on a Raspberry Pi 5 (see
        // CRYSTAL_RWFM_ADEV_1S): 1.75 ppb random-walk FM, 18 ns readings.
        let (mut kalman, mut pi) = ((0.0, 0.0), (0.0, 0.0));
        for seed in 1..=4 {
            let k = wandering_clock(ServoKind::Kalman, 1.75, 18.0, seed);
            let p = wandering_clock(ServoKind::Pi, 1.75, 18.0, seed);
            kalman = (kalman.0 + k.0 / 4.0, kalman.1 + k.1 / 4.0);
            pi = (pi.0 + p.0 / 4.0, pi.1 + p.1 / 4.0);
        }
        // With the servo's default model it was 72/264 ns here, PI 13/48.
        assert!(
            kalman.0 <= pi.0 * 1.2,
            "median: Kalman {kalman:?}, PI {pi:?}"
        );
        assert!(kalman.1 <= pi.1 * 1.2, "p99: Kalman {kalman:?}, PI {pi:?}");
    }

    #[test]
    fn a_restarted_servo_steps_again_on_its_first_decision() {
        for kind in [ServoKind::Pi, ServoKind::Kalman] {
            let mut sync = SysSync::new(
                SysConfig {
                    servo: kind,
                    utc_offset: UtcOffset::given(0),
                    ..SysConfig::default()
                },
                0.0,
            );
            let read = |sync: &mut SysSync, k: i64, off: i64| {
                let t = 1_000_000_000_000 + k * 1_000_000_000;
                sync.reading(Reading {
                    sys_ns: t + off,
                    phc_ns: t,
                    window_ns: 0,
                    method: Method::Precise,
                })
            };
            for k in 0..10 {
                read(&mut sync, k, 0);
            }
            // 1 ms off now: a locked servo slews it (no later step policy).
            let slewed = read(&mut sync, 10, 1_000_000);
            assert!(
                !slewed.iter().any(|a| matches!(a, Action::Step(_))),
                "{kind:?}"
            );
            sync.restart();
            let steps: usize = (11..16)
                .map(|k| {
                    read(&mut sync, k, 1_000_000)
                        .iter()
                        .filter(|a| matches!(a, Action::Step(_)))
                        .count()
                })
                .sum();
            assert_eq!(steps, 1, "{kind:?}: one first step after the restart");
        }
    }

    #[test]
    fn failed_readings_bring_holdover() {
        let mut sync = SysSync::new(SysConfig::default(), 0.0);
        // Nothing to hold over before any reading.
        assert!(sync.failed(0.0).is_empty());
        sync.reading(Reading {
            sys_ns: 0,
            phc_ns: 37_000_000_000,
            window_ns: 0,
            method: Method::Precise,
        });
        assert!(sync.failed(10.0).is_empty());
        assert!(sync.failed(12.0).is_empty());
        let a = sync.failed(13.0);
        assert!(matches!(a[..], [Action::SetFrequency(_)]));
        assert_eq!(sync.status().state, SysState::Holdover);
        assert!(sync.failed(14.0).is_empty());
        assert_eq!(sync.status().failures, 5);
    }

    /// A closed loop at NTP's polls: a system clock 0.5 s fast and 20 ppm
    /// fast is stepped once, then held by frequency alone.
    #[test]
    fn an_ntp_client_steps_once_then_slews() {
        for kind in [ServoKind::Kalman, ServoKind::Pi] {
            let poll = 64.0;
            let mut sync = SysSync::new(
                SysConfig {
                    servo: kind,
                    ..SysConfig::ntp(poll)
                },
                0.0,
            );
            assert_eq!(sync.interval_s(), poll);
            // The system clock's error, ns, and its frequency error, ppb.
            let mut error_ns = 500_000_000.0f64;
            let natural_ppb = 20_000.0;
            let mut set_ppb = 0.0;
            let mut steps = 0;
            let mut last = 0.0;
            for k in 0..200i64 {
                let true_ns = 1_800_000_000_000_000_000 + k * 64_000_000_000;
                let sys_ns = true_ns + error_ns.round() as i64;
                for a in sync.reading(Reading {
                    sys_ns,
                    phc_ns: true_ns,
                    window_ns: 300_000,
                    method: Method::Ntp,
                }) {
                    match a {
                        Action::Step(by) => {
                            error_ns += by as f64;
                            steps += 1;
                            assert!(k < 3, "{kind:?}: a step at poll {k}");
                        }
                        Action::SetFrequency(ppb) => set_ppb = ppb,
                    }
                }
                error_ns += (natural_ppb + set_ppb) * poll;
                last = error_ns;
            }
            assert_eq!(steps, 1, "{kind:?}");
            assert!(last.abs() < 1_000.0, "{kind:?}: {last} ns at the end");
            assert_eq!(sync.status().state, SysState::Locked, "{kind:?}");
            assert_eq!(sync.status().method.map(Method::name), Some("ntp"));
        }
    }

    /// A poll interval that changes reaches the servo.
    #[test]
    fn the_interval_follows_the_poll() {
        let mut sync = SysSync::new(SysConfig::ntp(64.0), 0.0);
        sync.set_interval(1024.0);
        assert_eq!(sync.interval_s(), 1024.0);
        sync.restart();
        assert_eq!(sync.interval_s(), 1024.0);
        let n = SysConfig::ntp(256.0);
        // From the first missed poll: past the second, before the third is
        // a poll old (`holdover_comes_at_the_third_missed_poll...`).
        assert_eq!(n.holdover_after_s, 384.0);
        assert_eq!(n.timescale, Timescale::Utc);
        assert_eq!(n.source, StampSource::Software);
        assert_eq!(n.steps.step_threshold_ns, 0.0);
    }
}
