// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Does the Kalman servo hold a system clock at NTP's poll intervals?
//! It was tuned at PTP's 1/8 s; Anyway's NTP daemon (Anyway Clock,
//! `docs/design/ntp-daemon.md`) is to feed it one sample per poll, 64 s to
//! 1024 s apart, with software stamps and millisecond-scale delay noise.
//!
//! The model ([`sim::ntp_scenario`]): a Raspberry Pi's system clock (the
//! oscillator Stream measured, extrapolated past 128 s), kernel software
//! stamps, one NTP exchange per poll, over a LAN or across the internet,
//! 400 polls a run, ten seeds. Per run, after 60 polls of warm-up:
//!
//! 1. no step;
//! 2. the Kalman servo with NTP's setting ([`KalmanConfig::ntp`]), told the
//!    path's noise right, ten times too small or ten times too large, has an RMS time error no worse
//!    than the PI servo's (the linuxptp-like control), on the mean over
//!    the seeds;
//! 3. its own stated uncertainty is honest: the true error (less the half
//!    of the path asymmetry no NTP client can see) is within three of its
//!    standard deviations for at least 90 % of the samples.
//!
//! The simulator is deterministic, so these are regression checks of
//! fixed numbers; the table prints with `--nocapture`.

use anyway_ptp_servo::report::pi_for;
use anyway_ptp_servo::sim::{ntp_internet, ntp_lan, ntp_scenario, run, Scenario, Trace};
use anyway_ptp_servo::{Decision, Estimate, KalmanConfig, KalmanServo, Sample, Servo, ServoKind};

const SEEDS: u64 = 10;

/// The setting the NTP discipline uses ([`KalmanConfig::ntp`], the one
/// place it is written), told the path's noise as the first burst shows
/// it.
fn ntp_kalman(sc: &Scenario, told_ns: f64) -> KalmanServo {
    let mut k = KalmanServo::new(
        KalmanConfig {
            steps: sc.steps,
            wfm_adev_1s: sc.stated.wfm_adev_1s,
            rwfm_adev_1s: sc.stated.rwfm_adev_1s,
            ..KalmanConfig::ntp()
        },
        sc.source,
        0.0,
    );
    k.set_measurement_std(told_ns);
    k
}

/// Records the servo's estimate after every sample.
struct Watch<S: Servo> {
    inner: S,
    seen: Vec<Option<Estimate>>,
}

impl<S: Servo> Servo for Watch<S> {
    fn sample(&mut self, s: &Sample) -> Decision {
        let d = self.inner.sample(s);
        self.seen.push(self.inner.estimate());
        d
    }
    fn set_interval(&mut self, i: f64) {
        self.inner.set_interval(i)
    }
    fn reset(&mut self) {
        self.inner.reset()
    }
    fn freq_ppb(&self) -> f64 {
        self.inner.freq_ppb()
    }
    fn holdover_freq_ppb(&self) -> f64 {
        self.inner.holdover_freq_ppb()
    }
    fn enter_holdover(&mut self) -> f64 {
        self.inner.enter_holdover()
    }
    fn estimate(&self) -> Option<Estimate> {
        self.inner.estimate()
    }
    fn uncertainty(&self, e: f64) -> Option<f64> {
        self.inner.uncertainty(e)
    }
    fn kind(&self) -> ServoKind {
        self.inner.kind()
    }
}

struct Figures {
    rms_ns: f64,
    p99_ns: f64,
    late_steps: usize,
    covered: f64,
}

fn figures(sc: &Scenario, tr: &Trace, seen: &[Option<Estimate>]) -> Figures {
    let w = (sc.warmup_s / sc.interval_s) as usize;
    let tie = &tr.tie_ns[w..];
    let rms_ns = (tie.iter().map(|x| x * x).sum::<f64>() / tie.len() as f64).sqrt();
    let mut a: Vec<f64> = tie.iter().map(|x| x.abs()).collect();
    a.sort_by(|x, y| x.total_cmp(y));
    let p99_ns = a[(a.len() * 99).div_ceil(100) - 1];
    let late_steps = tr.steps.iter().filter(|s| s.0 >= sc.warmup_s).count();
    let (mut inside, mut all) = (0usize, 0usize);
    for (rec, est) in tr.log.iter().zip(seen) {
        if rec.t_s < sc.warmup_s {
            continue;
        }
        let (Some(e), tick) = (est, (rec.t_s / sc.interval_s).round() as usize) else {
            continue;
        };
        let Some(sd) = e.offset_std_ns else { continue };
        let step: f64 = tr
            .steps
            .iter()
            .filter(|s| s.0 == rec.t_s)
            .map(|s| s.1)
            .sum();
        let truth = tr.tie_ns[tick] + step + sc.network.asymmetry_ns / 2.0;
        all += 1;
        if (truth - e.offset_ns).abs() <= 3.0 * sd {
            inside += 1;
        }
    }
    Figures {
        rms_ns,
        p99_ns,
        late_steps,
        covered: inside as f64 / all.max(1) as f64,
    }
}

#[test]
fn the_kalman_servo_holds_at_ntp_poll_intervals() {
    // The paths' jitter, and what a misleading first burst might say.
    let nets = [("LAN", ntp_lan(), 20e3), ("internet", ntp_internet(), 1e6)];
    for (net_name, net, jitter_ns) in nets {
        for (poll, told) in [64.0, 256.0, 1024.0]
            .into_iter()
            .flat_map(|p| [1.0, 0.1, 10.0].map(|t| (p, t)))
        {
            let sc = ntp_scenario("ntp", "NTP-disciplined Pi system clock", poll, net);
            let (mut k_rms, mut pi_rms) = (0.0, 0.0);
            for seed in 1..=SEEDS {
                let mut k = Watch {
                    inner: ntp_kalman(&sc, told * jitter_ns),
                    seen: Vec::new(),
                };
                let tr = run(&sc, &mut k, seed);
                let f = figures(&sc, &tr, &k.seen);
                let mut pi = Watch {
                    inner: pi_for(&sc),
                    seen: Vec::new(),
                };
                let tr_pi = run(&sc, &mut pi, seed);
                let g = figures(&sc, &tr_pi, &pi.seen);
                eprintln!(
                    "{net_name:8} poll {poll:5} s told x{told:<4} seed {seed}: Kalman RMS {:8.1} µs p99 {:8.1} µs, 3σ holds {:5.1} %; PI RMS {:8.1} µs p99 {:8.1} µs",
                    f.rms_ns / 1e3,
                    f.p99_ns / 1e3,
                    100.0 * f.covered,
                    g.rms_ns / 1e3,
                    g.p99_ns / 1e3,
                );
                assert_eq!(
                    f.late_steps, 0,
                    "{net_name} {poll} s seed {seed}: a step after warm-up"
                );
                assert!(
                    f.covered >= 0.90,
                    "{net_name} {poll} s seed {seed}: the stated uncertainty held for {:.1} % only",
                    100.0 * f.covered
                );
                k_rms += f.rms_ns;
                pi_rms += g.rms_ns;
            }
            assert!(
                k_rms <= pi_rms,
                "{net_name} {poll} s told x{told}: Kalman RMS {:.1} µs against PI {:.1} µs",
                k_rms / SEEDS as f64 / 1e3,
                pi_rms / SEEDS as f64 / 1e3
            );
        }
    }
}
