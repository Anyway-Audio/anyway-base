// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A network card's PTP hardware clock (PHC, `/dev/ptpN`) read against the
//! system clock on Linux. It only reads: steering a card's clock is not
//! here.
//!
//! Written from `linux/ptp_clock.h` and Documentation/driver-api/ptp.rst.
//! Moved out of `anyway-stream`'s `phc_tools::linux` (`RealtimeReader`).

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;

use crate::sys::{best_of, Method, Reading};

/// The largest `n_samples` of `PTP_SYS_OFFSET_EXTENDED` and
/// `PTP_SYS_OFFSET` (`PTP_MAX_SAMPLES`).
pub const MAX_SAMPLES: usize = 25;

/// Failures in a row after which a method is left alone for
/// [`REST_READINGS`] readings.
const FAILURES: u32 = 3;
/// See [`FAILURES`].
const REST_READINGS: u32 = 64;

pub(crate) fn ioctl<T>(file: &File, request: libc::Ioctl, arg: &mut T) -> io::Result<()> {
    // SAFETY: `arg` is the structure the request names, valid for the
    // kernel to read and write.
    let r = unsafe { libc::ioctl(file.as_raw_fd(), request as _, arg as *mut T) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn time_ns(t: libc::ptp_clock_time) -> i64 {
    t.sec
        .saturating_mul(1_000_000_000)
        .saturating_add(i64::from(t.nsec))
}

/// What a PHC offers (`PTP_CLOCK_GETCAPS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Caps {
    /// Largest frequency adjustment, ppb.
    pub max_adj_ppb: i32,
    /// External timestamp channels.
    pub n_ext_ts: i32,
    /// Programmable pins.
    pub n_pins: i32,
    /// Whether `PTP_SYS_OFFSET_PRECISE` is offered.
    pub cross_timestamping: bool,
    /// Whether the card's own pulse per second can be delivered as a
    /// kernel PPS source ([`crate::pps`]).
    pub pps: bool,
}

/// One way of reading, and how it has gone.
#[derive(Debug, Clone, Copy, Default)]
struct Way {
    never: bool,
    failed: u32,
    rest: u32,
}

impl Way {
    fn wanted(&mut self) -> bool {
        self.rest = self.rest.saturating_sub(1);
        !self.never && self.rest == 0
    }

    fn went(&mut self, r: &io::Result<Reading>) {
        match r {
            Ok(_) => self.failed = 0,
            Err(e) if not_offered(e) => self.never = true,
            Err(_) => {
                self.failed += 1;
                if self.failed >= FAILURES {
                    self.failed = 0;
                    self.rest = REST_READINGS;
                }
            }
        }
    }
}

/// Whether the error says that the driver or the kernel has no such
/// request, and not that it did not work this time.
fn not_offered(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::ENOTTY | libc::EINVAL | libc::ENOSYS)
    )
}

/// Reads a PHC against `CLOCK_REALTIME`, by the best method it offers:
/// `PTP_SYS_OFFSET_PRECISE` (both clocks latched together), else the
/// narrowest of several `PTP_SYS_OFFSET_EXTENDED` brackets, else of
/// `PTP_SYS_OFFSET`'s. [`Reading::method`] says which it was.
///
/// A method the driver does not have is not tried again. One that fails
/// now and then is: a card may be busy, and the next method is worse.
///
/// A reading can block: the driver may wait for the card, for its lock or
/// for a slow bus, and there is no time limit to set. Read on a thread that
/// holds nothing others wait for.
///
/// Opening the device needs the right to read it (root's, by default);
/// reading needs nothing more. The card's clock may be on TAI: see
/// [`crate::Timescale`].
#[derive(Debug)]
pub struct PhcReader {
    file: File,
    samples: usize,
    precise: Way,
    extended: Way,
}

impl PhcReader {
    /// Opens the PHC at `path` (`/dev/ptp0`), taking the best of `samples`
    /// (1 to [`MAX_SAMPLES`]) at each reading.
    pub fn open(path: impl AsRef<Path>, samples: usize) -> io::Result<Self> {
        let path = path.as_ref();
        let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
        let reader = Self::from_file(File::open(path).map_err(named)?, samples);
        reader
            .caps()
            .map_err(|e| io::Error::new(e.kind(), format!("{}: not a PHC: {e}", path.display())))?;
        Ok(reader)
    }

    /// Reads the PHC open as `file` (a duplicate of a descriptor held
    /// elsewhere, say).
    pub fn from_file(file: File, samples: usize) -> Self {
        PhcReader {
            file,
            samples: samples.clamp(1, MAX_SAMPLES),
            precise: Way::default(),
            extended: Way::default(),
        }
    }

    /// Only the method named (for a comparison that must use one);
    /// [`Method::Basic`] for any that is not a PHC's.
    pub fn only(mut self, method: Method) -> Self {
        self.precise.never = method != Method::Precise;
        self.extended.never = method != Method::Extended;
        self
    }

    /// What it offers.
    pub fn caps(&self) -> io::Result<Caps> {
        // SAFETY: all-zero is a valid ptp_clock_caps.
        let mut c: libc::ptp_clock_caps = unsafe { std::mem::zeroed() };
        ioctl(&self.file, libc::PTP_CLOCK_GETCAPS, &mut c)?;
        Ok(Caps {
            max_adj_ppb: c.max_adj,
            n_ext_ts: c.n_ext_ts,
            n_pins: c.n_pins,
            cross_timestamping: c.cross_timestamping != 0,
            pps: c.pps != 0,
        })
    }

    /// One reading.
    pub fn read(&mut self) -> io::Result<Reading> {
        let (file, samples) = (&self.file, self.samples);
        read_best(&mut self.precise, &mut self.extended, |m| match m {
            Method::Precise => read_precise(file),
            Method::Extended => read_extended(file, samples),
            _ => read_basic(file, samples),
        })
    }
}

fn read_best(
    precise: &mut Way,
    extended: &mut Way,
    mut read: impl FnMut(Method) -> io::Result<Reading>,
) -> io::Result<Reading> {
    for (way, method) in [(precise, Method::Precise), (extended, Method::Extended)] {
        if way.wanted() {
            let r = read(method);
            way.went(&r);
            if r.is_ok() {
                return r;
            }
        }
    }
    read(Method::Basic)
}

fn read_precise(file: &File) -> io::Result<Reading> {
    // SAFETY: all-zero is valid.
    let mut o: libc::ptp_sys_offset_precise = unsafe { std::mem::zeroed() };
    ioctl(file, libc::PTP_SYS_OFFSET_PRECISE, &mut o)?;
    Ok(Reading {
        sys_ns: time_ns(o.sys_realtime),
        phc_ns: time_ns(o.device),
        window_ns: 0,
        method: Method::Precise,
    })
}

fn read_extended(file: &File, samples: usize) -> io::Result<Reading> {
    // SAFETY: all-zero is valid; clockid 0 is CLOCK_REALTIME, which
    // kernels before the field existed read too.
    let mut o: libc::ptp_sys_offset_extended = unsafe { std::mem::zeroed() };
    o.n_samples = samples as _;
    o.clockid = libc::CLOCK_REALTIME as _;
    ioctl(file, libc::PTP_SYS_OFFSET_EXTENDED, &mut o)?;
    let brackets: Vec<(i64, i64, i64)> = o.ts[..samples]
        .iter()
        .map(|[b, p, a]| (time_ns(*b), time_ns(*p), time_ns(*a)))
        .collect();
    best_of(&brackets, Method::Extended).ok_or_else(|| io::Error::other("no reading in order"))
}

fn read_basic(file: &File, samples: usize) -> io::Result<Reading> {
    // SAFETY: all-zero is valid.
    let mut o: libc::ptp_sys_offset = unsafe { std::mem::zeroed() };
    o.n_samples = samples as _;
    ioctl(file, libc::PTP_SYS_OFFSET, &mut o)?;
    // System, PHC, system, PHC, ..., system.
    let brackets: Vec<(i64, i64, i64)> = (0..samples)
        .map(|i| {
            (
                time_ns(o.ts[2 * i]),
                time_ns(o.ts[2 * i + 1]),
                time_ns(o.ts[2 * i + 2]),
            )
        })
        .collect();
    best_of(&brackets, Method::Basic).ok_or_else(|| io::Error::other("no reading in order"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(method: Method) -> Reading {
        Reading {
            sys_ns: 0,
            phc_ns: 0,
            window_ns: 0,
            method,
        }
    }

    /// The methods of `n` readings where `fails` says what goes wrong.
    fn run(n: u32, fails: impl Fn(u32, Method) -> Option<i32>) -> (Vec<Method>, u32) {
        let (mut p, mut e) = (Way::default(), Way::default());
        let mut asked = 0;
        let got = (0..n)
            .map(|k| {
                read_best(&mut p, &mut e, |m| {
                    asked += u32::from(m == Method::Precise);
                    match fails(k, m) {
                        Some(errno) => Err(io::Error::from_raw_os_error(errno)),
                        None => Ok(reading(m)),
                    }
                })
                .unwrap()
                .method
            })
            .collect();
        (got, asked)
    }

    #[test]
    fn a_method_the_driver_has_not_is_tried_once() {
        let (got, asked) = run(100, |_, m| {
            (m == Method::Precise).then_some(libc::EOPNOTSUPP)
        });
        assert!(got.iter().all(|m| *m == Method::Extended));
        assert_eq!(asked, 1);
        let (got, _) = run(5, |_, m| (m != Method::Basic).then_some(libc::ENOTTY));
        assert!(got.iter().all(|m| *m == Method::Basic));
    }

    #[test]
    fn a_failure_now_and_then_does_not_cost_the_best_method() {
        let (got, _) = run(100, |k, m| {
            (m == Method::Precise && k % 10 == 0).then_some(libc::EBUSY)
        });
        let precise = got.iter().filter(|m| **m == Method::Precise).count();
        assert_eq!(precise, 90);
        // One that always fails is not asked every time, nor forgotten.
        let (_, asked) = run(1000, |_, m| {
            (m == Method::Precise).then_some(libc::ETIMEDOUT)
        });
        assert!((30..=60).contains(&asked), "{asked}");
        let (got, _) = run(200, |k, m| {
            (m == Method::Precise && k < 10).then_some(libc::ETIMEDOUT)
        });
        assert_eq!(got.last(), Some(&Method::Precise), "it comes back");
    }

    #[test]
    fn what_is_not_a_phc_is_refused() {
        let e = PhcReader::open("/dev/null", 5).unwrap_err();
        assert!(e.to_string().contains("/dev/null: not a PHC"), "{e}");
        assert!(PhcReader::open("/dev/ptp-none", 5).is_err());
    }

    /// Needs a PHC: run in a virtual machine (`ptp_kvm`) or on a card,
    /// `ANYWAY_TEST_PHC=/dev/ptp0`.
    #[test]
    #[ignore = "needs a PHC"]
    fn a_real_phc() {
        let path = std::env::var("ANYWAY_TEST_PHC").unwrap_or("/dev/ptp0".into());
        let mut r = PhcReader::open(&path, 10).unwrap();
        let caps = r.caps().unwrap();
        println!("{path}: {caps:?}");
        let mut last: Option<Reading> = None;
        for _ in 0..20 {
            let now = r.read().unwrap();
            assert!((0..1_000_000).contains(&now.window_ns), "{now:?}");
            if let Some(l) = last {
                let (sys, phc) = (now.sys_ns - l.sys_ns, now.phc_ns - l.phc_ns);
                assert!(sys > 0 && (sys - phc).abs() < 1_000_000, "{l:?} {now:?}");
            }
            last = Some(now);
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        println!("{last:?}");
        if caps.cross_timestamping {
            assert_eq!(last.unwrap().method, Method::Precise);
        }
        for m in [Method::Extended, Method::Basic] {
            let file = File::open(&path).unwrap();
            let one = PhcReader::from_file(file, 10).only(m).read().unwrap();
            println!("{one:?}");
            let apart = |r: &Reading| r.sys_ns - r.phc_ns;
            let differ = apart(&one) - apart(&last.unwrap());
            assert!(differ.abs() < 1_000_000, "{one:?} {last:?}");
        }
    }
}
