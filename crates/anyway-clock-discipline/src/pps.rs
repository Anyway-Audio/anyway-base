// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A pulse per second on Linux (`/dev/ppsN`): the kernel stamps the edge
//! with the system clock, and this reads the stamps. For a board with a
//! receiver's pulse on a pin and no card clock to take it.
//!
//! The interface is RFC 2783's, through the kernel's requests
//! (`linux/pps.h`, Documentation/driver-api/pps.rst).
//!
//! A pulse says when a second began, not which one. [`Pulse::reading`]
//! takes the nearest, so the clock has to be right to well within half a
//! second already, by other means.

use std::fs::File;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::phc::ioctl;
use crate::sys::{Method, Reading};

/// A pulse further than this from the nearest second numbers none, ns
/// (RFC 5905 uses the same 0.4 s).
pub const MAX_FROM_SECOND_NS: i64 = 400_000_000;

const SECOND_NS: i64 = 1_000_000_000;

/// `struct pps_ktime`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KTime {
    sec: i64,
    nsec: i32,
    flags: u32,
}

/// `struct pps_kinfo`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KInfo {
    assert_sequence: u32,
    clear_sequence: u32,
    assert_tu: KTime,
    clear_tu: KTime,
    current_mode: libc::c_int,
}

/// `struct pps_kparams`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KParams {
    api_version: libc::c_int,
    mode: libc::c_int,
    assert_off_tu: KTime,
    clear_off_tu: KTime,
}

/// `struct pps_fdata`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FData {
    info: KInfo,
    timeout: KTime,
}

// The header gives these the size of a pointer, not of the structure.
const PPS_GETPARAMS: libc::Ioctl = libc::_IOR::<*mut KParams>(b'p' as u32, 0xa1);
const PPS_SETPARAMS: libc::Ioctl = libc::_IOW::<*mut KParams>(b'p' as u32, 0xa2);
const PPS_GETCAP: libc::Ioctl = libc::_IOR::<*mut libc::c_int>(b'p' as u32, 0xa3);
const PPS_FETCH: libc::Ioctl = libc::_IOWR::<*mut FData>(b'p' as u32, 0xa4);

const PPS_API_VERS_1: libc::c_int = 1;
const PPS_CAPTUREASSERT: libc::c_int = 0x01;
const PPS_CAPTURECLEAR: libc::c_int = 0x02;
const PPS_OFFSETASSERT: libc::c_int = 0x10;
const PPS_OFFSETCLEAR: libc::c_int = 0x20;
const PPS_CANWAIT: libc::c_int = 0x100;
const PPS_TSFMT_TSPEC: libc::c_int = 0x1000;

/// Which edge of the pulse marks the second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edge {
    /// The kernel's "assert": the rising edge, unless the source is set up
    /// the other way.
    Assert,
    /// The other one.
    Clear,
}

impl Edge {
    fn capture(self) -> libc::c_int {
        match self {
            Edge::Assert => PPS_CAPTUREASSERT,
            Edge::Clear => PPS_CAPTURECLEAR,
        }
    }

    /// The mode to set, if `mode` does not capture this edge or adds an
    /// offset to its stamps (which another program set, and which would be
    /// in every reading unseen). The other edge is left as it is.
    fn mode_to_set(self, mode: libc::c_int) -> Option<libc::c_int> {
        let offset = match self {
            Edge::Assert => PPS_OFFSETASSERT,
            Edge::Clear => PPS_OFFSETCLEAR,
        };
        let right = mode & self.capture() != 0 && mode & offset == 0;
        (!right).then_some((mode | self.capture() | PPS_TSFMT_TSPEC) & !offset)
    }
}

/// One pulse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pulse {
    /// The system clock at the edge (`CLOCK_REALTIME`), ns since 1970.
    pub sys_ns: i64,
    /// The kernel's count of these edges.
    pub sequence: u32,
    /// Pulses since the one before that were not read.
    pub missed: u32,
}

impl Pulse {
    /// The system clock less the nearest second, ns.
    pub fn from_second_ns(&self) -> i64 {
        (self.sys_ns + SECOND_NS / 2).rem_euclid(SECOND_NS) - SECOND_NS / 2
    }

    /// As a reading for [`crate::sys::SysSync`] on UTC, the pulse taken to
    /// mark the nearest second; `None` further than [`MAX_FROM_SECOND_NS`]
    /// from it. The caller knows the clock to be right to within that, and
    /// not near a leap second.
    pub fn reading(&self) -> Option<Reading> {
        let off = self.from_second_ns();
        (off.abs() <= MAX_FROM_SECOND_NS).then_some(Reading {
            sys_ns: self.sys_ns,
            phc_ns: self.sys_ns - off,
            window_ns: 0,
            method: Method::Pps,
        })
    }
}

/// Reads a kernel PPS source, one pulse at a time.
#[derive(Debug)]
pub struct PpsReader {
    file: File,
    edge: Edge,
    last: u32,
}

impl PpsReader {
    /// Opens the source at `path` (`/dev/pps0`). Pulses count from now on:
    /// one the kernel still holds may be from long ago.
    ///
    /// Opening needs the right to read the device. If the source is not set
    /// to capture `edge`, or another program has set an offset for it, it
    /// is set here, which needs `CAP_SYS_TIME`.
    pub fn open(path: impl AsRef<Path>, edge: Edge) -> io::Result<Self> {
        let path = path.as_ref();
        let named = |what: &str, e: io::Error| {
            io::Error::new(e.kind(), format!("{}: {what}{e}", path.display()))
        };
        let lacks = |what: &str| {
            let why = format!("{}: the source cannot {what}", path.display());
            io::Error::new(io::ErrorKind::Unsupported, why)
        };
        let file = File::open(path).map_err(|e| named("", e))?;
        let mut cap: libc::c_int = 0;
        ioctl(&file, PPS_GETCAP, &mut cap).map_err(|e| named("not a PPS source: ", e))?;
        if cap & edge.capture() == 0 {
            return Err(lacks(&format!("capture the {edge:?} edge")));
        }
        if cap & PPS_CANWAIT == 0 {
            return Err(lacks("wait for a pulse"));
        }
        let mut params = KParams::default();
        ioctl(&file, PPS_GETPARAMS, &mut params).map_err(|e| named("its settings: ", e))?;
        if let Some(mode) = edge.mode_to_set(params.mode) {
            params.api_version = PPS_API_VERS_1;
            params.mode = mode;
            ioctl(&file, PPS_SETPARAMS, &mut params)
                .map_err(|e| named(&format!("setting it to capture the {edge:?} edge: "), e))?;
        }
        let mut reader = PpsReader {
            file,
            edge,
            last: 0,
        };
        reader.last = reader.fetch(Duration::ZERO).map_err(|e| named("", e))?.0;
        Ok(reader)
    }

    /// The last edge's count and time, after waiting up to `wait` for
    /// another (of either kind); at once with no wait.
    fn fetch(&self, wait: Duration) -> io::Result<(u32, KTime)> {
        let mut f = FData {
            timeout: KTime {
                sec: i64::try_from(wait.as_secs()).unwrap_or(i64::MAX),
                nsec: wait.subsec_nanos() as i32,
                flags: 0,
            },
            ..FData::default()
        };
        ioctl(&self.file, PPS_FETCH, &mut f)?;
        Ok(match self.edge {
            Edge::Assert => (f.info.assert_sequence, f.info.assert_tu),
            Edge::Clear => (f.info.clear_sequence, f.info.clear_tu),
        })
    }

    /// The next pulse not yet given, waiting up to `timeout` for it;
    /// `None` when none came.
    pub fn next(&mut self, timeout: Duration) -> io::Result<Option<Pulse>> {
        // The kernel waits in ticks of its timer, 10 ms at the longest: a
        // shorter wait would be none.
        const TICK: Duration = Duration::from_millis(10);
        let end = Instant::now() + timeout;
        // One may have come since the last call; the kernel only waits for
        // those to come.
        let mut wait = Duration::ZERO;
        loop {
            match self.fetch(wait) {
                Ok((sequence, t)) if sequence != self.last => {
                    let missed = sequence.wrapping_sub(self.last).wrapping_sub(1);
                    self.last = sequence;
                    return Ok(Some(Pulse {
                        sys_ns: t
                            .sec
                            .saturating_mul(SECOND_NS)
                            .saturating_add(i64::from(t.nsec)),
                        sequence,
                        missed,
                    }));
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::ETIMEDOUT | libc::EINTR | libc::EAGAIN)
                    ) => {}
                Err(e) => return Err(e),
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            wait = left.max(TICK);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pulse_marks_the_nearest_second_if_one_is_near() {
        let at = |sys_ns| Pulse {
            sys_ns,
            sequence: 1,
            missed: 0,
        };
        let s = 1_797_900_000 * SECOND_NS;
        for (off, near) in [
            (0, true),
            (1_500, true),
            (-1_500, true),
            (400_000_000, true),
            (-400_000_000, true),
            (400_000_001, false),
            (-499_999_999, false),
        ] {
            assert_eq!(at(s + off).from_second_ns(), off);
            let r = at(s + off).reading();
            assert_eq!(r.is_some(), near, "{off}");
            if let Some(r) = r {
                assert_eq!((r.sys_ns, r.phc_ns, r.method), (s + off, s, Method::Pps));
            }
        }
        // Before 1970, as a clock without a battery may start.
        assert_eq!(at(-1_500).from_second_ns(), -1_500);
    }

    #[test]
    fn an_edge_not_captured_or_shifted_is_set() {
        let both = PPS_CAPTUREASSERT | PPS_CAPTURECLEAR;
        assert_eq!(Edge::Assert.mode_to_set(PPS_CAPTUREASSERT), None);
        assert_eq!(Edge::Clear.mode_to_set(both), None);
        assert_eq!(
            Edge::Clear.mode_to_set(PPS_CAPTUREASSERT),
            Some(both | PPS_TSFMT_TSPEC)
        );
        assert_eq!(
            Edge::Assert.mode_to_set(both | PPS_OFFSETASSERT | PPS_OFFSETCLEAR),
            Some(both | PPS_OFFSETCLEAR | PPS_TSFMT_TSPEC)
        );
    }

    #[test]
    fn the_requests_are_laid_out_as_the_header_says() {
        #[cfg(target_pointer_width = "64")]
        assert_eq!(std::mem::size_of::<FData>(), 64);
        assert_eq!(std::mem::size_of::<KTime>(), 16);
        // On the common (asm-generic) encoding, 64 bits.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        #[allow(clippy::unnecessary_cast)]
        {
            assert_eq!(PPS_GETPARAMS as u32, 0x8008_70a1);
            assert_eq!(PPS_SETPARAMS as u32, 0x4008_70a2);
            assert_eq!(PPS_GETCAP as u32, 0x8008_70a3);
            assert_eq!(PPS_FETCH as u32, 0xc008_70a4);
        }
    }

    #[test]
    fn what_is_not_a_source_is_refused() {
        let e = PpsReader::open("/dev/null", Edge::Assert).unwrap_err();
        assert!(e.to_string().contains("/dev/null: not a PPS source"), "{e}");
    }

    /// Needs a source of one pulse a second:
    /// `ANYWAY_TEST_PPS=/dev/pps0`.
    #[test]
    #[ignore = "needs a PPS source"]
    fn a_real_source() {
        let path = std::env::var("ANYWAY_TEST_PPS").unwrap_or("/dev/pps0".into());
        let mut r = PpsReader::open(&path, Edge::Assert).unwrap();
        let none = r.next(Duration::ZERO).unwrap();
        assert_eq!(none, None, "pulses count from the opening on");
        let first = r.next(Duration::from_secs(3)).unwrap().expect("a pulse");
        let second = r.next(Duration::from_secs(3)).unwrap().expect("another");
        println!("{first:?} {second:?}");
        assert_eq!((second.sequence, second.missed), (first.sequence + 1, 0));
        let apart = second.sys_ns - first.sys_ns;
        assert!((apart - SECOND_NS).abs() < 50_000_000, "{apart}");
        // A wait shorter than the time to the next.
        let t = Instant::now();
        assert_eq!(r.next(Duration::from_millis(200)).unwrap(), None);
        assert!(
            t.elapsed() < Duration::from_millis(400),
            "{:?}",
            t.elapsed()
        );
        // Three go by unread: the last is given at once, and the others said.
        std::thread::sleep(Duration::from_millis(3000));
        let t = Instant::now();
        let late = r.next(Duration::from_secs(3)).unwrap().expect("a pulse");
        println!("{late:?}");
        assert!(t.elapsed() < Duration::from_millis(50));
        assert!((1..=3).contains(&late.missed), "{late:?}");
    }
}
