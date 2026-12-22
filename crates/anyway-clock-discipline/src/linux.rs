// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The system clock on Linux: `CLOCK_REALTIME` read and steered through
//! `clock_adjtime` (needs `CAP_SYS_TIME` to change it), taken over from
//! the kernel's own discipline, and a leap second armed in the kernel.
//! Written from `linux/timex.h` and adjtimex(2).

use std::io;

use crate::utc_offset::Leap;

/// The system clock, `CLOCK_REALTIME`, steered through `clock_adjtime`
/// (needs `CAP_SYS_TIME` to change it).
#[derive(Debug, Default)]
pub struct SystemClock;

/// The kernel's largest frequency adjustment of the system clock through
/// `ADJ_FREQUENCY`: 500 ppm (`MAXFREQ`).
pub const SYSTEM_MAX_PPB: f64 = 500_000.0;

impl SystemClock {
    fn adjtime(timex: &mut libc::timex) -> io::Result<libc::c_int> {
        // SAFETY: `timex` is a valid timex for the kernel to read and fill.
        let r = unsafe { libc::clock_adjtime(libc::CLOCK_REALTIME, timex) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(r)
    }

    fn read() -> io::Result<libc::timex> {
        // SAFETY: an all-zero timex (modes 0) only reads.
        let mut t: libc::timex = unsafe { std::mem::zeroed() };
        Self::adjtime(&mut t)?;
        Ok(t)
    }

    /// The frequency adjustment now, ppb.
    pub fn frequency_ppb(&self) -> io::Result<f64> {
        // Scaled ppm: ppm with a 16-bit fraction.
        #[allow(clippy::unnecessary_cast)]
        Ok(Self::read()?.freq as f64 / 65.536)
    }

    /// Sets it, ppb (held to ±500 ppm).
    pub fn set_frequency_ppb(&self, ppb: f64) -> io::Result<()> {
        // SAFETY: as above.
        let mut t: libc::timex = unsafe { std::mem::zeroed() };
        t.modes = libc::ADJ_FREQUENCY;
        t.freq = (ppb.clamp(-SYSTEM_MAX_PPB, SYSTEM_MAX_PPB) * 65.536).round() as _;
        Self::adjtime(&mut t).map(drop)
    }

    /// Steps it by `by_ns`.
    pub fn step_ns(&self, by_ns: i64) -> io::Result<()> {
        // SAFETY: as above.
        let mut t: libc::timex = unsafe { std::mem::zeroed() };
        t.modes = libc::ADJ_SETOFFSET | libc::ADJ_NANO;
        t.time.tv_sec = by_ns.div_euclid(1_000_000_000) as _;
        // With ADJ_NANO the field holds nanoseconds, 0 to 1e9.
        t.time.tv_usec = by_ns.rem_euclid(1_000_000_000) as _;
        Self::adjtime(&mut t).map(drop)
    }

    /// Takes the clock over from the kernel's own discipline: cancels an
    /// offset still being slewed (`ADJ_OFFSET` 0) and turns off the
    /// kernel's PLL and FLL (`STA_PLL`, `STA_FLL`, `STA_PPSFREQ`,
    /// `STA_PPSTIME`), which an NTP daemon may have left on, so that only
    /// the frequency set here moves the clock. A leap second armed
    /// (`STA_INS`, `STA_DEL`) is cleared too, as stale (the leap table
    /// arms its own, [`SystemClock::set_leap`]), unless `keep_leap`: run
    /// alongside another program, the bit may be that program's.
    ///
    /// The offset is cancelled with `STA_PLL` on, in a call of its own
    /// before the status is changed: the kernel takes a new `ADJ_OFFSET`
    /// only while its PLL is on, so with the PLL already off a slew an
    /// NTP daemon left (systemd-timesyncd uses the kernel's PLL) would go
    /// on moving the clock, at up to 500 ppm, for minutes after the start.
    /// The two calls are `take_over_calls`. Returns the offset that was
    /// still being slewed, ns.
    pub fn take_over(&self, keep_leap: bool) -> io::Result<i64> {
        let now = Self::read()?;
        let left = pending_offset_ns(&now);
        for mut t in take_over_calls(now.status, keep_leap) {
            Self::adjtime(&mut t)?;
        }
        Ok(left)
    }

    /// The offset the kernel is still slewing now, ns.
    pub fn pending_offset_ns(&self) -> io::Result<i64> {
        Ok(pending_offset_ns(&Self::read()?))
    }

    /// Arms the kernel for the leap second due at the next UTC midnight
    /// (or disarms it): the kernel then inserts or deletes the second in
    /// the system clock itself, at the moment.
    pub fn set_leap(&self, leap: Leap) -> io::Result<()> {
        let now = Self::read()?;
        let status = leap_status(now.status, leap);
        if status == now.status {
            return Ok(());
        }
        // SAFETY: as above.
        let mut t: libc::timex = unsafe { std::mem::zeroed() };
        t.modes = libc::ADJ_STATUS;
        t.status = status;
        Self::adjtime(&mut t).map(drop)
    }

    /// Tells the kernel how good the clock is: `Some`, synchronised with
    /// these errors (`STA_UNSYNC` cleared); `None`, not (it is set). Other
    /// programs read it (`timedatectl`'s "synchronized", ntp_gettime(3)),
    /// and while it is clear the kernel copies the time to the RTC every
    /// eleven minutes, where it is built to.
    ///
    /// The kernel lets the maximum error grow by 500 ppm and sets
    /// `STA_UNSYNC` itself when it passes 16 s, so a program that dies
    /// leaves no lasting claim. Say it again at every update.
    /// [`SystemClock::take_over`] leaves the bit as it was: call this with
    /// `None` after it, or another program's claim stands.
    pub fn set_errors(&self, errors: Option<ClockErrors>) -> io::Result<()> {
        let now = Self::read()?;
        Self::adjtime(&mut errors_call(now.status, errors)).map(drop)
    }

    /// The length of the kernel's tick, µs (`adjtimex`'s `tick`; 10 000
    /// where nothing has changed it): with the frequency, the other way to
    /// change the clock's rate, 100 ppm a step. chronyd uses it. Nothing
    /// here sets it.
    pub fn tick_us(&self) -> io::Result<i64> {
        #[allow(clippy::unnecessary_cast)]
        Ok(Self::read()?.tick as i64)
    }

    /// The kernel's TAI − UTC (`tai`), 0 when nothing has set it.
    pub fn kernel_tai(&self) -> io::Result<i32> {
        #[allow(clippy::unnecessary_cast)]
        Ok(Self::read()?.tai as i32)
    }
}

/// How far off the clock is, for [`SystemClock::set_errors`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClockErrors {
    /// The estimated error, ns (the kernel's `esterror`).
    pub estimated_ns: f64,
    /// The largest it can be, ns (`maxerror`): NTP's root distance.
    pub max_ns: f64,
}

/// The call of [`SystemClock::set_errors`], from kernel status `status`.
/// Errors that are not numbers, or not below the kernel's 16 s, are no
/// claim at all.
fn errors_call(status: libc::c_int, errors: Option<ClockErrors>) -> libc::timex {
    // SAFETY: an all-zero timex is valid.
    let mut t: libc::timex = unsafe { std::mem::zeroed() };
    t.modes = libc::ADJ_STATUS | libc::ADJ_MAXERROR | libc::ADJ_ESTERROR;
    // Whole µs, never rounded down.
    let us = |ns: f64| (ns / 1e3).ceil();
    const LIMIT_US: f64 = 16e6;
    match errors {
        Some(e) if us(e.max_ns) < LIMIT_US && e.max_ns >= 0.0 && e.estimated_ns >= 0.0 => {
            t.status = status & !libc::STA_UNSYNC;
            t.maxerror = us(e.max_ns) as _;
            t.esterror = us(e.estimated_ns.min(e.max_ns)) as _;
        }
        _ => {
            t.status = status | libc::STA_UNSYNC;
            t.maxerror = LIMIT_US as _;
            t.esterror = LIMIT_US as _;
        }
    }
    t
}

/// The two `clock_adjtime` calls that take the clock over from kernel
/// status `status`, in the order they are made: the offset cancelled
/// with the PLL on (`ADJ_STATUS | ADJ_OFFSET`, `STA_PLL` set, offset 0),
/// then the status alone, [`taken_over_status`]. See
/// [`SystemClock::take_over`].
fn take_over_calls(status: libc::c_int, keep_leap: bool) -> [libc::timex; 2] {
    // SAFETY: an all-zero timex is valid.
    let mut cancel: libc::timex = unsafe { std::mem::zeroed() };
    cancel.modes = libc::ADJ_STATUS | libc::ADJ_OFFSET;
    cancel.status = status | libc::STA_PLL;
    cancel.offset = 0;
    // SAFETY: as above.
    let mut off: libc::timex = unsafe { std::mem::zeroed() };
    off.modes = libc::ADJ_STATUS;
    off.status = taken_over_status(status, keep_leap);
    [cancel, off]
}

/// A timex's offset in ns (it is in µs unless `STA_NANO`).
#[allow(clippy::unnecessary_cast)]
fn pending_offset_ns(t: &libc::timex) -> i64 {
    let offset = t.offset as i64;
    if t.status & libc::STA_NANO != 0 {
        offset
    } else {
        offset.saturating_mul(1000)
    }
}

/// The kernel status bits once taken over: see [`SystemClock::take_over`].
pub fn taken_over_status(status: libc::c_int, keep_leap: bool) -> libc::c_int {
    let leap = if keep_leap {
        0
    } else {
        libc::STA_INS | libc::STA_DEL
    };
    status & !(libc::STA_PLL | libc::STA_FLL | libc::STA_PPSFREQ | libc::STA_PPSTIME | leap)
}

/// The kernel status bits with `leap` armed and nothing else changed.
pub fn leap_status(status: libc::c_int, leap: Leap) -> libc::c_int {
    let rest = status & !(libc::STA_INS | libc::STA_DEL);
    match leap {
        Leap::None => rest,
        Leap::Insert => rest | libc::STA_INS,
        Leap::Delete => rest | libc::STA_DEL,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leap_seconds_are_armed_and_stale_ones_cleared() {
        let other = libc::STA_UNSYNC | libc::STA_NANO;
        assert_eq!(leap_status(other, Leap::Insert), other | libc::STA_INS);
        assert_eq!(
            leap_status(other | libc::STA_INS, Leap::Delete),
            other | libc::STA_DEL
        );
        assert_eq!(leap_status(other | libc::STA_DEL, Leap::None), other);
        let stale = other | libc::STA_PLL | libc::STA_INS | libc::STA_DEL | libc::STA_FLL;
        assert_eq!(taken_over_status(stale, false), other);
        // Alongside another program: its leap bit is left.
        assert_eq!(
            taken_over_status(stale, true),
            other | libc::STA_INS | libc::STA_DEL
        );
    }

    #[test]
    fn taking_over_cancels_the_offset_with_the_pll_on_then_turns_it_off() {
        let left = libc::STA_PLL | libc::STA_NANO | libc::STA_INS;
        let [first, second] = take_over_calls(left, false);
        // First: the offset, with STA_PLL set (the kernel takes ADJ_OFFSET
        // only while its PLL is on), the rest of the status as it was.
        assert_eq!(first.modes, libc::ADJ_STATUS | libc::ADJ_OFFSET);
        assert_eq!(first.status, left);
        assert_eq!(first.offset, 0);
        // A status with the PLL off: it is turned on for the first call.
        let [first, _] = take_over_calls(libc::STA_NANO, false);
        assert_ne!(first.status & libc::STA_PLL, 0);
        // Then the status alone, the PLL off, no offset sent.
        assert_eq!(second.modes, libc::ADJ_STATUS);
        assert_eq!(second.modes & libc::ADJ_OFFSET, 0);
        assert_eq!(second.status, libc::STA_NANO);
        let [_, kept] = take_over_calls(left, true);
        assert_eq!(kept.status, libc::STA_NANO | libc::STA_INS);
    }

    #[test]
    fn the_pending_offset_is_microseconds_unless_nano() {
        // SAFETY: an all-zero timex is valid.
        let mut t: libc::timex = unsafe { std::mem::zeroed() };
        t.offset = -33;
        assert_eq!(pending_offset_ns(&t), -33_000);
        t.status = libc::STA_NANO;
        assert_eq!(pending_offset_ns(&t), -33);
        t.status = 0;
        // Saturates rather than wraps (at i64::MAX where a long is 64 bits).
        t.offset = libc::c_long::MAX;
        #[allow(clippy::useless_conversion)]
        let max = i64::from(libc::c_long::MAX);
        assert_eq!(pending_offset_ns(&t), max.saturating_mul(1000));
    }

    #[test]
    fn the_kernel_is_told_the_errors_or_that_there_is_no_time() {
        let status = libc::STA_NANO | libc::STA_UNSYNC | libc::STA_INS;
        let good = ClockErrors {
            estimated_ns: 1_200_400.0,
            max_ns: 30_000_000.0,
        };
        let t = errors_call(status, Some(good));
        assert_eq!(
            t.modes,
            libc::ADJ_STATUS | libc::ADJ_MAXERROR | libc::ADJ_ESTERROR
        );
        assert_eq!(t.status, libc::STA_NANO | libc::STA_INS);
        assert_eq!((t.esterror, t.maxerror), (1_201, 30_000));
        // An estimate larger than the bound is the bound.
        let odd = ClockErrors {
            estimated_ns: 9e9,
            ..good
        };
        assert_eq!(errors_call(status, Some(odd)).esterror, 30_000);
        for none in [
            None,
            Some(ClockErrors {
                max_ns: f64::NAN,
                ..good
            }),
            Some(ClockErrors {
                max_ns: 16e9,
                ..good
            }),
            Some(ClockErrors {
                estimated_ns: f64::NAN,
                ..good
            }),
        ] {
            let t = errors_call(libc::STA_NANO, none);
            assert_eq!(t.status, libc::STA_NANO | libc::STA_UNSYNC, "{none:?}");
            assert_eq!(t.maxerror, 16_000_000);
        }
    }

    /// Sets the machine's clock status: only in a virtual machine.
    #[test]
    #[ignore = "changes the kernel's clock status"]
    fn a_real_kernel_takes_the_errors() {
        assert!(std::env::var("ANYWAY_TEST_VM").is_ok(), "not in a VM");
        let c = SystemClock;
        assert_eq!(c.tick_us().unwrap(), 10_000);
        let good = ClockErrors {
            estimated_ns: 2e6,
            max_ns: 40e6,
        };
        c.set_errors(Some(good)).unwrap();
        let t = SystemClock::read().unwrap();
        println!("{} {} {:#x}", t.maxerror, t.esterror, t.status);
        assert_eq!(t.status & libc::STA_UNSYNC, 0);
        assert!((40_000..42_000).contains(&t.maxerror) && t.esterror == 2_000);
        c.set_errors(None).unwrap();
        assert_ne!(SystemClock::read().unwrap().status & libc::STA_UNSYNC, 0);
    }

    #[test]
    fn the_system_clock_can_be_read_without_privilege() {
        let c = SystemClock;
        assert!(c.frequency_ppb().unwrap().abs() <= SYSTEM_MAX_PPB * 1.1);
        assert!(c.kernel_tai().unwrap() >= 0);
        assert!((9_000..=11_000).contains(&c.tick_us().unwrap()));
    }
}
