// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The system clock kept in step with a reference, with no I/O at its
//! core: shared by every Anyway program that steers a clock, so the
//! discipline exists once (the owner's one-base rule, 2026-12-20).
//!
//! * [`sys`]: [`sys::SysSync`], readings of a reference against the
//!   system clock in, steps and frequencies out, through an
//!   `anyway-ptp-servo` servo. Used by Stream's `anyway phc sys` and
//!   `anyway ptp sys` (a PHC or a PTP follower as the reference) and by
//!   Anyway Clock's NTP daemon (NTP, a PHC or a PPS as the reference).
//! * [`utc_offset`]: TAI − UTC, its source, and the leap-second table
//!   (the IETF/NIST `leap-seconds.list` format).
//! * [`linux`] (Linux only): `CLOCK_REALTIME` steered through
//!   `clock_adjtime`, taken over from the kernel's own discipline, and a
//!   leap second armed in the kernel.
//! * [`steerers`] (Linux only): whether another program already steers
//!   the clock.
//! * [`phc`] (Linux only): a card's clock read against the system clock.
//! * [`pps`] (Linux only): a kernel source of a pulse per second read.
//! * The oscillator models the Kalman servo is given ([`Oscillator`]) and
//!   [`make_servo`].
//!
//! Moved out of `anyway-stream`'s `phc_tools`, which re-exports all of it
//! under the old paths.
//!
//! Everything here needs the `std` feature (on by default) for now: the
//! crate allocates and uses the standard library's floating-point
//! functions. Without it the crate builds for a target with no standard
//! library and is empty; a core that needs neither is the next step
//! (Anyway Base's rule: no standard library by default).

#![cfg_attr(not(feature = "std"), no_std)]
#![warn(missing_docs)]

#[cfg(feature = "std")]
mod discipline;
#[cfg(feature = "std")]
pub mod sys;
#[cfg(feature = "std")]
pub mod utc_offset;

#[cfg(all(feature = "std", target_os = "linux"))]
pub mod linux;
#[cfg(all(feature = "std", target_os = "linux"))]
pub mod phc;
#[cfg(all(feature = "std", target_os = "linux"))]
pub mod pps;
#[cfg(all(feature = "std", target_os = "linux"))]
pub mod steerers;

#[cfg(feature = "std")]
pub use discipline::*;
