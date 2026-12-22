<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Chase Fiore -->

# Changes

One list for every crate here: they share one version. A change that
breaks a public API starts with **Breaking** and names the crate.
Releases up to `0.1.0-beta.7` (`anyway-stream-proto`, `anyway-ptp-servo`)
and `0.1.0-beta.4` (`anyway-dns`) were made from Anyway Stream's
repository and are in
[its CHANGELOG](https://github.com/Anyway-Audio/anyway-stream/blob/main/CHANGELOG.md).

## Unreleased

- New crate `anyway-clock-discipline` (settling): the system-clock
  discipline of Anyway Stream's `anyway phc sys` and of Anyway Clock's
  NTP daemon. Written in Anyway Stream's pull request 156 and brought
  here before it merged there. It gains a `std` feature (on by default)
  that holds all of it for now.
  Since that pull request, from an independent review of it:
  `SysSync::set_interval` keeps the holdover delay to the same number of
  readings (with NTP's settings, holdover comes at the third missed poll
  at any poll interval; it was the fourth, and as few as two or as many
  as 48 once the interval had changed); `reading_with` passes over a
  reading near a leap second for a reference on UTC as it does for one
  on TAI; `SysConfig`, `SysStatus`, `SysState`, `sys::Method`,
  `OffsetSource`, `Action` and `Tuning` are `#[non_exhaustive]`; no type
  of `libc` is in the API. `publish = false` until its first publish.
  Its `steerers` module, from Anyway Stream's `phc_tools::linux`, finds
  another program that already steers the clock. Since Anyway Stream's:
  it says so when it runs in a container, which sees its own processes
  only, and when a process cannot be read; an unreadable `/proc` is an
  error (`steerers()`, which hid it, is gone, and `look_for_steerers`
  returns a `Look`); it knows `anyway-ntpd`, ntpd-rs, `busybox ntpd` and
  `ptp4l --time_stamping software`; it reads options as getopt does
  (`chronyd -uproxy` is not `-x`); `phc2sys -c eth1` and an ended
  program not yet reaped are no steerers of the system clock.
- `anyway-ptp-servo`: `sim` gains what the NTP poll tests need (from
  the same pull request); additions only.

## 0.1.0-beta.8

The first release from this repository.

- The three crates are released from this repository
  (https://github.com/Anyway-Audio/anyway-base), with one version for all
  of them. Their names, their APIs and their features are as they were.
- `anyway-dns`: `0.1.0-beta.4` to `0.1.0-beta.8`. No change to its code;
  the version joins the others'.
- `anyway-stream-proto`: `ptp` gains the peer delay messages (Pdelay_Req,
  Pdelay_Resp, Pdelay_Resp_Follow_Up) and the identifiers of IEEE 1588's
  default profiles; `ptp::management` gains the matching fields. Written
  in Anyway Stream after its `0.1.0-beta.7`; additions only.
- `anyway-stream-proto` depends on `anyway-dns` by an ordinary
  requirement, not `=`. It has a README of its own on crates.io (it
  showed Anyway Stream's before).
- `anyway-ptp-servo`: no change to its code.
