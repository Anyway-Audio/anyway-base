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

### `anyway-dns`

- `anyway-dns`: a reply to a legacy query (a resolver not on port 5353)
  writes the name inside SRV and NSEC data in full; it was compressed,
  which RFC 6762 §18.14 forbids there. No change to the API. Multicast
  is as it was.
- `anyway-dns`: `Responder::register` refuses an instance name holding
  an ASCII control character (`ResponderError::BadInstance`; RFC 6763
  §4.1.1). `Txt::push` refuses a key that is empty, holds `=`, or is not
  printable US-ASCII (`Error::Unwritable`; RFC 6763 §6.4); both took
  them before.
- `anyway-dns` (`std` feature): the socket driver is built on `socket2`
  0.6 (was 0.5) and, on Windows, `windows-sys` 0.101 (was 0.61).
  Neither is part of the crate's API. A program that also uses `socket2`
  0.5 or `windows-sys` 0.61 itself builds both versions until it moves.

### `anyway-stream-proto`

- `anyway-stream-proto`: a description's `s=` line is never empty (no
  name is written `s=-`; RFC 8866 clause 5.3), and a NUL, CR or LF in a
  session's name is written as a space, so a name cannot add lines to a
  description.
- `anyway-stream-proto`: a description with no `a=ptime` is read as
  AES67-2023 7.2.1's required packet, 48 frames at 44.1 kHz too (and 96
  at 88.2 kHz); it was a millisecond's 44 (and 88).

### `anyway-ptp-servo`

- `anyway-ptp-servo`: `sim` gains what the NTP poll tests need (from
  the same pull request); additions only.
- **Breaking** (`anyway-ptp-servo`, settling): one of those additions
  is the variant `sim::Mode::Ntp`, and `sim::Mode` is not
  `#[non_exhaustive]`, so a `match` on it with no `_` arm must add the
  variant. No Anyway product matches on it.
- `anyway-ptp-servo`: an adaptive servo (`adaptive`, a bank of Kalman
  filters that needs no oscillator model), a model of a system clock read
  against a card's clock (`bench`), replay of Anyway's own `phc sys`
  logs, and the matching `anyway-servo` commands. Written in Anyway
  Stream's pull request 155 and brought here before it merged there.
- `anyway-ptp-servo`: `bracket::BracketWatch` tells from the width of a
  reading's bracket that a clock's rate is about to move, as seen on a
  Raspberry Pi 5, and `Servo::expect_change` takes it. The adaptive
  servo then follows more closely for ten seconds; the others ignore it.
  No program should take the adaptive servo as its default yet: it was
  tuned on the runs it has been judged on.
- **Breaking** (`anyway-ptp-servo`, settling): `ServoKind` gains
  `Adaptive` and `replay::Program` gains `Anyway`, and both enums are now
  `#[non_exhaustive]`, so a `match` on either needs a `_` arm. Later
  variants are then no break. `replay::LogSample` and `replay::FreeRun`
  gain `window_ns`.

### `anyway-conformance` (new)

- New crate `anyway-conformance` (settling): the conformance switch
  every Anyway product reads its setting with. Written in Anyway
  Stream's pull request 157 and brought here before it merged there.
- `anyway-conformance`, for Stream's phase 2: rows retired once Stream
  carries them out (`ptp.clock-identity`, `aes67.master-ranges`,
  `ptp.profile-identifier`) are never on for Stream, and stay live for
  Route and Clock until they do the same (`Departure::retired`,
  `status(product)`, `is_live(product)`); each election row names
  `--conformance` as its own switch.
- `anyway-conformance`: nine rows of Stream's library are Route's too
  (PTP states, time source and allow-list, the PTP domain, RTCP, TSMODE,
  SAP), so a statement for Route no longer leaves them out.
- `anyway-conformance`: a row a product has on by default with nothing to
  turn it off is residual under strict (Route's private listener); the
  built-in default cannot be replaced (`SettingRefused`, which was
  `Pinned`).
- `anyway-conformance`, feature `statement` and the tool
  `anyway-conformance`: writes a product's conformance statement for each
  standard from the registry and the product's facts, as Markdown, and
  `--check` fails when a committed one is stale. "Conforms to" needs
  every statement of the standard's form (`statement::forms`) answered,
  on evidence that is there to look at. Off by default, so the
  library stays `no_std` with no dependencies.

### `anyway-clock-discipline` (new)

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
  `make_servo` and `SysConfig::servo` take the adaptive servo by name; a
  kind added later without its own arm there panics, and is not
  replaced by another.
  Its `steerers` module, from Anyway Stream's `phc_tools::linux`, finds
  another program that already steers the clock. Since Anyway Stream's:
  it says so when it runs in a container, which sees its own processes
  only, and when a process cannot be read; an unreadable `/proc` is an
  error (`steerers()`, which hid it, is gone, and `look_for_steerers`
  returns a `Look`); it knows `anyway-ntpd`, ntpd-rs, `busybox ntpd` and
  `ptp4l --time_stamping software`; it reads options as getopt does
  (`chronyd -uproxy` is not `-x`); `phc2sys -c eth1` and an ended
  program not yet reaped are no steerers of the system clock.

### `anyway-link-core` (new)

- New crate `anyway-link-core` (settling): the logic of audio links between two
  sites, with no I/O: the address rule (private networks and VPNs only),
  calling and answering, the messages (version 2), requests for lost
  packets and the cap on copies, the delay that is measured and then held,
  and the breaker for a line that carries too little. `no_std` with
  `alloc`, no dependencies. Written in Anyway Stream (its pull request
  166), which uses it for `anyway link`; never published from there. It
  has been through a security review there.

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
