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
