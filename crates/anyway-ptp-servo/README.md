<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Chase Fiore -->

# anyway-ptp-servo

PTP clock servos with no I/O. They take measured offsets and say how to
steer the local clock: what frequency to set, and when to step. Part of
[Anyway Audio](https://anyway.audio). Anyway Stream's `anyway phc` tools
use it.

- `Servo`: the one trait. A `Sample` goes in (when it was taken, the
  offset from the leader, the path delay if any, and which kind of clock
  made the stamps). A `Decision` comes out: a frequency in ppb, and a step
  when the state is `Jump`. When samples stop, `enter_holdover` and
  `uncertainty` take over.
- `KalmanServo`: the default. A two-state (offset, frequency) Kalman
  filter that estimates its noise online, gates outliers, and gives a
  bound on its error that grows in holdover.
- `PiServo`: a proportional-integral servo with the gains and defaults
  that linuxptp documents for its `pi` servo (ptp4l(8)). It is the control
  for A-B-A comparisons. It does not behave the same in every case, so a
  result against it is not a result against linuxptp. Where it comes from:
  [Provenance](#provenance-of-the-pi-servo).
- `DelayFilter` and `Exchange`: from the four timestamps of IEEE 1588-2019
  11.3 to a `Sample`, through a moving median of the path delay.

Without the default `std` feature the crate is `no_std` and does not
allocate: the trait, both servos and the delay filter. With `std` you
also get the simulator (`sim`), the figures of merit (`metrics`), the
replay of recorded ptp4l, ts2phc and phc2sys logs (`replay`), and the
`anyway-servo` tool that runs them.

## Sign conventions

- `offset_ns` is local time minus leader time, positive when the local
  clock is ahead (IEEE 1588-2019 offsetFromMaster).
- `Decision::freq_ppb` is the frequency adjustment to set, positive to run
  faster: what goes to `clock_adjtime` as it is. ptp4l prints the opposite
  sign.
- `Decision::step_ns` is what to add to the clock.

## Results

[RESULTS.md](https://github.com/Anyway-Audio/anyway-stream/blob/main/crates/anyway-ptp-servo/RESULTS.md)
compares the two servos on simulated clocks and networks. Those figures
are simulated, not measured.

## Provenance of the PI servo

The first version of `src/pi.rs` (2026-12-20) was replaced 56 minutes
after it was committed. A review had found that it followed linuxptp's
`pi.c`, which is GPL-2.0, too closely in structure and names. A later
comparison with `pi.c` agreed.

- **Where the first version is.** In the git history of this repository
  (`c872f279`, `db2696e0`) and of Anyway Stream (`256f023d`, `bef6e75b`).
  No release tag's files and no version on crates.io contain it.
- **What its commit message says.** That it was written from ptp4l(8) and
  our own study, not from linuxptp's code. The record does not support all
  of that: no opening of ptp4l(8) is recorded, and the two do not contain
  every detail in the file. No opening of `pi.c` by its author is recorded
  either. The study before it had searched linuxptp's source and seen
  single lines, among them seven constants of `pi.c`.
- **Where those details came from** is not established. The file was
  written by an AI model, which may have reproduced public code it was
  trained on. We cannot show that it did or did not.
- **The version in use** was written again from ptp4l(8), textbook PI
  control and ptp4l's log output. Its author, the same AI model, opened no
  linuxptp source and not the body of the first version. It was given a
  list of that version's structure and names, as things to avoid, and kept
  its settings block. In structure it differs from `pi.c`.

Session logs on one computer were searched for this; other computers were
not. The crate's other files were not compared with linuxptp.

## Licence

AGPL-3.0-or-later, with commercial exceptions available; see
[COMMERCIAL.md](https://github.com/Anyway-Audio/anyway-stream/blob/main/COMMERCIAL.md).
