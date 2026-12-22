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

To be released as `0.1.0-beta.8`, the first release from this repository.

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
- `anyway-dns`: a reply to a legacy query (a resolver not on port 5353)
  writes the name inside SRV and NSEC data in full; it was compressed,
  which RFC 6762 §18.14 forbids there (`Message::legacy`, new). Multicast
  is as it was.
- `anyway-dns`: `Responder::register` refuses an instance name holding
  an ASCII control character (`ResponderError::BadInstance`; RFC 6763
  §4.1.1). `Txt::push` refuses a key that is empty, holds `=`, or is not
  printable US-ASCII (`Error::Unwritable`; RFC 6763 §6.4); both took
  them before.
- `anyway-stream-proto`: a description's `s=` line is never empty (no
  name is written `s=-`; RFC 8866 clause 5.3), and a NUL, CR or LF in a
  session's name is written as a space, so a name cannot add lines to a
  description.
- `anyway-stream-proto`: a description with no `a=ptime` is read as
  AES67-2023 7.2.1's required packet, 48 frames at 44.1 kHz too (and 96
  at 88.2 kHz); it was a millisecond's 44 (and 88).
