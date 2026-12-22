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

- New crate `anyway-analyzer`: measures AES67 and ST 2110-30/-31 audio
  streams and the PTP beside them from packets (or, with the `pcap`
  feature, a pcap or pcapng file's bytes), and reports each check as a
  verdict that names its clause. Written in Anyway Stream's repository
  (its pull request 158) and moved here before its first release,
  because Anyway Route uses it too. `no_std` with `alloc` without the
  `pcap` feature. Settling: the report's types may still change. The
  `anyway analyze` command stays in Anyway Stream. Design:
  `docs/design/analyzer.md`.
- `anyway-analyzer`: `live`, measuring a stream as a program receives
  it: a lock-free tap of packet records (`tap`, `TapWriter`,
  `TapReader`) and `LiveAnalyzer`, which gives a rolling report in
  windows and says what this way does not see. PTP path delay is kept
  as a series for each requester, with a new verdict,
  `ptp_path_delay_jumps`. A measurement of senders that send 2 or 4
  packets a wake (`tests/burst_capture.rs`; the answer is in the
  design document, "Packets sent in bursts").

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
