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
