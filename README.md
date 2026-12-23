<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Chase Fiore -->

# Anyway Base

The crates that every [Anyway Audio](https://anyway.audio) product shares.
Each piece of logic that more than one product needs is written once,
here, and Anyway Stream, Anyway Control, Anyway Route and Anyway Clock
depend on it. A platform (a desktop, a phone, a small device, the web
page) is a set of options and cargo features on these crates, never a
second copy.

There is no program here and nothing to install. If you want to send or
receive audio, control a device, patch streams or run a grandmaster, go to
the product:

| Product | What it is | Repository |
|---|---|---|
| Anyway Stream | AES67 audio over IP | https://github.com/Anyway-Audio/anyway-stream |
| Anyway Control | AES70 device control | https://github.com/Anyway-Audio/anyway-control |
| Anyway Route | Patching, built on both | https://github.com/Anyway-Audio/anyway-route |
| Anyway Clock | A PTP grandmaster's set-up, health and control | https://github.com/Anyway-Audio/anyway-clock |

## The crates

| Crate | What it holds | Needs | API |
|---|---|---|---|
| [`anyway-dns`](crates/anyway-dns) | DNS and multicast DNS messages, a DNS-SD browser and responder (RFC 1035, RFC 6762, RFC 6763). The `std` feature adds a socket driver. | `alloc` | frozen |
| [`anyway-stream-proto`](crates/anyway-stream-proto) | AES67 wire formats: RTP, linear PCM, SDP, SAP, RTSP answers and PTPv2 messages, with PTP clock quality and management messages. | `alloc` | frozen |
| [`anyway-analyzer`](crates/anyway-analyzer) | Measures AES67 and ST 2110-30/-31 audio streams and PTP from packets, and gives each verdict its clause: the library behind `anyway analyze` and Anyway Route's stream screens. The `pcap` feature (on by default) adds a reader of capture files, from bytes. | `alloc` | settling |
| [`anyway-ptp-servo`](crates/anyway-ptp-servo) | PTP clock servos (a PI and a Kalman filter) behind one trait. The `std` feature adds a simulator, log replay and the `anyway-servo` tool. | nothing (no `alloc`) | settling |
| [`anyway-conformance`](crates/anyway-conformance) | The conformance switch: the registry of departures from the standards (clause numbers only), the setting's parser and printer, the resolver, the PTP parameter constraints, and clockIdentity from the IEEE 802 local address plan. | nothing (no `alloc`) | settling |
| [`anyway-clock-discipline`](crates/anyway-clock-discipline) | The system clock kept in step with a reference (a PHC, a PTP follower, NTP, a PPS) through an `anyway-ptp-servo` servo; TAI − UTC and the leap-second table; on Linux, `clock_adjtime`. | `std` for everything, for now | settling |
| [`anyway-trust`](crates/anyway-trust) | Who a device trusts: its identity key, pairing by six digits and by a pasted line, the store of approved peers, removal, and changing a key without pairing again. | `alloc` | settling |
| [`anyway-link-core`](crates/anyway-link-core) | Audio links between two sites over a private network or a VPN: which addresses may be used, the handshake and its messages, requests for lost packets, the held delay, and stopping a stream the line cannot carry. | `alloc` | settling |
| [`anyway-http`](crates/anyway-http) | HTTP/1.1 for a device on a LAN, serving only: a request head read under bounds, the `Host` and `Origin` guard (cross-site writes, DNS rebinding), IP prefixes and per-peer connection limits. The `tokio` feature adds the readers with deadlines, a peer filter, and a page listener (files with ETags, the WebSocket upgrade handed to the program). HTTPS (AMWA BCP-003-01), a device's own certificate and access tokens (AMWA IS-10) are the features `tls`, `self-signed` and `auth`. | `alloc` | settling |

The first three have the names on crates.io they have always had. Only the
`repository` link changed: up to `0.1.0-beta.7` they were released
from Anyway Stream's repository, and their history came here with them
(see "History").

Every crate builds with no standard library (CI builds each for
`thumbv7em-none-eabihf`, a Cortex-M4F) and for WebAssembly
(`wasm32-unknown-unknown`), and does no I/O unless a feature says so.

## The one rule

**The products depend on this repository. Nothing here depends on a
product.** No crate here may name a crate of Anyway Stream, Control, Route
or Clock, not even for a test. CI checks it twice
(`scripts/workspace-crates.py direction`, and the `[bans]` list of
`deny.toml`).

What belongs here: logic that two or more products need, that does no I/O
of its own (or keeps its I/O behind a feature), and that builds with no
standard library. What does not: a program, a driver for one operating
system, a user interface, or anything only one product uses.

## Versions and stability

- **One version for every crate, one release for all of them.** A release
  is one tag, `v<version>`, and one run of the publish workflow, which
  works out the crates and their order from the manifests
  ([RELEASING.md](RELEASING.md)).
- **Depend on these crates with an ordinary (caret) requirement, never
  `=`.** For example `anyway-dns = "0.1.0-beta.8"`, which accepts every
  later `0.1` release. Two products can then be built together whatever
  release each was made against, and a release here forces no release
  anywhere else.
- **That is safe because of a promise.** Within one minor line (`0.1`,
  pre-releases included), the public API of a crate marked **frozen**
  only grows. CI enforces it: `cargo-semver-checks` compares every crate
  with its last version on crates.io, and a breaking change in a frozen
  crate fails the required check "Semver".
- **A crate marked settling is new and still finding its shape.** It may
  break between pre-releases. Each break says "Breaking" in
  [CHANGELOG.md](CHANGELOG.md), and is merged only after
  `scripts/check-downstream.sh` has built all four products against it.
  Every settling crate becomes frozen before `0.1.0`. A product's
  lockfile holds the version it was built with, so a break reaches a
  product in a pull request of its own, where its CI shows it.
- A feature named `test-hooks` is for a crate's own tests and is under no
  promise.
- The minimum Rust version is 1.95 for every crate, and is never newer
  than six months ([CONTRIBUTING.md](CONTRIBUTING.md)).

Each crate's manifest says which it is (`[package.metadata.anyway]
stability`), and the scripts read it from there.

## Building and checking

```sh
cargo test --workspace     # the tests
scripts/check.sh           # every gate CI runs that needs no network
scripts/check.sh --all     # and the ones that do (audit, semver, fuzz build)
```

To try a change against a product before it is released:

```sh
scripts/check-downstream.sh ../anyway-control
```

The fuzz targets for every parser of network input are in
[fuzz/](fuzz/README.md).

## What comes next

- `anyway-conformance` (the conformance switch: the registry of
  departures from the standards, the setting, the resolver) and
  `anyway-clock-discipline` (the system clock kept in step with a
  reference), both written in Anyway Stream's repository and moving here
  before their first release.
- `anyway-http` grows into the one HTTP listener of a process: several
  programs' paths mounted on one port, where each product has a
  listener of its own today. Anyway Control's NMOS crate moves here on
  top of it, with its history.
- `anyway-rules`: the small rules that exist as copies in the products
  today (the interface choice, the retry schedule, a metrics text
  writer, numbers for people). The Host header rule and the HTTP head
  reader, once planned for it, are in `anyway-http`.
- The three crates here move to edition 2024, in one change with no other
  content.
- `anyway-stream-proto` stops depending on `anyway-dns` (it only
  re-exports two of its modules), at the next minor line.

## History

The history of each crate came with it. Commits before the one titled
"Anyway Base: the shared crates in a workspace of their own" were made in
Anyway Stream's repository and are the same changes, with every other
file left out. A pull request or issue number in one of those commit
messages (`#152`) is Anyway Stream's, not this repository's. The crates
had earlier names in that history: `aes67-proto`, then `paradiso-proto`
and `paradiso-dns`.

`anyway-trust` came the same way from Anyway Control's repository, before its
first release, with its fuzz targets: its commits before the one titled
"anyway-trust: from Anyway Control" were made there, every other file left
out, and a number like `#88` in them is Anyway Control's. Their messages also
tell of changes to Anyway Control made with them.

## Licence

GNU Affero General Public License, version 3 or later
(AGPL-3.0-or-later): see [LICENSE](LICENSE). Versions of
`anyway-stream-proto` and `anyway-dns` published before the change of
licence keep the licence they were published under (MPL-2.0, from
`0.1.0-alpha.3` to `0.1.0-beta.2`).

A product that cannot meet the AGPL's terms can ask for a commercial
exception: [COMMERCIAL.md](COMMERCIAL.md). Contributions come in under
the Contributor Licence Agreement ([CLA.md](CLA.md)) and the sign-off of
[CONTRIBUTING.md](CONTRIBUTING.md). The names and the logo are covered by
[TRADEMARKS.md](TRADEMARKS.md). Security reports: [SECURITY.md](SECURITY.md).
