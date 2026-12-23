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

- `anyway-clock-discipline`: `SysStatus::estimated_error_ns` is how far
  off the clock is estimated to be, to be said beside "locked" (none
  with the PI servo, which has no model of its error); with
  noisy readings "locked" also needs it to be within
  `locked_within_max_ns`. `SysSync::status_after` gives both some time
  after the last reading.
- `anyway-clock-discipline`: `phc::PhcReader` reads a card's clock (from
  Anyway Stream's `RealtimeReader`; a passing failure no longer ends the
  use of the best method), `pps::PpsReader` a kernel PPS source, and
  `linux::SystemClock::set_errors` tells the kernel how good the clock
  is, or that it has no time.
- `anyway-stream-proto`: `Sdp::exclude_sources` gives the sources an
  exclude-mode source filter shuts out for a group, as
  `Sdp::include_sources` gives the ones an include filter names.
  `StreamInfo::source` says in its description that it is not for
  deciding who may send.

### `anyway-analyzer`

- New crate `anyway-analyzer`: measures AES67 and ST 2110-30/-31 audio
  streams and the PTP beside them from packets (or, with the `pcap`
  feature, a pcap or pcapng file's bytes), and reports each check as a
  verdict that names its clause. Written in Anyway Stream's repository
  (its pull request 158) and moved here before its first release,
  because Anyway Route uses it too. `no_std` with `alloc` without the
  `pcap` feature. Settling: the report's types may still change. The
  `anyway analyze` command stays in Anyway Stream. Design:
  `docs/design/analyzer.md`.
  From its second review, before any release: an outage of about one
  cycle of sequence numbers or more is counted as its loss, by the RTP
  timestamp and the time gone; a step of the capture clock that the
  PTP leader's Syncs show is not held against a stream or the leader's
  intervals; RTP timestamps are held against the leader's time as each
  packet comes, so a capture clock that drifts does not move them; a
  flow to a described address is a stream from its second packet, not
  its first, silent streams give way when 4096 are followed, and a
  report gives 256 streams at most one by one; a report that leaves a
  stream out is never a pass; and every level a bound of the tool's
  own gives is marked (`OWN_BOUNDS_IN_PART`).
  From its fourth review: a verdict says whether the whole can be
  good without its check (`Verdict::required`), and the report lists
  what was not judged (`not_judged`) and, beside "good", the checks
  that were not made (`checks_not_made`); a stream seen for less than
  a whole second is not judged; a described stream that is absent
  fails (`described_absent`), and one that ends over 1 s before the
  capture does (`ended_early`); every packet is held against the
  description, so one packet of another payload type, length or
  timestamp step fails with its count and time (`format_constant`
  with no description); two addresses described as one stream sent
  twice that do not carry the same packets fail (`described_pair`);
  a frame cut short within its payload is read to its RTP header
  (`Datagram::cut`) and any frame cut short leaves the whole not
  judged (`frames_truncated`). From its fifth review: a stream that
  begins over 1 s after the capture did is said as one that ends early
  is (`began_late`); another source "took over" only when it began
  within 1 s after the first stopped, which warns (`source_changed`);
  IP fragments leave the whole not judged (`frames_not_read`); the
  source a description names (its source filter, read by
  `Sdp::include_sources` and `Sdp::exclude_sources`, or its `o=` line
  when a source heard there matches it) is the described stream, so
  its absence, late start or early end fails whatever else sends to
  the address; and a leg of a found pair is expected whole whatever
  else sends to its address.
  From its third review: a flow is a stream when its packets go
  further on in one numbering, not when each is the next, so a stream
  that loses every other packet from its first is reported with its
  loss; packets to a described address that belong to no stream that
  was followed are a verdict of the capture (`described_traffic`), as
  are a second source there (`described_sources`) and streams left out
  (`streams_left_out`); every stream is judged and the 256 listed are
  the worst, not the ones with the most packets; and a report has an
  `outcome` (`good`, `warn`, `fail`, `not_judged`) made in one place,
  `Judgement`, which is good only by evidence: a capture with nothing
  to judge is "not judged". With no PTP in the capture a break's text
  says that a clock step and a stall cannot be told apart.
- `anyway-analyzer`: `live`, measuring a stream as a program receives
  it: a lock-free tap of packet records (`tap`, `TapWriter`,
  `TapReader`) and `LiveAnalyzer`, which gives a rolling report in
  windows and says what this way does not see. Windows run on the
  caller's clock (`poll(now)`), so they close when no packet comes and
  when the packets' clock steps; a leg with no packet for 1 s fails
  (`live_arrival`), and so does a window a leg had no packet in; a
  window the tap dropped records in is said to be not judged
  (`last_closed`); sequence state is carried between windows, so a
  packet late across a window's end is not a loss; a report gives 4
  streams a leg at most. From its third review: a leg is judged
  by the packets of a stream on it, so packets that make no stream
  fail it; each window and the totals keep every leg's longest
  silence and its changes of source, and a silence of over 1 s
  anywhere in a window fails it (`live_silence`,
  `live_source_changed`); a poll that comes over 1 s late, or a
  caller's clock that goes back, leaves its window not judged and is
  counted (`late_polls`, `caller_clock_back`), and windows go on; and
  `LiveReport::outcome` is the whole, made by `Judgement`: one window
  not judged keeps it from being good. From its fourth review: the
  outcome never turns back (one `Judgement` for the run, shown every
  judged window, every window that will not be judged, a silence and
  a change of source when they happen, and what stands for half a
  second in the windows not yet judged), so a run that ends just
  after a fault is not good; two legs that do not carry the same
  packets fail when described as a pair and are otherwise not judged
  (`live_pair`); `LiveReport` has `not_judged` and `checks_not_made`;
  `LiveAnalyzer::outcome` gives the outcome without the report; and
  every report says beside "good" that a stop in its last second is
  not seen (`LAST_SECOND`, `LIVE_LAST_SECOND`, and the outcome line).
  From its fifth review: a pair is found within a few packets of a
  window's start, so a good pair of long packets no longer fails or
  goes "not judged" there; a window the caller's clock left unjudged
  still fails for the packets lost in it; a window not judged for a
  receiver clock that changed says so.
  PTP path delay is kept
  as a series for each requester, with a new verdict,
  `ptp_path_delay_jumps`. A measurement of senders that send 2 or 4
  packets a wake (`tests/burst_capture.rs`; the answer is in the
  design document, "Packets sent in bursts").

## 0.1.0-beta.9

Six crates: `anyway-dns`, `anyway-stream-proto` and `anyway-ptp-servo`,
and three new ones, `anyway-conformance`, `anyway-clock-discipline` and
`anyway-link-core`.

Moving from 0.1.0-beta.8:

- `anyway-dns` and `anyway-stream-proto` (frozen): nothing to change in
  code that builds today. Three behaviours differ. `Responder::register`
  and `Txt::push` now refuse names and keys the RFCs forbid, where they
  took them before, so handle the error if such input can reach them. A
  description with no `a=ptime` at 44.1 kHz or 88.2 kHz is read as 48 or
  96 frames a packet, not 44 or 88. With the `std` feature, `anyway-dns`
  brings `socket2` 0.6 and, on Windows, `windows-sys` 0.101.
- `anyway-ptp-servo` (settling) has three breaks, each marked below. Add
  a `_` arm to any `match` on `ServoKind`, `ServoState`, `StampSource`,
  `replay::Program`, `sim::Mode`, `sim::Pdv` or `sim::Event`. End any
  `KalmanConfig { .. }` literal with `..KalmanConfig::default()`. A
  crate with that `_` arm should require `anyway-ptp-servo` as
  `"0.1.0-beta.9"`: against 0.1.0-beta.8 the arm is an unreachable
  pattern.
- The three new crates have no earlier release to move from.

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
  is the variant `sim::Mode::Ntp`, on an enum that was exhaustive in
  0.1.0-beta.8. No Anyway product matches on it.
- **Breaking** (`anyway-ptp-servo`, settling): `ServoKind`,
  `ServoState`, `StampSource`, `replay::Program`, `sim::Mode`,
  `sim::Pdv` and `sim::Event` are `#[non_exhaustive]`: a `match` on any
  of them outside the crate needs a `_` arm. Each of them is expected to
  grow, and a new variant is then no break.
- `anyway-ptp-servo`: `Servo::set_measurement_std` (does nothing by
  default), `KalmanConfig::unknown_noise` (off by default) and
  `KalmanConfig::ntp()`, whose documentation says which false servers no
  servo can see through. PTP's settings behave as they did.
- **Breaking** (`anyway-ptp-servo`, settling): `KalmanConfig` has the
  new field `unknown_noise`, so a `KalmanConfig` literal without
  `..KalmanConfig::default()` no longer builds.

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
- `anyway-conformance`: `Standard`, `PtpParam`, `Profile`, `PtpRefusal`,
  `IdentityRefusal` and `ParseErrorKind` are `#[non_exhaustive]`, so a
  standard, a constrained value, a profile or a reason can be added
  without a break. `Product` is not: a new product is meant to stop the
  build wherever products are listed.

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
  of `libc` is in the API.
  Its `steerers` module, from Anyway Stream's `phc_tools::linux`, finds
  another program that already steers the clock. Since Anyway Stream's:
  it says so when it runs in a container, which sees its own processes
  only, and when a process cannot be read; an unreadable `/proc` is an
  error (`steerers()`, which hid it, is gone, and `look_for_steerers`
  returns a `Look`); it knows `anyway-ntpd`, ntpd-rs, `busybox ntpd` and
  `ptp4l --time_stamping software`; it reads options as getopt does
  (`chronyd -uproxy` is not `-x`); `phc2sys -c eth1` and an ended
  program not yet reaped are no steerers of the system clock.
  With NTP's settings the Kalman servo starts from the readings' noise as
  the caller measures it (`SysSync::set_noise`): assuming microseconds, it
  threw out most readings of a public server, whose jitter is
  milliseconds, and the clock left (13.6 ms RMS on a recorded run, 1.0
  now). From there it learns the noise both ways, which is for noise that
  changes later and for a first figure that was wrong. "Locked" allows
  for the noise, up to 5 ms off and no more
  (`SysConfig::locked_within_max_ns`).
- `anyway-clock-discipline`: `make_servo_tuned` panics for a
  `ServoKind` it does not know, now that the enum can grow, and never
  makes another servo in its place.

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
