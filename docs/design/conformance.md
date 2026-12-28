<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Chase Fiore
-->

# Design: the conformance switch, all four repos (2026-12-22)

Written 2026-12-22. The owner answered its open questions the same day
(section 8). Phase 1, the crate `anyway-conformance`, is in
`crates/anyway-conformance`; what phase 1 decided or corrected is in
section 9. This is the design's home in the repository; the project's
coordination notes keep the original as written.

Written in Anyway Stream (its pull request 157) and moved here with the
crate on 2026-12-22. Paths outside `crates/anyway-conformance` (such as
`follower.rs`, `ordinary_clock.rs`, `tools/anyway-cli`) are Anyway
Stream's.

Inputs:
- The compliance scorecard of 2026-12-22 (the project's coordination notes, not in this
  repository). Its section 3 is the source of the departure list.
- Code on origin/main, read with `git show` and `git grep` after `git fetch`:

| Product | Repo | origin/main |
|---|---|---|
| Stream | paradiso | `ac160bbc` (#154) |
| Clock | anyway-clock | `410e5de` (#10) |
| Control | primo-mobile | `d7a0101` (#80) |
| Route | cielo | `3b6fade` (beta.3, #128) |

Owner decisions this design builds on (2026-12-22):
- One switch: "a global with individual overrides".
- AES67 claims rest on IEEE 1588-2019, not 1588-2008.
- clockIdentity and the AES70 authority field use the IEEE local MAC address plan, with no
  registered Company ID (CID).

Local address plan: the Structured Local Address Plan (SLAP) came from IEEE 802c-2017. It is
now part of the base standard, IEEE 802-2024, clause 8.4. This design cites 802-2024. Both texts
were read (owned copies). Section 2.3 is designed against the text directly. It does not wait on
anything.

Standards are cited by clause number only.

---

## 1. The model

### 1.1 One setting, one grammar, one crate

A conformance setting is one short text, the **spec**. The same text works everywhere: a CLI
flag, `clock.toml`, Route's patch file, the page, and an AES70 property.

```
spec      = [global ","] override ("," override)* | global
global    = "anyway" | "strict"
override  = standard "=" level          ; aes67=strict
          | departure "=" ("on" | "off") ; ptp.serve-hold=on
level     = "anyway" | "strict"
```

Examples:

| Spec | Means |
|---|---|
| `anyway` | Today's behaviour. Every departure on by default, each one declared. This is the default. |
| `strict` | Every default is the standard's. Every departing flag is refused. |
| `strict,ptp.serve-hold=on` | Strict, with one named departure allowed. |
| `aes67=strict` | Today's behaviour, except that AES67 and everything it profiles is strict. Overrides alone have no global: they are over what the lower sources give, and the built-in `anyway` if none does, so over a file that says `strict`, `ptp.serve-hold=on` on the command line is strict with that one departure. The status line prints the merged setting, with its global. |
| `strict,st2059-2=anyway` | Strict, except ST 2059-2. |

**Where it lives (one-base rule).** There is one new crate, `anyway-conformance`, in the Stream
repo (paradiso). Every other repo already depends on Stream's crates: Route on
`anyway-stream-proto`, and Control on `anyway-dns`. Clock adds one dependency.
- `no_std`, no dependencies. Feature `alloc` adds reports. Feature `std` adds the statement
  generator. Feature `serde` is optional.
- It builds for WASM, so the page parses and resolves with the same code.
- What it holds: the departure registry, the spec parser and printer, the resolver, the conflict
  table, the local-address identity module (2.3), and the statement generator (section 5).
- Platforms only pass the spec through. No product parses it or decides on its own.

### 1.2 Standards (override keys)

| Key | Document and edition | Notes |
|---|---|---|
| `ptp` | IEEE 1588-2019, with amendments a-2023, b-2022, c-2024, d-2023, e-2024 | Default profiles I.3 and I.4 |
| `aes67` | AES67-2023, PTP on the 1588-2019 basis (4.0 allows it) | Media profile Annex A; Annex G PICS |
| `st2059-2` | SMPTE ST 2059-2:2021 | Stream follows only; Clock serves |
| `st2110-10`, `st2110-30`, `st2110-31` | ST 2110-10:2022, -30:2025, -31:2022 | |
| `st2022-7` | ST 2022-7:2019 | |
| `aes70` | AES70-1, -2, -3, 2024 editions | |
| `nmos` | AMWA NMOS, a family of documents | A statement names those it has rows of, and claims only those of which it meets a requirement. BCP-003-01 (TLS) and IS-10 (authorization) are not built: their rows are under this key |
| `mdns` | RFC 6762, RFC 6763 | |
| `sap` | RFC 2974 | |
| `ieee802` | IEEE 802-2024 8.4 (local addresses) | Identity only |
| later: `aes67-2018`, `ptp-2008`, `aes70-2018` | older editions | Registry rows exist. No strict mode in the first phases |

**References between standards.** The registry records which standard profiles which:
- `st2110-30` references `aes67` and `st2110-10`.
- `st2110-10` takes its PTP from `st2059-2`.
- `aes67` and `st2059-2` both profile `ptp`.

Strict on a standard makes the standards it references strict too, for the rows it uses.

### 1.3 Departure IDs

- Form: `<standard>.<short-name>`, lower case. Example: `aes67.priority1`.
- The prefix is the standard whose clause is departed from. A departure can touch more than one
  standard. The registry lists each one, with its clause.
- IDs are a contract, like AES70 class IDs. An ID is never reused. One that is no longer needed
  stays in the registry as `retired`, with the release that retired it.

### 1.4 Kinds

| Kind | Meaning | Under `anyway` | Under `strict` |
|---|---|---|---|
| D | Departure that is on by default | on, declared | off |
| O | Opt-in: a flag turns it on | off until its flag | the flag is refused |
| X | A mode outside any claim | allowed | refused |
| G | Shortfall: not deliberate, no switch exists | on | **residual**: cannot be turned off yet (a D row with no switch yet is residual too) |
| E | Binds only an older edition | inert | only under that edition's strict key |
| S | A choice the standard leaves open | recorded | recorded; not a departure |

**A value the operator sets is configuration, not a departure, if it is inside the standard's
range.** `--priority1 250` under strict is allowed. AES67 A.2.2 gives priority1 a range, and 250 is
inside it. Only defaults and out-of-range values depart. Status lists such values as
"operator-set", so a reader of the statement sees them.

### 1.5 Resolution

The input is the spec, the product (Stream, Clock, Control, Route, phone), and what the instance
runs (for example its PTP profile). For each departure `d` in the registry that applies to the
product:

1. **A departure override wins.** `d=on` or `d=off`.
2. **Else, a standard level.** Look at every standard `d` touches. Each one gets its level from
   its own override, or from the standard that references it (1.2), or from the global setting.
   If any of them is strict, `d` is off. Strict wins between standards.
3. **Else, the global setting.** Strict turns it off. Anyway leaves the kind's default.

Then:
- A row that comes out "off" but has no switch yet (every G row, and the D rows whose switch
  column says none) cannot be turned off. It goes to `residual`. Section 4 builds those switches.
- An O row is on only if its flag was given. Under an effective strict, the flag is refused
  (3.3).
- An S row is never active. It is only listed.

**Sources, lowest first.**
1. The built-in default: `anyway`.
2. The product's file: `clock.toml`, or Route's patch file.
3. Old flags, expanded to spec items (3.2).
4. `--conformance` on the command line.
5. A change made at run time over AES70 or the page. Refused if the command line pinned it.

The ordering has two levels:
- Specificity comes first: departure beats standard, and standard beats global.
- Among items of the same specificity, the later source wins.

The result is one value, `Resolved`:
- `effective`: the level per standard;
- `active`: the departures that are on;
- `residual`: G rows that strict could not turn off;
- `operator_set`: the values the operator set;
- `parameters`: the defaults and ranges in force (see 1.6).

Resolution is pure and deterministic. It is easy to test (section 6).

When the setting changes at run time, the spec is resolved again. Each subsystem whose resolved
values changed restarts. For PTP this means the PTP instance is re-initialised.

### 1.6 Conflicts between two strict standards

Each strict standard sets constraints for each instance. A constraint is a default plus an
allowed range. The registry holds them, with the clause. Examples: domain, logAnnounceInterval,
logSyncInterval, announceReceiptTimeout, priority1, delay mechanism. The resolver intersects the
constraints per instance.

| Case | Rule |
|---|---|
| One standard references the other (ST 2110-10 takes its PTP from ST 2059-2; ST 2110-30 references AES67) | The referencing standard's rule wins for the rows it profiles. Under strict `st2110-30`, the PTP values come from ST 2059-2, not from AES67 Annex A. AES67 4.1 makes the media profile a "should", and the AES67 rows that still apply stay strict. No error. |
| Two independent strict standards on one PTP instance, with ranges that overlap but different defaults | Refused unless the operator sets a value inside both ranges. Then there is no conflict. |
| Two independent strict standards on one PTP instance, with ranges that do not overlap | Refused: a hard conflict. Run them as two instances (Stream runs one clock per domain), or set one of them to anyway. |
| A strict standard and a mode outside any claim (X) | The X mode is refused, as in 3.3. |

A conflict is reported once, naming both clauses. The form (the registry supplies the values):

```
error: conformance conflict on the PTP instance for domain 0
  logAnnounceInterval: aes67 strict (AES67-2023 A.2.2) and st2059-2 strict (ST 2059-2:2021 6.5)
  have no value in common.
  Run one of them on its own domain, or set one to anyway: --conformance strict,st2059-2=anyway
```

The conflict table from the scorecard (3.3) becomes registry data. Each row is tested (6.3).

---

## 2. The departure registry

### 2.1 What each entry holds

| Field | Content |
|---|---|
| `id` | the stable ID |
| `kind` | D, O, X, G, E or S |
| `clauses` | one or more (standard, edition, clause, audit row, strength: shall, should, may, or definition). No quoted text |
| `ours` | our default, in a few words |
| `theirs` | the standard's default or rule, in a few words |
| `why` | one sentence |
| `products` | which products have it |
| `switch` | the flag or setting, or none |
| `strict_ok` | true only for an operator list that the standard permits (for example a leader allow-list) |
| `retired` | the products that no longer have it, each with the release that carried it out (live for the rest) |

The registry is a static table in `anyway-conformance`. Its source is one data file
(`registry.toml`) built into the crate.

### 2.2 Today's departures

Numbers in the "Was" column are the scorecard's 3.2 row labels.

**On by default (D): 37**

| ID | Was | Product | Standard, clause | Ours | Standard's | Why | Switch today |
|---|---|---|---|---|---|---|---|
| `aes67.priority1` | S1, K2 | Stream, Clock, Route | AES67-2023 A.2.2 | 250: Stream when serving by quality; Clock with an XO | 128 | A computer or an XO gives way to a better grandmaster without set-up | `--aes67-defaults`, `--priority1`; `priority1 =` |
| `aes67.announce-interval` | S2, K1 | Stream, Clock, Route | A.2.2 | log 0 (1/s) | log 1 | Faster change-over when a leader goes | `--aes67-defaults`; `timing = "aes67"` |
| `aes67.delay-req-interval` | K1 | Clock | A.2.2 | log -3 (8/s) | log 0 | A tighter delay figure | `timing = "aes67"` |
| `aes67.announce-timeout` | S3 | Stream, Route | A.2.2 | 4, with a 6 s floor | 3 | No false loss on lossy links | `--aes67-defaults` |
| `ptp.foreign-window-floor` | S4 | Stream, Route | 1588-2019 9.3.2.4.5 | 4 s floor | four announce intervals | Qualifies slow leaders the same way as fast ones | `--aes67-defaults` |
| `ptp.follow-then-take-over` | S5 | Stream, Route | 1588-2019 9.3.3 | A better clock follows the current leader, then takes over | State decision applies at once | No time step when a clock joins | **none** |
| `ptp.serve-hold` | S6 | Stream, Route | 1588-2019 9.2.6.12 | After a better leader goes, waits four of its largest recent Announce gaps (each at most 16 s, 6 s at least, 48 s while fewer than two are known; about 6.5 s after the last Announce in the normal case) | Serve when the timeout expires | No two leaders when a lost leader comes back | **none** |
| `ptp.two-worse-announces` | S7 | Stream, Route | 1588-2019 9.3.3 (the reason: ER 1009 5.11) | Takes over at the second worse Announce | At the first | One bad Announce cannot move the network | **none** |
| `ptp.clock-identity` | S9, K6 | Stream, Clock, Route | 1588-2019 7.5.2.2.1, 7.5.2.2.2.2 | The 2008 EUI-64 form from the MAC (FF-FE in the middle); random with no MAC; on Clock, ptp4l's own | An NUI-48 from an OUI we own, or an NUI-64 | Old form. **Replaced by the local plan (2.3): retired for Stream from 0.1.0-beta.8 and for Route from 0.1.0-beta.4** | `--clock-id` |
| `ptp.manufacturer-identity` | S11 | Stream, Route | 1588-2019 8.2.5.2 | 00-00-00 | An OUI or CID that the manufacturer owns | None is owned. An Administrator CID is not owned (802-2024 8.4.4.1) | none (stays residual) |
| `ptp.profile-identifier` | S11a | Stream, Route | 1588-2019 I.3.1, I.4.1 | Reports the 2008 default profiles' identifiers (J.3.1, J.4.1) in CLOCK_DESCRIPTION | The 2019 identifiers | Added after the #157 review. **Retired for Stream from 0.1.0-beta.8 and for Route from 0.1.0-beta.4** | none |
| `aes67.sync-fallback` | S13 | Stream, Route | AES67-2023 4.0 | Falls back to stream timing after 15 s without a lock | Time from PTP | Keeps playing | `--sync-failure` |
| `aes67.domain-mismatch` | S14 | Stream, Route | AES67-2023 8.2 (row 8.2-4, should) | Joins the stream's domain | Does not connect | Works with no set-up | none |
| `aes67.rtcp` | S17 | Stream, Route | AES67-2023 6.3 (6.3-11/12, should) | RTCP on unicast streams only, none on multicast ones | RTCP per RFC 3550 clause 6 on every stream | On multicast every receiver would report to the whole group; nothing here needs it | none |
| `aes67.unicast-keepalive` | S17 | Stream | AES67-2023 6.3 (6.3-13, should) | A unicast send whose receiver never gave a sign of life goes on, with a standing warning; so does one to a machine that is there but never says that a port is closed, also under strict | Stops within 60 s | A firewall that drops every answer looks the same as a device that is not there | `--conformance` (in Stream from its next release after this row) |
| `aes67.late-burst` | S29 | Stream, Route | AES67-2023 7.5 (7.5-5, shall); ST 2110-31:2022 5.6 (shall) | A sender woken late sends every packet that is due, up to 100 ms late (then it skips) | Never later than 17 packet times, or 17 ms if less: later ones are skipped | A receiver whose buffer is deep enough loses nothing; a skip is a gap for every receiver. Under the clause's limit an ordinary computer would skip often | `--conformance` (in Stream from its next release after this row) |
| `st2110-10.tsmode` | S16 | Stream, Route | ST 2110-10 8.7 (should) | Not written | Written | Older readers | `--timestamp-mode` |
| `st2110-10.ipv4-only` | S19 | all | ST 2110-10 6.1 (should) | IPv4 only | IPv6 too | Not built | none |
| `sap.interval` | S15 | Stream, Route | RFC 2974 3.1 (SHOULD) | 1, 2, 4, 8, 16 s, then every 30 s | From the bandwidth, at least 300 s | As AES67 devices do | none |
| `sap.hold-cap` | S15 | Stream, Route | RFC 2974 3.2 | At most one hour | Ten intervals or one hour, whichever is greater | Sessions that have gone drop off | none |
| `sap.ttl` | S15 | Stream, Route | RFC 2974 (TTL rule; clause to confirm when the entry is written) | The stream's TTL | 255 | The SAP scope matches the stream's | none |
| `mdns.conflict-hold` | S18 | Stream, Control, Route | RFC 6762 9 | Keeps the held name while it checks a conflict | As clause 9 says | No rename on a glitch | none |
| `st2059-2.sm-tlv-off` | K3 | Clock | ST 2059-2:2021 6.12 (shall) | Off | Sent | linuxptp followers answer each one with a multicast error | `[st2059] sm_tlv` |
| `ptp.management-filtered` | K5 | Clock | AES67-2023 A.2.3 | The firewall drops PTP management except from `PTP_MANAGERS` | Reachable | ER 1009 hardening | the list |
| `aes70.lock-managers` | C1 | Control face (so Route) | AES70-2-2024 B.3.1 (row M5; whether it reaches these objects is UNVERIFIED) | Device manager, subscription manager and root not lockable | Lockable | One controller cannot lock the whole device | `FaceOptions::lock_everything` |
| `ptp.sync-required` | (none) | Stream, Route | 1588-2019 9.3.2.3 (shall); 1588-2019 9.3.3 (shall) | A better leader that has qualified is followed at its first Sync, not before; one that announces and sends no Sync is left out for 10 to 60 s while another is known | Every qualified leader is weighed, and the state decision applies at once | A leader with no Syncs gives no time, and the lock on the one before is kept | `--conformance` (in Stream from 0.1.0-beta.10) |
| `ptp.records-kept` | (none) | Stream, Route | 1588-2019 9.3.2.3 (shall); 1588-2019 9.5.3 (shall) | Leaders weighed and not chosen are remembered, 16 at most and for 64 s; when the leader is lost the best of them is followed, and a new one takes the place of the oldest not yet qualified | The records not chosen are deleted, and an Announce from a new leader is discarded when the list is full | The next best leader is followed with no wait, and a flood of names does not fill the list for good | `--conformance` (Stream, from 0.1.0-beta.11) |
| `ptp.stated-interval` | (none) | Stream, Route | 1588-2019 I.3.3 (shall); 1588-2019 I.4.3 (shall); 1588-2019 9.2.6.12 (shall) | The receipt timeout and the foreign-leader window are counted in the interval the leader states: the option of 17.8, always on | The clock's own logAnnounceInterval, and the option off until asked for | A leader at another rate is neither dropped early nor kept late | `--conformance` (Stream, from 0.1.0-beta.11) |
| `ptp.listen-floor` | (none) | Stream, Route | 1588-2019 9.2.6.12 (shall) | A clock that starts listens for 6 s at least before it serves | It serves when its receipt timeout expires | One lost Announce is not enough to serve beside a real leader | `--conformance` (Stream, from 0.1.0-beta.11) |
| `ptp.first-delay-req` | (none) | Stream, Route | 1588-2019 9.5.11.2 (shall) | A Delay_Req every second until a first path delay is held, also to a leader that allows fewer | No more often, on average, than the leader allows | A lost first answer does not hold the lock up, for 32 s at the slowest | `--conformance` (Stream, from 0.1.0-beta.11) |
| `ptp.follower-priority` | (none) | Stream, Route | 1588-2019 I.3.2 (shall); ST 2059-2:2021 6.5.2 (shall); AES67-2023 A.2.2 (shall) | A clock that only follows reports priority1 and priority2 255 | 128 unless set | The value of a clock of last resort; it weighs nothing while the clock does not serve. **Retired for Stream from 0.1.0-beta.10 and for Route from 0.1.0-beta.4**: it reports 128 | none |
| `ptp.management-read-only` | (none) | Stream, Route | 1588-2019 8.1.4.4 (shall) | Management messages read the data sets and set none of them | What can be configured can be written | ER 1009 5.14 and 5.15: no host on the network changes a clock over PTP | none |
| `st2110-10.fragments` | (none) | Stream, Route | ST 2110-10 6.3 (shall) | A stream whose packets are larger than its interface takes (a VPN's 1,420 bytes, say) is sent in fragments, with a warning | No fragment leaves a sender | Many receivers put fragments together, and such a stream plays today | `--conformance` (Stream, from 0.1.0-beta.11) |
| `nmos.no-reapply` | (none) | Route | IS-05 Behaviour (shall), statement 5-BE-b | An activation that changes nothing starts the stream again, bounded: one in 30 s at most, and while it plays only the first of a run less than 30 s apart; one held back is answered 200 too | Every activation applies the settings again | A controller that repeats itself does not keep a stream down | none |
| `nmos.sends-left-out` | (none) | Route | IS-04 Data Model (shall), statement 4-DM-b | A send to a unicast address, or of an encoding other than L16 and L24, is not in the Node API | Every Source and Flow is advertised | The Senders are multicast RTP, and their Flows raw audio of a stated bit depth | none |
| `nmos.dns-registry-first` | (none) | Control | IS-04 Discovery (should), statements 4-UM-d and 4-UM-e | Registries that the DNS server names come before those found by multicast, whatever their priority; and multicast is browsed too while none that it names responds or can be used | All that were found in one order of priority, and no multicast browse once there was a unicast response, whether what it names responds or not | Anyone in the room can announce a registry of priority 0 by multicast, and nobody there may take the site's own away | `--conformance` (Control, after 0.1.0-beta.11) |
| `nmos.cors-listed` | (none) | Route | IS-04 APIs (shall), statements 4-API-d and 4-API-f; IS-05 APIs (shall), statement 5-API-d; IS-08 APIs (shall), statement 8-API-d | A web page is answered, with CORS headers, only if its origin is listed; any other gets 403 | Every answer has CORS headers, for any page | With no authorization (IS-10), a page allowed in can change the node. **What the switch opens: any web page open in a browser that reaches the node may start, stop and re-route its streams** | `--nmos-allow-origin '*'` |
| `nmos.map-sends-routed` | (none) | Route | IS-08 Behaviour (should), statement 8-BE-a | Each channel of a new send carries one of the card's inputs, always; a map that asks for none there is answered 400 | The channels of a new Output are not routed | A send is made of the inputs a person or controller picks, 1 to 8 of them; the patch has no empty channel, and one would change the patch file, AES70 and the page | none |
| `nmos.map-answered-early` | (none) | Route | IS-08 Behaviour (should), statement 8-BE-b | An immediate change of the channel map is answered once it is taken and saved; the sound follows, and `activation_time` is when it was taken | It is answered once it is applied to the audio, and `activation_time` is when that was | A 200 says that the change is saved, not that it is heard yet: the sound may have to wait for a stream to be joined | none |
| `nmos.monitor-new-start` | (none) | Route | BCP-008-01 Overview: the reporting delay, the reset of the counters and of the messages (shall), statements 8-01-a to 8-01-c; BCP-008-02 the same, 8-02-a to 8-02-c | While it is on, or off for less than a second, an activation that changes nothing, or that comes with no packet received or sent since the last, reads healthy anew once in 30 s at most; between, what is true stays shown and nothing is reset | Every activation reads healthy for the reporting delay, and resets counters and messages | A controller that repeats itself every few seconds would show a dead stream as healthy for good, and nobody watching would learn that there is no sound | none |
| `nmos.monitor-not-measured` | (none) | Route | BCP-008-01 Overview: link, connection, external synchronization and stream status (shall), statements 8-01-d to 8-01-g; BCP-008-02: link, transmission, external synchronization and essence status, 8-02-d to 8-02-g | A status that cannot be told reads partially healthy (for the link: some down), with a message that starts "Not measured:" | Those values stand for something seen, and there is none for "not known", but that a Sender whose essence cannot be checked reads healthy if it has essence to send | Healthy would be a claim nobody checked; the message says what it is | none |

**Opt-in (O): 9**

| ID | Was | Product | Standard, clause | What the flag does | Switch |
|---|---|---|---|---|---|
| `ptp.management-off` | S20 | Stream | AES67-2023 A.2.3; ST 2059-2 6.3 | No management answers | `--ptp-management off` |
| `ptp.step-guard` | S21, R7 | Stream, Route | 1588-2019, following the leader (clause to confirm); the reason is ER 1009 | Refuses a time step larger than the limit | `--ptp-max-step` |
| `ptp.leader-allow-list` | S21 | Stream, Route | 1588-2019 9.3 (BMCA input); 17.5 | Follows only listed grandmasters. Not `strict_ok` (revised after the #157 review): the standard's option, the acceptable time transmitter table of 17.5, filters by the sending port, not by grandmaster identity, so the list is refused under strict | allow-list flag |
| `st2110-10.no-traceable` | S22 | Stream | ST 2110-10 8.2 | No traceable line | `--name-grandmaster` |
| `aes67.delay-mechanism-p2p` | S24 | Stream | AES67-2023 A.2.3 (E2E is the default) | P2P under the media profile. Whether A.2.3 allows it as an option: re-read when the entry is written | `--ptp-delay-mechanism p2p` |
| `aes70.lock-silence-off` | C5 | Control | AES70-1-2024 26, rule 9 | Never releases a silent controller's locks | `Limits::lock_silence_ms = None` |
| `aes70.roles-not-unique` | C6 | Control | AES70-1-2024 8.3.1 (should) | Duplicate roles in a block | `Limits::unique_roles = false` |
| `aes70.lightweight-off` | C7 | Control | AES70-3-2024 6.1 | No lightweight notifications | `ServerBuilder::lightweight(false)` |
| `aes70.private-listener` | C8, R2 | Control, Route | AES70-3-2024 8.4.3.4.1 | A listener outside the port rules, not announced. **On by default in Route** (the page on 8080) | `WebOptions::private()` |

**Outside any claim (X): 2**

| ID | Was | Product | Standard, clause | What | Switch |
|---|---|---|---|---|---|
| `aes67.no-ptp` | S26, R6 | Stream, Route, phone | AES67-2023 4.0 | No PTP: `ts-refclk:local`, stream timing, own clock | `--stream-clock`, `--free-run`; Route `--ptp never`, `--send-own-clock`; the phone always |
| `ptp.sys-no-management` | S27 | Stream `anyway ptp sys` | AES67-2023 A.2.3; ST 2059-2 6.3 | Follows only, with no management answers | its own command |

**Older editions only (E): 5.** These are inert unless that edition is claimed.

| ID | Was | Standard, clause | Ours | Switch |
|---|---|---|---|---|
| `ptp2008.transport-specific` | S10 | 1588-2008 D.4 (2019: the C.4.2 option) | Drops transportSpecific bit 0 | none |
| `aes67-2018.ptp-version` | S12 | AES67-2018 4.0 (2008 only) | Sends PTP 2.1 | `--ptp-minor-version 0` |
| `aes70-2018.media-transport-network` | C9 | AES70-2-2018 B.3.5 | Not served | none |
| `aes70-2018.control-network-layout` | C10 | AES70-2018 | Two blobs, as OCA Micro lays it out | none |
| `aes70-2018.control-network-empty` | R3 | AES70-1-2018 7.3.1 (Route PARTIAL; AES70-2024 deprecates OcaControlNetwork, AES70-1-2024 Annex H.4) | Default `Host::control_network`: port 0, no interface | none |

**Shortfalls (G): 18.** These are not deliberate. Strict reports them as residual until they
are built.

| ID | Product | Standard, clause or audit row | What is missing |
|---|---|---|---|
| `aes67.leader-ranges` | Stream, Route | AES67-2023 A.2.2 ranges (S8) | Interval ranges are fixed when serving under the AES67 profiles |
| `ptp.port-states` | Stream, Route | 1588-2019, audit row A2 | FAULTY and DISABLED; PASSIVE, which only a clock of class 1 to 127 needs (figure 33): no command makes one, a program that uses the library can. PRE_TIME_TRANSMITTER takes no time in an ordinary clock (9.2.6.11), and UNCALIBRATED is reported |
| `ptp.time-source` | Stream, Route | 1588-2019, audit rows A27, A29 | timeSource fixed at 0xA0; currentUtcOffsetValid taken from the NTP-kept clock. Stream reads the system's time once and runs free from then on, so NTP would be wrong too: 0xA0 is our own reading of Table 6 |
| `aes67.p2p-profile` | Clock | AES67-2023 4.0 (default profile I.4) | ptp4l is rendered E2E only (K4) |
| `aes67.gmid-eui64` | Stream, Clock, Route | AES67-2023 3.19, 3.20 (definitions) | After 2.3 the grandmaster ID is an ELI-based identity, not an EUI-64. Declared: 4.0 lets the 1588-2019 basis stand |
| `aes70.exception-events` | Control | AES70-3-2024, rows R26, M27 | No exception notification |
| `aes70.no-listener` | Control | AES70-3-2024, row R74 | A server with no listener is allowed |
| `aes70.client-version` | Control | AES70-3-2024, row C7 | The client does not read GetOcaVersion or ClassVersion |
| `nmos.bcp-003-01` | Route | BCP-003-01 | No TLS |
| `nmos.is-10` | Route | IS-10 | No authorization |
| `stream.card-profile` | Stream `card` | (the strict profile is not offered) | `card` refuses `--aes67-defaults` and ST 2059-2 |
| `ptp.leap-flags` | Stream, Route | 1588-2019 9.4 (shall) | On its own time a clock says leap59 and leap61 FALSE; a leap second the system's time service knows of is not read. Stream from 0.1.0-beta.10 announces that of a leader it has lost while it carries its time on. **Retired for Stream from 0.1.0-beta.11** |
| `ptp.priority2-fixed` | Stream, Route | 1588-2019 7.6.2.4 (shall) | priority2 is 128 when serving, and cannot be set. **Retired for Stream from 0.1.0-beta.11** |
| `st2059-2.fixed-values` | Stream | ST 2059-2:2021 6.5.2 (shall) | logAnnounceInterval, logSyncInterval, priority1 and priority2 cannot be set under the profile (announceReceiptTimeout neither, before Stream 0.1.0-beta.10). **Retired for Stream from 0.1.0-beta.11** |
| `st2059-2.pdelay-interval` | Stream | ST 2059-2:2021 6.5.2 (shall) | With peer delay, a Pdelay_Req every second unless set, and no faster. **Retired for Stream from 0.1.0-beta.11** |
| `nmos.second-leg` | Route | IS-05 RTP Transport (shall), statement 5-RTP-f | A Receiver's second leg is shown, and accepted when set, and nothing is received on it. **Retired for Route from 0.1.0-beta.4**: the second leg is received |
| `nmos.source-port` | Route | IS-05 RTP Transport (shall), statement 5-RTP-a | A Sender's source_port is accepted and shown, and the system picks the port |
| `nmos.unicast-dns-sd` | Route | IS-04 Discovery (should), statement 4-RO-b; IS-09 Discovery (should), statement 9-DI-a | Registries are looked for by multicast DNS only, or given by hand |
| `nmos.leap-seconds-built-in` | Route | IS-08 Behaviour (shall), statement 8-BE-c | The offset between TAI and UTC is built into the program on Windows, and mostly on macOS: 37 s, right today, renewed with a release. On Linux it comes from the kernel or the system's leap second list, and is the built-in one where neither has it |

**Choices (S): recorded, not counted as departures.**
- `aes70.oca-version`: 3 (row M10).
- `aes70.pdu-lenient` (row M21).
- `aes70.no-tls-udp`: AES70-3 8.4.1 makes these transports optional.
- `nmos.labels-refused`: a controller cannot set a user label over IS-12 in Route (401). MS-05-02
  (NcObject, "Generic getter and setter", statement MS-NC-a) leaves it to the device to refuse a property that is not marked
  read-only, so strict changes nothing. AMWA's `nmos-testing` gives 26 fails in IS-12-01 for it.
- `aes70.authority`: see Q1.
- `clock.degraded-class`: 187, or the AES67 values; 1588-2019 Table 4 and AES67 Table A.2.
- ST 2022-7 Class A or B (Class C is refused).
- A Wi-Fi or unknown link never serves. Follow-only is allowed.
- Hardware timestamps on or off.
- `--discovery sap`, `--no-announce`, `--no-serve`.

Not departures at all: `--send-on-wifi`, and anonymous AES70 access (a security posture, F4).

Corrected on 2026-12-22: `--nmos-allow-origin` was in that list. IS-04 and IS-05 ask for CORS headers
on every answer, and Route gives them only to the pages listed, so it is a departure:
`nmos.cors-listed`. The safe default stays, under strict too: strict never opens a node to every web
page by itself. Route is to report the row as residual unless the operator gives
`--nmos-allow-origin '*'`. Route does not read the conformance setting yet (phase 5), and `resolve`
does not list a row that has a switch as residual, so Route has to add it.

**Count.** 52 departures against the current editions: 41 D, 9 O and 2 X. There are also 5
older-edition rows and 19 shortfalls. Eleven of the D rows and seven of the shortfalls were added on
2026-12-22, found while the statements for IEEE 1588, ST 2059-2 and NMOS were written. On 2026-12-23
came `nmos.dns-registry-first`, and four more D rows and a shortfall for NMOS channel mapping and
status monitoring: Route has those from the release that has IS-08 and IS-12. Of all these
`nmos.cors-listed`, `nmos.dns-registry-first`, `ptp.sync-required`, `ptp.records-kept`, `ptp.stated-interval`,
`ptp.listen-floor`, `ptp.first-delay-req` and `st2110-10.fragments` have a switch; under strict the
others are residual.

### 2.3 Identity under the IEEE 802 local address plan

**What the texts allow** (read 12-22; IEEE 802-2024 8.4, which came from 802c-2017):
- 802-2024 8.4.3, Table 2: local addresses fall in four quadrants, set by the X, Y and Z bits of
  octet 0. Quadrant 01 is the Extended Local Identifier (ELI), with X=1, Y=0, Z=1. An ELI is a
  CID plus an extension.
- 8.4.4.1, Table 4: four **Administrator CIDs**, 3A-A3-F8, CA-30-BF, 4A-07-D6 and FA-94-F1. They
  are not assigned exclusively. The local administrator is an implicitly authorised assignee and
  may create ELIs from them. All four have ELI bits (checked: M=0, X=1, Y=0, Z=1).
- 8.4.4.3: the AAI quadrant (00) is for arbitrary, for example random, assignment.
- 8.4.5: an NUI-48 is an EUI-48, ELI-48, SAI-48 or AAI-48.
- 1588-2019 7.5.2.2.1 says the first three octets of a clockIdentity shall be an OUI or a CID.
- 1588-2019 7.5.2.2.2.2 allows an NUI-48 plus two octets the implementer chooses.
- 1588-2019 7.5.2.2.2.3 allows an NUI-64, but lists only EUI-64, SAI-64 and AAI-64. ELI-64 is not
  in its list, although 802-2024 8.4.5 has it.

**Design: clockIdentity = ELI-48 from an Administrator CID, plus two octets, under 1588-2019
7.5.2.2.2.2.**
- Octets 0-2: an Administrator CID. The default is 3A-A3-F8. A setting picks one of the other
  three, for a network where another protocol already uses that one.
- Octets 3-7: 40 bits from a keyed hash. The hash runs over a domain-separation tag, the
  interface's EUI-48, the PTP instance (domain), and a slot that starts at 0. The hash itself is
  chosen in Phase 1: SipHash-2-4 or SHA-256, both of which fit `no_std`.
  - The identity is stable across restarts and needs no stored state. This suits constrained
    devices.
  - It does not reveal the MAC.
- No MAC: 40 random bits, stored where the platform has storage. Otherwise new at each start,
  and declared.
- This satisfies 7.5.2.2.1, since the first three octets are a CID. It is one construction
  under 7.5.2.2.2.1. It is a valid ELI per 802-2024 Table 2. It is our reading that an
  Administrator CID meets 7.5.2.2.1. The IEEE RA has not confirmed that.
- AAI-64 under 7.5.2.2.2.3 was rejected. Its first three octets are not a CID, so it fails
  7.5.2.2.1.
- **Uniqueness** (7.5.2.2.1: unique within the PTP network; 802-2024 8.4.1: the administrator
  keeps the chance of a duplicate small). The chance of a duplicate clockIdentity among n clocks
  is about n²/2^41: 4.5e-9 for 100 clocks, 4.5e-7 for 1,000 and 4.5e-5 for 10,000. The ELI-48
  part alone (the NUI-48 of 7.5.2.2.2.2: the CID and 24 hashed bits) is not unique on a
  network: it repeats at about n²/2^25, some 3% for 1,000 clocks. Nothing uses it alone.
- **Self-healing** (revised after the #157 review). Stream already detects "another clock uses
  this one's identity" and stops serving until the other falls silent; that stays. A slot step
  cannot part twins (two programs on one card, a cloned VM): they share card and domain, so
  every slot gives both the same identity, and a predictable sequence lets a forged Announce
  drive it. So the new identity takes 40 random bits from the platform
  (`LocalIdentity::after_duplicate`), at most once a back-off of 1 min doubling to 1 h
  (`DuplicateBackoff`). 1588-2019 7.5.2.2.1 Note 2 describes re-initialising on a new
  identity.
- `--clock-id` stays. Under strict, a given identity is checked. An ELI must use an
  Administrator CID with the ELI bits. An EUI form (U/L 0) is accepted as the operator's claim
  that they own the OUI, and recorded as operator-set.
- **Clock (ptp4l).** linuxptp 4.4 has a `clockIdentity` option (seen on its man page here). The
  TimeHAT's linuxptp version is UNVERIFIED. Clock gets the identity from the same crate and
  renders it into the ptp4l config.
- **A one-time change.** The first release with this changes every clock's identity once. This
  includes the grandmaster ID in senders' `ts-refclk`. It goes in the release notes (Q4).
- **What stays declared.** `aes67.gmid-eui64`: AES67-2023 3.19 and 3.20 define the grandmaster
  ID as an EUI-64. Whether RFC 7273's grammar needs more than eight hex octets: UNVERIFIED.

**manufacturerIdentity** (1588-2019 8.2.5.2): this must be an OUI or CID that the manufacturer
*owns*. An Administrator CID is not owned, so `ptp.manufacturer-identity` stays residual until a
CID is registered.

**AES70 authority field** (AES70-1-2024 6.2.2.5.4):
- The clause asks for the Authority's own Public CID or OUI. Its informative Note 1 says the CID
  identifies one organisation.
- The same clause defines {FFFF, 00, 000000} as "undefined authority", which is what Control
  sends today (`numbers.rs:22`).
- An Administrator CID is shared by anyone (802-2024 8.4.4.1), so it would not identify Anyway.
  802-2024 9.6 (context-dependent identifiers) extends a CID that you hold. It does not replace
  holding one.
- So the local plan gives the authority field nothing that 00 00 00 lacks. Moving to an
  Administrator CID would also change the class IDs of AnywayDevice and AnywayEngine once. That
  breaks the page's `numbers.json` and any controller that knows the old IDs.
- This is Q1.

---

## 3. Where it is set

### 3.1 Per product

| Where | How | Notes |
|---|---|---|
| Stream CLI (`anyway`) | `--conformance <spec>` on `ptp`, `receive`, `send` and `card` | Resolved once in `main.rs` where `cli_profile` and `profile_flags_refused` are today. The result goes into `PtpConfig` as `Resolved` |
| Route CLI (`anyway-route run`) | `--conformance <spec>` | Pins the setting: changes over AES70 are refused while it is given |
| Route, `conformance.toml` beside the patch file | `setting = "<spec>"` (12.4) | Changed 2026-12-22 (project manager) from a patch-file key, patch version 6: an older Route would refuse that patch and start silent |
| Route page | Engine settings, "Conformance": global (Anyway / Strict); a list of standards with three states (inherit, strict, anyway); the active departures, each with its clause and an allow or deny control | Swiss style, terse. The page parses and resolves through WASM, so it shows a refusal before it sends anything. It sends through AES70 (`SetConformance`) |
| Clock `clock.toml` | Top-level key `conformance = "<spec>"` | `timing`, `[st2059] sm_tlv` and the priority1 default come from the resolution. An explicit value that departs under strict is a parse error naming the file line and the clause |
| Control (library) | `Limits::from(&Resolved)`, `FaceOptions::from(&Resolved)` | Library users can still build `Limits` by hand. The face reports what it was given |
| Phone (Route mobile) | No setting of its own for PTP | It never runs PTP. See 3.6 |

### 3.2 Old flags

| Old flag or setting | Becomes | Status |
|---|---|---|
| `--aes67-defaults` | `aes67.priority1=off,aes67.announce-interval=off,aes67.announce-timeout=off,ptp.foreign-window-floor=off`: exactly what it does today | Deprecated alias. It warns once and prints the equivalent spec, plus `aes67=strict` for full strict. Removal follows docs/stability.md |
| `PtpProfile::Aes67Defaults` (library) | `Aes67Media` with those four set off | Deprecated variant, kept for API stability |
| `--ptp-profile` | Unchanged | Choosing a profile is a choice (S), not a departure. Strict applies to the profile chosen |
| `--priority1`, interval flags, `--clock-id` | Unchanged | Values inside the range are configuration (1.4) |
| `--sync-failure`, `--timestamp-mode`, `--ptp-minor-version` | Unchanged; their defaults come from the resolution | Under strict, `--sync-failure retime` is refused |
| Clock `timing = "media"` | aes67 with `aes67.announce-interval` and `aes67.delay-req-interval` on | Kept. Refused under strict aes67. Under strict the default is `"aes67"`, or `"st2059-2"` when `st2059-2` is the strict profile |
| Clock `[st2059] sm_tlv` | `st2059-2.sm-tlv-off` | Default from the resolution. `false` under strict st2059-2 is refused |
| Control `FaceOptions::lock_everything` | `aes70.lock-managers` | Set from the resolution |

### 3.3 How strict refuses a departing flag

One message shape, built by the crate from the registry, so every product says the same thing:

```
error: --ptp-management off departs from AES67-2023 A.2.3 and ST 2059-2:2021 6.3
  (departure ptp.management-off).
  aes67 is strict here (from --conformance strict).
  To allow it: --conformance strict,ptp.management-off=on
```

- CLI: exit status 2, as for other usage errors.
- `clock.toml`: the same text, with the file and line.
- AES70 `SetConformance`: refused with a parameter error. The text can be read from the
  `ConformanceRefusal` property.
- Under strict, `--stream-clock`, `--free-run`, Route `--ptp never` and `--send-own-clock` are
  refused (`aes67.no-ptp`). Allow them by ID if needed.

### 3.4 Status screens

| Where | What it shows |
|---|---|
| `anyway doctor`, `anyway ptp` status | `Conformance: strict · allowed: ptp.serve-hold · residual: ptp.manufacturer-identity, ptp.port-states` |
| `anyway-clock status` | the same line |
| Route page and Route status view (`anyway-route-core/src/view/status.rs`) | the same line per engine. Each ID opens its row: clause, ours, the standard's, why |
| Metrics | `anyway_conformance_strict{standard}` 0/1; `anyway_conformance_departure{id,kind}` 1 for each active or residual one |

### 3.5 AES70 and NMOS

Section 13.2 gives the members as they are to be built: one property, not four.

**AES70.** Standard AES70 classes have nothing for this. It goes on **AnywayDevice**, as
additive members (class version 2), because every device type has AnywayDevice: engines, the
card, and Clock's planned face (anyway-clock `docs/aes70-face.md`). New members:
- `Conformance`: OcaString, the spec. Settable through `SetConformance(spec)`. Refused when the
  command line pinned it.
- `ConformanceActive`: OcaList of OcaString. The active departure IDs, read-only, with change
  events.
- `ConformanceResidual`: the same, for residuals.
- `ConformanceRefusal`: OcaString, the last refusal text.

Who may set it before F4 secure control: Q3.

**NMOS IS-04.** On the node and device resources, in `tags`:
- `urn:x-anyway:conformance`: `["strict"]`, or the spec;
- `urn:x-anyway:departures`: the active IDs;
- `urn:x-anyway:residual`: the residual IDs.

These tags change when the resolution does.

**On the PTP wire.** Nothing new. The profile ID in CLOCK_DESCRIPTION already says which profile
is in force.

### 3.6 The phone

The phone never runs PTP. It plays packet-timed (owner rule, 12-17).
- Its own listener is always `aes67.no-ptp` (X). Strict aes67 on the phone is refused, with
  AES67-2023 4.0 named.
- What applies to the phone itself: its AES70 client (`aes70.client-version`) and mDNS. Those
  rows follow the global setting.
- As a controller, it reads every device's `Conformance` and its active list, and shows them on
  the device screen. It may set them through AES70, as the page does.

---

## 4. Gaps: departures with no switch today, and the code each one needs

| ID | Code needed |
|---|---|
| `ptp.follow-then-take-over`, `ptp.serve-hold`, `ptp.two-worse-announces` | A standard BMCA path in Stream (`ordinary_clock.rs`, `follower.rs`): the state decision applies at once; no `ServeGuard` (`follower.rs:1272`), so serving starts when the receipt timeout expires; takeover at the first better Announce. Chosen by the resolution, with today's path kept for `anyway` |
| `aes67.leader-ranges` | Widen `PortIntervals::refusal` (`follower.rs:384`) to the AES67 profiles, with the A.2.2 ranges |
| `ptp.clock-identity` | The identity module in `anyway-conformance` (2.3). `ClockIdentity` in `anyway-stream-proto/src/ptp.rs` takes it in place of the MAC form (`ptp.rs:109`). Conflict re-slotting in the duplicate path (`main.rs:1585`). Clock renders `clockIdentity` into the ptp4l config |
| `aes67.domain-mismatch` | Under strict, the receive session refuses a stream whose domain differs, and says why |
| `aes67.sync-fallback` | Under strict, the default `--sync-failure` becomes `report` (`main.rs:1622`) |
| `aes67.late-burst` | Under strict, the sender skips what is later than 7.5's limit, in place of 100 ms (`RESYNC_NS` in `send_session.rs`); the skip and its sequence numbers are the ones it has |
| `st2110-10.tsmode` | Under strict, TSMODE and TSDELAY are written by default (`main.rs:646`). `--card` refuses them today, so that needs fixing too |
| `sap.interval`, `sap.hold-cap`, `sap.ttl` | The SAP schedule and hold constants (#139) and the TTL become resolved values. Strict: RFC 2974 timing and TTL 255 |
| `mdns.conflict-hold` | A switch on the responder's conflict path in `anyway-dns` |
| `ptp.management-filtered` | Clock's firewall render: under strict, management is reachable read-only on the PTP network |
| `stream.card-profile` | `card` takes the profile and the spec (the refusal at `main.rs:1444` goes) |
| `ptp.sys-no-management` | Read-only management answers in `anyway ptp sys` under strict |
| `aes67.p2p-profile` (Clock) | P2P rendering (`render.rs:74`) |
| `ptp.port-states` | The missing port states, or a reduced set if the state figure allows one (UNVERIFIED) |
| `ptp.time-source` | timeSource and currentUtcOffsetValid taken from the real source (`anyway ptp sys` already reads them) |
| `aes70.exception-events` | Exception notification before any end of a subscription on the device side (`subscriptions.rs:512`) |
| `aes70.no-listener` | Refuse in `ServerBuilder::start` (`net/src/device.rs:429`) unless a test hook asks |
| `aes70.client-version` | The client reads GetOcaVersion and ClassVersion once per session |
| `aes70-2018.control-network-empty` | Route implements `Host::control_network` (`face/src/host.rs:90`) |
| `nmos.bcp-003-01`, `nmos.is-10` | TLS and authorization (F4 secure control) |
| `aes67.rtcp` | RTCP on multicast streams. Residual; on unicast streams it is built (Stream, `keepalive.rs`) |
| `aes67.unicast-keepalive` | Under strict, a unicast send whose receiver gave no sign of life stops within 60 s and looks for it from then on. A machine that answers pings but never says that a port is closed keeps the stream |
| `st2110-10.ipv4-only` | IPv6: residual |
| `ptp.manufacturer-identity` | No code: needs a registered CID. Residual |
| Route has no switch at all (scorecard R1) | Route passes `Resolved` to Stream's `PtpConfig` and to Control's `FaceOptions` and `Limits`. Today it always runs Stream's default AES67 mode |

Switches that exist now and only need to be connected to the resolution: `aes67.priority1`,
`aes67.announce-interval`, `aes67.announce-timeout`, `ptp.foreign-window-floor`,
`aes67.delay-req-interval`, `st2059-2.sm-tlv-off`, `aes70.lock-managers` and all 9 opt-ins.

---

## 5. Conformance statement generator

Built 2026-12-22 (`anyway-conformance`, feature `statement`); section 11 says how it differs
from the plan here.

The goal: a PICS or statement cannot go stale, because it is produced, not written.

- **Row data.** The audit row tables move out of the notes and into each product repo, as
  `conformance/rows/<standard>.toml`. Each row has: its ID, the clause, the strength, the status
  word, the evidence (test names, CI step names), and the departure IDs it touches.
- **The generator.** `anyway-conformance statement --standard aes67 --product stream` (feature
  `std`) joins the rows, the registry and a resolution. It writes Markdown:
  - for AES67, the Annex G PICS layout;
  - for AES70-3, the statement layout.
  It writes two columns: "as delivered (`anyway`)" and "under `strict`". It names the code
  revision.
- **Guards in CI, each a test:**
  1. Every row whose status is "departs" names a registry ID. Every registry ID for the product
     is named by at least one row.
  2. Every evidence test name exists (`cargo test -- --list`). Every CI step named exists in the
     workflow.
  3. Every switch the registry names exists. Flags are checked against `--help`, and settings
     against the parser's keys.
  4. Each product crate exports `DEPARTURES_HANDLED`. It must equal the registry's set for that
     product.
  5. The published `docs/aes67-pics.md` and `docs/aes70-3-statement.md` equal the generator's
     output (`--check`, as `scripts/page.sh --check` does for the page).
- The two stale drafts (AES67 PICS, AES70-3 statement) become the first generated outputs.

---

## 6. Tests: what proves strict is strict

### 6.1 Resolver properties (proptest, in `anyway-conformance`)

| Property | Statement |
|---|---|
| Strict is empty | `resolve("strict")` has no active departures, for every product. `residual` equals exactly the product's rows that have no switch yet (G rows, plus D rows without one). The list is a reviewed snapshot that shrinks as section 4 lands |
| Anyway is today | `resolve("anyway")` with no flags has active = the D rows for the product |
| Monotone | Adding `id=off` never adds an active departure. Adding `std=strict` never adds one. The active set under strict is a subset of the one under anyway |
| Specificity | A departure override beats any standard level. A standard level beats the global one. Order matters only within one level |
| References | `st2110-30=strict` makes `st2110-10`, `aes67` (rows it uses) and `st2059-2` strict |
| Round trip | `parse(print(spec)) == spec`. Unknown IDs and standards are refused, with the nearest name |
| Refusals | For every O row and its flag: strict plus the flag gives a refusal that names the ID and every clause in the registry. Anyway plus the flag makes it active |
| Conflicts | Each row of the conflict table gives the expected error, with both clauses. An explicit value inside both ranges clears it |
| Registry hygiene | IDs are unique, never reused, and match the grammar. Each entry has at least one clause. Retired IDs stay parseable and warn |

### 6.2 Wire checks (the product on loopback or in a network namespace)

| Product | Check |
|---|---|
| Stream `ptp --conformance strict --grandmaster` | Read with `pmc` and a capture: priority1 128, logAnnounceInterval 1, announceReceiptTimeout 3, domain 0, the A.2.2 Sync and Delay_Req values, profile ID in CLOCK_DESCRIPTION, management answered. clockIdentity octets 0-2 are an Administrator CID with M=0, X=1, Y=0, Z=1 |
| Stream BMCA, strict | A better clock takes over at the first better Announce. After the leader goes, a replacement serves when the receipt timeout expires plus the random part, with no 48-64 s hold. These are today's `ordinary_clock.rs` tests, inverted under strict |
| Stream I.3 and I.4 profiles, strict | Annex I values, as in the existing range test |
| Stream SAP, strict | Capture: TTL 255, RFC 2974 interval |
| Stream send, strict | TSMODE and TSDELAY in the SDP |
| Anyway versus strict | Run both and diff the `pmc` output and the SDP. Every field that differs maps to a registry ID. Nothing differs without one |
| Clock | Render tests: strict gives `logAnnounceInterval 1`, `logMinDelayReqInterval 0`, priority1 128, `clockIdentity`, and the SM TLV on under strict st2059-2. CI against ptp4l with `pmc` GET |
| Control | Strict: the device manager, subscription manager and root are lockable; lock silence is set; lightweight is on. The face tests run in both modes |
| Route | `conformance.toml` as 12.8 lists. Strict passes through to the engine (its `pmc` output matches Stream's strict). NMOS tags present. The page shows the refusal text from WASM |
| Outside tools | The OCA tool (private run) and `nmos-testing` run in both modes. sdpoker runs over strict SDP |

---

## 7. Phased plan

No time estimates. Each phase lists what is involved.

| Phase | Repo | What is involved |
|---|---|---|
| 0 | owner | Approve this design. Answer Q1-Q4 |
| 1 | Stream (new crate `anyway-conformance`) | Registry data for the 35 + 4 + 12 rows above, with clauses filled from the owned texts. Spec parser and printer. Resolver and conflict table. Identity module (2.3). The property tests in 6.1. Publish the crate. No change in behaviour |
| 2 | Stream | `--conformance` on every command. `--aes67-defaults` as an alias. Refusals. Doctor, status and metrics. Connect the existing switches. Then the new code from section 4, in this order: AES67 leader ranges; standard BMCA path; local-plan clockIdentity; SAP, TSMODE and fallback defaults; `card` and `ptp sys` under strict; mDNS conflict switch. Wire checks from 6.2 |
| 3 | Control | Section 13. `Limits` and `FaceOptions` from `Resolved`. AnywayDevice v2 members (3.5). R74 refusal. Exception notifications. Client version reading |
| 4 | Route | Section 12. `conformance.toml`. Pass-through to Stream and Control. Page control through WASM. Status view. NMOS tags. `Host::control_network`. The phone's device screen shows conformance |
| 5 | Clock | `conformance` key in `clock.toml`. `timing`, SM TLV and priority1 defaults from the resolution. `clockIdentity` rendered. Management firewall under strict. P2P rendering |
| 6 | all | Row data files. The statement generator and CI guards (section 5). Generate and publish the AES67 PICS and the AES70-3 statement |

Phase 1 blocks the rest. Phases 3 and 5 can run beside Phase 2. Phase 4 needs 2 and 3.

---

## 8. Open questions for the owner, answered 2026-12-22

**Q1. The AES70 authority field.** The 12-22 rule said to use the local plan here too. Having
read the text (2.3): an Administrator CID is shared by everyone, so it would not name us, and
the move would change our class IDs once.
- (a) **Keep 00 00 00.** AES70-1-2024 6.2.2.5.4 itself defines this value as "undefined
  authority". It is not a departure, and the class IDs do not change. Use the local plan for
  clockIdentity only. **Recommended.**
- (b) Use Administrator CID 3A-A3-F8, as the 12-22 rule says. It becomes a declared choice, and
  the AnywayDevice and AnywayEngine class IDs change once.
- (c) Register a CID (one fee), and change once before any sale.

**Answer (owner, 2026-12-22): (a).** The authority field stays 00 00 00, the undefined
authority of AES70-1-2024 6.2.2.5.4. The registry records it as the choice `aes70.authority`
(S), not a departure.

**Q2. Strict with residuals** (shortfalls no switch can turn off yet).
- (a) Start, show "strict, N residual" everywhere, and list them in the statements.
  **Recommended.**
- (b) Refuse to start strict until none are left.

**Answer (owner, 2026-12-22): (a).** Strict with departures that have no switch yet starts,
and lists them as "residual" (`Resolved::residual`).

**Q3. Setting conformance over AES70 before F4 secure control.**
- (a) Settable like every other setting today, and written to the history. **Recommended**:
  this is consistent, and F4 adds roles later.
- (b) Read-only over AES70 until F4. Set it only through the file, the CLI or the page on
  localhost.

**Answer (owner, 2026-12-22): (a).** Conformance is settable over AES70 like any setting
(`Source::Runtime`; refused only when `--conformance` pinned it).

**Q4. When the local-plan clockIdentity starts.**
- (a) In every mode, from the next release. Every clock changes identity once, which is noted in
  the release. **Recommended**: the old form departs in every mode.
- (b) Only under strict `ptp` or `aes67`.

**Answer (owner, 2026-12-22): (a).** The new IEEE 802-2024 local-plan clockIdentity applies in
every mode from the next release. `ptp.clock-identity` retires when phase 2 wires it in.

Also confirmed by the owner: AES67 claims rest on IEEE 1588-2019, and the model is "a global
with individual overrides".

---

## 9. Phase 1: what was decided, and what the design had wrong

Decided in building `anyway-conformance`:
- **Registry as Rust data.** The registry is a `const` table in `src/registry.rs`, not a
  `registry.toml` read by a build script: the crate keeps no dependencies and no build step.
  The statement generator (section 5) can write the table out when it comes.
- **No features yet.** The crate needs neither `alloc` nor `std` for phase 1 (status lines and
  refusals are `Display`, with no allocation). `alloc`, `std` and `serde` come with their first
  user.
- **Property tests without proptest.** The crate takes no dependencies, dev ones included, so
  the properties of 6.1 run over a seeded generator (4,000 specs each, the same on every run),
  and exhaustively where the cases are few (every opt-in on every product).
- **Version line.** Its own, as `anyway-dns` has, starting at 0.1.0-alpha.1: Clock, Control
  and Route are to pin it, and its API meets its users in phases 2 to 5. Not published.
- **How a reference passes a level.** A standard with no override of its own is strict if a
  standard that references it is strict; otherwise it takes the global. `anyway` never passes
  down a reference. So `strict,st2059-2=anyway` leaves `ptp` strict (AES67 profiles it), and
  `anyway,aes67=strict` makes `ptp` strict. Phase 1 passes the level to the whole referenced
  standard; "for the rows it uses" (1.2) narrows nothing yet.
- **ST 2110-31** references ST 2110-10, as every ST 2110 part does; 1.2 did not list it.
- **G rows under `anyway`** are not in `active` (which stays "the D rows", 6.1); they are
  listed as `shortfalls`. A G row set `=on` is a shortfall the operator accepts, not residual.
- **O rows on by default in one product** (`aes70.private-listener` in Route): `default_on`
  makes the row behave as a D row there, with its switch. The phone's `aes67.no-ptp` is the
  same field on an X row: under strict AES67 the phone is refused, naming AES67-2023 4.0.
  Under strict such a row is residual: its switch turns it on, and nothing turns it off yet
  (added after the review of Base pull request 4).
- **An O row set `=off` while its flag is given** is refused, as under strict.
- **Older editions.** `ptp-2008`, `aes67-2018` and `aes70-2018` parse; `=strict` on them is
  refused until they have a strict mode. Their E rows are never active or residual.
- **A choice (S row) cannot be switched**: `aes70.authority=on` is a parse error.
- **The hash** is SipHash-2-4 (64 bits, of which 40 are used), over the tag
  `anyway-conformance clockIdentity v1`, the EUI-48, the domain and a 32-bit slot. Its true
  limits (revised after the #157 review):
  - With the built-in key, which is public, anyone who knows a MAC computes its identity in
    every domain and at every slot. An unknown MAC can be searched for over every assigned OUI:
    about 2^39 SipHash calls, with about one false match (hours on one core, by arithmetic; not
    measured).
  - The identity is a stable tracker across networks by nature: the same card and domain give
    the same value everywhere, for the hardware's life. No key changes that.
  - On the same L2 segment the MAC is in every PTP frame's source address anyway; the hash
    matters only where the identity travels alone (SDP `ts-refclk`, NMOS, logs).
  - So where the platform has storage, the key is a random secret made once per install and
    kept (`LocalIdentity::with_key`); the built-in key is only the fallback.
- **A given identity under strict** (`--clock-id`): an ELI on another CID is accepted as the
  operator's claim to hold that CID, like the EUI form; the group bit, the all-ones value
  (1588-2019 7.5.2.2.3) and the AAI, SAI and reserved quadrants are refused.

Wrong or unconfirmed in the design above:
- **The sample conflict in 1.6 is wrong.** AES67-2023 A.2.2 (logAnnounceInterval 0 to 4) and
  ST 2059-2:2021 6.5.2 (-3 to +1) overlap at 0 and 1. Only the defaults differ (1 and 0). The
  same holds for the domain (0 and 127, both 0 to 127) and logMinDelayReqInterval (0, and
  logSyncInterval). So strict AES67 and strict ST 2059-2 on one instance are refused unless the
  operator sets values both allow; no pair of tables in the registry has a hard conflict today.
  The hard-conflict rule is tested on a made-up table.
- **priority1's range** is not in AES67 A.2.2, which gives only the default (1.4 says it does).
  The range 0 to 255 is IEEE 1588-2019 7.6.2.3's.
- **`aes67.delay-mechanism-p2p`**: A.2.3 re-read. Delay request-response is the default and the
  peer delay mechanism is recommended as well (a should), so the flag is an option the clause
  expects: the row is `strict_ok` (allowed under strict, and declared).
- **`sap.hold-cap`** cited RFC 2974 3.2, which does not exist; the implicit timeout is in
  clause 4. **`sap.ttl`** is RFC 2974 clause 3 (a SHOULD).
- **`aes70.lock-managers`**: AES70-1-2024 clause 26, rule 10, says locking the Device Manager
  locks the device; the row cites it beside B.3.1, whose reach stays UNVERIFIED.
- **IDs renamed** so that each prefix is an override key: `ptp2008.transport-specific` is
  `ptp-2008.transport-specific`, and `clock.degraded-class` is `ptp.degraded-class`.
  `stream.card-profile` keeps its product prefix. Some `ptp.*` rows touch only AES67 and
  ST 2059-2 clauses (`ptp.management-off`, `ptp.sys-no-management`, `ptp.management-filtered`),
  so "the prefix is the standard departed from" (1.3) does not hold for every row.
- **Residual follows the switch column**, as 1.5 says: `aes67.sync-fallback`, `st2110-10.tsmode`
  and `ptp.management-filtered` have switches, so they are not residual under strict, although
  section 4 lists code each one still needs before strict sets them by default.
- Clauses the registry marks `unrated` were not read for their strength; rows with a `note`
  say what is still to confirm.

### 9.1 After the #157 review (2026-12-22)

Changed in the crate:
- **Duplicates:** a slot step cannot part twins on one card or a cloned machine, and a
  predictable sequence lets a forged Announce drive it. A product keeps stopping serving until
  the other clock is silent; a new identity takes the platform's random bits
  (`after_duplicate`), at most once a back-off of 1 min doubling to 1 h (`DuplicateBackoff`).
- **Privacy:** the true limits are stated in 2.3 and the module; a per-install secret is the key
  where the platform can store one.
- **Sources:** the setting keeps one spec a source and rebuilds; a source applied again
  replaces its layer, so a run-time `strict` reads back as `strict`. The result is the same in
  any order; the command line drops a run-time layer given before it.
- **PTP:** a default in force is held to its range (a delay request default under a slow
  logSyncInterval); a conflict's "both allow" counts the logSyncInterval in force; every claim
  on an instance counts (the list was cut at eight); ST 2059-2 6.5.3's default is a should; the
  default profiles' domain default cites I.3.2 and I.4.2. Not modelled, and said so:
  logMinPdelayReqInterval, priority2, ST 2110-10 7.2's should.
- **Rows:** Route added to the PTP rows (it runs Stream's PTP service); a new D row
  `ptp.profile-identifier` (the 2008 identifiers reported, against 1588-2019 I.3.1 and I.4.1;
  the fix is phase 2); `st2110-10.tsmode` cites 8.7; `ptp.serve-hold` says what the hold is;
  `ptp.leader-allow-list` cites 17.5 and is no longer `strict_ok`, since the acceptable time transmitter
  table filters by port, not grandmaster; the control network row is
  `aes70-2018.control-network-empty`, an E row, since AES70-2024 deprecates
  OcaControlNetwork (AES70-1-2024 Annex H.4).
- **Smaller:** an all-zeros `--clock-id` is refused; the AAI and SAI refusal is stated as our
  reading of 7.5.2.2.1; the CID variants are named `Cid3aa3f8`, `CidCa30bf`, `Cid4a07d6`,
  `CidFa94f1`; spaces around `=` are taken.

Unchanged, by design, for the owner to know: `--conformance strict` on the command line leaves a
file's `id=on` or `std=anyway` in force (the status line shows it); global `strict` on the phone
is refused (3.6); Route's private page is off under strict, which assumes Route can close it
(not checked here).

## 10. Phase 2: Stream (2026-12-22)

What landed in Anyway Stream, and where it differs from the plan above.

- `--conformance <SPEC>` on every command (Stream's `tools/anyway-cli/src/conformance.rs`):
  resolved once for Stream, the flags given counted as departures, a
  refusal said in the crate's words with exit status 2. `--aes67-defaults`
  is an alias at the old-flags source (3.2) and warns. A status line
  (3.4) is said at start when a setting is given.
- What strict asks of Stream: `Election::STANDARD` in `PtpConfig` (the
  three election rows, each its own switch); `PtpProfile::Aes67Defaults`
  for the three AES67 Annex A rows, which must be all on or all off in this
  version (a mix is refused, not run half-way); `send` says TSMODE and
  TSDELAY, except with `--card`, whose delay is not known, where the row
  stays on and a line says so; `receive --sync-failure` defaults to
  `report`.
- Retired, for Stream first (Route pinned an older Stream until its 0.1.0-beta.4 and Clock runs ptp4l, so there
  the rows stay live until each carries the change out):
  `ptp.clock-identity` (the local plan, 2.3, in every mode;
  **Breaking**), `aes67.leader-ranges` (the interval flags under the AES67
  profiles, within A.2.2: announce 0 to 4, sync -4 to 1, delay request
  -3 to 5 and the Sync interval's to 5 more, timeout 2 to 10), and
  `ptp.profile-identifier` (1588-2019 I.3.1 and I.4.1 identifiers in
  PTP 2.1, J.3.1 and J.4.1's in 2.0).
- The identity's key: the system's machine ID (`/etc/machine-id`, the Mac's
  hardware UUID, Windows' `MachineGuid`), the same for every account and
  service. With none, a secret kept for the account (`clock-identity.key`);
  with neither, the built-in public key. `anyway ptp` says which. (The first
  form, an account's secret always, gave one card several identities.)
- Found in review of the stream, applied in every mode, not departures:
  the own-versus-foreign comparison is 1588-2019 9.3.4 in full (the same
  grandmaster branch, stepsRemoved and port identities); TAI − UTC comes
  from the kernel or a leap-seconds.list in date, or the leader, and is
  announced valid only then; a twin makes a clock with a made identity
  take a new random one, once in a run: what carries that one afterwards
  is forged, dropped and counted, so `DuplicateBackoff` (the #157 rule) is
  not needed there. Not where the clock has an allow-list, since other
  clocks' lists would refuse the new identity. An Announce naming the clock
  itself as grandmaster is never followed.
- Wire checks (6.2): Stream's `crates/anyway-stream/tests/conformance_wire.rs`, on
  loopback in a network namespace, domain 110: a strict clock's
  Announces (interval, priority1, currentUtcOffsetValid) against the same
  clock in Anyway's mode, and the election (takeover, no serve hold)
  against Anyway's.
- Not done in phase 2: Route and Clock adopting the setting (their
  repositories), the status line in `anyway doctor`, the file source
  (`Source::File`) for Stream.

## 11. The statement generator (2026-12-22)

Built in the crate behind the feature `statement`, as section 5 plans, with these differences:

- **Files.** `conformance/product.toml` and `conformance/<standard>.toml` hold the facts, not
  `conformance/rows/`. The statements go to `docs/conformance/<standard>.md`, with a
  `README.md` that lists every standard the product has a registry row against, those with no
  statement included.
- **The claim.** One function words it. "Conforms to" needs more than section 5 says: no
  departure, residual or shortfall in force, against the standard or one it builds on, *and*
  every requirement that binds answered yes on evidence. An empty registry is not evidence, so
  no facts means no claim.
- **Revision.** The statement names the release it was checked for, not a commit: a file cannot
  name the commit that holds it, and the check would then fail on every commit.
- **Guard 1** holds both ways: an answer other than yes names a departure or says why, and every
  live registry row against the standard is named by a statement. A yes is refused where a named
  departure is in force, in either mode. A departure the form has no statement for (one
  from a definition) is listed apart, with the reason (`[[untied]]`).
- **The form.** `statement::forms` holds the numbers, levels and "not applicable" of a
  standard's own form (AES67-2023 Annex G: 163 statements), and "conforms to" needs every one
  answered. Added after the review of Base pull request 9: a facts file with one n/a and one
  invented record got the word for 26 pairs of a product and a standard. A standard with no form
  there never gets it.
- **Evidence is counted.** One test, step or record carries at most 8 requirements by itself, and
  the statement says how many distinct pieces it rests on. Without this, one CI step of any name
  could carry the whole form.
- **Guard 2** looks names up by text: a `#[test]` that is not ignored, an ignored one with the CI
  step that runs it (a plain `cargo test` outside every shell condition, in a step and a job with
  no `if:` but `!cancelled()` and no `continue-on-error`; anything not known is refused), a test in Base, a heading in a record, a file. It does not run
  `cargo test -- --list`, so a test compiled out on every platform still counts.
- **Guards 3 and 4** (every switch exists; `DEPARTURES_HANDLED`) are not built.
- **Guard 5** is `--check`, or `statement::Job::check` from a product's own test.
- **Strict** is left out of a statement until the product reads the setting (`setting` in
  `product.toml`).
- **Flags strict needs.** A standard that needs a flag besides the setting (ST 2110's need
  `--ptp-profile st2059-2` in Stream) has `strict_with` in its facts, and the line that says how
  strict is given has it. The check tries each printed line whole: the setting, the flags that
  depart (from the registry's switches), and every flag against the document `flags` names in
  `product.toml`. The product's own test runs the line through its command.

## 12. Phase 4, Route: what to build (written 2026-12-22, not started)

Read against Route `main` at 15db877 and its pull request 131 (`engine-followups`), which adds
the trusted-leader list this section needs. Names marked **new** do not exist yet. Where this
section and sections 3 to 7 differ, this one is later and says why.

### 12.1 What must be there first

| Where | What |
|---|---|
| Base | A release with `anyway-conformance` in it (0.1.0-beta.8 does not have it) |
| Stream | A release with pull request 160 |
| Stream | **New** `PtpConfig::set_conformance(&Resolved) -> Result<(), MixedAnnexA>`: the mapping from the resolution to `profile` (`Aes67Defaults` when the three AES67 Annex A rows are off; `ptp.foreign-window-floor` by itself) and `election`, with the refusal of a mix. It is in the command today (`tools/anyway-cli/src/conformance.rs`, `choose`), where Route cannot use it. The command then calls it too, so the rule is written once |
| Control | A release with section 13's AnywayDevice members |
| Route | Pull request 131 merged |

Moving to that Stream release is a change by itself, and comes first (12.3): it changes every
engine's clockIdentity whether or not the setting is built.

### 12.2 Registry rows

Route sends, receives and keeps time with Stream's library, so rows that are in the library, not in
the `anyway` command, are Route's too. Nine named Stream alone until 2026-12-22 and now have Route:
`ptp.leader-allow-list` (from 131 on), `ptp.port-states`, `ptp.time-source`, `aes67.rtcp`,
`aes67.domain-mismatch`, `st2110-10.tsmode`, `sap.interval`, `sap.hold-cap` and `sap.ttl`. No
statement for Route may be made with a registry older than that.

`aes67.unicast-keepalive` is **not** Route's. A unicast send belongs to an AES70 session from the
receiver's own address, which must keep it alive at least every 10 s; it ends within a second of the
session, which is closed after three intervals, so about 31 s after the receiver goes. The 60 s of
AES67-2023 6.3 are met.

When Route pins the Stream release with 160, add `(Product::Route, "<Route's release>")` to the
`retired` list of `ptp.clock-identity` and `ptp.profile-identifier`. `aes67.leader-ranges` stays:
Route has no interval settings.

### 12.3 Step 1: the new Stream release, with no setting yet

**The trusted-leader list and the new identities.** A list made before the upgrade holds the old
identities of Anyway clocks. Those clocks are refused, and each engine that may serve then serves
beside its leader.

- `anyway-route-core/src/guards.rs`: **new** `old_form(list: &[String]) -> Vec<String>`, the
  identities whose fourth and fifth bytes are FF-FE. The core does not depend on `anyway-stream`,
  so it cannot use `AllowedGrandmasters::old_form`; a test in `anyway-route` holds the two to the
  same answers.
- One history line when the list is loaded at the start, and one when SetTrustedLeaders changes
  it, if `old_form` gives any:
  `trusted PTP leaders: <ids> have the old form (FF-FE in the middle). An Anyway clock has a new
  identity since Anyway Stream 0.1.0-beta.8 and is refused until the list has it; another maker's
  clock keeps its own`.
- **Not an alert that stands.** Other makers' clocks keep the FF-FE form for good (the Dante AVIO
  on the bench has it), so it would stand on every correct list.
- Alert 22 (leader refused) says more when it is likely this: if a refused grandmaster starts
  with an Administrator CID (3A-A3-F8, CA-30-BF, 4A-07-D6 or FA-94-F1; use
  `AdministratorCid::from_octets`) and the list has an old-form identity, its text ends
  `; if this is an Anyway clock listed under its old identity, list the new one`.
- `docs/aes70.md`, "The PTP guards", and the release note's first entry: turn the lists off,
  upgrade every engine, read each clock's new identity (the page's clock panel, or
  GetClock), set the lists again.
- An engine with a list on never takes a new identity after a clash (Stream's rule: the lists of
  others would refuse it). It stops serving while the other is heard, with
  `NotServing::IdentityClash`. Say so in the same place.

**The key line.** `Runner::start_ptp` starts each clock. For a clock started to serve
(`started.is_some()`), the engine says one history line, once for each clock started:

- `PtpService::identity_key()` is `Some(key)`:
  `PTP domain <d>: this clock is <identity>, made from the network card's address and keyed with
  <key>` (`IdentityKey`'s own `Display`). For `Account`, add `; another account, or a container
  started again, may have another`. For `Public`, add `; the address can be guessed from it`.
- else `identity_is_for_this_run_only()`:
  `PTP domain <d>: this clock is <identity>, made up for this run; other devices see a new clock
  at each start`.

`Runner` has no history of its own: give it a **new** `take_lines() -> Vec<String>` that the
engine's pass drains into `Core::say`, as it does the lines `set_trusted_leaders` returns.

**`PtpEvent::IdentityRenewed`** needs an arm in `ptp_watch.rs`: a history line and an event,
`the PTP clock took a new identity, <to>, as another device was using <from>`. Sends described by
the old identity are described again by Stream; no Route code is needed, and a test should show it.

### 12.4 Step 2: the setting in the core

`anyway-route-core` gains `anyway-conformance` and a module `conformance.rs`.

**Kept where.** In a file of its own beside the patch file, `conformance.toml` (project manager,
2026-12-22), so that going back a release never costs the audio: an older Route does not read the
file, keeps playing, and runs `anyway`.

```toml
# The conformance setting, kept by Anyway Route.
version = 1
setting = "strict,ptp.serve-hold=on"
```

Read and written as `guards.rs` does `ptp-guards.toml` (whole or not at all, at most 16 KiB read),
with these rules:

- **No file** is `anyway`. SetConformance with `anyway` writes the file all the same, so that it is
  known to have been chosen.
- **Unknown keys are read past** and named in the history. A `version` above 1 is read the same way:
  it says who wrote the file, and refuses nothing.
- **An item this version does not know** (a departure or a standard from a later registry) is left
  out, the rest applies, and the history names it. `Spec::parse` refuses the whole text, so Base
  needs a **new** `Spec::parse_known`, which gives the spec and the items left out. It is for the
  file only: the command line and SetConformance still refuse, naming the nearest.
- **A file that does not read** (not TOML, no `setting`, a global that is no level) is `anyway`, with
  a history line and a **new** standing alert, `conformance not read` (warn), until the setting is
  given again. It does not fail closed to strict, as the guards fail closed: strict may refuse to
  play a stream.
- **A start never writes the file**, so an older version that read past something does not lose it.
- **At every start** the history says what applies, with or without a file: `conformance: <status
  line> (from <source>)`, then the items left out. After going back a release and forward again, the
  history shows which starts ran what. An older Route writes no such line; that is how its starts
  are told apart.

**The state.**

```rust
pub struct Conformance {
    setting: Setting,
    resolved: Resolved,          // Product::Route
    flags: DepartureSet,         // from the command line, fixed for the run
    refusal: String,             // the last SetConformance refused; empty after one taken
}
```

- At the start: `Setting::new()`, `apply(File, ...)`, `apply(CommandLine, flag)`. The command
  line pins it.
- `Core::set_conformance(unix_ms, text) -> Result<(), Refused>` replaces the whole setting. It
  makes a new `Setting` with the text as its `Runtime` layer **and no file layer**: an override
  beats a global from any source, so keeping the file's would leave its overrides in force after
  someone sets `strict`. The spec is then written to `conformance.toml`, where the next start
  reads it.
- The order: pinned by `--conformance` (a **new** `Refused::ConformancePinned`; `Pinned` is
  `--pinned`'s, with other words), parse, resolve with `flags` plus
  `ptp.leader-allow-list` when the trusted-leader list is on, then save, then take. A refusal
  changes nothing but `refusal`. A patch that is `--pinned` refuses; `--read-only` keeps it in
  memory and says so.
- `Core::set_trusted_leaders` with a list, while the row is off: refused, in the crate's words,
  and kept in `refusal`. Turning a list off is always taken.
- One history line for each change: the status line (12.7), with who made it (`made_by`).
- A generation counter, as `clock_guards_generation`, tells the engine's pass to act.

**The flags** (`tools/anyway-route-cli/src/main.rs`):

| Flag | Departure |
|---|---|
| `--ptp never`, `--send-own-clock` | `aes67.no-ptp` |
| `--ptp-max-step` | `ptp.step-guard` |
| a trusted-leader list that is on | `ptp.leader-allow-list` |

`--no-serve`, a pinned clock role (priority1 1 or 2) and `--domain` are configuration, not
departures. **New** `--conformance <SPEC>` on `run`. A spec that does not parse, or a refusal at
the start, is said in the crate's words with exit status 2; `run` returns 1 for every error today,
so it needs an error type that carries the status. Resolve before the interface is waited for, so
that the service manager sees it at once. A kept setting that the flags contradict is the same
refusal: strict is never dropped to make the engine start.

### 12.5 Step 3: what the engine does with it

| Row, when off | What changes |
|---|---|
| the three AES67 Annex A rows, `ptp.foreign-window-floor`, the three election rows | `Runner::start_ptp` calls `config.set_conformance(&resolved)` after `ptp_config` |
| `aes67.priority1` | An automatic clock is at **128**, not 250, in every place that says 250: `ENGINE_PRIORITY1` in `take_roles`, in `control/host.rs` (GetClock, SetClockSettings) and in `ClockPin::from_priority1`'s second argument. Make it `Core::automatic_priority1()`. Otherwise `take_roles` puts 250 back on a strict clock |
| `aes67.sync-fallback` | Four places, below |
| `aes67.late-burst` | `send_runner.rs` passes it to Stream on the `SendConfig` |
| `aes67.no-ptp`, `ptp.step-guard`, `ptp.leader-allow-list` | Refused at the start or at the change (12.4) |
| `aes70.lock-managers` | `FaceOptions::from(&resolved)` in `control/mod.rs`. Read when the face is built, so a change at run time holds from the next start, and the history line says so |
| `aes70.private-listener` | Nothing: the page keeps 8080. Residual |
| `st2110-10.tsmode` | `send_runner.rs` asks Stream for TSMODE and TSDELAY on the `SendConfig`. Where the delay to the send is not known (a virtual card), it stays, and is shown as residual, as `anyway send --card` does |
| everything else | Residual or a shortfall: shown, not changed |

**No fallback to the stream's clock.** The refusal in Stream's command (`fallback_refused`) is not
in its library, so Route needs its own:

1. `runner.rs`, `start` and `retry_both`: `options.on_sync_failure = OnSyncFailure::Report`.
2. `runner.rs`, `start`: a session whose `timing()` is `Timing::Stream` with `Why::NoLock` or
   `Why::NoisyLock`, when `held.stream_clock` is false, is dropped, and the join fails with
   `no PTP lock, and the setting does not let the stream be timed from its own packets
   (AES67-2023 4.0, departure aes67.sync-fallback)`. The resolver tries again every `RETRY_MS`.
   `retry_both` keeps the session it has instead.
3. `resolve.rs`, `join_action`: `wait_for_ptp_ms` is `PTP_WAIT_MS` for every stream that names
   PTP, not only after a last join by PTP, so that a first join does not fail while the clock is
   still locking. It is 5 s, and a strict clock took 4.9 s to lock on loopback, so a first join
   may still fail once; the next try plays.
4. `resolve.rs`, `check_timers`: at `HOLDOVER_MS` the subscription is not restarted on the
   stream's clock. It stays in holdover with its flag, and alert 4 stands.

A stream that names no PTP clock still plays by its packets: that is the sender's departure.

**A change while the engine runs.** A clock's profile and election are fixed when it starts. The
pass compares the `PtpConfig` each running clock was started with to the one it would be given,
and calls `Runner::restart_clock(domain, "the conformance setting changed")` for each that
differs. Streams timed by it are joined again, which is heard. An engine that leads the network
hands its lead over or listens before it leads again, so the time others follow can move. The page
asks first (12.6).

### 12.6 Step 4: over AES70, and the page

`EngineHost` implements Control's **new** `Host::conformance` and takes `Change::SetConformance`
(13.2). `Notice::Conformance` goes with every change of the setting, the resolution or the
refusal. Numbers and types are section 13's. SetConformance is Administer; until secure control,
every session may administer (Q3).

The page (`tools/anyway-route-page`, `anyway-conformance` compiled in; no wire code of its own):

- In the engine's settings, "Conformance": Anyway or Strict; then the standards with a row for
  Route, each inherit, strict or anyway; then the departures in force, each with its clause, the
  two behaviours, the reason, and allow or deny.
- It parses and resolves before it sends, and shows a refusal in the crate's words. The engine
  decides all the same: the page does not know the engine's flags.
- Before it sends a change that restarts a clock (any PTP or AES67 row differs):
  "Streams on this engine will restart. If it leads PTP, the lead may change."
- Pinned: everything is shown and nothing can be set, with "set on the command line".
- An engine whose AnywayDevice is class version 1, or answers NotImplemented: "not known", never
  "Anyway".
- SetTrustedLeaders' panel marks old-form identities as 12.3 words it.

The phone shows the same facts on the device page and may set them the same way. It has no
setting of its own (3.6).

### 12.7 Step 5: where it is shown

- **The status line**, `Resolved::status_line()`: a history line at every start (12.4) and at every
  change.
- **The page and the phone**: a line for each engine, built in `anyway-route-core/src/view/` (a
  **new** `conformance.rs`, not `status.rs`, which is about a channel's counts), so both show the
  same words. Each ID opens its row.
- **Metrics** (`metrics.rs`), with Route's prefix, which every family there has, in place of 3.4's
  names: `anyway_route_conformance_strict{standard="aes67"}` 0 or 1 for each standard with a row
  for Route, and `anyway_route_conformance_departure{id="...",state="active|residual"}` 1 for each
  one. The labels are the registry's words, so the series stay bounded.
- **NMOS** (`nmos.rs`, `describe`): the three tags of 3.5 on the Node and the Device. `describe`
  is compared to find what changed, so a new setting raises the resources' versions by itself. A
  test holds that.

### 12.8 Tests

Each written to fail first.

- Core: the file, flag and run-time layers; `strict` set at run time over a file with an override
  leaves no override; refusals change nothing; pinned, `--pinned`, `--read-only`; the patch
  file is not touched by any of it.
- The file: unknown keys, a higher `version` and an unknown item each keep the rest of the setting
  and are said; a damaged file gives `anyway` with the alert; no start writes the file; every start
  says what applies.
- Core: a list set under strict is refused; strict set with a list on is refused; both taken with
  `ptp.leader-allow-list=on`.
- Runner, with `recording_ptp`: strict gives every clock started `Aes67Defaults` and
  `Election::STANDARD`; `take_roles` gives an automatic clock 128 under strict and 250 otherwise.
- Runner, with `loopback_ptp`: under strict a stream naming PTP does not play before the lock and
  plays after it, and a lock lost for longer than `HOLDOVER_MS` leaves it in holdover.
- The four fallback places each by themselves: undo one, and one test fails.
- On loopback in a namespace, domain 110: what a strict engine announces, as Stream's
  `conformance_wire.rs` reads it.
- The list warning: an old-form identity listed is said once; an AVIO's raises no alert; alert
  22's extra words only with a refused Administrator CID.
- NMOS tags and metrics follow a change.

### 12.9 In what pieces

1. 12.3, with the new Stream release. It ships alone (project manager, 2026-12-22).
2. `Spec::parse_known` in Base, and 12.1's `set_conformance` in Stream, after 160 has merged.
3. 12.4 and 12.5 together: a setting that is shown but not carried out would be false.
4. 12.6 and 12.7.
5. `conformance/` facts and statements (section 11), once the engine reads the setting.

Pull request 129 changes `view.rs` and `anyway-route-page/src/route.rs`; 132 changes the page's
delivery and `main.rs`; 133 changes `main.rs`. Take piece 4 after 129 and 132.

## 13. Phase 3, Control: what to build (written 2026-12-22, not started)

Read against Control `main` at d7a0101 and pull requests 82 to 86. Nothing here is started, and
piece 1 should wait for 82 and 86, which change the same files.

### 13.1 What the open pull requests already do

| Row | Now |
|---|---|
| `aes70.exception-events` | Built in 82. Retire for Control at its next release |
| `aes70.no-listener` | Built in 82 (`ServerBuilder::start` refuses; `streams_only()` for an embedder with its own connections). Retire for Control |
| Who may set the setting | 86 adds roles. SetConformance is Administer, so 86 decides who that is; nothing here changes with it |

86 takes class index 6 and object 64000 for `Anyway Security`, and adds no member to AnywayDevice,
so the numbers of 13.2 are free. Whoever merges second checks `NUMBERS.md` again.

### 13.2 Piece 1: AnywayDevice, class version 2

3.5 gives four properties. Four are raised one by one, so a controller could show the new spec
beside the old list. **One property with all of it** is used instead
(confirmed by the project manager, 2026-12-22), as `Clock` and
`TrustedLeaders` are.

| ID | Member | Need |
|---|---|---|
| m 3.16 | GetConformance -> AnywayConformance | Read |
| m 3.17 | SetConformance(Spec OcaString) | Administer |
| p 3.7 | Conformance, AnywayConformance, raised when it changes | |

`AnywayConformance`, in this order:

| Field | Type | What |
|---|---|---|
| Spec | OcaString | the setting, as `Spec` prints it |
| Pinned | OcaBoolean | given on the command line: SetConformance answers Locked |
| Active | OcaList of OcaString | the departures in force, by ID, in registry order |
| Residual | OcaList of OcaString | those the setting turns off and nothing can yet |
| Shortfalls | OcaList of OcaString | those not deliberate, where the setting does not ask for them to be off |
| Refusal | OcaString | why the last SetConformance was refused; empty after one is taken |

In `anyway-control-face`:

- `numbers.rs`: `DEVICE_CLASS_VERSION: u16 = 2` for AnywayDevice. `CLASS_VERSION` stays 1; its
  comment says that it is also AnywayEngine's first version. Version 1's members do not change.
  `NUMBERS.md`, `numbers.json` and the `PROVISIONAL` entries that say "AnywayDevice stays at
  version 1" change with it.
- `wire.rs`: `ConformanceEntry` and `AnywayConformance`.
- `model.rs`: `ConformanceFacts` (the same six fields) and `Notice::Conformance`. `Refused` gains
  `Conformance`, answered **ParameterError**; the text is in `Refusal`.
- `host.rs`: `fn conformance(&self) -> Option<ConformanceFacts> { None }`. With `None`, both
  methods answer NotImplemented and the property is never raised: a device that has no setting must
  not read as `anyway`.
- `change.rs`: `Change::SetConformance(String)`, Administer.
- `device.rs`: both methods, `method_need`, `Shown::conformance`, `tell`. A refused SetConformance
  still raises the property, since `Refusal` changed: `change()` returns early on an error today,
  so this method reads the facts after an error too.
- `testing.rs`: `VirtualHost` keeps a setting, so that Route's page and the client can be tested.

The face checks what is the wire's and no more: Pinned gives **Locked**; more than **4096 bytes**
gives **ParameterOutOfRange** (a spec that names every row is under 2 KiB; `MAX_TEXT_LEN`, 255, is
too short); a control character gives **ParameterError**. The host parses and resolves, since only
it knows its flags. The face does not echo the text it refused into the history.

### 13.3 Piece 2: the libraries take a resolution

A feature `conformance` on `anyway-control-device`, `anyway-control-face` and
`anyway-control-net`, with `anyway-conformance` as an optional dependency, so that a small device
that has no setting gains nothing.

| Row | Where | On | Off |
|---|---|---|---|
| `aes70.lock-managers` | `FaceOptions::from(&Resolved)` | `lock_everything = false` | `true` |
| `aes70.lock-silence-off` | `Limits::with_conformance(self, &Resolved)` | unchanged | `None` becomes `Some(300_000)` |
| `aes70.roles-not-unique` | the same | unchanged | `unique_roles = true` |
| `aes70.lightweight-off` | `ServerBuilder::conformance(&Resolved)` | unchanged | `lightweight(false)` is refused by `start` |
| `aes70.private-listener` | the same | unchanged | a `WebOptions::private()` listener is refused by `start`, unless the row is residual for the product |

- `with_conformance` changes a `Limits` the caller has set, not a new one: `Limits::from(&Resolved)`
  in 3.1 would lose the caller's session limits.
- The last three are options (O): they are on because someone set them. The caller therefore says
  so in the flags it resolves with, or strict cannot refuse them. `ServerBuilder` checks what it was
  given against the resolution as well, so that a caller who forgot is told, not trusted.
- A refusal by `start` is an error with the crate's words, as 82's is for no listener.
- A server with no resolution given behaves as it does today.

### 13.4 Piece 3: the client reads versions (`aes70.client-version`, C7)

- When a session opens, read `OcaDeviceManager.GetOcaVersion` once, and keep each object's
  `ClassIdentification` (class ID and version) from the block's members, which the mirror already
  reads.
- A method that a class gained in a later version than the object has is not called: the call
  answers a **new** `Error::NotInVersion { class, has, needs }` without going to the wire. The
  generated tables need the version each member came with; whether the model's files give it has to
  be read first (UNVERIFIED).
- A device that answers GetOcaVersion with an error, or with a number not known, is used as today,
  and `Session::oca_version()` says so.
- For Anyway classes: AnywayDevice below version 2 has no conformance, and the client returns
  "not known". Retire the row for Control then, and for the phone when it takes that release.

### 13.5 Tests

Each written to fail first.

- The version 1 members' bytes are the same as before (`numbers.rs`, `face.rs`).
- `None` from the host: NotImplemented, and nothing raised.
- A change taken: the answer, then one PropertyChanged with every field of the new state. A change
  refused: ParameterError, and one PropertyChanged in which only `Refusal` differs. Pinned: Locked.
- 4,096 bytes are passed to the host; 4,097 are not. A control character is not.
- A read-only session and an operator are refused (`method_need`).
- `with_conformance` keeps every limit it does not own; strict refuses `lightweight(false)` and a
  private listener in `start`; without a resolution nothing changes.
- The mirror and the JSON form carry the property (`all_classes.rs`, `mirror_members.rs`).
- C7: a scripted device of a lower class version is never sent the later method.

### 13.6 In what pieces

1. After 82 and 86: 13.2, with `NUMBERS.md`. Route's piece 4 waits for the release with it.
2. 13.3.
3. 13.4. It does not depend on the others.
4. `conformance/` facts for AES70 (section 11), made from the audit's rows. The hand-written
   statement draft is out of date and is not the source.

All of it is additive but for `ServerBuilder::start`'s new refusals, which happen only with a
resolution given.
