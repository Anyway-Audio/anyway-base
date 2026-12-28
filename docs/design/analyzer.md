<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Chase Fiore
-->

# The stream analyzer: design

Status: phase 1 is built: the library `anyway-analyzer`, here, and the
command `anyway analyze <capture>`, in Anyway Stream's repository, where
the library was written (its pull request 158) before it moved here.
The desktop application's screens (Anyway Route) are phase 3. The
command's guide is
[docs/analyzer.md](https://github.com/Anyway-Audio/anyway-stream/blob/main/docs/analyzer.md) in Anyway Stream.

## What it is for

Someone with a capture of an audio network, or a machine on it, wants to
know: is this stream what its description says, is its sender's timing
within what AES67 asks, are its timestamps taken from PTP, is anything
lost, and is PTP itself in order. The analyzer answers with figures, and
with verdicts that each name the clause they are held against, so that a
"FAIL" can be argued with the standard open.

EBU LIST is the reference tool of this kind and was looked at for which
questions are worth asking. None of its code was read or copied; the
methods here are taken from the standards named beside each measure.

Standards cited (clause numbers only; the texts are copyrighted): AES67-2023,
SMPTE ST 2110-10:2022, ST 2110-21:2022, ST 2110-30:2025, ST 2110-31:2022,
ST 2022-7:2019, ST 2059-2:2021, RP 2110-25:2023, ER 1009:2023, IEEE
1588-2019, EBU Tech 3337, and RFC 3550, 3551, 4570, 7273 and 8866
(the SDP that AES67-2023 cites).

## One base

All of it is one crate, `crates/anyway-analyzer`, with no I/O: no
sockets, no files, no clock but the times given with the packets.
Without its `pcap` feature it is `no_std` with `alloc` (checked for
`thumbv7em-none-eabihf` and `wasm32-unknown-unknown`): the same report
on a small device, in a page and on a desktop. It is here, in Anyway
Base, because Anyway Stream's command and Anyway Route both use it.

- It reuses this repository's parsers and adds none of its own for a
  protocol: `anyway_stream_proto::rtp` (RTP), `sdp` and `fmtp` (session
  descriptions), `sap` (announcements), `ptp` (PTP messages, clock
  quality texts) and `ts_df` (the TS-DF sum of EBU Tech 3337). New here
  are only the frame decoder (Ethernet, VLAN tags, Linux cooked captures,
  raw IP; IPv4 and IPv6, extension headers stepped over; UDP) and the
  measurements.
- Input is one packet at a time, in the order seen:
  `Analyzer::frame(link, time_ns, bytes)` for a captured frame, or
  `Analyzer::datagram(&Datagram)` for a UDP datagram a program received
  itself (`Datagram::new`, then DSCP, TTL and VLAN where known: a socket
  gives them only when asked; the struct is `non_exhaustive`). `Analyzer::describe(sdp)` adds a session description; SAP
  announcements among the packets are read too.
- `Analyzer::report()` may be called at any point and gives a `Report`:
  plain structs, enums as lower-case strings, all `serde::Serialize` and
  `Deserialize`, and `Display` for the text report. `Report::schema` is
  1. A field added after the first release has `serde(default)`, so a
  newer reader takes an older report.
- Capture files are behind the `pcap` feature (on by default):
  `read_capture(&mut analyzer, reader)` reads pcap and pcapng from any
  `std::io::Read` a block at a time, and `analyze_capture(bytes, ..)`
  from bytes in memory. The reader is the crate `pcap-file` 3 (pure
  Rust, MIT; `cargo deny check` passes with it; it brings `byteorder`,
  `derive-into-owned`, `once_cell` and `thiserror`). Its limits are
  worked around or said: a pcap snap length of 0 is read as "no limit";
  a pcapng time resolution finer than 10^-9 or 2^-29 s is refused with
  a message that says so; a file that breaks off after at least one
  frame is reported as far as it goes, with `capture.cut_short`.

How each caller uses it:

| Caller | Feeds | Gets |
|---|---|---|
| `anyway analyze` (Anyway Stream) | a capture file through `read_capture` | the text or JSON report |
| Anyway Route's core (later) | `Analyzer::datagram` from the sockets it already has, or a capture file | `Report`, on its own cadence |
| The page (later, WASM) | a capture file the user drops, as bytes (`analyze_capture`), or reports from the core as JSON | `Report`, deserialised by the same types |

No measurement lives in the command: Anyway Stream's
`tools/anyway-cli/src/analyze.rs` opens the files, calls the library and
prints.

## Time

Every packet comes with the time it was seen, in nanoseconds on "the
capture's clock" (for a capture file: its timestamps, since 1970). Three
things are measured against time, and they need different things of
that clock:

| Measure | Needs of the capture's clock |
|---|---|
| Intervals, TS-DF, RFC 3550 jitter, the measured sampling rate | only that it runs steadily over a second or so |
| Skew between ST 2022-7 legs | that both legs were stamped by the same clock |
| RTP timestamps against PTP | its offset from PTP time |

The offset from PTP time is taken, in this order:

1. From PTP in the capture. The capture point stands where a follower
   would. A Sync seen at capture time `t2` that carries origin time `t1`
   (its own, or its Follow_Up's, corrections taken off) gives `t2 − t1`:
   the capture clock's offset plus the delay from the leader. A Delay_Req
   seen at `t3` whose Delay_Resp carries `t4` gives `t4 − t3`: the delay
   to the leader less the offset. These are the two differences of IEEE
   1588-2019 clause 11.3 with the capture point in the follower's place.
   Each answered Delay_Req is paired with the leader's last Sync before
   it, so the two differences are taken within one Sync interval of
   each other and a capture clock that drifts does not bend the figure
   (50 ppm over 60 s is 3 ms between a first and a last packet; a test
   holds the path delay within 60 µs there). Half their difference is
   the offset, half their sum the path delay, the two directions taken
   as equal. Of the newest 16 exchanges the one with the least path
   delay gives the offset (the least delayed packets). With no
   Delay_Req and Delay_Resp pair the offset is the smallest `t2 − t1`
   alone, which holds the one-way delay; the report says which
   (`offset_method`).
   The domain used is the one a stream's `ts-refclk` names, and no
   other: when the capture has no Sync of that domain the timestamps
   are not measured against another domain's time. With no description
   it is `Options::ptp_domain`, else the domain with the most Syncs,
   and the report says the domain was taken, not named
   (`time_reference.domain_assumed`).
2. From what the caller says of the capture's clock
   (`Options::capture_clock`): UTC (PTP time is ahead by
   `utc_offset_s`, 37) or PTP time itself.
3. Otherwise it is not measured, and the verdict says so.

The offset is not one figure for the capture. A capture clock drifts
against the leader (20 ppm over 300 s is 6 ms) and may step. So each
packet of a stream is held against the leader's time as it comes: the
least `t2 − t1` of the leader's newest 8 Syncs since its last step,
less the path delay when Delay_Resps gave one
(`measures.reference_latency`, and the `rtp_timestamp` verdict is made
from it). Packets that came before the leader's first Sync are not in
it. The report's `capture_minus_ptp_ns` is the offset at the end of
the capture. A test holds arrival less timestamp within 100 µs over
200 s at 50 ppm (10 ms of drift).

A step of the capture clock (or of the leader's time, which reads the
same) is seen in the leader's Syncs: the offset moves by more than 1 ms
from one Sync to the next. What is measured across it would be wrong,
so nothing is:

- The leader's own Announce and Sync intervals that hold the step are
  left out, and its Sync rate is counted afresh. Each interval is kept
  back until the next message of its kind, when the Syncs have said.
- A stream cannot tell a step from lateness when it happens: a packet
  whose arrival and timestamp part from the one before by more than
  1 ms may be a late packet or a stepped clock, and the Sync that says
  which comes up to a Sync interval later. From such a packet the
  stream is measured both ways (as it stands, and as a new run begun
  there) until the leader's Syncs have been held against each other
  past it, or 4 s have gone. If they show a step between the same
  datagrams, of the same size (within 1 ms or a quarter), the second
  way stands and the step is counted (`measures.clock_steps`), not held
  against the stream; else the first. Datagrams are numbered as they
  come for this, since a stepped clock's times do not order them.
- With no leader's Syncs in the capture nothing says a clock stepped: a
  step back of more than 500 µs or a parting of more than 1 s still
  ends a run (and is counted as the stream's), and a smaller step
  forward is measured as lateness.

Limit of 1: a capture point that is not on the path between the
requester and the leader gives a path delay that is not a follower's.

## What is measured of an audio stream

A stream is the packets of one RTP synchronisation source from one IP
source to one destination address and port. A flow is reported as a
stream when it shows 8 packets nearly all (3 in 4) further on in one
numbering than the packet before, or, to an address a description
names, a second packet that is (a description names an address, not who
may send to it: one packet of a source is not a stream). "Further on"
is by the sequence number, the RTP timestamp and the time gone, not
"the next in sequence": a stream that loses every other packet from its
first is a stream, and its loss is reported; packets whose numbers
follow no order are not one. Payload types 72 to 76 (RTCP) are left
out. Up to 4096 flows are followed; when all are
taken, the oldest that has not shown a stream gives its place to a new
one (`flows_evicted`); when all are streams, the one with the fewest
packets among those silent for 10 s does (`streams_evicted`), and with
none silent the new flow is not followed (`flows_not_followed`). The
Every stream is judged. The report lists 256 one by one, those with
the worst verdicts first and among equals those with the most packets,
and counts the rest (`streams_not_reported`): a stream that lost
packets is not the one left out.

### What was there and was not judged

"Not seen" and "not judged" never read as a pass. The report is judged
as a whole in one place (`Judgement`, `Report::outcome`): it begins as
"not judged" and is `good` only when a verdict passed or informed,
nothing warned or failed, and every check the whole cannot be good
without was made. So that this holds, whatever was in the capture and
is not judged stream by stream is a verdict of the capture
(`capture_verdicts`), each by this tool's own judgement:

| Check | Not made | WARN | FAIL |
|---|---|---|---|
| `streams_left_out` | | flows not followed, streams dropped from the table or not listed, or the capture breaks off | |
| `described_traffic` | | packets to a described address that belong to no stream that was followed (other sources, numbers in no order) | such packets at a described address where no stream could be followed at all |
| `described_sources` | | more than one synchronisation source sent a stream to one described address | |
| `described_absent` | announced in the capture (SAP) and not in it: said, and held against nothing. Given, not seen, and frames were cut short: required, so the whole is not judged | | a description was given for a stream that is not in the capture |
| `described_pair` | fewer than 64 packets of one of the two: required, so the whole is not judged | | a description says two addresses carry one stream sent twice (`a=group:DUP`), streams are at both, and they do not carry the same packets |
| `frames_truncated` | any frame cut short: required, so the whole is not judged | | |
| `frames_not_read` | any IP fragment, or frame of an unknown link type: required, so the whole is not judged (a stream sent in fragments is not seen at all) | | |

A verdict has `required`: the whole cannot be good without that check.
A required check that could not be made (level "not measured") makes
the outcome "not judged" and is listed in `Report::not_judged`; any
other check that could not be made leaves the outcome alone and is
listed in `Report::checks_not_made`, which the text prints beside the
word: "Outcome: good, of the checks that were made; 2 check(s) were not
made, listed below". Good so never says more than was judged: with no
PTP in the capture a stream can be good, and the report says in the
same line that its timestamps were held against no clock. Required
are a stream's `sender_timing` (a stream seen for less than one whole
second of the delay factor, or whose rate is not known, is not
judged: two packets of a described stream are not evidence),
`frames_truncated`, `described_absent` beside frames cut short, and
`live_pair`.

What a judgement is told, and was not before the fourth review:

- A described stream that is absent fails (`described_absent`) when
  the description was given by the caller. One that was only announced
  in the capture does not: SAP tells of every stream on the network,
  and a capture holds those that reach its port. A receiver's own legs
  are judged by their silence instead ("Live").
- A stream that ends more than 1 s before the capture's last frame
  (`ENDED_EARLY_NS`) has the verdict `ended_early`, and one that
  begins more than 1 s after the capture's first frame `began_late`:
  FAIL when it is described or a leg of a pair, WARN when nothing says
  it should have been there. Where another source was sending to the
  same address at that moment the address was not without a stream,
  and it warns (with `described_sources`). "Taken over" is narrow: a
  source that begins after another's last packet and within 1 s of it
  took over, which warns on the one that stopped (`source_changed`)
  and is neither an early end nor a late start. A source that ran
  beside the one that died did not take over, and neither did one
  that came after a longer silence. A stream carried into a live
  window from the window before began before it.
- Which source is the described stream. A source filter (RFC 4570) is
  read as a receiver reads it, by `Sdp::include_sources` and
  `Sdp::exclude_sources` for the stream's address: a media-level
  filter over a session-level one, every line and every source of a
  line, only lines for this address (or `*`), `IN IP4` or `*`. It is
  never read from `StreamInfo::source`, which is the last address of
  the first line and does not tell `incl` from `excl`. An include
  filter names the described stream's sources: any of them is the
  described stream, one may take over from another, and with none of
  them there the stream is absent and fails (`described_absent`, which
  names the filter's addresses and who is sending), as do the late
  start and the early end of one of them, whatever else sends to the
  address. An exclude filter shuts sources out: a stream of theirs is
  never the described one (a receiver that follows the filter does not
  get it), so one of them sending alone is an absence, and beside a
  right one a warning. A stream the filter does not let be the
  described one is compared with the description all the same and
  warns (`sdp_source`). A filter that cannot be followed (both modes
  for one address, a host name, `IN IP6`, a line that does not read)
  names nobody. With no filter the `o=` line's address names the
  source only when a source heard at the stream's address is that
  one, and the verdict then says "by the o= line"; an `o=` address
  nothing was heard from (a management address, often) names nothing
  and is never a reason to fail. With no source named, two sources at
  a described address cannot be told apart, and an early end or late
  start of one while the other sends warns. A receiver's own legs are
  not asked this: its socket chose its sources.
- A leg of a found pair is expected from the start to the end
  whatever else sends to its address. With no description this is
  the only rule that fails a late or dying leg: two streams found to
  carry the same packets are a pair, and a pair is expected whole;
  where the second leg never comes, or comes with too few packets to
  be found a pair, nothing says there should be two, and an
  undescribed stream alone can read good.
- Every packet is held against the description, not the most common
  value: any packet with another payload type (`sdp_payload_type`),
  payload length (`sdp_channels`) or timestamp step
  (`sdp_packet_time`, `packet_time`) fails, and the text gives how many
  and how far into the capture the first came (`Counted::first_ns`).
  With no description a stream of two payload types or lengths fails
  as `format_constant`.
- A frame the capture cut short within its UDP payload is read as far
  as it was kept (`Datagram::cut`): an RTP packet's header is whole
  with a snap length of 54 bytes or more, so its stream's numbering
  and timing are measured, with the payload's true length from the UDP
  header, and nothing reads as lost. Its payload is not seen: two legs
  are compared by what was kept. A frame cut within its headers, a PTP
  message or an announcement cut short is not read. With any frame cut
  short the outcome is "not judged" (`frames_truncated`), never good;
  a failure that shows all the same stands.

A capture with no stream and no PTP has the outcome "not judged", not
"good". A test puts a fault of a random kind, size and place into a
described stream 700 times (loss from the start or later, a burst
lost, arrivals that step forward or back, another source, numbers in
no order, an early end, a second described leg absent or dying, a
change of shape midway, frames cut short, a change of leader, a
leader's identity from another address, a step of the leader's time)
and holds that none reads good; the same stream, alone and as two
legs, reads good with no fault.

A stream is measured in runs. A run ends where the sender restarts
(sequence and timestamp both jump), where the capture's clock steps
(see "Time"), where it goes back by more than 500 µs, or where the
time between two packets differs by more than 1 s from what their
timestamps say. Intervals,
TS-DF, jitter and the measured rate are taken within runs and never
across a break; the breaks are counted (`discontinuities`) and the
`continuity` verdict says them. The rate is the timestamps' advance
over the runs' own time (`measured_span_ns`). With no PTP leader's Syncs
in the capture a step of its clock and a real stall of the stream look
the same, and the verdict's text says that either may be what broke.

| Measure | How | Defined by |
|---|---|---|
| Packets, payload types, payload lengths, markers | counted | RFC 3550 5.1 |
| Frames in a packet | the most seen RTP timestamp step between packets in order | AES67-2023 7.2 |
| Sampling rate | the description's; with none, the timestamps' advance against the capture's clock taken as the nearest usual rate within 2 % (after 16 packets and 200 ms); else unknown | AES67-2023 7.1 |
| Packet time | frames in a packet over the rate | AES67-2023 7.2, ST 2110-30 clause 7 |
| Loss, reordering, duplicates, restarts | sequence numbers in a 4096-packet window, with the RTP timestamp and the time gone asked first for every packet that is not plainly the next, because a sequence number places a packet only within one cycle of 65 536 (8.2 s at 125 µs): a packet whose timestamp is a whole number of packets on, that number being its sequence number's distance plus any number of whole cycles, with the time gone fitting it (within 50 ms and 50 %), is that many packets on, so an outage of 62 000, 65 536 or 90 000 packets is that loss; a packet behind the newest with the timestamp of that many back is late or a duplicate; where the timestamps do not say, a jump of under 3000 is loss and a farther one a restart | RFC 3550 A.3 (loss), A.1 (validity) |
| Packet interval (min, mean, max, deviation) and its histogram | arrival to next arrival; 30 fixed buckets, fine around 125 µs and 1 ms, with edges at 17 ms and 20 ms | RP 2110-25 4.11.2 |
| TS-DF, each whole second and the largest | `anyway_stream_proto::ts_df` | EBU Tech 3337 3.1, RP 2110-25 4.11.1 |
| Interarrival jitter | the running estimate, in nanoseconds | RFC 3550 6.4.1 |
| Arrival less RTP timestamp ("audio latency" at the capture point) | arrival moved to the time reference, less the time the timestamp names with the description's media clock offset; exact in integers, continuous across the timestamp's wrap. Its largest value is the least link offset a receiver at the capture point could keep: link offset itself is a receiver's property and is not on the wire | RP 2110-25 4.11.3, ST 2110-10 7.3, 7.5 and 7.8, AES67-2023 7.4 |
| DSCP, TTL, VLAN, largest datagram | as seen at the capture point | AES67-2023 6.2 and 6.3, ST 2110-10 6.3 |
| ST 2022-7 pair: packets on both legs, on one, on neither; skew | two streams are a pair when they have the same SSRC and carry the same packets: among the packets both hold, the same sequence number has the same timestamp and the same payload (a 32-bit hash of it is kept). A device that gives all its streams one SSRC is so not paired with itself. Looked for when a stream is confirmed and each 64 packets after. A packet's twin is the same sequence number, timestamp and payload among the other leg's newest 4096 | ST 2022-7 clauses 6 and 7 |

### Stream verdicts

Levels: `pass` (a requirement met), `info` (a fact no clause bounds),
`warn` (a "should" not met, or unusual), `fail` (a "shall" not met),
`not_measured` (with what was missing).

Where no standard gives a number the bound is this tool's own, and the
report says so on the verdict's line ("this tool's own";
`own_bound` in JSON). Those are (`OWN_BOUNDS`): `sequence` (any loss
fails), `continuity`, `rtp_timestamp` (−1 ms to 1 s),
`sdp_sample_rate` (2 %), `ttl`, `ptp_excess_traffic` (1.5 times),
`ptp_delay_responses`, `ptp_leader_changes` (3 in 10 minutes),
`ptp_leader_contested`, `ptp_time_steps` (1 ms) and
`st2022_7_recovery`. Five more checks have levels a clause gives and
levels the tool gives (`OWN_BOUNDS_IN_PART`), and `own_bound` is set
on a verdict of these only when its level is the tool's: `packet_time`
(WARN for any uneven timestamp step), `sender_timing` (INFO, not PASS,
on under one whole period), `ptp_announce_interval` and
`ptp_sync_interval` (WARN for an interval over twice the stated; the
share within 30 % not judged on fewer than 10), and `ptp_leader` (WARN
for Sync without Announce). A test holds every verdict whose text says
"this tool" to be marked.

| Check | Pass | Warn | Fail | Clause |
|---|---|---|---|---|
| `sequence` | nothing lost, late or twice | reordered or duplicate | any packet lost | RFC 3550 A.3 and A.1 (the counting; no standard allows a loss rate, so one lost packet fails: the tool's own bound) |
| `continuity` | one run of the stream's own (a step of the capture's clock that the leader's Syncs show is said, and is not a break of the stream's) | the sender restarted, or the clock and the timestamps parted with no Sync to say the clock stepped | | RFC 3550 5.1 (own bound) |
| `packet_time` | (info) names the packet time and whether AES67 requires it (48 samples at 48 kHz and at 44.1 kHz, 96 at 96 kHz: 7.2.1) or recommends it (Table 2) | | any packet in order advances the timestamp by another amount: samples missing or sent twice (own bound) | AES67-2023 7.2 (7.2.1, 7.2.2) |
| `sender_timing` | largest TS-DF within 1 packet time ("strict") over at least one whole 1 s period (not measured with less, and the check is required: the stream is then not judged) | within the smaller of 17 packet times and 17 ms ("loose") | beyond it | AES67-2023 7.5; method EBU Tech 3337 3.1, RP 2110-25 4.11.1; ST 2110-31 5.6 for AM824 |
| `rtp_timestamp` | mean arrival less timestamp from −1 ms to 1 s (info when nothing describes the stream) | outside that | | ST 2110-10 7.3, 7.5, 7.8; RP 2110-25 4.11.3. The two bounds are this tool's own |
| `dscp` | 34 (AF41) on every packet | anything else | | AES67-2023 6.2, Table 1 |
| `ttl` | (info) the value | more than one value | | RFC 8866 5.7 (own bound) |
| `datagram_size` | within both limits | | RTP payload over 1440 bytes (AES67's "shall"), UDP size over 1460 octets, or over the description's `MAXUDP` | AES67-2023 6.3; ST 2110-10 6.3, 8.6 |
| `format_constant` | (only with no description, and only when it fails) | | packets of more than one payload type or payload length in one stream, with how many and when the first came (own bound) | AES67-2023 8.1 and 7.1, RFC 3550 5.1 |
| `ended_early` | (only when it applies) | the stream's last packet came over 1 s before the capture's last frame, and nothing says it should have gone on, or another source went on at its address | the same of a described stream or a leg of a pair with no other source there (own bound) | |
| `began_late` | (only when it applies) | the stream's first packet came over 1 s after the capture's first frame, likewise | likewise (own bound) | |
| `source_changed` | (only when it applies) | another source began at the stream's address within 1 s of its last packet (own choice) | | RFC 3550 5.1 |
| `sdp_payload_type` | every packet carries it | | any packet carries another | AES67-2023 8.4, RFC 8866 6.6 |
| `sdp_packet_time` | every packet in order advances the timestamp by the frames `ptime` gives | | any advances by another amount | AES67-2023 8.1 |
| `sdp_sample_rate` | measured rate within 2 %, over the runs (not measured under 200 ms of them) | | beyond | AES67-2023 7.1, ST 2110-10 7.4 (own bound) |
| `sdp_channels` | every packet's payload length is frames × channels × sample size | | any packet's differs, or is not a whole number of samples | AES67-2023 7.1, RFC 3551 4.1 |
| `sdp_ts_refclk` | names the grandmaster the capture's domain announces; or says traceable and the leader is (PTP timescale, time traceable, accuracy within 250 ns) | names another grandmaster; traceable not borne out | no `ts-refclk` | AES67-2023 8.2, ST 2110-10 8.2, RFC 7273 4 |
| `sdp_mediaclk` | `direct=0` | (info) another offset, or not direct | no `mediaclk` | AES67-2023 8.3, ST 2110-10 8.3 and 7.3 |
| `sdp_source` | packets come from the source filter's address | from another | | ST 2110-10 8.4, RFC 4570 3 |
| `sdp_ttl` | wire TTL at or under the described | over it | | RFC 8866 5.7 |
| `st2110_level` | (info) the sender level its rate, packet time and channels are within | | | ST 2110-30 clause 7 (Table 2); ST 2110-31 clause 7 |
| `st2022_7_skew` | (info) the narrowest receiver class that takes the path differential seen | | beyond class C (450 ms) | ST 2022-7 clause 7, Table 1 (low bit rate) |
| `st2022_7_recovery` | no sequence number missing on both legs | | any missing on both | ST 2022-7 clauses 6, 7 |

### Sender timing, and why not ST 2110-21

ST 2110-21 gives senders a timing model with classes (narrow, wide) and
is the model for a "sender timing verdict". Its scope (clause 1) is video
senders; it defines no model and no class for audio. What the standards
do define for audio:

- AES67-2023 clause 7.5: a sender should transmit within 1 packet time
  of the nominal time and shall within 17 packet times or 17 ms,
  whichever is smaller (and receivers buffer 3, or 20, packet times).
  ST 2110-30 takes AES67's requirements; ST 2110-31 clause 5.6 points at
  the same clause.
- RP 2110-25 clause 4.11.1: the measurement of that variation is TS-DF
  as EBU Tech 3337 defines it, in periods of 1 second.

So the verdict has two classes in ST 2110-21's manner, "strict" and
"loose", from AES67's two bounds, measured as the largest TS-DF. TS-DF
starts again at each break (see the runs above), so a capture clock
that steps, which `ptp_time_steps` also shows, does not fail a good
sender. It is measured where the capture was taken: the network's jitter up to that
point is in it, so a fail far from the sender is the sender's and the
network's together.

## What is measured of PTP

Each domain seen on UDP ports 319 and 320 (IPv4 and IPv6) is reported: message
counts by type; every port that announced itself or sent Sync, with the
addresses it sent from, its last Announce (grandmaster, priorities,
class, accuracy, variance, steps removed, time source, UTC offset, and
the timescale and traceable flags), its stated and measured Announce and
Sync intervals, one-step or two-step; the leader (the port sending
Sync; another port becomes the leader with its second Sync in a row);
changes of leader or of the grandmaster it announces; steps of the
leader's time against the capture clock (over 1 ms between two Syncs);
the capture clock's offset and the path delay (see "Time"); peer delay
where Pdelay messages are seen; unanswered Delay_Reqs; and the DSCP of
event and general messages.

The profile is a guess from the domain number and the leader's three
intervals: every profile whose ranges hold them "fits", and the one
whose defaults most of them are is named. The tables are AES67-2023
A.2.2, ST 2059-2:2021 6.5.2 and 6.5.3, and IEEE 1588-2019 I.3.2.

### PTP verdicts

The last column names the Anyway Route alert (pull request 122 there)
whose rule the check applies to a capture.

| Check | Pass | Warn | Fail | Clause | Route alert |
|---|---|---|---|---|---|
| `ptp_profile` | (info) the guess | | | AES67-2023 A.2.2, ST 2059-2 6.5.2, 1588-2019 I.3.2 | |
| `ptp_leader` | (info) the leader's Announce in words | Sync from a port that sent no Announce | | 1588-2019 7.6.2, 13.5, 9.5.8 | |
| `ptp_announce_interval` | measured mean within 30 % of the stated interval, and (with 10 intervals or more) 90 % of the intervals within 30 % | an interval over twice the stated | the mean outside, or fewer than 90 % within: both are "shall" | 1588-2019 9.5.8 | |
| `ptp_sync_interval` | the same for Sync | the same | the same | 1588-2019 9.5.9.2 | |
| `ptp_excess_traffic` | Sync rate over each 10 s at most 1.5 times the stated | over | | 1588-2019 9.5.9.2 (own bound; ER 1009 5.9 is about management messages and is not cited) | `ptp_excess_traffic` |
| `ptp_delay_responses` | every Delay_Req answered | some not | | ER 1009 5.6, 1588-2019 11.3 | (the `delay_resps_missing` counter) |
| `ptp_leader_changes` | none | one or more | 3 within 10 minutes | ER 1009 5.11, 1588-2019 9.3 | `leader_changed`, `leader_thrashing` |
| `ptp_leader_contested` | each port identity from one address, one port sending Sync | Syncs from a second port while the leader goes on | one port identity from two addresses | ER 1009 5.2 | `master_contested` (Route's alert, still named so) |
| `ptp_time_steps` | none | one or more | | ER 1009 5.12, 5.13 | `leader_stepped` |
| `ptp_path_delay` | (info) the figure | | | 1588-2019 11.3, 11.4 | |
| `ptp_path_delay_jumps` | a requester's path delay kept its level over 16 exchanges or more | its level moved and stayed: of the newest 8 samples, 6 or more lie beyond the median of the 8 before by over 1 µs and over three times their scatter | | 1588-2019 11.3, 11.4 (own bound) | (none yet: Route has the path delay as one figure) |
| `ptp_dscp` | event messages all 46 (EF) | otherwise | | AES67-2023 6.2, Table 1 | |

Route's alerts that need a running follower (clock unlocked, sync lost,
resyncing, step held, clock role changed) have no meaning for a capture
and are not here.

The path delay is kept as a series for each requester (the first 64):
every answered Delay_Req, and every peer delay exchange, is one sample
(`path_delays`). A series is a spread, up to 240 points to draw (thinned
by halves as it grows) and the jumps, up to 32 one by one.

## Live: a stream as it is received

`anyway_analyzer::live` measures a stream a program is receiving, with
no capture and no privilege.

- The receiver makes a `Record` of each packet (arrival time and what
  stamped it, the leg, the RTP header's fields, the payload's length and
  hash, DSCP and time to live where the socket gives them, and whether
  the arrival time is PTP time: 32 bytes) and
  gives it to a `TapWriter`. `push` is 8 stores and 3 loads on a ring of
  `AtomicU32`: no lock, no allocation, no wait, no `unsafe`. It may be
  called on the thread that reads the socket. A full ring drops the new
  record and counts it; the next record written carries a mark that
  records were dropped before it.
- `TapWriter::reader_gone` says, for one load, that the reading end was
  dropped: a receiver asks it before it makes a record, and stops
  making them.
- Another thread calls `LiveAnalyzer::poll(now)` a few times a second,
  which takes the records out and measures them, and `report` for a
  `LiveReport`: the last whole window judged (a `Report`, as of a
  capture), the newest window that closed, judged or not
  (`last_closed`), the window still filling, each leg, and totals since
  the start.
- Windows (10 s unless set) run on the caller's clock, the `now` it
  gives to `poll`: any clock that only runs forward. They do not run on
  the records' arrival times. So windows go on closing when no packet
  comes, and when the clock the packets are timed on steps, back an
  hour or forward. A window ends at the first poll at or after its
  time.
- Nothing that was not seen or not judged reads as good, and that is
  held in one place: `Judgement`, which begins as "not judged" and is
  good only by verdicts it was shown. A window's report is judged by it
  as a capture's is; what each leg showed in the window is made
  verdicts of that report first. `LiveReport::outcome` is the whole,
  by the same type: good only when a window was judged good, none
  failed or warned, every window was judged, and no leg is silent
  now. One window not judged makes the whole "not judged": it is not a
  warning, and it is not good. The checks not made in the last window
  judged are listed beside the word (`checks_not_made`), and why a
  whole is not judged is said in words (`not_judged`).
- The outcome never turns back. `LiveAnalyzer` keeps one `Judgement`
  for the run and only ever shows it more: every window's outcome when
  it is judged; a window that will not be judged, when that is known
  (the tap dropped records, a poll came late, the caller's clock went
  back); a silence of over 1 s, when it is over or at the poll that
  finds it lasting; a change of source, when it comes. So a failure
  stays a failure to the end of the run, and a run that ends just
  after a fault is not good. What the windows not yet judged show (a
  packet lost or out of order, a packet of another shape) is taken
  once it has stood for the half second a late packet is waited for;
  until then it could still be taken back (a packet that looks lost
  comes late), so it is not shown yet and the outcome is "not judged"
  for as long: never good. A stream or a leg that stopped less than
  1 s before the run ended has not been seen to stop: that bound is
  the one that says "stopped". Every report says so beside the word,
  as a check not made (`LIVE_LAST_SECOND`; of a capture,
  `LAST_SECOND`), in text and JSON. `LiveAnalyzer::outcome` gives the
  outcome alone, for a caller that asks at every poll: the report
  costs more (measured on an x86-64 desktop, release build, two legs
  at 1 ms and a 10 s window: a poll 16 to 37 µs on average, at most
  about 100 µs; a report about 18 µs).
- Two legs are to carry the same packets. Where they do not in a
  window, the window fails when a description says they are one
  stream sent twice (`described_pair`), and is not judged when
  nothing says so (`live_pair`, required): it is never good.
- A window too short of one clock to measure a sender's timing over a
  whole second (a receiver whose clock flaps) is not judged, and the
  reason names the clock and how many times it changed.
- A pair is looked for when a stream is confirmed, at its 2nd, 4th,
  8th, 16th and 32nd packet, and every 64 after: a stream carried into
  a new window is confirmed already, and 64 packets of 14 ms are most
  of a second. Until both legs have had 64 packets in a window, that
  they are not a pair yet is not held against a description that says
  they are.
- A caller that polls more than 1 s apart (`LATE_POLL_NS`) never gets
  a window judged, so never a verdict of good: every window is then
  left unjudged for the late poll, and the outcome is "not judged", or
  a failure where packets were lost. The analyzer is to be polled a
  few times a second.
- Packets lost are lost whatever the caller's clock did: the numbering
  does not run on it. A window left unjudged because a poll came late
  or the caller's clock went back still fails for the packets lost in
  it, and they are counted; only records the tap dropped make a loss
  doubtful.
- A false alarm is as bad as a missed fault: a test sends every good
  shape (packet times of 125, 250 and 333 µs and 1, 4, 5, 8, 10 and
  14 ms; one leg and two; described and not; polled every 10, 50 and
  240 ms) and holds that the outcome is good at every poll from the
  first judged window on.
- A leg is judged by the packets of a stream on it, not by any packet:
  a leg is "expected" as a described address is, so a flow there is a
  stream from its second packet that goes on from its first, and
  packets that belong to no such flow are counted apart
  (`stream_packets` against `packets`) and are the capture verdict
  `described_traffic` of the window. A leg on which packets come and no
  stream can be followed fails like a silent one.
- Silence is measured for each leg, in each window and since the
  start (`longest_silence_ns`): between two packets of a stream by
  their own arrival times, held within what the caller's clock allows
  (each came between two polls), so a step of the packets' clock is
  neither taken for a silence nor hides one; and, while it lasts, from
  the poll that took the last packet. A window in which a leg was
  silent for more than 1 s fails (`live_silence`), wherever in the
  window the silence fell; so does one with no packet of a stream.
  Both bounds are this tool's own. The leg's verdict of the moment,
  `live_arrival`, fails once no packet of a stream has come for 1 s,
  whether the leg never came or died: a stream that stops is said
  within a poll or two of that second, not at the window's end.
- A change of the stream's source identifier on a leg is counted
  (`source_changes`, in the window, the leg and the totals) and warns
  (`live_source_changed`).
- The caller's clock is held to what `poll` asks of it. A poll more
  than 1 s after the one before (`LATE_POLL_NS`) means the caller was
  away: when packets came in that time is not known, so the window
  then open is closed and not judged (`late_polls`). A `now` earlier
  than the one before means the clock went back: how long the window
  lasted is not known, so it is closed and not judged
  (`caller_clock_back`), every time kept on that clock is moved by the
  step, and windows go on from the new time. One wild value far ahead
  is a late poll and then a step back. In neither case do windows stop
  closing, and a stream that died is still said within a second.
- A test puts a fault of a random kind, size and place into 420 runs
  (a silence, a silence and a new source, loss from then on, a burst
  lost, a new source, a step of the packets' clock either way, a
  caller away, a caller's clock stepping back, numbers in no order, a
  stream that dies, packets of another shape, and on two legs a second
  leg absent, dying, or carrying another stream), a third of them
  ending in the middle of a window as little as 150 ms after the
  fault, and holds that no run reads good, that a window of each whole
  run does not, and, at every poll, that the outcome never goes from a
  failure or a warning back to less; and that the same runs with no
  fault read good in every window.
- Windows keep memory bound: one `Analyzer` at a time, and one more
  while a window that has ended waits to be judged. Each stream's place
  in its numbering (the sequence state of the offline analyzer, whole),
  its last packet and its rate are carried from a window to the next: a
  loss between two windows is counted once, in the later one, and a
  packet that comes late across a window's end is not a loss.
- A window is judged half a second after it ends (a quarter of a
  window, when that is less). A packet that comes in that time, late
  for a gap of that window, is counted in it as reordered, as it would
  have been had the window not ended. One later than that stays lost
  there, and the next window counts it apart (`late_from_before`).
- A window in which the tap dropped records is not judged, and nothing
  is measured across the hole: what the tap missed is this program
  falling behind, not the network's loss. The drop mark is acted on
  before anything else the record says. A window still waiting to be
  judged when records are dropped is not judged either: a packet late
  for it may be among them. The totals say how many windows and
  records; `last_closed.judged` is false and its level "not measured".
- A record says whether its arrival time is PTP time (a receiver that
  follows the leader brings its stamps to it). RTP timestamps are held
  against such times, packet by packet, and against no others. Where
  that changes (the receiver locked, or lost its lock) no window ends:
  each stream begins a new run of timing at its next packet, so times
  on two clocks are not measured together, while the numbering goes on,
  so a loss at the change is counted. A receiver that changes clock
  again and again gets whole windows whose timing is "not measured" or
  "info" for want of a whole second on one clock.
- The stream on each leg is reported, and at most 4 streams a leg one
  by one (a sender that begins again with another source identifier is
  a new stream): whatever else is sent to the leg's address is counted
  (`streams_not_reported`), which is at least a warning. A report is
  some tens of kilobytes whatever is sent to the socket. A source that
  sends in one window and not the next has stopped; the stream that
  goes on does not fail for it.
- `LiveReport::not_seen` says in words what this way does not see: PTP
  messages (so no leader, no path delay, nothing of other hosts' PTP;
  RTP timestamps are held against the receiver's clock only when the
  caller says it is PTP time), VLAN tags, packets the socket did not
  take, DSCP and time to live when no record carried them (the receiver
  did not ask its socket, or the system cannot give them: the report
  does not say which, because it cannot know), and, when arrival times
  are the program's own and not the kernel's or the card's, that the
  timing figures hold the program's scheduling.

Anyway Route calls this once for each stream it receives: `tap(n)`, the
writer to the receive thread, a `LiveAnalyzer` beside its other state,
`poll(now)` a few times a second and more often than the tap fills (a
tap of 4096 records holds 4 s of 1 ms packets). `anyway analyze --live`
(Anyway Stream) is the same on a socket of its own.

## Packets sent in bursts

A sender that wakes once for every k packets and sends them back to
back cannot do better than a TS-DF of (k − 1) packet times: the k
packets leave together, and their timestamps are a packet time apart.
What its wake adds (the timer's and the scheduler's lateness) comes on
top. Against AES67-2023 clause 7.5:

| Packets a wake | TS-DF, at least | 1 ms | 333 µs | 125 µs | Sender ("should" within 1 packet time, "shall" within 17 or 17 ms) | A receiver with the least buffer it shall have (3 packet times) | A receiver with the buffer it should have (20 packet times or 20 ms) |
|---|---|---|---|---|---|---|---|
| 1 | 0 | 0 | 0 | 0 | strict, by as much as its wake is on time | holds | holds |
| 2 | 1 packet time | 1 ms | 333 µs | 125 µs | at the edge: strict only if its wake is never late, so in practice loose (WARN) | holds, with 2 packet times left for the network and the wake | holds |
| 4 | 3 packet times | 3 ms | 1 ms | 375 µs | loose (WARN); never beyond | at the edge: nothing left, so any lateness under-runs it | holds |

ST 2110-30 clause 7 takes AES67's clause 7.5 as it is, so its receivers
are the two columns above. The verdict does not depend on the packet
time: the bounds are in packet times (the 17 ms and 20 ms caps bind only
over 1 ms). Dante receivers are set by a latency in milliseconds, not in
packet times; their figures are not in a standard we hold and are not
given here.

Measured, not derived: `tests/burst_capture.rs` sends each case over
loopback in a network namespace, captures with tcpdump and prints the
TS-DF of each second. The one requirement it makes is the floor above,
and that held in every run. The figures above the floor are the
machine's scheduling. On the desktop it was written on they were of no
use: with a load average of 8 to 40 from other work, one packet a wake
at 1 ms gave a least TS-DF anywhere from 19 µs to 4 ms between runs. It
is to be run on a quiet machine (the command is at the file's head).

## What Route's screens should show

Words only; the layout is a later pass. Everything named is a field of
`Report` or `LiveReport`.

A stream's row in the routing page, always:

- One state: good, warning, failing, or not judged, from
  `LiveReport::outcome` and nothing else, with the one verdict that set
  it in words. The page does not work it out again from `worst` or the
  counts: the library makes it in one place so that "not judged" cannot
  come out as good. A leg whose
  `live_arrival` fails is shown as "no packets" with `silent_ns`, at
  once, and not as the last window's state.
- When a window closes, its own word from `last_closed`: "not judged"
  when `judged` is false, never the word of the window before.
- Packets lost since the start (`totals.lost`), and when the last loss
  was.

A stream's own screen, from the last whole window and the totals:

- Loss: lost, reordered, duplicate; the longest gap; restarts of the
  sender. For a pair, each leg's and what was lost on both.
- Timing: the sender timing class (strict, loose, beyond) and the
  largest TS-DF in packet times and in time, beside the receiver's own
  buffer setting in the same units, so that "the stream needs 3 ms and
  this receiver holds 2 ms" is read off. The TS-DF of each second as a
  series; the packet interval histogram.
- Latency: arrival less RTP timestamp (mean and largest) when the
  receiver's clock is on the leader's time; otherwise "not measured",
  with the reason.
- The description against the wire: one line for each field that
  differs, none when all agree.
- Every verdict, worst first: check, level, the text, the clauses, and
  "this tool's own bound" where it is. `n/a` verdicts last, each with
  what was missing.
- What this way of measuring does not see (`not_seen`), once, at the
  foot.
- Windows not judged, with the count of records the tap dropped: a sign
  the machine is short of time, shown as the machine's, not the
  stream's.

A PTP screen, from a capture's report or, later, the engine's own
follower (the live tap sees no PTP):

- Each domain: the leader, its grandmaster, what it announces, the
  profile guess with the word "guess".
- Announce and Sync intervals, stated and measured.
- Changes of leader and steps of its time as a timeline.
- Path delay of each requester as a series, jumps marked
  (`path_delays`).

A capture file dropped on the page gets the same stream and PTP
screens, with the capture's own lines first: frames, what was not IP,
flows dropped, a capture that broke off, descriptions left out.

Not to show: a single "score", or a pass where the report says not
measured.

## Bounds

A capture is input from the network: nothing in it may make the analyzer
use memory without bound or panic. 4096 flows (when full, the oldest
that showed no stream is dropped, then a stream silent for 10 s, and
counted); every stream judged and 256 listed one by one, the worst
first; 4096 descriptions
(further ones are counted and said, as are ones that do not read); 256
ST 2022-7 pairs; 1024 ports and 1024 requesters a PTP domain; 256 of
each kind of event kept one by one (the counts cover all); 600 TS-DF
periods kept one by one; up to 2048 packets of a stream held while its
rate is not known, 32 before the flow has shown a stream, and 65 536
over all streams; 16 different values of each tallied field. A live
tap is 32 bytes a record (131 kB for 4096). A stream
costs a few KiB, about 70 KiB once it is a leg of a pair. Measured: a
2.6 MB capture of 33 000 datagrams to as many flows that are not
streams peaks at 35 MB resident in the debug build of the command
(302 MB before the total bounds). Text
from the network (a session's name) is printed with control characters
replaced and cut at 80 characters. The parsers are the fuzzed ones of
`anyway-stream-proto`; the frame decoder is tested against every
truncation of a frame.

## Not yet

Phase 2 (library and command):

- The capture clock's offset as a series, and with it its drift.
- IP fragments put back together, PTP over Ethernet (ethertype
  0x88F7), unicast PTP negotiation, the ST 2059-2 synchronisation
  metadata TLV, management messages (profile identity from
  CLOCK_DESCRIPTION, which would turn the profile guess into a reading).
- RTCP sender reports (timestamp pairs), SRTP streams (counted as RTP
  today, their payload not looked at), AM824 payload checks (ST 2110-31
  5.4: preambles, block starts), audio content (silence, level).
- Descriptions over RTSP or HTTP seen in the capture; ST 2110-10 `DUP`
  groups from the description as the pairing (today: the same SSRC).
- The sender's stated delay (`TSDELAY`, ST 2110-10 8.7) and timestamp
  mode (`TSMODE`) held against the measured arrival less timestamp.
- A measured receiver model: the buffer a receiver of 3 and of 20 packet
  times would have under-run with (AES67-2023 7.5).
- Capturing in the command (every stream and the PTP on an interface),
  which needs a raw socket and so a permission. `--live` joins one
  stream and needs none.

Phase 3 (Anyway Route): the core gives each receiving stream a tap and
polls a `LiveAnalyzer`, or opens a capture file; the page shows the
reports from the same types through WASM ("What Route's screens should
show").

## Tests

- Unit tests beside each part (frame decoder, sequence counting, timing,
  profile guess, statistics).
- `crates/anyway-analyzer/tests/synthetic.rs`: captures built in the
  test, each fault put in on purpose and required to come out as its
  figure and its verdict: a clean stream and leader (every check
  passes, the offset and path delay recovered exactly), a description
  wrong in every field, loss, reordering and duplicates, bursts and late
  packets against the timing bounds at 1 ms and 125 µs, the histogram,
  no description, the capture clock as UTC, timestamps not from PTP,
  DSCP and datagram size, an ST 2022-7 pair with skew and loss on each
  and on both legs, a change of leader and thrashing, a contested port
  identity, a step, excess Syncs and unanswered Delay_Reqs, the ST
  2059-2 guess; and pcap (nanosecond and microsecond), pcapng, JSON
  round trip, files that are not captures or break off. From the
  review of the first version, each written failing first: 3500 and
  40 000 packets lost in a row; a sender that restarts; a capture clock
  stepping back 50 ms and 2 ms and forward 3 s; a capture clock
  drifting 50 ppm; streams that share an SSRC and are not a pair; junk
  to 10 000 ports beside a good stream; a payload over 1440 bytes under
  a larger `MAXUDP`; Sync intervals of which under 90 % are near the
  stated; 48 samples at 44.1 kHz; a domain the description names that
  the capture lacks; a capture under one TS-DF period; descriptions
  that do not read or have no room; IPv6; snap length 0 and binary
  time resolutions. From the second review, likewise: outages of
  61 440 to 1 000 000 packets at 125 µs, each to the packet; a capture
  clock stepping 30 ms, 300 ms, −50 ms and ±3 s beside a leader (the
  stream's timing, its rate, its timestamps against the leader and the
  leader's own intervals all pass, and a shift of the stream alone
  still fails); 50 ppm of drift over 200 s against the timestamps;
  6000 junk sources to a described address; 5000 three-packet streams
  before the one described; and every own bound marked.
- `crates/anyway-analyzer/tests/loopback_capture.rs`: tcpdump captures
  an RTP stream and PTP messages (domain 110) sent over the loopback
  interface, in a network namespace of its own, locally and in CI;
  the analyzer reads tcpdump's file.
- In Anyway Stream, `tools/anyway-cli/tests/analyze.rs`: the command's
  text, JSON, `--sdp`, `--strict` and its refusals.

Not tested: a capture from a real AES67 device or grandmaster, and one
taken with hardware timestamps. The bench plan is in Anyway Stream's pull request 158.
