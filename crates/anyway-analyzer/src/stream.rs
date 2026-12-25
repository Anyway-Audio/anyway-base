// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! One RTP audio stream's measurements, taken packet by packet.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::net::IpAddr;

use anyway_stream_proto::rtp::RtpHeader;
use anyway_stream_proto::ts_df::TsDf;
use serde::{Deserialize, Serialize};

use crate::frame::Datagram;
use crate::ptp::ClockView;
use crate::sequence::{Arrival, Sequence, SequenceReport};
use crate::stats::{Acc, Counted, Histogram, Spread, Tally};

/// The sampling rates a stream's rate is taken to be one of when no
/// description gives it: the measured rate within 2 % of one names it.
pub const KNOWN_RATES: [u32; 13] = [
    8_000, 11_025, 16_000, 22_050, 32_000, 44_100, 48_000, 88_200, 96_000, 176_400, 192_000,
    352_800, 384_000,
];

/// Before a rate is named from the wire: this long a span and this many
/// packets, so that jitter at the ends does not decide it.
const RATE_MIN_SPAN_NS: i64 = 200_000_000;
/// How far the clock that stamped the packets and the RTP timestamps
/// may part from one packet to the next before the stream's timing is
/// taken to have broken there (1 s). The tool's own bound: less is
/// measured as the sender's or the network's lateness.
pub const BREAK_NS: i64 = 1_000_000_000;
/// How far before the last packet a later one may be stamped before the
/// clock is taken to have gone backwards (500 µs): cards that stamp on
/// several queues put packets a few microseconds out of order.
pub const BACKWARD_NS: i64 = 500_000;
const RATE_MIN_PACKETS: usize = 16;
/// Packets held while the rate is not known (200 ms at 125 µs is 1600);
/// with no rate by then, the measures that need one are not made for
/// the packets after. All streams together hold [`crate::PENDING_TOTAL`]
/// at most.
const PENDING_MAX: usize = 2048;
/// As [`PENDING_MAX`], for a flow not yet shown to be a stream.
const PENDING_UNCONFIRMED: usize = 32;
/// TS-DF periods kept one by one (ten minutes); the summary covers them
/// all.
const SERIES_MAX: usize = 600;
/// How many of a leg's newest packets are kept to match the other leg's
/// (ST 2022-7): 4096 packets is 512 ms at 125 µs, over the 450 ms of the
/// widest class (clause 7, Table 1).
pub(crate) const RECENT: usize = 4096;
/// How many are kept before a stream is known to be a leg: enough for
/// the pair to be made with the packets both legs showed first.
const RECENT_ALONE: usize = 64;

/// What tells one stream from another on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Key {
    pub(crate) destination: IpAddr,
    pub(crate) port: u16,
    pub(crate) source: IpAddr,
    pub(crate) ssrc: u32,
}

/// Where a stream's sampling rate came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RateFrom {
    /// Its session description.
    Description,
    /// The advance of its RTP timestamps against the capture's clock,
    /// taken as the nearest of [`KNOWN_RATES`].
    Measured,
    /// Not known: no description, and the measured rate is near none.
    Unknown,
}

/// The time-stamped delay factor of a stream (EBU Tech 3337 clause 3.1).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TsDfReport {
    /// Whole 1-second periods measured.
    pub periods: u64,
    /// The largest TS-DF, the unfinished last period's among them.
    pub max_ns: u64,
    /// The mean over the whole periods (the unfinished one's when there
    /// is no whole period).
    pub mean_ns: f64,
    /// The unfinished last period's TS-DF so far.
    pub partial_ns: u64,
    /// Each whole period's TS-DF in order, the first 600 of them.
    pub series_ns: Vec<u64>,
}

#[derive(Debug, Clone)]
struct Timing {
    rate: u32,
    from: RateFrom,
    ts_df: TsDf,
    ts_df_acc: Acc,
    series: Vec<u64>,
    /// Arrival less RTP timestamp, on the capture's clock with a media
    /// clock offset of 0, kept continuous from the first packet's.
    latency: Acc,
    latency_first: Option<i128>,
    /// The same less the capture clock's offset from a PTP leader's
    /// time as each packet came, and which domain's leader.
    reference: Acc,
    reference_domain: Option<Option<u8>>,
    jitter: f64,
    jitter_max: f64,
    previous: Option<(i64, u32)>,
}

impl Timing {
    fn new(rate: u32, from: RateFrom) -> Timing {
        Timing {
            rate,
            from,
            ts_df: TsDf::new(rate),
            ts_df_acc: Acc::default(),
            series: Vec::new(),
            latency: Acc::default(),
            latency_first: None,
            reference: Acc::default(),
            reference_domain: None,
            jitter: 0.0,
            jitter_max: 0.0,
            previous: None,
        }
    }

    /// The length of the RTP timestamp's cycle (2^32 sampling periods),
    /// in nanoseconds × rate.
    const CYCLE: i128 = (1i128 << 32) * 1_000_000_000;

    fn wrap(v: i128) -> i128 {
        let half = Self::CYCLE / 2;
        (v + half).rem_euclid(Self::CYCLE) - half
    }

    /// Takes a packet. `reference` is a PTP domain and the capture
    /// clock less its leader's time now, when that is known; with no
    /// domain, the arrival time is PTP time itself (a receiver's stamp).
    fn arrival(&mut self, arrival_ns: i64, timestamp: u32, reference: Option<(Option<u8>, i64)>) {
        let rate = i128::from(self.rate);
        if let Some(period) = self.ts_df.arrival(arrival_ns, timestamp) {
            self.ts_df_acc.add(period.ts_df_ns as i64);
            if self.series.len() < SERIES_MAX {
                self.series.push(period.ts_df_ns);
            }
        }
        // Arrival less timestamp, in nanoseconds × rate, modulo the cycle.
        let raw = i128::from(arrival_ns) * rate - i128::from(timestamp) * 1_000_000_000;
        let scaled = match self.latency_first {
            None => {
                let first = Self::wrap(raw);
                self.latency_first = Some(first);
                first
            }
            Some(first) => first + Self::wrap(raw - first),
        };
        self.latency.add((scaled / rate) as i64);
        if let Some((domain, offset)) = reference {
            if self.reference_domain.replace(domain) != Some(domain) {
                self.reference = Acc::default();
            }
            self.reference
                .add(((scaled / rate) as i64).saturating_sub(offset));
        }
        if let Some((a0, t0)) = self.previous {
            // RFC 3550 6.4.1 and A.8, in nanoseconds.
            let sent = i64::from(timestamp.wrapping_sub(t0) as i32) as f64 * 1e9 / self.rate as f64;
            let d = ((arrival_ns - a0) as f64 - sent).abs();
            self.jitter += (d - self.jitter) / 16.0;
            self.jitter_max = self.jitter_max.max(self.jitter);
        }
        self.previous = Some((arrival_ns, timestamp));
    }

    fn restart(&mut self) {
        self.ts_df.restart();
        self.previous = None;
    }
}

/// A packet of a leg, kept to match the other leg's (ST 2022-7).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Kept {
    pub(crate) valid: bool,
    pub(crate) matched: bool,
    pub(crate) sequence: u16,
    pub(crate) timestamp: u32,
    pub(crate) arrival_ns: i64,
    /// [`payload_hash`] of its payload.
    pub(crate) payload: u32,
}

/// A 32-bit hash of a packet's payload (FNV-1a), to tell one stream
/// sent twice from two streams whose headers are alike.
pub(crate) fn payload_hash(payload: &[u8]) -> u32 {
    payload.iter().fold(0x811c_9dc5u32, |hash, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
    })
}

/// How long a doubt waits for the PTP leader's Syncs to say whether
/// the capture clock stepped (4 s: two of the longest Sync intervals
/// AES67's profiles allow), and how old the newest Sync held against
/// the one before may be for a doubt to be raised at all.
const DOUBT_NS: i64 = 4_000_000_000;

/// What is measured of a stream's timing, within its runs of packets.
#[derive(Debug, Clone)]
struct Run {
    timestamp_steps: Tally,
    intervals: Acc,
    histogram: Histogram,
    /// How far the RTP timestamp has advanced, and over how long, in
    /// the runs of packets between discontinuities.
    advanced: i64,
    timed_ns: i64,
    discontinuities: u64,
    /// Breaks that were steps of the capture clock, which the PTP
    /// leader's Syncs showed: not the stream's.
    clock_steps: u64,
    timing: Option<Timing>,
}

/// What a packet is held against, as it comes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Held<'a> {
    /// The datagram's number among all given.
    pub(crate) tick: u64,
    /// What the PTP domain the stream is held against says now.
    pub(crate) clock: Option<&'a ClockView>,
    /// The packet's arrival time is PTP time: a receiver that follows
    /// the leader stamped it.
    pub(crate) receiver_ptp: bool,
}

/// One packet after another, as a [`Run`] takes it.
struct Step {
    /// When this packet was seen.
    at_ns: i64,
    /// From the last packet's arrival to this one's.
    interval: i64,
    /// The RTP timestamp's advance, and the time it says went by.
    timestamp: u32,
    said: i64,
    /// Further on in the stream than the last packet.
    forward: bool,
    /// The next sequence number.
    next: bool,
    /// The numbering began again here.
    restart: bool,
}

impl Step {
    /// How far the capture clock and the RTP timestamps parted.
    fn parted(&self) -> i64 {
        self.interval.saturating_sub(self.said)
    }
}

impl Run {
    fn measured_rate(&self) -> Option<f64> {
        (self.timed_ns > 0 && self.advanced > 0)
            .then_some(self.advanced as f64 * 1e9 / self.timed_ns as f64)
    }

    fn new() -> Run {
        Run {
            timestamp_steps: Tally::default(),
            intervals: Acc::default(),
            histogram: Histogram::intervals(),
            advanced: 0,
            timed_ns: 0,
            discontinuities: 0,
            clock_steps: 0,
            timing: None,
        }
    }

    /// Takes a packet after another; `clock_step` when the capture
    /// clock is taken to have stepped between the two. Returns whether
    /// the timing broke here.
    fn packet(&mut self, step: &Step, clock_step: bool) -> bool {
        // A packet further on that the clock says came before the last
        // one: the clock stepped back. Or the clock and the timestamps
        // part by more than any network holds audio: the clock stepped
        // on, the sender paused, or its timestamps began again.
        let broke = clock_step
            || step.restart
            || (step.forward
                && (step.interval < -BACKWARD_NS || step.parted().saturating_abs() > BREAK_NS));
        if broke {
            if clock_step {
                self.clock_steps += 1;
            } else {
                self.discontinuities += 1;
            }
            if let Some(timing) = &mut self.timing {
                timing.restart();
            }
            return true;
        }
        if step.next {
            self.timestamp_steps.add_at(step.timestamp, step.at_ns);
        }
        self.intervals.add(step.interval);
        self.histogram.add(step.interval);
        self.advanced += i64::from(step.timestamp as i32);
        self.timed_ns += step.interval;
        false
    }
}

/// A packet came whose arrival and RTP timestamp part from the one
/// before by more than a step of time ([`crate::ptp::STEP_NS`]): the
/// sender or the network was late, or the capture clock stepped. The
/// PTP leader's next Syncs say which; until they do the stream is
/// measured both ways.
#[derive(Debug, Clone)]
struct Doubt {
    /// The numbers of the two datagrams, among all given.
    from: u64,
    to: u64,
    /// When the later one was seen.
    seen_ns: i64,
    parted_ns: i64,
    /// The stream measured as if the capture clock stepped there.
    world: Run,
}

impl Doubt {
    /// Whether the capture clock stepped there: `None` while the
    /// leader's Syncs have not said.
    fn settled(&self, clock: Option<&ClockView>, now: i64) -> Option<bool> {
        let Some(clock) = clock else {
            return Some(false);
        };
        if let Some(step) = clock.step
            && step.within(self.from, self.to)
        {
            let apart = self
                .parted_ns
                .saturating_sub(step.moved_ns)
                .saturating_abs();
            if apart <= crate::ptp::STEP_NS.max(step.moved_ns.saturating_abs() / 4) {
                return Some(true);
            }
        }
        let checked = clock.checked.is_some_and(|(_, tick)| tick >= self.to);
        (checked || now.saturating_sub(self.seen_ns).saturating_abs() > DOUBT_NS).then_some(false)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Stream {
    pub(crate) key: Key,
    pub(crate) source_port: u16,
    pub(crate) first_ns: i64,
    pub(crate) last_ns: i64,
    pub(crate) packets: u64,
    payload_bytes: u64,
    pub(crate) payload_types: Tally,
    pub(crate) payload_lengths: Tally,
    pub(crate) dscp: Tally,
    pub(crate) ttl: Tally,
    vlan: Tally,
    markers: u64,
    udp_size_max: u32,
    /// Shown to be an RTP stream ([`Stream::is_stream`]) or described.
    pub(crate) confirmed: bool,
    /// The redundant pair this stream is a leg of.
    pub(crate) pair: Option<usize>,
    /// It was carried into this window from the one before
    /// ([`Stream::carried`]): it began before the window did.
    pub(crate) carried: bool,
    sequence: Sequence,
    /// Packets that were further on in the numbering than the one
    /// before: what makes a flow of UDP an RTP stream.
    pub(crate) followed: u64,
    /// The last packet: when it came, its sequence number and RTP
    /// timestamp, and its datagram's number.
    previous: Option<(i64, u16, u32, u64)>,
    run: Run,
    doubt: Option<Box<Doubt>>,
    /// The clock the packets are timed on changed since the last
    /// packet ([`crate::Analyzer::clock_changed`]).
    pub(crate) clock_changed: bool,
    pending: Vec<(i64, u32, bool)>,
    /// The newest packets by sequence number: a few, and [`RECENT`] once
    /// the stream is a leg of a redundant pair.
    pub(crate) recent: Box<[Kept]>,
}

/// What [`Stream::packet`] tells its caller about the packet.
pub(crate) struct Taken {
    pub(crate) sequence: u16,
    pub(crate) timestamp: u32,
    pub(crate) duplicate: bool,
    /// It came late for a gap of the window before
    /// ([`Arrival::LateEarlier`]).
    pub(crate) earlier: bool,
    /// [`payload_hash`] of its payload.
    pub(crate) payload: u32,
}

impl Stream {
    pub(crate) fn new(key: Key, datagram: &Datagram<'_>) -> Stream {
        Stream {
            key,
            source_port: datagram.source_port,
            first_ns: datagram.time_ns,
            last_ns: datagram.time_ns,
            packets: 0,
            payload_bytes: 0,
            payload_types: Tally::default(),
            payload_lengths: Tally::default(),
            dscp: Tally::default(),
            ttl: Tally::default(),
            vlan: Tally::default(),
            markers: 0,
            udp_size_max: 0,
            confirmed: false,
            pair: None,
            carried: false,
            sequence: Sequence::default(),
            followed: 0,
            previous: None,
            run: Run::new(),
            doubt: None,
            clock_changed: false,
            pending: Vec::new(),
            recent: vec![Kept::default(); RECENT_ALONE].into_boxed_slice(),
        }
    }

    /// Takes one packet. `described_rate` is the rate of the stream's
    /// description, once one is known; `tick` numbers the datagram
    /// among all given; `clock` is what the PTP domain the stream is
    /// held against says now.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn packet(
        &mut self,
        datagram: &Datagram<'_>,
        header: &RtpHeader,
        payload_len: usize,
        described_rate: Option<u32>,
        payload: u32,
        pending_left: &mut usize,
        held: &Held<'_>,
    ) -> Taken {
        let Held {
            tick,
            clock,
            receiver_ptp,
        } = *held;
        let now = datagram.time_ns;
        self.packets += 1;
        self.payload_bytes += payload_len as u64;
        self.payload_types
            .add_at(u32::from(header.payload_type), now);
        self.payload_lengths.add_at(payload_len as u32, now);
        if let Some(v) = datagram.dscp {
            self.dscp.add(u32::from(v));
        }
        if let Some(v) = datagram.ttl {
            self.ttl.add(u32::from(v));
        }
        if let Some(v) = datagram.vlan {
            self.vlan.add(u32::from(v));
        }
        self.markers += u64::from(header.marker);
        self.udp_size_max = self
            .udp_size_max
            .max((datagram.payload.len() + datagram.cut) as u32 + 8);
        let arrival = self.sequence.packet(header.sequence, header.timestamp, now);
        // A doubt the leader's Syncs have settled since the last packet.
        if let Some(settled) = self.doubt.as_ref().and_then(|d| d.settled(clock, now)) {
            let doubt = self.doubt.take().expect("just found");
            if settled {
                self.run = doubt.world;
            }
        }
        // The clock itself was changed: nothing is measured across.
        let changed = core::mem::take(&mut self.clock_changed);
        if changed {
            self.doubt = None;
        }
        let mut broke = false;
        if let Some((a0, s0, t0, tick0)) = self.previous {
            // The time the timestamps say went by, where the rate is
            // known; where it is not, a second with no packet is a break.
            let rate = self
                .run
                .timing
                .as_ref()
                .map(|t| t.rate)
                .or(described_rate)
                .filter(|r| *r > 0);
            let timestamp = header.timestamp.wrapping_sub(t0);
            let step = Step {
                at_ns: now,
                interval: now - a0,
                timestamp,
                said: rate.map_or(0, |rate| {
                    i64::from(timestamp as i32) * 1_000_000_000 / i64::from(rate)
                }),
                forward: matches!(arrival, Arrival::InOrder | Arrival::AfterGap(_)),
                next: header.sequence == s0.wrapping_add(1),
                restart: arrival == Arrival::Restart,
            };
            self.followed += u64::from(step.forward);
            // The clock and the timestamps part by a step of time, and
            // a PTP leader's Syncs are there to say whether the clock
            // stepped: measured both ways until they do.
            let doubtful = !changed
                && step.forward
                && self.run.timing.is_some()
                && step.parted().saturating_abs() > crate::ptp::STEP_NS
                && clock
                    .and_then(|c| c.checked)
                    .is_some_and(|(seen, _)| a0.saturating_sub(seen).saturating_abs() <= DOUBT_NS);
            match &mut self.doubt {
                Some(doubt) => {
                    doubt.world.packet(&step, false);
                }
                None if doubtful => {
                    let mut world = self.run.clone();
                    world.packet(&step, true);
                    self.doubt = Some(Box::new(Doubt {
                        from: tick0,
                        to: tick,
                        seen_ns: now,
                        parted_ns: step.parted(),
                        world,
                    }));
                }
                None => {}
            }
            broke = self.run.packet(&step, changed);
        }
        self.previous = Some((now, header.sequence, header.timestamp, tick));
        self.last_ns = now;
        if arrival != Arrival::Duplicate {
            let reference = match receiver_ptp {
                true => Some((None, 0)),
                false => clock.and_then(|c| Some((Some(c.domain), c.offset_ns?))),
            };
            self.time(
                now,
                header.timestamp,
                described_rate,
                broke,
                pending_left,
                reference,
            );
            // Until the doubt is settled the clock's offset is not
            // known to be the one this packet was stamped with.
            if let Some(timing) = self.doubt.as_mut().and_then(|d| d.world.timing.as_mut()) {
                timing.arrival(now, header.timestamp, None);
            }
        }
        Taken {
            sequence: header.sequence,
            timestamp: header.timestamp,
            duplicate: arrival == Arrival::Duplicate,
            earlier: arrival == Arrival::LateEarlier,
            payload,
        }
    }

    /// This stream for the next window of one measured in windows
    /// ([`crate::live`]): where its numbering is, its last packet and
    /// its rate stay, so that the first packet of the window is held
    /// against the last of the one before; everything counted begins
    /// again.
    pub(crate) fn carried(&self) -> Stream {
        Stream {
            key: self.key,
            source_port: self.source_port,
            first_ns: self.last_ns,
            last_ns: self.last_ns,
            packets: 0,
            payload_bytes: 0,
            payload_types: Tally::default(),
            payload_lengths: Tally::default(),
            dscp: Tally::default(),
            ttl: Tally::default(),
            vlan: Tally::default(),
            markers: 0,
            udp_size_max: 0,
            confirmed: true,
            pair: None,
            carried: true,
            sequence: self.sequence.carried(),
            followed: 0,
            previous: self
                .previous
                .map(|(at, sequence, timestamp, _)| (at, sequence, timestamp, 0)),
            run: Run {
                timing: self
                    .run
                    .timing
                    .as_ref()
                    .map(|t| Timing::new(t.rate, t.from)),
                ..Run::new()
            },
            doubt: None,
            clock_changed: self.clock_changed,
            pending: Vec::new(),
            recent: vec![Kept::default(); RECENT_ALONE].into_boxed_slice(),
        }
    }

    /// The measures that stand: the stream's own, or, where a doubt is
    /// open and `clock` says the capture clock stepped there, those.
    fn standing(&self, clock: Option<&ClockView>) -> &Run {
        match &self.doubt {
            Some(doubt) if doubt.settled(clock, doubt.seen_ns) == Some(true) => &doubt.world,
            _ => &self.run,
        }
    }

    /// The rate the timestamps advance at against the capture's clock,
    /// over the runs of packets between discontinuities.
    fn measured_rate(&self) -> Option<f64> {
        self.run.measured_rate()
    }

    /// The packets waiting for the rate to be named.
    pub(crate) fn pending_len(&self) -> usize {
        self.pending.len()
    }

    fn time(
        &mut self,
        now: i64,
        timestamp: u32,
        described_rate: Option<u32>,
        broke: bool,
        pending_left: &mut usize,
        reference: Option<(Option<u8>, i64)>,
    ) {
        if self.run.timing.is_none() {
            let named = match described_rate {
                Some(rate) if rate > 0 => Some((rate, RateFrom::Description)),
                _ => {
                    let ready = self.pending.len() >= RATE_MIN_PACKETS
                        && self.run.timed_ns >= RATE_MIN_SPAN_NS;
                    ready
                        .then(|| self.measured_rate().and_then(nearest_rate))
                        .flatten()
                        .map(|rate| (rate, RateFrom::Measured))
                }
            };
            match named {
                Some((rate, from)) => {
                    let mut timing = Timing::new(rate, from);
                    *pending_left += self.pending.len();
                    for (a, t, broke) in self.pending.drain(..) {
                        if broke {
                            timing.restart();
                        }
                        timing.arrival(a, t, reference);
                    }
                    self.pending.shrink_to_fit();
                    self.run.timing = Some(timing);
                }
                None => {
                    // A flow not yet shown to be a stream waits with
                    // few: junk must not fill the memory.
                    let most = if self.confirmed {
                        PENDING_MAX
                    } else {
                        PENDING_UNCONFIRMED
                    };
                    if self.pending.len() < most && *pending_left > 0 {
                        self.pending.push((now, timestamp, broke));
                        *pending_left -= 1;
                    }
                    return;
                }
            }
        }
        if let Some(timing) = &mut self.run.timing {
            timing.arrival(now, timestamp, reference);
        }
    }

    /// Whether this flow has shown itself to be an RTP stream: enough
    /// packets, nearly all of them further on in one numbering than the
    /// packet before, by the sequence number, the RTP timestamp and the
    /// time gone ([`crate::sequence`]). Not "the next in order": a
    /// stream that loses every other packet is a stream, and its loss
    /// is to be reported; packets whose numbers follow no order are not.
    pub(crate) fn is_stream(&self, least: u64) -> bool {
        self.packets >= least && self.followed * 4 >= (self.packets - 1) * 3
    }

    pub(crate) fn keep(&mut self, taken: &Taken, arrival_ns: i64) {
        if taken.duplicate {
            return;
        }
        let slots = self.recent.len();
        self.recent[usize::from(taken.sequence) % slots] = Kept {
            valid: true,
            matched: false,
            sequence: taken.sequence,
            timestamp: taken.timestamp,
            arrival_ns,
            payload: taken.payload,
        };
    }

    /// Whether `other` carries the same packets as this stream, as the
    /// two legs of an ST 2022-7 pair do (clause 6: the same RTP header
    /// and payload): the newest packet of each is as many timestamp
    /// steps from the other's as sequence numbers, and every packet
    /// both have kept under one sequence number is the same packet.
    pub(crate) fn same_packets(&self, other: &Stream) -> bool {
        let (Some((_, s1, t1, _)), Some((_, s2, t2, _))) = (self.previous, other.previous) else {
            return false;
        };
        let (Some(step), Some(other_step)) = (
            self.run.timestamp_steps.mode(),
            other.run.timestamp_steps.mode(),
        ) else {
            return false;
        };
        let apart = i32::from(s1.wrapping_sub(s2) as i16) as u32;
        if step != other_step || t1.wrapping_sub(t2) != apart.wrapping_mul(step) {
            return false;
        }
        self.recent.iter().filter(|k| k.valid).all(|mine| {
            let theirs = &other.recent[usize::from(mine.sequence) % other.recent.len()];
            !theirs.valid
                || theirs.sequence != mine.sequence
                || (theirs.timestamp == mine.timestamp && theirs.payload == mine.payload)
        })
    }

    /// Makes room for a leg's packets ([`RECENT`]), those kept so far
    /// carried over.
    pub(crate) fn widen(&mut self) {
        let wide = vec![Kept::default(); RECENT].into_boxed_slice();
        let few = core::mem::replace(&mut self.recent, wide);
        for kept in few.iter().filter(|k| k.valid) {
            self.recent[usize::from(kept.sequence) % RECENT] = *kept;
        }
    }

    /// What was measured. `clock` is what the PTP domain the stream
    /// is held against says now: it settles a doubt still open.
    pub(crate) fn measures(&self, clock: Option<&ClockView>) -> Measures {
        let run = self.standing(clock);
        let frames = run
            .timestamp_steps
            .mode()
            .filter(|f| *f > 0 && *f < 1 << 20);
        let (rate, rate_from) = match &run.timing {
            Some(t) => (Some(t.rate), t.from),
            None => (None, RateFrom::Unknown),
        };
        let ts_df = run.timing.as_ref().map(|t| {
            let partial = t.ts_df.so_far().map_or(0, |p| p.ts_df_ns);
            let whole = t.ts_df_acc.spread();
            TsDfReport {
                periods: whole.count,
                max_ns: (whole.max_ns.max(0) as u64).max(partial),
                mean_ns: if whole.count > 0 {
                    whole.mean_ns
                } else {
                    partial as f64
                },
                partial_ns: partial,
                series_ns: t.series.clone(),
            }
        });
        Measures {
            source: self.key.source,
            source_port: self.source_port,
            destination: self.key.destination,
            port: self.key.port,
            ssrc: self.key.ssrc,
            first_ns: self.first_ns,
            last_ns: self.last_ns,
            packets: self.packets,
            payload_bytes: self.payload_bytes,
            payload_types: self.payload_types.counts(),
            payload_lengths: self.payload_lengths.counts(),
            timestamp_steps: run.timestamp_steps.counts(),
            dscp: self.dscp.counts(),
            ttl: self.ttl.counts(),
            vlan: self.vlan.counts(),
            markers: self.markers,
            udp_size_max: self.udp_size_max,
            frames_per_packet: frames,
            sample_rate: rate,
            sample_rate_from: rate_from,
            measured_rate_hz: run.measured_rate(),
            measured_span_ns: run.timed_ns,
            discontinuities: run.discontinuities,
            clock_steps: run.clock_steps,
            packet_time_ns: match (frames, rate) {
                (Some(f), Some(r)) => Some(u64::from(f) * 1_000_000_000 / u64::from(r)),
                _ => None,
            },
            sequence: self.sequence.report(),
            intervals: run.intervals.spread(),
            interval_histogram: run.histogram.clone(),
            jitter_ns: run.timing.as_ref().map(|t| t.jitter),
            jitter_max_ns: run.timing.as_ref().map(|t| t.jitter_max),
            ts_df,
            capture_latency: run
                .timing
                .as_ref()
                .filter(|t| t.latency.count() > 0)
                .map(|t| t.latency.spread()),
            reference_latency: run.timing.as_ref().and_then(|t| {
                Some(ReferenceLatency {
                    domain: t.reference_domain.filter(|_| t.reference.count() > 0)?,
                    latency: t.reference.spread(),
                })
            }),
        }
    }
}

/// The nearest of [`KNOWN_RATES`] within 2 % of `measured`.
pub(crate) fn nearest_rate(measured: f64) -> Option<u32> {
    KNOWN_RATES
        .iter()
        .copied()
        .find(|r| (measured - f64::from(*r)).abs() <= f64::from(*r) * 0.02)
}

/// What was measured of one stream, before anything is held against a
/// description or a clause.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Measures {
    /// The IP source address.
    pub source: IpAddr,
    /// The UDP source port of the first packet.
    pub source_port: u16,
    /// The IP destination address.
    pub destination: IpAddr,
    /// The UDP destination port.
    pub port: u16,
    /// The RTP synchronisation source.
    pub ssrc: u32,
    /// When the first packet was seen, in nanoseconds on the capture's clock.
    pub first_ns: i64,
    /// When the last packet was seen.
    pub last_ns: i64,
    /// Packets seen, duplicates included.
    pub packets: u64,
    /// The RTP payload bytes of them all.
    pub payload_bytes: u64,
    /// The RTP payload types seen.
    pub payload_types: Vec<Counted>,
    /// The RTP payload lengths seen, in bytes.
    pub payload_lengths: Vec<Counted>,
    /// The RTP timestamp's advance from each packet to the next in
    /// order: the audio frames in a packet.
    pub timestamp_steps: Vec<Counted>,
    /// The DSCPs seen.
    pub dscp: Vec<Counted>,
    /// The IP times to live seen, as they were at the capture point.
    pub ttl: Vec<Counted>,
    /// The VLAN ids seen (none when the capture kept no tags).
    pub vlan: Vec<Counted>,
    /// Packets with the RTP marker bit set.
    pub markers: u64,
    /// The largest UDP datagram (its header and payload), in octets.
    pub udp_size_max: u32,
    /// Audio frames in a packet: the most seen timestamp step.
    pub frames_per_packet: Option<u32>,
    /// The sampling rate the time measures were made with.
    pub sample_rate: Option<u32>,
    /// Where that rate came from.
    pub sample_rate_from: RateFrom,
    /// The rate the RTP timestamps advanced at against the capture's
    /// clock, in hertz.
    pub measured_rate_hz: Option<f64>,
    /// The time that rate was measured over: the runs of packets between
    /// discontinuities, the gaps between the runs left out.
    #[serde(default)]
    pub measured_span_ns: i64,
    /// How many times the stream's timing broke: its numbering began
    /// again, or the clock that stamped the packets and the RTP
    /// timestamps parted by more than [`BREAK_NS`] from one packet to
    /// the next, or that clock went backwards. Intervals, the rate, the
    /// jitter and the delay factor are measured within the runs between.
    #[serde(default)]
    pub discontinuities: u64,
    /// How many times the capture's clock stepped against the PTP
    /// leader's time while the stream ran, by the leader's Syncs: the
    /// stream is measured within the runs between these too, and they
    /// are not held against it.
    #[serde(default)]
    pub clock_steps: u64,
    /// The packet time: frames in a packet over the sampling rate.
    pub packet_time_ns: Option<u64>,
    /// Loss, reordering and duplicates.
    pub sequence: SequenceReport,
    /// The time from each packet's arrival to the next's (the packet
    /// interval time of SMPTE RP 2110-25 clause 4.11.2).
    pub intervals: Spread,
    /// Those intervals, counted in buckets.
    pub interval_histogram: Histogram,
    /// The interarrival jitter of RFC 3550 clause 6.4.1 at the last
    /// packet, in nanoseconds.
    pub jitter_ns: Option<f64>,
    /// The largest that jitter was.
    pub jitter_max_ns: Option<f64>,
    /// The time-stamped delay factor.
    pub ts_df: Option<TsDfReport>,
    /// Each packet's arrival on the capture's clock less its RTP
    /// timestamp read with a media clock offset of 0, in the half cycle
    /// (2^31 sampling periods) either side of 0. The report's
    /// `timestamp_latency` is this moved to the time reference.
    pub capture_latency: Option<Spread>,
    /// The same less the capture clock's offset from a PTP leader's
    /// time as each packet came: a capture clock that drifts against
    /// the leader, or steps, does not move it. For the packets that
    /// came while that leader's Syncs gave an offset.
    #[serde(default)]
    pub reference_latency: Option<ReferenceLatency>,
}

/// See [`Measures::reference_latency`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ReferenceLatency {
    /// The PTP domain whose leader's time it is against; none when the
    /// packets' arrival times were PTP time themselves (a receiver
    /// that follows the leader stamped them: [`crate::live`]).
    pub domain: Option<u8>,
    /// Arrival less RTP timestamp against that time, read with a media
    /// clock offset of 0, in the half cycle either side of 0.
    pub latency: Spread,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn datagram(time_ns: i64) -> Datagram<'static> {
        Datagram {
            time_ns,
            source: IpAddr::from([192, 0, 2, 1]),
            destination: IpAddr::from([239, 1, 1, 1]),
            source_port: 5004,
            destination_port: 5004,
            dscp: Some(34),
            ttl: Some(16),
            vlan: None,
            payload: &[],
            cut: 0,
        }
    }

    fn stream(first_ns: i64) -> Stream {
        let d = datagram(first_ns);
        let mut stream = Stream::new(
            Key {
                destination: d.destination,
                port: 5004,
                source: d.source,
                ssrc: 7,
            },
            &d,
        );
        stream.confirmed = true;
        stream
    }

    fn header(sequence: u16, timestamp: u32) -> RtpHeader {
        RtpHeader {
            marker: false,
            payload_type: 97,
            sequence,
            timestamp,
            ssrc: 7,
        }
    }

    #[test]
    fn the_rate_is_named_from_the_wire_when_nothing_describes_it() {
        let mut s = stream(0);
        for i in 0..400u32 {
            s.packet(
                &datagram(i64::from(i) * 1_000_000),
                &header(i as u16, i * 48),
                288,
                None,
                0,
                &mut 1_000_000,
                &Held {
                    tick: i as u64,
                    clock: None,
                    receiver_ptp: false,
                },
            );
        }
        let m = s.measures(None);
        assert_eq!(m.sample_rate, Some(48_000));
        assert_eq!(m.sample_rate_from, RateFrom::Measured);
        assert_eq!(m.frames_per_packet, Some(48));
        assert_eq!(m.packet_time_ns, Some(1_000_000));
        // Every packet was timed, those held before the rate was named too.
        assert_eq!(m.capture_latency.unwrap().count, 400);
        assert_eq!(m.ts_df.unwrap().max_ns, 0);
    }

    #[test]
    fn a_rate_near_none_is_left_unknown() {
        let mut s = stream(0);
        for i in 0..400u32 {
            s.packet(
                &datagram(i64::from(i) * 1_000_000),
                &header(i as u16, i * 60),
                288,
                None,
                0,
                &mut 1_000_000,
                &Held {
                    tick: i as u64,
                    clock: None,
                    receiver_ptp: false,
                },
            );
        }
        let m = s.measures(None);
        assert_eq!(
            (m.sample_rate, m.sample_rate_from),
            (None, RateFrom::Unknown)
        );
        assert!((m.measured_rate_hz.unwrap() - 60_000.0).abs() < 200.0);
        assert!(m.ts_df.is_none());
    }

    #[test]
    fn latency_is_arrival_less_timestamp_and_survives_the_timestamp_wrap() {
        // The timestamp is the arrival time less 3 ms, at 48 kHz, and
        // wraps 100 packets in.
        let mut s = stream(0);
        let start_ns: i64 = ((1i64 << 32) - 100 * 48) * 1_000_000_000 / 48_000 + 3_000_000;
        for i in 0..300i64 {
            let now = start_ns + i * 1_000_000;
            let ts = (((now - 3_000_000) as i128 * 48_000 / 1_000_000_000) & 0xffff_ffff) as u32;
            s.packet(
                &datagram(now),
                &header(i as u16, ts),
                288,
                Some(48_000),
                0,
                &mut 1_000_000,
                &Held {
                    tick: i as u64,
                    clock: None,
                    receiver_ptp: false,
                },
            );
        }
        let l = s.measures(None).capture_latency.unwrap();
        assert_eq!(l.count, 300);
        assert!((l.min_ns - 3_000_000).abs() < 21_000, "{l:?}");
        assert!((l.max_ns - 3_000_000).abs() < 21_000, "{l:?}");
    }

    #[test]
    fn jitter_of_a_late_packet_shows_in_the_delay_factor() {
        let mut s = stream(0);
        for i in 0..1500u32 {
            // Late by less than a packet time: a later packet stamped
            // before an earlier one is a clock that went backwards.
            let late = if i == 700 { 400_000 } else { 0 };
            s.packet(
                &datagram(i64::from(i) * 1_000_000 + late),
                &header(i as u16, i * 48),
                288,
                Some(48_000),
                0,
                &mut 1_000_000,
                &Held {
                    tick: i as u64,
                    clock: None,
                    receiver_ptp: false,
                },
            );
        }
        let t = s.measures(None).ts_df.unwrap();
        assert_eq!(t.periods, 1);
        assert_eq!(t.max_ns, 400_000);
        assert_eq!(t.series_ns, vec![400_000]);
        assert_eq!(s.measures(None).discontinuities, 0);
    }
}
