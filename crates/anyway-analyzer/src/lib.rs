// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Measures AES67 and SMPTE ST 2110-30/-31 audio streams, and the PTP
//! beside them, from packets: a capture file's, or ones a program hands
//! over as they come. No I/O: no sockets, no files, no clock but the
//! times given with the packets.
//!
//! An [`Analyzer`] takes frames ([`Analyzer::frame`]) or UDP datagrams
//! ([`Analyzer::datagram`]) in the order they were seen, and session
//! descriptions ([`Analyzer::describe`]; SAP announcements among the
//! packets are read too). [`Analyzer::report`] gives a [`Report`] at any
//! point: plain types that serialise with serde, and print as text
//! (`Display`). Every check is a [`Verdict`] that names its clause;
//! `docs/design/analyzer.md` in the repository lists them.
//!
//! With the `pcap` feature (on by default), `analyze_capture` reads a
//! whole pcap or pcapng file's bytes.
//!
//! ```
//! use anyway_analyzer::{Analyzer, Options};
//!
//! let mut analyzer = Analyzer::new(Options::default());
//! // analyzer.frame(link_type, time_ns, &frame) for each captured frame
//! let report = analyzer.report();
//! assert!(report.streams.is_empty());
//! println!("{report}");
//! ```
//!
//! What it measures of a stream: packet time and the intervals between
//! arrivals with a histogram, loss, reordering and duplicates, the
//! time-stamped delay factor (EBU Tech 3337) and the sender timing class
//! of AES67-2023 clause 7.5, the RTP timestamps against PTP time, DSCP,
//! TTL and datagram size, the description against the wire, and the skew
//! between the two legs of an ST 2022-7 pair. Of PTP: each domain's
//! leader and its clock quality, a guess at the profile, message
//! intervals, changes of leader, steps of its time, the path delay, and
//! the checks Anyway Route's PTP alarms make.

#![no_std]
#![deny(missing_docs)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::net::IpAddr;

use anyway_stream_proto::rtp::{RtpHeader, RtpPacket};
use anyway_stream_proto::sap::{self, SapPacket};
use anyway_stream_proto::sdp::{Sdp, SdpError};
use anyway_stream_proto::{ptp as wire_ptp, sdp};

#[cfg(feature = "pcap")]
mod capture;
mod checks;
mod frame;
pub mod live;
pub mod ptp;
mod redundant;
mod report;
mod sequence;
mod series;
mod stats;
mod stream;
mod verdict;

#[cfg(feature = "pcap")]
pub use capture::{CaptureError, analyze_capture, read_capture};
pub use checks::{
    AES67_MAX_PAYLOAD, DSCP_MEDIA, ENDED_EARLY_NS, LATENCY_AHEAD_NS, LATENCY_BEHIND_NS,
    st2110_30_levels,
};
pub use frame::{Datagram, FrameBuilder, LinkType};
pub use ptp::PtpDomainReport;
pub use report::{
    CaptureReport, DescriptionReport, FormatGuess, LAST_SECOND, Leg, RedundantReport,
    ReferenceKind, Report, SCHEMA, SenderTiming, StreamReport, TimeReference,
};
pub use sequence::SequenceReport;
pub use series::{JUMP_MOVED, JUMPS_MAX, Jump, LEVEL_SAMPLES, Point, SERIES_POINTS, SeriesReport};
pub use stats::{Counted, Histogram, INTERVAL_EDGES_NS, Spread};
pub use stream::{
    BACKWARD_NS, BREAK_NS, KNOWN_RATES, Measures, RateFrom, ReferenceLatency, TsDfReport,
};
pub use verdict::{Judgement, Level, OWN_BOUNDS, OWN_BOUNDS_IN_PART, Outcome, Verdict, worst};

use checks::Described;
use frame::Skipped;
use redundant::Pair;
use stream::{Key, Stream};

/// Flows followed at once, streams and flows not yet shown to be streams.
///
/// With [`PAIRS_MAX`], [`PENDING_TOTAL`] and [`DESCRIPTIONS_MAX`] this
/// bounds the memory an [`Analyzer`] takes whatever it is given: a
/// stream takes about 9 kB once it has run for ten minutes, a leg of a
/// pair 131 kB more, so about 110 MB at the very most (4096 streams,
/// 256 pairs), and a few megabytes for a capture of a few streams.
pub const FLOWS_MAX: usize = 4096;
/// The most streams reported one by one: those with the most packets.
/// The rest are counted ([`CaptureReport::streams_not_reported`]), so
/// that a report stays a few megabytes whatever was sent.
pub const STREAMS_REPORTED_MAX: usize = 256;
/// How long a stream must have been silent before it may be dropped to
/// make room for a new flow when [`FLOWS_MAX`] are followed (10 s).
pub const EVICT_SILENT_NS: i64 = 10_000_000_000;
/// The latest time a packet is taken to have been seen at (2^62 ns, the
/// year 2116); a later one, or one before 0, is taken as the bound, so
/// that no difference of two times overflows.
pub const TIME_MAX_NS: i64 = 1 << 62;
/// How often, in its own packets, a stream that is not a leg of a pair
/// is held against the other streams with its synchronisation source.
const PAIR_EVERY: u64 = 64;
/// Redundant pairs followed: each leg of one keeps 4096 packets' times
/// (131 kB) to match the other leg's against.
pub const PAIRS_MAX: usize = 256;
/// Packets that may wait, over all streams together, for their stream's
/// rate to be named from the wire (16 bytes each).
pub const PENDING_TOTAL: usize = 1 << 16;
/// Session descriptions kept.
pub const DESCRIPTIONS_MAX: usize = 4096;

/// What the capture's timestamps are, when no PTP in the capture says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CaptureClock {
    /// Not known: RTP timestamps are held against PTP time only when
    /// the capture holds a leader's Syncs.
    #[default]
    Unknown,
    /// UTC, as a system clock set by NTP or by PTP gives a capture: PTP
    /// time is ahead of it by [`Options::utc_offset_s`].
    Utc,
    /// PTP time itself (a capture stamped by a PTP hardware clock).
    Ptp,
}

/// How to analyze.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    /// What the capture's timestamps are.
    pub capture_clock: CaptureClock,
    /// PTP time less UTC, in seconds, for [`CaptureClock::Utc`]: 37
    /// since 2017.
    pub utc_offset_s: i16,
    /// The PTP domain to hold RTP timestamps against, for streams whose
    /// description names none: by default the domain with the most Syncs.
    pub ptp_domain: Option<u8>,
    /// The packets a flow with no description must show, nearly all in
    /// order, to be reported as a stream.
    pub least_packets: u32,
    /// The most streams reported one by one, those with the most
    /// packets: [`STREAMS_REPORTED_MAX`] at most.
    pub streams_reported: usize,
    /// RTP timestamps are held only against arrival times that were
    /// said, packet by packet, to be PTP time ([`live`]).
    pub(crate) stamped_only: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            capture_clock: CaptureClock::Unknown,
            utc_offset_s: 37,
            ptp_domain: None,
            least_packets: 8,
            streams_reported: STREAMS_REPORTED_MAX,
            stamped_only: false,
        }
    }
}

/// Takes packets and gives a [`Report`].
#[derive(Debug, Clone)]
pub struct Analyzer {
    options: Options,
    capture: CaptureReport,
    streams: BTreeMap<Key, Stream>,
    /// The streams' keys in the order first seen.
    order: Vec<Key>,
    descriptions: Vec<Described>,
    /// Which description is for a destination address and port.
    described: BTreeMap<(IpAddr, u16), usize>,
    /// Addresses and ports a receiver takes a stream on ([`live`]): held
    /// as described ones are, with or without a description.
    expected: BTreeSet<(IpAddr, u16)>,
    /// Of flows dropped from the table at a described address: the
    /// packets of those that had shown no stream, and how many had.
    described_gone: BTreeMap<(IpAddr, u16), (u64, u64)>,
    /// The addresses and ports a description says carry one stream
    /// sent twice or more (ST 2022-7), a group each.
    duplicated: Vec<Vec<(IpAddr, u16)>>,
    ptp: ptp::Ptp,
    pairs: Vec<Pair>,
    /// The flows not yet shown to be streams, the oldest first: the
    /// first of them makes room when the table is full.
    unconfirmed: VecDeque<Key>,
    /// Packets of the flows dropped to make room.
    evicted_packets: u64,
    /// Of those, the packets of flows that had been streams.
    evicted_rtp: u64,
    /// Some packet's arrival time was said to be PTP time, a receiver's
    /// stamp ([`Analyzer::rtp_seen`]).
    receiver_ptp: bool,
    /// When the streams were last searched for one to drop, in vain:
    /// not again until the capture's clock has moved a second on.
    no_room_ns: Option<i64>,
    /// How many more packets may wait, over all streams, for their
    /// stream's rate to be named ([`PENDING_TOTAL`]).
    pending_left: usize,
}

/// What a packet a receiver read was ([`Analyzer::rtp_seen`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Seen {
    /// It came late for a gap of the window before this one
    /// ([`Analyzer::next_window`]).
    pub(crate) earlier: bool,
    /// It belongs to a flow that has shown itself a stream.
    pub(crate) stream: bool,
    /// How many packets of a stream this one adds: 1, or, when it is
    /// the packet that shows the flow to be a stream, the flow's
    /// packets so far.
    pub(crate) counted: u64,
}

impl Analyzer {
    /// An analyzer that has seen nothing.
    pub fn new(options: Options) -> Analyzer {
        Analyzer {
            options,
            capture: CaptureReport::default(),
            streams: BTreeMap::new(),
            order: Vec::new(),
            descriptions: Vec::new(),
            described: BTreeMap::new(),
            expected: BTreeSet::new(),
            described_gone: BTreeMap::new(),
            duplicated: Vec::new(),
            ptp: ptp::Ptp::default(),
            pairs: Vec::new(),
            unconfirmed: VecDeque::new(),
            evicted_packets: 0,
            evicted_rtp: 0,
            receiver_ptp: false,
            no_room_ns: None,
            pending_left: PENDING_TOTAL,
        }
    }

    /// Drops the oldest flow that has not shown itself to be a stream,
    /// if there is one: junk must not keep a stream out of the table.
    /// With none, drops the stream with the fewest packets among those
    /// silent for [`EVICT_SILENT_NS`] that are not legs of a pair: a
    /// table full of streams that stopped must not keep a new one out.
    /// Whether a stream is expected at this address and port: a
    /// description names it, or a receiver takes a stream there.
    fn named(&self, at: &(IpAddr, u16)) -> bool {
        self.described.contains_key(at) || self.expected.contains(at)
    }

    /// A receiver takes a stream at this address and port ([`live`]).
    pub(crate) fn expect(&mut self, at: (IpAddr, u16)) {
        self.expected.insert(at);
    }

    fn make_room(&mut self, now: i64) -> bool {
        while let Some(key) = self.unconfirmed.pop_front() {
            if self.streams.get(&key).is_some_and(|s| !s.confirmed) {
                let dropped = self.streams.remove(&key).expect("just found");
                self.pending_left += dropped.pending_len();
                self.evicted_packets += dropped.packets;
                self.capture.flows_evicted += 1;
                let at = (key.destination, key.port);
                if self.named(&at) {
                    self.described_gone.entry(at).or_default().0 += dropped.packets;
                }
                return true;
            }
        }
        if self
            .no_room_ns
            .is_some_and(|t| now.saturating_sub(t).saturating_abs() < 1_000_000_000)
        {
            return false;
        }
        let silent = self
            .streams
            .values()
            .filter(|s| {
                s.confirmed
                    && s.pair.is_none()
                    && now.saturating_sub(s.last_ns).saturating_abs() >= EVICT_SILENT_NS
            })
            .min_by_key(|s| (s.packets, s.last_ns))
            .map(|s| s.key);
        let Some(key) = silent else {
            self.no_room_ns = Some(now);
            return false;
        };
        let dropped = self.streams.remove(&key).expect("just found");
        self.order.retain(|k| *k != key);
        self.pending_left += dropped.pending_len();
        self.evicted_packets += dropped.packets;
        self.evicted_rtp += dropped.packets;
        self.capture.streams_evicted += 1;
        let at = (key.destination, key.port);
        if self.named(&at) {
            self.described_gone.entry(at).or_default().1 += 1;
        }
        true
    }

    fn seen(&mut self, time_ns: i64) {
        if self.capture.frames == 0 {
            self.capture.first_ns = time_ns;
        }
        self.capture.frames += 1;
        self.capture.last_ns = time_ns;
    }

    /// Takes one captured frame of link type `link`, seen at `time_ns`
    /// (nanoseconds on the capture's clock). Frames are to be given in
    /// the order they were seen.
    pub fn frame(&mut self, link: LinkType, time_ns: i64, frame: &[u8]) {
        let time_ns = time_ns.clamp(0, TIME_MAX_NS);
        match frame::decode(link, time_ns, frame) {
            Ok(datagram) => self.datagram(&datagram),
            Err(skipped) => {
                self.seen(time_ns);
                match skipped {
                    Skipped::NotIp => self.capture.not_ip += 1,
                    Skipped::NotUdp => self.capture.not_udp += 1,
                    Skipped::Fragment => self.capture.fragments += 1,
                    Skipped::Truncated => self.capture.truncated += 1,
                }
            }
        }
    }

    /// Counts a frame whose link type is not one of [`LinkType`]'s.
    pub fn unknown_link(&mut self, time_ns: i64) {
        self.seen(time_ns.clamp(0, TIME_MAX_NS));
        self.capture.unknown_link += 1;
    }

    /// Notes that the capture the frames came from broke off part way:
    /// the report says so ([`CaptureReport::cut_short`]).
    pub fn cut_short(&mut self) {
        self.capture.cut_short = true;
    }

    /// How many frames have been given.
    pub fn frames(&self) -> u64 {
        self.capture.frames
    }

    /// Takes one UDP datagram: what a program that receives the traffic
    /// itself has, with no capture.
    pub fn datagram(&mut self, datagram: &Datagram<'_>) {
        let datagram = &Datagram {
            time_ns: datagram.time_ns.clamp(0, TIME_MAX_NS),
            ..*datagram
        };
        self.seen(datagram.time_ns);
        let port = datagram.destination_port;
        if datagram.cut > 0 {
            // Cut short by the capture. An RTP packet is read from its
            // header; a PTP message or an announcement is not read.
            self.capture.truncated += 1;
            if port == wire_ptp::EVENT_PORT || port == wire_ptp::GENERAL_PORT || port == sap::PORT {
                return;
            }
            self.capture.truncated_read += 1;
        }
        self.capture.datagrams += 1;
        self.capture.ipv6 += u64::from(datagram.destination.is_ipv6());
        if port == wire_ptp::EVENT_PORT || port == wire_ptp::GENERAL_PORT {
            self.ptp.datagram(datagram, self.capture.datagrams);
            return;
        }
        if port == sap::PORT {
            if let Ok(packet) = SapPacket::parse(datagram.payload) {
                self.capture.sap += 1;
                let is_sdp = packet.payload_type.is_none_or(|t| t == "application/sdp");
                if !packet.deletion && is_sdp {
                    // An announcement that does not read is not a stream's
                    // description; nothing is held against it, and it
                    // is counted.
                    let _ = self.describe_from(packet.payload, "sap");
                }
            } else {
                self.capture.other_udp += 1;
            }
            return;
        }
        self.rtp(datagram);
    }

    fn rtp(&mut self, datagram: &Datagram<'_>) {
        let described = self
            .described
            .get(&(datagram.destination, datagram.destination_port))
            .map(|i| self.descriptions[*i].info.sample_rate);
        let packet = match RtpPacket::parse(datagram.payload) {
            // 72 to 76 with the marker bit are RTCP's packet types 200
            // to 204 (RFC 5761 clause 4).
            Ok(p) if described.is_some() || !(72..=76).contains(&p.header.payload_type) => p,
            _ => {
                self.capture.other_udp += 1;
                return;
            }
        };
        self.rtp_read(
            datagram,
            &packet.header,
            packet.payload.len() + datagram.cut,
            stream::payload_hash(packet.payload),
            false,
        );
    }

    /// Takes an RTP packet a receiver has read already: its header, its
    /// payload's length and a hash of the payload, with `datagram`
    /// giving the time, the addresses and what else is known (its own
    /// payload is not looked at). `receiver_ptp` says the time is PTP
    /// time: the receiver stamped it on a clock that follows the leader.
    /// Returns what the packet was ([`Seen`]). For [`live`].
    pub(crate) fn rtp_seen(
        &mut self,
        datagram: &Datagram<'_>,
        header: &RtpHeader,
        payload_len: usize,
        payload: u32,
        receiver_ptp: bool,
    ) -> Seen {
        let datagram = &Datagram {
            time_ns: datagram.time_ns.clamp(0, TIME_MAX_NS),
            ..*datagram
        };
        self.seen(datagram.time_ns);
        self.capture.datagrams += 1;
        self.capture.ipv6 += u64::from(datagram.destination.is_ipv6());
        self.receiver_ptp |= receiver_ptp;
        self.rtp_read(datagram, header, payload_len, payload, receiver_ptp)
    }

    /// The clock the packets are timed on changed (a receiver locked
    /// to the leader, or lost its lock): each stream's next packet
    /// begins a new run, and the change is not held against the stream.
    pub(crate) fn clock_changed(&mut self) {
        for stream in self.streams.values_mut() {
            stream.clock_changed = true;
        }
    }

    /// An analyzer for the next window of streams measured in windows
    /// ([`live`]): the descriptions, and each stream's place in its
    /// numbering, its last packet and its rate, so that nothing between
    /// two windows is missed or counted twice. A stream that had no
    /// packet in this window is carried while no other stream came on
    /// its addresses and port: the next window then shows it silent.
    pub(crate) fn next_window(&self) -> Analyzer {
        let mut next = Analyzer::new(self.options.clone());
        next.descriptions = self.descriptions.clone();
        next.described = self.described.clone();
        next.expected = self.expected.clone();
        next.duplicated = self.duplicated.clone();
        let place = |k: &Key| (k.source, k.destination, k.port);
        for key in &self.order {
            let stream = &self.streams[key];
            let another = || {
                self.order
                    .iter()
                    .any(|k| place(k) == place(key) && self.streams[k].packets > 0)
            };
            if stream.packets > 0 || !another() {
                next.streams.insert(*key, stream.carried());
                next.order.push(*key);
            }
        }
        next
    }

    /// Takes an RTP packet already read; returns whether it came late
    /// for a gap of the window before.
    fn rtp_read(
        &mut self,
        datagram: &Datagram<'_>,
        header: &RtpHeader,
        payload_len: usize,
        payload: u32,
        receiver_ptp: bool,
    ) -> Seen {
        let described = self
            .described
            .get(&(datagram.destination, datagram.destination_port))
            .map(|i| self.descriptions[*i].info.sample_rate);
        let packet_header = header;
        let key = Key {
            destination: datagram.destination,
            port: datagram.destination_port,
            source: datagram.source,
            ssrc: packet_header.ssrc,
        };
        if !self.streams.contains_key(&key) {
            if self.streams.len() >= FLOWS_MAX && !self.make_room(datagram.time_ns) {
                self.capture.flows_not_followed += 1;
                let at = (key.destination, key.port);
                if self.named(&at) {
                    self.described_gone.entry(at).or_default().0 += 1;
                }
                return Seen::default();
            }
            self.streams.insert(key, Stream::new(key, datagram));
            self.unconfirmed.push_back(key);
        }
        let clock = self.clock_of(&key);
        let stream = self.streams.get_mut(&key).expect("just entered");
        let taken = stream.packet(
            datagram,
            packet_header,
            payload_len,
            described,
            payload,
            &mut self.pending_left,
            &stream::Held {
                tick: self.capture.datagrams,
                clock: clock.as_ref(),
                receiver_ptp,
            },
        );
        let earlier = taken.earlier;
        match stream.pair {
            Some(pair) => self.pairs[pair].packet(&mut self.streams, key, &taken, datagram.time_ns),
            None => stream.keep(&taken, datagram.time_ns),
        }
        let newly = {
            let stream = &self.streams[&key];
            // A description names the address, not who may send to
            // it: a flow there is a stream once a second packet has
            // followed its first, and any other flow after more.
            let least = match described.is_some() || self.named(&(key.destination, key.port)) {
                true => 2,
                false => u64::from(self.options.least_packets),
            };
            !stream.confirmed && stream.is_stream(least)
        };
        if newly {
            self.streams.get_mut(&key).expect("just entered").confirmed = true;
            self.order.push(key);
        }
        // A stream that is not yet a leg is held against the others
        // when it is confirmed and every PAIR_EVERY packets after: its
        // twin may be confirmed later, or come further behind than the
        // packets kept of a stream alone. Before the first PAIR_EVERY
        // also at 2, 4, 8, 16 and 32 packets: a stream carried into a
        // new window is confirmed already, and at 14 ms a packet 64
        // packets are most of a second.
        let stream = &self.streams[&key];
        if stream.confirmed
            && stream.pair.is_none()
            && (newly
                || stream.packets.is_multiple_of(PAIR_EVERY)
                || (stream.packets < PAIR_EVERY && stream.packets.is_power_of_two()))
        {
            self.pair(key);
        }
        let stream = &self.streams[&key];
        Seen {
            earlier,
            stream: stream.confirmed,
            counted: match (stream.confirmed, newly) {
                (true, true) => stream.packets,
                (true, false) => 1,
                (false, _) => 0,
            },
        }
    }

    /// What the PTP domain a stream is held against says now: the domain
    /// its description names, else the one the caller gave, else the
    /// one with the most Syncs.
    fn clock_of(&self, key: &Key) -> Option<ptp::ClockView> {
        let named = self
            .described
            .get(&(key.destination, key.port))
            .and_then(|i| match self.descriptions[*i].info.ref_clock {
                sdp::RefClock::Ptp { domain, .. } => Some(domain),
                _ => None,
            });
        let domain = named
            .or(self.options.ptp_domain)
            .or_else(|| self.ptp.busiest())?;
        self.ptp.view(domain)
    }

    /// Makes `key` a leg of a redundant pair if another stream carries
    /// the same packets to another address, port or from another source
    /// (ST 2022-7 clause 6: the RTP headers and payloads are the same).
    /// The synchronisation source alone does not say so: a device may
    /// give all its streams one.
    fn pair(&mut self, key: Key) {
        let mine = &self.streams[&key];
        let other = self.order.iter().copied().find(|k| {
            *k != key && k.ssrc == key.ssrc && {
                let s = &self.streams[k];
                s.confirmed && s.pair.is_none() && mine.same_packets(s)
            }
        });
        if let Some(other) = other.filter(|_| self.pairs.len() < PAIRS_MAX) {
            let index = self.pairs.len();
            for k in [other, key] {
                let s = self.streams.get_mut(&k).expect("a followed stream");
                s.pair = Some(index);
                s.widen();
            }
            self.pairs.push(Pair::new(other, key, &mut self.streams));
        }
    }

    /// Takes a session description (SDP text): its streams are held
    /// against the packets sent to their addresses and ports. Returns
    /// how many audio streams it describes.
    pub fn describe(&mut self, sdp_text: &str) -> Result<usize, SdpError> {
        self.describe_from(sdp_text, "given")
    }

    fn describe_from(&mut self, sdp_text: &str, from: &'static str) -> Result<usize, SdpError> {
        let parsed = Sdp::parse(sdp_text).inspect_err(|_| self.capture.descriptions_unread += 1)?;
        let streams: Vec<sdp::StreamInfo> = parsed.streams();
        for legs in parsed.duplicates().into_iter().flatten() {
            let group: Vec<(IpAddr, u16)> = legs
                .streams()
                .iter()
                .map(|s| (IpAddr::V4(s.destination), s.port))
                .collect();
            if self.duplicated.len() < DESCRIPTIONS_MAX && !self.duplicated.contains(&group) {
                self.duplicated.push(group);
            }
        }
        for info in &streams {
            let described = Described {
                media_clock: parsed.attribute_of(info, "mediaclk").map(str::to_string),
                max_udp: parsed.format_parameters(info).max_udp_or_default(),
                filter: match (
                    parsed.include_sources(info.destination),
                    parsed.exclude_sources(info.destination),
                ) {
                    (Some(only), _) => checks::Filter::Include(only),
                    (None, Some(never)) => checks::Filter::Exclude(never),
                    (None, None) => checks::Filter::None,
                },
                info: info.clone(),
                from,
            };
            let at = (IpAddr::V4(info.destination), info.port);
            match self.described.get(&at) {
                // A description given by hand is not replaced by an
                // announcement; otherwise the newest stands.
                Some(i) if self.descriptions[*i].from == "given" && from == "sap" => {}
                Some(i) => self.descriptions[*i] = described,
                None if self.descriptions.len() < DESCRIPTIONS_MAX => {
                    self.described.insert(at, self.descriptions.len());
                    self.descriptions.push(described);
                }
                None => self.capture.descriptions_dropped += 1,
            }
        }
        Ok(streams.len())
    }

    /// The verdicts on the capture as a whole: what was there and is
    /// not judged stream by stream must be said here, or the report
    /// would read as if it had not been there.
    fn capture_verdicts(&self, capture: &CaptureReport, matched: &[bool]) -> Vec<Verdict> {
        let mut verdicts = Vec::new();
        let own = |mut verdict: Verdict| {
            verdict.own_bound = true;
            verdict
        };
        if capture.truncated > 0 {
            verdicts.push(own(Verdict::new(
                "frames_truncated",
                Level::NotMeasured,
                &[],
                format!(
                    "{} frame(s) were cut short (by the capture's snap length, or malformed). {} of them were read as far as they were kept, an RTP packet to its header: the numbering and the timing of their streams are judged with them, and their payloads are not seen (two legs are compared by what was kept). The other {} were not read: what they held is not judged, and a stream they belong to is short of them, which reads as loss, or is not seen at all. Capture whole frames (tcpdump -s 0). With any frame cut short the whole is not judged: that is this tool's own rule.",
                    capture.truncated,
                    capture.truncated_read,
                    capture.truncated - capture.truncated_read.min(capture.truncated)
                ),
            )
            .required()));
        }
        if capture.fragments > 0 || capture.unknown_link > 0 {
            verdicts.push(own(Verdict::new(
                "frames_not_read",
                Level::NotMeasured,
                &[],
                format!(
                    "{} IP fragment(s) and {} frame(s) of an unknown link type were not read: what they carried is not judged, and a stream sent in fragments is not seen at all. With any of them the whole is not judged: that is this tool's own rule.",
                    capture.fragments, capture.unknown_link
                ),
            )
            .required()));
        }
        // Described, and no stream at the address. A receiver's own
        // legs are judged by their silence ([`live`]), and the other
        // streams of its description are not taken by it.
        // Where it is, and, when streams are at its address that its
        // source filter does not let be it, whose they are.
        let at_of = |d: &Described| {
            let at = (IpAddr::V4(d.info.destination), d.info.port);
            let mut senders: Vec<IpAddr> = Vec::new();
            for (k, s) in &self.streams {
                if (k.destination, k.port) == at
                    && s.confirmed
                    && s.packets > 0
                    && !senders.contains(&k.source)
                {
                    senders.push(k.source);
                }
            }
            let senders = senders
                .iter()
                .take(4)
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            let place = format!("{}:{}", d.info.destination, d.info.port);
            match (&d.filter, senders.is_empty()) {
                (checks::Filter::Include(_), false) => format!(
                    "{place} (the filter names {}; {senders} is sending there: is the filter out of date?)",
                    d.filter.listed()
                ),
                (checks::Filter::Exclude(_), false) => format!(
                    "{place} (the filter shuts out {}, the only one sending there)",
                    d.filter.listed()
                ),
                _ => place,
            }
        };
        let absent = |from: &str| -> Vec<String> {
            self.descriptions
                .iter()
                .zip(matched)
                .filter(|(d, m)| !**m && d.from == from && self.expected.is_empty())
                .map(|(d, _)| at_of(d))
                .collect()
        };
        let list = |all: &[String]| match all.len() {
            0..=8 => all.join(", "),
            n => format!("{} and {} more", all[..8].join(", "), n - 8),
        };
        let given = absent("given");
        if !given.is_empty() {
            verdicts.push(own(match capture.truncated {
                0 => Verdict::new(
                    "described_absent",
                    Level::Fail,
                    &[],
                    format!(
                        "{} stream(s) a description was given for are not in the capture, sent too few packets to be followed, or came only from a source the description does not name: {}. A stream that is asked about and absent fails: that is this tool's own rule.",
                        given.len(),
                        list(&given)
                    ),
                ),
                cut => Verdict::new(
                    "described_absent",
                    Level::NotMeasured,
                    &[],
                    format!(
                        "{} stream(s) a description was given for were not seen: {}. {cut} frame(s) were cut short and not read, and these streams may be among them, so they are not said to be absent: not judged. That is this tool's own rule.",
                        given.len(),
                        list(&given)
                    ),
                )
                .required(),
            }));
        }
        let announced = absent("sap");
        if !announced.is_empty() {
            verdicts.push(own(Verdict::new(
                "described_absent",
                Level::NotMeasured,
                &[],
                format!(
                    "{} stream(s) announced in the capture (SAP) are not in it: {}. Announcements tell of every stream on the network and a capture holds those that reach its port, so this is not held against anything; give the description by hand to have its absence fail. That is this tool's own rule.",
                    announced.len(),
                    list(&announced)
                ),
            )));
        }
        // Described as one stream sent twice, and not one.
        let (mut apart, mut few) = (Vec::new(), Vec::new());
        for group in &self.duplicated {
            let with_stream: Vec<&(IpAddr, u16)> = group
                .iter()
                .filter(|at| {
                    self.streams.iter().any(|(k, s)| {
                        (k.destination, k.port) == **at && s.confirmed && s.packets > 0
                    })
                })
                .collect();
            let paired = self.pairs.iter().any(|p| {
                let legs = p.places();
                group.contains(&legs[0]) && group.contains(&legs[1])
            });
            // A pair is found from the packets both streams hold, and
            // is looked for again every PAIR_EVERY packets: with fewer
            // of either, that they are not one yet says nothing.
            let enough = with_stream.iter().all(|at| {
                self.streams.iter().any(|(k, s)| {
                    (k.destination, k.port) == **at && s.confirmed && s.packets >= PAIR_EVERY
                })
            });
            if with_stream.len() >= 2 && !paired && !enough {
                few.push(
                    with_stream
                        .iter()
                        .map(|(a, p)| format!("{a}:{p}"))
                        .collect::<Vec<_>>()
                        .join(" and "),
                );
            } else if with_stream.len() >= 2 && !paired {
                apart.push(
                    with_stream
                        .iter()
                        .map(|(a, p)| format!("{a}:{p}"))
                        .collect::<Vec<_>>()
                        .join(" and "),
                );
            }
        }
        if !apart.is_empty() {
            verdicts.push(own(Verdict::new(
                "described_pair",
                Level::Fail,
                &["SMPTE ST 2022-7:2019 6", "SMPTE ST 2110-10:2022 8.5"],
                format!(
                    "A description says these carry one stream sent twice, and the streams there do not carry the same packets (RTP headers and payloads): {}. A receiver cannot mend one from the other. That this fails is this tool's own rule.",
                    list(&apart)
                ),
            )));
        } else if !few.is_empty() {
            verdicts.push(own(
                Verdict::new(
                    "described_pair",
                    Level::NotMeasured,
                    &["SMPTE ST 2022-7:2019 6", "SMPTE ST 2110-10:2022 8.5"],
                    format!(
                        "A description says these carry one stream sent twice, and fewer than {PAIR_EVERY} packets of one of them were seen: {}. Whether they carry the same packets is not judged on so few, and neither is the whole: that is this tool's own rule.",
                        list(&few)
                    ),
                )
                .required(),
            ));
        }
        if capture.left_out() {
            verdicts.push(own(Verdict::new(
                "streams_left_out",
                Level::Warn,
                &[],
                format!(
                    "Streams, or what may have been streams, were in the capture and are not judged in this report: {} flow(s) not followed for want of room, {} stream(s) dropped from the table, {} stream(s) not listed one by one{}. Whatever the rest says, that is not a pass: this judgement is this tool's own.",
                    capture.flows_not_followed,
                    capture.streams_evicted,
                    capture.streams_not_reported,
                    if capture.cut_short { ", and the capture breaks off" } else { "" },
                ),
            )));
        }
        let named = match self.expected.is_empty() {
            true => "the described addresses",
            false => "the addresses a stream is received on",
        };
        // Each described address: the packets there that belong to no
        // stream that was followed, and the sources that were.
        let mut at: BTreeMap<(IpAddr, u16), (u64, BTreeSet<u32>, u64)> = BTreeMap::new();
        for (place, (unjudged, streams)) in &self.described_gone {
            let entry = at.entry(*place).or_default();
            entry.0 += unjudged;
            entry.2 += streams;
        }
        for (key, stream) in &self.streams {
            let place = (key.destination, key.port);
            if !self.named(&place) {
                continue;
            }
            let entry = at.entry(place).or_default();
            match stream.confirmed {
                // A stream carried from a window before that sent
                // nothing in this one is no source here.
                true if stream.packets > 0 => {
                    entry.1.insert(key.ssrc);
                }
                true => {}
                false => entry.0 += stream.packets,
            }
        }
        let unjudged: u64 = at.values().map(|(packets, _, _)| packets).sum();
        let with_none = at
            .values()
            .filter(|(packets, sources, gone)| *packets > 0 && sources.is_empty() && *gone == 0)
            .count();
        if with_none > 0 {
            verdicts.push(own(Verdict::new(
                "described_traffic",
                Level::Fail,
                &[],
                format!(
                    "{unjudged} packet(s) were sent to {named} and belong to no stream that could be followed; at {with_none} of them no stream could be followed at all (the numbering follows no order, or too few packets came). Nothing of them is judged, and a stream that is expected and cannot be followed fails: this judgement is this tool's own."
                ),
            )));
        } else if unjudged > 0 {
            verdicts.push(own(Verdict::new(
                "described_traffic",
                Level::Warn,
                &[],
                format!(
                    "{unjudged} packet(s) were sent to {named} and belong to no stream that was followed (other sources, or packets whose numbering follows no order). Nothing of them is judged: this judgement is this tool's own."
                ),
            )));
        }
        let many = at
            .values()
            .filter(|(_, sources, gone)| sources.len() as u64 + gone > 1)
            .count();
        if many > 0 {
            verdicts.push(own(Verdict::new(
                "described_sources",
                Level::Warn,
                &["RFC 3550 5.1"],
                format!(
                    "At {many} of {named} more than one synchronisation source sent a stream: the sender began again with a new one, or more than one sender uses the address. Each is reported as a stream of its own. That this warns is this tool's own choice."
                ),
            )));
        }
        verdicts
    }

    /// What has been measured so far.
    pub fn report(&self) -> Report {
        let mut capture = self.capture;
        let mut matched = vec![false; self.descriptions.len()];
        // Arrival times a receiver said were PTP time are held against
        // it, and no others, unless the caller said what the clock is.
        let mut options = self.options.clone();
        if self.receiver_ptp && options.capture_clock == CaptureClock::Unknown {
            options.capture_clock = CaptureClock::Ptp;
            options.stamped_only = true;
        }
        let followed: u64 =
            self.evicted_packets + self.streams.values().map(|s| s.packets).sum::<u64>();
        capture.rtp = self.evicted_rtp;
        // Every stream is judged; where there are more than are listed
        // one by one, the ones with the worst verdicts are listed, and
        // among equals the ones with the most packets: a stream that
        // lost packets must not be the one left out.
        let mut judged: Vec<StreamReport> = Vec::with_capacity(self.order.len());
        // When the streams at each address and port began and ended:
        // one that begins where another has just stopped took over
        // from it. One that ran beside it all along did not, and
        // neither did one that came after a silence.
        type Span = (Key, i64, i64);
        let mut spans: BTreeMap<(IpAddr, u16), Vec<Span>> = BTreeMap::new();
        for key in &self.order {
            let stream = &self.streams[key];
            if stream.packets > 0 {
                spans.entry((key.destination, key.port)).or_default().push((
                    *key,
                    stream.first_ns,
                    stream.last_ns,
                ));
            }
        }
        let follows = |ended: i64, began: i64| {
            began >= ended && began.saturating_sub(ended) <= checks::ENDED_EARLY_NS
        };
        // With no source filter that can be followed, a description's
        // `o=` line names its source when a source heard at the address
        // is that one (it is often a management address, so one that
        // matches nothing says nothing). A receiver's own socket chose
        // its sources: not asked there.
        let origins: Vec<Option<IpAddr>> = self
            .descriptions
            .iter()
            .map(|d| {
                let at = (IpAddr::V4(d.info.destination), d.info.port);
                let origin = IpAddr::V4(d.info.origin);
                (self.expected.is_empty()
                    && d.filter == checks::Filter::None
                    && spans
                        .get(&at)
                        .is_some_and(|all| all.iter().any(|(k, _, _)| k.source == origin)))
                .then_some(origin)
            })
            .collect();
        // Whether a stream from `source` can be the stream description
        // `i` is of: one its source filter lets send (RFC 4570), or
        // the one its `o=` line names.
        let lets = |i: usize, source: IpAddr| {
            self.descriptions[i].filter.lets(source) && origins[i].is_none_or(|o| o == source)
        };
        let most = self.options.streams_reported.min(STREAMS_REPORTED_MAX);
        for key in &self.order {
            let stream = &self.streams[key];
            capture.rtp += stream.packets;
            let index = self.described.get(&(key.destination, key.port)).copied();
            let live = !self.expected.is_empty();
            let source = match index {
                None => checks::Source::Unnamed,
                Some(_) if live => checks::Source::Unnamed,
                Some(i) if !lets(i, key.source) => checks::Source::Other,
                Some(i) => match (&self.descriptions[i].filter, origins[i]) {
                    (checks::Filter::Include(_), _) => checks::Source::Named("its source filter"),
                    (_, Some(_)) => checks::Source::Named("the o= line"),
                    // No source named, or only some shut out: any
                    // source the filter lets send may be the described
                    // one.
                    _ => checks::Source::Unnamed,
                },
            };
            // A source the description does not name is not its stream:
            // it is compared with the description, and does not make
            // the described one present.
            let described = index.map(|i| {
                matched[i] |= source != checks::Source::Other;
                &self.descriptions[i]
            });
            // Beside a stream that can be the described one, only the
            // others that can be count: any source the filter names may
            // take over from another, and one it does not name, or
            // shuts out, does not stand in for it.
            let others = || {
                spans
                    .get(&(key.destination, key.port))
                    .into_iter()
                    .flatten()
                    .filter(move |(whose, _, _)| {
                        whose != key
                            && (live
                                || source == checks::Source::Other
                                || index.is_none_or(|i| lets(i, whose.source)))
                    })
            };
            let replaced = others().any(|(_, began, _)| follows(stream.last_ns, *began));
            let took_over =
                stream.carried || others().any(|(_, _, ended)| follows(*ended, stream.first_ns));
            // Another source was sending there when this one began, or
            // when it stopped: the address was not without a stream.
            let at = |when: i64| others().any(|(_, began, ended)| *began < when && *ended > when);
            let beside = (at(stream.first_ns), at(stream.last_ns));
            judged.push(checks::stream_report(
                stream.measures(self.clock_of(key).as_ref()),
                described,
                &self.ptp,
                &options,
                &checks::Place {
                    first_ns: capture.first_ns,
                    last_ns: capture.last_ns,
                    replaced,
                    took_over,
                    beside,
                    source,
                    leg: stream.pair.is_some(),
                },
            ));
        }
        if judged.len() > most {
            let mut rank: Vec<usize> = (0..judged.len()).collect();
            rank.sort_by_key(|i| {
                let s = &judged[*i];
                (
                    core::cmp::Reverse(verdict::worst(&s.verdicts)),
                    core::cmp::Reverse(s.measures.packets),
                    *i,
                )
            });
            let mut listed = vec![false; judged.len()];
            for i in &rank[..most] {
                listed[*i] = true;
            }
            capture.streams_not_reported = (judged.len() - most) as u64;
            let mut listed = listed.into_iter();
            judged.retain(|_| listed.next().unwrap_or(false));
        }
        let streams = judged;
        capture.other_udp += followed - capture.rtp;
        let ptp = self.ptp.reports();
        capture.ptp = ptp
            .iter()
            .map(|d| {
                let m = &d.messages;
                m.announce
                    + m.sync
                    + m.follow_up
                    + m.delay_req
                    + m.delay_resp
                    + m.pdelay_req
                    + m.pdelay_resp
                    + m.pdelay_resp_follow_up
                    + m.signaling
                    + m.management
                    + m.other
            })
            .sum();
        capture.ptp_unreadable = self.ptp.unreadable;
        let capture_verdicts = self.capture_verdicts(&capture, &matched);
        Report {
            schema: SCHEMA,
            worst: Level::NotMeasured,
            outcome: Outcome::NotJudged,
            not_judged: Vec::new(),
            checks_not_made: Vec::new(),
            capture,
            capture_verdicts,
            streams,
            redundant: self.pairs.iter().map(Pair::report).collect(),
            ptp,
            descriptions_unmatched: self
                .descriptions
                .iter()
                .zip(&matched)
                .filter(|(_, m)| !**m)
                .map(|(d, _)| d.info.name.clone())
                .collect(),
        }
        .finish()
    }
}
