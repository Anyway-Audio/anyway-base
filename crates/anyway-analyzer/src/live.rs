// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Measuring a stream a program is receiving, as it runs.
//!
//! The receiver gives a [`Record`] of each packet to a [`TapWriter`]:
//! a fixed number of words into a ring of atomics, with no lock, no
//! allocation and no wait, so it may be done on the thread that reads
//! the socket. When the ring is full the record is dropped and counted.
//! Another thread, at any pace, calls [`LiveAnalyzer::poll`], which
//! takes the records out and measures them, and [`LiveAnalyzer::report`]
//! for a rolling report: the last whole window, the window still
//! filling, and totals since the start.
//!
//! Memory is bound: the ring, and one [`Analyzer`] of one stream (or one
//! pair) at a time, begun again at each window.
//!
//! A window in which the tap dropped records is not judged: what the
//! tap missed is not what the network lost.

use alloc::sync::Arc;
#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::cell::Cell;
use core::fmt;
use core::marker::PhantomData;
use core::net::IpAddr;
use core::sync::atomic::{AtomicU32, Ordering};

use anyway_stream_proto::rtp::RtpHeader;
use anyway_stream_proto::sdp::SdpError;
use serde::{Deserialize, Serialize};

use crate::{Analyzer, Datagram, Level, Options, Report, StreamReport, Verdict};

/// The version of [`LiveReport`]'s shape.
pub const LIVE_SCHEMA: u32 = 2;
/// How long after a window ends it is judged, at most: packets that
/// come late for it in that time are counted in it.
pub const GRACE_NS: i64 = 500_000_000;
/// How long a leg may have no packet before it fails. This tool's own
/// bound: no standard gives one.
pub const SILENCE_NS: i64 = 1_000_000_000;
/// The check of whether packets are coming on a leg.
pub const LIVE_ARRIVAL: &str = "live_arrival";
/// The most streams reported one by one for each leg.
const STREAMS_A_LEG: usize = 4;
/// The window when [`LiveOptions::window_ns`] is not over 0: 10 s.
pub const WINDOW_NS: i64 = 10_000_000_000;
/// The words of a ring a [`Record`] takes.
const WORDS: usize = 8;

/// What stamped a packet's arrival.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stamp {
    /// The program, when it read the packet.
    #[default]
    User,
    /// The kernel, when the packet reached the socket.
    Kernel,
    /// The network card.
    Hardware,
}

/// One received RTP packet: what the measurements need of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Record {
    /// When it arrived, in nanoseconds on the receiver's clock.
    pub arrival_ns: i64,
    /// What stamped that time.
    pub stamp: Stamp,
    /// Which leg it came on: an index into the legs given to
    /// [`LiveAnalyzer::new`] (0 for a stream with one).
    pub leg: u8,
    /// The RTP sequence number.
    pub sequence: u16,
    /// The RTP timestamp.
    pub timestamp: u32,
    /// The synchronisation source.
    pub ssrc: u32,
    /// The payload type (7 bits).
    pub payload_type: u8,
    /// The marker bit.
    pub marker: bool,
    /// The payload's length in bytes.
    pub payload_len: u16,
    /// A hash of the payload ([`payload_hash`]), by which the legs of a
    /// redundant pair are known to carry the same packets; 0 on every
    /// packet where it is not taken.
    pub payload_hash: u32,
    /// The DSCP the packet came with, where the socket gives it.
    pub dscp: Option<u8>,
    /// The time to live it came with, where the socket gives it.
    pub ttl: Option<u8>,
    /// `arrival_ns` is PTP time: the receiver has brought its stamp to
    /// the time of the leader the stream's clock follows. RTP timestamps
    /// are then held against it. When this changes from one record to
    /// the next (the receiver locked, or lost its lock), a new window
    /// begins: times on two clocks are not measured together.
    pub on_ptp: bool,
}

impl Record {
    fn words(&self) -> [u32; WORDS] {
        let arrival = self.arrival_ns as u64;
        let stamp = match self.stamp {
            Stamp::User => 0u32,
            Stamp::Kernel => 1,
            Stamp::Hardware => 2,
        };
        [
            arrival as u32,
            (arrival >> 32) as u32,
            self.timestamp,
            self.ssrc,
            self.payload_hash,
            u32::from(self.sequence) | u32::from(self.payload_len) << 16,
            u32::from(self.payload_type & 0x7f)
                | u32::from(self.marker) << 7
                | u32::from(self.leg) << 8
                | stamp << 16
                | u32::from(self.dscp.is_some()) << 18
                | u32::from(self.ttl.is_some()) << 19
                | u32::from(self.on_ptp) << 21,
            u32::from(self.dscp.unwrap_or(0)) | u32::from(self.ttl.unwrap_or(0)) << 8,
        ]
    }

    /// The record, and whether the writer dropped records before it.
    fn from_words(w: [u32; WORDS]) -> (Record, bool) {
        let record = Record {
            arrival_ns: (u64::from(w[0]) | u64::from(w[1]) << 32) as i64,
            stamp: match (w[6] >> 16) & 3 {
                1 => Stamp::Kernel,
                2 => Stamp::Hardware,
                _ => Stamp::User,
            },
            leg: (w[6] >> 8) as u8,
            sequence: w[5] as u16,
            timestamp: w[2],
            ssrc: w[3],
            payload_type: (w[6] & 0x7f) as u8,
            marker: w[6] & 0x80 != 0,
            payload_len: (w[5] >> 16) as u16,
            payload_hash: w[4],
            dscp: (w[6] & 1 << 18 != 0).then_some(w[7] as u8),
            ttl: (w[6] & 1 << 19 != 0).then_some((w[7] >> 8) as u8),
            on_ptp: w[6] & 1 << 21 != 0,
        };
        (record, w[6] & GAP != 0)
    }
}

/// The bit of a record's seventh word that says records were dropped
/// before it.
const GAP: u32 = 1 << 20;

/// The hash of a payload that [`Record::payload_hash`] holds (FNV-1a, 32
/// bits): the one the analyzer takes of a captured packet.
pub fn payload_hash(payload: &[u8]) -> u32 {
    crate::stream::payload_hash(payload)
}

struct Shared {
    words: Box<[AtomicU32]>,
    /// Records written, by the writer alone.
    head: AtomicU32,
    /// Records read, by the reader alone.
    tail: AtomicU32,
    /// Records dropped since the reader last asked.
    missed: AtomicU32,
    mask: u32,
}

/// A ring for `capacity` records (rounded up to a power of two, 2 at
/// least), 32 bytes each: the end a receiver writes to and the end a
/// [`LiveAnalyzer`] reads. This allocates; nothing after it does.
pub fn tap(capacity: usize) -> (TapWriter, TapReader) {
    let capacity = capacity.clamp(2, 1 << 24).next_power_of_two();
    let shared = Arc::new(Shared {
        words: (0..capacity * WORDS).map(|_| AtomicU32::new(0)).collect(),
        head: AtomicU32::new(0),
        tail: AtomicU32::new(0),
        missed: AtomicU32::new(0),
        mask: capacity as u32 - 1,
    });
    (
        TapWriter {
            shared: shared.clone(),
            dropped: Cell::new(false),
            one_thread: PhantomData,
        },
        TapReader { shared },
    )
}

/// The receiver's end of a [`tap`]. It may be moved to another thread,
/// and is used by one at a time.
pub struct TapWriter {
    shared: Arc<Shared>,
    /// Records were dropped since the last one written.
    dropped: Cell<bool>,
    one_thread: PhantomData<Cell<()>>,
}

impl fmt::Debug for TapWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TapWriter")
    }
}

impl TapWriter {
    /// Whether the reading end was dropped: nothing will ever take what
    /// is written, so the receiver may stop making records and drop
    /// this end. One load of the shared count, no lock: it may be asked
    /// at every packet.
    pub fn reader_gone(&self) -> bool {
        Arc::strong_count(&self.shared) == 1
    }

    /// Writes one record, or drops and counts it when the ring is full
    /// (false). Never waits, locks or allocates: 8 stores and 3 loads.
    pub fn push(&self, record: &Record) -> bool {
        let s = &*self.shared;
        let head = s.head.load(Ordering::Relaxed);
        if head.wrapping_sub(s.tail.load(Ordering::Acquire)) > s.mask {
            s.missed.fetch_add(1, Ordering::Relaxed);
            self.dropped.set(true);
            return false;
        }
        let mut words = record.words();
        if self.dropped.replace(false) {
            words[6] |= GAP;
        }
        let at = (head & s.mask) as usize * WORDS;
        for (slot, word) in s.words[at..at + WORDS].iter().zip(words) {
            slot.store(word, Ordering::Relaxed);
        }
        s.head.store(head.wrapping_add(1), Ordering::Release);
        true
    }
}

/// The measuring end of a [`tap`].
pub struct TapReader {
    shared: Arc<Shared>,
}

impl fmt::Debug for TapReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TapReader")
    }
}

impl TapReader {
    /// The oldest record not yet read.
    pub fn pop(&mut self) -> Option<Record> {
        self.pop_marked().map(|(record, _)| record)
    }

    fn pop_marked(&mut self) -> Option<(Record, bool)> {
        let s = &*self.shared;
        let tail = s.tail.load(Ordering::Relaxed);
        if tail == s.head.load(Ordering::Acquire) {
            return None;
        }
        let at = (tail & s.mask) as usize * WORDS;
        let mut words = [0u32; WORDS];
        for (word, slot) in words.iter_mut().zip(&s.words[at..at + WORDS]) {
            *word = slot.load(Ordering::Relaxed);
        }
        s.tail.store(tail.wrapping_add(1), Ordering::Release);
        Some(Record::from_words(words))
    }

    /// How many records the writer dropped since this was last asked.
    pub fn take_missed(&mut self) -> u64 {
        u64::from(self.shared.missed.swap(0, Ordering::Relaxed))
    }
}

/// One leg of the stream measured: where its packets come from and go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveLeg {
    /// The sender's address.
    pub source: IpAddr,
    /// The address the packets are sent to.
    pub destination: IpAddr,
    /// The UDP port they are sent to.
    pub port: u16,
}

/// How a [`LiveAnalyzer`] measures.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LiveOptions {
    /// The length of a window; [`WINDOW_NS`] when not over 0. A window
    /// under 2 s holds no whole second for `sender_timing` to pass on.
    pub window_ns: i64,
    /// The analyzer's own options. `capture_clock` says what the
    /// records' arrival times are when they do not say themselves
    /// ([`Record::on_ptp`]): [`crate::CaptureClock::Utc`] for a wall
    /// clock that NTP or PTP keeps.
    pub analyzer: Options,
}

/// Counts since a [`LiveAnalyzer`] began.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LiveTotals {
    /// Whole windows judged.
    pub windows: u64,
    /// Of those, the ones that failed: a verdict failed, or a leg had
    /// no packet in it or none for more than [`SILENCE_NS`] before its
    /// end.
    pub windows_failed: u64,
    /// Of those, the ones whose worst verdict was a warning.
    pub windows_warned: u64,
    /// Windows not judged because the tap dropped records in them.
    pub windows_discarded: u64,
    /// Records the tap dropped (the reader fell behind): not packets the
    /// network lost.
    pub records_missed: u64,
    /// Packets measured.
    pub packets: u64,
    /// Packets lost, in the judged windows, the one being closed and
    /// the one filling; on each leg of a pair, added up.
    pub lost: u64,
    /// Packets out of order, likewise.
    pub reordered: u64,
    /// Packets that came twice, likewise.
    pub duplicates: u64,
    /// Breaks of a stream's own (a sender that began again, a clock
    /// that went backwards), likewise.
    pub discontinuities: u64,
    /// The largest TS-DF of any whole second, in nanoseconds.
    pub ts_df_max_ns: u64,
    /// The most serious of: every judged window's worst verdict, a
    /// failure in the window being closed or the one filling, and a
    /// leg with no packet ([`LiveReport::legs`]). A window not judged
    /// adds nothing to it: see `windows_discarded`, and `windows` for
    /// whether any was judged at all.
    pub worst: Level,
}

/// One leg as of the last poll.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LegReport {
    /// The leg.
    pub leg: LiveLeg,
    /// Its packets since the start.
    pub packets: u64,
    /// How long since its last packet was taken from the tap, to the
    /// poll's precision; none when none ever came.
    pub silent_ns: Option<i64>,
    /// Whether packets are coming on it (`live_arrival`): a failure
    /// when none has come for [`SILENCE_NS`], this tool's own bound.
    pub verdict: Verdict,
}

/// A window that has closed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct WindowSummary {
    /// Its number, the first window being 1.
    pub number: u64,
    /// Whether it was judged. A window the tap dropped records in is
    /// not: its `worst` is [`Level::NotMeasured`], which is not a pass.
    pub judged: bool,
    /// Its worst verdict; a failure when a leg had no packet in it, or
    /// none for more than [`SILENCE_NS`] before its end.
    pub worst: Level,
    /// Each leg's packets in it.
    pub packets: Vec<u64>,
    /// Packets lost in it, on every leg.
    pub lost: u64,
    /// In words, why it failed for want of packets or was not judged;
    /// empty otherwise.
    pub why: String,
}

/// A rolling report of a stream being received.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LiveReport {
    /// The version of this shape ([`LIVE_SCHEMA`]).
    pub schema: u32,
    /// The length of a window, in nanoseconds.
    pub window_ns: i64,
    /// The last whole window that was judged.
    pub last_window: Option<Report>,
    /// The newest window that closed, judged or not.
    pub last_closed: Option<WindowSummary>,
    /// The window still filling: its figures are of part of a window.
    pub current: Report,
    /// Each leg, as of the last poll.
    pub legs: Vec<LegReport>,
    /// Counts since the start.
    pub totals: LiveTotals,
    /// What this way of measuring does not see, in words: a capture
    /// would.
    pub not_seen: Vec<String>,
}

impl fmt::Display for LiveReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let t = &self.totals;
        writeln!(
            f,
            "Live: {} window(s) of {:.0} s judged ({} failed, {} warned); {} packets, {} lost, {} reordered, {} duplicate; largest TS-DF {:.1} µs",
            t.windows,
            self.window_ns as f64 / 1e9,
            t.windows_failed,
            t.windows_warned,
            t.packets,
            t.lost,
            t.reordered,
            t.duplicates,
            t.ts_df_max_ns as f64 / 1e3,
        )?;
        if t.windows_discarded > 0 {
            writeln!(
                f,
                "  {} window(s) not judged: the tap dropped {} record(s) (this program fell behind; not the network's loss)",
                t.windows_discarded, t.records_missed
            )?;
        }
        if let Some(closed) = &self.last_closed {
            // A window that failed for want of packets, or was not
            // judged, says so in its own words.
            match closed.why.is_empty() {
                true => writeln!(
                    f,
                    "  window {}: {}",
                    closed.number,
                    closed.worst.word().trim()
                )?,
                false => writeln!(f, "  window {}: {}", closed.number, closed.why)?,
            }
        }
        for (n, leg) in self.legs.iter().enumerate() {
            writeln!(
                f,
                "  leg {} ({} to {} port {}): {} {}",
                n + 1,
                leg.leg.source,
                leg.leg.destination,
                leg.leg.port,
                leg.verdict.level.word(),
                leg.verdict.text
            )?;
        }
        for line in &self.not_seen {
            writeln!(f, "  not seen: {line}")?;
        }
        match &self.last_window {
            Some(window) => write!(f, "The last whole window judged:\n{window}"),
            None => write!(f, "No whole window judged yet; so far:\n{}", self.current),
        }
    }
}

/// A window that has ended and waits [`LiveAnalyzer`]'s grace for
/// packets that come late for it.
#[derive(Debug)]
struct Closing {
    analyzer: Analyzer,
    discard: bool,
    packets: Vec<u64>,
    /// How long each leg had been silent when the window ended.
    silent_ns: Vec<i64>,
    /// When it is judged, on the caller's clock.
    until_ns: i64,
}

/// Measures the records of a [`tap`] in windows.
///
/// Windows run on the caller's clock ([`LiveAnalyzer::poll`]'s `now`),
/// not on the records' arrival times: they go on closing when no
/// packet comes, and when the clock the packets are timed on steps.
/// Each stream's place in its numbering, its last packet and its rate
/// are carried from a window to the next, so that a loss between two
/// windows is counted once, in the later one. A window is judged
/// [`GRACE_NS`] after it ends (a quarter of a window when that is
/// less): a packet that comes late for it within that time is counted
/// in it as reordered, as it would have been had the window not ended.
#[derive(Debug)]
pub struct LiveAnalyzer {
    reader: TapReader,
    legs: Vec<LiveLeg>,
    description: Option<String>,
    options: LiveOptions,
    current: Analyzer,
    /// The first poll's time, and the newest's.
    started_ns: Option<i64>,
    now_ns: i64,
    /// When the window filling ends.
    window_end_ns: i64,
    /// The tap dropped records in the window filling.
    discard: bool,
    /// Each leg's packets in the window filling, and since the start;
    /// and the time of the poll that last took one.
    leg_window: Vec<u64>,
    leg_packets: Vec<u64>,
    leg_heard_ns: Vec<Option<i64>>,
    closing: Option<Closing>,
    last: Option<Report>,
    last_closed: Option<WindowSummary>,
    totals: LiveTotals,
    user_stamps: bool,
    dscp_seen: bool,
    ttl_seen: bool,
    /// Whether the newest record was on PTP time ([`Record::on_ptp`]).
    on_ptp: Option<bool>,
    /// Some record was not on PTP time.
    off_ptp_seen: bool,
}

impl LiveAnalyzer {
    /// A measurer of the stream whose packets come on `legs` (one, or
    /// the two of a redundant pair; [`Record::leg`] is an index into
    /// them), held against `description` (SDP text) when there is one.
    pub fn new(
        reader: TapReader,
        legs: &[LiveLeg],
        description: Option<&str>,
        options: LiveOptions,
    ) -> Result<LiveAnalyzer, SdpError> {
        let mut options = options;
        if options.window_ns <= 0 {
            options.window_ns = WINDOW_NS;
        }
        // The stream on each leg, and a sender that begins again with
        // another source identifier or two: whatever else is sent to
        // the leg is counted, not reported one by one.
        options.analyzer.streams_reported = options
            .analyzer
            .streams_reported
            .min(legs.len().max(1) * STREAMS_A_LEG);
        let mut live = LiveAnalyzer {
            reader,
            legs: legs.to_vec(),
            description: description.map(str::to_string),
            options: options.clone(),
            current: Analyzer::new(options.analyzer.clone()),
            started_ns: None,
            now_ns: 0,
            window_end_ns: 0,
            discard: false,
            leg_window: vec![0; legs.len()],
            leg_packets: vec![0; legs.len()],
            leg_heard_ns: vec![None; legs.len()],
            closing: None,
            last: None,
            last_closed: None,
            totals: LiveTotals {
                windows: 0,
                windows_failed: 0,
                windows_warned: 0,
                windows_discarded: 0,
                records_missed: 0,
                packets: 0,
                lost: 0,
                reordered: 0,
                duplicates: 0,
                discontinuities: 0,
                ts_df_max_ns: 0,
                worst: Level::NotMeasured,
            },
            user_stamps: false,
            dscp_seen: false,
            ttl_seen: false,
            on_ptp: None,
            off_ptp_seen: false,
        };
        if let Some(sdp) = description {
            live.current.describe(sdp)?;
        }
        Ok(live)
    }

    /// A new analyzer that knows nothing of the streams so far.
    fn fresh(&self) -> Analyzer {
        let mut analyzer = Analyzer::new(self.options.analyzer.clone());
        if let Some(sdp) = &self.description {
            // It read when this began.
            let _ = analyzer.describe(sdp);
        }
        analyzer
    }

    /// Gives `record` to `analyzer`; returns whether it came late for
    /// a gap of the window before.
    fn feed(analyzer: &mut Analyzer, legs: &[LiveLeg], record: &Record) -> bool {
        let Some(leg) = legs.get(usize::from(record.leg)) else {
            return false;
        };
        let mut datagram = Datagram::new(
            record.arrival_ns,
            (leg.source, 0),
            (leg.destination, leg.port),
            &[],
        );
        datagram.dscp = record.dscp;
        datagram.ttl = record.ttl;
        analyzer.rtp_seen(
            &datagram,
            &RtpHeader {
                marker: record.marker,
                payload_type: record.payload_type,
                sequence: record.sequence,
                timestamp: record.timestamp,
                ssrc: record.ssrc,
            },
            usize::from(record.payload_len),
            record.payload_hash,
            record.on_ptp,
        )
    }

    /// Judges a window that has ended and had its grace, unless the tap
    /// dropped records in it.
    fn judge(&mut self, closing: Closing) {
        let number = self.totals.windows + self.totals.windows_discarded + 1;
        if closing.discard {
            self.totals.windows_discarded += 1;
            self.last_closed = Some(WindowSummary {
                number,
                judged: false,
                worst: Level::NotMeasured,
                packets: closing.packets,
                lost: 0,
                why: "Not judged: the tap dropped records in it (the program that reads the tap fell behind), so what it would show as lost may not have been.".to_string(),
            });
            return;
        }
        let mut report = closing.analyzer.report();
        Self::settle(&mut report, &self.legs, &closing.packets);
        // A stream that ran before, on a leg nothing came on in this
        // window: the window fails for it.
        for stream in &mut report.streams {
            for verdict in &mut stream.verdicts {
                if verdict.check == StreamReport::PACKETS {
                    verdict.level = Level::Fail;
                }
            }
        }
        // A leg nothing came on, or one that fell silent before the
        // window's end: nothing after its last packet was measured.
        let silent: Vec<String> = closing
            .packets
            .iter()
            .zip(&closing.silent_ns)
            .enumerate()
            .filter_map(|(leg, (packets, silent_ns))| match *packets {
                0 => Some(format!("no packet came on leg {} in it", leg + 1)),
                _ if *silent_ns > SILENCE_NS => Some(format!(
                    "no packet came on leg {} for the last {:.1} s of it",
                    leg + 1,
                    *silent_ns as f64 / 1e9
                )),
                _ => None,
            })
            .collect();
        if !silent.is_empty() {
            report.worst = Level::Fail;
        }
        report.worst = report
            .streams
            .iter()
            .map(|s| crate::verdict::worst(&s.verdicts))
            .fold(report.worst, Level::max);
        let sums = Sums::of(&report);
        let t = &mut self.totals;
        t.windows += 1;
        t.windows_failed += u64::from(report.worst == Level::Fail);
        t.windows_warned += u64::from(report.worst == Level::Warn);
        t.lost += sums.lost;
        t.reordered += sums.reordered;
        t.duplicates += sums.duplicates;
        t.discontinuities += sums.discontinuities;
        t.ts_df_max_ns = t.ts_df_max_ns.max(sums.ts_df_max_ns);
        t.worst = t.worst.max(report.worst);
        self.last_closed = Some(WindowSummary {
            number,
            judged: true,
            worst: report.worst,
            packets: closing.packets,
            lost: sums.lost,
            why: match silent.is_empty() {
                true => String::new(),
                false => format!("Failed: {}.", silent.join("; ")),
            },
        });
        self.last = Some(report);
    }

    /// Takes out of a window's report the streams that sent nothing in
    /// it though their leg had packets: another source that stopped,
    /// or the sender before it began again. A stream with no packet on
    /// a leg with none stays, to be said silent.
    fn settle(report: &mut Report, legs: &[LiveLeg], packets: &[u64]) {
        report.streams.retain(|stream| {
            let m = &stream.measures;
            m.packets > 0
                || !legs.iter().zip(packets).any(|(leg, packets)| {
                    *packets > 0
                        && (leg.source, leg.destination, leg.port)
                            == (m.source, m.destination, m.port)
                })
        });
    }

    /// Takes every record waiting in the tap and measures it, and ends
    /// the windows whose time has come. Returns how many records there
    /// were.
    ///
    /// `now_ns` is the caller's own steady clock (any that only runs
    /// forward; it need not be the clock the records are timed on): it
    /// is what ends windows and tells how long a leg has been silent,
    /// so that both go on when no packet comes. To be called a few
    /// times a second at least, and more often than the tap fills: a
    /// tap of 4096 records holds 4 s of a stream of 1 ms packets. A
    /// window ends at the first poll at or after its time.
    pub fn poll(&mut self, now_ns: i64) -> usize {
        if self.started_ns.is_none() {
            self.started_ns = Some(now_ns);
            self.window_end_ns = now_ns.saturating_add(self.options.window_ns);
        }
        let now_ns = now_ns.max(self.now_ns);
        self.now_ns = now_ns;
        let mut taken = 0;
        while let Some((record, gap)) = self.reader.pop_marked() {
            taken += 1;
            if gap {
                self.dropped();
            }
            let leg = usize::from(record.leg);
            if leg >= self.legs.len() {
                continue;
            }
            if self
                .on_ptp
                .replace(record.on_ptp)
                .is_some_and(|was| was != record.on_ptp)
            {
                // The receiver's times change clock here: nothing is
                // timed across the change. The numbering goes on.
                self.current.clock_changed();
            }
            if Self::feed(&mut self.current, &self.legs, &record)
                && let Some(closing) = &mut self.closing
            {
                // Late for a gap of the window being closed: counted
                // there as reordered, as if that window had not ended.
                Self::feed(&mut closing.analyzer, &self.legs, &record);
            }
            self.leg_window[leg] += 1;
            self.leg_packets[leg] += 1;
            self.leg_heard_ns[leg] = Some(now_ns);
            self.totals.packets += 1;
            self.user_stamps |= record.stamp == Stamp::User;
            self.dscp_seen |= record.dscp.is_some();
            self.ttl_seen |= record.ttl.is_some();
            self.off_ptp_seen |= !record.on_ptp;
        }
        let missed = self.reader.take_missed();
        if missed > 0 {
            // The record that says where they were dropped has yet to
            // come, and may come after this window has ended.
            self.totals.records_missed += missed;
            self.dropped();
        }
        if self.closing.as_ref().is_some_and(|c| now_ns >= c.until_ns)
            && let Some(closing) = self.closing.take()
        {
            self.judge(closing);
        }
        if now_ns >= self.window_end_ns {
            if let Some(closing) = self.closing.take() {
                self.judge(closing);
            }
            let next = self.current.next_window();
            let grace = GRACE_NS.min(self.options.window_ns / 4);
            self.closing = Some(Closing {
                analyzer: core::mem::replace(&mut self.current, next),
                discard: core::mem::take(&mut self.discard),
                packets: core::mem::replace(&mut self.leg_window, vec![0; self.legs.len()]),
                silent_ns: self
                    .leg_heard_ns
                    .iter()
                    .map(|heard| heard.map_or(i64::MAX, |heard| now_ns.saturating_sub(heard)))
                    .collect(),
                until_ns: now_ns.saturating_add(grace),
            });
            self.window_end_ns = match self.window_end_ns.saturating_add(self.options.window_ns) {
                // Polled too seldom to keep step: begin from now.
                end if end <= now_ns => now_ns.saturating_add(self.options.window_ns),
                end => end,
            };
        }
        taken
    }

    /// Records were dropped before the next one: the window they fell
    /// in is not judged, nor the one being closed (a packet late for it
    /// may be among them), and nothing is measured across the hole.
    fn dropped(&mut self) {
        self.discard = true;
        if let Some(closing) = &mut self.closing {
            closing.discard = true;
        }
        self.current = self.fresh();
        self.on_ptp = None;
    }

    /// The rolling report, as of the last [`LiveAnalyzer::poll`].
    pub fn report(&self) -> LiveReport {
        let mut current = self.current.report();
        Self::settle(&mut current, &self.legs, &self.leg_window);
        let mut totals = self.totals;
        let closing = self
            .closing
            .as_ref()
            .filter(|c| !c.discard)
            .map(|c| c.analyzer.report());
        for (report, part) in [(closing.as_ref(), false), (Some(&current), self.discard)] {
            let Some(report) = report.filter(|_| !part) else {
                continue;
            };
            let sums = Sums::of(report);
            totals.lost += sums.lost;
            totals.reordered += sums.reordered;
            totals.duplicates += sums.duplicates;
            totals.discontinuities += sums.discontinuities;
            totals.ts_df_max_ns = totals.ts_df_max_ns.max(sums.ts_df_max_ns);
            // Of a window not yet judged only a failure is taken: what
            // is not yet measured in it says nothing.
            if report.worst == Level::Fail {
                totals.worst = Level::Fail;
            }
        }
        let legs: Vec<LegReport> = self
            .legs
            .iter()
            .enumerate()
            .map(|(n, leg)| self.leg(n, leg))
            .collect();
        totals.worst = legs
            .iter()
            .map(|leg| leg.verdict.level)
            .filter(|level| *level == Level::Fail)
            .fold(totals.worst, Level::max);
        let mut not_seen = vec![
            "PTP messages: the receiver's socket gets only the stream's packets, so no leader, path delay or other host's PTP is measured; RTP timestamps are held against the receiver's own clock, and only when it is said to be PTP time.".to_string(),
            "VLAN tags: a socket does not show them.".to_string(),
            "Packets the socket did not take (other sources, other ports), and every other stream.".to_string(),
        ];
        if !self.dscp_seen {
            not_seen.push(
                "DSCP: no record carried it (the receiver did not ask its socket for it, or the system has no way to give it).".to_string(),
            );
        }
        if !self.ttl_seen {
            not_seen.push(
                "The time to live: no record carried it (the receiver did not ask its socket for it, or the system has no way to give it).".to_string(),
            );
        }
        if self.off_ptp_seen && self.options.analyzer.capture_clock == crate::CaptureClock::Unknown
        {
            not_seen.push(
                "Arrival less RTP timestamp, while the receiver's times were not on PTP time (it was not locked to the leader, or does not follow one)."
                    .to_string(),
            );
        }
        if self.user_stamps {
            not_seen.push(
                "When packets reached the machine: some arrival times are when the program read them, so the timing figures hold the program's own scheduling."
                    .to_string(),
            );
        }
        LiveReport {
            schema: LIVE_SCHEMA,
            window_ns: self.options.window_ns,
            last_window: self.last.clone(),
            last_closed: self.last_closed.clone(),
            current,
            legs,
            totals,
            not_seen,
        }
    }

    /// Leg `n` as of the last poll.
    fn leg(&self, n: usize, leg: &LiveLeg) -> LegReport {
        let seconds = |ns: i64| ns as f64 / 1e9;
        let silent_ns = self.leg_heard_ns[n].map(|heard| self.now_ns.saturating_sub(heard));
        let waited = self
            .now_ns
            .saturating_sub(self.started_ns.unwrap_or(self.now_ns));
        let (level, text) = match silent_ns {
            Some(silent) if silent > SILENCE_NS => (
                Level::Fail,
                format!(
                    "No packet has come on this leg for {:.1} s ({} before that). Over {:.0} s fails: that bound is this tool's own.",
                    seconds(silent),
                    self.leg_packets[n],
                    seconds(SILENCE_NS),
                ),
            ),
            Some(_) => (
                Level::Pass,
                format!(
                    "Packets are coming on this leg: {} so far.",
                    self.leg_packets[n]
                ),
            ),
            None if waited > SILENCE_NS => (
                Level::Fail,
                format!(
                    "No packet has come on this leg in the {:.1} s since measuring began. Over {:.0} s fails: that bound is this tool's own.",
                    seconds(waited),
                    seconds(SILENCE_NS),
                ),
            ),
            None => (
                Level::NotMeasured,
                "No packet has come on this leg yet.".to_string(),
            ),
        };
        let mut verdict = Verdict::new(LIVE_ARRIVAL, level, &[], text);
        verdict.own_bound = true;
        LegReport {
            leg: *leg,
            packets: self.leg_packets[n],
            silent_ns,
            verdict,
        }
    }
}

/// What a window's report adds to the totals.
struct Sums {
    lost: u64,
    reordered: u64,
    duplicates: u64,
    discontinuities: u64,
    ts_df_max_ns: u64,
}

impl Sums {
    fn of(report: &Report) -> Sums {
        let mut sums = Sums {
            lost: 0,
            reordered: 0,
            duplicates: 0,
            discontinuities: 0,
            ts_df_max_ns: 0,
        };
        for stream in &report.streams {
            let m = &stream.measures;
            sums.lost += m.sequence.lost;
            sums.reordered += m.sequence.reordered;
            sums.duplicates += m.sequence.duplicates;
            sums.discontinuities += m.discontinuities;
            if let Some(ts_df) = &m.ts_df {
                sums.ts_df_max_ns = sums.ts_df_max_ns.max(ts_df.max_ns);
            }
        }
        sums
    }
}
