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

use crate::{Analyzer, Datagram, Level, Options, Report};

/// The version of [`LiveReport`]'s shape.
pub const LIVE_SCHEMA: u32 = 1;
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leg {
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
    /// The length of a window on the receiver's clock; [`WINDOW_NS`]
    /// when not over 0. A window under 2 s holds no whole second for
    /// `sender_timing` to pass on.
    pub window_ns: i64,
    /// The analyzer's own options. `capture_clock` says what the
    /// records' arrival times are: [`crate::CaptureClock::Ptp`] when
    /// the receiver stamps on a clock that follows the stream's PTP
    /// leader, which is what lets RTP timestamps be held against it.
    pub analyzer: Options,
}

/// Counts since a [`LiveAnalyzer`] began.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LiveTotals {
    /// Whole windows judged.
    pub windows: u64,
    /// Of those, the ones whose worst verdict was a fail.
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
    /// Packets lost, in the judged windows and the one filling; on each
    /// leg of a pair, added up.
    pub lost: u64,
    /// Packets out of order, likewise.
    pub reordered: u64,
    /// Packets that came twice, likewise.
    pub duplicates: u64,
    /// Restarts of the sender and steps of the receiver's clock,
    /// likewise.
    pub discontinuities: u64,
    /// The largest TS-DF of any whole second, in nanoseconds.
    pub ts_df_max_ns: u64,
    /// The most serious verdict of any judged window or of the one
    /// filling.
    pub worst: Level,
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
    /// The window still filling: its figures are of part of a window.
    /// It begins with the last packet of the window before, so that a
    /// loss between two windows is in the later one.
    pub current: Report,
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
        for line in &self.not_seen {
            writeln!(f, "  not seen: {line}")?;
        }
        match &self.last_window {
            Some(window) => write!(f, "The last whole window:\n{window}"),
            None => write!(f, "No whole window yet; so far:\n{}", self.current),
        }
    }
}

/// Measures the records of a [`tap`] in windows.
#[derive(Debug)]
pub struct LiveAnalyzer {
    reader: TapReader,
    legs: Vec<Leg>,
    description: Option<String>,
    options: LiveOptions,
    current: Analyzer,
    /// When the window filling ends; none before the first record.
    window_end: Option<i64>,
    /// The tap dropped records in the window filling.
    discard: bool,
    /// Each leg's last record of the window filling.
    carried: Vec<Option<Record>>,
    last: Option<Report>,
    totals: LiveTotals,
    user_stamps: bool,
    dscp_seen: bool,
    ttl_seen: bool,
    /// The window filling holds records on PTP time ([`Record::on_ptp`]).
    on_ptp: bool,
    /// Some record was not on PTP time.
    off_ptp_seen: bool,
}

impl LiveAnalyzer {
    /// A measurer of the stream whose packets come on `legs` (one, or
    /// the two of a redundant pair; [`Record::leg`] is an index into
    /// them), held against `description` (SDP text) when there is one.
    pub fn new(
        reader: TapReader,
        legs: &[Leg],
        description: Option<&str>,
        options: LiveOptions,
    ) -> Result<LiveAnalyzer, SdpError> {
        let mut options = options;
        if options.window_ns <= 0 {
            options.window_ns = WINDOW_NS;
        }
        let mut live = LiveAnalyzer {
            reader,
            legs: legs.to_vec(),
            description: description.map(str::to_string),
            options: options.clone(),
            current: Analyzer::new(options.analyzer.clone()),
            window_end: None,
            discard: false,
            carried: vec![None; legs.len()],
            last: None,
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
            on_ptp: false,
            off_ptp_seen: false,
        };
        if let Some(sdp) = description {
            live.current.describe(sdp)?;
        }
        Ok(live)
    }

    /// A new analyzer for the next window.
    fn fresh(&self) -> Analyzer {
        let mut options = self.options.analyzer.clone();
        if self.on_ptp {
            options.capture_clock = crate::CaptureClock::Ptp;
        }
        let mut analyzer = Analyzer::new(options);
        if let Some(sdp) = &self.description {
            // It read when this began.
            let _ = analyzer.describe(sdp);
        }
        analyzer
    }

    fn feed(analyzer: &mut Analyzer, legs: &[Leg], record: &Record) {
        let Some(leg) = legs.get(usize::from(record.leg)) else {
            return;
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
        );
    }

    /// Ends the window filling: judged, unless the tap dropped records
    /// in it.
    fn close(&mut self) {
        if self.discard {
            self.totals.windows_discarded += 1;
        } else {
            let report = self.current.report();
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
            self.last = Some(report);
        }
        self.discard = false;
    }

    /// Takes every record waiting in the tap and measures it. Returns
    /// how many there were. To be called more often than the tap fills:
    /// a tap of 4096 records holds 4 s of a stream of 1 ms packets.
    pub fn poll(&mut self) -> usize {
        let mut taken = 0;
        while let Some((record, gap)) = self.reader.pop_marked() {
            taken += 1;
            if usize::from(record.leg) >= self.legs.len() {
                continue;
            }
            let ends = self.window_end.is_some_and(|end| record.arrival_ns >= end);
            if record.on_ptp != self.on_ptp {
                // The receiver's times change clock here: the window
                // ends, and the next begins with nothing carried over.
                if self.window_end.is_some() {
                    self.close();
                }
                self.on_ptp = record.on_ptp;
                self.current = self.fresh();
                self.carried.iter_mut().for_each(|c| *c = None);
                self.window_end = None;
            } else if gap {
                // Records were dropped between the last one and this:
                // the window they fell in is not judged, and nothing is
                // measured across the hole.
                self.discard = true;
                if ends {
                    self.close();
                }
                self.current = self.fresh();
                self.carried.iter_mut().for_each(|c| *c = None);
            } else if ends {
                self.close();
                self.current = self.fresh();
                // The window begins with each leg's last packet of the
                // one before: a loss between the two is then seen.
                for carried in self.carried.iter_mut().filter_map(Option::take) {
                    Self::feed(&mut self.current, &self.legs, &carried);
                }
            }
            if ends || self.window_end.is_none() {
                self.window_end = Some(record.arrival_ns.saturating_add(self.options.window_ns));
            }
            Self::feed(&mut self.current, &self.legs, &record);
            self.carried[usize::from(record.leg)] = Some(record);
            self.totals.packets += 1;
            self.user_stamps |= record.stamp == Stamp::User;
            self.dscp_seen |= record.dscp.is_some();
            self.ttl_seen |= record.ttl.is_some();
            self.off_ptp_seen |= !record.on_ptp;
        }
        let missed = self.reader.take_missed();
        self.totals.records_missed += missed;
        taken
    }

    /// The rolling report, as of the last [`LiveAnalyzer::poll`].
    pub fn report(&self) -> LiveReport {
        let current = self.current.report();
        let mut totals = self.totals;
        if !self.discard {
            let sums = Sums::of(&current);
            totals.lost += sums.lost;
            totals.reordered += sums.reordered;
            totals.duplicates += sums.duplicates;
            totals.discontinuities += sums.discontinuities;
            totals.ts_df_max_ns = totals.ts_df_max_ns.max(sums.ts_df_max_ns);
            // Of a part window only a failure is taken: what is not yet
            // measured in it says nothing.
            if current.worst == Level::Fail {
                totals.worst = Level::Fail;
            }
        }
        let mut not_seen = vec![
            "PTP messages: the receiver's socket gets only the stream's packets, so no leader, path delay or other host's PTP is measured; RTP timestamps are held against the receiver's own clock, and only when it is said to be PTP time.".to_string(),
            "VLAN tags: a socket does not show them.".to_string(),
            "Packets the socket did not take (other sources, other ports), and every other stream.".to_string(),
        ];
        if !self.dscp_seen {
            not_seen.push("DSCP: this platform's socket did not give it.".to_string());
        }
        if !self.ttl_seen {
            not_seen.push("The time to live: this platform's socket did not give it.".to_string());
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
            current,
            totals,
            not_seen,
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
