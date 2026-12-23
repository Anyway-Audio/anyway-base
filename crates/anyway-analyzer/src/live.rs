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

use crate::{
    Analyzer, Datagram, Judgement, Level, Options, Outcome, Report, Seen, StreamReport, Verdict,
};

/// The version of [`LiveReport`]'s shape.
pub const LIVE_SCHEMA: u32 = 3;
/// How long after a window ends it is judged, at most: packets that
/// come late for it in that time are counted in it.
pub const GRACE_NS: i64 = 500_000_000;
/// How long a leg may have no packet before it fails. This tool's own
/// bound: no standard gives one.
pub const SILENCE_NS: i64 = 1_000_000_000;
/// How long after a poll the next may come: after longer, the caller
/// was away, and when packets came in that time is not known. The
/// window then open is not judged.
pub const LATE_POLL_NS: i64 = 1_000_000_000;
/// The check of whether packets of a stream are coming on a leg now.
pub const LIVE_ARRIVAL: &str = "live_arrival";
/// The check, of a window, that no leg was without packets of a stream
/// for more than [`SILENCE_NS`].
pub const LIVE_SILENCE: &str = "live_silence";
/// The check, of a window, that the stream's source identifier did not
/// change on a leg.
pub const LIVE_SOURCE: &str = "live_source_changed";
/// The entry of [`LiveReport::checks_not_made`] that every live report
/// has: a leg is silent once no packet of a stream came for 1 s, so a
/// stop in the run's last second is not seen, and "good" does not say
/// there was none.
pub const LIVE_LAST_SECOND: &str = "the last 1 s of the run: live_silence (a stream or a leg that stopped in it is not seen to have stopped: a stop is seen once no packet came for 1 s)";
/// The check, of a window, that two legs carry the same packets.
pub const LIVE_PAIR: &str = "live_pair";
/// The packets of a stream each of two legs must have had in the
/// window still open before the legs are said not to be a pair in it.
const PAIR_AFTER: u64 = 256;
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
    /// Whole windows judged: good, warned or failed.
    pub windows: u64,
    /// Of those, the ones whose outcome was good.
    pub windows_good: u64,
    /// Of those, the ones that failed: a verdict failed, or a leg had
    /// no packet of a stream for more than [`SILENCE_NS`] in it.
    pub windows_failed: u64,
    /// Of those, the ones whose worst verdict was a warning.
    pub windows_warned: u64,
    /// Windows not judged: the tap dropped records in them, the
    /// analyzer was polled too late or the caller's clock went back
    /// while they were open, or nothing in them could be judged.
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
    /// The longest time any leg had no packet of a stream, in
    /// nanoseconds, to the precision of the polls.
    pub longest_silence_ns: i64,
    /// How many times the source identifier of the stream on a leg
    /// changed, on every leg.
    pub source_changes: u64,
    /// How many times the analyzer was polled more than
    /// [`LATE_POLL_NS`] after the poll before: the window then open is
    /// not judged.
    pub late_polls: u64,
    /// How many times the caller's clock went back between two polls:
    /// the window then open is not judged.
    pub caller_clock_back: u64,
    /// The most serious of: every judged window's worst verdict, a
    /// failure in the window being closed or the one filling, and a
    /// leg with no packet ([`LiveReport::legs`]). A window not judged
    /// adds nothing to it: for one answer take [`LiveReport::outcome`],
    /// which a window not judged keeps from being good.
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
    /// Of those, the packets of a stream that could be followed.
    pub stream_packets: u64,
    /// How long since its last packet of a stream was taken from the
    /// tap, to the polls' precision; none when none ever came.
    pub silent_ns: Option<i64>,
    /// The longest it has had no packet of a stream, since the start.
    pub longest_silence_ns: i64,
    /// How many times the stream's source identifier changed on it.
    pub source_changes: u64,
    /// Whether packets of a stream are coming on it (`live_arrival`): a
    /// failure when none has come for [`SILENCE_NS`], this tool's own
    /// bound.
    pub verdict: Verdict,
}

/// A window that has closed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct WindowSummary {
    /// Its number, the first window being 1.
    pub number: u64,
    /// Whether it was judged. A window that was not has the outcome
    /// "not judged" and the level [`Level::NotMeasured`]: not a pass.
    pub judged: bool,
    /// Its worst verdict.
    pub worst: Level,
    /// What it comes to.
    pub outcome: Outcome,
    /// Each leg's packets in it.
    pub packets: Vec<u64>,
    /// The longest each leg had no packet of a stream in it (a silence
    /// that began before it and ended in it, or still lasts, is whole).
    pub longest_silence_ns: Vec<i64>,
    /// How many times the source identifier changed on each leg in it.
    pub source_changes: Vec<u64>,
    /// Packets lost in it, on every leg.
    pub lost: u64,
    /// In words, why it failed or warned for what the legs showed, or
    /// was not judged; empty otherwise.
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
    /// What the whole comes to as of the last poll, made in one place
    /// ([`Judgement`]): good only when at least one window was judged
    /// good, none failed or warned, every window was judged, and no
    /// leg is silent now. The one answer for a caller that wants one.
    /// Good does not say every check was made: `checks_not_made`.
    ///
    /// It never turns back: what was once shown to it stays shown, so a
    /// failure stays a failure and a warning is never less, to the end
    /// of the run. What the windows not yet judged show is taken as
    /// soon as it has stood for the time a late packet is waited for
    /// (half a second); until then the outcome is "not judged", so a
    /// run that ends in that time is not good either.
    pub outcome: Outcome,
    /// Why the whole is not good though nothing failed or warned, in
    /// words. Empty when there is nothing to say.
    #[serde(default)]
    pub not_judged: Vec<String>,
    /// The checks that could not be made in the last whole window
    /// judged, which leave the outcome as it is and are to be read
    /// beside it ([`Report::checks_not_made`]).
    #[serde(default)]
    pub checks_not_made: Vec<String>,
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
        let made = match self.checks_not_made.len() {
            0 => "every check made".to_string(),
            n => format!(
                "of the checks that were made; {n} check(s) were not made, listed below (those of the last window judged, and what no run shows)"
            ),
        };
        match self.outcome {
            Outcome::Good => writeln!(
                f,
                "Outcome: good, {made}; a stop in the last second is not seen"
            )?,
            Outcome::NotJudged if t.windows == 0 && self.not_judged.is_empty() => writeln!(
                f,
                "Outcome: not judged: no whole window has been judged, which is not a pass"
            )?,
            Outcome::NotJudged => {
                writeln!(f, "Outcome: not judged, which is not a pass:")?;
                for why in &self.not_judged {
                    writeln!(f, "  {why}")?;
                }
            }
            other => writeln!(f, "Outcome: {}; {made}", other.word())?,
        }
        if !self.checks_not_made.is_empty() {
            writeln!(f, "Checks not made:")?;
            for which in &self.checks_not_made {
                writeln!(f, "  {which}")?;
            }
        }
        writeln!(
            f,
            "Live: {} window(s) of {:.0} s judged ({} failed, {} warned); {} packets, {} lost, {} reordered, {} duplicate; largest TS-DF {:.1} µs; longest silence {:.1} s; {} change(s) of source",
            t.windows,
            self.window_ns as f64 / 1e9,
            t.windows_failed,
            t.windows_warned,
            t.packets,
            t.lost,
            t.reordered,
            t.duplicates,
            t.ts_df_max_ns as f64 / 1e3,
            t.longest_silence_ns as f64 / 1e9,
            t.source_changes,
        )?;
        if t.windows_discarded > 0 {
            writeln!(
                f,
                "  {} window(s) not judged: the tap dropped {} record(s) (this program fell behind; not the network's loss), {} late poll(s), {} step(s) back of the caller's clock",
                t.windows_discarded, t.records_missed, t.late_polls, t.caller_clock_back
            )?;
        }
        if let Some(closed) = &self.last_closed {
            // A window that failed for want of packets, or was not
            // judged, says so in its own words.
            match closed.why.is_empty() {
                true => writeln!(f, "  window {}: {}", closed.number, closed.outcome.word())?,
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

/// Why a window is not judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unjudged {
    /// The tap dropped records in it.
    TapDropped,
    /// The analyzer was not polled for this long while it was open.
    LatePoll(i64),
    /// The caller's clock went back while it was open.
    CallerClockBack,
    /// Nothing in it could be judged.
    Nothing,
    /// Its two legs did not carry the same packets, and nothing says
    /// they should.
    NotAPair,
    /// The receiver's times changed clock this many times in it, and
    /// nothing was timed over a whole second on one.
    ClockChanged(u32),
}

impl Unjudged {
    fn why(self) -> String {
        match self {
            Unjudged::TapDropped => "Not judged: the tap dropped records in it (the program that reads the tap fell behind), so what it would show as lost may not have been.".to_string(),
            Unjudged::LatePoll(gap) => format!(
                "Not judged: the analyzer was not polled for {:.1} s while it was open (it is to be polled a few times a second), so when packets came and when none did in that time is not known.",
                gap as f64 / 1e9
            ),
            Unjudged::CallerClockBack => "Not judged: the caller's clock went back while it was open, so how long it lasted is not known.".to_string(),
            Unjudged::Nothing => "Not judged: nothing in it could be judged, or a check the whole cannot be good without could not be made (a stream seen for less than a whole second, say).".to_string(),
            Unjudged::NotAPair => "Not judged: the two legs did not carry the same packets, so they are not a redundant pair, and no description says they should be.".to_string(),
            Unjudged::ClockChanged(times) => format!(
                "Not judged: the receiver's clock changed between PTP time and its own {times} time(s) in it (it lost its leader or found it again), and nothing is timed across a change, so the sender's timing was not measured over a whole second on one clock."
            ),
        }
    }
}

/// What a leg showed in one window.
#[derive(Debug, Clone, Copy, Default)]
struct LegWindow {
    packets: u64,
    stream_packets: u64,
    longest_silence_ns: i64,
    source_changes: u64,
}

/// A leg since the start.
#[derive(Debug, Clone, Copy, Default)]
struct LegState {
    packets: u64,
    stream_packets: u64,
    /// The caller's time at the poll that took its last packet of a
    /// stream, and at the poll before that one: the packet came between.
    heard_ns: Option<i64>,
    heard_after_ns: i64,
    /// That packet's own arrival time, on the packets' clock.
    arrival_ns: i64,
    /// The source identifier of its last packet of a stream.
    ssrc: Option<u32>,
    longest_silence_ns: i64,
    source_changes: u64,
    window: LegWindow,
}

/// A window that has ended and waits [`LiveAnalyzer`]'s grace for
/// packets that come late for it.
#[derive(Debug)]
struct Closing {
    analyzer: Analyzer,
    unjudged: Option<Unjudged>,
    /// How many times the receiver's times changed clock in it.
    clock_changes: u32,
    legs: Vec<LegWindow>,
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
///
/// Nothing reads as good that was not judged: a window begins as "not
/// judged" and is good only by the verdicts of what was seen in it
/// ([`Judgement`]), and the whole is good only when a window was,
/// none failed or warned and every one was judged
/// ([`LiveReport::outcome`]), which never turns back.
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
    /// Why the window filling will not be judged, if it will not.
    unjudged: Option<Unjudged>,
    state: Vec<LegState>,
    closing: Option<Closing>,
    /// Windows closed, judged or not.
    closed: u64,
    /// All that the whole was ever shown: it is only added to, so the
    /// outcome never turns back.
    shown: Judgement,
    /// Since when, on the caller's clock, the windows not yet judged
    /// have shown a warning or worse, and a failure, without a break.
    warned_since: Option<i64>,
    failed_since: Option<i64>,
    /// Since when two legs that both have packets of a stream in the
    /// window filling have not been a pair in it.
    apart_since: Option<i64>,
    /// The windows not yet judged as of the last poll: the one being
    /// closed, when it will be judged, and the one filling.
    view: Option<(Option<Report>, Report)>,
    last: Option<Report>,
    last_closed: Option<WindowSummary>,
    totals: LiveTotals,
    user_stamps: bool,
    dscp_seen: bool,
    ttl_seen: bool,
    /// Whether the newest record was on PTP time ([`Record::on_ptp`]).
    on_ptp: Option<bool>,
    /// How many times it changed in the window filling.
    clock_changes: u32,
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
            unjudged: None,
            state: vec![LegState::default(); legs.len()],
            closing: None,
            closed: 0,
            shown: Judgement::new(),
            warned_since: None,
            failed_since: None,
            apart_since: None,
            view: None,
            last: None,
            last_closed: None,
            totals: LiveTotals {
                windows: 0,
                windows_good: 0,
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
                longest_silence_ns: 0,
                source_changes: 0,
                late_polls: 0,
                caller_clock_back: 0,
                worst: Level::NotMeasured,
            },
            user_stamps: false,
            dscp_seen: false,
            ttl_seen: false,
            on_ptp: None,
            clock_changes: 0,
            off_ptp_seen: false,
        };
        if let Some(sdp) = description {
            live.current.describe(sdp)?;
        }
        for leg in legs {
            live.current.expect((leg.destination, leg.port));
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
        for leg in &self.legs {
            analyzer.expect((leg.destination, leg.port));
        }
        analyzer
    }

    /// Gives `record` to `analyzer`; returns what it was.
    fn feed(analyzer: &mut Analyzer, legs: &[LiveLeg], record: &Record) -> Seen {
        let Some(leg) = legs.get(usize::from(record.leg)) else {
            return Seen::default();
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

    /// Takes out of a window's report the streams that sent nothing in
    /// it though their leg had packets of a stream: another source that
    /// stopped, or the sender before it began again. A stream with no
    /// packet on a leg with none stays, to be said silent.
    fn settle(report: &mut Report, legs: &[LiveLeg], packets: impl Fn(usize) -> u64) {
        report.streams.retain(|stream| {
            let m = &stream.measures;
            m.packets > 0
                || !legs.iter().enumerate().any(|(n, leg)| {
                    packets(n) > 0
                        && (leg.source, leg.destination, leg.port)
                            == (m.source, m.destination, m.port)
                })
        });
    }

    /// A window that is not judged, for `reason`.
    fn not_judged(&mut self, closing: &Closing, reason: Unjudged) {
        // Packets lost are lost whatever the caller's clock did: the
        // numbering does not run on it. Only records the tap dropped
        // make a loss doubtful. So a window that is not judged for the
        // caller's clock still fails for the packets lost in it.
        let lost = match reason {
            Unjudged::LatePoll(_) | Unjudged::CallerClockBack => {
                Sums::of(&closing.analyzer.report()).lost
            }
            _ => 0,
        };
        if lost > 0 {
            self.closed += 1;
            self.shown.part(Outcome::Fail);
            let t = &mut self.totals;
            t.windows += 1;
            t.windows_failed += 1;
            t.lost += lost;
            t.worst = Level::Fail;
            self.last_closed = Some(WindowSummary {
                number: self.closed,
                judged: true,
                worst: Level::Fail,
                outcome: Outcome::Fail,
                packets: closing.legs.iter().map(|l| l.packets).collect(),
                longest_silence_ns: closing.legs.iter().map(|l| l.longest_silence_ns).collect(),
                source_changes: closing.legs.iter().map(|l| l.source_changes).collect(),
                lost,
                why: format!(
                    "Failed: {lost} packet(s) were lost in it, by their numbering. Nothing else of it is judged. {}",
                    reason.why()
                ),
            });
            return;
        }
        self.closed += 1;
        self.totals.windows_discarded += 1;
        self.shown.part(Outcome::NotJudged);
        self.last_closed = Some(WindowSummary {
            number: self.closed,
            judged: false,
            worst: Level::NotMeasured,
            outcome: Outcome::NotJudged,
            packets: closing.legs.iter().map(|l| l.packets).collect(),
            longest_silence_ns: closing.legs.iter().map(|l| l.longest_silence_ns).collect(),
            source_changes: closing.legs.iter().map(|l| l.source_changes).collect(),
            lost: 0,
            why: reason.why(),
        });
    }

    /// Judges a window that has ended and had its grace. What each leg
    /// showed is made verdicts of the window's report, and the report
    /// is judged as every report is ([`Judgement`]): a window is good
    /// only by what was seen in it.
    fn judge(&mut self, closing: Closing) {
        if let Some(reason) = closing.unjudged {
            self.not_judged(&closing, reason);
            return;
        }
        let mut report = closing.analyzer.report();
        Self::settle(&mut report, &self.legs, |n| closing.legs[n].stream_packets);
        // A stream that ran before, on a leg no packet of a stream came
        // on in this window: the window fails for it.
        for stream in &mut report.streams {
            for verdict in &mut stream.verdicts {
                if verdict.check == StreamReport::PACKETS {
                    verdict.level = Level::Fail;
                }
            }
        }
        let own = |check: &str, level: Level, text: String| {
            let mut verdict = Verdict::new(check, level, &[], text);
            verdict.own_bound = true;
            verdict
        };
        let (mut failed, mut warned) = (Vec::new(), Vec::new());
        for (n, leg) in closing.legs.iter().enumerate() {
            let silent = match leg.stream_packets {
                0 if leg.packets > 0 => Some(format!(
                    "no packet of a stream came on leg {} in it ({} packets that follow no stream did)",
                    n + 1,
                    leg.packets
                )),
                0 => Some(format!("no packet of a stream came on leg {} in it", n + 1)),
                _ if leg.longest_silence_ns > SILENCE_NS => Some(format!(
                    "no packet of a stream came on leg {} for {:.1} s within it",
                    n + 1,
                    leg.longest_silence_ns as f64 / 1e9
                )),
                _ => None,
            };
            if let Some(silent) = silent {
                report.capture_verdicts.push(own(
                    LIVE_SILENCE,
                    Level::Fail,
                    format!(
                        "In this window {silent}. Over {:.0} s with none fails: that bound is this tool's own.",
                        SILENCE_NS as f64 / 1e9
                    ),
                ));
                failed.push(silent);
            }
            if leg.source_changes > 0 {
                let changed = format!(
                    "the source identifier of the stream on leg {} changed {} time(s) in it",
                    n + 1,
                    leg.source_changes
                );
                report.capture_verdicts.push(own(
                    LIVE_SOURCE,
                    Level::Warn,
                    format!(
                        "In this window {changed}: the sender began again, or more than one sends to the leg. That this warns is this tool's own choice."
                    ),
                ));
                warned.push(changed);
            }
        }
        // The legs of a redundant pair are to carry the same packets.
        // When they do not and a description says they are one stream
        // sent twice, the report fails for it (`described_pair`); when
        // nothing says so, nothing says what they are: not judged.
        let (mut apart, mut said) = (false, false);
        if self.legs.len() == 2 && closing.legs.iter().all(|leg| leg.stream_packets > 0) {
            let paired = self.paired(&report);
            said = report
                .capture_verdicts
                .iter()
                .any(|v| v.check == "described_pair");
            apart = !paired;
            if apart && !said {
                report.capture_verdicts.push(
                    own(
                        LIVE_PAIR,
                        Level::NotMeasured,
                        "The two legs do not carry the same packets in this window, so they are not the legs of a redundant pair (ST 2022-7), and no description says they should be: what they are to each other is not judged, and neither is the window. That is this tool's own rule.".to_string(),
                    )
                    .required(),
                );
            }
        }
        let report = report.finish();
        if report.outcome == Outcome::NotJudged {
            self.not_judged(
                &closing,
                match (apart, closing.clock_changes) {
                    (true, _) => Unjudged::NotAPair,
                    (false, 0) => Unjudged::Nothing,
                    (false, times) => Unjudged::ClockChanged(times),
                },
            );
            return;
        }
        if apart && said {
            failed.push(
                "the two legs do not carry the same packets, and are described as a pair"
                    .to_string(),
            );
        }
        self.shown.part(report.outcome);
        let sums = Sums::of(&report);
        self.closed += 1;
        let t = &mut self.totals;
        t.windows += 1;
        t.windows_good += u64::from(report.outcome == Outcome::Good);
        t.windows_failed += u64::from(report.outcome == Outcome::Fail);
        t.windows_warned += u64::from(report.outcome == Outcome::Warn);
        t.lost += sums.lost;
        t.reordered += sums.reordered;
        t.duplicates += sums.duplicates;
        t.discontinuities += sums.discontinuities;
        t.ts_df_max_ns = t.ts_df_max_ns.max(sums.ts_df_max_ns);
        t.worst = t.worst.max(report.worst);
        self.last_closed = Some(WindowSummary {
            number: self.closed,
            judged: true,
            worst: report.worst,
            outcome: report.outcome,
            packets: closing.legs.iter().map(|l| l.packets).collect(),
            longest_silence_ns: closing.legs.iter().map(|l| l.longest_silence_ns).collect(),
            source_changes: closing.legs.iter().map(|l| l.source_changes).collect(),
            lost: sums.lost,
            why: match (failed.is_empty(), warned.is_empty()) {
                (false, _) => format!("Failed: {}.", failed.join("; ")),
                (true, false) => format!("Warned: {}.", warned.join("; ")),
                (true, true) => String::new(),
            },
        });
        self.last = Some(report);
    }

    /// Whether the two legs are a redundant pair in `report`: their
    /// streams carry the same packets.
    fn paired(&self, report: &Report) -> bool {
        let places = [
            (self.legs[0].destination, self.legs[0].port),
            (self.legs[1].destination, self.legs[1].port),
        ];
        report.redundant.iter().any(|pair| {
            let of = |n: usize| (pair.legs[n].destination, pair.legs[n].port);
            (of(0), of(1)) == (places[0], places[1]) || (of(0), of(1)) == (places[1], places[0])
        })
    }

    /// Moves every time kept on the caller's clock by `by`: the clock
    /// went back, and what was measured on it is kept as lengths.
    fn shift(&mut self, by: i64) {
        self.started_ns = self.started_ns.map(|t| t.saturating_add(by));
        self.window_end_ns = self.window_end_ns.saturating_add(by);
        if let Some(closing) = &mut self.closing {
            closing.until_ns = closing.until_ns.saturating_add(by);
        }
        self.warned_since = self.warned_since.map(|t| t.saturating_add(by));
        self.failed_since = self.failed_since.map(|t| t.saturating_add(by));
        self.apart_since = self.apart_since.map(|t| t.saturating_add(by));
        for leg in &mut self.state {
            leg.heard_ns = leg.heard_ns.map(|t| t.saturating_add(by));
            leg.heard_after_ns = leg.heard_after_ns.saturating_add(by);
        }
    }

    /// Takes every record waiting in the tap and measures it, and ends
    /// the windows whose time has come. Returns how many records there
    /// were.
    ///
    /// `now_ns` is the caller's own steady clock (any that only runs
    /// forward; it need not be the clock the records are timed on): it
    /// is what ends windows and tells how long a leg has been silent,
    /// so that both go on when no packet comes. To be called a few
    /// times a second, and more often than the tap fills: a tap of 4096
    /// records holds 4 s of a stream of 1 ms packets. A window ends at
    /// the first poll at or after its time.
    ///
    /// When the caller does not keep to that, it is said and nothing
    /// passes for it (a caller that always polls more than
    /// [`LATE_POLL_NS`] apart never gets a window judged): a poll more than [`LATE_POLL_NS`] after the one
    /// before leaves the window then open not judged (when packets came
    /// in that time is not known), and so does a `now_ns` earlier than
    /// the one before (how long the window lasted is not known); in
    /// both cases windows go on from the new time.
    pub fn poll(&mut self, now_ns: i64) -> usize {
        if self.started_ns.is_none() {
            self.started_ns = Some(now_ns);
            self.now_ns = now_ns;
            self.window_end_ns = now_ns.saturating_add(self.options.window_ns);
            for leg in &mut self.state {
                leg.heard_after_ns = now_ns;
            }
        }
        // The caller's clock against the poll before.
        let mut broke = None;
        if now_ns < self.now_ns {
            self.shift(now_ns.saturating_sub(self.now_ns));
            self.totals.caller_clock_back += 1;
            broke = Some(Unjudged::CallerClockBack);
            self.now_ns = now_ns;
        } else if now_ns.saturating_sub(self.now_ns) > LATE_POLL_NS {
            self.totals.late_polls += 1;
            broke = Some(Unjudged::LatePoll(now_ns.saturating_sub(self.now_ns)));
        }
        let before_ns = self.now_ns;
        let started_ns = self.started_ns.unwrap_or(now_ns);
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
                self.clock_changes += 1;
            }
            let seen = Self::feed(&mut self.current, &self.legs, &record);
            if seen.earlier
                && let Some(closing) = &mut self.closing
            {
                // Late for a gap of the window being closed: counted
                // there as reordered, as if that window had not ended.
                Self::feed(&mut closing.analyzer, &self.legs, &record);
            }
            let state = &mut self.state[leg];
            state.packets += 1;
            state.window.packets += 1;
            if seen.stream {
                // How long since the last packet of a stream: by the
                // packets' own times, held within what the caller's
                // clock allows (the last one came between two polls,
                // and so did this one), so that a step of the packets'
                // clock is not taken for a silence or hides one.
                let (least, most) = match state.heard_ns {
                    Some(heard) => (
                        before_ns.saturating_sub(heard).max(0),
                        now_ns.saturating_sub(state.heard_after_ns),
                    ),
                    None => (
                        before_ns.saturating_sub(started_ns).max(0),
                        now_ns.saturating_sub(started_ns),
                    ),
                };
                let silence = match state.heard_ns {
                    Some(_) => record
                        .arrival_ns
                        .saturating_sub(state.arrival_ns)
                        .clamp(least, most.max(least)),
                    None => least,
                };
                state.window.longest_silence_ns = state.window.longest_silence_ns.max(silence);
                state.longest_silence_ns = state.longest_silence_ns.max(silence);
                if silence > SILENCE_NS {
                    // A silence that is over: shown now, not when its
                    // window is judged.
                    self.shown.saw(Level::Fail);
                }
                if state.heard_ns != Some(now_ns) {
                    state.heard_after_ns = before_ns;
                }
                state.heard_ns = Some(now_ns);
                state.arrival_ns = record.arrival_ns;
                if state
                    .ssrc
                    .replace(record.ssrc)
                    .is_some_and(|was| was != record.ssrc)
                {
                    state.source_changes += 1;
                    state.window.source_changes += 1;
                    self.totals.source_changes += 1;
                    self.shown.saw(Level::Warn);
                }
                state.stream_packets += seen.counted;
                state.window.stream_packets += seen.counted;
            }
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
        // A silence that still lasts is as long as it has lasted.
        for state in &mut self.state {
            let silence = now_ns.saturating_sub(state.heard_ns.unwrap_or(started_ns));
            state.window.longest_silence_ns = state.window.longest_silence_ns.max(silence);
            state.longest_silence_ns = state.longest_silence_ns.max(silence);
            self.totals.longest_silence_ns = self.totals.longest_silence_ns.max(silence);
        }
        if let Some(reason) = broke {
            self.shown.unjudged();
            self.unjudged.get_or_insert(reason);
            if let Some(closing) = &mut self.closing {
                closing.unjudged.get_or_insert(reason);
            }
        }
        if self.closing.as_ref().is_some_and(|c| now_ns >= c.until_ns)
            && let Some(closing) = self.closing.take()
        {
            self.judge(closing);
        }
        if now_ns >= self.window_end_ns || broke.is_some() {
            if let Some(closing) = self.closing.take() {
                self.judge(closing);
            }
            let next = self.current.next_window();
            let grace = GRACE_NS.min(self.options.window_ns / 4);
            self.closing = Some(Closing {
                analyzer: core::mem::replace(&mut self.current, next),
                unjudged: self.unjudged.take(),
                clock_changes: core::mem::take(&mut self.clock_changes),
                legs: self
                    .state
                    .iter_mut()
                    .map(|state| core::mem::take(&mut state.window))
                    .collect(),
                until_ns: now_ns.saturating_add(grace),
            });
            let next_end = self.window_end_ns.saturating_add(self.options.window_ns);
            self.window_end_ns = match broke {
                // Windows keep their times unless the clock broke or
                // the caller fell a whole window behind.
                None if next_end > now_ns => next_end,
                _ => now_ns.saturating_add(self.options.window_ns),
            };
        }
        self.look(now_ns);
        taken
    }

    /// Shows the whole what stands as of this poll, so that it stays
    /// shown: a leg with no packet of a stream for over a second, and
    /// what the windows not yet judged show once it has stood for the
    /// time a late packet is waited for. Before that it may still be
    /// taken back (a packet that looks lost comes late and is only out
    /// of order; a flow's second packet shows it a stream), so it is
    /// not shown yet, and [`LiveAnalyzer::report`] says "not judged"
    /// for as long.
    fn look(&mut self, now_ns: i64) {
        if (0..self.legs.len()).any(|n| self.leg_fails(n)) {
            self.shown.saw(Level::Fail);
        }
        let mut current = self.current.report();
        Self::settle(&mut current, &self.legs, |n| {
            self.state[n].window.stream_packets
        });
        let closing = self
            .closing
            .as_ref()
            .filter(|c| c.unjudged.is_none())
            .map(|c| c.analyzer.report());
        let mut worst = Level::NotMeasured;
        if self.unjudged.is_none() {
            worst = worst.max(current.worst);
        }
        if let Some(closing) = &closing {
            worst = worst.max(closing.worst);
        }
        let grace = GRACE_NS.min(self.options.window_ns / 4);
        let stood = |since: &mut Option<i64>, shows: bool| match shows {
            true => now_ns.saturating_sub(*since.get_or_insert(now_ns)) >= grace,
            false => {
                *since = None;
                false
            }
        };
        if stood(&mut self.warned_since, worst >= Level::Warn) {
            self.shown.saw(Level::Warn);
        }
        if stood(&mut self.failed_since, worst == Level::Fail) {
            self.shown.saw(Level::Fail);
        }
        // Two legs with a stream each that are not a pair. At a
        // window's start they are not yet (a pair is looked for every
        // 64 packets of a stream, from the packets both legs hold), so
        // each leg must have had its packets and this too must stand
        // before it is shown. A description that says they are a pair
        // makes it a failure of the report's own, taken above.
        let apart = self.legs.len() == 2
            && self.unjudged.is_none()
            && self
                .state
                .iter()
                .all(|leg| leg.window.stream_packets >= PAIR_AFTER)
            && !self.paired(&current);
        if stood(&mut self.apart_since, apart) {
            self.shown.unjudged();
        }
        self.view = Some((closing, current));
    }

    /// Records were dropped before the next one: the window they fell
    /// in is not judged, nor the one being closed (a packet late for it
    /// may be among them), and nothing is measured across the hole.
    fn dropped(&mut self) {
        self.shown.unjudged();
        self.unjudged.get_or_insert(Unjudged::TapDropped);
        if let Some(closing) = &mut self.closing {
            closing.unjudged.get_or_insert(Unjudged::TapDropped);
        }
        self.current = self.fresh();
        self.on_ptp = None;
    }

    /// The rolling report, as of the last [`LiveAnalyzer::poll`].
    pub fn report(&self) -> LiveReport {
        let (closing, current) = match &self.view {
            Some(view) => view.clone(),
            // Not polled yet.
            None => (None, self.current.report()),
        };
        let mut totals = self.totals;
        let (judgement, not_judged) = self.whole();
        for (report, counted) in [
            (closing.as_ref(), true),
            (Some(&current), self.unjudged.is_none()),
        ] {
            let Some(report) = report.filter(|_| counted) else {
                continue;
            };
            let sums = Sums::of(report);
            totals.lost += sums.lost;
            totals.reordered += sums.reordered;
            totals.duplicates += sums.duplicates;
            totals.discontinuities += sums.discontinuities;
            totals.ts_df_max_ns = totals.ts_df_max_ns.max(sums.ts_df_max_ns);
            // Of a window not yet judged only a failure is taken into
            // the worst level: what is not yet measured says nothing.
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
        if legs.iter().any(|leg| leg.verdict.level == Level::Fail) {
            totals.worst = Level::Fail;
        }
        self.finish(current, totals, legs, judgement, not_judged)
    }

    /// What the whole comes to as of the last [`LiveAnalyzer::poll`]:
    /// [`LiveReport::outcome`] without the report, for a caller that
    /// asks at every poll.
    pub fn outcome(&self) -> Outcome {
        self.whole().0.outcome()
    }

    /// The whole, judged in the one place: by all it was ever shown
    /// (every judged window, every window not judged, a silent leg, a
    /// change of source, and what stood in the windows not yet judged),
    /// and by what those windows show now and has not yet stood: that
    /// is not judged yet. With it, why it is not judged if it is not.
    fn whole(&self) -> (Judgement, Vec<String>) {
        let totals = &self.totals;
        let mut judgement = Judgement::new();
        judgement.all(&self.shown);
        let mut not_judged = Vec::new();
        if totals.windows_discarded > 0 {
            not_judged.push(format!(
                "{} window(s) were not judged (the newest that closed says why, in `last_closed`)",
                totals.windows_discarded
            ));
        }
        if self.unjudged.is_some() || self.closing.as_ref().is_some_and(|c| c.unjudged.is_some()) {
            not_judged.push(
                "a window still open will not be judged: the tap dropped records, a poll came late, or the caller's clock went back".to_string(),
            );
        }
        if self.apart_since.is_some() {
            judgement.unjudged();
            not_judged.push(
                "the two legs do not carry the same packets in the window still open, so they are not a redundant pair: not judged unless a description says they are one, which fails".to_string(),
            );
        }
        if self.warned_since.is_some() && !matches!(self.shown.outcome(), Outcome::Fail) {
            judgement.unjudged();
            not_judged.push(
                "a window still open shows a warning or a failure that has not yet stood for the half second a late packet is waited for: not judged until it has".to_string(),
            );
        }
        if (0..self.legs.len()).any(|n| self.leg_fails(n)) {
            judgement.saw(Level::Fail);
        }
        if judgement.outcome() == Outcome::NotJudged && totals.windows == 0 {
            not_judged.push("no whole window has been judged yet".to_string());
        }
        (judgement, not_judged)
    }

    /// The report, from its parts.
    fn finish(
        &self,
        current: Report,
        totals: LiveTotals,
        legs: Vec<LegReport>,
        judgement: Judgement,
        not_judged: Vec<String>,
    ) -> LiveReport {
        let mut checks_not_made: Vec<String> = self
            .last
            .as_ref()
            .map(|window| window.checks_not_made.clone())
            .unwrap_or_default();
        // A window's report is made as a capture's is, and says this
        // of its own last second; of a run it is the run's that counts.
        checks_not_made.retain(|which| which != crate::report::LAST_SECOND);
        checks_not_made.push(LIVE_LAST_SECOND.to_string());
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
        if totals.late_polls > 0 {
            not_seen.push(format!(
                "What happened while the analyzer was not polled for over {:.0} s, {} time(s): the windows then open are not judged.",
                LATE_POLL_NS as f64 / 1e9,
                totals.late_polls
            ));
        }
        if totals.caller_clock_back > 0 {
            not_seen.push(format!(
                "How long the windows lasted that were open when the caller's clock went back, {} time(s): they are not judged.",
                totals.caller_clock_back
            ));
        }
        LiveReport {
            schema: LIVE_SCHEMA,
            window_ns: self.options.window_ns,
            outcome: judgement.outcome(),
            not_judged: match judgement.outcome() {
                Outcome::NotJudged => not_judged,
                _ => Vec::new(),
            },
            checks_not_made,
            last_window: self.last.clone(),
            last_closed: self.last_closed.clone(),
            current,
            legs,
            totals,
            not_seen,
        }
    }

    /// Leg `n` as of the last poll.
    /// Whether leg `n` fails now: no packet of a stream for over 1 s,
    /// or none in the first second. As [`LiveAnalyzer::leg`] finds, and
    /// without its words: asked at every poll.
    fn leg_fails(&self, n: usize) -> bool {
        let since = self.state[n].heard_ns.or(self.started_ns);
        since.is_some_and(|since| self.now_ns.saturating_sub(since) > SILENCE_NS)
    }

    fn leg(&self, n: usize, leg: &LiveLeg) -> LegReport {
        let seconds = |ns: i64| ns as f64 / 1e9;
        let state = &self.state[n];
        let silent_ns = state
            .heard_ns
            .map(|heard| self.now_ns.saturating_sub(heard));
        let waited = self
            .now_ns
            .saturating_sub(self.started_ns.unwrap_or(self.now_ns));
        let others = state.packets - state.stream_packets;
        let no_stream = match others {
            0 => String::new(),
            n => format!(
                " {n} packet(s) came that follow no stream (their numbering is in no order, or they are of other sources that sent one packet)."
            ),
        };
        let bound = format!(
            "Over {:.0} s fails: that bound is this tool's own.",
            seconds(SILENCE_NS)
        );
        let (level, text) = match silent_ns {
            Some(silent) if silent > SILENCE_NS => (
                Level::Fail,
                format!(
                    "No packet of a stream has come on this leg for {:.1} s ({} before that).{no_stream} {bound}",
                    seconds(silent),
                    state.stream_packets,
                ),
            ),
            Some(_) => (
                Level::Pass,
                format!(
                    "Packets of a stream are coming on this leg: {} so far.{no_stream}",
                    state.stream_packets
                ),
            ),
            None if waited > SILENCE_NS => (
                Level::Fail,
                format!(
                    "No packet of a stream has come on this leg in the {:.1} s since measuring began: no stream.{no_stream} {bound}",
                    seconds(waited),
                ),
            ),
            None => (
                Level::NotMeasured,
                format!("No packet of a stream has come on this leg yet.{no_stream}"),
            ),
        };
        debug_assert_eq!(level == Level::Fail, self.leg_fails(n));
        let mut verdict = Verdict::new(LIVE_ARRIVAL, level, &[], text);
        verdict.own_bound = true;
        LegReport {
            leg: *leg,
            packets: state.packets,
            stream_packets: state.stream_packets,
            silent_ns,
            longest_silence_ns: state.longest_silence_ns,
            source_changes: state.source_changes,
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
