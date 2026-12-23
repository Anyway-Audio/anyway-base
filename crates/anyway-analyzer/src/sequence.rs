// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! RTP sequence numbers: what was lost, what came late, what came twice,
//! and where the numbering began again. RFC 3550 Appendix A.1 and A.3
//! give the reckoning; a far jump is told apart here, as loss or as a
//! restart, by the RTP timestamp and the time gone.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use serde::{Deserialize, Serialize};

/// How far behind the newest sequence number a packet may come and still
/// be told from one seen before.
const WINDOW: u16 = 4096;
/// The jump ahead beyond which the numbering may have restarted (RFC
/// 3550 A.1's `MAX_DROPOUT`): from here on the timestamp and the time
/// gone decide between a loss and a restart.
const MAX_DROPOUT: u16 = 3000;
/// In-order packets before the time between them is known well enough
/// to hold a far jump's time gone against.
const INTERVALS_MIN: u64 = 4;
/// The time gone over a far jump may differ from what its packets would
/// take by this much, and by half as much again, and still be a loss.
const GAP_SLACK_NS: f64 = 50e6;

/// What a stream's sequence numbers say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SequenceReport {
    /// Packets expected from the first to the newest sequence number.
    pub expected: u64,
    /// Sequence numbers that never came.
    pub lost: u64,
    /// Packets that came after a later one (each came, so none is lost).
    pub reordered: u64,
    /// Packets that came again.
    pub duplicates: u64,
    /// How many times one or more sequence numbers in a row were missing
    /// when the next packet came.
    pub gaps: u64,
    /// The most sequence numbers missing in a row.
    pub longest_gap: u64,
    /// How many times the numbering jumped as a restarted sender's does.
    pub restarts: u64,
    /// Packets that came late for a gap of an earlier window of a
    /// stream measured in windows ([`crate::live`]): counted lost there
    /// unless that window was still open to them, and not here.
    #[serde(default)]
    pub late_from_before: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct Sequence {
    newest: Option<u16>,
    /// One bit for each of the last [`WINDOW`] sequence numbers.
    seen: Box<[u64; (WINDOW / 64) as usize]>,
    /// The newest packet's RTP timestamp and when it came.
    newest_at: (u32, i64),
    /// The timestamp step from a packet to the next in order.
    step: Option<u32>,
    /// The time between packets in order: their sum and count.
    in_order_ns: f64,
    in_order: u64,
    /// The newest sequence number of the window before, for a stream
    /// measured in windows, while packets as old as it may still come;
    /// and how far the numbers have gone on since.
    rolled: Option<(u16, u32)>,
    report: SequenceReport,
}

/// What one packet was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arrival {
    /// The first, or the next in order.
    InOrder,
    /// In order after this many missing.
    AfterGap(u64),
    /// One that was missing, now here.
    Late,
    /// One that was missing from a window before this one.
    LateEarlier,
    /// Seen before.
    Duplicate,
    /// The numbering restarted here.
    Restart,
}

impl Default for Sequence {
    fn default() -> Self {
        Sequence {
            newest: None,
            seen: Box::new([0; (WINDOW / 64) as usize]),
            newest_at: (0, 0),
            step: None,
            in_order_ns: 0.0,
            in_order: 0,
            rolled: None,
            report: SequenceReport::default(),
        }
    }
}

impl Sequence {
    /// This state for the next window of a stream measured in windows:
    /// where the numbering is and what was seen stay, the counts begin
    /// again.
    pub(crate) fn carried(&self) -> Sequence {
        Sequence {
            rolled: self.newest.map(|newest| (newest, 0)),
            report: SequenceReport::default(),
            ..self.clone()
        }
    }

    fn bit(seq: u16) -> (usize, u64) {
        let i = seq % WINDOW;
        (usize::from(i / 64), 1 << (i % 64))
    }

    fn mark(&mut self, seq: u16) {
        let (word, bit) = Self::bit(seq);
        self.seen[word] |= bit;
    }

    fn clear(&mut self, seq: u16) {
        let (word, bit) = Self::bit(seq);
        self.seen[word] &= !bit;
    }

    fn was_seen(&self, seq: u16) -> bool {
        let (word, bit) = Self::bit(seq);
        self.seen[word] & bit != 0
    }

    /// How many packets on from the newest a packet stamped `timestamp`
    /// that came at `arrival_ns` is, when its timestamp and the time gone
    /// both say: its timestamp is a whole number of packets on, that
    /// number is `ahead` further round the sequence numbers (any number
    /// of whole cycles of them later), and the time gone is what that
    /// many packets take. `None` when they do not say (no timestamp step
    /// or packet interval known yet), or say otherwise.
    fn packets_on(&self, ahead: u16, timestamp: u32, arrival_ns: i64) -> Option<u64> {
        let step = self.step.filter(|step| *step != 0)?;
        let (newest_timestamp, newest_ns) = self.newest_at;
        let on = timestamp.wrapping_sub(newest_timestamp);
        if on % step != 0 {
            return None;
        }
        let packets = u64::from(on / step);
        if packets == 0 || packets as u16 != ahead {
            return None;
        }
        if self.in_order < INTERVALS_MIN {
            return None;
        }
        let expected = self.in_order_ns / self.in_order as f64 * packets as f64;
        let gone = arrival_ns.saturating_sub(newest_ns) as f64;
        ((gone - expected).abs() <= GAP_SLACK_NS + expected / 2.0).then_some(packets)
    }

    /// Whether a packet `behind` the newest carries the timestamp of
    /// that many packets back, or no timestamp step is known to hold it
    /// against.
    fn is_behind(&self, behind: u16, timestamp: u32) -> bool {
        let Some(step) = self.step else {
            return true;
        };
        self.newest_at.0.wrapping_sub(timestamp) == u32::from(behind).wrapping_mul(step)
    }

    /// Takes the packet numbered `seq`, stamped `timestamp`, that came at
    /// `arrival_ns`.
    ///
    /// A sequence number says where a packet is only within one cycle of
    /// 65536, so the RTP timestamp and the time gone are asked first, for
    /// every packet that is not plainly the next: an outage of most of a
    /// cycle lands just behind the newest number, one of a whole cycle on
    /// the next number, and a longer one anywhere.
    pub(crate) fn packet(&mut self, seq: u16, timestamp: u32, arrival_ns: i64) -> Arrival {
        let Some(newest) = self.newest else {
            self.newest = Some(seq);
            self.newest_at = (timestamp, arrival_ns);
            self.mark(seq);
            self.report.expected = 1;
            return Arrival::InOrder;
        };
        let ahead = seq.wrapping_sub(newest);
        let behind = newest.wrapping_sub(seq);
        let next_in_step =
            ahead == 1 && self.step == Some(timestamp.wrapping_sub(self.newest_at.0));
        let late = behind < WINDOW && self.is_behind(behind, timestamp);
        // The packets on, by the timestamp and the time gone, where they
        // say; else by the sequence number alone when it is near ahead.
        let on = if next_in_step {
            Some(1)
        } else if late && self.step.is_some() {
            None
        } else {
            self.packets_on(ahead, timestamp, arrival_ns).or_else(|| {
                (ahead != 0 && ahead < MAX_DROPOUT && !late).then_some(u64::from(ahead))
            })
        };
        if let Some(on) = on {
            // Every number stepped over is missing until it comes.
            if on >= u64::from(WINDOW) {
                self.seen.fill(0);
            } else {
                let mut s = newest.wrapping_add(1);
                while s != seq {
                    self.clear(s);
                    s = s.wrapping_add(1);
                }
            }
            self.mark(seq);
            self.newest = Some(seq);
            self.report.expected += on;
            // Once the numbers have gone a window on, nothing from
            // before the last window's end can be told any more.
            self.rolled = self.rolled.and_then(|(at, gone)| {
                let gone = u64::from(gone) + on;
                (gone < u64::from(WINDOW)).then_some((at, gone as u32))
            });
            let missing = on - 1;
            if missing == 0 {
                self.step = Some(timestamp.wrapping_sub(self.newest_at.0));
                self.in_order_ns += arrival_ns.saturating_sub(self.newest_at.1) as f64;
                self.in_order += 1;
            }
            self.newest_at = (timestamp, arrival_ns);
            if missing == 0 {
                return Arrival::InOrder;
            }
            self.report.lost += missing;
            self.report.gaps += 1;
            self.report.longest_gap = self.report.longest_gap.max(missing);
            return Arrival::AfterGap(missing);
        }
        if behind < WINDOW {
            if self.was_seen(seq) {
                self.report.duplicates += 1;
                return Arrival::Duplicate;
            }
            self.mark(seq);
            if self
                .rolled
                .is_some_and(|(at, _)| at.wrapping_sub(seq) < WINDOW)
            {
                self.report.late_from_before += 1;
                return Arrival::LateEarlier;
            }
            self.report.lost = self.report.lost.saturating_sub(1);
            self.report.reordered += 1;
            return Arrival::Late;
        }
        // Far from the newest either way, and not the same run of packets
        // further on: a sender that began again.
        self.rolled = None;
        self.seen.fill(0);
        self.mark(seq);
        self.newest = Some(seq);
        self.newest_at = (timestamp, arrival_ns);
        self.report.expected += 1;
        self.report.restarts += 1;
        Arrival::Restart
    }

    pub(crate) fn report(&self) -> SequenceReport {
        self.report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: i64 = 1_000_000;

    /// Packets of 48 frames, 1 ms apart, numbered as given.
    fn run(seqs: &[u16]) -> SequenceReport {
        let mut s = Sequence::default();
        for (i, q) in seqs.iter().enumerate() {
            s.packet(*q, u32::from(*q).wrapping_mul(48), i as i64 * MS);
        }
        s.report()
    }

    #[test]
    fn state_carried_to_the_next_window_counts_a_loss_once_and_a_late_packet_apart() {
        let mut s = Sequence::default();
        let packet =
            |s: &mut Sequence, q: u16, at: i64| s.packet(q, u32::from(q).wrapping_mul(48), at * MS);
        // 12 is missing when the window ends; 14 and 15 are lost
        // across its end.
        for q in [10u16, 11, 13] {
            packet(&mut s, q, i64::from(q));
        }
        assert_eq!(s.report().lost, 1);
        let mut next = s.carried();
        assert_eq!(next.report(), SequenceReport::default());
        assert_eq!(packet(&mut next, 16, 16), Arrival::AfterGap(2));
        assert_eq!(packet(&mut next, 12, 17), Arrival::LateEarlier);
        assert_eq!(packet(&mut next, 12, 18), Arrival::Duplicate);
        // 14 is of this window's own gap.
        assert_eq!(packet(&mut next, 14, 19), Arrival::Late);
        let r = next.report();
        assert_eq!((r.lost, r.reordered, r.late_from_before), (1, 1, 1));
        assert_eq!((r.expected, r.duplicates), (3, 1));
    }

    #[test]
    fn in_order_across_the_wrap_loses_nothing() {
        let r = run(&[65534, 65535, 0, 1, 2]);
        assert_eq!(
            (r.expected, r.lost, r.reordered, r.duplicates),
            (5, 0, 0, 0)
        );
    }

    #[test]
    fn a_gap_is_lost_until_it_comes_late() {
        let r = run(&[10, 11, 14, 15]);
        assert_eq!((r.lost, r.gaps, r.longest_gap), (2, 1, 2));
        let r = run(&[10, 11, 14, 12, 15, 13]);
        assert_eq!((r.expected, r.lost, r.reordered), (6, 0, 2));
        assert_eq!((r.gaps, r.longest_gap), (1, 2));
    }

    #[test]
    fn a_packet_seen_twice_is_a_duplicate_whenever_it_comes() {
        let r = run(&[1, 2, 2, 3, 1]);
        assert_eq!((r.duplicates, r.lost, r.reordered), (2, 0, 0));
    }

    #[test]
    fn a_far_jump_whose_timestamps_do_not_follow_is_a_restart_and_not_a_loss() {
        // The numbering and the timestamps both begin again elsewhere.
        let mut s = Sequence::default();
        let mut at = 0;
        for (q, ts) in [
            (100u16, 4800u32),
            (101, 4848),
            (40000, 9_000_000),
            (40001, 9_000_048),
        ] {
            assert_ne!(s.packet(q, ts, at), Arrival::Duplicate);
            at += MS;
        }
        let r = s.report();
        assert_eq!((r.restarts, r.lost, r.expected), (1, 0, 4));
        // A sender whose timestamps are PTP time begins again with a new
        // random sequence number half a second later: the timestamps
        // went on by the time gone, the sequence number did not.
        let mut s = Sequence::default();
        s.packet(100, 4800, 0);
        s.packet(101, 4848, MS);
        let arrival = s.packet(20_000, 4848 + 500 * 48, 501 * MS);
        assert_eq!(arrival, Arrival::Restart);
        assert_eq!((s.report().restarts, s.report().lost), (1, 0));
    }

    #[test]
    fn a_long_loss_is_loss_when_the_timestamps_and_the_time_gone_agree() {
        // 3500 packets (3.5 s) lost in a row: the next packet's timestamp
        // is 3501 packets on and it comes 3.501 s later.
        let mut s = Sequence::default();
        for i in 0..10u16 {
            s.packet(i, u32::from(i) * 48, i64::from(i) * MS);
        }
        let arrival = s.packet(9 + 3501, (9 + 3501) * 48, (9 + 3501) * MS);
        assert_eq!(arrival, Arrival::AfterGap(3500));
        let r = s.report();
        assert_eq!(
            (r.restarts, r.lost, r.gaps, r.longest_gap),
            (0, 3500, 1, 3500)
        );
        assert_eq!(r.expected, 10 + 3501);
        // And more than half the sequence space: 40 000 packets.
        let mut s = Sequence::default();
        for i in 0..10u16 {
            s.packet(i, u32::from(i) * 48, i64::from(i) * MS);
        }
        let arrival = s.packet(40_010, 40_010 * 48, 40_010 * MS);
        assert_eq!(arrival, Arrival::AfterGap(40_000));
        assert_eq!((s.report().restarts, s.report().lost), (0, 40_000));
        // The same numbers arriving at once are not a loss of 3.5 s.
        let mut s = Sequence::default();
        for i in 0..10u16 {
            s.packet(i, u32::from(i) * 48, i64::from(i) * MS);
        }
        let arrival = s.packet(9 + 3501, (9 + 3501) * 48, 10 * MS);
        assert_eq!(arrival, Arrival::Restart);
    }

    /// A stream of 6 frames a packet, 125 us apart (8000 packets a
    /// second: the sequence numbers go round in 8.2 s), `before` packets
    /// in order, then `lost` missing, then `after` more.
    fn outage(before: u64, lost: u64, after: u64) -> (Sequence, Vec<Arrival>) {
        const US: i64 = 1000;
        let mut s = Sequence::default();
        let mut arrivals = Vec::new();
        let mut one = |s: &mut Sequence, n: u64| {
            arrivals.push(s.packet(n as u16, (n * 6) as u32, n as i64 * 125 * US));
        };
        for n in 0..before {
            one(&mut s, n);
        }
        for n in before + lost..before + lost + after {
            one(&mut s, n);
        }
        (s, arrivals)
    }

    #[test]
    fn an_outage_near_or_past_one_cycle_of_the_numbers_is_loss_to_the_packet() {
        // Each of these landed somewhere else before: just behind the
        // newest (taken for late packets), on the next number (taken
        // for nothing at all), and past it (taken for a restart).
        for lost in [
            61_440, 62_000, 65_535, 65_536, 65_537, 70_000, 90_000, 131_072, 200_000, 1_000_000,
        ] {
            let (s, arrivals) = outage(100, lost, 100);
            let r = s.report();
            assert_eq!(
                (
                    r.lost,
                    r.gaps,
                    r.longest_gap,
                    r.restarts,
                    r.duplicates,
                    r.reordered
                ),
                (lost, 1, lost, 0, 0, 0),
                "{lost} lost"
            );
            assert_eq!(r.expected, 200 + lost, "{lost} lost");
            assert_eq!(arrivals[100], Arrival::AfterGap(lost), "{lost} lost");
        }
    }

    #[test]
    fn late_packets_and_duplicates_are_still_told_by_their_timestamps() {
        // 5 behind the newest with the timestamp of 5 behind: late.
        let mut s = Sequence::default();
        for n in (0..200u32).filter(|n| *n != 150) {
            s.packet(n as u16, n * 6, i64::from(n) * 125_000);
        }
        assert_eq!(s.packet(150, 150 * 6, 200 * 125_000), Arrival::Late);
        assert_eq!(s.packet(150, 150 * 6, 201 * 125_000), Arrival::Duplicate);
        assert_eq!(s.packet(199, 199 * 6, 201 * 125_000), Arrival::Duplicate);
        let r = s.report();
        assert_eq!((r.lost, r.reordered, r.duplicates), (0, 1, 2));
    }

    #[test]
    fn the_same_numbers_without_the_time_gone_are_not_an_outage() {
        // The next sequence number, a timestamp one whole cycle on, but
        // no time gone: not 65536 packets lost.
        let mut s = Sequence::default();
        for n in 0..100u32 {
            s.packet(n as u16, n * 6, i64::from(n) * 125_000);
        }
        let arrival = s.packet(100, (100 + 65_536) * 6, 100 * 125_000);
        assert_eq!(arrival, Arrival::InOrder);
        assert_eq!(s.report().lost, 0);
    }
}
