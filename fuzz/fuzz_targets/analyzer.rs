// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! `anyway_analyzer`: a capture file's bytes (pcap or pcapng), or frames
//! given one by one with arbitrary times, link types and a session
//! description, then the report and its text.
//!
//! Never panics, whatever the file or the frames hold; the report's
//! counts add up (every frame given is counted once), and it serialises.

#![no_main]

use anyway_analyzer::{analyze_capture, Analyzer, LinkType, Options};
use libfuzzer_sys::fuzz_target;

const SDP: &str =
    "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=Fuzz\r\nc=IN IP4 239.69.1.1/32\r\nt=0 0\r\n\
m=audio 5004 RTP/AVP 97\r\na=rtpmap:97 L24/48000/2\r\na=ptime:1\r\n\
a=ts-refclk:ptp=IEEE1588-2008:02-00-00-FF-FE-00-00-01:110\r\na=mediaclk:direct=0\r\n";

fuzz_target!(|data: &[u8]| {
    let [mode, rest @ ..] = data else {
        return;
    };
    if mode & 1 == 0 {
        // A capture file, with and without a description to hold it against.
        let descriptions: &[&str] = if mode & 2 == 0 { &[] } else { &[SDP] };
        if let Ok(report) = analyze_capture(rest, descriptions, Options::default()) {
            let _ = report.to_string();
            let _ = report.verdicts();
        }
        return;
    }
    if mode & 4 != 0 {
        live(*mode, rest);
        return;
    }
    // Frames: two bytes of time step (signed, in units of 31.25 µs), one
    // of link type, two of length, then the frame.
    let mut analyzer = Analyzer::new(Options::default());
    if mode & 2 != 0 {
        let _ = analyzer.describe(SDP);
    }
    let mut time_ns: i64 = 1_797_897_600_000_000_000;
    let mut frames = 0u64;
    let mut rest = rest;
    while let [step_high, step_low, link, len_high, len_low, tail @ ..] = rest {
        time_ns += i64::from(i16::from_be_bytes([*step_high, *step_low])) * 31_250;
        let len = usize::from(u16::from_be_bytes([*len_high, *len_low]) % 2048).min(tail.len());
        let (frame, next) = tail.split_at(len);
        rest = next;
        frames += 1;
        match LinkType::from_number(u32::from(*link) % 8 * 38) {
            Some(link) => analyzer.frame(link, time_ns, frame),
            None => match link % 3 {
                0 => analyzer.frame(LinkType::Ethernet, time_ns, frame),
                1 => analyzer.frame(LinkType::RawIp, time_ns, frame),
                _ => analyzer.unknown_link(time_ns),
            },
        }
    }
    let report = analyzer.report();
    let c = &report.capture;
    assert_eq!(c.frames, frames);
    assert_eq!(
        c.frames,
        c.datagrams
            + c.not_ip
            + c.not_udp
            + c.fragments
            + (c.truncated - c.truncated_read)
            + c.unknown_link
    );
    // Good only by evidence, and never with a frame cut short.
    if report.outcome == anyway_analyzer::Outcome::Good {
        assert_eq!(c.truncated, 0);
        assert!(report.not_judged.is_empty());
        assert!(report.verdicts().iter().all(|(_, v)| {
            v.level <= anyway_analyzer::Level::Info
                && !(v.required && v.level == anyway_analyzer::Level::NotMeasured)
        }));
    }
    assert_eq!(
        c.datagrams,
        c.rtp + c.ptp + c.ptp_unreadable + c.sap + c.other_udp + c.flows_not_followed
    );
    let _ = report.to_string();
});

/// Records through a small tap into a live analyzer: 12 bytes each
/// (time step, leg and flags, sequence, timestamp, payload type, payload
/// length, a byte of the source), polled now and then on a clock of the
/// caller's own that the records' times do not move. The totals add
/// up: every record is measured or counted as missed; windows go on
/// closing whatever the records say; and the report stays small.
fn live(mode: u8, mut rest: &[u8]) {
    use anyway_analyzer::live::{tap, LiveAnalyzer, LiveLeg, LiveOptions, Record, Stamp};
    use core::net::{IpAddr, Ipv4Addr};
    let leg = |last| LiveLeg {
        source: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        destination: IpAddr::V4(Ipv4Addr::new(239, 69, 1, last)),
        port: 5004,
    };
    let (writer, reader) = tap(16);
    let description = (mode & 2 != 0).then_some(SDP);
    let options = LiveOptions {
        window_ns: 100_000_000,
        analyzer: Options::default(),
    };
    let Ok(mut analyzer) = LiveAnalyzer::new(reader, &[leg(1), leg(2)], description, options)
    else {
        return;
    };
    let mut time_ns: i64 = 1_797_897_600_000_000_000;
    let (mut written, mut dropped, mut taken) = (0u64, 0u64, 0u64);
    // The caller's clock: 10 ms a poll.
    let mut now_ns: i64 = 0;
    taken += analyzer.poll(now_ns) as u64;
    // The outcome never turns back: once a failure always one, and a
    // warning never less.
    // (By `outcome`, not `report`: a whole report at every poll was
    // most of this target's time.)
    let rank = |analyzer: &LiveAnalyzer| match analyzer.outcome() {
        anyway_analyzer::Outcome::Fail => 3,
        anyway_analyzer::Outcome::Warn => 2,
        _ => 0,
    };
    let mut worst = 0;
    while let [s1, s0, flags, q1, q0, t3, t2, t1, t0, payload_type, len, ssrc, tail @ ..] = rest {
        rest = tail;
        time_ns += i64::from(i16::from_be_bytes([*s1, *s0])) * 31_250;
        let record = Record {
            arrival_ns: time_ns,
            stamp: if flags & 4 == 0 {
                Stamp::Kernel
            } else {
                Stamp::User
            },
            // Sometimes a leg that was not given.
            leg: flags & 3,
            sequence: u16::from_be_bytes([*q1, *q0]),
            timestamp: u32::from_be_bytes([*t3, *t2, *t1, *t0]),
            // A few sources, or (mode's bit 3) very many.
            ssrc: match mode & 8 {
                0 => u32::from(*ssrc % 3),
                _ => u32::from_be_bytes([*ssrc, *q1, *q0, *t0]),
            },
            payload_type: *payload_type,
            marker: flags & 8 != 0,
            payload_len: u16::from(*len) * 6,
            payload_hash: u32::from(*q0),
            dscp: (flags & 16 != 0).then_some(34),
            ttl: (flags & 32 != 0).then_some(16),
            on_ptp: flags & 128 != 0,
        };
        if writer.push(&record) {
            written += 1;
        } else {
            dropped += 1;
        }
        if flags & 64 != 0 {
            now_ns += 10_000_000;
            taken += analyzer.poll(now_ns) as u64;
            let now = rank(&analyzer);
            assert!(now >= worst, "the outcome went from {worst} back to {now}");
            worst = now;
        }
    }
    now_ns += 10_000_000;
    taken += analyzer.poll(now_ns) as u64;
    let report = analyzer.report();
    // A window of 100 ms ends at every tenth poll, and is judged or
    // discarded at most 25 ms after, whatever the records' times do.
    let closed = report.totals.windows + report.totals.windows_discarded;
    let ended = (now_ns / 100_000_000) as u64;
    assert!(
        closed + 1 >= ended && closed <= ended,
        "{closed} of {ended}"
    );
    assert_eq!(
        report.last_closed.as_ref().map(|c| c.number),
        (closed > 0).then_some(closed)
    );
    // Good only by evidence: a window judged good, and nothing failed,
    // warned or unjudged, on a leg or in a window.
    if report.outcome == anyway_analyzer::Outcome::Good {
        let t = &report.totals;
        assert!(t.windows_good > 0);
        assert_eq!(
            (t.windows_failed, t.windows_warned, t.windows_discarded),
            (0, 0, 0)
        );
        assert_eq!(worst, 0);
        assert!(report.not_judged.is_empty());
    }
    assert_eq!(report.outcome, analyzer.outcome());
    {
        assert!(report
            .legs
            .iter()
            .all(|leg| leg.verdict.level != anyway_analyzer::Level::Fail));
    }
    assert_eq!(report.legs.len(), 2);
    for window in report.last_window.iter().chain([&report.current]) {
        assert!(window.streams.len() <= 8, "{}", window.streams.len());
    }
    assert_eq!(taken, written);
    assert_eq!(report.totals.records_missed, dropped);
    assert!(report.totals.packets <= written);
    let _ = report.to_string();
}
