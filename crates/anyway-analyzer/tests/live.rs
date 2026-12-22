// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The live analyzer: records of received packets through the tap, the
//! rolling report in windows, what the tap missed, and what this way of
//! measuring does not see.

use std::net::{IpAddr, Ipv4Addr};

use anyway_analyzer::live::{Leg, LiveAnalyzer, LiveOptions, Record, Stamp, tap};
use anyway_analyzer::{CaptureClock, Level, Options};

const START: i64 = 1_797_897_600_000_000_000;
const MS: i64 = 1_000_000;
const SECOND: i64 = 1_000 * MS;

const SDP: &str = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=Live\r\nc=IN IP4 239.69.1.1/32\r\nt=0 0\r\n\
m=audio 5004 RTP/AVP 97\r\na=rtpmap:97 L24/48000/2\r\na=ptime:1\r\n\
a=ts-refclk:ptp=IEEE1588-2008:02-00-00-FF-FE-00-00-01:110\r\na=mediaclk:direct=0\r\n";

fn leg() -> Leg {
    Leg {
        source: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        destination: IpAddr::V4(Ipv4Addr::new(239, 69, 1, 1)),
        port: 5004,
    }
}

/// Packet `n` of a 1 ms, 48 kHz stream whose timestamps are the PTP
/// time of sampling, received 2 ms after.
fn record(n: u32) -> Record {
    let sampled = START + i64::from(n) * MS;
    Record {
        arrival_ns: sampled + 2 * MS,
        stamp: Stamp::Kernel,
        leg: 0,
        sequence: n as u16,
        timestamp: ((i128::from(sampled) * 48_000 / 1_000_000_000) & 0xffff_ffff) as u32,
        ssrc: 7,
        payload_type: 97,
        marker: false,
        payload_len: 288,
        payload_hash: n,
        dscp: None,
        ttl: None,
        on_ptp: false,
    }
}

fn options() -> LiveOptions {
    let mut analyzer = Options::default();
    analyzer.capture_clock = CaptureClock::Ptp;
    LiveOptions {
        window_ns: SECOND,
        analyzer,
    }
}

#[test]
fn a_record_comes_out_of_the_tap_as_it_went_in() {
    let (writer, mut reader) = tap(4);
    let mut one = record(5);
    one.marker = true;
    one.leg = 1;
    one.stamp = Stamp::Hardware;
    one.dscp = Some(34);
    one.ttl = Some(16);
    one.arrival_ns = -3;
    assert!(writer.push(&one));
    assert!(writer.push(&record(6)));
    assert_eq!(reader.pop(), Some(one));
    assert_eq!(reader.pop(), Some(record(6)));
    assert_eq!(reader.pop(), None);
}

#[test]
fn a_full_tap_drops_the_new_record_and_counts_it() {
    let (writer, mut reader) = tap(4);
    for n in 0..4 {
        assert!(writer.push(&record(n)));
    }
    assert!(!writer.push(&record(4)));
    assert!(!writer.push(&record(5)));
    assert_eq!(reader.take_missed(), 2);
    assert_eq!(reader.take_missed(), 0);
    assert_eq!(reader.pop(), Some(record(0)));
    assert!(writer.push(&record(6)));
    for n in [1, 2, 3, 6] {
        assert_eq!(reader.pop(), Some(record(n)));
    }
    assert_eq!(reader.pop(), None);
}

#[test]
fn the_tap_carries_every_record_from_one_thread_to_another() {
    let (writer, mut reader) = tap(64);
    let sender = std::thread::spawn(move || {
        let mut sent = 0u32;
        for n in 0..200_000u32 {
            if writer.push(&record(n)) {
                sent += 1;
            }
        }
        sent
    });
    let mut got = 0u32;
    let mut last = None;
    loop {
        match reader.pop() {
            Some(r) => {
                // In order, whole, never twice.
                assert_eq!(
                    r,
                    record(u32::from(r.sequence) | (r.payload_hash & !0xffff))
                );
                assert!(last.is_none_or(|l| r.payload_hash > l));
                last = Some(r.payload_hash);
                got += 1;
            }
            None if sender.is_finished() => {
                while let Some(_r) = reader.pop() {
                    got += 1;
                }
                break;
            }
            None => std::hint::spin_loop(),
        }
    }
    let sent = sender.join().unwrap();
    assert_eq!(got, sent);
    assert_eq!(u64::from(200_000 - sent), reader.take_missed());
}

#[test]
fn a_good_stream_passes_window_after_window() {
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    for n in 0..3500 {
        assert!(writer.push(&record(n)));
    }
    assert_eq!(live.poll(), 3500);
    let report = live.report();
    assert_eq!(report.totals.windows, 3);
    assert_eq!(report.totals.windows_discarded, 0);
    assert_eq!(report.totals.packets, 3500);
    assert_eq!(report.totals.lost, 0);
    let last = report.last_window.as_ref().expect("a whole window");
    let s = &last.streams[0];
    assert_eq!(s.measures.sequence.lost, 0);
    let timing = s
        .verdicts
        .iter()
        .find(|v| v.check == "sender_timing")
        .unwrap();
    assert_eq!(timing.level, Level::Pass, "{}", timing.text);
    let latency = s
        .verdicts
        .iter()
        .find(|v| v.check == "rtp_timestamp")
        .unwrap();
    assert_eq!(latency.level, Level::Pass, "{}", latency.text);
    assert!((s.timestamp_latency.unwrap().mean_ns - 2e6).abs() < 1e3);
    // The window still filling.
    assert_eq!(report.current.streams[0].measures.packets, 501);
    assert_eq!(report.totals.worst, Level::Pass.max(report.totals.worst));
    assert_ne!(report.totals.worst, Level::Fail);
}

#[test]
fn a_loss_is_counted_once_wherever_it_falls_and_fails_its_window() {
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    // Packets 1000 and 1001 are lost: just where one window ends and
    // the next begins. Packet 2500 is lost in the middle of a window.
    for n in (0..3500).filter(|n| ![1000, 1001, 2500].contains(n)) {
        writer.push(&record(n));
    }
    live.poll();
    let report = live.report();
    assert_eq!(report.totals.lost, 3);
    assert_eq!(report.totals.packets, 3497);
    assert_eq!(report.totals.worst, Level::Fail);
    assert_eq!(report.totals.windows_failed, 2);
}

#[test]
fn a_window_the_tap_missed_records_in_is_not_judged() {
    let (writer, reader) = tap(256);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    let mut n = 0;
    // The reader falls behind in the second window only.
    for burst in [200usize; 20] {
        let second = n / 1000;
        for _ in 0..burst {
            writer.push(&record(n));
            n += 1;
        }
        if second != 1 || n % 1000 == 0 {
            live.poll();
        }
    }
    live.poll();
    let report = live.report();
    assert!(report.totals.records_missed > 0);
    assert_eq!(report.totals.windows_discarded, 1);
    // What the tap dropped is not the network's loss.
    assert_eq!(report.totals.lost, 0);
    assert_ne!(report.totals.worst, Level::Fail);
    assert!(
        report.to_string().contains("1 window(s) not judged"),
        "{report}"
    );
}

#[test]
fn the_report_says_what_this_way_does_not_see() {
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(
        reader,
        &[leg()],
        None,
        LiveOptions {
            window_ns: SECOND,
            analyzer: Options::default(),
        },
    )
    .unwrap();
    for n in 0..1500 {
        let mut r = record(n);
        r.stamp = Stamp::User;
        writer.push(&r);
    }
    live.poll();
    let report = live.report();
    let said = report.not_seen.join("\n");
    for what in [
        "PTP",
        "DSCP",
        "time to live",
        "VLAN",
        "when the program read them",
    ] {
        assert!(said.contains(what), "{what}: {said}");
    }
    let dscp = report.current.streams[0]
        .verdicts
        .iter()
        .find(|v| v.check == "dscp")
        .unwrap();
    assert_eq!(dscp.level, Level::NotMeasured);
    // JSON, and back.
    let json = serde_json::to_string(&report).unwrap();
    let back: anyway_analyzer::live::LiveReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back.totals, report.totals);

    // With DSCP and TTL on the records, and kernel stamps, less is unseen.
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    for n in 0..1500 {
        let mut r = record(n);
        r.dscp = Some(34);
        r.ttl = Some(16);
        writer.push(&r);
    }
    live.poll();
    let said = live.report().not_seen.join("\n");
    assert!(
        !said.contains("DSCP") && !said.contains("when the program read them"),
        "{said}"
    );
    assert!(said.contains("PTP") && said.contains("VLAN"), "{said}");
}

#[test]
fn two_legs_are_a_pair() {
    let (writer, reader) = tap(8192);
    let second = Leg {
        destination: IpAddr::V4(Ipv4Addr::new(239, 69, 2, 1)),
        ..leg()
    };
    let mut live = LiveAnalyzer::new(reader, &[leg(), second], None, options()).unwrap();
    for n in 0..2500 {
        writer.push(&record(n));
        let mut other = record(n);
        other.leg = 1;
        other.arrival_ns += 300_000;
        // Packet 700 is lost on the second leg only.
        if n != 700 {
            writer.push(&other);
        }
    }
    live.poll();
    let report = live.report();
    let window = report.last_window.as_ref().unwrap();
    assert_eq!(window.redundant.len(), 1, "{window}");
    assert_eq!(report.totals.lost, 1);
}

#[test]
fn records_say_when_their_times_are_ptp_time_and_a_change_begins_a_window() {
    // The receiver is not yet locked for 1.5 s: its arrival times are on
    // its own clock, 5 hours from PTP time. Then it locks.
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(
        reader,
        &[leg()],
        Some(SDP),
        LiveOptions {
            window_ns: SECOND,
            analyzer: Options::default(),
        },
    )
    .unwrap();
    for n in 0..4000 {
        let mut r = record(n);
        if n < 1500 {
            r.arrival_ns -= 5 * 3600 * SECOND;
        } else {
            r.on_ptp = true;
        }
        writer.push(&r);
    }
    live.poll();
    let report = live.report();
    // 0..999, 1000..1499 (ended by the change), 1500..2499, 2500..3499.
    assert_eq!(report.totals.windows, 4);
    assert_eq!(report.totals.lost, 0);
    assert_eq!(report.totals.discontinuities, 0);
    assert_ne!(report.totals.worst, Level::Fail);
    let last = report.last_window.as_ref().unwrap();
    let latency = last.streams[0]
        .verdicts
        .iter()
        .find(|v| v.check == "rtp_timestamp")
        .unwrap();
    assert_eq!(latency.level, Level::Pass, "{}", latency.text);
    // The first 1.5 s were not held against PTP time, and that is said.
    assert!(report.not_seen.join(" ").contains("not on PTP time"));

    // Never on PTP time, and not said to be: not measured, and said.
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(
        reader,
        &[leg()],
        Some(SDP),
        LiveOptions {
            window_ns: SECOND,
            analyzer: Options::default(),
        },
    )
    .unwrap();
    for n in 0..1500 {
        writer.push(&record(n));
    }
    live.poll();
    let report = live.report();
    let latency = report.last_window.as_ref().unwrap().streams[0]
        .verdicts
        .iter()
        .find(|v| v.check == "rtp_timestamp")
        .unwrap()
        .clone();
    assert_eq!(latency.level, Level::NotMeasured);
    assert!(report.not_seen.join(" ").contains("not on PTP time"));
}
