// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The live analyzer: records of received packets through the tap, the
//! rolling report in windows, what the tap missed, and what this way of
//! measuring does not see.

use std::net::{IpAddr, Ipv4Addr};

use anyway_analyzer::live::{
    LiveAnalyzer, LiveLeg, LiveOptions, LiveReport, Record, Stamp, TapWriter, WindowSummary, tap,
};
use anyway_analyzer::{CaptureClock, Level, Options, Outcome};

const START: i64 = 1_797_897_600_000_000_000;
const MS: i64 = 1_000_000;
const SECOND: i64 = 1_000 * MS;

const SDP: &str = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=Live\r\nc=IN IP4 239.69.1.1/32\r\nt=0 0\r\n\
m=audio 5004 RTP/AVP 97\r\na=rtpmap:97 L24/48000/2\r\na=ptime:1\r\n\
a=ts-refclk:ptp=IEEE1588-2008:02-00-00-FF-FE-00-00-01:110\r\na=mediaclk:direct=0\r\n";

fn leg() -> LiveLeg {
    LiveLeg {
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

/// Windows of 2 s (one whole second of the delay factor fits in each),
/// the records' times said to be PTP time.
fn options() -> LiveOptions {
    let mut analyzer = Options::default();
    analyzer.capture_clock = CaptureClock::Ptp;
    LiveOptions {
        window_ns: 2 * SECOND,
        analyzer,
    }
}

fn plain() -> LiveOptions {
    LiveOptions {
        window_ns: 2 * SECOND,
        analyzer: Options::default(),
    }
}

/// Runs the receiver's clock from `from_ms` to `to_ms`: each
/// millisecond `at(ms)` gives the records the receiving thread writes,
/// and the measuring thread polls every 50 ms.
fn drive(
    live: &mut LiveAnalyzer,
    writer: &TapWriter,
    from_ms: u32,
    to_ms: u32,
    mut at: impl FnMut(u32) -> Vec<Record>,
) {
    for ms in from_ms..to_ms {
        for record in at(ms) {
            writer.push(&record);
        }
        if ms % 50 == 49 {
            live.poll(i64::from(ms + 1) * MS);
        }
    }
}

fn verdict<'a>(report: &'a LiveReport, check: &str) -> &'a anyway_analyzer::Verdict {
    let window = report.last_window.as_ref().expect("a judged window");
    window.streams[0]
        .verdicts
        .iter()
        .find(|v| v.check == check)
        .unwrap_or_else(|| panic!("no {check} in {window}"))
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
fn the_writer_can_tell_that_its_reader_is_gone() {
    let (writer, reader) = tap(4);
    assert!(!writer.reader_gone());
    drop(reader);
    assert!(writer.reader_gone());
    // Writing on is harmless.
    assert!(writer.push(&record(1)));

    // A live analyzer holds the reader, and lets it go when dropped.
    let (writer, reader) = tap(4);
    let live = LiveAnalyzer::new(reader, &[leg()], None, options()).unwrap();
    assert!(!writer.reader_gone());
    drop(live);
    assert!(writer.reader_gone());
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
    drive(&mut live, &writer, 0, 7000, |ms| vec![record(ms)]);
    let report = live.report();
    // Windows end at 2.05, 4.05 and 6.05 s (the first poll was at
    // 50 ms) and are judged half a second later.
    assert_eq!(report.totals.windows, 3);
    assert_eq!(report.totals.windows_discarded, 0);
    assert_eq!(report.totals.windows_failed, 0);
    assert_eq!(report.totals.packets, 7000);
    assert_eq!(report.totals.lost, 0);
    let closed = report.last_closed.as_ref().unwrap();
    assert_eq!((closed.number, closed.judged), (3, true));
    assert_eq!(closed.packets, vec![2000]);
    let last = report.last_window.as_ref().expect("a whole window");
    let s = &last.streams[0];
    assert_eq!(s.measures.packets, 2000);
    assert_eq!(s.measures.sequence.lost, 0);
    let timing = verdict(&report, "sender_timing");
    assert_eq!(timing.level, Level::Pass, "{}", timing.text);
    let latency = verdict(&report, "rtp_timestamp");
    assert_eq!(latency.level, Level::Pass, "{}", latency.text);
    assert!((s.timestamp_latency.unwrap().mean_ns - 2e6).abs() < 1e3);
    // The window still filling.
    assert_eq!(report.current.streams[0].measures.packets, 950);
    assert_ne!(report.totals.worst, Level::Fail);
    assert_eq!(report.legs.len(), 1);
    assert_eq!(report.legs[0].verdict.level, Level::Pass);
    assert_eq!(report.legs[0].packets, 7000);
}

#[test]
fn a_loss_is_counted_once_wherever_it_falls_and_fails_its_window() {
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    // Packets 2049 and 2050 are lost: the last of one window and the
    // first of the next. Packet 5000 is lost in the middle of a window.
    drive(&mut live, &writer, 0, 7000, |ms| {
        if [2049, 2050, 5000].contains(&ms) {
            vec![]
        } else {
            vec![record(ms)]
        }
    });
    let report = live.report();
    assert_eq!(report.totals.lost, 3);
    assert_eq!(report.totals.packets, 6997);
    assert_eq!(report.totals.worst, Level::Fail);
    assert_eq!(report.totals.windows_failed, 2);
    assert_eq!(report.totals.windows, 3);
}

#[test]
fn a_packet_late_across_a_windows_edge_is_reordered_and_not_lost() {
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    // Packet 2048 comes 4 ms late: after the poll that ends its window.
    drive(&mut live, &writer, 0, 7000, |ms| match ms {
        2048 => vec![],
        2052 => vec![record(2052), record(2048)],
        _ => vec![record(ms)],
    });
    let report = live.report();
    assert_eq!(report.totals.lost, 0, "{:?}", report.totals);
    assert_eq!(report.totals.reordered, 1, "{:?}", report.totals);
    assert_eq!(report.totals.windows, 3);
    assert_eq!(report.totals.windows_failed, 0);
    assert_ne!(report.totals.worst, Level::Fail);
    assert_eq!(report.totals.packets, 7000);
}

#[test]
fn a_stream_that_stops_fails_every_window_after() {
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    drive(&mut live, &writer, 0, 3000, |ms| vec![record(ms)]);
    let before = live.report();
    assert_eq!(before.totals.windows, 1);
    assert_ne!(before.totals.worst, Level::Fail);
    assert_eq!(before.legs[0].verdict.level, Level::Pass);
    // No packet from 3 s on; the measuring thread goes on polling.
    drive(&mut live, &writer, 3000, 5000, |_| vec![]);
    let closed = live.report().last_closed.unwrap();
    assert_eq!((closed.number, closed.worst), (2, Level::Fail));
    assert_eq!(closed.packets, vec![950]);
    assert!(
        closed
            .why
            .contains("no packet of a stream came on leg 1 for 1.1 s within it"),
        "{}",
        closed.why
    );
    drive(&mut live, &writer, 5000, 11_000, |_| vec![]);
    let report = live.report();
    // Windows ended at 2.05, 4.05, 6.05, 8.05 and 10.05 s.
    assert_eq!(report.totals.windows, 5, "{:?}", report.totals);
    // The window to 4.05 s had packets and then none for its last
    // 1.05 s: it fails for that, and the three after had none at all.
    assert_eq!(report.totals.windows_failed, 4, "{:?}", report.totals);
    assert_eq!(report.totals.worst, Level::Fail);
    let closed = report.last_closed.as_ref().unwrap();
    assert_eq!(
        (closed.number, closed.judged, closed.worst),
        (5, true, Level::Fail)
    );
    assert_eq!(closed.packets, vec![0]);
    assert!(
        closed
            .why
            .contains("no packet of a stream came on leg 1 in it"),
        "{}",
        closed.why
    );
    let last = report.last_window.as_ref().unwrap();
    assert_eq!(last.worst, Level::Fail, "{last}");
    let leg = &report.legs[0];
    assert_eq!(leg.verdict.level, Level::Fail);
    assert!(leg.verdict.own_bound);
    assert!(leg.silent_ns.unwrap() >= 7 * SECOND, "{leg:?}");
    assert!(report.to_string().contains("No packet"), "{report}");
    // And when it comes back the leg is heard again; the windows that
    // failed stay failed.
    drive(&mut live, &writer, 11_000, 15_000, |ms| vec![record(ms)]);
    let report = live.report();
    assert_eq!(report.legs[0].verdict.level, Level::Pass);
    assert_eq!(report.totals.worst, Level::Fail);
    assert_eq!(report.totals.windows, 7);
}

#[test]
fn a_leg_that_never_comes_fails_and_so_does_no_stream_at_all() {
    let second = LiveLeg {
        destination: IpAddr::V4(Ipv4Addr::new(239, 69, 2, 1)),
        ..leg()
    };
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg(), second], None, options()).unwrap();
    drive(&mut live, &writer, 0, 3000, |ms| vec![record(ms)]);
    let report = live.report();
    assert_eq!(report.legs[0].verdict.level, Level::Pass);
    assert_eq!(report.legs[1].verdict.level, Level::Fail);
    assert!(
        report.legs[1]
            .verdict
            .text
            .contains("No packet of a stream has come")
    );
    assert_eq!(report.legs[1].silent_ns, None);
    assert_eq!(report.totals.worst, Level::Fail);
    assert_eq!(report.totals.windows, 1);
    assert_eq!(report.totals.windows_failed, 1);
    let closed = report.last_closed.as_ref().unwrap();
    assert_eq!(closed.packets, vec![2050, 0]);
    assert_eq!(closed.worst, Level::Fail);

    // Nothing at all, on the one leg.
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    live.poll(0);
    let report = live.report();
    assert_eq!(report.totals.worst, Level::NotMeasured);
    assert_eq!(report.legs[0].verdict.level, Level::NotMeasured);
    drive(&mut live, &writer, 0, 5000, |_| vec![]);
    let report = live.report();
    assert_eq!(report.totals.packets, 0);
    assert_eq!(report.totals.windows, 2);
    assert_eq!(report.totals.windows_failed, 2);
    assert_eq!(report.totals.worst, Level::Fail);
    assert_eq!(report.legs[0].verdict.level, Level::Fail);
}

#[test]
fn a_window_the_tap_missed_records_in_is_not_judged() {
    let (writer, reader) = tap(256);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    // The reader does not poll from 2.7 s to 3.6 s: the tap of 256
    // fills in the second window only, after the first was judged.
    for ms in 0..9000u32 {
        writer.push(&record(ms));
        if ms % 50 == 49 && !(2700..3600).contains(&ms) {
            live.poll(i64::from(ms + 1) * MS);
        }
    }
    let report = live.report();
    assert!(report.totals.records_missed > 600, "{:?}", report.totals);
    assert_eq!(report.totals.windows_discarded, 1);
    assert_eq!(report.totals.windows, 3);
    // What the tap dropped is not the network's loss.
    assert_eq!(report.totals.lost, 0);
    assert_eq!(report.totals.windows_failed, 0);
    assert_ne!(report.totals.worst, Level::Fail);
    assert!(
        report.to_string().contains("1 window(s) not judged"),
        "{report}"
    );
}

#[test]
fn a_window_not_judged_is_said_to_be_so_when_it_closes() {
    let (writer, reader) = tap(256);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    let mut said = Vec::new();
    for ms in 0..5000u32 {
        writer.push(&record(ms));
        if ms % 50 == 49 && !(2700..3600).contains(&ms) {
            live.poll(i64::from(ms + 1) * MS);
            let closed = live.report().last_closed;
            if let Some(closed) = closed
                && said.last().is_none_or(|(n, _, _)| *n != closed.number)
            {
                said.push((closed.number, closed.judged, closed.worst));
            }
        }
    }
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!((said[0].0, said[0].1), (1, true));
    assert_ne!(said[0].2, Level::Fail);
    // The second is not judged: no level of the first's stands in.
    assert_eq!(said[1], (2, false, Level::NotMeasured));
    let closed = live.report().last_closed.unwrap();
    assert!(closed.why.contains("dropped"), "{}", closed.why);
    let text = live.report().to_string();
    assert!(text.contains("window 2: Not judged"), "{text}");
}

#[test]
fn records_dropped_while_a_window_waits_for_late_packets_discard_it_too() {
    // The reader stops 150 ms after the first window ended: a packet
    // late for that window may be among the records dropped, so what
    // it shows as lost may not have been. Neither window is judged.
    let (writer, reader) = tap(256);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    for ms in 0..7000u32 {
        writer.push(&record(ms));
        if ms % 50 == 49 && !(2200..3100).contains(&ms) {
            live.poll(i64::from(ms + 1) * MS);
        }
    }
    let report = live.report();
    assert_eq!(report.totals.windows_discarded, 2, "{:?}", report.totals);
    assert_eq!(report.totals.windows, 1);
    assert_eq!(report.totals.lost, 0);
    assert_ne!(report.totals.worst, Level::Fail);
}

#[test]
fn the_report_says_what_this_way_does_not_see() {
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], None, plain()).unwrap();
    drive(&mut live, &writer, 0, 1500, |ms| {
        let mut r = record(ms);
        r.stamp = Stamp::User;
        vec![r]
    });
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
    // It is not the platform that is blamed for what was not asked.
    assert!(!said.contains("platform's socket did not give"), "{said}");
    let dscp = report.current.streams[0]
        .verdicts
        .iter()
        .find(|v| v.check == "dscp")
        .unwrap();
    assert_eq!(dscp.level, Level::NotMeasured);
    // JSON, and back.
    let json = serde_json::to_string(&report).unwrap();
    let back: LiveReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back.totals, report.totals);
    assert_eq!(back.legs, report.legs);

    // With DSCP and TTL on the records, and kernel stamps, less is unseen.
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    drive(&mut live, &writer, 0, 1500, |ms| {
        let mut r = record(ms);
        r.dscp = Some(34);
        r.ttl = Some(16);
        vec![r]
    });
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
    let second = LiveLeg {
        destination: IpAddr::V4(Ipv4Addr::new(239, 69, 2, 1)),
        ..leg()
    };
    let mut live = LiveAnalyzer::new(reader, &[leg(), second], None, options()).unwrap();
    drive(&mut live, &writer, 0, 5000, |ms| {
        let mut other = record(ms);
        other.leg = 1;
        other.arrival_ns += 300_000;
        // Packet 700 is lost on the second leg only.
        if ms == 700 {
            vec![record(ms)]
        } else {
            vec![record(ms), other]
        }
    });
    let report = live.report();
    let window = report.last_window.as_ref().unwrap();
    assert_eq!(window.redundant.len(), 1, "{window}");
    assert_eq!(report.totals.lost, 1);
    assert_eq!(report.legs.len(), 2);
}

#[test]
fn records_say_when_their_times_are_ptp_time_and_a_change_does_not_cut_a_window() {
    // The receiver is not yet locked for 2.5 s: its arrival times are on
    // its own clock, 5 hours from PTP time. Then it locks. Packet 2500,
    // the first on the new clock, is lost.
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), plain()).unwrap();
    drive(&mut live, &writer, 0, 9000, |ms| {
        let mut r = record(ms);
        if ms < 2500 {
            r.arrival_ns -= 5 * 3600 * SECOND;
        } else {
            r.on_ptp = true;
        }
        if ms == 2500 { vec![] } else { vec![r] }
    });
    let report = live.report();
    // Whole windows, as ever: the change makes no window of its own.
    assert_eq!(report.totals.windows, 4);
    // The loss at the change is counted.
    assert_eq!(report.totals.lost, 1);
    assert_eq!(report.totals.windows_failed, 1);
    // The change of clock is not a break of the stream's.
    assert_eq!(report.totals.discontinuities, 0);
    let latency = verdict(&report, "rtp_timestamp");
    assert_eq!(latency.level, Level::Pass, "{}", latency.text);
    let s = &report.last_window.as_ref().unwrap().streams[0];
    assert!((s.timestamp_latency.unwrap().mean_ns - 2e6).abs() < 1e3);
    // The first 2.5 s were not held against PTP time, and that is said.
    assert!(report.not_seen.join(" ").contains("not on PTP time"));

    // Never on PTP time, and not said to be: not measured, and said.
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), plain()).unwrap();
    drive(&mut live, &writer, 0, 3000, |ms| vec![record(ms)]);
    let report = live.report();
    let latency = verdict(&report, "rtp_timestamp");
    assert_eq!(latency.level, Level::NotMeasured);
    assert!(report.not_seen.join(" ").contains("not on PTP time"));
}

#[test]
fn a_receiver_whose_clock_flaps_closes_its_windows_and_they_are_not_judged() {
    // On PTP time and off it every 50 ms for 25 s.
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), plain()).unwrap();
    drive(&mut live, &writer, 0, 25_000, |ms| {
        let mut r = record(ms);
        r.on_ptp = (ms / 50) % 2 == 0;
        if !r.on_ptp {
            r.arrival_ns -= 3600 * SECOND;
        }
        vec![r]
    });
    let report = live.report();
    // The windows close, and nothing is lost in them. There is too
    // little on one clock at a time to judge the sender's timing over a
    // whole second, so none of them is judged: not good, and no failure.
    assert_eq!(report.last_closed.as_ref().unwrap().number, 12);
    assert_eq!(
        (report.totals.windows, report.totals.windows_discarded),
        (0, 12),
        "{:?}",
        report.totals
    );
    assert_eq!(report.totals.lost, 0);
    assert_eq!(report.totals.packets, 25_000);
    assert_eq!(report.outcome, Outcome::NotJudged, "{report}");
    assert!(
        report
            .last_closed
            .as_ref()
            .unwrap()
            .why
            .contains("the receiver's clock changed between PTP time and its own 40 time(s)"),
        "{report}"
    );
}

#[test]
fn dropped_records_discard_the_window_whatever_else_happens_there() {
    // The tap overflows while the receiver's clock changes.
    let (writer, reader) = tap(256);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), plain()).unwrap();
    for ms in 0..7000u32 {
        let mut r = record(ms);
        r.on_ptp = ms >= 3100;
        writer.push(&r);
        if ms % 50 == 49 && !(2700..3600).contains(&ms) {
            live.poll(i64::from(ms + 1) * MS);
        }
    }
    let report = live.report();
    assert!(report.totals.records_missed > 600);
    assert_eq!(report.totals.windows_discarded, 1, "{:?}", report.totals);
    assert_eq!(report.totals.windows, 2, "{:?}", report.totals);
    assert_eq!(report.totals.lost, 0);
    assert_ne!(report.totals.worst, Level::Fail);
}

#[test]
fn an_arrival_clock_that_steps_back_an_hour_does_not_stop_the_windows() {
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    drive(&mut live, &writer, 0, 9000, |ms| {
        let mut r = record(ms);
        if ms >= 3000 {
            r.arrival_ns -= 3600 * SECOND;
        }
        vec![r]
    });
    let report = live.report();
    assert_eq!(report.totals.windows, 4, "{:?}", report.totals);
    assert_eq!(report.totals.lost, 0);
    assert_eq!(report.totals.packets, 9000);
    assert_eq!(report.last_closed.as_ref().unwrap().number, 4);
}

#[test]
fn junk_sources_on_the_leg_do_not_swell_the_report_or_hide_the_stream() {
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    // With each packet of the stream, three of other sources: one a
    // packet alone, two of a source that sends a pair in order.
    drive(&mut live, &writer, 0, 7000, |ms| {
        let mut alone = record(ms);
        alone.ssrc = 0x1000_0000 + ms;
        let mut first = record(ms);
        first.ssrc = 0x2000_0000 + ms;
        let mut second = first;
        second.sequence = second.sequence.wrapping_add(1);
        second.timestamp = second.timestamp.wrapping_add(48);
        vec![record(ms), alone, first, second]
    });
    let report = live.report();
    let json = serde_json::to_string(&report).unwrap();
    assert!(json.len() < 200_000, "{} bytes of JSON", json.len());
    let window = report.last_window.as_ref().unwrap();
    assert!(window.streams.len() <= 4, "{}", window.streams.len());
    let s = window
        .streams
        .iter()
        .find(|s| s.measures.ssrc == 7)
        .expect("the stream is in the report");
    assert_eq!(s.measures.packets, 2000);
    assert_eq!(s.measures.sequence.lost, 0);
    // A source that sent in one window and not the next has not
    // stopped the stream: no window fails for it.
    assert_eq!(report.totals.windows_failed, 0, "{window}");
    assert!(window.streams.iter().all(|s| s.measures.packets > 0));
    // What is left out is said, and is not a pass.
    assert!(window.capture.streams_not_reported > 0);
    assert!(window.worst >= Level::Warn);
}

#[test]
fn another_source_that_stops_does_not_fail_the_stream_that_goes_on() {
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    // A second source sends to the leg for 100 ms of the first window.
    drive(&mut live, &writer, 0, 7000, |ms| {
        let mut other = record(ms);
        other.ssrc = 99;
        match ms {
            500..600 => vec![record(ms), other],
            _ => vec![record(ms)],
        }
    });
    let report = live.report();
    assert_eq!(report.totals.windows, 3);
    assert_eq!(report.totals.windows_failed, 0, "{:?}", report.last_closed);
    let window = report.last_window.as_ref().unwrap();
    assert_eq!(window.streams.len(), 1, "{window}");
    assert_eq!(window.streams[0].measures.ssrc, 7);
}

#[test]
fn the_outcome_is_good_only_when_windows_were_judged_and_none_went_unjudged() {
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    assert_eq!(live.report().outcome, Outcome::NotJudged);
    drive(&mut live, &writer, 0, 1500, |ms| vec![record(ms)]);
    // Packets, and no whole window yet.
    assert_eq!(live.report().outcome, Outcome::NotJudged);
    drive(&mut live, &writer, 1500, 7000, |ms| vec![record(ms)]);
    let report = live.report();
    assert_eq!(report.outcome, Outcome::Good, "{report}");
    assert_eq!(report.last_closed.as_ref().unwrap().outcome, Outcome::Good);
    assert_eq!(report.totals.windows_good, 3);
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["outcome"], "good");

    // One window the tap dropped records in: the whole is not good.
    let (writer, reader) = tap(256);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    for ms in 0..9000u32 {
        writer.push(&record(ms));
        if ms % 50 == 49 && !(2700..3600).contains(&ms) {
            live.poll(i64::from(ms + 1) * MS);
        }
    }
    let report = live.report();
    assert_eq!(report.totals.windows_good, 3);
    assert_eq!(report.outcome, Outcome::NotJudged, "{report}");
    assert!(
        report.to_string().contains("Outcome: not judged"),
        "{report}"
    );
}

#[test]
fn packets_on_a_leg_that_make_no_stream_fail_it() {
    // Numbers in no order from the one source: no stream is followed.
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], None, options()).unwrap();
    drive(&mut live, &writer, 0, 5000, |ms| {
        let mut r = record(ms);
        r.sequence = (ms.wrapping_mul(40_503) % 65_536) as u16;
        r.timestamp = ms.wrapping_mul(2_654_435_761);
        vec![r]
    });
    let report = live.report();
    assert_eq!(report.outcome, Outcome::Fail, "{report}");
    assert_eq!(report.totals.windows, 2);
    assert_eq!(report.totals.windows_failed, 2);
    let first = &report.legs[0];
    assert_eq!(first.verdict.level, Level::Fail, "{}", first.verdict.text);
    assert!(
        first.verdict.text.contains("no stream"),
        "{}",
        first.verdict.text
    );
    assert_eq!((first.packets, first.stream_packets), (5000, 0));
    let closed = report.last_closed.as_ref().unwrap();
    assert_eq!(closed.outcome, Outcome::Fail);
    assert!(
        closed.why.contains(
            "no packet of a stream came on leg 1 in it (2000 packets that follow no stream did)"
        ),
        "{}",
        closed.why
    );

    // A stream that loses every other packet from its first is one,
    // and its loss is counted.
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    drive(&mut live, &writer, 0, 5000, |ms| match ms % 2 {
        0 => vec![record(ms)],
        _ => vec![],
    });
    let report = live.report();
    assert_eq!(report.outcome, Outcome::Fail);
    assert_eq!(report.legs[0].verdict.level, Level::Pass);
    assert!(report.totals.lost >= 2400, "{:?}", report.totals);
    assert_eq!(report.totals.windows_failed, 2);
}

#[test]
fn a_silence_inside_a_window_fails_it_and_a_new_source_is_counted() {
    // Windows of 10 s. The stream runs 1 s, is silent 7 s, and comes
    // back from another source: all inside the first window.
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(
        reader,
        &[leg()],
        Some(SDP),
        LiveOptions {
            window_ns: 10 * SECOND,
            ..options()
        },
    )
    .unwrap();
    drive(&mut live, &writer, 0, 12_000, |ms| match ms {
        0..1000 => vec![record(ms)],
        1000..8000 => vec![],
        _ => {
            let mut r = record(ms);
            r.ssrc = 99;
            vec![r]
        }
    });
    let report = live.report();
    let closed = report.last_closed.as_ref().unwrap();
    assert_eq!((closed.number, closed.judged), (1, true));
    assert_eq!(closed.outcome, Outcome::Fail, "{closed:?}");
    assert!(
        closed
            .why
            .contains("no packet of a stream came on leg 1 for 7.0 s within it"),
        "{}",
        closed.why
    );
    assert!((6_900 * MS..=7_100 * MS).contains(&closed.longest_silence_ns[0]));
    assert_eq!(closed.source_changes, vec![1]);
    let t = &report.totals;
    assert!(
        (6_900 * MS..=7_100 * MS).contains(&t.longest_silence_ns),
        "{t:?}"
    );
    assert_eq!(t.source_changes, 1);
    assert_eq!(t.windows_failed, 1);
    let first = &report.legs[0];
    assert_eq!(first.source_changes, 1);
    assert!((6_900 * MS..=7_100 * MS).contains(&first.longest_silence_ns));
    // Packets are coming again; what failed stays failed.
    assert_eq!(first.verdict.level, Level::Pass);
    assert_eq!(report.outcome, Outcome::Fail);

    // A new source with no silence at all warns.
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    drive(&mut live, &writer, 0, 7000, |ms| {
        let mut r = record(ms);
        if ms >= 1000 {
            r.ssrc = 99;
        }
        vec![r]
    });
    let report = live.report();
    assert_eq!(report.totals.source_changes, 1);
    assert_eq!(report.totals.windows_warned, 1, "{:?}", report.totals);
    assert_eq!(report.outcome, Outcome::Warn);
}

#[test]
fn a_poll_that_comes_far_too_late_leaves_its_window_not_judged() {
    // The stream dies at 3.2 s; the caller is away from 3.0 s to 9.0 s.
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    let mut seen: Vec<WindowSummary> = Vec::new();
    let mut failed_at = None;
    for ms in 0..15_000u32 {
        if ms < 3200 {
            writer.push(&record(ms));
        }
        if ms % 50 == 49 && !(3000..9000).contains(&ms) {
            live.poll(i64::from(ms + 1) * MS);
            let report = live.report();
            if let Some(closed) = report.last_closed
                && seen.last().is_none_or(|c| c.number != closed.number)
            {
                seen.push(closed);
            }
            if failed_at.is_none() && report.legs[0].verdict.level == Level::Fail {
                failed_at = Some(ms + 1);
            }
        }
    }
    let report = live.report();
    assert_eq!(report.totals.late_polls, 1);
    // The first window (to 2.05 s) was judged before the caller left.
    assert_eq!((seen[0].number, seen[0].outcome), (1, Outcome::Good));
    // The time the caller was away is one window, not judged; nothing
    // after reads good.
    assert_eq!(
        (seen[1].judged, seen[1].outcome),
        (false, Outcome::NotJudged)
    );
    assert!(
        seen[1].why.contains("was not polled for 6.0 s"),
        "{}",
        seen[1].why
    );
    assert!(
        seen[2..].iter().all(|c| c.outcome == Outcome::Fail),
        "{seen:?}"
    );
    assert!(seen.len() >= 4, "{seen:?}");
    // The dead stream is said within a second or so of the return.
    assert!(
        (10_000..=10_200).contains(&failed_at.unwrap()),
        "{failed_at:?}"
    );
    assert_eq!(report.outcome, Outcome::Fail);

    // A good stream and a caller away for 3 s: not good either.
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    for ms in 0..12_000u32 {
        writer.push(&record(ms));
        if ms % 50 == 49 && !(5000..8000).contains(&ms) {
            live.poll(i64::from(ms + 1) * MS);
        }
    }
    let report = live.report();
    assert_eq!(report.totals.late_polls, 1);
    assert_eq!(report.totals.windows_failed, 0, "{report}");
    assert_eq!(report.outcome, Outcome::NotJudged);
    assert!(
        report.not_seen.join(" ").contains("was not polled"),
        "{:?}",
        report.not_seen
    );
}

#[test]
fn a_callers_clock_that_steps_back_or_jumps_does_not_stop_the_windows() {
    // At 3 s the caller's clock steps back an hour and goes on from
    // there. The stream dies at 8 s.
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    let hour = 3600 * SECOND;
    let mut failed_at = None;
    for ms in 0..14_000u32 {
        if ms < 8000 {
            writer.push(&record(ms));
        }
        if ms % 50 == 49 {
            let now = i64::from(ms + 1) * MS;
            live.poll(if ms >= 3000 { now - hour } else { now });
            if failed_at.is_none() && live.report().legs[0].verdict.level == Level::Fail {
                failed_at = Some(ms + 1);
            }
        }
    }
    let report = live.report();
    let t = &report.totals;
    assert_eq!(t.caller_clock_back, 1);
    // Windows went on closing: 14 s is 6 or 7 of them, one not judged
    // for the step.
    assert!(t.windows + t.windows_discarded >= 6, "{t:?}");
    assert_eq!(t.windows_discarded, 1, "{t:?}");
    assert!(t.windows_failed >= 2, "{t:?}");
    assert!(
        (9_000..=9_200).contains(&failed_at.unwrap()),
        "{failed_at:?}"
    );
    assert_eq!(report.outcome, Outcome::Fail);
    assert!(
        report.not_seen.join(" ").contains("clock went back"),
        "{:?}",
        report.not_seen
    );

    // One wild value far ahead, then the clock as it was.
    let (writer, reader) = tap(8192);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    let mut failed_at = None;
    for ms in 0..14_000u32 {
        if ms < 8000 {
            writer.push(&record(ms));
        }
        if ms % 50 == 49 {
            let now = i64::from(ms + 1) * MS;
            live.poll(if ms == 3049 { i64::MAX } else { now });
            if failed_at.is_none() && live.report().legs[0].verdict.level == Level::Fail {
                failed_at = Some(ms + 1);
            }
        }
    }
    let report = live.report();
    let t = &report.totals;
    assert!(t.windows + t.windows_discarded >= 6, "{t:?}");
    assert!(
        t.windows_discarded >= 1 && t.windows_discarded <= 2,
        "{t:?}"
    );
    assert!(
        (9_000..=9_200).contains(&failed_at.unwrap()),
        "{failed_at:?}"
    );
    assert_eq!(report.outcome, Outcome::Fail);
}

/// How serious an outcome is, for "it never goes back".
fn rank(outcome: Outcome) -> u8 {
    match outcome {
        Outcome::Good => 0,
        Outcome::NotJudged => 1,
        Outcome::Warn => 2,
        _ => 3,
    }
}

/// Holds, from one poll to the next, that an outcome that was a
/// failure stays one, that a warning never becomes less, and that
/// nothing that was a warning, a failure or "not judged" for a reason
/// that stands turns back to good.
#[derive(Default)]
struct Watch {
    worst: Option<Outcome>,
    seen: Vec<(i64, Outcome)>,
}

impl Watch {
    fn poll(&mut self, at_ms: i64, report: &LiveReport) {
        let now = report.outcome;
        if self.seen.last().is_none_or(|(_, o)| *o != now) {
            self.seen.push((at_ms, now));
        }
        if let Some(worst) = self.worst
            && rank(worst) >= 2
        {
            assert!(
                rank(now) >= rank(worst),
                "the outcome went from {worst:?} back to {now:?}: {:?}",
                self.seen
            );
        }
        if self.worst.is_none_or(|w| rank(now) > rank(w)) {
            self.worst = Some(now);
        }
    }
}

/// The reviewer's case: a silence of 7 s read good, fail, good, fail
/// as the windows went by, so a run that ended between exited 0. The
/// failure is shown within a poll or two of the second of silence and
/// never taken back.
#[test]
fn an_outcome_that_failed_never_turns_back() {
    let (writer, reader) = tap(16_384);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    let mut watch = Watch::default();
    let mut failed_at = None;
    for ms in 0..24_000u32 {
        if !(5000..12_000).contains(&ms) {
            writer.push(&record(ms));
        }
        if ms % 50 == 49 {
            live.poll(i64::from(ms + 1) * MS);
            let report = live.report();
            watch.poll(i64::from(ms + 1), &report);
            if report.outcome == Outcome::Fail && failed_at.is_none() {
                failed_at = Some(ms + 1);
            }
            if ms > 6200 {
                assert_eq!(
                    report.outcome,
                    Outcome::Fail,
                    "at {ms} ms: {:?}",
                    watch.seen
                );
            }
        }
    }
    assert!((6000..=6150).contains(&failed_at.unwrap()), "{failed_at:?}");
    assert_eq!(
        watch.seen.iter().map(|(_, o)| *o).collect::<Vec<_>>(),
        vec![Outcome::NotJudged, Outcome::Good, Outcome::Fail],
        "{:?}",
        watch.seen
    );
}

/// What happens in the window still filling when a run ends is in the
/// outcome: a run of good windows that ends just after a change of
/// source, a packet out of order, a tap that overflowed or a late poll
/// is not good.
#[test]
fn what_the_last_part_window_showed_is_in_the_outcome() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Last {
        Nothing,
        Source,
        Reordered,
        Lost,
        Overflow,
        LatePoll,
        Shape,
    }
    for last in [
        Last::Nothing,
        Last::Source,
        Last::Reordered,
        Last::Lost,
        Last::Overflow,
        Last::LatePoll,
        Last::Shape,
    ] {
        // The run ends 0.15 s, 0.4 s and 0.9 s after: before the window
        // closes at 6 s, and before and after what was shown has stood
        // for the half second a late packet is waited for.
        for end in [5450u32, 5700, 5900] {
            let (writer, reader) = tap(512);
            let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
            let mut watch = Watch::default();
            for ms in 0..end {
                let mut r = record(ms);
                let mut send = true;
                match last {
                    Last::Source if ms >= 5300 => r.ssrc = 99,
                    // Packet 5300 comes 4 ms late, after 5303.
                    Last::Reordered if ms == 5300 => send = false,
                    Last::Lost if ms == 5300 => send = false,
                    Last::Shape if ms == 5300 => r.payload_len = 864,
                    _ => {}
                }
                if send {
                    writer.push(&r);
                }
                if last == Last::Reordered && ms == 5304 {
                    let mut late = record(5300);
                    late.arrival_ns += 4 * MS;
                    writer.push(&late);
                }
                let away = match last {
                    // 600 ms without a poll overflows a tap of 512.
                    Last::Overflow => (4650..5300).contains(&ms),
                    // 1.2 s without one is a late poll, with a tap of
                    // 512 it overflows too.
                    Last::LatePoll => (4100..5300).contains(&ms),
                    _ => false,
                };
                if ms % 50 == 49 && !away {
                    live.poll(i64::from(ms + 1) * MS);
                    watch.poll(i64::from(ms + 1), &live.report());
                }
            }
            let report = live.report();
            let expected: &[Outcome] = match last {
                Last::Nothing => &[Outcome::Good],
                Last::Source => &[Outcome::Warn],
                // Shown, and not yet stood long enough to be told from
                // a packet still on its way: not judged; then what it is.
                Last::Reordered => &[Outcome::NotJudged, Outcome::Warn],
                Last::Lost | Last::Shape => &[Outcome::NotJudged, Outcome::Fail],
                Last::Overflow | Last::LatePoll => &[Outcome::NotJudged],
            };
            assert!(
                expected.contains(&report.outcome),
                "{last:?}, ended at {end} ms: {:?}; {:?}\n{report}",
                report.outcome,
                watch.seen
            );
            if end >= 5900 {
                assert_eq!(
                    report.outcome,
                    *expected.last().unwrap(),
                    "{last:?} at {end}: {:?}",
                    watch.seen
                );
            }
        }
    }
}

const PAIR_SDP: &str = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=Live\r\nt=0 0\r\na=group:DUP one two\r\n\
m=audio 5004 RTP/AVP 97\r\nc=IN IP4 239.69.1.1/32\r\na=rtpmap:97 L24/48000/2\r\na=ptime:1\r\n\
a=ts-refclk:ptp=IEEE1588-2008:02-00-00-FF-FE-00-00-01:110\r\na=mediaclk:direct=0\r\na=mid:one\r\n\
m=audio 5004 RTP/AVP 97\r\nc=IN IP4 239.69.2.1/32\r\na=rtpmap:97 L24/48000/2\r\na=ptime:1\r\n\
a=ts-refclk:ptp=IEEE1588-2008:02-00-00-FF-FE-00-00-01:110\r\na=mediaclk:direct=0\r\na=mid:two\r\n";

fn second() -> LiveLeg {
    LiveLeg {
        destination: IpAddr::V4(Ipv4Addr::new(239, 69, 2, 1)),
        ..leg()
    }
}

/// Two legs that do not carry the same packets are not a pair: a
/// failure when a description says they are one stream sent twice,
/// and not judged when nothing says so. Never good.
#[test]
fn two_legs_that_are_not_a_pair_are_not_good() {
    for (description, expected) in [(None, Outcome::NotJudged), (Some(PAIR_SDP), Outcome::Fail)] {
        // The same packets on both: a pair, and good.
        let (writer, reader) = tap(16_384);
        let mut live =
            LiveAnalyzer::new(reader, &[leg(), second()], description, options()).unwrap();
        drive(&mut live, &writer, 0, 7000, |ms| {
            let mut other = record(ms);
            other.leg = 1;
            other.arrival_ns += 300_000;
            vec![record(ms), other]
        });
        let report = live.report();
        assert_eq!(report.outcome, Outcome::Good, "{description:?}\n{report}");
        // Another stream on the second leg.
        let (writer, reader) = tap(16_384);
        let mut live =
            LiveAnalyzer::new(reader, &[leg(), second()], description, options()).unwrap();
        drive(&mut live, &writer, 0, 7000, |ms| {
            let mut other = record(ms);
            other.arrival_ns += 300_000;
            other.leg = 1;
            other.sequence = other.sequence.wrapping_add(40_000);
            other.payload_hash ^= 0x5555;
            vec![record(ms), other]
        });
        let report = live.report();
        assert_eq!(report.outcome, expected, "{description:?}\n{report}");
        let closed = report.last_closed.as_ref().unwrap();
        assert_eq!(closed.outcome, expected);
        assert!(closed.why.contains("pair"), "{}", closed.why);
        if description.is_none() {
            assert!(
                report.not_judged.iter().any(|w| w.contains("not judged")),
                "{:?}",
                report.not_judged
            );
        }
        // The legs part in the window still open, and the run ends
        // before it is judged: not good either.
        let (writer, reader) = tap(16_384);
        let mut live =
            LiveAnalyzer::new(reader, &[leg(), second()], description, options()).unwrap();
        let mut watch = Watch::default();
        for ms in 0..7900u32 {
            let mut other = record(ms);
            other.leg = 1;
            other.arrival_ns += 300_000;
            if ms >= 6050 {
                // Another stream, from the window's start: other
                // numbers, timestamps that go on, another payload.
                other.sequence = other.sequence.wrapping_add(40_000);
                other.ssrc = 99;
                other.payload_hash ^= 0x5555;
            }
            writer.push(&record(ms));
            writer.push(&other);
            if ms % 50 == 49 {
                live.poll(i64::from(ms + 1) * MS);
                watch.poll(i64::from(ms + 1), &live.report());
            }
        }
        assert_ne!(live.report().outcome, Outcome::Good, "{:?}", watch.seen);
    }
}

/// Good says beside the word which checks were not made: here the RTP
/// timestamps, which nothing was said to be PTP time for.
#[test]
fn a_good_live_report_lists_the_checks_not_made() {
    let (writer, reader) = tap(16_384);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), plain()).unwrap();
    drive(&mut live, &writer, 0, 7000, |ms| vec![record(ms)]);
    let report = live.report();
    assert_eq!(report.outcome, Outcome::Good, "{report}");
    assert!(
        report
            .checks_not_made
            .iter()
            .any(|c| c.ends_with("rtp_timestamp")),
        "{:?}",
        report.checks_not_made
    );
    let text = report.to_string();
    let line = text.lines().next().unwrap();
    assert!(
        line.starts_with("Outcome: good, of the checks that were made"),
        "{line}"
    );
    assert!(text.contains("Checks not made"), "{text}");
    // And what no run shows: a stream or a leg that stopped in its
    // last second. Beside the word, in text and JSON.
    let last = "the last 1 s of the run: live_silence (a stream or a leg that stopped in it is not seen to have stopped: a stop is seen once no packet came for 1 s)";
    assert!(text.contains(last), "{text}");
    let json = serde_json::to_value(&report).unwrap();
    let listed = json["checks_not_made"].as_array().unwrap();
    assert_eq!(listed.last().unwrap(), last);
    // The outcome alone, without the report, is the same word.
    assert_eq!(live.outcome(), report.outcome);
}

/// A small generator of numbers, the same on every run.
struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// What is put into a run.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Fault {
    None,
    /// No packet for this many milliseconds, then the stream again.
    Silence(u32),
    /// As [`Fault::Silence`], and the stream comes back from another
    /// source.
    SilenceAndSource(u32),
    /// One packet in this many is lost from then on.
    Loss(u32),
    /// This many packets lost in a row.
    Burst(u32),
    /// Another source takes over with no pause.
    Source,
    /// The clock the packets are timed on steps by this many
    /// milliseconds.
    PacketClock(i64),
    /// The caller does not poll for this many milliseconds.
    Away(u32),
    /// The caller's clock steps back by this many milliseconds.
    CallerBack(i64),
    /// The numbers follow no order from then on.
    NoOrder,
    /// The stream stops for good.
    Dies,
    /// One packet in this many has six channels from then on.
    Shape(u32),
    /// Two legs, the second with no packet ever.
    LegAbsent,
    /// Two legs, the second stopping for good.
    LegDies,
    /// Two legs, the second carrying another stream from then on.
    LegsApart,
}

impl Fault {
    fn two_legs(self) -> bool {
        matches!(self, Fault::LegAbsent | Fault::LegDies | Fault::LegsApart)
    }
}

/// Runs a 1 ms stream with `fault` put in at `at` ms, for `after` ms
/// more, on one leg or on `legs` two, with windows of 2 s and a poll
/// every 50 ms; the windows as they closed, and the last report. At
/// every poll the outcome is held not to turn back ([`Watch`]).
fn run_with(
    fault: Fault,
    legs: usize,
    at: u32,
    after: u32,
    dice: &mut Dice,
) -> (Vec<WindowSummary>, LiveReport) {
    let (writer, reader) = tap(32_768);
    let all = [leg(), second()];
    let mut live = LiveAnalyzer::new(
        reader,
        &all[..legs],
        Some(if legs == 2 { PAIR_SDP } else { SDP }),
        options(),
    )
    .unwrap();
    let mut watch = Watch::default();
    let mut closed: Vec<WindowSummary> = Vec::new();
    let mut caller_shift = 0i64;
    let mut n = dice.below(65_536) as u32;
    for ms in 0..at + after {
        let since = ms.checked_sub(at);
        // Timestamps by the time, numbers from anywhere.
        let mut r = record(ms);
        r.sequence = n as u16;
        r.payload_hash = n;
        let mut send = true;
        match (fault, since) {
            (Fault::Silence(length) | Fault::SilenceAndSource(length), Some(since)) => {
                send = since >= length;
                if matches!(fault, Fault::SilenceAndSource(_)) {
                    r.ssrc = 99;
                }
            }
            (Fault::Loss(every), Some(since)) => send = since % every != 0,
            (Fault::Burst(length), Some(since)) => send = since >= length,
            (Fault::Source, Some(_)) => r.ssrc = 99,
            (Fault::PacketClock(step), Some(_)) => r.arrival_ns += step * MS,
            (Fault::NoOrder, Some(_)) => {
                r.sequence = dice.below(65_536) as u16;
                r.timestamp = dice.next() as u32;
            }
            (Fault::Dies, Some(_)) => send = false,
            (Fault::Shape(every), Some(since)) if since.is_multiple_of(every) => {
                r.payload_len = 864
            }
            _ => {}
        }
        // The second leg carries the same packets, 300 µs behind.
        let mut other = r;
        other.leg = 1;
        other.arrival_ns += 300_000;
        let twice = legs == 2
            && match (fault, since) {
                (Fault::LegAbsent, _) | (Fault::LegDies, Some(_)) => false,
                (Fault::LegsApart, Some(_)) => {
                    other.sequence = other.sequence.wrapping_add(40_000);
                    other.payload_hash ^= 0x5555;
                    true
                }
                _ => true,
            };
        // A sender that is silent sends nothing and numbers nothing; one
        // whose packets are lost numbered them.
        let numbered = send || matches!(fault, Fault::Loss(_) | Fault::Burst(_));
        if send {
            writer.push(&r);
            if twice {
                writer.push(&other);
            }
        }
        if numbered {
            n = n.wrapping_add(1);
        }
        if let (Fault::CallerBack(step), Some(0)) = (fault, since) {
            caller_shift = -step * MS;
        }
        let away = matches!((fault, since), (Fault::Away(length), Some(since)) if since < length);
        if ms % 50 == 49 && !away {
            live.poll(i64::from(ms + 1) * MS + caller_shift);
            watch.poll(i64::from(ms + 1), &live.report());
            if let Some(window) = live.report().last_closed
                && closed.last().is_none_or(|c| c.number != window.number)
            {
                closed.push(window);
            }
        }
    }
    (closed, live.report())
}

/// The rule each review found broken in a new place, held for a stream
/// as it is received: whatever fault is put into a run, of whatever
/// size and wherever it falls against the windows and the polls, the
/// run never reads good, and at least one window does not; and the
/// same runs with no fault read good, so the rule is not held by
/// failing everything.
#[test]
fn no_live_run_with_a_fault_reads_good() {
    let mut dice = Dice(0x11fe);
    for run in 0..420u32 {
        let at = 300 + dice.below(9000) as u32;
        let fault = match dice.below(14) {
            0 => Fault::Silence(1200 + dice.below(7000) as u32),
            1 => Fault::SilenceAndSource(1200 + dice.below(7000) as u32),
            2 => Fault::Loss(2 + dice.below(500) as u32),
            3 => Fault::Burst(1 + dice.below(4000) as u32),
            4 => Fault::Source,
            5 => {
                let size = 20 + dice.below(3_600_000) as i64;
                Fault::PacketClock(if dice.below(2) == 0 { size } else { -size })
            }
            6 => Fault::Away(1200 + dice.below(9000) as u32),
            7 => Fault::CallerBack(100 + dice.below(7_200_000) as i64),
            8 => Fault::NoOrder,
            9 => Fault::Dies,
            10 => Fault::Shape(1 + dice.below(300) as u32),
            11 => Fault::LegAbsent,
            12 => Fault::LegDies,
            _ => Fault::LegsApart,
        };
        let legs = if fault.two_legs() { 2 } else { 1 };
        // Long enough for the fault to be over and its windows closed.
        let length = match fault {
            Fault::Silence(ms)
            | Fault::SilenceAndSource(ms)
            | Fault::Burst(ms)
            | Fault::Away(ms) => ms,
            _ => 0,
        };
        // Every third run ends wherever it ends, in the middle of a
        // window and as little as 150 ms after the fault: what the
        // part window shows must be in the outcome.
        let whole = run % 3 != 0;
        // A stream or a leg that stops is said to have stopped after a
        // second with no packet (the tool's bound): a run that ends
        // sooner has not seen it stop.
        let least = match fault {
            Fault::Dies | Fault::LegDies => 1150,
            _ => 150,
        };
        let after = match whole {
            true => length + 5200,
            false => length + least + dice.below(5000) as u32,
        };
        let (closed, report) = run_with(fault, legs, at, after, &mut dice);
        assert_ne!(
            report.outcome,
            Outcome::Good,
            "run {run}: {fault:?} at {at} ms for {after} ms more reads good:\n{report}"
        );
        assert!(
            !whole || closed.iter().any(|c| c.outcome != Outcome::Good),
            "run {run}: {fault:?} at {at} ms: every window reads good: {closed:?}"
        );
        // The same run with no fault is good in every window.
        if run % 10 == 0 {
            let (closed, report) = run_with(Fault::None, legs, at, length + 5200, &mut dice);
            assert_eq!(report.outcome, Outcome::Good, "run {run}:\n{report}");
            assert!(closed.len() >= 2);
            assert!(
                closed.iter().all(|c| c.outcome == Outcome::Good),
                "{closed:?}"
            );
        }
    }
}

/// A description of one stream, or of two that are one sent twice.
fn shape_sdp(frames: u32, format: &str, legs: usize) -> String {
    let ptime = f64::from(frames) / 48.0;
    let media = |group: &str, mid: &str| {
        format!(
            "m=audio 5004 RTP/AVP 97\r\nc=IN IP4 {group}/32\r\na=rtpmap:97 {format}\r\na=ptime:{ptime:.3}\r\n\
             a=ts-refclk:ptp=IEEE1588-2008:02-00-00-FF-FE-00-00-01:110\r\na=mediaclk:direct=0\r\na=mid:{mid}\r\n"
        )
    };
    let head = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=Shape\r\nt=0 0\r\n";
    match legs {
        1 => format!("{head}{}", media("239.69.1.1", "one")),
        _ => format!(
            "{head}a=group:DUP one two\r\n{}{}",
            media("239.69.1.1", "one"),
            media("239.69.2.1", "two")
        ),
    }
}

/// A false alarm is as bad as a missed fault. Every good stream that
/// is sent (packet times from 125 µs to 14 ms; one leg and two;
/// described and not; polled often and seldom) is good at every poll
/// from its first judged window on: never a failure, a warning or
/// "not judged", at a window's start or anywhere else.
#[test]
fn every_good_stream_is_good_at_every_poll_once_a_window_was_judged() {
    // Frames a packet at 48 kHz, and a format whose packets fit
    // AES67's 1440 bytes.
    let shapes: [(u32, &str, u16); 9] = [
        (6, "L24/48000/2", 6),
        (12, "L24/48000/2", 6),
        (16, "L24/48000/2", 6),
        (48, "L24/48000/2", 6),
        (192, "L24/48000/2", 6),
        (240, "L24/48000/2", 6),
        (384, "L16/48000/1", 2),
        (480, "L16/48000/1", 2),
        (672, "L16/48000/1", 2),
    ];
    let mut runs = 0;
    for (frames, format, frame_bytes) in shapes {
        for legs in [1usize, 2] {
            for described in [true, false] {
                for poll_ms in [10i64, 50, 240] {
                    runs += 1;
                    let said = format!(
                        "{frames} frames a packet, {legs} leg(s), described {described}, polled every {poll_ms} ms"
                    );
                    let sdp = shape_sdp(frames, format, legs);
                    let given = [leg(), second()];
                    let (writer, reader) = tap(65_536);
                    let mut live = LiveAnalyzer::new(
                        reader,
                        &given[..legs],
                        described.then_some(sdp.as_str()),
                        options(),
                    )
                    .unwrap_or_else(|e| panic!("{said}: {e:?}"));
                    // The time of a packet, exactly: frames at 48 kHz.
                    let at =
                        |n: u64| START + (n * u64::from(frames) * 1_000_000_000 / 48_000) as i64;
                    let (mut n, mut judged) = (0u64, false);
                    let mut seen: Vec<(i64, Outcome)> = Vec::new();
                    for now_ms in (poll_ms..=9000).step_by(poll_ms as usize) {
                        while at(n) < START + now_ms * MS {
                            let one = Record {
                                arrival_ns: at(n) + 2 * MS,
                                stamp: Stamp::Kernel,
                                leg: 0,
                                sequence: n as u16,
                                timestamp: ((i128::from(START) * 48_000 / 1_000_000_000
                                    + i128::from(n) * i128::from(frames))
                                    & 0xffff_ffff)
                                    as u32,
                                ssrc: 7,
                                payload_type: 97,
                                marker: false,
                                payload_len: frames as u16 * frame_bytes,
                                payload_hash: n as u32,
                                dscp: Some(34),
                                ttl: Some(16),
                                on_ptp: false,
                            };
                            assert!(writer.push(&one));
                            if legs == 2 {
                                let mut two = one;
                                two.leg = 1;
                                two.arrival_ns += 300_000;
                                assert!(writer.push(&two));
                            }
                            n += 1;
                        }
                        live.poll(now_ms * MS);
                        let now = live.outcome();
                        if seen.last().is_none_or(|(_, o)| *o != now) {
                            seen.push((now_ms, now));
                        }
                        let report = live.report();
                        judged |= report.totals.windows > 0;
                        if judged {
                            assert_eq!(now, Outcome::Good, "{said}: {seen:?}\n{report}");
                            assert_eq!(report.outcome, Outcome::Good);
                        }
                    }
                    assert!(judged, "{said}: {seen:?}");
                    let totals = live.report().totals;
                    assert_eq!(totals.windows, totals.windows_good, "{said}: {totals:?}");
                    assert_eq!(totals.windows_discarded, 0, "{said}: {totals:?}");
                }
            }
        }
    }
    assert_eq!(runs, 108);
}

/// Packets lost are lost whatever the caller's clock does: the
/// numbering does not run on it. A caller whose clock goes back every
/// few polls, or who polls every 1.2 s, gets no window judged for its
/// timing, and still a failure and the count of what was lost.
#[test]
fn loss_fails_though_the_callers_clock_leaves_no_window_judged() {
    for (what, back_every, poll_ms) in [
        ("back every 2nd poll", Some(2u32), 50u32),
        ("back every 3rd poll", Some(3), 50),
        ("back every 4th poll", Some(4), 50),
        ("a poll every 1.2 s", None, 1200),
    ] {
        let (writer, reader) = tap(16_384);
        let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
        let mut watch = Watch::default();
        let (mut polls, mut offset_ms, mut sent_lost) = (0u32, 0i64, 0u64);
        for ms in 0..20_000u32 {
            // One packet in ten is lost on the way.
            match ms % 10 == 3 {
                true => sent_lost += 1,
                false => assert!(writer.push(&record(ms))),
            }
            if ms % poll_ms == poll_ms - 1 {
                polls += 1;
                if back_every.is_some_and(|k| polls.is_multiple_of(k)) {
                    offset_ms -= 100;
                }
                let now_ms = i64::from(ms + 1) + offset_ms;
                live.poll(now_ms * MS);
                watch.poll(i64::from(ms + 1), &live.report());
            }
        }
        let report = live.report();
        assert_eq!(
            report.outcome,
            Outcome::Fail,
            "{what}: {:?}\n{report}",
            watch.seen
        );
        assert_eq!(report.totals.worst, Level::Fail, "{what}");
        // All but what the windows still open hold.
        assert!(
            report.totals.lost > sent_lost * 8 / 10 && report.totals.lost <= sent_lost,
            "{what}: {} of {sent_lost} lost: {:?}",
            report.totals.lost,
            report.totals
        );
        assert!(
            report.totals.caller_clock_back + report.totals.late_polls > 3,
            "{what}: {:?}",
            report.totals
        );
        let closed = report.last_closed.as_ref().unwrap();
        assert!(
            closed.why.starts_with("Failed: ") && closed.why.contains("Not judged: "),
            "{what}: {}",
            closed.why
        );
    }
    // The same callers and no loss: no failure, and nothing judged good
    // that was not.
    let (writer, reader) = tap(16_384);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    for ms in 0..20_000u32 {
        writer.push(&record(ms));
        if ms % 1200 == 1199 {
            live.poll(i64::from(ms + 1) * MS);
        }
    }
    let report = live.report();
    assert_eq!(report.outcome, Outcome::NotJudged, "{report}");
    assert_eq!(report.totals.lost, 0);
}

/// "Good" says beside the word what it cannot: a stop in the last
/// second is not seen.
#[test]
fn the_good_line_says_a_stop_in_the_last_second_is_not_seen() {
    let (writer, reader) = tap(16_384);
    let mut live = LiveAnalyzer::new(reader, &[leg()], Some(SDP), options()).unwrap();
    drive(&mut live, &writer, 0, 7000, |ms| vec![record(ms)]);
    let report = live.report();
    assert_eq!(report.outcome, Outcome::Good);
    let text = report.to_string();
    let line = text.lines().next().unwrap();
    assert!(
        line.starts_with("Outcome: good, ")
            && line.ends_with("; a stop in the last second is not seen"),
        "{line}"
    );
}
