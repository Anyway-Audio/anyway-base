// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The live analyzer: records of received packets through the tap, the
//! rolling report in windows, what the tap missed, and what this way of
//! measuring does not see.

use std::net::{IpAddr, Ipv4Addr};

use anyway_analyzer::live::{
    LiveAnalyzer, LiveLeg, LiveOptions, LiveReport, Record, Stamp, TapWriter, tap,
};
use anyway_analyzer::{CaptureClock, Level, Options};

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
            .contains("no packet came on leg 1 for the last 1.1 s"),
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
    assert!(closed.why.contains("no packet"), "{}", closed.why);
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
    assert!(report.legs[1].verdict.text.contains("No packet has come"));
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
    // The reader does not poll from 2.7 s to 3.7 s: the tap of 256
    // fills in the second window only, after the first was judged.
    for ms in 0..9000u32 {
        writer.push(&record(ms));
        if ms % 50 == 49 && !(2700..3700).contains(&ms) {
            live.poll(i64::from(ms + 1) * MS);
        }
    }
    let report = live.report();
    assert!(report.totals.records_missed > 700, "{:?}", report.totals);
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
        if ms % 50 == 49 && !(2700..3700).contains(&ms) {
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
        if ms % 50 == 49 && !(2200..3200).contains(&ms) {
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
fn a_receiver_whose_clock_flaps_still_gets_whole_windows() {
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
    assert_eq!(report.totals.windows, 12, "{:?}", report.totals);
    assert_eq!(report.totals.lost, 0);
    assert_eq!(report.totals.packets, 25_000);
    // Too little on one clock at a time to pass a sender's timing on.
    let timing = verdict(&report, "sender_timing");
    assert_ne!(timing.level, Level::Pass, "{}", timing.text);
    assert_ne!(timing.level, Level::Fail, "{}", timing.text);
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
        if ms % 50 == 49 && !(2700..3700).contains(&ms) {
            live.poll(i64::from(ms + 1) * MS);
        }
    }
    let report = live.report();
    assert!(report.totals.records_missed > 700);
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
