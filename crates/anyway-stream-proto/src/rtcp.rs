// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! RTCP of one RTP stream (RFC 3550 section 6): sender and receiver
//! reports, the CNAME that goes with them, and the goodbye. No I/O, no
//! allocation.
//!
//! What a receiver report proves: its block about a stream repeats the
//! middle of the NTP time of the last sender report its writer received
//! ([`ReportBlock::last_sr`]). A sender that finds a time of its own there
//! knows that the receiver was alive after it sent that report, and that
//! whoever wrote the answer saw the report. A report without it (0) says
//! that no sender report came yet, and anyone can write one.
//!
//! ```
//! use anyway_stream_proto::rtcp::{Compound, Outgoing, ReportBlock, SenderInfo, MAX_BYTES};
//!
//! let mut out = [0; MAX_BYTES];
//! let sent = SenderInfo::new(0x0102_0304_0506_0708, 960, 20, 5760);
//! let length = Outgoing::new(1, b"a").sender(&sent).write(&mut out);
//! let read = Compound::read(&out[..length]).unwrap();
//! assert_eq!((read.from(), read.sender_info()), (1, Some(sent)));
//!
//! let mut block = ReportBlock::new(1);
//! block.last_sr = sent.middle();
//! let length = Outgoing::new(2, b"b").about(&block).write(&mut out);
//! let read = Compound::read(&out[..length]).unwrap();
//! assert_eq!(read.about(1).unwrap().last_sr, 0x0304_0506);
//! ```

use core::fmt;

const SENDER_REPORT: u8 = 200;
const RECEIVER_REPORT: u8 = 201;
const SOURCE_DESCRIPTION: u8 = 202;
const BYE: u8 = 203;
const CNAME: u8 = 1;
/// Bytes of a sender report's own part, and of one report block.
const SENDER_BYTES: usize = 20;
const BLOCK_BYTES: usize = 24;

/// The longest CNAME [`Outgoing`] writes: a longer one is cut.
pub const MAX_CNAME: usize = 32;
/// Room for the largest compound packet [`Outgoing`] writes.
pub const MAX_BYTES: usize = 8 + SENDER_BYTES + BLOCK_BYTES + 8 + 2 + MAX_CNAME + 2 + 8;

/// Why a datagram is not taken as RTCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RtcpError {
    /// Shorter than a report, or than its own lengths say.
    Truncated,
    /// Not version 2, padding where none may be, or a first packet that is
    /// no report: what RFC 3550 A.2 has a reader check. RTP on RTCP's port
    /// ends here.
    NotRtcp,
}

impl fmt::Display for RtcpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RtcpError::Truncated => "RTCP cut short",
            RtcpError::NotRtcp => "not RTCP",
        })
    }
}

impl core::error::Error for RtcpError {}

/// What a sender report says of the stream sent (RFC 3550 6.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SenderInfo {
    /// The wall clock as NTP has it: seconds since 1900 in the upper half,
    /// the fraction in the lower.
    pub ntp: u64,
    /// The RTP timestamp at that time.
    pub timestamp: u32,
    /// Packets sent.
    pub packets: u32,
    /// Bytes of payload sent.
    pub octets: u32,
}

impl SenderInfo {
    /// These figures.
    pub const fn new(ntp: u64, timestamp: u32, packets: u32, octets: u32) -> SenderInfo {
        SenderInfo {
            ntp,
            timestamp,
            packets,
            octets,
        }
    }

    /// The middle 32 bits of the NTP time, as a receiver repeats them in
    /// [`ReportBlock::last_sr`].
    pub const fn middle(&self) -> u32 {
        (self.ntp >> 16) as u32
    }
}

/// What a report says of one stream received (RFC 3550 6.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReportBlock {
    /// The stream's SSRC.
    pub source: u32,
    /// The share of packets lost since the last report, in 256ths.
    pub fraction_lost: u8,
    /// Packets lost since the start; below 0 when duplicates came. Written
    /// as the 24 bits it has, at the nearest value they hold.
    pub lost: i32,
    /// The highest sequence number received, with its count of wraps above.
    pub highest: u32,
    /// The arrival jitter, in timestamp units.
    pub jitter: u32,
    /// [`SenderInfo::middle`] of the last sender report received; 0 when
    /// none was.
    pub last_sr: u32,
    /// The time since it came, in 65,536ths of a second; 0 when none did.
    pub delay_since_last_sr: u32,
}

impl ReportBlock {
    /// A report about `source` with every figure 0.
    pub const fn new(source: u32) -> ReportBlock {
        ReportBlock {
            source,
            fraction_lost: 0,
            lost: 0,
            highest: 0,
            jitter: 0,
            last_sr: 0,
            delay_since_last_sr: 0,
        }
    }

    fn read(b: &[u8; BLOCK_BYTES]) -> ReportBlock {
        let word = |at: usize| u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        ReportBlock {
            source: word(0),
            fraction_lost: b[4],
            // The sign of the 24 bits is kept.
            lost: (word(4) << 8) as i32 >> 8,
            highest: word(8),
            jitter: word(12),
            last_sr: word(16),
            delay_since_last_sr: word(20),
        }
    }
}

/// One RTCP packet of a compound, its length already checked.
#[derive(Clone, Copy)]
struct Packet<'a> {
    count: usize,
    kind: u8,
    /// What follows the header word.
    body: &'a [u8],
}

/// The packet at the front of `rest`, and what follows it.
fn split(rest: &[u8]) -> Result<(Packet<'_>, &[u8]), RtcpError> {
    let Some(head) = rest.first_chunk::<4>() else {
        return Err(RtcpError::Truncated);
    };
    if head[0] >> 6 != 2 {
        return Err(RtcpError::NotRtcp);
    }
    let length = 4 * (u16::from_be_bytes([head[2], head[3]]) as usize + 1);
    let (packet, after) = rest.split_at_checked(length).ok_or(RtcpError::Truncated)?;
    let mut body = &packet[4..];
    if head[0] & 0x20 != 0 {
        // Padding: the last packet's only, and its last byte counts it.
        let padding = body.last().copied().unwrap_or(0) as usize;
        if !after.is_empty() || padding == 0 || !padding.is_multiple_of(4) || padding > body.len() {
            return Err(RtcpError::NotRtcp);
        }
        body = &body[..body.len() - padding];
    }
    let packet = Packet {
        count: (head[0] & 0x1f) as usize,
        kind: head[1],
        body,
    };
    Ok((packet, after))
}

/// A compound RTCP packet received, its lengths checked to the last byte.
#[derive(Clone, Copy)]
pub struct Compound<'a> {
    datagram: &'a [u8],
}

impl<'a> Compound<'a> {
    /// Reads a datagram: a compound packet that begins with a sender or
    /// receiver report (RFC 3550 6.1) and whose lengths add up to the
    /// datagram's. Packets of other kinds in it are passed over.
    pub fn read(datagram: &'a [u8]) -> Result<Compound<'a>, RtcpError> {
        let (first, mut rest) = split(datagram)?;
        if !matches!(first.kind, SENDER_REPORT | RECEIVER_REPORT) || datagram[0] & 0x20 != 0 {
            return Err(RtcpError::NotRtcp);
        }
        let mut packet = first;
        loop {
            let least = match packet.kind {
                SENDER_REPORT => 4 + SENDER_BYTES + packet.count * BLOCK_BYTES,
                RECEIVER_REPORT => 4 + packet.count * BLOCK_BYTES,
                BYE => packet.count * 4,
                _ => 0,
            };
            if packet.body.len() < least {
                return Err(RtcpError::Truncated);
            }
            if rest.is_empty() {
                return Ok(Compound { datagram });
            }
            (packet, rest) = split(rest)?;
        }
    }

    fn packets(&self) -> impl Iterator<Item = Packet<'a>> + use<'a> {
        let mut rest = self.datagram;
        core::iter::from_fn(move || {
            let (packet, after) = split(rest).ok()?;
            rest = after;
            Some(packet)
        })
    }

    /// The SSRC of who sent it.
    pub fn from(&self) -> u32 {
        let d = self.datagram;
        u32::from_be_bytes([d[4], d[5], d[6], d[7]])
    }

    /// What it says of the stream its sender sends, if it begins with a
    /// sender report.
    pub fn sender_info(&self) -> Option<SenderInfo> {
        let first = self.packets().next()?;
        let b = first.body.get(4..4 + SENDER_BYTES)?;
        if first.kind != SENDER_REPORT {
            return None;
        }
        let word = |at: usize| u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        Some(SenderInfo {
            ntp: u64::from(word(0)) << 32 | u64::from(word(4)),
            timestamp: word(8),
            packets: word(12),
            octets: word(16),
        })
    }

    /// What it says of the stream `source`, if it reports on it: the first
    /// such block, from the reports of the sender of the packet only.
    pub fn about(&self, source: u32) -> Option<ReportBlock> {
        let from = self.from().to_be_bytes();
        self.packets()
            .filter_map(|packet| {
                let skip = match packet.kind {
                    SENDER_REPORT => 4 + SENDER_BYTES,
                    RECEIVER_REPORT => 4,
                    _ => return None,
                };
                let blocks = packet.body.get(skip..)?;
                (packet.body[..4] == from).then_some((blocks, packet.count))
            })
            .flat_map(|(blocks, count)| blocks.as_chunks::<BLOCK_BYTES>().0.iter().take(count))
            .map(ReportBlock::read)
            .find(|block| block.source == source)
    }

    /// Whether its sender says goodbye in it (BYE, RFC 3550 6.6).
    pub fn says_goodbye(&self) -> bool {
        let from = self.from().to_be_bytes();
        self.packets().any(|packet| {
            packet.kind == BYE
                && packet
                    .body
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .take(packet.count)
                    .any(|source| *source == from)
        })
    }
}

impl fmt::Debug for Compound<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Compound")
            .field("from", &self.from())
            .field("sender_info", &self.sender_info())
            .field("says_goodbye", &self.says_goodbye())
            .finish_non_exhaustive()
    }
}

/// A compound packet to send: a report, the sender's CNAME, and a goodbye
/// if asked for.
#[derive(Debug, Clone, Copy)]
pub struct Outgoing<'a> {
    from: u32,
    cname: &'a [u8],
    sender: Option<&'a SenderInfo>,
    about: Option<&'a ReportBlock>,
    goodbye: bool,
}

impl<'a> Outgoing<'a> {
    /// An empty receiver report from the SSRC `from`, with its CNAME (cut
    /// to [`MAX_CNAME`] bytes). A CNAME made at random (RFC 7022) tells
    /// nobody the machine's name.
    pub const fn new(from: u32, cname: &'a [u8]) -> Outgoing<'a> {
        Outgoing {
            from,
            cname,
            sender: None,
            about: None,
            goodbye: false,
        }
    }

    /// The same as a sender report.
    pub const fn sender(mut self, info: &'a SenderInfo) -> Outgoing<'a> {
        self.sender = Some(info);
        self
    }

    /// The same with a report on one stream received.
    pub const fn about(mut self, block: &'a ReportBlock) -> Outgoing<'a> {
        self.about = Some(block);
        self
    }

    /// The same with a goodbye at its end.
    pub const fn goodbye(mut self) -> Outgoing<'a> {
        self.goodbye = true;
        self
    }

    /// Writes it. Returns its length.
    ///
    /// # Panics
    ///
    /// If `out` is shorter than [`MAX_BYTES`].
    pub fn write(&self, out: &mut [u8]) -> usize {
        assert!(out.len() >= MAX_BYTES, "a buffer shorter than MAX_BYTES");
        let mut at = put(out, 4, &self.from.to_be_bytes());
        if let Some(sender) = self.sender {
            at = put(out, at, &sender.ntp.to_be_bytes());
            for word in [sender.timestamp, sender.packets, sender.octets] {
                at = put(out, at, &word.to_be_bytes());
            }
        }
        if let Some(block) = self.about {
            let lost = block.lost.clamp(-0x80_0000, 0x7f_ffff) as u32 & 0xff_ffff;
            for word in [
                block.source,
                u32::from(block.fraction_lost) << 24 | lost,
                block.highest,
                block.jitter,
                block.last_sr,
                block.delay_since_last_sr,
            ] {
                at = put(out, at, &word.to_be_bytes());
            }
        }
        let kind = match self.sender {
            Some(_) => SENDER_REPORT,
            None => RECEIVER_REPORT,
        };
        header(out, 0, u8::from(self.about.is_some()), kind, at);

        let start = at;
        let cname = &self.cname[..self.cname.len().min(MAX_CNAME)];
        at = put(out, start + 4, &self.from.to_be_bytes());
        at = put(out, at, &[CNAME, cname.len() as u8]);
        at = put(out, at, cname);
        // One to four zeros end the list and fill the word.
        let end = start + (at - start) / 4 * 4 + 4;
        out[at..end].fill(0);
        header(out, start, 1, SOURCE_DESCRIPTION, end - start);
        if !self.goodbye {
            return end;
        }
        let done = put(out, end + 4, &self.from.to_be_bytes());
        header(out, end, 1, BYE, done - end);
        done
    }
}

fn put(out: &mut [u8], at: usize, bytes: &[u8]) -> usize {
    out[at..at + bytes.len()].copy_from_slice(bytes);
    at + bytes.len()
}

fn header(out: &mut [u8], at: usize, count: u8, kind: u8, bytes: usize) {
    out[at] = 0x80 | count;
    out[at + 1] = kind;
    let words = (bytes / 4 - 1) as u16;
    out[at + 2..at + 4].copy_from_slice(&words.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const SENT: SenderInfo = SenderInfo::new(0x0102_0304_0506_0708, 9, 10, 11);

    fn block() -> ReportBlock {
        ReportBlock {
            source: 0x0a0b_0c0d,
            fraction_lost: 3,
            lost: -2,
            highest: 0x0001_0005,
            jitter: 6,
            last_sr: 7,
            delay_since_last_sr: 8,
        }
    }

    fn written(outgoing: Outgoing<'_>) -> Vec<u8> {
        let mut out = [0xff; MAX_BYTES];
        let length = outgoing.write(&mut out);
        out[..length].to_vec()
    }

    #[test]
    fn a_receiver_report_has_rfc_3550s_bytes() {
        let block = block();
        let got = written(Outgoing::new(0x0102_0304, b"ab").about(&block).goodbye());
        #[rustfmt::skip]
        let want = [
            0x81, 201, 0, 7, 1, 2, 3, 4,
            0x0a, 0x0b, 0x0c, 0x0d, 3, 0xff, 0xff, 0xfe,
            0, 1, 0, 5, 0, 0, 0, 6, 0, 0, 0, 7, 0, 0, 0, 8,
            0x81, 202, 0, 3, 1, 2, 3, 4, 1, 2, b'a', b'b', 0, 0, 0, 0,
            0x81, 203, 0, 1, 1, 2, 3, 4,
        ];
        assert_eq!(got, want);
    }

    #[test]
    fn what_is_written_is_read() {
        let block = block();
        for cname in [&b""[..], b"a", b"abc", b"abcd", &[b'x'; 100]] {
            for (sender, about, goodbye) in [
                (Some(&SENT), None, false),
                (Some(&SENT), Some(&block), true),
                (None, Some(&block), false),
                (None, None, true),
            ] {
                let outgoing = Outgoing {
                    from: 5,
                    cname,
                    sender,
                    about,
                    goodbye,
                };
                let bytes = written(outgoing);
                assert_eq!(bytes.len() % 4, 0);
                let read = Compound::read(&bytes).unwrap();
                assert_eq!(read.from(), 5);
                assert_eq!(read.sender_info().as_ref(), sender);
                assert_eq!(read.about(block.source).as_ref(), about);
                assert_eq!(read.about(1), None);
                assert_eq!(read.says_goodbye(), goodbye);
                for cut in 0..bytes.len() {
                    // Cut between two packets it is a shorter compound.
                    let whole = Compound::read(&bytes[..cut]).is_ok();
                    assert!(!whole || cut % 4 == 0, "{cut}");
                }
            }
        }
        assert_eq!(SENT.middle(), 0x0304_0506);
    }

    #[test]
    fn the_largest_packet_fits_the_room_named() {
        let block = block();
        let all = Outgoing::new(1, &[b'x'; MAX_CNAME])
            .sender(&SENT)
            .about(&block)
            .goodbye();
        assert_eq!(written(all).len(), MAX_BYTES);
    }

    #[test]
    fn losses_beyond_24_bits_are_written_at_the_nearest() {
        for (lost, read) in [(i32::MAX, 0x7f_ffff), (i32::MIN, -0x80_0000), (-1, -1)] {
            let mut block = ReportBlock::new(1);
            block.lost = lost;
            let bytes = written(Outgoing::new(2, b"").about(&block));
            assert_eq!(Compound::read(&bytes).unwrap().about(1).unwrap().lost, read);
        }
    }

    #[test]
    fn a_goodbye_or_a_block_of_somebody_else_is_not_the_senders() {
        // A report of 1's, then a goodbye of 9's and a report of 9's on 3.
        let mut bytes = written(Outgoing::new(1, b"a"));
        bytes.extend([0x81, 203, 0, 1, 0, 0, 0, 9]);
        let mut other = ReportBlock::new(3);
        other.last_sr = 4;
        bytes.extend(written(Outgoing::new(9, b"b").about(&other)));
        let read = Compound::read(&bytes).unwrap();
        assert!(!read.says_goodbye());
        assert_eq!(read.about(3), None);
    }

    #[test]
    fn rtp_and_what_only_looks_like_rtcp_are_refused() {
        // RTP, payload type 97.
        let mut rtp = [0u8; 40];
        rtp[..2].copy_from_slice(&[0x80, 97]);
        assert!(Compound::read(&rtp).is_err());
        let good = written(Outgoing::new(1, b"a").sender(&SENT));
        for (at, value) in [
            (0, 0x40),  // version 1
            (0, 0xa0),  // padding in the first packet
            (1, 202),   // begins with a description
            (0, 0x9f),  // more blocks than there is room for
            (3, 200),   // longer than the datagram
            (28, 0x00), // a second packet of version 0
        ] {
            let mut bad = good.clone();
            bad[at] = value;
            assert!(Compound::read(&bad).is_err(), "{at} {value:#x}");
        }
        let mut long = good.clone();
        long.push(0);
        assert_eq!(Compound::read(&long).unwrap_err(), RtcpError::Truncated);
        assert_eq!(Compound::read(&[]).unwrap_err(), RtcpError::Truncated);
    }

    #[test]
    fn padding_is_taken_at_the_end_only() {
        let mut bytes = written(Outgoing::new(1, b"a"));
        bytes.extend([0xa1, 203, 0, 2, 0, 0, 0, 1, 0, 0, 0, 4]);
        assert!(Compound::read(&bytes).unwrap().says_goodbye());
        let last = bytes.len() - 1;
        for padding in [0, 3, 12] {
            bytes[last] = padding;
            assert_eq!(Compound::read(&bytes).unwrap_err(), RtcpError::NotRtcp);
        }
        // All of a goodbye's room taken by padding: it names nobody.
        bytes[last] = 8;
        assert_eq!(Compound::read(&bytes).unwrap_err(), RtcpError::Truncated);
    }

    #[test]
    fn random_changes_never_panic() {
        let block = block();
        let good = written(
            Outgoing::new(1, b"abc")
                .sender(&SENT)
                .about(&block)
                .goodbye(),
        );
        let mut seed = 3u64;
        let mut next = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 33) as usize
        };
        for _ in 0..200_000 {
            let mut bytes = good.clone();
            for _ in 0..next() % 6 {
                let at = next() % bytes.len();
                bytes[at] = next() as u8;
            }
            bytes.truncate(next() % (bytes.len() + 1));
            if let Ok(read) = Compound::read(&bytes) {
                let _ = (read.from(), read.sender_info(), read.says_goodbye());
                let _ = (read.about(block.source), std::format!("{read:?}"));
            }
        }
    }
}
