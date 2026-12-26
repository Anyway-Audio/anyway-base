// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! PTP Signaling messages (IEEE 1588-2019 13.12) and the four TLVs by
//! which one port asks another for messages sent to it alone (unicast
//! message negotiation, 16.1.4): request, grant, cancel, acknowledge.
//!
//! This is the message format only. Who may ask, which intervals and
//! durations are reasonable, how often to ask again and what a grant
//! obliges to are the caller's to decide.
//!
//! Reading borrows from the buffer and allocates nothing; writing makes
//! one `Vec`. A TLV of any other type is read as [`Tlv::Other`], and
//! reading goes on after it (14.1).
//!
//! **The number of TLVs is not limited here.** A message of 65535 octets
//! can hold more than 10000 requests: a caller that answers them must
//! stop after a few (`signaling.tlvs().take(4)`).

use alloc::vec::Vec;

use super::management::LOG_INTERVAL_NONE;
use super::{parse_header, Header, PortIdentity, PtpError, HEADER_LEN, SIGNALING};

/// Length of the Signaling message's fields before its TLVs: the common
/// header and targetPortIdentity (IEEE 1588-2019 Table 51).
pub const SIGNALING_HEADER_LEN: usize = HEADER_LEN + 10;

/// controlField of a Signaling message in the 2008 edition (13.3.2.13,
/// Table 42 of 1588-2019); a writer at minorVersionPTP 1 sends 0.
pub const SIGNALING_CONTROL: u8 = 0x05;

/// tlvType values used here (IEEE 1588-2019 14.1.1, Table 52).
pub mod tlv_type {
    /// REQUEST_UNICAST_TRANSMISSION (16.1.4.1).
    pub const REQUEST_UNICAST_TRANSMISSION: u16 = 0x0004;
    /// GRANT_UNICAST_TRANSMISSION (16.1.4.2).
    pub const GRANT_UNICAST_TRANSMISSION: u16 = 0x0005;
    /// CANCEL_UNICAST_TRANSMISSION (16.1.4.3).
    pub const CANCEL_UNICAST_TRANSMISSION: u16 = 0x0006;
    /// ACKNOWLEDGE_CANCEL_UNICAST_TRANSMISSION (16.1.4.4).
    pub const ACKNOWLEDGE_CANCEL_UNICAST_TRANSMISSION: u16 = 0x0007;
}

/// One TLV of a Signaling message.
///
/// Each `message_type` is the type of the message that is asked for, such
/// as [`super::ANNOUNCE`]: four bits. A writer takes the low four.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Tlv<'a> {
    /// REQUEST_UNICAST_TRANSMISSION (IEEE 1588-2019 16.1.4.1, Table 110).
    Request {
        /// The type of the messages asked for.
        message_type: u8,
        /// logInterMessagePeriod: the mean interval asked for, as a power
        /// of two of seconds.
        log_interval: i8,
        /// durationField: for how many seconds.
        duration_s: u32,
    },
    /// GRANT_UNICAST_TRANSMISSION (16.1.4.2, Table 111). See
    /// [`Tlv::denied`].
    Grant {
        /// The type of the messages granted.
        message_type: u8,
        /// logInterMessagePeriod: the mean interval granted.
        log_interval: i8,
        /// durationField: for how many seconds; 0 denies the request.
        duration_s: u32,
        /// R: asked again, the grantor would likely grant again.
        renewal_invited: bool,
    },
    /// CANCEL_UNICAST_TRANSMISSION (16.1.4.3, Table 112).
    Cancel {
        /// The type of the messages cancelled.
        message_type: u8,
        /// R: the sender still wants the messages it asked for.
        maintain_request: bool,
        /// G: the sender goes on sending the messages it granted.
        maintain_grant: bool,
    },
    /// ACKNOWLEDGE_CANCEL_UNICAST_TRANSMISSION (16.1.4.4, Table 113).
    AcknowledgeCancel {
        /// The type of the messages whose cancel is acknowledged.
        message_type: u8,
        /// R, as in the cancel (but see 16.1.3.1).
        maintain_request: bool,
        /// G, as in the cancel (but see 16.1.3.1).
        maintain_grant: bool,
    },
    /// Any other TLV type.
    Other {
        /// The tlvType.
        tlv_type: u16,
        /// Its valueField, as sent.
        value: &'a [u8],
    },
}

impl Tlv<'_> {
    /// Whether this is a grant that denies the request: one of duration 0
    /// (IEEE 1588-2019 16.1.4.2.5).
    pub fn denied(&self) -> bool {
        matches!(self, Tlv::Grant { duration_s: 0, .. })
    }

    /// The tlvType it is written with.
    pub fn tlv_type(&self) -> u16 {
        match self {
            Tlv::Request { .. } => tlv_type::REQUEST_UNICAST_TRANSMISSION,
            Tlv::Grant { .. } => tlv_type::GRANT_UNICAST_TRANSMISSION,
            Tlv::Cancel { .. } => tlv_type::CANCEL_UNICAST_TRANSMISSION,
            Tlv::AcknowledgeCancel { .. } => tlv_type::ACKNOWLEDGE_CANCEL_UNICAST_TRANSMISSION,
            Tlv::Other { tlv_type, .. } => *tlv_type,
        }
    }

    /// Length of its valueField as written: even (5.3.8).
    fn value_len(&self) -> usize {
        match self {
            Tlv::Request { .. } => 6,
            Tlv::Grant { .. } => 8,
            Tlv::Cancel { .. } | Tlv::AcknowledgeCancel { .. } => 2,
            Tlv::Other { value, .. } => value.len().next_multiple_of(2),
        }
    }

    /// Writes its valueField into `out`, which is zeroed and of
    /// [`Tlv::value_len`] octets.
    fn write_value(&self, out: &mut [u8]) {
        match *self {
            Tlv::Request {
                message_type,
                log_interval,
                duration_s,
            }
            | Tlv::Grant {
                message_type,
                log_interval,
                duration_s,
                ..
            } => {
                out[0] = message_type << 4;
                out[1] = log_interval as u8;
                out[2..6].copy_from_slice(&duration_s.to_be_bytes());
                if let Tlv::Grant {
                    renewal_invited, ..
                } = *self
                {
                    out[7] = u8::from(renewal_invited);
                }
            }
            Tlv::Cancel {
                message_type,
                maintain_request,
                maintain_grant,
            }
            | Tlv::AcknowledgeCancel {
                message_type,
                maintain_request,
                maintain_grant,
            } => {
                out[0] =
                    message_type << 4 | u8::from(maintain_grant) << 1 | u8::from(maintain_request);
            }
            Tlv::Other { value, .. } => out[..value.len()].copy_from_slice(value),
        }
    }
}

/// Why one TLV of a Signaling message could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlvError {
    /// One of the four unicast TLVs with a lengthField that is not its
    /// own. It is left out; the next one can be read.
    WrongLength {
        /// The tlvType.
        tlv_type: u16,
        /// Its lengthField.
        length: u16,
    },
    /// An odd lengthField (IEEE 1588-2019 5.3.8), or one that overruns
    /// the message, or fewer octets left than a TLV's type and length
    /// take. Nothing after it can be read: this is the last item.
    Broken,
}

/// Reads the TLVs of a Signaling message in their order. Made by
/// [`Signaling::tlvs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlvs<'a> {
    left: &'a [u8],
}

impl<'a> Iterator for Tlvs<'a> {
    type Item = Result<Tlv<'a>, TlvError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.left.is_empty() {
            return None;
        }
        let Some((kind, length, value, rest)) = split_tlv(self.left) else {
            self.left = &[];
            return Some(Err(TlvError::Broken));
        };
        self.left = rest;
        Some(read_tlv(kind, value).ok_or(TlvError::WrongLength {
            tlv_type: kind,
            length,
        }))
    }
}

impl core::iter::FusedIterator for Tlvs<'_> {}

/// The TLV at the start of `b`: tlvType, lengthField, valueField, and
/// what follows it.
fn split_tlv(b: &[u8]) -> Option<(u16, u16, &[u8], &[u8])> {
    let (head, rest) = b.split_first_chunk::<4>()?;
    let kind = u16::from_be_bytes([head[0], head[1]]);
    let length = u16::from_be_bytes([head[2], head[3]]);
    if !length.is_multiple_of(2) {
        return None;
    }
    let (value, rest) = rest.split_at_checked(usize::from(length))?;
    Some((kind, length, value, rest))
}

/// Reads one TLV's valueField; `None` when it has not its type's length.
/// Reserved bits are not looked at.
fn read_tlv(kind: u16, value: &[u8]) -> Option<Tlv<'_>> {
    Some(match kind {
        tlv_type::REQUEST_UNICAST_TRANSMISSION => {
            let &[kind, log_interval, d0, d1, d2, d3] = value else {
                return None;
            };
            Tlv::Request {
                message_type: kind >> 4,
                log_interval: log_interval as i8,
                duration_s: u32::from_be_bytes([d0, d1, d2, d3]),
            }
        }
        tlv_type::GRANT_UNICAST_TRANSMISSION => {
            let &[kind, log_interval, d0, d1, d2, d3, _, flags] = value else {
                return None;
            };
            Tlv::Grant {
                message_type: kind >> 4,
                log_interval: log_interval as i8,
                duration_s: u32::from_be_bytes([d0, d1, d2, d3]),
                renewal_invited: flags & 1 != 0,
            }
        }
        tlv_type::CANCEL_UNICAST_TRANSMISSION => {
            let &[first, _] = value else {
                return None;
            };
            Tlv::Cancel {
                message_type: first >> 4,
                maintain_request: first & 1 != 0,
                maintain_grant: first & 2 != 0,
            }
        }
        tlv_type::ACKNOWLEDGE_CANCEL_UNICAST_TRANSMISSION => {
            let &[first, _] = value else {
                return None;
            };
            Tlv::AcknowledgeCancel {
                message_type: first >> 4,
                maintain_request: first & 1 != 0,
                maintain_grant: first & 2 != 0,
            }
        }
        tlv_type => Tlv::Other { tlv_type, value },
    })
}

/// A PTP Signaling message (IEEE 1588-2019 13.12.2, Table 51).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Signaling<'a> {
    /// The common header. Its `message_type` is [`SIGNALING`].
    pub header: Header,
    /// targetPortIdentity: the port it is for (see [`is_for`]).
    pub target: PortIdentity,
    tlvs: &'a [u8],
}

impl<'a> Signaling<'a> {
    /// Its TLVs, in the order sent. As many as fit the message: the
    /// caller sets the limit.
    pub fn tlvs(&self) -> Tlvs<'a> {
        Tlvs { left: self.tlvs }
    }
}

/// Reads a Signaling message's header and target; [`Signaling::tlvs`]
/// reads the rest. Fails as [`super::parse`] does on its header, when the
/// message is not of type [`SIGNALING`], or when it is shorter than its
/// fields before the TLVs. Octets after messageLength are ignored.
///
/// Whom it is for is not checked: ask [`is_for`].
pub fn parse(buf: &[u8]) -> Result<Signaling<'_>, SignalingError> {
    let (header, length) = parse_header(buf).map_err(SignalingError::Ptp)?;
    if header.message_type != SIGNALING {
        return Err(SignalingError::NotSignaling);
    }
    let (fields, tlvs) = buf[..length]
        .split_at_checked(SIGNALING_HEADER_LEN)
        .ok_or(SignalingError::Ptp(PtpError::Truncated))?;
    Ok(Signaling {
        header,
        target: PortIdentity::read(&fields[HEADER_LEN..]),
        tlvs,
    })
}

/// Why [`parse`] could not read a Signaling message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignalingError {
    /// Its header could not be read, or it is shorter than its fields.
    Ptp(PtpError),
    /// Not a Signaling message.
    NotSignaling,
}

/// Whether a Signaling message with this target is for the port `own`
/// (IEEE 1588-2019 13.12.1, Table 50): the clock is its own or all ones,
/// and so is the port number. One that is not is ignored.
pub fn is_for(target: PortIdentity, own: PortIdentity) -> bool {
    (target.clock == own.clock || target.clock == PortIdentity::ALL.clock)
        && (target.port == own.port || target.port == PortIdentity::ALL.port)
}

/// Writes a Signaling message as IEEE 1588-2008 writes it
/// (minorVersionPTP 0, controlField [`SIGNALING_CONTROL`]); a sender at
/// minorVersionPTP 1 sets that octet and controlField 0 afterwards.
/// `header.message_type` and `header.log_interval` are not used: the type
/// is [`SIGNALING`] and the interval [`LOG_INTERVAL_NONE`]. The flags are
/// written as given: a message sent to one address carries
/// [`super::FLAG_UNICAST`] (13.3.2.8), which is the caller's to set.
/// A [`Tlv::Other`] of odd length is padded with a zero octet (5.3.8).
/// Returns `None` when the message would be longer than 65535 octets.
pub fn write(header: &Header, target: PortIdentity, tlvs: &[Tlv<'_>]) -> Option<Vec<u8>> {
    let length = tlvs
        .iter()
        .map(|tlv| 4 + tlv.value_len())
        .try_fold(SIGNALING_HEADER_LEN, usize::checked_add)?;
    let length_field = u16::try_from(length).ok()?;
    let mut out = vec![0u8; length];
    out[0] = SIGNALING;
    out[1] = 2;
    out[2..4].copy_from_slice(&length_field.to_be_bytes());
    out[4] = header.domain;
    out[6..8].copy_from_slice(&header.flags.to_be_bytes());
    out[8..16].copy_from_slice(&header.correction.to_be_bytes());
    header.source.write(&mut out[20..30]);
    out[30..32].copy_from_slice(&header.sequence_id.to_be_bytes());
    out[32] = SIGNALING_CONTROL;
    out[33] = LOG_INTERVAL_NONE as u8;
    target.write(&mut out[HEADER_LEN..SIGNALING_HEADER_LEN]);
    let mut left = &mut out[SIGNALING_HEADER_LEN..];
    for tlv in tlvs {
        let (head, rest) = left.split_at_mut(4);
        let (value, rest) = rest.split_at_mut(tlv.value_len());
        head[0..2].copy_from_slice(&tlv.tlv_type().to_be_bytes());
        // Fits: it is less than the message's own length.
        head[2..4].copy_from_slice(&(value.len() as u16).to_be_bytes());
        tlv.write_value(value);
        left = rest;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::super::{
        ClockIdentity, Message, ANNOUNCE, DELAY_RESP, FLAG_UNICAST, MANAGEMENT, SYNC,
    };
    use super::*;

    const OWN: PortIdentity = PortIdentity {
        clock: ClockIdentity([0x02, 0, 0, 0xff, 0xfe, 0, 0, 1]),
        port: 1,
    };
    const THEIRS: PortIdentity = PortIdentity {
        clock: ClockIdentity([0x02, 0, 0, 0xff, 0xfe, 0, 0, 2]),
        port: 3,
    };

    fn header() -> Header {
        Header {
            message_type: SIGNALING,
            domain: 110,
            flags: FLAG_UNICAST,
            correction: 0,
            source: OWN,
            sequence_id: 0x1234,
            log_interval: LOG_INTERVAL_NONE,
        }
    }

    fn hex(text: &str) -> Vec<u8> {
        assert!(text.len().is_multiple_of(2));
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    /// A message with these octets for TLVs.
    fn raw(tlvs: &[u8]) -> Vec<u8> {
        let mut message = write(&header(), THEIRS, &[]).unwrap();
        message.extend_from_slice(tlvs);
        let length = message.len() as u16;
        message[2..4].copy_from_slice(&length.to_be_bytes());
        message
    }

    fn read(message: &[u8]) -> Vec<Result<Tlv<'_>, TlvError>> {
        parse(message).unwrap().tlvs().collect()
    }

    fn request(message_type: u8, log_interval: i8, duration_s: u32) -> Tlv<'static> {
        Tlv::Request {
            message_type,
            log_interval,
            duration_s,
        }
    }

    fn cancel(message_type: u8) -> Tlv<'static> {
        Tlv::Cancel {
            message_type,
            maintain_request: false,
            maintain_grant: false,
        }
    }

    /// Tables 35, 42 and 51, octet for octet.
    #[test]
    fn the_message_layout_matches_the_standard() {
        let mut h = header();
        h.correction = 0x0102_0304_0506_0708;
        // Neither is used.
        h.message_type = ANNOUNCE;
        h.log_interval = 3;
        let message = write(&h, THEIRS, &[request(ANNOUNCE, 1, 60)]).unwrap();
        assert_eq!(message.len(), 54);
        assert_eq!(message[..4], [0x0c, 2, 0, 54]);
        assert_eq!(message[4..8], [110, 0, 0x04, 0x00]);
        assert_eq!(message[8..16], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(message[16..20], [0; 4]);
        assert_eq!(message[20..30], [2, 0, 0, 0xff, 0xfe, 0, 0, 1, 0, 1]);
        assert_eq!(message[30..34], [0x12, 0x34, 5, 0x7f]);
        assert_eq!(message[34..44], [2, 0, 0, 0xff, 0xfe, 0, 0, 2, 0, 3]);
        assert_eq!(message[44..], hex("00040006b0010000003c"));
        let read = parse(&message).unwrap();
        assert_eq!(read.target, THEIRS);
        assert_eq!(
            read.header,
            Header {
                correction: h.correction,
                ..header()
            }
        );
    }

    /// The TLVs that linuxptp 4.4 sent and Tables 110 to 113 lay out, both
    /// ways.
    #[test]
    fn the_tlvs_seen_on_the_wire_are_read_and_written() {
        let cases: &[(&str, &[Tlv<'_>])] = &[
            ("00040006b0010000003c", &[request(ANNOUNCE, 1, 60)]),
            (
                "0004000600000000003c0004000690000000003c",
                &[request(SYNC, 0, 60), request(DELAY_RESP, 0, 60)],
            ),
            (
                "00050008b0010000003c0001",
                &[Tlv::Grant {
                    message_type: ANNOUNCE,
                    log_interval: 1,
                    duration_s: 60,
                    renewal_invited: true,
                }],
            ),
            (
                "00060002b000000600020000000600029000",
                &[cancel(ANNOUNCE), cancel(SYNC), cancel(DELAY_RESP)],
            ),
        ];
        for (octets, tlvs) in cases {
            let message = write(&header(), THEIRS, tlvs).unwrap();
            assert_eq!(message[SIGNALING_HEADER_LEN..], hex(octets), "{octets}");
            assert_eq!(message, raw(&hex(octets)));
            let expected: Vec<_> = tlvs.iter().copied().map(Ok).collect();
            assert_eq!(read(&message), expected, "{octets}");
        }
        let grant = write(&header(), THEIRS, cases[2].1).unwrap();
        assert_eq!(grant.len(), 56);
    }

    #[test]
    fn intervals_and_durations_keep_their_sign_and_size() {
        for log_interval in [i8::MIN, -7, -1, 0, 1, i8::MAX] {
            for duration_s in [0, 1, 300, 0x0102_0304, u32::MAX] {
                let tlvs = [
                    request(SYNC, log_interval, duration_s),
                    Tlv::Grant {
                        message_type: DELAY_RESP,
                        log_interval,
                        duration_s,
                        renewal_invited: false,
                    },
                ];
                let message = write(&header(), THEIRS, &tlvs).unwrap();
                assert_eq!(read(&message), tlvs.map(Ok));
                assert!(!tlvs[0].denied());
                assert_eq!(tlvs[1].denied(), duration_s == 0);
            }
        }
        let negative = raw(&hex("0004000600fd0000012c"));
        assert_eq!(read(&negative), [Ok(request(SYNC, -3, 300))]);
    }

    /// Tables 112 and 113: G is bit 1 and R bit 0 of the first octet.
    #[test]
    fn the_flags_of_a_cancel_and_its_acknowledgement() {
        for (octet, maintain_grant, maintain_request) in [
            (0xb0, false, false),
            (0xb1, false, true),
            (0xb2, true, false),
            (0xb3, true, true),
        ] {
            let tlvs = [
                Tlv::Cancel {
                    message_type: ANNOUNCE,
                    maintain_request,
                    maintain_grant,
                },
                Tlv::AcknowledgeCancel {
                    message_type: ANNOUNCE,
                    maintain_request,
                    maintain_grant,
                },
            ];
            let message = write(&header(), THEIRS, &tlvs).unwrap();
            assert_eq!(message[44..], [0, 6, 0, 2, octet, 0, 0, 7, 0, 2, octet, 0]);
            assert_eq!(read(&message), tlvs.map(Ok));
        }
    }

    #[test]
    fn reserved_bits_are_ignored_and_written_as_zero() {
        let dirty = raw(&hex(concat!(
            "00040006bfff0000003c",
            "0005000890000000003cffff",
            "000500089f000000003cfffe",
            "00060002bcff",
            "00070002bfff",
        )));
        let tlvs: Vec<_> = read(&dirty).into_iter().map(Result::unwrap).collect();
        let clean = write(&header(), THEIRS, &tlvs).unwrap();
        assert_eq!(
            clean[44..],
            hex(concat!(
                "00040006b0ff0000003c",
                "0005000890000000003c0001",
                "0005000890000000003c0000",
                "00060002b000",
                "00070002b300",
            ))
        );
        // A message type past four bits is cut to them.
        let message = write(&header(), THEIRS, &[cancel(0xfb)]).unwrap();
        assert_eq!(read(&message), [Ok(cancel(ANNOUNCE))]);
    }

    #[test]
    fn an_unknown_tlv_is_passed_over_wherever_it_stands() {
        let ours = "00040006b0010000003c";
        let other = Tlv::Other {
            tlv_type: 0x8000,
            value: &[1, 2, 3, 4],
        };
        let unknown = "8000000401020304";
        let ask = request(ANNOUNCE, 1, 60);
        for (octets, expected) in [
            ([unknown, ours, ours], [other, ask, ask]),
            ([ours, unknown, ours], [ask, other, ask]),
            ([ours, ours, unknown], [ask, ask, other]),
        ] {
            let message = raw(&hex(&octets.concat()));
            assert_eq!(read(&message), expected.map(Ok));
            assert_eq!(write(&header(), THEIRS, &expected).unwrap(), message);
        }
        // An empty one is a TLV too.
        assert_eq!(
            read(&raw(&hex("80000000"))),
            [Ok(Tlv::Other {
                tlv_type: 0x8000,
                value: &[]
            })]
        );
    }

    #[test]
    fn a_known_tlv_of_a_wrong_length_does_not_stop_the_next() {
        for (kind, right) in [(4u16, 6usize), (5, 8), (6, 2), (7, 2)] {
            for length in (0..=12).step_by(2).filter(|&length| length != right) {
                let mut tlvs = vec![0u8; 4 + length];
                tlvs[1] = kind as u8;
                tlvs[3] = length as u8;
                tlvs.extend(hex("00060002b000"));
                assert_eq!(
                    read(&raw(&tlvs)),
                    [
                        Err(TlvError::WrongLength {
                            tlv_type: kind,
                            length: length as u16
                        }),
                        Ok(cancel(ANNOUNCE))
                    ],
                    "type {kind}, length {length}"
                );
            }
        }
    }

    #[test]
    fn nothing_is_read_after_a_length_that_cannot_be_trusted() {
        for broken in [
            // Odd, with enough octets behind it.
            "0004000500000000003c00060002b000",
            "800000010000060002b000",
            // Past the end.
            "0004000800000000003c",
            "8000fffe0000",
            "8000ffff0000",
            // Not even a type and a length.
            "00",
            "0004",
            "000400",
        ] {
            let mut tlvs = hex("00060002b000");
            tlvs.extend(hex(broken));
            let message = raw(&tlvs);
            let mut items = parse(&message).unwrap().tlvs();
            assert_eq!(items.next(), Some(Ok(cancel(ANNOUNCE))));
            assert_eq!(items.next(), Some(Err(TlvError::Broken)), "{broken}");
            assert_eq!(items.next(), None, "{broken}");
            assert_eq!(items.next(), None);
        }
    }

    #[test]
    fn the_message_length_bounds_the_reading() {
        let whole = write(&header(), THEIRS, &[cancel(ANNOUNCE), cancel(SYNC)]).unwrap();
        // Octets after the message are no part of it.
        let mut longer = whole.clone();
        longer.extend(hex("000600029000"));
        assert_eq!(read(&longer), [Ok(cancel(ANNOUNCE)), Ok(cancel(SYNC))]);
        assert_eq!(parse(&longer), parse(&whole));
        // A length that ends before the second TLV hides it; in the
        // middle of it, breaks it.
        longer[3] = 50;
        assert_eq!(read(&longer), [Ok(cancel(ANNOUNCE))]);
        longer[3] = 54;
        assert_eq!(read(&longer), [Ok(cancel(ANNOUNCE)), Err(TlvError::Broken)]);
        // One that ends at the target leaves no TLV, and before it, no
        // message.
        longer[3] = 44;
        assert_eq!(read(&longer), []);
        longer[3] = 43;
        assert_eq!(
            parse(&longer),
            Err(SignalingError::Ptp(PtpError::Truncated))
        );
        // Every cut of the datagram is refused: it is shorter than it says.
        for cut in 0..whole.len() {
            assert_eq!(
                parse(&whole[..cut]),
                Err(SignalingError::Ptp(PtpError::Truncated)),
                "cut {cut}"
            );
        }
    }

    #[test]
    fn other_versions_and_other_messages_are_refused() {
        let message = write(&header(), THEIRS, &[cancel(ANNOUNCE)]).unwrap();
        for version in 0..16 {
            let mut changed = message.clone();
            changed[1] = version;
            let read = parse(&changed);
            if version == 2 {
                assert!(read.is_ok());
            } else {
                let error = PtpError::UnsupportedVersion(version);
                assert_eq!(read, Err(SignalingError::Ptp(error)));
            }
            // Any minor version of version 2 (13.3.2.4).
            changed[1] = version << 4 | 2;
            assert!(parse(&changed).is_ok());
        }
        for kind in 0..16 {
            let mut changed = message.clone();
            changed[0] = kind;
            assert_eq!(
                parse(&changed).err(),
                (kind != SIGNALING).then_some(SignalingError::NotSignaling)
            );
        }
        assert_ne!(SIGNALING, MANAGEMENT);
        // The general reader still says only that it is another message.
        let (read, body) = super::super::parse(&message).unwrap();
        assert_eq!(body, Message::Other);
        assert_eq!(read, parse(&message).unwrap().header);
    }

    /// Table 50, each accepted pair and a near miss of each.
    #[test]
    fn whom_a_message_is_for() {
        let all = PortIdentity::ALL;
        let mut near_clock = OWN.clock;
        near_clock.0[7] ^= 1;
        let mut near_all = all.clock;
        near_all.0[0] = 0xfe;
        let port = |clock, port| PortIdentity { clock, port };
        for (target, accepted) in [
            (port(OWN.clock, all.port), true),
            (port(near_clock, all.port), false),
            (port(OWN.clock, all.port - 1), false),
            (port(OWN.clock, OWN.port), true),
            (port(near_clock, OWN.port), false),
            (port(OWN.clock, OWN.port + 1), false),
            (port(OWN.clock, 0), false),
            (port(all.clock, all.port), true),
            (port(near_all, all.port), false),
            (port(all.clock, OWN.port), true),
            (port(near_all, OWN.port), false),
            (port(all.clock, OWN.port + 1), false),
        ] {
            assert_eq!(is_for(target, OWN), accepted, "{target:?}");
        }
    }

    #[test]
    fn a_message_longer_than_its_length_field_is_not_written() {
        // 65535 - 44 - 4 octets left for a value: 65487, so 65486 even.
        let value = vec![7u8; 65488];
        let other = |length: usize| Tlv::Other {
            tlv_type: 0x8000,
            value: &value[..length],
        };
        let message = write(&header(), THEIRS, &[other(65486)]).unwrap();
        assert_eq!(message.len(), 65534);
        assert_eq!(read(&message), [Ok(other(65486))]);
        assert_eq!(write(&header(), THEIRS, &[other(65487)]), None);
        assert_eq!(write(&header(), THEIRS, &[other(65488)]), None);
        let many = vec![request(SYNC, 0, 1); 6549];
        assert_eq!(write(&header(), THEIRS, &many).unwrap().len(), 65534);
        assert_eq!(read(&write(&header(), THEIRS, &many).unwrap()).len(), 6549);
        let more = vec![request(SYNC, 0, 1); 6550];
        assert_eq!(write(&header(), THEIRS, &more), None);
        // An odd value is padded (5.3.8).
        let padded = write(&header(), THEIRS, &[other(3), cancel(SYNC)]).unwrap();
        assert_eq!(padded[44..], hex("8000000407070700000600020000"));
    }
}
