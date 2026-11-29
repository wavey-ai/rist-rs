//! Wire formats for the RIST Advanced Baseline.Direct profile (VSF TR-06-3).

use crate::packet::rtp::{RtpHeader, RTP_VERSION};
use crate::{Error, Result};

pub const ADVANCED_HEADER_LEN: usize = 16;
pub const ADVANCED_PAYLOAD_TYPE: u8 = 127;
pub const ADVANCED_CLOCK_HZ: u64 = 1_000_000;
pub const ADVANCED_MAX_DATAGRAM_LEN: usize = 10_000;
pub const ADVANCED_NACK_RANGE_LIMIT: u32 = 10_000;
pub const DEFAULT_ADVANCED_RECOVERY_DEPTH: u8 = 3;
/// Matches the range of librist's native ring on supported pointer widths.
pub const MAX_ADVANCED_RECOVERY_DEPTH: u8 = if usize::BITS == 32 { 12 } else { 16 };

/// Configured address horizon of the bounded, lazily grown native history.
pub fn advanced_recovery_packets(depth: u8) -> Result<usize> {
    if depth > MAX_ADVANCED_RECOVERY_DEPTH {
        return Err(Error::UnsupportedAdvancedRecoveryDepth {
            requested: depth,
            maximum: MAX_ADVANCED_RECOVERY_DEPTH,
        });
    }
    Ok(65_536 << depth)
}

/// Extra bytes after the fixed Main GRE keepalive fields, advertising Advanced.
pub const MAIN_ADVANCED_CAPABILITIES: [u8; 4] = [0x80, 0, 0, 0];
/// The Advanced capability bit in a native Advanced keepalive.
pub const ADVANCED_CAPABLE: u32 = 1 << 31;

const FIRST: u8 = 0x80;
const LAST: u8 = 0x40;
const EXPEDITE: u8 = 0x20;
const RETRANSMIT: u8 = 0x10;
const FLOW_ID: u8 = 0x08;
const FORMAT_DESCRIPTOR: u8 = 0x04;
const HEADER_EXTENSION: u8 = 0x02;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvancedEncapsulation {
    Control = 4,
    Direct = 5,
    MainGre = 8,
}

impl TryFrom<u8> for AdvancedEncapsulation {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            4 => Ok(Self::Control),
            5 => Ok(Self::Direct),
            8 => Ok(Self::MainGre),
            other => Err(Error::UnsupportedAdvancedEncapsulation(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AdvancedFlowId(u32);

impl AdvancedFlowId {
    /// The wire format carries 16 outer, 12 inner, and 4 sub-flow bits.
    pub fn new(outer: u16, inner: u16, sub: u8) -> Self {
        Self((u32::from(outer) << 16) | (u32::from(inner & 0x0fff) << 4) | u32::from(sub & 0x0f))
    }

    pub fn outer(self) -> u16 {
        (self.0 >> 16) as u16
    }

    pub fn inner(self) -> u16 {
        ((self.0 >> 4) & 0x0fff) as u16
    }

    pub fn sub(self) -> u8 {
        (self.0 & 0x0f) as u8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AdvancedPsk {
    #[default]
    None,
    AesCtr {
        nonce: [u8; 4],
        iv: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AdvancedCompression {
    #[default]
    None,
    Lz4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdvancedHeader {
    pub sequence: u32,
    pub timestamp: u32,
    pub ssrc: u32,
    pub encapsulation: AdvancedEncapsulation,
    pub expedite: bool,
    pub retransmit: bool,
    pub flow_id: Option<AdvancedFlowId>,
    pub psk: AdvancedPsk,
    pub compression: AdvancedCompression,
    /// Upper four bits are the identifier type, lower 28 bits are the value.
    pub format_descriptor: Option<u32>,
}

impl AdvancedHeader {
    pub fn direct(sequence: u32, timestamp: u32, ssrc: u32) -> Self {
        Self {
            sequence,
            timestamp,
            ssrc: ssrc & !1,
            encapsulation: AdvancedEncapsulation::Direct,
            expedite: false,
            retransmit: false,
            flow_id: None,
            psk: AdvancedPsk::None,
            compression: AdvancedCompression::None,
            format_descriptor: None,
        }
    }

    pub fn control(sequence: u32, timestamp: u32, ssrc: u32) -> Self {
        Self {
            ssrc: ssrc | 1,
            encapsulation: AdvancedEncapsulation::Control,
            expedite: true,
            ..Self::direct(sequence, timestamp, ssrc)
        }
    }

    pub fn main_gre(sequence: u32, timestamp: u32, ssrc: u32) -> Self {
        Self {
            encapsulation: AdvancedEncapsulation::MainGre,
            ..Self::control(sequence, timestamp, ssrc)
        }
    }

    pub fn encode(self, payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
        self.encode_header(payload.len(), out)?;
        out.extend_from_slice(payload);
        Ok(())
    }

    fn encode_header(self, payload_len: usize, out: &mut Vec<u8>) -> Result<()> {
        let mut flags = FIRST | LAST;
        let mut parameters = self.encapsulation as u8;
        let mut header_len = ADVANCED_HEADER_LEN;
        if self.expedite {
            flags |= EXPEDITE;
        }
        if self.retransmit {
            flags |= RETRANSMIT;
        }
        if self.flow_id.is_some() {
            flags |= FLOW_ID;
            header_len += 4;
        }
        if self.format_descriptor.is_some() {
            flags |= FORMAT_DESCRIPTOR;
            header_len += 4;
        }
        if matches!(self.psk, AdvancedPsk::AesCtr { .. }) {
            parameters |= 1 << 6;
            header_len += 8;
        }
        if self.compression == AdvancedCompression::Lz4 {
            parameters |= 1 << 4;
        }
        validate_datagram_len(header_len.saturating_add(payload_len))?;
        out.reserve(header_len + payload_len);
        out.extend_from_slice(&[RTP_VERSION << 6, ADVANCED_PAYLOAD_TYPE]);
        out.extend_from_slice(&(self.sequence as u16).to_be_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.ssrc.to_be_bytes());
        out.extend_from_slice(&((self.sequence >> 16) as u16).to_be_bytes());
        out.extend_from_slice(&[flags, parameters]);
        if let Some(flow_id) = self.flow_id {
            out.extend_from_slice(&flow_id.0.to_be_bytes());
        }
        if let AdvancedPsk::AesCtr { nonce, iv } = self.psk {
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&iv.to_be_bytes());
        }
        if let Some(descriptor) = self.format_descriptor {
            out.extend_from_slice(&descriptor.to_be_bytes());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdvancedPacket<'a> {
    pub header: AdvancedHeader,
    pub header_extension: Option<&'a [u8]>,
    pub payload: &'a [u8],
}

impl<'a> AdvancedPacket<'a> {
    pub fn looks_like(input: &[u8]) -> bool {
        input.len() >= 2 && input[0] >> 6 == RTP_VERSION && (input[1] & 0x7f) >= 96
    }

    pub fn decode(input: &'a [u8]) -> Result<Self> {
        validate_datagram_len(input.len())?;
        let (rtp, mut offset) = RtpHeader::decode(input)?;
        if rtp.payload_type < 96 {
            return Err(Error::UnsupportedRtpPayloadType(rtp.payload_type));
        }
        if rtp.extension {
            read_extension(input, &mut offset)?;
        }
        let header = read::<4>(input, &mut offset)?;
        let [seq_high_msb, seq_high_lsb, flags, parameters] = header;
        if flags & (FIRST | LAST) != FIRST | LAST {
            return Err(Error::UnsupportedAdvancedFragment);
        }
        let sequence = (u32::from(u16::from_be_bytes([seq_high_msb, seq_high_lsb])) << 16)
            | u32::from(rtp.sequence_number);
        let encapsulation = AdvancedEncapsulation::try_from(parameters & 0x0f)?;
        let flow_id = if flags & FLOW_ID != 0 {
            Some(AdvancedFlowId(u32::from_be_bytes(read(
                input,
                &mut offset,
            )?)))
        } else {
            None
        };
        let psk = match ((flags & 1) << 2) | (parameters >> 6) {
            0 => AdvancedPsk::None,
            1 => AdvancedPsk::AesCtr {
                nonce: read(input, &mut offset)?,
                iv: u32::from_be_bytes(read(input, &mut offset)?),
            },
            mode => return Err(Error::UnsupportedAdvancedPsk(mode)),
        };
        let compression = match (parameters >> 4) & 0x03 {
            0 => AdvancedCompression::None,
            1 => AdvancedCompression::Lz4,
            mode => return Err(Error::UnsupportedAdvancedCompression(mode)),
        };
        let format_descriptor = if flags & FORMAT_DESCRIPTOR != 0 {
            Some(u32::from_be_bytes(read(input, &mut offset)?))
        } else {
            None
        };
        let header_extension = if flags & HEADER_EXTENSION != 0 {
            Some(read_extension(input, &mut offset)?)
        } else {
            None
        };
        let mut payload = &input[offset..];
        if rtp.padding {
            match payload.last().copied() {
                Some(count) if count != 0 && usize::from(count) <= payload.len() => {
                    payload = &payload[..payload.len() - usize::from(count)];
                }
                _ => return Err(Error::InvalidAdvancedRtpPadding),
            }
        }
        Ok(Self {
            header: AdvancedHeader {
                sequence,
                timestamp: rtp.timestamp,
                ssrc: rtp.ssrc,
                encapsulation,
                expedite: flags & EXPEDITE != 0,
                retransmit: flags & RETRANSMIT != 0,
                flow_id,
                psk,
                compression,
                format_descriptor,
            },
            header_extension,
            payload,
        })
    }

    pub fn control(self) -> Result<AdvancedControl<'a>> {
        if self.header.encapsulation != AdvancedEncapsulation::Control
            || self.header.psk != AdvancedPsk::None
            || self.header.compression != AdvancedCompression::None
        {
            return Err(Error::InvalidAdvancedControl);
        }
        AdvancedControl::decode(self.payload)
    }
}

fn read_slice<'a>(input: &'a [u8], offset: &mut usize, len: usize) -> Result<&'a [u8]> {
    let needed = *offset + len;
    let data = input.get(*offset..needed).ok_or(Error::PacketTooShort {
        needed,
        actual: input.len(),
    })?;
    *offset = needed;
    Ok(data)
}

fn read<const N: usize>(input: &[u8], offset: &mut usize) -> Result<[u8; N]> {
    Ok(read_slice(input, offset, N)?
        .try_into()
        .expect("the slice length was checked"))
}

fn read_extension<'a>(input: &'a [u8], offset: &mut usize) -> Result<&'a [u8]> {
    let start = *offset;
    let [_, _, length_msb, length_lsb] = read(input, offset)?;
    let words = usize::from(u16::from_be_bytes([length_msb, length_lsb]));
    read_slice(input, offset, words * 4)?;
    Ok(&input[start..*offset])
}

fn validate_datagram_len(len: usize) -> Result<()> {
    if len > ADVANCED_MAX_DATAGRAM_LEN {
        return Err(Error::AdvancedDatagramTooLarge {
            len,
            maximum: ADVANCED_MAX_DATAGRAM_LEN,
        });
    }
    Ok(())
}

/// Recognizes the four-byte capability extension on a Main GRE keepalive.
pub fn main_keepalive_advertises_advanced(keepalive_suffix: &[u8]) -> bool {
    keepalive_suffix.len() >= 4 && keepalive_suffix[0] & MAIN_ADVANCED_CAPABILITIES[0] != 0
}

/// Convert NTP fixed-point time to the wrapping 1 MHz RTP timestamp.
pub fn advanced_rtp_timestamp(ntp: u64) -> u32 {
    (ntp.wrapping_mul(ADVANCED_CLOCK_HZ) >> 32) as u32
}

const CI_NACK_BITMASK: u16 = 0x0000;
const CI_NACK_RANGE: u16 = 0x0001;
const CI_SYNCHRONIZATION: u16 = 0x0004;
const SYNC_GATEWAY_FLAG: u32 = 1 << 31;
const CI_ECHO_REQUEST: u16 = 0x0010;
const CI_ECHO_RESPONSE: u16 = 0x0011;
const CI_KEEPALIVE: u16 = 0x8000;
const CI_FLOW_ATTRIBUTE: u16 = 0x8001;
const CI_FUTURE_NONCE: u16 = 0x8011;
const CI_UNSUPPORTED: u16 = 0x8020;
const CONTROL_HEADER_LEN: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvancedNackLoss {
    Bitmask(u32),
    Range { additional: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdvancedNack {
    pub media_ssrc: u32,
    pub first: u32,
    pub loss: AdvancedNackLoss,
}

impl AdvancedNack {
    /// Expand at most 10,000 requests per packet, in the wrapping 32-bit domain.
    pub fn sequences(self) -> impl Iterator<Item = u32> {
        let limit = match self.loss {
            AdvancedNackLoss::Bitmask(_) => 33,
            AdvancedNackLoss::Range { additional } => {
                additional.saturating_add(1).min(ADVANCED_NACK_RANGE_LIMIT)
            }
        };
        (0..limit).filter_map(move |offset| {
            if let AdvancedNackLoss::Bitmask(mask) = self.loss {
                if offset > 0 && mask & (1 << (offset - 1)) == 0 {
                    return None;
                }
            }
            Some(self.first.wrapping_add(offset))
        })
    }
}

/// Group ordered missing sequences into the one-record control packets librist emits.
pub fn advanced_nacks(
    media_ssrc: u32,
    mode: crate::packet::NackMode,
    mut missing: &[u32],
) -> impl Iterator<Item = AdvancedNack> + '_ {
    std::iter::from_fn(move || {
        let (&first, rest) = missing.split_first()?;
        let mut additional = 0;
        let mut mask = 0;
        let mut count = 0;
        for &sequence in rest {
            let offset = sequence.wrapping_sub(first);
            match mode {
                crate::packet::NackMode::Bitmask if (1..=32).contains(&offset) => {
                    mask |= 1 << (offset - 1);
                }
                crate::packet::NackMode::Range
                    if offset == additional + 1 && offset < ADVANCED_NACK_RANGE_LIMIT =>
                {
                    additional += 1;
                }
                _ => break,
            }
            count += 1;
        }
        missing = &rest[count..];
        let loss = match mode {
            crate::packet::NackMode::Bitmask => AdvancedNackLoss::Bitmask(mask),
            crate::packet::NackMode::Range => AdvancedNackLoss::Range { additional },
        };
        Some(AdvancedNack {
            media_ssrc,
            first,
            loss,
        })
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvancedControl<'a> {
    Nack(AdvancedNack),
    /// A Direct media clock reference from VSF TR-06-4 Part 4 §4.2.3.
    Synchronization {
        ntp_timestamp: u64,
        rtp_timestamp: u32,
        /// The reference was generated by a gateway independently of the encoder.
        gateway: bool,
    },
    EchoRequest {
        requester_ssrc: u32,
        ntp_timestamp: u64,
    },
    EchoResponse {
        requester_ssrc: u32,
        ntp_timestamp: u64,
        processing_delay_us: u32,
    },
    Keepalive {
        mac: [u8; 6],
        capabilities: u32,
        json: &'a [u8],
    },
    FlowAttribute {
        json: &'a [u8],
    },
    FutureNonce {
        nonce: [u8; 4],
        key_size: u16,
    },
    Unsupported {
        responder_ssrc: u32,
        control_index: u16,
        excerpt: &'a [u8],
    },
    Unknown {
        control_index: u16,
        body: &'a [u8],
    },
}

impl<'a> AdvancedControl<'a> {
    pub fn decode(input: &'a [u8]) -> Result<Self> {
        let mut offset = 0;
        let index = u16::from_be_bytes(read(input, &mut offset)?);
        let len = usize::from(u16::from_be_bytes(read(input, &mut offset)?));
        let body = read_slice(input, &mut offset, len)?;
        let mut offset = 0;
        Ok(match index {
            CI_NACK_BITMASK | CI_NACK_RANGE => {
                let media_ssrc = u32::from_be_bytes(read(body, &mut offset)?);
                let first = u32::from_be_bytes(read(body, &mut offset)?);
                let field = u32::from_be_bytes(read(body, &mut offset)?);
                let loss = if index == CI_NACK_BITMASK {
                    AdvancedNackLoss::Bitmask(field)
                } else {
                    AdvancedNackLoss::Range { additional: field }
                };
                Self::Nack(AdvancedNack {
                    media_ssrc,
                    first,
                    loss,
                })
            }
            CI_SYNCHRONIZATION => {
                if !matches!(body.len(), 12 | 16) {
                    return Err(Error::InvalidAdvancedControl);
                }
                let ntp_timestamp = u64::from_be_bytes(read(body, &mut offset)?);
                let rtp_timestamp = u32::from_be_bytes(read(body, &mut offset)?);
                let gateway = body.len() == 16
                    && u32::from_be_bytes(read(body, &mut offset)?) & SYNC_GATEWAY_FLAG != 0;
                Self::Synchronization {
                    ntp_timestamp,
                    rtp_timestamp,
                    gateway,
                }
            }
            CI_ECHO_REQUEST | CI_ECHO_RESPONSE => {
                let requester_ssrc = u32::from_be_bytes(read(body, &mut offset)?);
                let ntp_timestamp = u64::from_be_bytes(read(body, &mut offset)?);
                let processing_delay_us = u32::from_be_bytes(read(body, &mut offset)?);
                if index == CI_ECHO_REQUEST {
                    Self::EchoRequest {
                        requester_ssrc,
                        ntp_timestamp,
                    }
                } else {
                    Self::EchoResponse {
                        requester_ssrc,
                        ntp_timestamp,
                        processing_delay_us,
                    }
                }
            }
            CI_KEEPALIVE => Self::Keepalive {
                mac: read(body, &mut offset)?,
                capabilities: u32::from_be_bytes(read(body, &mut offset)?),
                json: &body[offset..],
            },
            CI_FLOW_ATTRIBUTE => Self::FlowAttribute { json: body },
            CI_FUTURE_NONCE => {
                let nonce = read(body, &mut offset)?;
                let key_size = u16::from_be_bytes(read(body, &mut offset)?);
                read::<2>(body, &mut offset)?;
                validate_future_nonce(nonce, key_size)?;
                Self::FutureNonce { nonce, key_size }
            }
            CI_UNSUPPORTED => {
                let responder_ssrc = u32::from_be_bytes(read(body, &mut offset)?);
                let control_index = u16::from_be_bytes(read(body, &mut offset)?);
                read::<2>(body, &mut offset)?;
                Self::Unsupported {
                    responder_ssrc,
                    control_index,
                    excerpt: &body[offset..],
                }
            }
            _ => Self::Unknown {
                control_index: index,
                body,
            },
        })
    }

    /// Encode a complete, unprotected Advanced control datagram.
    pub fn encode_packet(
        self,
        sequence: u32,
        ntp_timestamp: u64,
        ssrc: u32,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        self.encode_packet_for_flow(sequence, ntp_timestamp, ssrc, None, out)
    }

    /// Encode an unprotected control datagram for an optional multiplexed flow.
    pub fn encode_packet_for_flow(
        self,
        sequence: u32,
        ntp_timestamp: u64,
        ssrc: u32,
        flow_id: Option<AdvancedFlowId>,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let (index, len) = self.wire_layout();
        if let Self::FutureNonce { nonce, key_size } = self {
            validate_future_nonce(nonce, key_size)?;
        }
        let mut header =
            AdvancedHeader::control(sequence, advanced_rtp_timestamp(ntp_timestamp), ssrc);
        header.flow_id = flow_id;
        header.encode_header(CONTROL_HEADER_LEN.saturating_add(len), out)?;
        out.extend_from_slice(&index.to_be_bytes());
        out.extend_from_slice(&(len as u16).to_be_bytes());
        match self {
            Self::Nack(nack) => {
                let field = match nack.loss {
                    AdvancedNackLoss::Bitmask(mask) => mask,
                    AdvancedNackLoss::Range { additional } => additional,
                };
                out.extend_from_slice(&nack.media_ssrc.to_be_bytes());
                out.extend_from_slice(&nack.first.to_be_bytes());
                out.extend_from_slice(&field.to_be_bytes());
            }
            Self::Synchronization {
                ntp_timestamp,
                rtp_timestamp,
                gateway,
            } => {
                out.extend_from_slice(&ntp_timestamp.to_be_bytes());
                out.extend_from_slice(&rtp_timestamp.to_be_bytes());
                if gateway {
                    out.extend_from_slice(&SYNC_GATEWAY_FLAG.to_be_bytes());
                }
            }
            Self::EchoRequest {
                requester_ssrc,
                ntp_timestamp,
            } => encode_echo(requester_ssrc, ntp_timestamp, 0, out),
            Self::EchoResponse {
                requester_ssrc,
                ntp_timestamp,
                processing_delay_us,
            } => encode_echo(requester_ssrc, ntp_timestamp, processing_delay_us, out),
            Self::Keepalive {
                mac,
                capabilities,
                json,
            } => {
                out.extend_from_slice(&mac);
                out.extend_from_slice(&capabilities.to_be_bytes());
                out.extend_from_slice(json);
            }
            Self::FlowAttribute { json } => out.extend_from_slice(json),
            Self::FutureNonce { nonce, key_size } => {
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&key_size.to_be_bytes());
                out.extend_from_slice(&[0; 2]);
            }
            Self::Unsupported {
                responder_ssrc,
                control_index,
                excerpt,
            } => {
                out.extend_from_slice(&responder_ssrc.to_be_bytes());
                out.extend_from_slice(&control_index.to_be_bytes());
                out.extend_from_slice(&[0; 2]);
                let len = excerpt.len().min(8);
                out.extend_from_slice(&excerpt[..len]);
                out.extend_from_slice(&[0; 8][len..]);
            }
            Self::Unknown { body, .. } => out.extend_from_slice(body),
        }
        Ok(())
    }

    fn wire_layout(self) -> (u16, usize) {
        match self {
            Self::Nack(AdvancedNack {
                loss: AdvancedNackLoss::Bitmask(_),
                ..
            }) => (CI_NACK_BITMASK, 12),
            Self::Nack(_) => (CI_NACK_RANGE, 12),
            Self::Synchronization { gateway, .. } => {
                (CI_SYNCHRONIZATION, if gateway { 16 } else { 12 })
            }
            Self::EchoRequest { .. } => (CI_ECHO_REQUEST, 16),
            Self::EchoResponse { .. } => (CI_ECHO_RESPONSE, 16),
            Self::Keepalive { json, .. } => (CI_KEEPALIVE, 10usize.saturating_add(json.len())),
            Self::FlowAttribute { json } => (CI_FLOW_ATTRIBUTE, json.len()),
            Self::FutureNonce { .. } => (CI_FUTURE_NONCE, 8),
            Self::Unsupported { .. } => (CI_UNSUPPORTED, 16),
            Self::Unknown {
                control_index,
                body,
            } => (control_index, body.len()),
        }
    }
}

fn encode_echo(ssrc: u32, ntp_timestamp: u64, processing_delay_us: u32, out: &mut Vec<u8>) {
    out.extend_from_slice(&ssrc.to_be_bytes());
    out.extend_from_slice(&ntp_timestamp.to_be_bytes());
    out.extend_from_slice(&processing_delay_us.to_be_bytes());
}

fn validate_future_nonce(nonce: [u8; 4], key_size: u16) -> Result<()> {
    if nonce == [0; 4] {
        return Err(Error::InvalidPskNonce);
    }
    if !matches!(key_size, 0 | 128 | 192 | 256) {
        return Err(Error::UnsupportedAesKeySize(key_size));
    }
    Ok(())
}

const NTP_SECOND: u64 = 1 << 32;

/// Receive-side reconstruction of the sender's wrapping 1 MHz clock.
///
/// The first live packet anchors source time to local arrival. The initial
/// one-second window verifies the source rate and falls back to arrival when it
/// detects an incompatible clock. A fallback window rechecks the clock rate.
#[derive(Debug, Default, Clone)]
pub struct AdvancedTimestamp {
    state: Option<SourceClock>,
}

#[derive(Debug, Clone, Copy)]
enum SourceClockMode {
    Calibrating,
    Source,
    Arrival,
}

#[derive(Debug, Clone)]
struct SourceClock {
    mode: SourceClockMode,
    last_wire: u32,
    last_source: u64,
    anchor_arrival: u64,
    anchor_source: u64,
}

impl AdvancedTimestamp {
    /// A retransmission only positions relative to the current clock.
    pub fn reconstruct(&mut self, wire_timestamp: u32, arrival: u64, advance: bool) -> u64 {
        let Some(state) = &mut self.state else {
            if advance {
                self.state = Some(SourceClock {
                    mode: SourceClockMode::Calibrating,
                    last_wire: wire_timestamp,
                    last_source: arrival,
                    anchor_arrival: arrival,
                    anchor_source: arrival,
                });
            }
            return arrival;
        };

        let delta = i64::from(wire_timestamp.wrapping_sub(state.last_wire) as i32);
        let source = state
            .last_source
            .wrapping_add_signed(delta * 67_108_864 / 15_625);
        let use_arrival = matches!(state.mode, SourceClockMode::Arrival);
        if !advance {
            return if use_arrival { arrival } else { source };
        }
        state.last_wire = wire_timestamp;
        state.last_source = source;
        let arrival_elapsed = arrival.saturating_sub(state.anchor_arrival);
        if !matches!(state.mode, SourceClockMode::Source) && arrival_elapsed >= NTP_SECOND {
            let source_elapsed = source.wrapping_sub(state.anchor_source);
            state.mode = if source_elapsed.abs_diff(arrival_elapsed) <= arrival_elapsed / 2 {
                SourceClockMode::Source
            } else {
                SourceClockMode::Arrival
            };
            state.anchor_arrival = arrival;
            state.anchor_source = source;
        }
        if use_arrival || matches!(state.mode, SourceClockMode::Arrival) {
            arrival
        } else {
            source
        }
    }
}

/// Reusable LZ4 block compressor that amortizes clearing its 16 KiB hash
/// table across multiple datagrams by advancing the table offset.
pub struct Lz4Compressor {
    table: Box<lz_fear::raw::U16Table>,
    offset: usize,
}

impl Default for Lz4Compressor {
    fn default() -> Self {
        Self::new()
    }
}

impl Lz4Compressor {
    pub fn new() -> Self {
        Self {
            table: Box::default(),
            offset: 0,
        }
    }

    /// Compress a datagram into an LZ4 block when it is smaller than the input.
    /// The block has neither framing nor a size prefix.
    pub fn compress(&mut self, payload: &[u8], scratch: &mut Vec<u8>) -> bool {
        use lz_fear::raw::EncoderTable;

        scratch.clear();
        if payload.is_empty() || payload.len() > ADVANCED_MAX_DATAGRAM_LEN {
            return false;
        }
        if self.offset.saturating_add(payload.len()) > usize::from(u16::MAX) {
            *self.table = lz_fear::raw::U16Table::default();
            self.offset = 0;
        }
        let ok = lz_fear::raw::compress2(payload, 0, &mut *self.table, &mut *scratch).is_ok();
        let next_offset = self.offset.saturating_add(payload.len());
        if next_offset <= usize::from(u16::MAX) {
            self.table.offset(payload.len());
            self.offset = next_offset;
        } else {
            *self.table = lz_fear::raw::U16Table::default();
            self.offset = 0;
        }
        ok && scratch.len() < payload.len()
    }
}

/// Compress a datagram into an LZ4 block when it is smaller than the input.
/// The block has neither framing nor a size prefix.
pub fn compress_lz4(payload: &[u8], scratch: &mut Vec<u8>) -> bool {
    scratch.clear();
    if payload.is_empty() || payload.len() > ADVANCED_MAX_DATAGRAM_LEN {
        return false;
    }
    let mut table = lz_fear::raw::U16Table::default();
    lz_fear::raw::compress2(payload, 0, &mut table, &mut *scratch).is_ok()
        && scratch.len() < payload.len()
}

/// Decode an LZ4 block within the 10,000 byte uncompressed limit.
pub fn decompress_lz4(input: &[u8]) -> Result<Vec<u8>> {
    validate_datagram_len(input.len())?;
    let mut output = Vec::with_capacity(input.len());
    let mut remaining = input;
    loop {
        let (&token, rest) = remaining
            .split_first()
            .ok_or(Error::InvalidAdvancedLz4Block)?;
        remaining = rest;
        let literals = lz4_length(token >> 4, &mut remaining)?;
        if literals > remaining.len() || literals > ADVANCED_MAX_DATAGRAM_LEN - output.len() {
            return Err(Error::InvalidAdvancedLz4Block);
        }
        let (literal_bytes, rest) = remaining.split_at(literals);
        output.extend_from_slice(literal_bytes);
        remaining = rest;
        if remaining.is_empty() {
            return if output.is_empty() {
                Err(Error::InvalidAdvancedLz4Block)
            } else {
                Ok(output)
            };
        }
        let offset = usize::from(u16::from_le_bytes(
            remaining
                .get(..2)
                .ok_or(Error::InvalidAdvancedLz4Block)?
                .try_into()
                .expect("two bytes checked above"),
        ));
        remaining = &remaining[2..];
        let matched = lz4_length(token & 0x0f, &mut remaining)? + 4;
        if offset == 0
            || offset > output.len()
            || matched > ADVANCED_MAX_DATAGRAM_LEN - output.len()
        {
            return Err(Error::InvalidAdvancedLz4Block);
        }
        let start = output.len() - offset;
        for index in start..start + matched {
            output.push(output[index]);
        }
    }
}

fn lz4_length(nibble: u8, remaining: &mut &[u8]) -> Result<usize> {
    let mut len = usize::from(nibble);
    if nibble == 15 {
        loop {
            let (&byte, rest) = remaining
                .split_first()
                .ok_or(Error::InvalidAdvancedLz4Block)?;
            *remaining = rest;
            len += usize::from(byte);
            if byte != 255 {
                break;
            }
        }
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::NackMode;

    #[test]
    fn synchronization_control_matches_vsf_layout() {
        let wall_ntp = 0xfedc_ba98_7654_3210;
        let rtp_timestamp = 0x9abc_def0;
        let flow_id = Some(AdvancedFlowId::new(120, 318, 7));

        for gateway in [false, true] {
            let message = AdvancedControl::Synchronization {
                ntp_timestamp: wall_ntp,
                rtp_timestamp,
                gateway,
            };
            let mut wire = Vec::new();
            message
                .encode_packet_for_flow(31, 0, 42, flow_id, &mut wire)
                .unwrap();
            let packet = AdvancedPacket::decode(&wire).unwrap();
            let len = if gateway { 16 } else { 12 };
            assert_eq!(packet.header.flow_id, flow_id);
            assert_eq!(packet.payload[..4], [0, 4, 0, len]);
            assert_eq!(packet.payload[4..12], wall_ntp.to_be_bytes());
            assert_eq!(packet.payload[12..16], rtp_timestamp.to_be_bytes());
            assert_eq!(packet.control().unwrap(), message);
            if gateway {
                assert_eq!(packet.payload[16..20], [0x80, 0, 0, 0]);
                // Reserved flags are ignored when a gateway sets them.
                *wire.last_mut().unwrap() = 3;
                assert_eq!(
                    AdvancedPacket::decode(&wire).unwrap().control().unwrap(),
                    message
                );
            }
        }

        let mut invalid = [0; 18];
        invalid[..4].copy_from_slice(&[0, 4, 0, 14]);
        assert!(matches!(
            AdvancedControl::decode(&invalid),
            Err(Error::InvalidAdvancedControl)
        ));
    }

    #[test]
    fn advanced_header_matches_librist_0_2_20_writer() {
        // Generated by rist_adv_build at commit 4f45ef8 using flow, PSK mode
        // 1, LZ4, PFD, and retry together to exercise optional-field ordering.
        let expected = [
            0x80, 0x7f, 0x56, 0x78, 0x00, 0x0f, 0x42, 0x40, 0xaa, 0xbb, 0xcc, 0x00, 0x12, 0x34,
            0xdc, 0x55, 0x12, 0x34, 0xab, 0xc5, 0x01, 0x02, 0x03, 0x04, 0x12, 0x34, 0x56, 0x78,
            0x10, 0xab, 0xcd, 0xef, 0x78, 0x9a, 0xbc,
        ];
        let mut header = AdvancedHeader::direct(0x1234_5678, 1_000_000, 0xaabb_cc00);
        header.flow_id = Some(AdvancedFlowId::new(0x1234, 0xabc, 5));
        header.psk = AdvancedPsk::AesCtr {
            nonce: [1, 2, 3, 4],
            iv: 0x1234_5678,
        };
        header.format_descriptor = Some(0x10ab_cdef);
        header.compression = AdvancedCompression::Lz4;
        header.retransmit = true;
        let mut bytes = Vec::new();
        header.encode(&[0x78, 0x9a, 0xbc], &mut bytes).unwrap();
        assert_eq!(bytes, expected);
        for len in 0..32 {
            assert!(
                AdvancedPacket::decode(&bytes[..len]).is_err(),
                "prefix {len}"
            );
        }
        let decoded = AdvancedPacket::decode(&expected).unwrap();
        assert_eq!(decoded.header, header);
        assert_eq!(decoded.payload, &[0x78, 0x9a, 0xbc]);
        assert_eq!(decoded.header.flow_id.unwrap().sub(), 5);
    }

    #[test]
    fn control_nacks_wrap_and_range_work_is_bounded() {
        let missing = [u32::MAX - 1, u32::MAX, 0, 1, 32, 100];
        for mode in [NackMode::Bitmask, NackMode::Range] {
            let mut decoded = Vec::new();
            let mut bytes = Vec::new();
            for nack in advanced_nacks(0xcafe, mode, &missing) {
                bytes.clear();
                let control = AdvancedControl::Nack(nack);
                control
                    .encode_packet(7, 1 << 32, 0xcafe, &mut bytes)
                    .unwrap();
                let packet = AdvancedPacket::decode(&bytes).unwrap();
                assert_eq!(packet.header.timestamp, 1_000_000);
                assert_eq!(packet.header.ssrc, 0xcaff);
                assert_eq!(packet.control().unwrap(), control);
                decoded.extend(nack.sequences());
            }
            assert_eq!(decoded, missing);
        }
        assert_eq!(
            AdvancedNack {
                media_ssrc: 0xcafe,
                first: 1,
                loss: AdvancedNackLoss::Range {
                    additional: u32::MAX
                },
            }
            .sequences()
            .count(),
            10_000
        );
    }

    #[test]
    fn advanced_timestamp_wraps_and_retries_dont_move_clock() {
        let start = 1 << 40;
        let mut clock = AdvancedTimestamp::default();
        assert_eq!(clock.reconstruct(u32::MAX - 999, start, true), start);
        let after_wrap = start + 2 * NTP_SECOND / 1000;
        assert_eq!(clock.reconstruct(1_000, after_wrap, true), after_wrap);
        let retry = after_wrap - NTP_SECOND / 1000;
        assert_eq!(clock.reconstruct(0, after_wrap, false), retry);
        let next = after_wrap + NTP_SECOND / 1000;
        assert_eq!(clock.reconstruct(2_000, next, true), next);
    }

    #[test]
    fn lz4_accepts_librist_block_and_bounds_decoded_output() {
        let block = [
            0x4f, b'A', b'B', b'C', b'D', 0x04, 0x00, 0x24, 0x50, b'D', b'A', b'B', b'C', b'D',
        ];
        let expected = b"ABCD".repeat(16);
        assert_eq!(decompress_lz4(&block).unwrap(), expected);
        let mut out = Vec::new();
        assert!(compress_lz4(&expected, &mut out));
        assert_eq!(decompress_lz4(&out).unwrap(), expected);
        assert!(decompress_lz4(&block[..7]).is_err());
        let mut oversized = vec![0x1f, b'A', 0x01, 0x00];
        oversized.extend_from_slice(&[0xff; 40]);
        oversized.push(0);
        assert_eq!(
            decompress_lz4(&oversized),
            Err(Error::InvalidAdvancedLz4Block)
        );

        // Reusable Lz4Compressor must round-trip cleanly across u16::MAX offset resets.
        let mut compressor = Lz4Compressor::new();
        let mut scratch = Vec::new();
        for index in 0u8..80 {
            let mut input = vec![b'A'.wrapping_add(index % 26); 1_316];
            input[0] = 0x47;
            input[1] = index;
            input[1_315] = index.wrapping_mul(3);
            assert!(compressor.compress(&input, &mut scratch));
            assert!(scratch.len() < input.len());
            assert_eq!(decompress_lz4(&scratch).unwrap(), input);
        }

        // Unsupported control preserves all 8 excerpt bytes.
        let excerpt = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let mut control = Vec::new();
        AdvancedControl::Unsupported {
            responder_ssrc: 0x1122_3344,
            control_index: 0x8099,
            excerpt: &excerpt,
        }
        .encode_packet(1, 0, 0x1122_3344, &mut control)
        .unwrap();
        assert_eq!(&control[control.len() - 8..], &excerpt);
    }

    #[test]
    fn advanced_history_recovers_a_packet_beyond_the_main_horizon() {
        let flow_id = 0x3141_5926;
        let mut sender = crate::MainSenderCore::new(flow_id, 16);
        let mut receiver = crate::MainReceiverCore::new(flow_id, "rust", NackMode::Range);
        sender.set_advanced_recovery_depth(0).unwrap();
        receiver.set_advanced_recovery_depth(0).unwrap();
        let unsupported = MAX_ADVANCED_RECOVERY_DEPTH + 1;
        assert_eq!(
            sender.set_advanced_recovery_depth(unsupported),
            Err(Error::UnsupportedAdvancedRecoveryDepth {
                requested: unsupported,
                maximum: MAX_ADVANCED_RECOVERY_DEPTH,
            })
        );
        assert_eq!(advanced_recovery_packets(0), Ok(65_536));
        let now = std::time::Instant::now();
        let first = 0x1_fffe;
        sender.set_next_rtp_sequence(first);
        let missing = first + 1;
        let source_ntp = (42 << 32) + 7;
        for sequence in first..missing + 40_000 {
            sender.send_payload_with(b"x", source_ntp, now, |_, _, _| {});
            if sequence != missing {
                receiver
                    .accept_advanced_at(
                        AdvancedHeader::direct(
                            sequence,
                            advanced_rtp_timestamp(source_ntp),
                            flow_id,
                        ),
                        vec![b'x'],
                        now,
                    )
                    .unwrap();
            }
        }
        assert_eq!(sender.saved_rtp(missing).unwrap().1, source_ntp);
        assert_eq!(
            sender.retransmit_advanced(&[missing], now)[0].rtp_sequence,
            missing
        );
        let mut repair =
            AdvancedHeader::direct(missing, advanced_rtp_timestamp(source_ntp), flow_id);
        repair.retransmit = true;
        assert!(
            receiver
                .accept_advanced_at(repair, vec![b'x'], now)
                .unwrap()
                .recovered
        );
    }

    #[test]
    fn platform_maximum_depth_does_not_reserve_the_ring_up_front() {
        let flow_id = 0x3141_5926;
        let mut sender = crate::MainSenderCore::new(flow_id, 16);
        let mut receiver = crate::MainReceiverCore::new(flow_id, "rust", NackMode::Range);
        sender
            .set_advanced_recovery_depth(MAX_ADVANCED_RECOVERY_DEPTH)
            .unwrap();
        receiver
            .set_advanced_recovery_depth(MAX_ADVANCED_RECOVERY_DEPTH)
            .unwrap();
        let now = std::time::Instant::now();
        let source_ntp = 42 << 32;
        let jump = (advanced_recovery_packets(MAX_ADVANCED_RECOVERY_DEPTH).unwrap() / 4) as u32;
        // Both sequences hash to the same small-history slot and the next
        // slot width still cannot separate them. One jump must not allocate
        // the entire sequence space.
        for sequence in [0, 2, jump] {
            sender.set_next_rtp_sequence(sequence);
            sender.send_payload_with(b"x", source_ntp, now, |_, _, _| {});
            receiver
                .accept_advanced_at(
                    AdvancedHeader::direct(sequence, advanced_rtp_timestamp(source_ntp), flow_id),
                    vec![b'x'],
                    now,
                )
                .unwrap();
        }
        assert!(sender.saved_rtp(jump).is_some());
        assert_eq!(sender.history_capacity(), 16);
        let mut repair = AdvancedHeader::direct(1, advanced_rtp_timestamp(source_ntp), flow_id);
        repair.retransmit = true;
        assert!(
            receiver
                .accept_advanced_at(repair, vec![b'x'], now)
                .unwrap()
                .recovered
        );
    }
}
