use crate::{Error, Result};

pub const RTCP_VERSION: u8 = 2;
pub const PTYPE_SR: u8 = 200;
pub const PTYPE_RR: u8 = 201;
pub const PTYPE_SDES: u8 = 202;
pub const PTYPE_NACK_CUSTOM: u8 = 204;
pub const PTYPE_NACK_BITMASK: u8 = 205;
pub const PTYPE_XR: u8 = 77;
pub const RTCP_SR_FLAGS: u8 = 0x80;
pub const RTCP_RR_FULL_FLAGS: u8 = 0x81;
pub const RTCP_SDES_FLAGS: u8 = 0x81;
pub const RTCP_NACK_RANGE_FLAGS: u8 = 0x80;
pub const RTCP_NACK_BITMASK_FLAGS: u8 = 0x81;
pub const RTCP_ECHOEXT_REQ_FLAGS: u8 = 0x82;
pub const RTCP_ECHOEXT_RESP_FLAGS: u8 = 0x83;
pub const NACK_FMT_RANGE: u8 = 0;
pub const NACK_FMT_BITMASK: u8 = 1;
pub const ECHO_REQUEST: u8 = 2;
pub const ECHO_RESPONSE: u8 = 3;
pub const MAX_NACK_RANGE_PACKETS: usize = 256;
pub const MAX_NACK_PACKET_REQUESTS: usize = 4096;
/// Records per NACK packet; librist sends at most 200 sequences per NACK
/// (`RIST_MAX_NACKS`).
pub const MAX_NACK_RECORDS_PER_PACKET: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtcpHeader {
    pub flags: u8,
    pub packet_type: u8,
    pub length_words_minus_one: u16,
    pub ssrc: u32,
}

impl RtcpHeader {
    pub const LEN: usize = 8;

    pub fn decode(input: &[u8]) -> Result<Self> {
        if input.len() < Self::LEN {
            return Err(Error::PacketTooShort {
                needed: Self::LEN,
                actual: input.len(),
            });
        }
        let version = input[0] >> 6;
        if version != RTCP_VERSION {
            return Err(Error::UnsupportedRtpVersion(version));
        }
        let length_words_minus_one = u16::from_be_bytes([input[2], input[3]]);
        let advertised = (usize::from(length_words_minus_one) + 1) * 4;
        if input.len() < advertised {
            return Err(Error::InvalidRtcpLength {
                advertised,
                actual: input.len(),
            });
        }
        Ok(Self {
            flags: input[0],
            packet_type: input[1],
            length_words_minus_one,
            ssrc: u32::from_be_bytes([input[4], input[5], input[6], input[7]]),
        })
    }

    pub fn encode(self, out: &mut Vec<u8>) {
        out.push(self.flags);
        out.push(self.packet_type);
        out.extend_from_slice(&self.length_words_minus_one.to_be_bytes());
        out.extend_from_slice(&self.ssrc.to_be_bytes());
    }

    pub fn packet_len(self) -> usize {
        (usize::from(self.length_words_minus_one) + 1) * 4
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NackMode {
    Range,
    Bitmask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NackRecord {
    pub start: u16,
    pub extra: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SenderReport {
    pub ssrc: u32,
    pub ntp_timestamp: u64,
    pub rtp_timestamp: u32,
    pub sender_packets: u32,
    pub sender_bytes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiverReport {
    pub ssrc: u32,
    pub recv_ssrc: u32,
    pub fraction_lost: u8,
    pub cumulative_packet_loss: u32,
    pub highest_sequence: u32,
    pub jitter: u32,
    pub last_sender_report: u32,
    pub delay_since_last_sender_report: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EchoKind {
    Request,
    Response { delay: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Echo {
    pub ssrc: u32,
    pub ntp_timestamp: u64,
    pub kind: EchoKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtcpPacket {
    SenderReport(SenderReport),
    ReceiverReport(ReceiverReport),
    EmptyReceiverReport { ssrc: u32 },
    SourceDescription { ssrc: u32, cname: String },
    Echo(Echo),
    Nack(Vec<u32>),
    Unknown { packet_type: u8, flags: u8 },
}

pub fn encode_sender_report(report: SenderReport, out: &mut Vec<u8>) {
    RtcpHeader {
        flags: RTCP_SR_FLAGS,
        packet_type: PTYPE_SR,
        length_words_minus_one: 6,
        ssrc: report.ssrc,
    }
    .encode(out);
    out.extend_from_slice(&((report.ntp_timestamp >> 32) as u32).to_be_bytes());
    out.extend_from_slice(&(report.ntp_timestamp as u32).to_be_bytes());
    out.extend_from_slice(&report.rtp_timestamp.to_be_bytes());
    out.extend_from_slice(&report.sender_packets.to_be_bytes());
    out.extend_from_slice(&report.sender_bytes.to_be_bytes());
}

pub fn encode_receiver_report(report: ReceiverReport, out: &mut Vec<u8>) {
    RtcpHeader {
        flags: RTCP_RR_FULL_FLAGS,
        packet_type: PTYPE_RR,
        length_words_minus_one: 7,
        ssrc: report.ssrc,
    }
    .encode(out);
    out.extend_from_slice(&report.recv_ssrc.to_be_bytes());
    out.push(report.fraction_lost);
    let cumulative_loss = report.cumulative_packet_loss & 0x00ff_ffff;
    out.push((cumulative_loss >> 16) as u8);
    out.extend_from_slice(&(cumulative_loss as u16).to_be_bytes());
    out.extend_from_slice(&report.highest_sequence.to_be_bytes());
    out.extend_from_slice(&report.jitter.to_be_bytes());
    out.extend_from_slice(&report.last_sender_report.to_be_bytes());
    out.extend_from_slice(&report.delay_since_last_sender_report.to_be_bytes());
}

pub fn encode_empty_receiver_report(ssrc: u32, out: &mut Vec<u8>) {
    RtcpHeader {
        flags: RTCP_SR_FLAGS,
        packet_type: PTYPE_RR,
        length_words_minus_one: 1,
        ssrc,
    }
    .encode(out);
}

pub fn encode_sdes_cname(ssrc: u32, cname: &str, out: &mut Vec<u8>) {
    let raw = cname.as_bytes();
    let name = &raw[..raw.len().min(u8::MAX as usize)];
    let sdes_size = ((10 + name.len() + 1) + 3) & !3;
    RtcpHeader {
        flags: RTCP_SDES_FLAGS,
        packet_type: PTYPE_SDES,
        length_words_minus_one: ((sdes_size - 1) >> 2) as u16,
        ssrc,
    }
    .encode(out);
    out.push(1);
    out.push(name.len() as u8);
    out.extend_from_slice(name);
    out.resize(out.len() + (sdes_size - 10 - name.len()), 0);
}

pub fn encode_echo(echo: Echo, out: &mut Vec<u8>) {
    let flags = match echo.kind {
        EchoKind::Request => RTCP_ECHOEXT_REQ_FLAGS,
        EchoKind::Response { .. } => RTCP_ECHOEXT_RESP_FLAGS,
    };
    RtcpHeader {
        flags,
        packet_type: PTYPE_NACK_CUSTOM,
        length_words_minus_one: 5,
        ssrc: echo.ssrc,
    }
    .encode(out);
    out.extend_from_slice(b"RIST");
    out.extend_from_slice(&((echo.ntp_timestamp >> 32) as u32).to_be_bytes());
    out.extend_from_slice(&(echo.ntp_timestamp as u32).to_be_bytes());
    let delay = match echo.kind {
        EchoKind::Request => 0,
        EchoKind::Response { delay } => delay,
    };
    out.extend_from_slice(&delay.to_be_bytes());
}

/// Encodes one NACK packet for `missing`.
///
/// The sequences are encoded in ascending wrapping order (input in any order
/// is sorted relative to its first element and de-duplicated). At most
/// [`MAX_NACK_PACKET_REQUESTS`] sequences are represented, the oldest ones;
/// use [`encode_nack_chunk`] to split a longer list over several packets.
pub fn encode_nack(mode: NackMode, flow_id: u32, missing: &[u32], out: &mut Vec<u8>) {
    if missing.is_empty() {
        return;
    }

    // Simple/Main NACK records carry the RTP low 16 bits. The sender maps
    // them back into its current full-sequence history window. PTYPE 204
    // subtype 1 is not a sequence-extension record in librist v0.2.20.
    if is_strictly_ascending(missing) {
        encode_nack_chunk(mode, flow_id, missing, usize::MAX, out);
    } else {
        let first = missing[0];
        let mut sorted = missing.to_vec();
        sorted.sort_unstable_by_key(|sequence| sequence.wrapping_sub(first) as i32);
        sorted.dedup();
        encode_nack_chunk(mode, flow_id, &sorted, usize::MAX, out);
    }
}

/// Encodes one NACK packet from the leading sequences of `missing` and
/// returns how many of them it covers.
///
/// `missing` should be in ascending wrapping order, oldest first (as
/// [`crate::MissingTracker::take_due_nacks`] returns it); other orders are
/// still encoded correctly, only less compactly. The packet holds at most
/// `max_records` records and represents at most [`MAX_NACK_PACKET_REQUESTS`]
/// sequences (rist-rs senders reject a larger NACK compound). With
/// [`MAX_NACK_RECORDS_PER_PACKET`] records, the RR + SDES + NACK compound
/// stays below a 1500-byte MTU. Nothing is written for an empty input or a
/// zero record limit.
pub fn encode_nack_chunk(
    mode: NackMode,
    flow_id: u32,
    missing: &[u32],
    max_records: usize,
    out: &mut Vec<u8>,
) -> usize {
    if missing.is_empty() || max_records == 0 {
        return 0;
    }
    let header_at = out.len();
    match mode {
        NackMode::Range => {
            out.push(RTCP_NACK_RANGE_FLAGS);
            out.push(PTYPE_NACK_CUSTOM);
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&flow_id.to_be_bytes());
            out.extend_from_slice(b"RIST");
        }
        NackMode::Bitmask => {
            out.push(RTCP_NACK_BITMASK_FLAGS);
            out.push(PTYPE_NACK_BITMASK);
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&flow_id.to_be_bytes());
        }
    }

    let mut records = 1_usize;
    let mut start = missing[0];
    let mut extra = 0_u16;
    let mut consumed = 1_usize;
    for &sequence in &missing[1..] {
        if consumed >= MAX_NACK_PACKET_REQUESTS {
            break;
        }
        let offset = sequence.wrapping_sub(start);
        match mode {
            NackMode::Range
                if offset == u32::from(extra) + 1
                    && usize::from(extra) + 1 < MAX_NACK_RANGE_PACKETS =>
            {
                extra += 1;
            }
            NackMode::Bitmask if (1..=16).contains(&offset) => {
                extra |= 1 << (offset - 1);
            }
            _ => {
                if records == max_records {
                    break;
                }
                push_nack_record(out, start, extra);
                records += 1;
                start = sequence;
                extra = 0;
            }
        }
        consumed += 1;
    }
    push_nack_record(out, start, extra);
    let length_words_minus_one = u16::try_from(2 + records).unwrap_or(u16::MAX);
    out[header_at + 2..header_at + 4].copy_from_slice(&length_words_minus_one.to_be_bytes());
    consumed
}

/// The number of leading sequences of `missing` that one NACK packet of at
/// most `max_records` records can carry (see [`encode_nack_chunk`]).
pub fn nack_chunk_len(mode: NackMode, missing: &[u32], max_records: usize) -> usize {
    if missing.is_empty() || max_records == 0 {
        return 0;
    }
    let mut records = 1_usize;
    let mut start = missing[0];
    let mut extra = 0_u16;
    let mut consumed = 1_usize;
    for &sequence in &missing[1..] {
        if consumed >= MAX_NACK_PACKET_REQUESTS {
            break;
        }
        let offset = sequence.wrapping_sub(start);
        match mode {
            NackMode::Range
                if offset == u32::from(extra) + 1
                    && usize::from(extra) + 1 < MAX_NACK_RANGE_PACKETS =>
            {
                extra += 1;
            }
            NackMode::Bitmask if (1..=16).contains(&offset) => {
                extra |= 1 << (offset - 1);
            }
            _ => {
                if records == max_records {
                    break;
                }
                records += 1;
                start = sequence;
                extra = 0;
            }
        }
        consumed += 1;
    }
    consumed
}

fn push_nack_record(out: &mut Vec<u8>, start: u32, extra: u16) {
    out.extend_from_slice(&(start as u16).to_be_bytes());
    out.extend_from_slice(&extra.to_be_bytes());
}

fn is_strictly_ascending(sequences: &[u32]) -> bool {
    sequences
        .windows(2)
        .all(|pair| (pair[1].wrapping_sub(pair[0]) as i32) > 0)
}

pub fn encode_nack_compound(mode: NackMode, flow_id: u32, cname: &str, missing: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_empty_receiver_report(flow_id, &mut out);
    encode_sdes_cname(flow_id, cname, &mut out);
    encode_nack(mode, flow_id, missing, &mut out);
    out
}

pub fn decode_nack(input: &[u8], seq_msb: u32) -> Result<Vec<u32>> {
    let header = RtcpHeader::decode(input)?;
    let payload = &input[..header.packet_len()];
    match header.packet_type {
        PTYPE_NACK_CUSTOM => decode_range_nack(payload, seq_msb),
        PTYPE_NACK_BITMASK => decode_bitmask_nack(payload, seq_msb),
        _ => Ok(Vec::new()),
    }
}

pub fn decode_nacks_from_compound(input: &[u8]) -> Result<Vec<u32>> {
    let mut offset = 0;
    let mut out = Vec::new();

    while offset < input.len() {
        if input.len() - offset < 4 {
            return Err(Error::PacketTooShort {
                needed: offset + 4,
                actual: input.len(),
            });
        }
        let header = RtcpHeader::decode(&input[offset..])?;
        let packet_len = header.packet_len();
        let packet_end = offset + packet_len;
        if input.len() < packet_end {
            return Err(Error::InvalidRtcpLength {
                advertised: packet_end,
                actual: input.len(),
            });
        }
        let packet = &input[offset..packet_end];
        let subtype = header.flags & 0x1f;
        if header.packet_type == PTYPE_NACK_CUSTOM
            && (subtype == ECHO_REQUEST || subtype == ECHO_RESPONSE)
        {
            // Echo packets share the custom RTCP packet type but are not NACKs.
        } else {
            let decoded = decode_nack(packet, 0)?;
            if out.len().saturating_add(decoded.len()) > MAX_NACK_PACKET_REQUESTS {
                return Err(Error::NackPacketTooLarge {
                    maximum: MAX_NACK_PACKET_REQUESTS,
                });
            }
            out.extend(decoded);
        }
        offset = packet_end;
    }

    Ok(out)
}

pub fn decode_compound(input: &[u8]) -> Result<Vec<RtcpPacket>> {
    let mut offset = 0;
    let mut out = Vec::new();

    while offset < input.len() {
        if input.len() - offset < 4 {
            return Err(Error::PacketTooShort {
                needed: offset + 4,
                actual: input.len(),
            });
        }
        let header = RtcpHeader::decode(&input[offset..])?;
        let packet_len = header.packet_len();
        let packet_end = offset + packet_len;
        if input.len() < packet_end {
            return Err(Error::InvalidRtcpLength {
                advertised: packet_end,
                actual: input.len(),
            });
        }
        let packet = &input[offset..packet_end];
        let subtype = header.flags & 0x1f;
        let decoded = match header.packet_type {
            PTYPE_SR => decode_sender_report(packet)?.map(RtcpPacket::SenderReport),
            PTYPE_RR if (header.flags & 0x1f) == 0 || header.length_words_minus_one == 1 => {
                Some(RtcpPacket::EmptyReceiverReport { ssrc: header.ssrc })
            }
            PTYPE_RR => decode_receiver_report(packet)?.map(RtcpPacket::ReceiverReport),
            PTYPE_SDES => decode_sdes(packet)?.map(|cname| RtcpPacket::SourceDescription {
                ssrc: header.ssrc,
                cname,
            }),
            PTYPE_NACK_CUSTOM if subtype == ECHO_REQUEST || subtype == ECHO_RESPONSE => {
                decode_echo(packet)?.map(RtcpPacket::Echo)
            }
            PTYPE_NACK_CUSTOM if subtype == NACK_FMT_RANGE => {
                Some(RtcpPacket::Nack(decode_nack(packet, 0)?))
            }
            PTYPE_NACK_BITMASK if subtype == NACK_FMT_BITMASK => {
                Some(RtcpPacket::Nack(decode_nack(packet, 0)?))
            }
            _ => Some(RtcpPacket::Unknown {
                packet_type: header.packet_type,
                flags: header.flags,
            }),
        };
        if let Some(decoded) = decoded {
            out.push(decoded);
        }
        offset = packet_end;
    }

    Ok(out)
}

fn decode_sender_report(input: &[u8]) -> Result<Option<SenderReport>> {
    let header = RtcpHeader::decode(input)?;
    if header.packet_len() < 28 {
        return Ok(None);
    }
    Ok(Some(SenderReport {
        ssrc: header.ssrc,
        ntp_timestamp: (u64::from(read_u32(input, 8)) << 32) | u64::from(read_u32(input, 12)),
        rtp_timestamp: read_u32(input, 16),
        sender_packets: read_u32(input, 20),
        sender_bytes: read_u32(input, 24),
    }))
}

fn decode_receiver_report(input: &[u8]) -> Result<Option<ReceiverReport>> {
    let header = RtcpHeader::decode(input)?;
    if header.packet_len() < 32 {
        return Ok(None);
    }
    let cumulative_packet_loss =
        (u32::from(input[13]) << 16) | u32::from(u16::from_be_bytes([input[14], input[15]]));
    Ok(Some(ReceiverReport {
        ssrc: header.ssrc,
        recv_ssrc: read_u32(input, 8),
        fraction_lost: input[12],
        cumulative_packet_loss,
        highest_sequence: read_u32(input, 16),
        jitter: read_u32(input, 20),
        last_sender_report: read_u32(input, 24),
        delay_since_last_sender_report: read_u32(input, 28),
    }))
}

fn decode_sdes(input: &[u8]) -> Result<Option<String>> {
    let header = RtcpHeader::decode(input)?;
    let packet_len = header.packet_len();
    if packet_len < 10 {
        return Ok(None);
    }
    let mut offset = 8;
    while offset < packet_len {
        let item_type = input[offset];
        if item_type == 0 {
            break;
        }
        if offset + 2 > packet_len {
            return Err(Error::PacketTooShort {
                needed: offset + 2,
                actual: packet_len,
            });
        }
        let item_len = usize::from(input[offset + 1]);
        let item_end = offset + 2 + item_len;
        if item_end > packet_len {
            return Err(Error::PacketTooShort {
                needed: item_end,
                actual: packet_len,
            });
        }
        if item_type == 1 {
            return Ok(Some(
                String::from_utf8_lossy(&input[offset + 2..item_end]).to_string(),
            ));
        }
        offset = item_end;
    }
    Ok(None)
}

fn decode_echo(input: &[u8]) -> Result<Option<Echo>> {
    let header = RtcpHeader::decode(input)?;
    if header.packet_len() < 24 || &input[8..12] != b"RIST" {
        return Ok(None);
    }
    let ntp_timestamp = (u64::from(read_u32(input, 12)) << 32) | u64::from(read_u32(input, 16));
    let kind = match header.flags & 0x1f {
        ECHO_REQUEST => EchoKind::Request,
        ECHO_RESPONSE => EchoKind::Response {
            delay: read_u32(input, 20),
        },
        _ => return Ok(None),
    };
    Ok(Some(Echo {
        ssrc: header.ssrc,
        ntp_timestamp,
        kind,
    }))
}

fn read_u32(input: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        input[offset],
        input[offset + 1],
        input[offset + 2],
        input[offset + 3],
    ])
}

fn rtcp_unpadded_end(header: RtcpHeader, input: &[u8]) -> Result<usize> {
    let packet_len = header.packet_len();
    if header.flags & 0x20 == 0 {
        return Ok(packet_len);
    }
    if packet_len <= RtcpHeader::LEN {
        return Err(Error::InvalidRtcpLength {
            advertised: packet_len,
            actual: input.len(),
        });
    }
    let padding = usize::from(input[packet_len - 1]);
    if padding == 0 || padding > packet_len - RtcpHeader::LEN {
        return Err(Error::InvalidRtcpLength {
            advertised: packet_len,
            actual: input.len(),
        });
    }
    Ok(packet_len - padding)
}

fn decode_range_nack(input: &[u8], seq_msb: u32) -> Result<Vec<u32>> {
    if input.len() < 12 || &input[8..12] != b"RIST" {
        return Ok(Vec::new());
    }
    let header = RtcpHeader::decode(input)?;
    if header.flags & 0x1f != NACK_FMT_RANGE {
        return Ok(Vec::new());
    }
    let end = rtcp_unpadded_end(header, input)?;
    if end < 12 {
        return Ok(Vec::new());
    }
    let record_count = (end - 12) / 4;
    decode_records(&input[12..end], record_count, seq_msb, NackMode::Range)
}

fn decode_bitmask_nack(input: &[u8], seq_msb: u32) -> Result<Vec<u32>> {
    if input.len() < 12 {
        return Ok(Vec::new());
    }
    let header = RtcpHeader::decode(input)?;
    if header.flags & 0x1f != NACK_FMT_BITMASK {
        return Ok(Vec::new());
    }
    let end = rtcp_unpadded_end(header, input)?;
    if end < 12 {
        return Ok(Vec::new());
    }
    let record_count = (end - 12) / 4;
    decode_records(&input[12..end], record_count, seq_msb, NackMode::Bitmask)
}

fn decode_records(
    input: &[u8],
    record_count: usize,
    seq_msb: u32,
    mode: NackMode,
) -> Result<Vec<u32>> {
    let needed = record_count * 4;
    if input.len() < needed {
        return Err(Error::PacketTooShort {
            needed,
            actual: input.len(),
        });
    }

    let mut out = Vec::new();
    for record in input[..needed].chunks_exact(4) {
        let start = u16::from_be_bytes([record[0], record[1]]);
        let extra = u16::from_be_bytes([record[2], record[3]]);
        let base = seq_msb | u32::from(start);
        let represented = match mode {
            NackMode::Range => usize::from(extra) + 1,
            NackMode::Bitmask => extra.count_ones() as usize + 1,
        };
        if mode == NackMode::Range && represented > MAX_NACK_RANGE_PACKETS {
            return Err(Error::NackRangeTooLarge {
                maximum: MAX_NACK_RANGE_PACKETS,
            });
        }
        if out.len().saturating_add(represented) > MAX_NACK_PACKET_REQUESTS {
            return Err(Error::NackPacketTooLarge {
                maximum: MAX_NACK_PACKET_REQUESTS,
            });
        }
        out.push(base);
        let offset_seq = |offset: u16| {
            if seq_msb == 0 {
                u32::from(start.wrapping_add(offset))
            } else {
                base.wrapping_add(u32::from(offset))
            }
        };
        match mode {
            NackMode::Range => {
                for offset in 1..=extra {
                    out.push(offset_seq(offset));
                }
            }
            NackMode::Bitmask => {
                for bit in 0..16 {
                    if extra & (1 << bit) != 0 {
                        out.push(offset_seq(bit + 1));
                    }
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_range_nack_like_librist() {
        let mut out = Vec::new();
        encode_nack(NackMode::Range, 0x1122_3344, &[10, 11, 12, 20], &mut out);
        assert_eq!(
            &out[..12],
            &[0x80, 204, 0, 4, 0x11, 0x22, 0x33, 0x44, b'R', b'I', b'S', b'T']
        );
        assert_eq!(decode_nack(&out, 0).unwrap(), vec![10, 11, 12, 20]);
    }

    #[test]
    fn encodes_bitmask_nack_like_librist() {
        let mut out = Vec::new();
        encode_nack(NackMode::Bitmask, 7, &[10, 12, 26, 40], &mut out);
        assert_eq!(&out[..12], &[0x81, 205, 0, 4, 0, 0, 0, 0, 0, 0, 0, 7]);
        assert_eq!(decode_nack(&out, 0).unwrap(), vec![10, 12, 26, 40]);
    }

    #[test]
    fn builds_compound_receiver_feedback_prefix() {
        let out = encode_nack_compound(NackMode::Range, 1, "rust", &[4]);
        assert_eq!(&out[..8], &[0x80, 201, 0, 1, 0, 0, 0, 1]);
        assert_eq!(out[8], 0x81);
        assert_eq!(out[9], 202);
        assert_eq!(decode_nacks_from_compound(&out).unwrap(), vec![4]);
        assert_eq!(
            decode_compound(&out).unwrap(),
            vec![
                RtcpPacket::EmptyReceiverReport { ssrc: 1 },
                RtcpPacket::SourceDescription {
                    ssrc: 1,
                    cname: "rust".to_string()
                },
                RtcpPacket::Nack(vec![4])
            ]
        );
    }

    #[test]
    fn extended_sequences_use_standard_low_16_bit_nacks() {
        let mut out = Vec::new();
        encode_nack(NackMode::Range, 0x1122_3344, &[0x1_0000], &mut out);
        assert_eq!(
            &out,
            &[0x80, 204, 0, 3, 0x11, 0x22, 0x33, 0x44, b'R', b'I', b'S', b'T', 0, 0, 0, 0]
        );
        assert_eq!(decode_nacks_from_compound(&out).unwrap(), vec![0]);
    }

    #[test]
    fn compound_nacks_encode_each_extended_sequence_as_low_16_bits() {
        let missing = [0xffff, 0x1_0000, 0x1_0001, 0x3_c06c];

        for mode in [NackMode::Range, NackMode::Bitmask] {
            let out = encode_nack_compound(mode, 1, "rust", &missing);
            assert_eq!(
                decode_nacks_from_compound(&out).unwrap(),
                vec![0xffff, 0, 1, 0xc06c]
            );
        }
    }

    #[test]
    fn sender_report_round_trips() {
        let report = SenderReport {
            ssrc: 7,
            ntp_timestamp: 0x0102_0304_0506_0708,
            rtp_timestamp: 90_000,
            sender_packets: 12,
            sender_bytes: 1316,
        };
        let mut out = Vec::new();
        encode_sender_report(report, &mut out);
        assert_eq!(&out[..8], &[0x80, 200, 0, 6, 0, 0, 0, 7]);
        assert_eq!(
            decode_compound(&out).unwrap(),
            vec![RtcpPacket::SenderReport(report)]
        );
    }

    #[test]
    fn receiver_report_round_trips() {
        let report = ReceiverReport {
            ssrc: 1,
            recv_ssrc: 2,
            fraction_lost: 3,
            cumulative_packet_loss: 4,
            highest_sequence: 5,
            jitter: 6,
            last_sender_report: 7,
            delay_since_last_sender_report: 8,
        };
        let mut out = Vec::new();
        encode_receiver_report(report, &mut out);
        assert_eq!(&out[..8], &[0x81, 201, 0, 7, 0, 0, 0, 1]);
        assert_eq!(
            decode_compound(&out).unwrap(),
            vec![RtcpPacket::ReceiverReport(report)]
        );
    }

    #[test]
    fn echo_request_and_response_round_trip() {
        let request = Echo {
            ssrc: 9,
            ntp_timestamp: 0x0102_0304_0506_0708,
            kind: EchoKind::Request,
        };
        let response = Echo {
            ssrc: 9,
            ntp_timestamp: request.ntp_timestamp,
            kind: EchoKind::Response { delay: 123 },
        };
        let mut out = Vec::new();
        encode_echo(request, &mut out);
        encode_echo(response, &mut out);
        assert_eq!(&out[..8], &[0x82, 204, 0, 5, 0, 0, 0, 9]);
        assert_eq!(
            decode_compound(&out).unwrap(),
            vec![RtcpPacket::Echo(request), RtcpPacket::Echo(response)]
        );
    }

    #[test]
    fn nack_decoding_has_fixed_range_and_packet_bounds() {
        let mut oversized_range = Vec::new();
        RtcpHeader {
            flags: RTCP_NACK_RANGE_FLAGS,
            packet_type: PTYPE_NACK_CUSTOM,
            length_words_minus_one: 3,
            ssrc: 1,
        }
        .encode(&mut oversized_range);
        oversized_range.extend_from_slice(b"RIST");
        oversized_range.extend_from_slice(&1u16.to_be_bytes());
        oversized_range.extend_from_slice(&256u16.to_be_bytes());
        assert_eq!(
            decode_nack(&oversized_range, 0).unwrap_err(),
            Error::NackRangeTooLarge {
                maximum: MAX_NACK_RANGE_PACKETS
            }
        );

        let records = MAX_NACK_PACKET_REQUESTS / 16 + 1;
        let mut oversized_packet = Vec::new();
        RtcpHeader {
            flags: RTCP_NACK_BITMASK_FLAGS,
            packet_type: PTYPE_NACK_BITMASK,
            length_words_minus_one: (records + 2) as u16,
            ssrc: 0,
        }
        .encode(&mut oversized_packet);
        oversized_packet.extend_from_slice(&[0; 8]);
        for start in 0..records {
            oversized_packet.extend_from_slice(&(start as u16 * 17).to_be_bytes());
            oversized_packet.extend_from_slice(&u16::MAX.to_be_bytes());
        }
        assert_eq!(
            decode_nack(&oversized_packet, 0).unwrap_err(),
            Error::NackPacketTooLarge {
                maximum: MAX_NACK_PACKET_REQUESTS
            }
        );
    }

    fn low16(sequences: &[u32]) -> Vec<u32> {
        sequences.iter().map(|sequence| sequence & 0xffff).collect()
    }

    #[test]
    fn nack_chunks_respect_record_and_sequence_limits_in_both_modes() {
        let isolated = (0..10_000_u32).map(|n| 100 + 2 * n).collect::<Vec<_>>();
        let contiguous = (0..10_000_u32).map(|n| 70_000 + n).collect::<Vec<_>>();
        for (mode, missing, per_packet) in [
            (NackMode::Range, &isolated, 200),
            (NackMode::Bitmask, &isolated, 200 * 9),
            (NackMode::Range, &contiguous, MAX_NACK_PACKET_REQUESTS),
            (NackMode::Bitmask, &contiguous, 200 * 17),
        ] {
            let mut offset = 0;
            while offset < missing.len() {
                let mut packet = Vec::new();
                encode_empty_receiver_report(1, &mut packet);
                encode_sdes_cname(1, "receiver", &mut packet);
                let taken = encode_nack_chunk(
                    mode,
                    1,
                    &missing[offset..],
                    MAX_NACK_RECORDS_PER_PACKET,
                    &mut packet,
                );
                assert_eq!(taken, per_packet.min(missing.len() - offset), "{mode:?}");
                assert_eq!(
                    nack_chunk_len(mode, &missing[offset..], MAX_NACK_RECORDS_PER_PACKET),
                    taken
                );
                assert!(packet.len() <= 1_200, "{mode:?}: {} bytes", packet.len());
                let decoded = decode_nacks_from_compound(&packet).unwrap();
                assert_eq!(decoded, low16(&missing[offset..offset + taken]), "{mode:?}");
                offset += taken;
            }
        }
    }

    #[test]
    fn nack_records_keep_wrapping_order_across_the_u32_rollover() {
        let ordered = [u32::MAX - 1, u32::MAX, 0, 1];
        for input in [ordered.to_vec(), vec![1, u32::MAX, 0, u32::MAX - 1, 0]] {
            let mut out = Vec::new();
            encode_nack(NackMode::Range, 9, &input, &mut out);
            // One range record: start 0xfffe plus three more.
            assert_eq!(&out[2..4], &[0, 3]);
            assert_eq!(&out[12..16], &[0xff, 0xfe, 0, 3]);
            assert_eq!(decode_nack(&out, 0).unwrap(), low16(&ordered));
        }
    }

    #[test]
    fn bitmask_records_near_u32_max_do_not_overflow() {
        let missing = [u32::MAX - 2, u32::MAX, 3, u32::MAX - 20];
        let mut out = Vec::new();
        encode_nack(NackMode::Bitmask, 9, &missing, &mut out);
        assert_eq!(
            decode_nack(&out, 0).unwrap(),
            low16(&[u32::MAX - 20, u32::MAX - 2, u32::MAX, 3])
        );
        let mut out = Vec::new();
        assert_eq!(
            encode_nack_chunk(NackMode::Bitmask, 9, &[u32::MAX, 15], 1, &mut out),
            2
        );
        assert_eq!(decode_nack(&out, 0).unwrap(), vec![0xffff, 15]);
    }

    #[test]
    fn legacy_encode_nack_keeps_the_oldest_4096_sequences() {
        let newest_first = (0..5_000_u32).rev().map(|n| 2 * n).collect::<Vec<_>>();
        let mut out = Vec::new();
        encode_nack(NackMode::Range, 1, &newest_first, &mut out);
        let decoded = decode_nack(&out, 0).unwrap();
        assert_eq!(decoded.len(), MAX_NACK_PACKET_REQUESTS);
        assert_eq!(decoded[0], 0);
        assert_eq!(*decoded.last().unwrap(), 2 * 4095);
    }

    #[test]
    fn rejects_wrong_rtcp_version_and_non_nack_subtypes_and_caps_sdes_cname() {
        // Non-v2 RTCP rejected.
        let bad_version = [0x00, PTYPE_RR, 0, 1, 0, 0, 0, 1];
        assert_eq!(
            RtcpHeader::decode(&bad_version),
            Err(Error::UnsupportedRtpVersion(0))
        );

        // Echo packet passed directly to decode_nack must NOT parse as Range NACK.
        let mut echo = Vec::new();
        encode_echo(
            Echo {
                ssrc: 7,
                ntp_timestamp: 0x0102_0304_0506_0708,
                kind: EchoKind::Request,
            },
            &mut echo,
        );
        assert!(decode_nack(&echo, 0).unwrap().is_empty());

        // Non-Generic-NACK RFC 4585 PT=205 (e.g. FMT=3 TMMBR) is ignored by decode_nack
        // and returned as Unknown by decode_compound.
        let mut tmmbr = Vec::new();
        RtcpHeader {
            flags: 0x83,
            packet_type: PTYPE_NACK_BITMASK,
            length_words_minus_one: 3,
            ssrc: 1,
        }
        .encode(&mut tmmbr);
        tmmbr.extend_from_slice(&[0, 0, 0, 2, 0, 10, 0, 5]);
        assert!(decode_nack(&tmmbr, 0).unwrap().is_empty());
        assert_eq!(
            decode_compound(&tmmbr).unwrap(),
            vec![RtcpPacket::Unknown {
                packet_type: PTYPE_NACK_BITMASK,
                flags: 0x83,
            }]
        );

        // Padded Range NACK strips trailing padding word instead of treating it as a record.
        let mut padded_nack = Vec::new();
        encode_nack(NackMode::Range, 5, &[42], &mut padded_nack);
        padded_nack[0] |= 0x20; // P bit
        let words = u16::from_be_bytes([padded_nack[2], padded_nack[3]]) + 1;
        padded_nack[2..4].copy_from_slice(&words.to_be_bytes());
        padded_nack.extend_from_slice(&[0, 0, 0, 4]); // 4 bytes padding
        assert_eq!(decode_nack(&padded_nack, 0).unwrap(), vec![42]);

        // seq_msb != 0 rolls over cleanly into the next upper 16-bit epoch.
        let mut wrap_nack = Vec::new();
        encode_nack(
            NackMode::Range,
            5,
            &[0xffff, 0x1_0000, 0x1_0001],
            &mut wrap_nack,
        );
        assert_eq!(
            decode_nack(&wrap_nack, 0x0001_0000).unwrap(),
            vec![0x0001_ffff, 0x0002_0000, 0x0002_0001]
        );

        // CNAME > 255 bytes is capped at 255 bytes instead of overflowing u8 length.
        let long_cname = "a".repeat(300);
        let mut sdes = Vec::new();
        encode_sdes_cname(9, &long_cname, &mut sdes);
        assert_eq!(
            decode_compound(&sdes).unwrap(),
            vec![RtcpPacket::SourceDescription {
                ssrc: 9,
                cname: "a".repeat(255),
            }]
        );
    }
}
