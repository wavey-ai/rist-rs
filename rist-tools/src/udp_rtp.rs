//! Packet conversion for the UDP and RTP sides of the native RIST tools.

use std::io;

use rist_core::packet::rtp::{encode_packet_into, RtpHeader, RtpPacket};
use rist_core::VirtualPorts;

use crate::udp_endpoint::{UdpEndpoint, UdpMultiplexMode};

const MPEG_TS_CLOCK_HZ: u64 = 90_000;
const IPV4_MUX_PREFIX_LEN: usize = 20 + 8;
const IPV4_MUX_SOURCE_PORT: u16 = u16::MAX;

/// Payload and optional source metadata to submit to a RIST sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpIngress<'a> {
    pub payload: &'a [u8],
    pub timestamp_ntp: Option<u64>,
    pub sequence: Option<u16>,
}

/// Decode a UDP or RTP datagram. The input remains borrowed unless IPv4
/// multiplexing requires prefixing it in `scratch`.
pub fn decode_ingress<'a>(
    endpoint: &UdpEndpoint,
    datagram: &'a [u8],
    scratch: &'a mut Vec<u8>,
) -> io::Result<UdpIngress<'a>> {
    let ipv4_mux = endpoint.multiplex_mode == UdpMultiplexMode::Ipv4;
    let strip_rtp = endpoint.rtp && !ipv4_mux;
    let mut packet = UdpIngress {
        payload: datagram,
        timestamp_ntp: None,
        sequence: None,
    };
    if strip_rtp || endpoint.rtp_timestamp || endpoint.rtp_sequence {
        let rtp = RtpPacket::decode(datagram).map_err(invalid_packet)?;
        // librist's sender interprets an NTP timestamp of zero as a request
        // to take the current time. Sequence zero is an explicit sequence.
        if endpoint.rtp_timestamp && rtp.header.timestamp != 0 {
            packet.timestamp_ntp = Some(rtp_to_ntp(rtp.header.timestamp));
        }
        if endpoint.rtp_sequence {
            packet.sequence = Some(rtp.header.sequence_number);
        }
        if strip_rtp {
            packet.payload = strip_padding(rtp)?;
        }
    }
    if ipv4_mux {
        // Pinned ristsender reserves a zeroed IPv4/UDP prefix and leaves
        // populate_ipv4_rist_header unimplemented. RTP remains inside it.
        scratch.clear();
        scratch.resize(IPV4_MUX_PREFIX_LEN, 0);
        scratch.extend_from_slice(datagram);
        packet.payload = scratch;
    }
    Ok(packet)
}

/// The UDP input's configured source-port override, when present.
pub fn ingress_source_port(endpoint: &UdpEndpoint) -> Option<u16> {
    match endpoint.multiplex_mode {
        UdpMultiplexMode::Ipv4 => Some(IPV4_MUX_SOURCE_PORT),
        UdpMultiplexMode::VirtualSourcePort => {
            (endpoint.stream_id != 0).then_some(endpoint.stream_id)
        }
        _ => None,
    }
}

fn strip_padding(packet: RtpPacket<'_>) -> io::Result<&[u8]> {
    if !packet.header.padding {
        return Ok(packet.payload);
    }
    let padding = packet.payload.last().copied().map_or(0, usize::from);
    if padding == 0 || padding > packet.payload.len() {
        return Err(invalid_packet("invalid RTP padding length"));
    }
    Ok(&packet.payload[..packet.payload.len() - padding])
}

/// RIST block metadata used by one UDP output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpBlockMetadata {
    pub simple: bool,
    pub ports: Option<VirtualPorts>,
    pub flow_id: u32,
    pub sequence: u64,
    pub timestamp_ntp: u64,
}

/// Packet encoder and RTP sequence state for one configured UDP output.
#[derive(Debug, Default)]
pub struct UdpEgress {
    next_sequence: u16,
}

impl UdpEgress {
    /// Encode a matching block. A filtered block leaves the output sequence
    /// alone. UDP payloads are borrowed and RTP packets use `scratch`.
    pub fn encode<'a>(
        &mut self,
        endpoint: &UdpEndpoint,
        payload: &'a [u8],
        metadata: UdpBlockMetadata,
        scratch: &'a mut Vec<u8>,
    ) -> io::Result<Option<&'a [u8]>> {
        let ports = metadata.ports.unwrap_or(VirtualPorts { src: 0, dst: 0 });
        let Some(mode) = output_mode(endpoint, metadata.simple, ports) else {
            return Ok(None);
        };
        if endpoint.rtp {
            let sequence = if endpoint.rtp_sequence {
                metadata.sequence as u16
            } else {
                let sequence = self.next_sequence;
                self.next_sequence = self.next_sequence.wrapping_add(1);
                sequence
            };
            let mut header = RtpHeader::new_mpegts(
                sequence,
                ntp_to_rtp(metadata.timestamp_ntp),
                metadata.flow_id,
            );
            if let Some(payload_type) = endpoint.rtp_ptype.filter(|&value| value != 0) {
                header.payload_type = payload_type;
            }
            scratch.clear();
            encode_packet_into(header, payload, scratch);
            return Ok(Some(scratch));
        }
        if mode == UdpMultiplexMode::Ipv4 {
            return payload
                .get(IPV4_MUX_PREFIX_LEN..)
                .map(Some)
                .ok_or_else(|| invalid_packet("short IPv4-multiplexed payload"));
        }
        Ok(Some(payload))
    }
}

fn output_mode(
    endpoint: &UdpEndpoint,
    simple: bool,
    ports: VirtualPorts,
) -> Option<UdpMultiplexMode> {
    use UdpMultiplexMode::{Auto, Ipv4, VirtualDestinationPort, VirtualSourcePort};

    let mode = endpoint.multiplex_mode;
    let id = endpoint.stream_id;
    if simple || id == 0 || mode == Ipv4 {
        return Some(mode);
    }
    match mode {
        VirtualDestinationPort if id == ports.dst => Some(mode),
        VirtualSourcePort if id == ports.src => Some(mode),
        Auto if ports.src < 32_768 && id == ports.src => Some(VirtualSourcePort),
        Auto if ports.src >= 32_768 && id == ports.dst => Some(VirtualDestinationPort),
        Auto if ports.src == IPV4_MUX_SOURCE_PORT => Some(Ipv4),
        _ => None,
    }
}

/// Convert a 90 kHz timestamp to the pinned sender tool's NTP phase.
pub fn rtp_to_ntp(timestamp: u32) -> u64 {
    (u64::from(timestamp) << 32) / MPEG_TS_CLOCK_HZ
}

/// Convert NTP to the pinned receiver tool's truncated, wrapping RTP phase.
pub fn ntp_to_rtp(timestamp_ntp: u64) -> u32 {
    (timestamp_ntp.wrapping_mul(MPEG_TS_CLOCK_HZ) >> 32) as u32
}

fn invalid_packet(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rist_core::packet::rtp::{encode_packet, RTP_PAYLOAD_TYPE_MPEGTS};

    fn endpoint() -> UdpEndpoint {
        UdpEndpoint::parse("udp://127.0.0.1:7000").unwrap()
    }

    fn metadata() -> UdpBlockMetadata {
        UdpBlockMetadata {
            simple: false,
            ports: Some(VirtualPorts {
                src: 1234,
                dst: 2345,
            }),
            flow_id: 0x1234_5678,
            sequence: 0x1_2345,
            timestamp_ntp: 1 << 32,
        }
    }

    #[test]
    fn raw_udp_is_borrowed_and_rtp_metadata_can_be_copied_without_stripping() {
        let mut endpoint = endpoint();
        let mut scratch = Vec::new();
        let media = b"media";
        let packet = decode_ingress(&endpoint, media, &mut scratch).unwrap();
        assert_eq!(packet.payload, media);
        assert_eq!(packet.payload.as_ptr(), media.as_ptr());
        assert_eq!(packet.timestamp_ntp, None);
        assert_eq!(packet.sequence, None);

        endpoint.rtp_timestamp = true;
        endpoint.rtp_sequence = true;
        let wire = encode_packet(RtpHeader::new_mpegts(0, 90_000, 42), media);
        let packet = decode_ingress(&endpoint, &wire, &mut scratch).unwrap();
        assert_eq!(packet.payload, wire);
        assert_eq!(packet.timestamp_ntp, Some(1 << 32));
        assert_eq!(packet.sequence, Some(0));
    }

    #[test]
    fn rtp_input_strips_csrc_extension_and_padding_with_zero_timestamp_sentinel() {
        let mut endpoint = endpoint();
        endpoint.rtp = true;
        endpoint.rtp_timestamp = true;
        endpoint.rtp_sequence = true;
        let mut header = RtpHeader::new_mpegts(0, 0, 42);
        header.padding = true;
        header.extension = true;
        header.csrc_count = 1;
        let mut wire = Vec::new();
        header.encode(&mut wire);
        wire.extend_from_slice(&[0, 0, 0, 126]);
        wire.extend_from_slice(&[0xbe, 0xde, 0, 1, 0, 0, 0, 0]);
        wire.extend_from_slice(b"media\0\0\x03");
        let mut scratch = Vec::new();
        let packet = decode_ingress(&endpoint, &wire, &mut scratch).unwrap();
        assert_eq!(packet.payload, b"media");
        assert_eq!(packet.timestamp_ntp, None);
        assert_eq!(packet.sequence, Some(0));

        for padding in [0, 20] {
            *wire.last_mut().unwrap() = padding;
            assert_eq!(
                decode_ingress(&endpoint, &wire, &mut scratch)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert!(decode_ingress(&endpoint, &wire[..15], &mut scratch).is_err());
    }

    #[test]
    fn clock_conversion_truncates_fractional_bits_and_wraps_at_32_bits() {
        assert_eq!(rtp_to_ntp(90_000), 1 << 32);
        assert_eq!(rtp_to_ntp(1), 47_721);
        assert_eq!(ntp_to_rtp(rtp_to_ntp(1)), 0);
        assert_eq!(ntp_to_rtp(rtp_to_ntp(u32::MAX)), u32::MAX - 1);
        assert_eq!(ntp_to_rtp(u64::MAX), u32::MAX);
    }

    #[test]
    fn output_filters_by_virtual_ports_and_retains_the_loop_sequence_per_output() {
        let mut endpoint = endpoint();
        endpoint.rtp = true;
        endpoint.stream_id = 1234;
        let mut output = UdpEgress::default();
        let mut scratch = Vec::new();
        assert!(output
            .encode(&endpoint, b"media", metadata(), &mut scratch)
            .unwrap()
            .is_none());
        endpoint.multiplex_mode = UdpMultiplexMode::VirtualSourcePort;
        let bytes = output
            .encode(&endpoint, b"media", metadata(), &mut scratch)
            .unwrap()
            .unwrap();
        let packet = RtpPacket::decode(bytes).unwrap();
        assert_eq!(packet.header.sequence_number, 0);
        assert_eq!(packet.header.timestamp, 90_000);
        assert_eq!(packet.header.ssrc, metadata().flow_id);
        assert_eq!(packet.header.payload_type, RTP_PAYLOAD_TYPE_MPEGTS);
        assert_eq!(packet.payload, b"media");

        endpoint.stream_id = 7;
        endpoint.rtp_sequence = true;
        endpoint.rtp_ptype = Some(96);
        let simple = UdpBlockMetadata {
            simple: true,
            ..metadata()
        };
        let bytes = output
            .encode(&endpoint, b"media", simple, &mut scratch)
            .unwrap()
            .unwrap();
        let packet = RtpPacket::decode(bytes).unwrap();
        assert_eq!(packet.header.sequence_number, 0x2345);
        assert_eq!(packet.header.payload_type, 96);

        endpoint.stream_id = 0;
        endpoint.rtp_sequence = false;
        let bytes = output
            .encode(&endpoint, b"media", metadata(), &mut scratch)
            .unwrap()
            .unwrap();
        assert_eq!(RtpPacket::decode(bytes).unwrap().header.sequence_number, 1);
    }

    #[test]
    fn auto_selects_source_or_destination_and_honors_ipv4_framing() {
        let mut endpoint = endpoint();
        endpoint.multiplex_mode = UdpMultiplexMode::Auto;
        endpoint.stream_id = 1234;
        assert_eq!(
            output_mode(&endpoint, false, VirtualPorts { src: 1234, dst: 99 }),
            Some(UdpMultiplexMode::VirtualSourcePort)
        );
        assert_eq!(
            output_mode(
                &endpoint,
                false,
                VirtualPorts {
                    src: 32_768,
                    dst: 1234
                }
            ),
            Some(UdpMultiplexMode::VirtualDestinationPort)
        );
        assert_eq!(
            output_mode(&endpoint, false, VirtualPorts { src: 42, dst: 1234 }),
            None
        );

        endpoint.multiplex_mode = UdpMultiplexMode::Ipv4;
        endpoint.rtp = true;
        let rtp = encode_packet(RtpHeader::new_mpegts(7, 90_000, 42), b"media");
        let mut input_scratch = Vec::new();
        let packet = decode_ingress(&endpoint, &rtp, &mut input_scratch).unwrap();
        assert_eq!(
            &packet.payload[..IPV4_MUX_PREFIX_LEN],
            &[0; IPV4_MUX_PREFIX_LEN]
        );
        assert_eq!(&packet.payload[IPV4_MUX_PREFIX_LEN..], rtp);
        assert_eq!(ingress_source_port(&endpoint), Some(u16::MAX));

        let mut output = UdpEgress::default();
        let mut output_scratch = Vec::new();
        let wrapped = UdpBlockMetadata {
            ports: Some(VirtualPorts {
                src: u16::MAX,
                dst: 2345,
            }),
            ..metadata()
        };
        let bytes = output
            .encode(&endpoint, packet.payload, wrapped, &mut output_scratch)
            .unwrap()
            .unwrap();
        assert_eq!(RtpPacket::decode(bytes).unwrap().payload, packet.payload);
        endpoint.rtp = false;
        endpoint.multiplex_mode = UdpMultiplexMode::Auto;
        let bytes = output
            .encode(&endpoint, packet.payload, wrapped, &mut output_scratch)
            .unwrap()
            .unwrap();
        assert_eq!(bytes, rtp);
        assert!(output
            .encode(&endpoint, b"short", wrapped, &mut output_scratch)
            .is_err());
    }
}
