use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

/// How the UDP/RTP tool maps a stream ID to a RIST block.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UdpMultiplexMode {
    Auto,
    #[default]
    VirtualDestinationPort,
    VirtualSourcePort,
    Ipv4,
}

/// The external media socket and options used by a UDP/RTP adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpEndpoint {
    pub host: String,
    pub port: u16,
    pub listen: bool,
    pub rtp: bool,
    pub interface: Option<String>,
    pub source: Option<IpAddr>,
    pub ttl: Option<u8>,
    pub stream_id: u16,
    pub rtp_timestamp: bool,
    pub rtp_sequence: bool,
    /// RTP output payload type. An absent override uses MPEG-TS type 33.
    pub rtp_ptype: Option<u8>,
    pub multiplex_mode: UdpMultiplexMode,
    /// Explicit context-wide receiver pacing request.
    pub cbr_output: Option<bool>,
}

impl UdpEndpoint {
    /// Parse an adapter URL. An address without a scheme uses UDP, and `@`
    /// marks a local address. Zero-valued stream IDs and TTL leave defaults
    /// in place, as in librist 0.2.20.
    ///
    /// The pinned C parser ignores the documented `multiplex-mode=-1`.
    /// It leaves the previous setting in place or defaults to destination
    /// port routing. The spelling `auto` explicitly requests auto routing.
    pub fn parse(url: &str) -> io::Result<Self> {
        let (rtp, rest) = match url.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("rtp") => (true, rest),
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("udp") => (false, rest),
            Some((scheme, _)) => {
                return Err(invalid_input(format!(
                    "unsupported adapter scheme {scheme:?}"
                )))
            }
            None => (false, url),
        };
        let (authority, query) = rest.split_once('?').unwrap_or((rest, ""));
        let listen = authority.starts_with('@');
        let authority = authority.strip_prefix('@').unwrap_or(authority);
        let (host, port) = parse_address(authority)?;
        let mut endpoint = Self {
            host,
            port,
            listen,
            rtp,
            interface: None,
            source: None,
            ttl: None,
            stream_id: 0,
            rtp_timestamp: false,
            rtp_sequence: false,
            rtp_ptype: None,
            multiplex_mode: UdpMultiplexMode::default(),
            cbr_output: None,
        };
        for option in query.split('&').filter(|option| !option.is_empty()) {
            let (key, value) = option.split_once('=').ok_or_else(|| {
                invalid_input(format!("adapter option {option:?} requires a value"))
            })?;
            match key {
                "miface" => endpoint.interface = (!value.is_empty()).then(|| value.to_owned()),
                "source" => {
                    endpoint.source = if value.is_empty() {
                        None
                    } else {
                        Some(parse_value(key, value)?)
                    };
                }
                "ttl" => {
                    let ttl = parse_value(key, value)?;
                    if ttl != 0 {
                        endpoint.ttl = Some(ttl);
                    }
                }
                "stream-id" => {
                    let stream_id = parse_value(key, value)?;
                    if stream_id != 0 {
                        endpoint.stream_id = stream_id;
                    }
                }
                "rtp-timestamp" => endpoint.rtp_timestamp = parse_value::<u16>(key, value)? != 0,
                "rtp-sequence" => endpoint.rtp_sequence = parse_value::<u16>(key, value)? != 0,
                "rtp-ptype" => {
                    let payload_type = parse_value(key, value)?;
                    endpoint.rtp_ptype = (payload_type != 0).then_some(payload_type);
                }
                "multiplex-mode" => {
                    endpoint.multiplex_mode = match value {
                        "-1" => endpoint.multiplex_mode,
                        "0" => UdpMultiplexMode::VirtualDestinationPort,
                        "1" => UdpMultiplexMode::VirtualSourcePort,
                        "2" => UdpMultiplexMode::Ipv4,
                        "auto" => UdpMultiplexMode::Auto,
                        _ => return Err(invalid_value(key, value)),
                    };
                }
                "cbr-output" => {
                    endpoint.cbr_output = Some(match value {
                        "0" => false,
                        "1" => true,
                        _ => return Err(invalid_value(key, value)),
                    });
                }
                _ => return Err(invalid_input(format!("unknown adapter option {key:?}"))),
            }
        }
        Ok(endpoint)
    }

    pub fn resolve(&self) -> io::Result<SocketAddr> {
        (self.host.as_str(), self.port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no adapter address"))
    }
}

fn parse_address(authority: &str) -> io::Result<(String, u16)> {
    let (host, port) = if let Some(address) = authority.strip_prefix('[') {
        let (host, tail) = address
            .split_once(']')
            .ok_or_else(|| invalid_input("unterminated adapter IPv6 address"))?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| invalid_input("adapter URL requires a port"))?;
        (if host.is_empty() { "::" } else { host }, port)
    } else {
        let (host, port) = authority
            .rsplit_once(':')
            .ok_or_else(|| invalid_input("adapter URL requires a port"))?;
        if host.contains(':') {
            return Err(invalid_input("adapter IPv6 addresses require brackets"));
        }
        (if host.is_empty() { "0.0.0.0" } else { host }, port)
    };
    if host.contains(['/', '@', '[', ']']) || host.chars().any(char::is_whitespace) {
        return Err(invalid_input("invalid adapter host"));
    }
    let port = parse_value("port", port)?;
    if port == 0 {
        return Err(invalid_input("adapter port must be nonzero"));
    }
    Ok((host.to_owned(), port))
}

fn parse_value<T: std::str::FromStr>(key: &str, value: &str) -> io::Result<T> {
    value.parse().map_err(|_| invalid_value(key, value))
}

fn invalid_value(key: &str, value: &str) -> io::Error {
    invalid_input(format!("invalid adapter option {key}={value:?}"))
}

fn invalid_input(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_endpoint_defaults_to_raw_udp_and_destination_port_routing() {
        let endpoint = UdpEndpoint::parse("127.0.0.1:5000").unwrap();
        assert_eq!(
            endpoint,
            UdpEndpoint {
                host: "127.0.0.1".to_owned(),
                port: 5000,
                listen: false,
                rtp: false,
                interface: None,
                source: None,
                ttl: None,
                stream_id: 0,
                rtp_timestamp: false,
                rtp_sequence: false,
                rtp_ptype: None,
                multiplex_mode: UdpMultiplexMode::VirtualDestinationPort,
                cbr_output: None,
            }
        );
        assert_eq!(
            endpoint.resolve().unwrap(),
            "127.0.0.1:5000".parse().unwrap()
        );
    }

    #[test]
    fn udp_endpoint_parses_and_resolves_adapter_addresses() {
        let endpoint = UdpEndpoint::parse("RTP://@[::1]:5000").unwrap();
        assert!(endpoint.rtp);
        assert!(endpoint.listen);
        assert_eq!(endpoint.resolve().unwrap(), "[::1]:5000".parse().unwrap());

        let ipv4_wildcard = UdpEndpoint::parse("udp://@:5001").unwrap();
        assert_eq!(
            ipv4_wildcard.resolve().unwrap(),
            "0.0.0.0:5001".parse().unwrap()
        );
        let ipv6_wildcard = UdpEndpoint::parse("udp://@[]:5001").unwrap();
        assert_eq!(
            ipv6_wildcard.resolve().unwrap(),
            "[::]:5001".parse().unwrap()
        );
    }

    #[test]
    fn udp_endpoint_parses_adapter_options_and_preserves_explicit_cbr_off() {
        let endpoint = UdpEndpoint::parse(concat!(
            "rtp://239.40.50.60:5000?miface=eth0&source=192.0.2.1&ttl=1&stream-id=1968&",
            "rtp-timestamp=2&rtp-sequence=1&rtp-ptype=98&multiplex-mode=1&cbr-output=0"
        ))
        .unwrap();
        assert_eq!(endpoint.interface.as_deref(), Some("eth0"));
        assert_eq!(endpoint.source, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(endpoint.ttl, Some(1));
        assert_eq!(endpoint.stream_id, 1968);
        assert!(endpoint.rtp_timestamp);
        assert!(endpoint.rtp_sequence);
        assert_eq!(endpoint.rtp_ptype, Some(98));
        assert_eq!(endpoint.multiplex_mode, UdpMultiplexMode::VirtualSourcePort);
        assert_eq!(endpoint.cbr_output, Some(false));
    }

    #[test]
    fn udp_endpoint_retains_pinned_default_multiplex_and_zero_overrides() {
        let endpoint = UdpEndpoint::parse(concat!(
            "udp://example.com:5000?multiplex-mode=2&multiplex-mode=-1&",
            "ttl=7&ttl=0&stream-id=2000&stream-id=0&rtp-ptype=98&rtp-ptype=0"
        ))
        .unwrap();
        assert_eq!(endpoint.multiplex_mode, UdpMultiplexMode::Ipv4);
        assert_eq!(endpoint.ttl, Some(7));
        assert_eq!(endpoint.stream_id, 2000);
        assert_eq!(endpoint.rtp_ptype, None);
        let endpoint = UdpEndpoint::parse("udp://example.com:5000?multiplex-mode=-1").unwrap();
        assert_eq!(
            endpoint.multiplex_mode,
            UdpMultiplexMode::VirtualDestinationPort
        );
        let endpoint = UdpEndpoint::parse("udp://example.com:5000?multiplex-mode=auto").unwrap();
        assert_eq!(endpoint.multiplex_mode, UdpMultiplexMode::Auto);
    }

    #[test]
    fn udp_endpoint_rejects_invalid_options_and_authorities() {
        for url in [
            "rist://127.0.0.1:5000",
            "udp://127.0.0.1",
            "udp://127.0.0.1:0",
            "udp://::1:5000",
            "udp://[::1:5000",
            "rtp://@:5001?rtp-sequence",
            "udp://@:5001?source=localhost",
            "udp://@:5001?ttl=256",
            "udp://@:5001?multiplex-mode=3",
            "udp://@:5001?multiplex-filter=unused",
            "udp://@:5001?cbr-output=true",
        ] {
            assert_eq!(
                UdpEndpoint::parse(url).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{url}"
            );
        }
    }
}
