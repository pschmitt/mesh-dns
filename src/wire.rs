//! Outgoing queries: one UDP datagram out, the first datagram back, like
//! dnslib's `DNSRecord.send`, which the Python server used.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RecordType};

/// Marks a query one mesh DNS server forwards to another, so the receiving
/// server never forwards it again.
pub const PEER_OPTION: u16 = 65001;
pub const PEER_MARKER: &[u8] = b"mesh-dns-peer-v1";
const MAX_RESPONSE: usize = 8192;

#[derive(Debug)]
pub enum ExchangeError {
    Io(std::io::Error),
    Timeout,
    NoAddress(String),
    Malformed(hickory_proto::ProtoError),
}

impl fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Timeout => f.write_str("timed out"),
            Self::NoAddress(host) => write!(f, "no IPv4 address for {host}"),
            Self::Malformed(error) => write!(f, "malformed response: {error}"),
        }
    }
}

impl std::error::Error for ExchangeError {}

impl From<std::io::Error> for ExchangeError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// A recursive question with a random ID, as `DNSRecord.question` builds it.
pub fn question(name: Name, record_type: RecordType) -> Message {
    let mut message = Message::new();
    message
        .set_id(fastrand::u16(..))
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(name, record_type));
    message
}

/// The same question with the peer marker in an EDNS option.
pub fn peer_question(name: Name, record_type: RecordType) -> Message {
    let mut message = question(name, record_type);
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.options_mut()
        .insert(EdnsOption::Unknown(PEER_OPTION, PEER_MARKER.to_vec()));
    message.set_edns(edns);
    message
}

pub fn is_peer_query(message: &Message) -> bool {
    message.extensions().as_ref().is_some_and(|edns| {
        matches!(
            edns.option(EdnsCode::Unknown(PEER_OPTION)),
            Some(EdnsOption::Unknown(_, data)) if data == PEER_MARKER
        )
    })
}

/// The first IPv4 address of `host`, which may already be an address.
pub async fn resolve_ipv4(host: &str) -> Result<Ipv4Addr, ExchangeError> {
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        return Ok(address);
    }
    tokio::net::lookup_host((host, 0))
        .await?
        .find_map(|address| match address.ip() {
            IpAddr::V4(address) => Some(address),
            IpAddr::V6(_) => None,
        })
        .ok_or_else(|| ExchangeError::NoAddress(host.to_owned()))
}

/// Sends `query` and parses the first datagram that comes back.
pub async fn exchange(
    address: Ipv4Addr,
    port: u16,
    query: &Message,
    timeout: Duration,
) -> Result<Message, ExchangeError> {
    let packet = query.to_vec().map_err(ExchangeError::Malformed)?;
    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    let mut buffer = vec![0; MAX_RESPONSE];
    let received = tokio::time::timeout(timeout, async {
        socket
            .send_to(&packet, SocketAddr::from((address, port)))
            .await?;
        socket.recv(&mut buffer).await
    })
    .await
    .map_err(|_| ExchangeError::Timeout)??;
    Message::from_vec(&buffer[..received]).map_err(ExchangeError::Malformed)
}

/// Splits `host[:port]` at the first colon, defaulting to port 53. A port
/// that is not a number is an error, as `int()` was.
pub fn split_host_port(entry: &str) -> Result<(&str, u16), std::num::ParseIntError> {
    let (host, port) = entry.split_once(':').unwrap_or((entry, ""));
    let port = if port.is_empty() {
        53
    } else {
        port.trim().parse()?
    };
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_port() {
        assert_eq!(split_host_port("a.example").unwrap(), ("a.example", 53));
        assert_eq!(split_host_port("a.example:").unwrap(), ("a.example", 53));
        assert_eq!(
            split_host_port("127.0.0.1:15553").unwrap(),
            ("127.0.0.1", 15553)
        );
        assert!(split_host_port("a:b").is_err());
    }

    #[test]
    fn peer_marker_roundtrip() {
        let name = Name::from_ascii("x.vpn.example.").unwrap();
        let message = peer_question(name.clone(), RecordType::A);
        let parsed = Message::from_vec(&message.to_vec().unwrap()).unwrap();
        assert!(is_peer_query(&parsed));
        assert!(!is_peer_query(&question(name, RecordType::A)));
    }
}
