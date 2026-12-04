//! UDP and TCP listeners. One limit of 32 requests in flight covers all
//! listeners together; requests beyond it are dropped.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::resolver::{Resolver, Transport};

const IN_FLIGHT: usize = 32;
const MAX_DATAGRAM: usize = 8192;
const TCP_READ_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Server {
    resolver: Arc<Resolver>,
    in_flight: Arc<Semaphore>,
}

impl Server {
    pub fn new(resolver: Resolver) -> Self {
        Self {
            resolver: Arc::new(resolver),
            in_flight: Arc::new(Semaphore::new(IN_FLIGHT)),
        }
    }

    /// Binds every address, then serves until a listener fails.
    pub async fn run(self, addresses: &[IpAddr], port: u16) -> std::io::Result<()> {
        let mut listeners = JoinSet::new();
        for address in addresses {
            let address = SocketAddr::new(*address, port);
            let udp = Arc::new(UdpSocket::bind(address).await?);
            let tcp = TcpListener::bind(address).await?;
            listeners.spawn(serve_udp(
                udp,
                Arc::clone(&self.resolver),
                Arc::clone(&self.in_flight),
            ));
            listeners.spawn(serve_tcp(
                tcp,
                Arc::clone(&self.resolver),
                Arc::clone(&self.in_flight),
            ));
        }
        match listeners.join_next().await {
            Some(Ok(result)) => result,
            Some(Err(error)) => Err(std::io::Error::other(error)),
            None => Ok(()),
        }
    }
}

async fn serve_udp(
    socket: Arc<UdpSocket>,
    resolver: Arc<Resolver>,
    in_flight: Arc<Semaphore>,
) -> std::io::Result<()> {
    let mut buffer = vec![0; MAX_DATAGRAM];
    loop {
        let (received, client) = socket.recv_from(&mut buffer).await?;
        let Ok(permit) = Arc::clone(&in_flight).try_acquire_owned() else {
            continue;
        };
        let packet = buffer[..received].to_vec();
        let socket = Arc::clone(&socket);
        let resolver = Arc::clone(&resolver);
        tokio::spawn(async move {
            let _permit = permit;
            let result = match resolver.answer(&packet, Transport::Udp).await {
                Ok(response) => socket
                    .send_to(&response, client)
                    .await
                    .map(drop)
                    .map_err(Into::into),
                Err(error) => Err(Box::new(error) as Box<dyn std::error::Error + Send + Sync>),
            };
            if let Err(error) = result {
                eprintln!("ERROR:root:Invalid UDP DNS request: {error}");
            }
        });
    }
}

async fn serve_tcp(
    listener: TcpListener,
    resolver: Arc<Resolver>,
    in_flight: Arc<Semaphore>,
) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&in_flight).try_acquire_owned() else {
            continue;
        };
        let resolver = Arc::clone(&resolver);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = handle_tcp(stream, &resolver).await {
                eprintln!("ERROR:root:Invalid TCP DNS request: {error}");
            }
        });
    }
}

/// One length-prefixed request per connection, then the connection closes.
async fn handle_tcp(
    mut stream: TcpStream,
    resolver: &Resolver,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut header = [0; 2];
    if read_exact(&mut stream, &mut header).await? < header.len() {
        return Ok(());
    }
    let mut packet = vec![0; usize::from(u16::from_be_bytes(header))];
    if read_exact(&mut stream, &mut packet).await? < packet.len() {
        return Ok(());
    }
    let response = resolver.answer(&packet, Transport::Tcp).await?;
    let length = u16::try_from(response.len())?;
    let mut framed = Vec::with_capacity(response.len() + 2);
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(&response);
    stream.write_all(&framed).await?;
    Ok(())
}

/// Reads until `buffer` is full or the peer closes, like `recv` with
/// `MSG_WAITALL`; each read must arrive within five seconds.
async fn read_exact(stream: &mut TcpStream, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        let read = tokio::time::timeout(TCP_READ_TIMEOUT, stream.read(&mut buffer[filled..]))
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        if read == 0 {
            break;
        }
        filled += read;
    }
    Ok(filled)
}

/// The source addresses of the default routes: the IPv4 one, which must
/// exist, and the IPv6 one when the host has IPv6 connectivity. Cloud public
/// IPv4 addresses can be NATed and are then not assigned to the instance
/// itself. A wildcard would collide with other resolvers on the same port.
pub fn default_addresses() -> std::io::Result<Vec<IpAddr>> {
    let mut addresses = vec![route_source(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))?];
    let ipv6_probe = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
    match route_source(ipv6_probe) {
        Ok(address) => addresses.push(address),
        Err(error) => eprintln!("WARNING:root:No IPv6 default route, IPv4 only: {error}"),
    }
    Ok(addresses)
}

/// The local address the kernel picks to reach `destination`. Connecting a
/// UDP socket sends nothing.
fn route_source(destination: IpAddr) -> std::io::Result<IpAddr> {
    let unspecified = match destination {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let probe = std::net::UdpSocket::bind((unspecified, 0))?;
    probe.connect((destination, 53))?;
    Ok(probe.local_addr()?.ip())
}
