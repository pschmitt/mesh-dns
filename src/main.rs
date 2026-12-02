//! Authoritative DNS for mesh peer aliases, backed by each host's local
//! Tailscale and NetBird resolvers.

mod config;
mod mesh;
mod names;
mod peers;
mod resolver;
mod server;
mod wire;

use std::net::{IpAddr, Ipv4Addr};
use std::process::ExitCode;

use config::Config;
use resolver::Resolver;
use server::Server;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("mesh-dns: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::from_env()?;
    let addresses = match &config.listen {
        Some(addresses) => addresses
            .iter()
            .map(|address| listen_address(address))
            .collect::<Result<Vec<_>, _>>()?,
        None => vec![server::default_address()?],
    };
    let port = config.port;
    Server::new(Resolver::new(config))
        .run(&addresses, port)
        .await?;
    Ok(())
}

/// An empty entry listens on every IPv4 address, as an empty host did for
/// Python's socketserver.
fn listen_address(address: &str) -> Result<IpAddr, std::net::AddrParseError> {
    let address = address.trim();
    if address.is_empty() {
        return Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
    address.parse()
}
