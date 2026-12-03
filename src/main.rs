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

const USAGE: &str = "\
Usage: mesh-dns [COMMAND]

Without a command, serves DNS with its configuration from the environment.

Commands:
  version    Print the version (also --version, -V)
  help       Print this help (also --help, -h)";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Serve,
    Version,
    Help,
}

/// The command from the arguments after the program name.
fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Command, String> {
    let mut args = args.into_iter();
    let command = match args.next().as_deref() {
        None => Command::Serve,
        Some("version" | "--version" | "-V") => Command::Version,
        Some("help" | "--help" | "-h") => Command::Help,
        Some(other) => return Err(format!("unknown argument: {other}")),
    };
    match args.next() {
        Some(extra) => Err(format!("unexpected argument: {extra}")),
        None => Ok(command),
    }
}

fn main() -> ExitCode {
    match parse_args(std::env::args().skip(1)) {
        Ok(Command::Serve) => serve(),
        Ok(Command::Version) => {
            println!("mesh-dns {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Command::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("mesh-dns: {error}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn serve() -> ExitCode {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, String> {
        parse_args(args.iter().map(|arg| (*arg).to_owned()))
    }

    #[test]
    fn commands() {
        assert_eq!(parse(&[]), Ok(Command::Serve));
        for version in ["version", "--version", "-V"] {
            assert_eq!(parse(&[version]), Ok(Command::Version));
        }
        for help in ["help", "--help", "-h"] {
            assert_eq!(parse(&[help]), Ok(Command::Help));
        }
        assert!(parse(&["serve"]).is_err());
        assert!(parse(&["version", "extra"]).is_err());
    }
}
