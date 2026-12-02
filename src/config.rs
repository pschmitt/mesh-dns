//! Configuration from the environment, with the same variables and defaults
//! as the Python server.

use std::env::{self, VarError};
use std::ffi::OsString;
use std::fmt;

use crate::mesh::Mesh;

pub struct Config {
    /// Lowercase, without the trailing dot.
    pub domain: String,
    /// Raw `host[:port]` entries; empty entries are skipped when asking.
    pub peers: Vec<String>,
    /// Name servers for the NS and SOA records. The first one is the SOA
    /// primary.
    pub servers: Vec<String>,
    pub tailscale: MeshCommand,
    pub netbird: MeshCommand,
    /// Read when a VPN choice needs a probe, like the Python server, which
    /// looks it up lazily.
    pub ping_bin: Option<OsString>,
    /// `None` uses the source address of the default route.
    pub listen: Option<Vec<String>>,
    pub port: u16,
}

pub struct MeshCommand {
    pub bin: OsString,
    /// `host[:port]` of the mesh's own resolver.
    pub resolver: String,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let domain = required("MESH_DNS_DOMAIN")?
            .trim_end_matches('.')
            .to_lowercase();
        let peers = optional("MESH_DNS_PEERS")?
            .or(optional("MESH_DNS_PEER")?)
            .unwrap_or_default()
            .split(',')
            .map(str::to_owned)
            .collect();
        let servers = optional("MESH_DNS_SERVERS")?
            .unwrap_or_else(|| format!("rofl-10.{domain},oci-01.{domain}"))
            .split(',')
            .map(str::to_owned)
            .collect();
        let tailscale = MeshCommand {
            bin: required_os("TAILSCALE_BIN")?,
            resolver: optional("TAILSCALE_DNS")?.unwrap_or_else(|| "100.100.100.100".to_owned()),
        };
        let netbird = MeshCommand {
            bin: required_os("NETBIRD_BIN")?,
            resolver: optional("NETBIRD_DNS")?.unwrap_or_else(|| "127.0.0.20".to_owned()),
        };
        let listen =
            optional("MESH_DNS_LISTEN")?.map(|value| value.split(',').map(str::to_owned).collect());
        let port = match optional("MESH_DNS_PORT")? {
            Some(value) => value
                .trim()
                .parse()
                .map_err(|_| ConfigError::Invalid("MESH_DNS_PORT", value))?,
            None => 53,
        };
        Ok(Self {
            domain,
            peers,
            servers,
            tailscale,
            netbird,
            ping_bin: env::var_os("PING_BIN"),
            listen,
            port,
        })
    }

    pub fn mesh(&self, mesh: Mesh) -> &MeshCommand {
        match mesh {
            Mesh::Tailscale => &self.tailscale,
            Mesh::NetBird => &self.netbird,
        }
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Missing(&'static str),
    Invalid(&'static str, String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(name) => write!(f, "{name} is not set"),
            Self::Invalid(name, value) => write!(f, "invalid {name}: {value:?}"),
        }
    }
}

impl std::error::Error for ConfigError {}

fn optional(name: &'static str) -> Result<Option<String>, ConfigError> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(value)) => Err(ConfigError::Invalid(
            name,
            value.to_string_lossy().into_owned(),
        )),
    }
}

fn required(name: &'static str) -> Result<String, ConfigError> {
    optional(name)?.ok_or(ConfigError::Missing(name))
}

fn required_os(name: &'static str) -> Result<OsString, ConfigError> {
    env::var_os(name).ok_or(ConfigError::Missing(name))
}
