//! The mesh views from `tailscale status --json` and `netbird status --json`:
//! the MagicDNS suffix, the alias table and the peers' IPv6 addresses.

use std::collections::HashMap;
use std::fmt;
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use tokio::process::Command;
use tokio::sync::Mutex;

use crate::config::Config;
use crate::names::{is_excluded, is_label, normalize_alias};

const CLI_TIMEOUT: Duration = Duration::from_secs(5);
const SUFFIX_TTL: Duration = Duration::from_secs(60);
/// How long a stale suffix keeps being served while the CLI fails.
const STALE_GRACE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Mesh {
    Tailscale,
    NetBird,
}

impl Mesh {
    /// Zone label under the mesh domain.
    pub fn label(self) -> &'static str {
        match self {
            Self::Tailscale => "ts",
            Self::NetBird => "nb",
        }
    }
}

/// Alias → peer name; `None` marks an alias two different peers normalize to.
pub type Aliases = HashMap<String, Option<String>>;
/// Peer name → IPv6 addresses from the status, as the CLI printed them.
pub type Ipv6Map = HashMap<String, Vec<String>>;

#[derive(Default)]
struct MeshState {
    suffix: Option<(String, Instant)>,
    aliases: Aliases,
    ipv6: Ipv6Map,
}

/// One lock per mesh, held while its CLI runs, so concurrent queries do not
/// start the same CLI twice and a slow CLI only holds up its own mesh.
pub struct Meshes {
    tailscale: Mutex<MeshState>,
    netbird: Mutex<MeshState>,
}

#[derive(Debug)]
pub enum MeshError {
    Cli(String),
    Status(String),
}

impl fmt::Display for MeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cli(message) => write!(f, "status command failed: {message}"),
            Self::Status(message) => write!(f, "unusable status: {message}"),
        }
    }
}

impl std::error::Error for MeshError {}

impl Meshes {
    pub fn new() -> Self {
        Self {
            tailscale: Mutex::new(MeshState::default()),
            netbird: Mutex::new(MeshState::default()),
        }
    }

    fn state(&self, mesh: Mesh) -> &Mutex<MeshState> {
        match mesh {
            Mesh::Tailscale => &self.tailscale,
            Mesh::NetBird => &self.netbird,
        }
    }

    /// The mesh's MagicDNS suffix, refreshed from the CLI once a minute.
    pub async fn suffix(&self, config: &Config, mesh: Mesh) -> Result<String, MeshError> {
        let mut state = self.state(mesh).lock().await;
        if let Some((suffix, expires)) = &state.suffix
            && Instant::now() < *expires
        {
            return Ok(suffix.clone());
        }
        let status = match run_status(config, mesh).await {
            Ok(status) => status,
            Err(error) => {
                // Keep querying the local resolver with the last known suffix
                // while the CLI or its management service recovers.
                if let Some((suffix, expires)) = &mut state.suffix {
                    *expires = Instant::now() + STALE_GRACE;
                    return Ok(suffix.clone());
                }
                return Err(error);
            }
        };
        let interpreted = interpret(mesh, &status)?;
        if let Some(ipv6) = interpreted.ipv6 {
            state.ipv6 = ipv6;
        }
        let (suffix, aliases) = interpreted.view?;
        state.aliases = aliases;
        state.suffix = Some((suffix.clone(), Instant::now() + SUFFIX_TTL));
        Ok(suffix)
    }

    /// The peer an alias stands for: the alias itself when unknown, `None`
    /// when it is ambiguous.
    pub async fn resolve_alias(&self, mesh: Mesh, host: &str) -> Option<String> {
        match self.state(mesh).lock().await.aliases.get(host) {
            Some(peer) => peer.clone(),
            None => Some(host.to_owned()),
        }
    }

    pub async fn ipv6(&self, mesh: Mesh, peer: &str) -> Vec<String> {
        self.state(mesh)
            .lock()
            .await
            .ipv6
            .get(peer)
            .cloned()
            .unwrap_or_default()
    }
}

async fn run_status(config: &Config, mesh: Mesh) -> Result<Value, MeshError> {
    let mut command = Command::new(&config.mesh(mesh).bin);
    command
        .args(["status", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let child = command
        .spawn()
        .map_err(|error| MeshError::Cli(error.to_string()))?;
    let output = tokio::time::timeout(CLI_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| MeshError::Cli("timed out".to_owned()))?
        .map_err(|error| MeshError::Cli(error.to_string()))?;
    if !output.status.success() {
        return Err(MeshError::Cli(output.status.to_string()));
    }
    serde_json::from_slice(&output.stdout).map_err(|error| MeshError::Cli(error.to_string()))
}

/// What a status yields. The IPv6 table is kept even when the suffix turns
/// out to be unusable, as in the Python server, which stores it first.
struct Interpreted {
    ipv6: Option<Ipv6Map>,
    view: Result<(String, Aliases), MeshError>,
}

fn interpret(mesh: Mesh, status: &Value) -> Result<Interpreted, MeshError> {
    let status = object(status)?;
    match mesh {
        Mesh::Tailscale => {
            if string(field(status, "BackendState")?)? != "Running" {
                return Err(MeshError::Status("Tailscale is not running".to_owned()));
            }
            let tailnet = object(field(status, "CurrentTailnet")?)?;
            let suffix = string(field(tailnet, "MagicDNSSuffix")?)?
                .trim_end_matches('.')
                .to_owned();
            let mut peers = vec![field(status, "Self")?];
            peers.extend(object(field(status, "Peer")?)?.values());
            let mut ipv6 = Ipv6Map::new();
            let mut names = Vec::with_capacity(peers.len());
            for peer in &peers {
                let peer = object(peer)?;
                let mut addresses = Vec::new();
                if let Some(ips) = peer.get("TailscaleIPs") {
                    for address in array(ips)? {
                        let address = string(address)?;
                        if address.contains(':') {
                            addresses.push(address.to_owned());
                        }
                    }
                }
                let name = first_label(string_or_empty(peer, "DNSName")?);
                ipv6.insert(name.clone(), addresses);
                names.push(name);
            }
            Ok(Interpreted {
                ipv6: Some(ipv6),
                view: view(suffix, &names),
            })
        }
        Mesh::NetBird => {
            let fqdn = string(field(status, "fqdn")?)?.trim_end_matches('.');
            let suffix = fqdn
                .split_once('.')
                .map(|(_, suffix)| suffix.to_owned())
                .ok_or_else(|| MeshError::Status(format!("fqdn without a domain: {fqdn}")))?;
            let mut peers = vec![status];
            for peer in array(field(object(field(status, "peers")?)?, "details")?)? {
                peers.push(object(peer)?);
            }
            let names = peers
                .iter()
                .map(|peer| Ok(first_label(string_or_empty(peer, "fqdn")?)))
                .collect::<Result<Vec<_>, MeshError>>()?;
            let mut ipv6 = Ipv6Map::new();
            for peer in &peers {
                // Python skips any falsy value here and fails on other types.
                let address = match peer.get("netbirdIpv6") {
                    None => continue,
                    Some(value) if !truthy(value) => continue,
                    Some(value) => string(value)?,
                };
                let address = address.split_once('/').map_or(address, |(ip, _)| ip);
                ipv6.insert(
                    first_label(string_or_empty(peer, "fqdn")?),
                    vec![address.to_owned()],
                );
            }
            Ok(Interpreted {
                ipv6: Some(ipv6),
                view: view(suffix, &names),
            })
        }
    }
}

/// Validates the suffix and builds the alias table.
fn view(suffix: String, names: &[String]) -> Result<(String, Aliases), MeshError> {
    if suffix.is_empty() || !suffix.to_lowercase().split('.').all(is_label) {
        return Err(MeshError::Status(format!(
            "invalid mesh DNS suffix: {suffix:?}"
        )));
    }
    let mut aliases = Aliases::new();
    for name in names {
        if name.is_empty() || is_excluded(name) {
            continue;
        }
        let alias = normalize_alias(name).to_owned();
        match aliases.get(&alias) {
            Some(existing) if existing.as_deref() != Some(name.as_str()) => {
                aliases.insert(alias, None);
            }
            _ => {
                aliases.insert(alias, Some(name.clone()));
            }
        }
    }
    Ok((suffix, aliases))
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(value) => !value.is_empty(),
        Value::Array(values) => !values.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

fn first_label(name: &str) -> String {
    name.split('.').next().unwrap_or_default().to_lowercase()
}

fn object(value: &Value) -> Result<&Map<String, Value>, MeshError> {
    value
        .as_object()
        .ok_or_else(|| MeshError::Status(format!("expected an object, got {value}")))
}

fn array(value: &Value) -> Result<&Vec<Value>, MeshError> {
    value
        .as_array()
        .ok_or_else(|| MeshError::Status(format!("expected a list, got {value}")))
}

fn string(value: &Value) -> Result<&str, MeshError> {
    value
        .as_str()
        .ok_or_else(|| MeshError::Status(format!("expected a string, got {value}")))
}

fn field<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a Value, MeshError> {
    map.get(key)
        .ok_or_else(|| MeshError::Status(format!("missing {key}")))
}

/// A string field that defaults to empty when absent; any other type is an
/// error.
fn string_or_empty<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a str, MeshError> {
    map.get(key).map_or(Ok(""), string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tailscale_status() {
        let status = json!({
            "BackendState": "Running",
            "CurrentTailnet": {"MagicDNSSuffix": "tail.ts.net."},
            "Self": {"DNSName": "gw.tail.ts.net.", "TailscaleIPs": ["100.1.1.1", "fd7a::1"]},
            "Peer": {
                "a": {"DNSName": "node-10.tail.ts.net.", "TailscaleIPs": ["100.1.1.2"]},
                "b": {"DNSName": "node-10-1.tail.ts.net."},
                "c": {"DNSName": "github-runner-1.tail.ts.net."}
            }
        });
        let interpreted = interpret(Mesh::Tailscale, &status).unwrap();
        let ipv6 = interpreted.ipv6.unwrap();
        assert_eq!(ipv6["gw"], vec!["fd7a::1"]);
        assert!(ipv6["node-10"].is_empty());
        let (suffix, aliases) = interpreted.view.unwrap();
        assert_eq!(suffix, "tail.ts.net");
        assert_eq!(aliases["node-10"], None, "two peers normalize to node-10");
        assert_eq!(aliases["gw"].as_deref(), Some("gw"));
        assert!(!aliases.contains_key("github-runner-1"));
    }

    #[test]
    fn netbird_status() {
        let status = json!({
            "fqdn": "gw.netbird.cloud",
            "netbirdIpv6": "fd00::1/64",
            "peers": {"details": [{"fqdn": "pc4-2.netbird.cloud", "netbirdIpv6": ""}]}
        });
        let interpreted = interpret(Mesh::NetBird, &status).unwrap();
        assert_eq!(interpreted.ipv6.unwrap()["gw"], vec!["fd00::1"]);
        let (suffix, aliases) = interpreted.view.unwrap();
        assert_eq!(suffix, "netbird.cloud");
        assert_eq!(aliases["pc4"].as_deref(), Some("pc4-2"));
    }

    #[test]
    fn stopped_tailscale() {
        let status = json!({"BackendState": "Stopped"});
        assert!(interpret(Mesh::Tailscale, &status).is_err());
    }

    #[test]
    fn invalid_suffix_keeps_ipv6() {
        let status = json!({
            "fqdn": "gw.bad_suffix",
            "netbirdIpv6": "fd00::1",
            "peers": {"details": []}
        });
        let interpreted = interpret(Mesh::NetBird, &status).unwrap();
        assert!(interpreted.ipv6.is_some());
        assert!(interpreted.view.is_err());
    }
}
