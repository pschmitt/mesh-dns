//! The other mesh DNS servers, asked with a marked query when this one has
//! no answer.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use tokio::sync::{Semaphore, mpsc};

use crate::wire::{self, ExchangeError};

/// Peer queries in flight across all requests.
const WORKERS: usize = 8;
/// How long a request waits for its peers in total.
const ASK_TIMEOUT: Duration = Duration::from_secs(8);
/// `.vpn` answers need the peer's own probes, so they get longer.
const VPN_TIMEOUT: Duration = Duration::from_secs(6);
const TIMEOUT: Duration = Duration::from_secs(2);
const ADDRESS_TTL: Duration = Duration::from_secs(300);
const BACKOFF: Duration = Duration::from_secs(30);

pub struct Peers {
    entries: Vec<String>,
    vpn_suffix: String,
    workers: Semaphore,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    addresses: HashMap<String, (Ipv4Addr, Instant)>,
    down_until: HashMap<String, Instant>,
}

impl Peers {
    /// `domain` is the mesh domain; names under `vpn.<domain>` get the
    /// longer timeout.
    pub fn new(entries: Vec<String>, domain: &str) -> Self {
        Self {
            entries,
            vpn_suffix: format!(".vpn.{domain}."),
            workers: Semaphore::new(WORKERS),
            state: Mutex::new(State::default()),
        }
    }

    /// Asks every available peer. Returns the first answer with records;
    /// failing that, the last authoritative negative answer that arrived
    /// within the time limit.
    pub async fn ask(self: &Arc<Self>, name: &Name, record_type: RecordType) -> Option<Message> {
        let peers: Vec<String> = self
            .entries
            .iter()
            .filter(|peer| !peer.is_empty() && self.available(peer))
            .cloned()
            .collect();
        if peers.is_empty() {
            return None;
        }
        let query = Arc::new(wire::peer_question(name.clone(), record_type));
        let timeout = if name.to_ascii().to_lowercase().ends_with(&self.vpn_suffix) {
            VPN_TIMEOUT
        } else {
            TIMEOUT
        };
        // Lookups that have not started when the request is done are
        // skipped; started ones finish and still record the peer's health.
        let cancelled = Arc::new(AtomicBool::new(false));
        let (results, mut received) = mpsc::unbounded_channel();
        for peer in peers {
            let peers = Arc::clone(self);
            let query = Arc::clone(&query);
            let cancelled = Arc::clone(&cancelled);
            let results = results.clone();
            tokio::spawn(async move {
                let Ok(_permit) = peers.workers.acquire().await else {
                    return;
                };
                if cancelled.load(Ordering::Relaxed) {
                    return;
                }
                let answer = peers.request(&peer, &query, timeout).await;
                let _ = results.send(answer);
            });
        }
        drop(results);

        let mut negative = None;
        let collect = async {
            while let Some(answer) = received.recv().await {
                match answer {
                    Some(answer) if !answer.answers().is_empty() => return Some(answer),
                    Some(answer) => negative = Some(answer),
                    None => {}
                }
            }
            None
        };
        let positive = tokio::time::timeout(ASK_TIMEOUT, collect)
            .await
            .ok()
            .flatten();
        cancelled.store(true, Ordering::Relaxed);
        positive.or(negative)
    }

    /// One peer's answer, if it is authoritative and NOERROR or NXDOMAIN.
    async fn request(&self, peer: &str, query: &Message, timeout: Duration) -> Option<Message> {
        match self.exchange(peer, query, timeout).await {
            Ok(answer) => {
                self.mark(peer, true);
                let usable = matches!(
                    answer.response_code(),
                    ResponseCode::NoError | ResponseCode::NXDomain
                );
                (answer.authoritative() && usable).then_some(answer)
            }
            Err(error) => {
                if self.mark(peer, false) {
                    let host = peer.split(':').next().unwrap_or(peer);
                    eprintln!(
                        "WARNING:root:Peer DNS server unavailable, skipping for {}s: {host} ({error})",
                        BACKOFF.as_secs()
                    );
                }
                None
            }
        }
    }

    async fn exchange(
        &self,
        peer: &str,
        query: &Message,
        timeout: Duration,
    ) -> Result<Message, PeerError> {
        let (host, port) = wire::split_host_port(peer).map_err(|_| PeerError::Port)?;
        let address = self.address(host).await?;
        Ok(wire::exchange(address, port, query, timeout).await?)
    }

    /// The peer's IPv4 address, cached for five minutes. A failed lookup
    /// falls back to the last known address.
    async fn address(&self, host: &str) -> Result<Ipv4Addr, ExchangeError> {
        let now = Instant::now();
        let cached = self.lock().addresses.get(host).copied();
        if let Some((address, expires)) = cached
            && now < expires
        {
            return Ok(address);
        }
        match wire::resolve_ipv4(host).await {
            Ok(address) => {
                self.lock()
                    .addresses
                    .insert(host.to_owned(), (address, now + ADDRESS_TTL));
                Ok(address)
            }
            Err(error) => cached.map(|(address, _)| address).ok_or(error),
        }
    }

    fn available(&self, peer: &str) -> bool {
        self.lock()
            .down_until
            .get(peer)
            .is_none_or(|until| Instant::now() >= *until)
    }

    /// Records the peer's health. Returns whether a failure starts a new
    /// back-off, which is when it is worth logging.
    fn mark(&self, peer: &str, healthy: bool) -> bool {
        let mut state = self.lock();
        if healthy {
            state.down_until.remove(peer);
            return false;
        }
        let now = Instant::now();
        if state.down_until.get(peer).is_some_and(|until| now < *until) {
            return false;
        }
        state.down_until.insert(peer.to_owned(), now + BACKOFF);
        true
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[derive(Debug)]
enum PeerError {
    Port,
    Exchange(ExchangeError),
}

impl std::fmt::Display for PeerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Port => f.write_str("invalid port"),
            Self::Exchange(error) => error.fmt(f),
        }
    }
}

impl From<ExchangeError> for PeerError {
    fn from(error: ExchangeError) -> Self {
        Self::Exchange(error)
    }
}
