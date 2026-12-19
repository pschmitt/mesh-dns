//! Answers for the mesh zones: `ts.<domain>` and `nb.<domain>` from the
//! local Tailscale and NetBird resolvers, and `vpn.<domain>` as a CNAME to
//! whichever of the two reaches the host.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::rdata::{AAAA, CNAME, NS, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio::process::Command;

use crate::config::Config;
use crate::mesh::{Mesh, Meshes};
use crate::names::{is_excluded, is_label};
use crate::peers::Peers;
use crate::wire;

const ZONE_TTL: u32 = 60;
const MAX_ANSWER_TTL: u32 = 60;
const VPN_TTL: u32 = 30;
const VPN_CHOICE_TTL: Duration = Duration::from_secs(30);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);
const PING_TIMEOUT: Duration = Duration::from_secs(2);
/// The UDP payload size this server advertises, the DNS flag day value.
const EDNS_PAYLOAD: u16 = 1232;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Transport {
    Udp,
    Tcp,
}

/// A request that gets no response at all. The Python server drops a
/// request when an exception escapes its handler; these are the cases.
#[derive(Debug)]
pub enum Dropped {
    Unparseable(hickory_proto::ProtoError),
    Unencodable(hickory_proto::ProtoError),
    NoPingBinary,
}

impl fmt::Display for Dropped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unparseable(error) => write!(f, "unparseable request: {error}"),
            Self::Unencodable(error) => write!(f, "unencodable response: {error}"),
            Self::NoPingBinary => f.write_str("PING_BIN is not set"),
        }
    }
}

impl std::error::Error for Dropped {}

type Answer<'a> = Pin<Box<dyn Future<Output = Result<Message, Dropped>> + Send + 'a>>;

#[derive(Clone)]
enum VpnChoice {
    /// The mesh to CNAME to.
    Mesh(Mesh),
    /// A peer's positive answer, passed through.
    Peer(Message),
    /// No usable mesh: NXDOMAIN or SERVFAIL.
    Fail(ResponseCode),
}

pub struct Resolver {
    config: Config,
    meshes: Meshes,
    peers: Arc<Peers>,
    vpn_choices: Mutex<HashMap<String, (Mesh, Instant)>>,
}

impl Resolver {
    pub fn new(config: Config) -> Self {
        let peers = Arc::new(Peers::new(config.peers.clone(), &config.domain));
        Self {
            config,
            meshes: Meshes::new(),
            peers,
            vpn_choices: Mutex::new(HashMap::new()),
        }
    }

    pub async fn answer(&self, packet: &[u8], transport: Transport) -> Result<Vec<u8>, Dropped> {
        let request = Message::from_vec(packet).map_err(Dropped::Unparseable)?;
        let client_payload = request.extensions().as_ref().map(Edns::max_payload);
        let mut reply = self.respond(request).await?;
        if client_payload.is_some() {
            let mut edns = Edns::new();
            edns.set_max_payload(EDNS_PAYLOAD);
            reply.set_edns(edns);
        }
        let encoded = reply.to_vec().map_err(Dropped::Unencodable)?;
        // A UDP answer that does not fit the client's buffer is sent empty
        // with TC set, so the client asks again over TCP.
        let limit = usize::from(client_payload.map_or(512, |payload| payload.max(512)));
        if transport == Transport::Udp && encoded.len() > limit {
            reply.set_truncated(true);
            reply.take_answers();
            reply.take_name_servers();
            reply.take_additionals();
            return reply.to_vec().map_err(Dropped::Unencodable);
        }
        Ok(encoded)
    }

    /// Boxed, because a `.vpn` answer recurses into the `nb` and `ts` zones.
    fn respond(&self, request: Message) -> Answer<'_> {
        Box::pin(async move {
            let mut reply = skeleton(&request);
            if request.queries().len() != 1 {
                reply.set_response_code(ResponseCode::FormErr);
                return Ok(reply);
            }
            let query = &request.queries()[0];
            let name = query.name().to_ascii().to_lowercase();
            let name = name.trim_end_matches('.');
            let zones = [
                (Some(Mesh::Tailscale), Mesh::Tailscale.label()),
                (Some(Mesh::NetBird), Mesh::NetBird.label()),
                (None, "vpn"),
            ];
            for (mesh, label) in zones {
                let zone = format!("{label}.{}", self.config.domain);
                if name == zone {
                    return Ok(self.apex(reply, &zone, query.query_type()));
                }
                let Some(prefix) = name.strip_suffix(&format!(".{zone}")) else {
                    continue;
                };
                let labels: Vec<&str> = prefix.split('.').collect();
                // Lego follows this CNAME and writes the challenge in the
                // parent zone.
                if labels[0] == "_acme-challenge" {
                    let target = format!("{prefix}.{label}-acme.{}.", self.config.domain);
                    reply.add_answer(Record::from_rdata(
                        query.name().clone(),
                        ZONE_TTL,
                        RData::CNAME(CNAME(name_from(&target))),
                    ));
                    return Ok(reply);
                }
                // The mesh zones only serve addresses; that check comes
                // before the host check, so other types for any host get an
                // empty NOERROR.
                if mesh.is_some() && !matches!(query.query_type(), RecordType::A | RecordType::AAAA)
                {
                    return Ok(self.negative(reply, &zone));
                }
                let host = labels[labels.len() - 1];
                if is_excluded(host) || !is_label(host) {
                    reply.set_response_code(ResponseCode::NXDomain);
                    return Ok(self.negative(reply, &zone));
                }
                return match mesh {
                    None => self.vpn(reply, &request, &zone, host).await,
                    Some(mesh) => Ok(self.mesh(reply, &request, &zone, mesh, host).await),
                };
            }
            reply.set_response_code(ResponseCode::Refused);
            Ok(reply)
        })
    }

    fn apex(&self, mut reply: Message, zone: &str, record_type: RecordType) -> Message {
        let zone_name = name_from(zone);
        if matches!(record_type, RecordType::SOA | RecordType::ANY) {
            reply.add_answer(self.soa(&zone_name));
        }
        if matches!(record_type, RecordType::NS | RecordType::ANY) {
            for server in &self.config.servers {
                reply.add_answer(Record::from_rdata(
                    zone_name.clone(),
                    ZONE_TTL,
                    RData::NS(NS(name_from(server))),
                ));
            }
        }
        if reply.answers().is_empty() {
            return self.negative(reply, zone);
        }
        reply
    }

    async fn vpn(
        &self,
        mut reply: Message,
        request: &Message,
        zone: &str,
        host: &str,
    ) -> Result<Message, Dropped> {
        match self.vpn_choice(host, request).await? {
            VpnChoice::Peer(answer) => {
                reply.set_response_code(answer.response_code());
                reply.insert_answers(answer.answers().to_vec());
            }
            VpnChoice::Mesh(mesh) => {
                let query = &request.queries()[0];
                let target = name_from(&format!("{host}.{}.{}.", mesh.label(), self.config.domain));
                reply.add_answer(Record::from_rdata(
                    query.name().clone(),
                    VPN_TTL,
                    RData::CNAME(CNAME(target.clone())),
                ));
                // This server is authoritative for the target too, so the
                // answer carries its addresses: forwarders such as dnsmasq
                // and AdGuard Home pass a lone CNAME on without chasing it.
                if matches!(query.query_type(), RecordType::A | RecordType::AAAA) {
                    let chased = if wire::is_peer_query(request) {
                        wire::peer_question(target, query.query_type())
                    } else {
                        wire::question(target, query.query_type())
                    };
                    let chased = self.respond(chased).await?;
                    if chased.response_code() == ResponseCode::NoError {
                        for record in chased.answers() {
                            reply.add_answer(record.clone());
                        }
                    }
                }
            }
            VpnChoice::Fail(code) => {
                reply.set_response_code(code);
                if matches!(code, ResponseCode::NXDomain | ResponseCode::NoError) {
                    return Ok(self.negative(reply, zone));
                }
            }
        }
        Ok(reply)
    }

    /// Picks the mesh that reaches `host`: NetBird before Tailscale, each
    /// confirmed with a ping. Cached for 30 s once a ping succeeds.
    async fn vpn_choice(&self, host: &str, request: &Message) -> Result<VpnChoice, Dropped> {
        let cached = self.lock_choices().get(host).copied();
        if let Some((mesh, expires)) = cached
            && Instant::now() < expires
        {
            return Ok(VpnChoice::Mesh(mesh));
        }

        // The four lookups run at once. Each first uses only this server's
        // own view of the mesh; only one that fails here (SERVFAIL) asks the
        // peers, so a name nobody has costs no peer round per lookup.
        let may_ask_peers = !wire::is_peer_query(request);
        let (netbird_a, netbird_aaaa, tailscale_a, tailscale_aaaa) = tokio::join!(
            self.lookup(host, Mesh::NetBird, RecordType::A, may_ask_peers),
            self.lookup(host, Mesh::NetBird, RecordType::AAAA, may_ask_peers),
            self.lookup(host, Mesh::Tailscale, RecordType::A, may_ask_peers),
            self.lookup(host, Mesh::Tailscale, RecordType::AAAA, may_ask_peers),
        );
        let results = [
            (Mesh::NetBird, RecordType::A, netbird_a?),
            (Mesh::NetBird, RecordType::AAAA, netbird_aaaa?),
            (Mesh::Tailscale, RecordType::A, tailscale_a?),
            (Mesh::Tailscale, RecordType::AAAA, tailscale_aaaa?),
        ];

        let mut candidates: Vec<(Mesh, Vec<String>)> = Vec::new();
        let mut failures = false;
        for (mesh, record_type, result) in results {
            failures |= result.response_code() == ResponseCode::ServFail;
            let addresses: Vec<String> = result
                .answers()
                .iter()
                .filter(|record| record.record_type() == record_type)
                .map(|record| record.data().to_string())
                .collect();
            if !addresses.is_empty() {
                match candidates.iter_mut().find(|(known, _)| *known == mesh) {
                    Some((_, known)) => known.extend(addresses),
                    None => candidates.push((mesh, addresses)),
                }
            }
        }

        for mesh in [Mesh::NetBird, Mesh::Tailscale] {
            let Some((_, addresses)) = candidates.iter().find(|(known, _)| *known == mesh) else {
                continue;
            };
            for address in addresses {
                if self.ping(address).await? {
                    self.lock_choices()
                        .insert(host.to_owned(), (mesh, Instant::now() + VPN_CHOICE_TTL));
                    return Ok(VpnChoice::Mesh(mesh));
                }
            }
        }

        // A marked request cannot ask again, avoiding loops during outages.
        let mut peer_verdict = None;
        let query = &request.queries()[0];
        if !wire::is_peer_query(request)
            && let Some(answer) = self.peers.ask(query.name(), query.query_type()).await
        {
            if !answer.answers().is_empty() {
                return Ok(VpnChoice::Peer(answer));
            }
            peer_verdict = Some(answer.response_code());
        }
        let has = |mesh| candidates.iter().any(|(known, _)| *known == mesh);
        Ok(if has(Mesh::Tailscale) {
            VpnChoice::Mesh(Mesh::Tailscale)
        } else if has(Mesh::NetBird) {
            VpnChoice::Mesh(Mesh::NetBird)
        } else if failures {
            // This server could not look the host up itself; an
            // authoritative negative answer from a peer that could decides.
            VpnChoice::Fail(peer_verdict.unwrap_or(ResponseCode::ServFail))
        } else {
            VpnChoice::Fail(ResponseCode::NXDomain)
        })
    }

    /// `host` in one mesh zone: from this server's view, then through the
    /// peers when that fails and the request may ask them.
    async fn lookup(
        &self,
        host: &str,
        mesh: Mesh,
        record_type: RecordType,
        may_ask_peers: bool,
    ) -> Result<Message, Dropped> {
        let name = name_from(&format!("{host}.{}.{}", mesh.label(), self.config.domain));
        let local = self
            .respond(wire::peer_question(name.clone(), record_type))
            .await?;
        if may_ask_peers && local.response_code() == ResponseCode::ServFail {
            return self.respond(wire::question(name, record_type)).await;
        }
        Ok(local)
    }

    /// One ICMP echo with a one second deadline. A ping that cannot run or
    /// overruns counts as unreachable.
    async fn ping(&self, address: &str) -> Result<bool, Dropped> {
        let binary = self.config.ping_bin.as_ref().ok_or(Dropped::NoPingBinary)?;
        let family = if address.contains(':') { "-6" } else { "-4" };
        let status = Command::new(binary)
            .args([family, "-c", "1", "-W", "1", address])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .status();
        match tokio::time::timeout(PING_TIMEOUT, status).await {
            Ok(Ok(status)) => Ok(status.success()),
            Ok(Err(_)) | Err(_) => {
                eprintln!("WARNING:root:Unable to probe VPN peer");
                Ok(false)
            }
        }
    }

    async fn mesh(
        &self,
        mut reply: Message,
        request: &Message,
        zone: &str,
        mesh: Mesh,
        host: &str,
    ) -> Message {
        let query = &request.queries()[0];
        let record_type = query.query_type();
        if let Err(error) = self.forward(&mut reply, query, mesh, host).await {
            eprintln!(
                "WARNING:root:Mesh resolver unavailable: {} ({error})",
                mesh.label()
            );
            reply.set_response_code(ResponseCode::ServFail);
        }
        // A single marked hop lets another server answer when this one has
        // lost mesh access or has an incomplete peer view. Never forward a
        // marked query again, so simultaneous failures cannot loop.
        if reply.answers().is_empty()
            && !wire::is_peer_query(request)
            && let Some(answer) = self.peers.ask(query.name(), record_type).await
        {
            reply.set_response_code(answer.response_code());
            reply.insert_answers(answer.answers().to_vec());
        }
        let negative = matches!(
            reply.response_code(),
            ResponseCode::NoError | ResponseCode::NXDomain
        );
        if reply.answers().is_empty() && negative {
            return self.negative(reply, zone);
        }
        reply
    }

    /// Asks the mesh's own resolver for the peer behind `host` and copies
    /// its records of the queried type, with the TTL capped at 60 s.
    async fn forward(
        &self,
        reply: &mut Message,
        query: &Query,
        mesh: Mesh,
        host: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let suffix = self.meshes.suffix(&self.config, mesh).await?;
        let peer = self
            .meshes
            .resolve_alias(mesh, host)
            .await
            .ok_or("ambiguous normalized mesh name")?;
        let (upstream, port) = wire::split_host_port(&self.config.mesh(mesh).resolver)?;
        let upstream = wire::resolve_ipv4(upstream).await?;
        let name = Name::from_ascii(format!("{peer}.{suffix}"))?;
        let forwarded = wire::exchange(
            upstream,
            port,
            &wire::question(name, query.query_type()),
            UPSTREAM_TIMEOUT,
        )
        .await?;
        reply.set_response_code(forwarded.response_code());
        for record in forwarded.answers() {
            if record.record_type() == query.query_type() {
                reply.add_answer(Record::from_rdata(
                    query.name().clone(),
                    record.ttl().min(MAX_ANSWER_TTL),
                    record.data().clone(),
                ));
            }
        }
        // Some mesh resolvers omit IPv6 records for peers. Fill them in from
        // the status when the resolver has no answer.
        if query.query_type() == RecordType::AAAA
            && reply.answers().is_empty()
            && forwarded.response_code() == ResponseCode::NoError
        {
            for address in self.meshes.ipv6(mesh, &peer).await {
                reply.add_answer(Record::from_rdata(
                    query.name().clone(),
                    ZONE_TTL,
                    RData::AAAA(AAAA(address.parse()?)),
                ));
            }
        }
        Ok(())
    }

    fn negative(&self, mut reply: Message, zone: &str) -> Message {
        reply.add_name_server(self.soa(&name_from(zone)));
        reply
    }

    fn soa(&self, zone: &Name) -> Record {
        let primary = self.config.servers.first().map_or("", String::as_str);
        let soa = SOA::new(
            name_from(primary),
            name_from(&format!("hostmaster.{}.", self.config.domain)),
            1,
            300,
            60,
            86400,
            60,
        );
        Record::from_rdata(zone.clone(), ZONE_TTL, RData::SOA(soa))
    }

    fn lock_choices(&self) -> std::sync::MutexGuard<'_, HashMap<String, (Mesh, Instant)>> {
        self.vpn_choices
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The response skeleton: the request's ID, flags and first question, as an
/// authoritative answer without recursion. dnslib copied the whole flag
/// word, including the request's RCODE bits, and echoes a root question when
/// the request had none.
fn skeleton(request: &Message) -> Message {
    let mut reply = Message::new();
    reply
        .set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_op_code(request.op_code())
        .set_authoritative(true)
        .set_truncated(request.truncated())
        .set_recursion_desired(request.recursion_desired())
        .set_recursion_available(false)
        // The mesh answers are not DNSSEC-validated.
        .set_authentic_data(false)
        .set_checking_disabled(request.checking_disabled())
        .set_response_code(ResponseCode::from(
            0,
            u16::from(request.response_code()) as u8 & 0x0F,
        ));
    let question = request
        .queries()
        .first()
        .cloned()
        .unwrap_or_else(|| Query::query(Name::root(), RecordType::A));
    reply.add_query(question);
    reply
}

/// An absolute name from configuration or a validated label; dnslib treated
/// every name as absolute.
fn name_from(text: &str) -> Name {
    let mut name = Name::from_ascii(text).unwrap_or_else(|_| Name::root());
    name.set_fqdn(true);
    name
}
