#!/usr/bin/env python3
"""Authoritative mesh aliases backed by each host's local VPN resolvers."""

import json
import concurrent.futures
import contextlib
import logging
import os
import re
import socket
import socketserver
import struct
import subprocess
import threading
import time

from dnslib import AAAA, CNAME, DNSRecord, EDNS0, EDNSOption, NS, QTYPE, RCODE, RR, SOA

DOMAIN = os.environ["MESH_DNS_DOMAIN"].rstrip(".").lower()
PEERS = os.environ.get("MESH_DNS_PEERS", os.environ.get("MESH_DNS_PEER", "")).split(",")
PEER_OPTION = 65001
PEER_MARKER = b"mesh-dns-peer-v1"
SERVERS = tuple(os.environ.get("MESH_DNS_SERVERS", f"rofl-10.{DOMAIN},oci-01.{DOMAIN}").split(","))
COMMANDS = {
    "ts": (os.environ["TAILSCALE_BIN"], "100.100.100.100"),
    "nb": (os.environ["NETBIRD_BIN"], os.environ.get("NETBIRD_DNS", "127.0.0.20")),
}
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
LOCK = threading.Lock()
SUFFIXES = {}
# One bounded pool for all peer queries: a fresh executor per request that is
# shut down without waiting leaks threads whenever peers are slow.
PEER_EXECUTOR = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="peer")
PEER_LOCK = threading.Lock()
PEER_ADDRESSES = {}
PEER_DOWN_UNTIL = {}
PEER_ADDRESS_TTL = 300
PEER_BACKOFF = 30
VPN_CHOICES = {}
VPN_LOCK = threading.Lock()


def native_suffix(mesh):
    with LOCK:
        cached = SUFFIXES.get(mesh)
        if cached and time.monotonic() < cached[1]:
            return cached[0]
        try:
            process = subprocess.run(
                [COMMANDS[mesh][0], "status", "--json"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=5,
            )
            data = json.loads(process.stdout)
        except (OSError, ValueError, subprocess.SubprocessError):
            if cached:
                # Continue querying the local resolver with the last known
                # suffix while the CLI or management service recovers.
                SUFFIXES[mesh] = (cached[0], time.monotonic() + 5)
                return cached[0]
            raise
        if mesh == "ts":
            if data["BackendState"] != "Running":
                raise ValueError("Tailscale is not running")
            suffix = data["CurrentTailnet"]["MagicDNSSuffix"].rstrip(".")
            peers = [data["Self"], *data["Peer"].values()]
            ipv6 = {
                peer.get("DNSName", "")
                .split(".", 1)[0]
                .lower(): [ip for ip in peer.get("TailscaleIPs", []) if ":" in ip]
                for peer in peers
            }
            SUFFIXES["ts_ipv6"] = ipv6
            peer_names = [
                peer.get("DNSName", "").split(".", 1)[0].lower() for peer in peers
            ]
        else:
            suffix = data["fqdn"].rstrip(".").split(".", 1)[1]
            peers = [data, *data["peers"]["details"]]
            peer_names = [
                peer.get("fqdn", "").split(".", 1)[0].lower() for peer in peers
            ]
            SUFFIXES["nb_ipv6"] = {
                peer.get("fqdn", "")
                .split(".", 1)[0]
                .lower(): [peer["netbirdIpv6"].split("/", 1)[0]]
                for peer in peers
                if peer.get("netbirdIpv6")
            }
        if not suffix or not all(
            LABEL.fullmatch(part) for part in suffix.lower().split(".")
        ):
            raise ValueError("Invalid mesh DNS suffix")
        aliases = {}
        for peer_name in peer_names:
            if not peer_name or "github-runner" in peer_name:
                continue
            alias = peer_name
            while True:
                normalized = re.sub(r"(?<=\d)-\d+$", "", alias)
                if normalized == alias:
                    break
                alias = normalized
            if alias in aliases and aliases[alias] != peer_name:
                aliases[alias] = None
            else:
                aliases[alias] = peer_name
        SUFFIXES[mesh + "_aliases"] = aliases
        SUFFIXES[mesh] = (suffix, time.monotonic() + 60)
        return suffix


def zone_soa(zone):
    return RR(
        zone,
        QTYPE.SOA,
        ttl=60,
        rdata=SOA(SERVERS[0], f"hostmaster.{DOMAIN}.", (1, 300, 60, 86400, 60)),
    )


def negative_answer(reply, zone):
    reply.add_auth(zone_soa(zone))
    return reply.pack()


def is_peer_query(request):
    return any(
        record.rtype == QTYPE.OPT
        and any(
            option.code == PEER_OPTION and option.data == PEER_MARKER
            for option in record.rdata
        )
        for record in request.ar
    )


def peer_address(host):
    now = time.monotonic()
    with PEER_LOCK:
        cached = PEER_ADDRESSES.get(host)
        if cached and now < cached[1]:
            return cached[0]
    try:
        address = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
    except (OSError, IndexError):
        if cached:
            return cached[0]
        raise
    with PEER_LOCK:
        PEER_ADDRESSES[host] = (address, now + PEER_ADDRESS_TTL)
    return address


def peer_available(peer):
    with PEER_LOCK:
        return time.monotonic() >= PEER_DOWN_UNTIL.get(peer, 0)


def mark_peer(peer, healthy):
    with PEER_LOCK:
        if healthy:
            PEER_DOWN_UNTIL.pop(peer, None)
        elif peer not in PEER_DOWN_UNTIL or time.monotonic() >= PEER_DOWN_UNTIL[peer]:
            PEER_DOWN_UNTIL[peer] = time.monotonic() + PEER_BACKOFF
            return True
    return False


def ask_peer(request):
    query = DNSRecord.question(str(request.q.qname), QTYPE[request.q.qtype])
    query.add_ar(EDNS0(udp_len=1232, opts=[EDNSOption(PEER_OPTION, PEER_MARKER)]))
    def request_peer(peer):
        host, _, port = peer.partition(":")
        try:
            timeout = 6 if str(request.q.qname).lower().endswith(f".vpn.{DOMAIN}.") else 2
            answer = DNSRecord.parse(
                query.send(peer_address(host), int(port or 53), timeout=timeout)
            )
        except (OSError, ValueError):
            if mark_peer(peer, False):
                logging.warning("Peer DNS server unavailable, skipping for %ss: %s", PEER_BACKOFF, host)
            return None
        mark_peer(peer, True)
        if answer.header.aa and answer.header.rcode in (RCODE.NOERROR, RCODE.NXDOMAIN):
            return answer
        return None

    peers = [peer for peer in PEERS if peer and peer_available(peer)]
    if not peers:
        return None
    futures = [PEER_EXECUTOR.submit(request_peer, peer) for peer in peers]
    negative = None
    try:
        for future in concurrent.futures.as_completed(futures, timeout=8):
            result = future.result()
            if result and result.rr:
                return result
            if result:
                negative = result
    except concurrent.futures.TimeoutError:
        pass
    finally:
        for future in futures:
            future.cancel()
    return negative


def vpn_choice(host, request):
    with VPN_LOCK:
        cached = VPN_CHOICES.get(host)
        if cached and time.monotonic() < cached[1]:
            return cached[0]

    candidates = {}
    failures = False
    for mesh in ("nb", "ts"):
        for qtype in ("A", "AAAA"):
            query = DNSRecord.question(f"{host}.{mesh}.{DOMAIN}", qtype)
            result = DNSRecord.parse(answer(query.pack()))
            failures |= result.header.rcode == RCODE.SERVFAIL
            addresses = [
                str(record.rdata) for record in result.rr if record.rtype == getattr(QTYPE, qtype)
            ]
            if addresses:
                candidates.setdefault(mesh, []).extend(addresses)

    for mesh in ("nb", "ts"):
        for address in candidates.get(mesh, []):
            try:
                probe = subprocess.run(
                    [os.environ["PING_BIN"], "-6" if ":" in address else "-4", "-c", "1", "-W", "1", address],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=2,
                )
                if probe.returncode == 0:
                    with VPN_LOCK:
                        VPN_CHOICES[host] = (mesh, time.monotonic() + 30)
                    return mesh
            except (OSError, subprocess.SubprocessError):
                logging.warning("Unable to probe VPN peer")

    # A marked request cannot ask again, avoiding loops during outages.
    if not is_peer_query(request):
        peer_answer = ask_peer(request)
        if peer_answer and peer_answer.rr:
            return peer_answer
    if "ts" in candidates:
        return "ts"
    if "nb" in candidates:
        return "nb"
    return RCODE.SERVFAIL if failures else RCODE.NXDOMAIN


def answer(packet):
    request = DNSRecord.parse(packet)
    reply = request.reply(ra=0, aa=1)
    # The upstream mesh answers are not DNSSEC-validated.
    reply.header.ad = 0
    if len(request.questions) != 1:
        reply.header.rcode = RCODE.FORMERR
        return reply.pack()
    name = str(request.q.qname).lower().rstrip(".")
    qtype = request.q.qtype
    for mesh in (*COMMANDS, "vpn"):
        zone = f"{mesh}.{DOMAIN}"
        if name == zone:
            if qtype in (QTYPE.SOA, QTYPE.ANY):
                reply.add_answer(zone_soa(zone))
            if qtype in (QTYPE.NS, QTYPE.ANY):
                for server in SERVERS:
                    reply.add_answer(RR(zone, QTYPE.NS, ttl=60, rdata=NS(server)))
            if not reply.rr:
                return negative_answer(reply, zone)
            return reply.pack()
        if not name.endswith("." + zone):
            continue
        prefix = name[: -len(zone) - 1].split(".")
        # Lego follows this CNAME and writes the challenge in the parent zone.
        if prefix[0] == "_acme-challenge":
            target = ".".join(prefix + [f"{mesh}-acme", DOMAIN]) + "."
            reply.add_answer(
                RR(request.q.qname, QTYPE.CNAME, ttl=60, rdata=CNAME(target))
            )
            return reply.pack()
        if mesh == "vpn":
            host = prefix[-1]
            if "github-runner" in host or not LABEL.fullmatch(host):
                reply.header.rcode = RCODE.NXDOMAIN
                return negative_answer(reply, zone)
            choice = vpn_choice(host, request)
            if isinstance(choice, DNSRecord):
                reply.header.rcode = choice.header.rcode
                reply.rr = choice.rr
            elif isinstance(choice, str):
                reply.add_answer(
                    RR(request.q.qname, QTYPE.CNAME, ttl=30, rdata=CNAME(f"{host}.{choice}.{DOMAIN}."))
                )
            else:
                reply.header.rcode = choice
                if choice == RCODE.NXDOMAIN:
                    return negative_answer(reply, zone)
            return reply.pack()
        if qtype not in (QTYPE.A, QTYPE.AAAA):
            return negative_answer(reply, zone)
        host = prefix[-1]
        # Match the existing Cloudflare sync exclusion for ephemeral runners.
        if "github-runner" in host or not LABEL.fullmatch(host):
            reply.header.rcode = RCODE.NXDOMAIN
            return negative_answer(reply, zone)
        try:
            native = native_suffix(mesh)
            aliases = SUFFIXES.get(mesh + "_aliases", {})
            peer_name = aliases.get(host, host)
            if peer_name is None:
                raise ValueError("Ambiguous normalized mesh name")
            upstream, _, port = COMMANDS[mesh][1].partition(":")
            result = DNSRecord.question(f"{peer_name}.{native}", QTYPE[qtype]).send(
                upstream, int(port or 53), timeout=3
            )
            forwarded = DNSRecord.parse(result)
            reply.header.rcode = forwarded.header.rcode
            for record in forwarded.rr:
                if record.rtype == qtype:
                    reply.add_answer(
                        RR(
                            request.q.qname,
                            record.rtype,
                            ttl=min(record.ttl, 60),
                            rdata=record.rdata,
                        )
                    )
            # Some mesh resolvers omit IPv6 records for peers. Preserve them
            # from the client status when the local resolver has no answer.
            if (
                qtype == QTYPE.AAAA
                and not reply.rr
                and forwarded.header.rcode == RCODE.NOERROR
            ):
                for address in SUFFIXES.get(mesh + "_ipv6", {}).get(peer_name, []):
                    reply.add_answer(
                        RR(request.q.qname, QTYPE.AAAA, ttl=60, rdata=AAAA(address))
                    )
        except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError):
            logging.warning("Mesh resolver unavailable: %s", mesh)
            reply.header.rcode = RCODE.SERVFAIL
        # A single marked hop lets the other host answer when this host has
        # lost mesh access or has an incomplete peer view. Never re-forward a
        # marked query, so simultaneous failures cannot create a DNS loop.
        if not reply.rr and not is_peer_query(request):
            peer_answer = ask_peer(request)
            if peer_answer:
                reply.header.rcode = peer_answer.header.rcode
                reply.rr = peer_answer.rr
        if not reply.rr and reply.header.rcode in (RCODE.NOERROR, RCODE.NXDOMAIN):
            return negative_answer(reply, zone)
        return reply.pack()
    reply.header.rcode = RCODE.REFUSED
    return reply.pack()


class LimitedThreads(socketserver.ThreadingMixIn):
    daemon_threads = True
    limit = threading.BoundedSemaphore(32)

    def process_request(self, request, client_address):
        if not self.limit.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.limit.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.limit.release()


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        try:
            sock.sendto(answer(packet), self.client_address)
        except Exception:
            logging.exception("Invalid UDP DNS request")


class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(5)
            header = self.request.recv(2, socket.MSG_WAITALL)
            if len(header) != 2:
                return
            size = struct.unpack("!H", header)[0]
            packet = self.request.recv(size, socket.MSG_WAITALL)
            if len(packet) == size:
                response = answer(packet)
                self.request.sendall(struct.pack("!H", len(response)) + response)
        except Exception:
            logging.exception("Invalid TCP DNS request")


class UDPServer(LimitedThreads, socketserver.UDPServer):
    allow_reuse_address = True


class TCPServer(LimitedThreads, socketserver.TCPServer):
    allow_reuse_address = True


if __name__ == "__main__":
    # Find the source address of the public default route. Cloud public IPs can
    # be NATed and are not necessarily assigned to the instance itself.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(("1.1.1.1", 53))
        default_address = probe.getsockname()[0]
    addresses = os.environ.get("MESH_DNS_LISTEN", default_address).split(",")
    port = int(os.environ.get("MESH_DNS_PORT", "53"))
    with contextlib.ExitStack() as stack:
        servers = [
            stack.enter_context(server((address, port), handler))
            for address in addresses
            for server, handler in ((UDPServer, UDP), (TCPServer, TCP))
        ]
        for server in servers[:-1]:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        servers[-1].serve_forever()
