#!/usr/bin/env python3
"""Golden test: the Rust binary answers a fixed set of queries in a fake
environment (fake tailscale and netbird CLIs, mesh resolvers, peers and
ping), and every response must match responses.json next to this script.

The golden file was recorded from the Python implementation the Rust one
replaced (`--record --reference server.py`, see docs/testing.md). A change
in behaviour shows up as a change of that file in review.

Usage: run.py --rust target/release/mesh-dns [--golden FILE]

Needs dnslib. Prints the number of exchanges compared and the differences,
and exits non-zero when there is any difference.
"""

import argparse
import contextlib
import json
import os
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from dnslib import (
    A,
    AAAA,
    CNAME,
    EDNS0,
    EDNSOption,
    QTYPE,
    RCODE,
    RR,
    TXT,
    DNSHeader,
    DNSQuestion,
    DNSRecord,
)

DOMAIN = "mesh.example"
TS_SUFFIX = "tail.example.ts.net"
NB_SUFFIX = "nb.example"
PEER_MARKER = EDNSOption(65001, b"mesh-dns-peer-v1")
CLIENT_TIMEOUT = 20


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        port = udp.getsockname()[1]
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        try:
            tcp.bind(("127.0.0.1", port))
        except OSError:
            return free_port()
    return port


class FakeDNS:
    """A UDP DNS server whose answers come from `respond(request)`, which
    returns a DNSRecord, or None to stay silent."""

    def __init__(self, respond):
        self.respond = respond
        self.port = free_port()
        fake = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                packet, sock = self.request
                request = DNSRecord.parse(packet)
                reply = fake.respond(request)
                if reply is not None:
                    sock.sendto(reply.pack(), self.client_address)

        class Server(socketserver.ThreadingMixIn, socketserver.UDPServer):
            daemon_threads = True
            allow_reuse_address = True

        self.server = Server(("127.0.0.1", self.port), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def address(self):
        return f"127.0.0.1:{self.port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def records_resolver(records, rcodes=None):
    """Answers from `records`: {(name, qtype): [(rtype, rdata, ttl), ...]}.
    Names not listed get NXDOMAIN unless `rcodes` says otherwise."""

    def respond(request):
        name = str(request.q.qname).lower().rstrip(".")
        reply = request.reply()
        entries = records.get((name, QTYPE[request.q.qtype]))
        if entries is None and (rcodes or {}).get(name) is not None:
            reply.header.rcode = rcodes[name]
            return reply
        if entries is None:
            known = any(key[0] == name for key in records)
            reply.header.rcode = RCODE.NOERROR if known else RCODE.NXDOMAIN
            return reply
        for rtype, rdata, ttl in entries:
            reply.add_answer(RR(request.q.qname, getattr(QTYPE, rtype), rdata=rdata, ttl=ttl))
        return reply

    return respond


def peer(authoritative, positives, silent=False, rcode=RCODE.NXDOMAIN, delay=0, zones=None):
    """A fake mesh DNS peer: `positives` maps a lowercase name to records.
    With `zones`, it answers SERVFAIL outside those zone labels."""

    def respond(request):
        if silent:
            return None
        time.sleep(delay)
        if zones is not None:
            name = str(request.q.qname).lower().rstrip(".")
            if not any(name.endswith(f".{zone}.{DOMAIN}") for zone in zones):
                reply = request.reply(ra=0, aa=1)
                reply.header.rcode = RCODE.SERVFAIL
                return reply
        name = str(request.q.qname).lower().rstrip(".")
        reply = request.reply(ra=0, aa=1 if authoritative else 0)
        if name in positives:
            for rtype, rdata in positives[name]:
                reply.add_answer(RR(request.q.qname, getattr(QTYPE, rtype), rdata=rdata, ttl=45))
        else:
            reply.header.rcode = rcode
        return reply

    return respond


TS_STATUS = {
    "BackendState": "Running",
    "CurrentTailnet": {"MagicDNSSuffix": TS_SUFFIX + "."},
    "Self": {"DNSName": f"gw.{TS_SUFFIX}.", "TailscaleIPs": ["100.64.0.1", "fd7a::1"]},
    "Peer": {
        "a": {"DNSName": f"node-10.{TS_SUFFIX}.", "TailscaleIPs": ["100.64.0.2"]},
        "b": {"DNSName": f"pc4-2.{TS_SUFFIX}.", "TailscaleIPs": ["100.64.0.3", "fd7a::3"]},
        "c": {"DNSName": f"box1-1.{TS_SUFFIX}.", "TailscaleIPs": ["100.64.0.4"]},
        "d": {"DNSName": f"box1-2.{TS_SUFFIX}.", "TailscaleIPs": ["100.64.0.5"]},
        "e": {"DNSName": f"github-runner-7.{TS_SUFFIX}.", "TailscaleIPs": ["100.64.0.6"]},
        "f": {"DNSName": f"gone.{TS_SUFFIX}."},
    },
}

NB_STATUS = {
    "fqdn": f"gw.{NB_SUFFIX}",
    "netbirdIpv6": "fd00::1/64",
    "peers": {
        "details": [
            {"fqdn": f"node-10.{NB_SUFFIX}", "netbirdIpv6": "fd00::2/64"},
            {"fqdn": f"pc4.{NB_SUFFIX}", "netbirdIpv6": ""},
            {"fqdn": f"nbonly.{NB_SUFFIX}"},
        ]
    },
}

TS_RECORDS = {
    (f"gw.{TS_SUFFIX}", "A"): [("A", A("100.64.0.1"), 300)],
    (f"node-10.{TS_SUFFIX}", "A"): [("A", A("100.64.0.2"), 30)],
    (f"pc4-2.{TS_SUFFIX}", "A"): [("A", A("100.64.0.3"), 600)],
    (f"pc4-2.{TS_SUFFIX}", "AAAA"): [("AAAA", AAAA("fd7a::3"), 600)],
    (f"multi.{TS_SUFFIX}", "A"): [
        ("CNAME", CNAME(f"gw.{TS_SUFFIX}."), 60),
        ("A", A("100.64.0.7"), 20),
        ("A", A("100.64.0.8"), 90),
    ],
}
TS_RECORDS[(f"many.{TS_SUFFIX}", "A")] = [
    ("A", A(f"100.64.1.{index}"), 60) for index in range(1, 41)
]
TS_RCODES = {f"srvfail.{TS_SUFFIX}": RCODE.SERVFAIL}

NB_RECORDS = {
    (f"gw.{NB_SUFFIX}", "A"): [("A", A("100.100.0.1"), 300)],
    (f"node-10.{NB_SUFFIX}", "A"): [("A", A("100.100.0.2"), 300)],
    (f"nbonly.{NB_SUFFIX}", "A"): [("A", A("100.100.0.9"), 300)],
}

PEER_POSITIVES = {
    f"remote.ts.{DOMAIN}": [("A", A("10.9.9.9"))],
    f"faraway.vpn.{DOMAIN}": [("CNAME", CNAME(f"faraway.nb.{DOMAIN}."))],
    f"node-10.ts.{DOMAIN}": [("AAAA", AAAA("fd99::10"))],
}


def query(
    name,
    qtype="A",
    rd=1,
    cd=0,
    opcode=0,
    marked=False,
    tcp=False,
    questions=None,
    max_seconds=None,
):
    record = DNSRecord.question(name, qtype)
    record.header.rd = rd
    record.header.cd = cd
    record.header.opcode = opcode
    if marked:
        record.add_ar(EDNS0(udp_len=1232, opts=[PEER_MARKER]))
    if questions is not None:
        record.questions = [DNSQuestion(n, getattr(QTYPE, t)) for n, t in questions]
        record.set_header_qa()
    label = f"{name} {qtype}" + (" rd=0" if not rd else "") + (" cd" if cd else "")
    label += f" opcode={opcode}" if opcode else ""
    label += " marked" if marked else ""
    label += " tcp" if tcp else ""
    if questions is not None:
        label = f"{len(questions)} questions"
    return label, record.pack(), tcp, max_seconds


def raw(label, packet, tcp=False):
    return label, packet, tcp, None


def d(name):
    return f"{name}.{DOMAIN}"


BASE_QUERIES = [
    query(d("ts"), "SOA"),
    query(d("ts"), "NS"),
    query(d("ts"), "ANY"),
    query(d("ts"), "A"),
    query(d("nb"), "TXT"),
    query(d("vpn"), "SOA"),
    query(d("vpn"), "ANY", tcp=True),
    query(DOMAIN, "A"),
    query("example.com", "A"),
    query(d("gw.ts"), "A"),
    query(d("gw.ts"), "AAAA"),
    query(d("gw.ts"), "TXT"),
    query(d("gw.ts"), "MX", tcp=True),
    query(d("TuRRis.TS"), "A"),
    query(d("gw.ts"), "A", rd=0),
    query(d("gw.ts"), "A", cd=1),
    query(d("gw.ts"), "A", opcode=2),
    query(d("gw.ts"), "A", tcp=True),
    query(d("a.b.gw.ts"), "A"),
    query(d("node-10.ts"), "A"),
    query(d("node-10.ts"), "AAAA"),
    query(d("pc4.ts"), "A"),
    query(d("pc4-2.ts"), "AAAA"),
    query(d("box1.ts"), "A"),
    query(d("github-runner-7.ts"), "A"),
    query(d("github-runner-7.ts"), "TXT"),
    query(d("bad_label.ts"), "A"),
    query(d("-dash.ts"), "A"),
    query(d("a" * 63 + ".ts"), "A"),
    query(d("_acme-challenge.gw.ts"), "TXT"),
    query(d("_acme-challenge.x.vpn"), "TXT"),
    query(d("unknown.ts"), "A"),
    query(d("remote.ts"), "A"),
    query(d("remote.ts"), "A", marked=True),
    query(d("srvfail.ts"), "A"),
    query(d("multi.ts"), "A"),
    # 40 addresses: more than 512 bytes, less than 1232.
    query(d("many.ts"), "A"),
    query(d("many.ts"), "A", tcp=True),
    query(d("many.ts"), "A", marked=True),
    query(d("node-10.nb"), "A"),
    query(d("node-10.nb"), "AAAA"),
    query(d("pc4.nb"), "AAAA"),
    query(d("pc4.vpn"), "A"),
    query(d("pc4.vpn"), "AAAA"),
    query(d("gw.vpn"), "A"),
    query(d("nbonly.vpn"), "A"),
    query(d("faraway.vpn"), "A"),
    query(d("faraway.vpn"), "A", marked=True),
    query(d("nothing.vpn"), "A", tcp=True),
    query(d("github-runner-7.vpn"), "A"),
    query("x", questions=[(d("gw.ts"), "A"), (d("pc4.ts"), "A")]),
    query("x", questions=[]),
    raw("garbage", b"\x12\x34garbage"),
    raw("garbage tcp", b"\x12\x34garbage", tcp=True),
]

SCENARIOS = [
    {
        # A peer that answers, but slowly, is never backed off. A vpn name
        # nobody has must cost one round of peer queries, not one per
        # internal lookup.
        "name": "slow peer",
        "ts_status": TS_STATUS,
        "nb_status": NB_STATUS,
        "ping_ok": [],
        "peers": ["slow"],
        "queries": [
            query(d("nothing.vpn"), "A", max_seconds=4),
            query(d("remote.ts"), "A"),
        ],
    },
    {
        "name": "healthy",
        "ts_status": TS_STATUS,
        "nb_status": NB_STATUS,
        "ping_ok": ["100.64.0.3", "100.100.0.9"],
        "peers": ["authoritative", "non-authoritative"],
        "queries": BASE_QUERIES,
    },
    {
        "name": "vpn cache and repeats",
        "ts_status": TS_STATUS,
        "nb_status": NB_STATUS,
        "ping_ok": ["100.64.0.3"],
        "peers": ["authoritative"],
        "queries": [query(d("pc4.vpn"), "A")] * 2 + [query(d("gw.ts"), "A")] * 2,
    },
    {
        "name": "tailscale cli fails",
        "ts_status": None,
        "nb_status": NB_STATUS,
        "ping_ok": [],
        "peers": ["authoritative"],
        "queries": [
            query(d("gw.ts"), "A"),
            query(d("remote.ts"), "A"),
            query(d("gw.ts"), "A", marked=True),
            query(d("gw.vpn"), "A"),
        ],
    },
    {
        "name": "tailscale stopped",
        "ts_status": {**TS_STATUS, "BackendState": "Stopped"},
        "nb_status": NB_STATUS,
        "ping_ok": [],
        "peers": [],
        "queries": [query(d("gw.ts"), "A"), query(d("node-10.vpn"), "A")],
    },
    {
        # Local lookups fail, but a peer knows the name does not exist.
        "name": "tailscale stopped, peers answer",
        "ts_status": {**TS_STATUS, "BackendState": "Stopped"},
        "nb_status": NB_STATUS,
        "ping_ok": [],
        "peers": ["authoritative"],
        "queries": [query(d("nope.vpn"), "A"), query(d("faraway.vpn"), "A")],
    },
    {
        # Each server sees part of the meshes: Tailscale fails here, and the
        # peer only knows that the name does not exist in the ts zone. The
        # vpn answer combines both views.
        "name": "partial views",
        "ts_status": {**TS_STATUS, "BackendState": "Stopped"},
        "nb_status": NB_STATUS,
        "ping_ok": [],
        "peers": ["authoritative-ts-only"],
        "queries": [query(d("nope.vpn"), "A")],
    },
    {
        "name": "invalid netbird suffix",
        "ts_status": TS_STATUS,
        "nb_status": {**NB_STATUS, "fqdn": "gw.bad_suffix"},
        "ping_ok": [],
        "peers": [],
        "queries": [query(d("gw.nb"), "A"), query(d("gw.vpn"), "A")],
    },
    {
        "name": "netbird fqdn without domain",
        "ts_status": TS_STATUS,
        "nb_status": {**NB_STATUS, "fqdn": "gw."},
        "ping_ok": [],
        "peers": [],
        "queries": [query(d("gw.nb"), "A")],
    },
    {
        "name": "missing status keys",
        "ts_status": {"BackendState": "Running"},
        "nb_status": {"fqdn": f"gw.{NB_SUFFIX}"},
        "ping_ok": [],
        "peers": [],
        "queries": [query(d("gw.ts"), "A"), query(d("gw.nb"), "AAAA")],
    },
    {
        "name": "unreachable peers",
        "ts_status": TS_STATUS,
        "nb_status": NB_STATUS,
        "ping_ok": [],
        "peers": ["silent", "refused"],
        "queries": [
            query(d("unknown.ts"), "A"),
            query(d("unknown.ts"), "AAAA"),
            query(d("nothing.vpn"), "A"),
        ],
    },
]


@contextlib.contextmanager
def environment(scenario, workdir, commands):
    """Starts the fakes and the servers in `commands` (name → a function
    taking the work directory and returning the command line); yields their
    ports."""
    workdir = Path(workdir)
    fakes = []
    ts_upstream = FakeDNS(records_resolver(TS_RECORDS, TS_RCODES))
    nb_upstream = FakeDNS(records_resolver(NB_RECORDS))
    fakes += [ts_upstream, nb_upstream]
    peers = []
    for kind in scenario["peers"]:
        if kind == "refused":
            peers.append(f"127.0.0.1:{free_port()}")
            continue
        fake = FakeDNS(
            peer(
                authoritative=kind != "non-authoritative",
                positives=PEER_POSITIVES,
                silent=kind == "silent",
                rcode=RCODE.SERVFAIL if kind == "non-authoritative" else RCODE.NXDOMAIN,
                delay=1.5 if kind == "slow" else 0,
                zones=["ts"] if kind == "authoritative-ts-only" else None,
            )
        )
        fakes.append(fake)
        peers.append(fake.address)

    for mesh in ("ts", "nb"):
        status = scenario[f"{mesh}_status"]
        (workdir / f"{mesh}.json").write_text(json.dumps(status) if status is not None else "")
        (workdir / f"{mesh}.rc").write_text("1" if status is None else "0")
        cli = workdir / f"{mesh}-cli"
        cli.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            f"sys.stdout.write(open({str(workdir / (mesh + '.json'))!r}).read())\n"
            f"sys.exit(int(open({str(workdir / (mesh + '.rc'))!r}).read()))\n"
        )
        cli.chmod(0o755)
    (workdir / "ping-ok").write_text("\n".join(scenario["ping_ok"]))
    ping = workdir / "ping"
    ping.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        f"ok = open({str(workdir / 'ping-ok')!r}).read().split()\n"
        "sys.exit(0 if sys.argv[-1] in ok else 1)\n"
    )
    ping.chmod(0o755)


    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
        "PYTHONUNBUFFERED": "1",
        "MESH_DNS_DOMAIN": DOMAIN,
        "MESH_DNS_PEERS": ",".join(peers),
        "MESH_DNS_SERVERS": f"ns1.{DOMAIN},ns2.{DOMAIN}",
        "MESH_DNS_LISTEN": "127.0.0.1",
        "TAILSCALE_BIN": str(workdir / "ts-cli"),
        "NETBIRD_BIN": str(workdir / "nb-cli"),
        "TAILSCALE_DNS": ts_upstream.address,
        "NETBIRD_DNS": nb_upstream.address,
        "PING_BIN": str(ping),
    }
    ports = {name: free_port() for name in commands}
    processes = []
    logs = {}
    try:
        for name, command in commands.items():
            logs[name] = open(workdir / f"{name}.log", "w")
            processes.append(
                subprocess.Popen(
                    command(workdir),
                    env={**env, "MESH_DNS_PORT": str(ports[name])},
                    stdout=logs[name],
                    stderr=subprocess.STDOUT,
                )
            )
        for name, port in ports.items():
            wait_listening(port, name, workdir)
        yield ports
    finally:
        for process in processes:
            process.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=5)
        for log in logs.values():
            log.close()
        for fake in fakes:
            fake.close()


def wait_listening(port, name, workdir):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        with contextlib.suppress(OSError):
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        time.sleep(0.1)
    log = (Path(workdir) / f"{name}.log").read_text()
    raise SystemExit(f"{name} server did not start:\n{log}")


def exchange(port, packet, tcp):
    """The parsed response, None for no response."""
    try:
        if tcp:
            with socket.create_connection(("127.0.0.1", port), timeout=CLIENT_TIMEOUT) as sock:
                sock.sendall(struct.pack("!H", len(packet)) + packet)
                header = recv_exact(sock, 2)
                if len(header) < 2:
                    return None
                body = recv_exact(sock, struct.unpack("!H", header)[0])
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(CLIENT_TIMEOUT)
                sock.sendto(packet, ("127.0.0.1", port))
                body, _ = sock.recvfrom(65535)
    except (socket.timeout, ConnectionError):
        return None
    return normalize(DNSRecord.parse(body))


def recv_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def normalize(record):
    header = record.header
    flags = {
        name: getattr(header, name)
        for name in ("qr", "opcode", "aa", "tc", "rd", "ra", "ad", "cd", "rcode")
    }

    def rdata(rr):
        # An OPT record's data is its list of options.
        if rr.rtype == QTYPE.OPT:
            return [(option.code, option.data.hex()) for option in rr.rdata]
        return rr.rdata.toZone()

    def rrs(section):
        return [(str(rr.rname), QTYPE.get(rr.rtype), rr.rclass, rr.ttl, rdata(rr)) for rr in section]

    return {
        "flags": flags,
        "questions": [(str(q.qname), QTYPE.get(q.qtype), q.qclass) for q in record.questions],
        "answer": rrs(record.rr),
        "authority": rrs(record.auth),
        "additional": rrs(record.ar),
    }


def reference_command(reference):
    """The Python implementation, patched as recorded in docs/testing.md:
    the Tailscale resolver address becomes configurable, and the startup
    probe for the default route targets loopback, because the build sandbox
    has no route."""

    def command(workdir):
        source = Path(reference).read_text()
        for old, new in (
            ('"100.100.100.100"', 'os.environ.get("TAILSCALE_DNS", "100.100.100.100")'),
            ('("1.1.1.1", 53)', '("127.0.0.1", 53)'),
        ):
            if source.count(old) != 1:
                raise SystemExit(f"reference: cannot find {old} to patch")
            source = source.replace(old, new)
        patched = Path(workdir) / "server.py"
        patched.write_text(source)
        return [sys.executable, str(patched)]

    return command


def timed_exchange(port, packet, tcp):
    started = time.monotonic()
    response = exchange(port, packet, tcp)
    return response, time.monotonic() - started


def run_scenarios(commands, only):
    """Yields (scenario, label, max_seconds, {name: (response, seconds)})
    for every exchange."""
    for scenario in SCENARIOS:
        if only and scenario["name"] not in only:
            continue
        with tempfile.TemporaryDirectory() as workdir:
            with environment(scenario, workdir, commands) as ports:
                for label, packet, tcp, max_seconds in scenario["queries"]:
                    with ThreadPoolExecutor(max_workers=len(ports)) as pool:
                        futures = {
                            name: pool.submit(timed_exchange, port, packet, tcp)
                            for name, port in ports.items()
                        }
                        yield scenario["name"], label, max_seconds, {
                            name: future.result() for name, future in futures.items()
                        }


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rust", help="the mesh-dns binary to check")
    parser.add_argument(
        "--golden",
        default=str(Path(__file__).resolve().parent / "responses.json"),
    )
    parser.add_argument("--record", action="store_true", help="write the golden file instead")
    parser.add_argument("--reference", help="with --record: record this server.py instead of --rust")
    parser.add_argument("--scenario", action="append", help="only run these scenarios")
    args = parser.parse_args()

    if args.record:
        if args.reference:
            commands = {"recorded": reference_command(args.reference)}
        elif args.rust:
            commands = {"recorded": lambda _: [str(args.rust)]}
        else:
            parser.error("--record needs --reference or --rust")
        golden = {}
        for scenario, label, _, responses in run_scenarios(commands, args.scenario):
            golden.setdefault(scenario, {})[label] = responses["recorded"][0]
        Path(args.golden).write_text(json.dumps(golden, indent=1, sort_keys=True) + "\n")
        print(f"recorded {sum(len(v) for v in golden.values())} exchanges to {args.golden}")
        return 0

    if not args.rust:
        parser.error("--rust is required")
    golden = json.loads(Path(args.golden).read_text())
    commands = {"rust": lambda _: [str(args.rust)]}
    compared = 0
    differences = []
    for scenario, label, max_seconds, responses in run_scenarios(commands, args.scenario):
        expected = golden.get(scenario, {}).get(label, "missing from the golden file")
        response, seconds = responses["rust"]
        actual = json.loads(json.dumps(response))
        compared += 1
        if max_seconds is not None and seconds > max_seconds:
            differences.append((scenario, label, f"an answer within {max_seconds} s", f"{seconds:.1f} s"))
            print(f"SLOW  [{scenario}] {label}: {seconds:.1f} s", flush=True)
        elif expected != actual:
            differences.append((scenario, label, expected, actual))
            print(f"DIFF  [{scenario}] {label}", flush=True)
        else:
            summary = "no response" if actual is None else RCODE.get(actual["flags"]["rcode"])
            print(f"same  [{scenario}] {label}: {summary}", flush=True)

    for scenario, label, expected, actual in differences:
        print(f"\n[{scenario}] {label}")
        print(f"  golden: {json.dumps(expected)}")
        print(f"  rust:   {json.dumps(actual)}")
    print(f"\n{compared} exchanges compared, {len(differences)} differences")
    return 1 if differences else 0


if __name__ == "__main__":
    sys.exit(main())
