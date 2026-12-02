# Parity contract: Python `server.py` → Rust `mesh-dns`

The Rust binary replaces `reference/server.py` (end state A: standalone
binary, no bindings). The port preserves behaviour. Improvements wait until
parity is proven and land as separate commits (see "Follow-ups").

## Unit of parity

One DNS exchange: a query sent over UDP or TCP to a listener, and the
response, or the absence of one. Both implementations run with the same
environment, the same fake `tailscale`/`netbird` CLIs, fake upstream
resolvers, fake peers and fake `ping`, and receive the same queries in the
same order. Each scenario starts both servers fresh, so the caches (suffix
60 s, VPN choice 30 s, peer back-off 30 s, peer address 300 s) start out
equal.

Compared fields, after parsing both responses:

- header: `qr`, `opcode`, `aa`, `tc`, `rd`, `ra`, `ad`, `cd`, `rcode`
- question section
- answer, authority and additional sections: name, type, class, TTL, rdata
- "no response" (UDP timeout or closed TCP connection)

## Acceptable differences

- Message ID of upstream and peer queries (random in both).
- Wire encoding: name compression and byte layout (responses are compared
  parsed, not byte for byte).
- The DNS header `z` bit, which the Rust DNS library does not expose.
- Log lines: wording, format and destination.
- Timing, as long as the same timeouts decide the outcome.
- Malformed packets: which byte strings count as unparseable may differ
  between dnslib and hickory-proto. Both drop a request they cannot parse.
- Malformed CLI status JSON with values of the wrong type (`null` where an
  object is expected, a list at the top level): Python raises a `TypeError`
  or `AttributeError` that escapes the handler and the request gets no
  answer. Rust answers SERVFAIL, like it does for missing keys.
- Query names with bytes outside printable ASCII: dnslib escapes them when it
  renders the name; the comparison skips such names.

## Not acceptable

Any difference in the compared fields above for well-formed queries,
including SERVFAIL vs NXDOMAIN, a missing SOA in the authority section,
different TTLs, or answering where the other drops.

## Startup

Python probes the default route (a UDP connect to 1.1.1.1) at startup even
when `MESH_DNS_LISTEN` is set, and exits when there is no route. Rust probes
only when `MESH_DNS_LISTEN` is unset. Startup is outside the unit of parity;
the harness patches the probe in its reference copy to target loopback,
because the build sandbox has no default route.

## Changed default

The `MESH_DNS_SERVERS` default names `ns1.<domain>` and `ns2.<domain>`
instead of specific hosts, in the reference copy too. Deployments set it
explicitly.

## Added configuration

- `TAILSCALE_DNS` (default `100.100.100.100`): the Tailscale resolver
  address, hardcoded in Python. Needed so the harness can run without that
  address; the harness patches the reference copy the same way.

## Measured by

`tests/differential/run.py` runs every scenario against both servers and
reports the number of exchanges compared and the number of differences.

## Follow-ups (after parity, separate commits)

- Answer as soon as one peer returns a positive answer and cap the wait for
  negative answers; `nope.vpn.<domain>` currently takes more than 10 s when
  a peer is slow.
- A peer-marked `.vpn` query still fans out to peers through the inner `nb`
  and `ts` lookups that `vpn_choice` makes. Mark those lookups too.
- Do not hold the suffix cache lock while the CLI runs.
- Answer UDP queries with TC set when the response exceeds the client's
  buffer instead of sending oversized datagrams.
- Echo EDNS in responses.
