# Configuration

mesh-dns reads its configuration from the environment.

| Variable           | Default                                    | Meaning                                                                                  |
| ------------------ | ------------------------------------------ | ---------------------------------------------------------------------------------------- |
| `MESH_DNS_DOMAIN`  | required                                   | The domain the `ts`, `nb` and `vpn` zones live under                                     |
| `MESH_DNS_SERVERS` | `ns1.<domain>,ns2.<domain>`                | Name servers for the NS records; the first one is the SOA primary                        |
| `MESH_DNS_PEERS`   | empty (falls back to `MESH_DNS_PEER`)      | Other mesh DNS servers, `host[:port]`, asked once when this one has no answer            |
| `MESH_DNS_LISTEN`  | source addresses of the default routes     | Comma-separated addresses to listen on (UDP and TCP); an empty entry listens on all IPv4 |
| `MESH_DNS_PORT`    | `53`                                       | Listening port                                                                           |
| `TAILSCALE_BIN`    | required                                   | `tailscale` binary, run as `status --json` once a minute                                 |
| `TAILSCALE_DNS`    | `100.100.100.100`                          | Tailscale resolver, `host[:port]`                                                        |
| `NETBIRD_BIN`      | required                                   | `netbird` binary, run as `status --json` once a minute                                   |
| `NETBIRD_DNS`      | `127.0.0.20`                               | NetBird resolver, `host[:port]`                                                          |
| `PING_BIN`         | required for `vpn` names                   | `ping` binary used to pick the mesh that reaches a host                                  |

Without `MESH_DNS_LISTEN`, mesh-dns listens on the source address of the
IPv4 default route and, when the host has one, of the IPv6 default route. It
checks both once at startup.

Timeouts are fixed: 5 s for the status commands, 3 s for the mesh
resolvers, 2 s per peer (6 s for `vpn` names) and 8 s for all peers of one
query. A peer that fails is skipped for 30 s.
