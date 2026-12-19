<p align="center">
  <img src="assets/logo.svg" width="128" height="128" alt="mesh-dns logo: a smiling white resolver node linked to four peer nodes">
</p>

<h1 align="center">mesh-dns</h1>

<p align="center">
Authoritative DNS for mesh peer aliases, backed by each host's local
Tailscale and NetBird resolvers.
</p>

## Features

- **Stable names per mesh**: `<host>.ts.<domain>` and `<host>.nb.<domain>`
  resolve through the local Tailscale and NetBird resolvers, whatever the
  MagicDNS suffix of the tailnet or the NetBird network is.
- **Alias normalization**: a peer re-registered as `node-7-1` still answers
  as `node-7`; a name two peers normalize to is left to the peer servers.
- **`vpn` failover**: `<host>.vpn.<domain>` is a CNAME to the mesh that
  reaches the host, checked with a ping, NetBird first. The answer carries
  the target's addresses too, so forwarders that do not chase CNAMEs
  (dnsmasq, AdGuard Home) get a usable answer.
- **Peer servers**: when a server has no answer, it asks the other mesh DNS
  servers once, with a marked query they never forward again.
- **ACME delegation**: `_acme-challenge` names are CNAMEs into
  `<mesh>-acme.<domain>`, where DNS-01 challenges are written.
- **Small footprint**: one static binary, about 1 MB of RAM; builds for
  OpenWrt on armv7 with Nix.

## Install

```nix
# flake.nix
inputs.mesh-dns.url = "github:pschmitt/mesh-dns";

# The service runs the binary with its configuration in the environment.
ExecStart = lib.getExe inputs.mesh-dns.packages.${system}.default;
```

The static OpenWrt binary is `packages.<system>.mesh-dns-armv7`. See
[docs/configuration.md](docs/configuration.md) for the environment variables.

## Quick start

```sh
mesh-dns --version                                   # or: mesh-dns version
export MESH_DNS_DOMAIN=example.com                   # zones: ts., nb., vpn.example.com
export MESH_DNS_LISTEN=127.0.0.1 MESH_DNS_PORT=15553 # where to listen
export TAILSCALE_BIN=$(command -v tailscale)         # status --json for the suffix
export NETBIRD_BIN=$(command -v netbird)
export PING_BIN=$(command -v ping)                   # probes for vpn. names
mesh-dns &
dig -p 15553 @127.0.0.1 myhost.ts.example.com A      # forwarded to the tailnet
```

Delegate the three zones to the servers in `MESH_DNS_SERVERS` to use the
names everywhere.

## Documentation

| Topic                                         |                                                        |
| --------------------------------------------- | ------------------------------------------------------ |
| [Configuration](docs/configuration.md)        | Environment variables and their defaults               |
| [Testing](docs/testing.md)                    | The golden test and how to update it                   |

## License

[GPL-3.0-only](LICENSE)
