# Testing

`nix flake check` runs the unit tests, clippy, rustfmt and the golden test.

## Golden test

`tests/golden/run.py` starts the binary in a fake environment: fake
`tailscale` and `netbird` CLIs, fake mesh resolvers, fake peer servers
(authoritative, non-authoritative, silent and refusing) and a fake `ping`.
It sends a fixed set of queries over UDP and TCP and compares each parsed
response (flags, question, answer, authority and additional records, or no
response at all) with `tests/golden/responses.json`.

```sh
nix build .#checks.x86_64-linux.golden                     # in the sandbox
python3 tests/golden/run.py --rust target/release/mesh-dns # in nix develop
```

A deliberate change in behaviour updates the golden file in the same
commit, so the review shows exactly which answers change:

```sh
python3 tests/golden/run.py --record --rust target/release/mesh-dns
```

## Origin

mesh-dns started as a Python server. The golden file was recorded from it
(`--record --reference server.py`, see the history of `reference/`), after
the Rust port matched it on all exchanges and on live queries. The only
differences at the switch were the ones that could not be observed in a
response: log wording, the DNS header `z` bit, Python dropping a request on
status JSON of the wrong type where Rust answers SERVFAIL, and the startup
probe for the default route, which Rust only makes when `MESH_DNS_LISTEN` is
unset.
