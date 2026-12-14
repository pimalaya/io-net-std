# Contributing guide

Thank you for investing your time in contributing to io-net-std.

Whether you are a human or an AI agent, read these in order before touching the code:

1. the [Pimalaya README](https://github.com/pimalaya) for what the project is and how its repositories stack;
2. the [Pimalaya CONTRIBUTING](https://github.com/pimalaya/.github/blob/master/CONTRIBUTING.md) guide, which chains to the shared architecture and guidelines;
3. the inline header documentation, starting with src/lib.rs: it is the architecture document of this crate, io-net's src/lib.rs the one of the requests it answers, and io-free's src/lib.rs the one of the core they plug into;
4. the [cairn/](./cairn) folder for the development history and living plans (the Cairn convention: spec/, changes/, log/).

Everything below documents only what differs from the Pimalaya standards.

## Cairn

This repository follows [Cairn](https://github.com/pimalaya/cairn): a living spec, reviewable change proposals and a dated log, kept next to the code. Non-trivial work starts with a change folder under cairn/changes, and nothing behavioural is done until its delta is folded into cairn/spec and an entry is appended to cairn/log. The activation stanza is [AGENTS.md](./AGENTS.md).

Every application on io-free asking the network runs this host, and the net hosts of other runtimes build on its view, proxies, connect front and TLS settings: name the consumers a change moves in the proposal.

## Deliberately std

The host performs I/O on std's blocking sockets, so the no_std layer checks of the org guide do not apply. No feature names a domain or a runtime: the crate is the net domain's std host. The features pick the TLS provider, and each set builds and passes its suite on its own; `script` adds the scripted network for tests, whose suite (tests/script.rs) runs with it on:

```sh
cargo test                                                  # rustls-ring (default)
cargo test --no-default-features --features rustls-aws
cargo test --no-default-features --features native-tls
cargo test --no-default-features                            # no provider: TLS refused
cargo test --features script --test script                  # the scripted network
cargo test --all-features                                   # vendored builds OpenSSL
```

The suites needing a rustls server (tests/client.rs, tests/module.rs, tests/net.rs) run under `rustls-ring`; the Native TLS cases of tests/net.rs need `native-tls` beside it.

## Live proxies

tests/proxy.rs runs the net module through real SOCKS5 and HTTP `CONNECT` proxies spawned in Docker by tests/proxy.sh, on loopback ports. Its tests are ignored by default:

```sh
./tests/proxy.sh up
cargo test --test proxy -- --ignored
./tests/proxy.sh down
```

## Coverage

The suite aims at full line coverage, measured with tarpaulin from the devshell; .tarpaulin.toml keeps cairn/ out of the figure:

```sh
cargo tarpaulin --all-features --engine llvm --out Stdout
```
