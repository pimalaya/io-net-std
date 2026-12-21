---
cairn: tasks
change: the-failed-connect-names-its-peer
---

# Tasks

- [x] src/connect.rs: `NetConnectError`, `NetConnectPeer`, the proxies named by `net_connect`.
- [x] src/open.rs: the targets named, the address logged at debug when the connect timeout passes.
- [x] src/proxy.rs: the two handshake messages, `host_unbracketed` shared by the three readers of a bracketed literal.
- [x] tests/unreachable.rs: refused directly and through each proxy kind, unresolved name, no credential shown, IPv6 literal, failed TLS handshake; all but the last fail on the code before.
- [x] Spec (net, proxy), CHANGELOG, log.
- [ ] io-net, next major: a variant carrying a source for a deadline passing (see Gap), if the owner wants it.
