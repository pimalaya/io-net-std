---
cairn: change
id: the-failed-connect-names-its-peer
status: landed
created: 2026-12-21
---

# The failed connect names its peer

## Why

Himalaya v3.0.0, Cardamum v1.0.0 and Calendula v1.0.0 connected through pimalaya-stream 0.4.1, whose errors named what they tried to reach: `connect 127.0.0.1:1`, `connect socks5 proxy 127.0.0.1:1`, `connect http proxy 127.0.0.1:1`, the system's error under it. Here the system's error came alone (`Network request failed`, then `Connection refused (os error 111)`), so a dead proxy read as the provider being down. The reworded chain was accepted on 2026-12-06 while it still ended in the address.

## What

- `connect::NetConnectError` names the peer (the target, a SOCKS5 proxy or an HTTP proxy), its host and port, in the words of pimalaya-stream 0.4.1, with the cause as its source.
- `NetHostStd` names the target of a TCP connect that is refused, unreachable, given up by the system, or whose name does not resolve. `net_connect` puts the proxy in place of the target when it was opening one, so the peer is one level of the chain, never two.
- The error sits inside an `io::Error` of the cause's kind, so a caller downcasting the source of `NetError::Failed` reads the same kind as before. `raw_os_error` is now read one level lower.
- A proxy refusing the target reads `socks5 handshake to HOST:PORT` or `http connect to HOST:PORT`, where it read `SOCKS5 handshake to HOST:PORT failed` and `HTTP proxy tunnel to HOST:PORT failed`.
- An IPv6 literal is shown without its brackets, as pimalaya-stream showed a target.

Consumers moved: every application on this host shows one level more when a connection fails.

## Not

- A failed TLS handshake names no address: pimalaya-stream named none there, nor for a Unix-domain socket.
- A host of another runtime names its targets itself, through `NetConnectError::target`; its proxies are named by `net_connect`.

## Gap

A TCP connect that reaches the connect timeout of its profile answers `NetError::TimedOut`, a variant with no source, so the address is in no level of its chain. pimalaya-stream had no such timeout: it waited for the system's, then named the address. Callers match the variant, so it is kept as it is, and the host logs the address at debug when the timeout passes. Naming it needs a variant of io-net's `NetError` carrying a source for a deadline passing, an option for io-net's next major release, as every caller matching `TimedOut` would follow.
