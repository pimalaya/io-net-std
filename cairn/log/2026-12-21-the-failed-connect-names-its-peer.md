---
cairn: log
change: the-failed-connect-names-its-peer
landed: 2026-12-21
---

# A failed connect names its peer

`NetHostStd` and `net_connect` name what a failed connection tried to reach, in the words of pimalaya-stream 0.4.1: `connect HOST:PORT`, `connect socks5 proxy HOST:PORT`, `connect http proxy HOST:PORT`, the cause under it. The type is `connect::NetConnectError`, inside an `io::Error` of the cause's kind. A proxy refusing the target reads `socks5 handshake to HOST:PORT` or `http connect to HOST:PORT`.

Not named: a connect reaching the connect timeout, answered `NetError::TimedOut`, which holds no source; the host logs the address at debug. The option left is a carrying variant in io-net's next major release.

Tests: tests/unreachable.rs new with 5, 4 of them failing on the code before; lib 58 to 60.
