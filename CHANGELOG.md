# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Added `NetHostStd::datagram_buffers`, the receive and send buffer sizes in bytes of each datagram socket `bind` opens from then on (`SO_RCVBUF`, `SO_SNDBUF`), `None` keeping the system's. A size the system refuses fails the bind; one it caps (Linux: `net.core.rmem_max`, `wmem_max`) is kept capped. The setting sits on the host, next to `profile_add`, so `NetView` is unchanged. The crate now depends on `socket2`.

- Added the answer to io-net's `NetWait`, previously refused as `Unsupported`: `NetHostStd::wait` watches the datagram sockets and streams (plain, TLS, Unix-domain) of a wait on a poller (the `polling` crate) against its deadline, and ends at the first datagram (whole, from its peer), the first stream bytes, a notification or the deadline. Datagrams a wait's `NetFilter` refuses are dropped, and plaintext a TLS session already decrypted ends the wait at once.

  `NetHostStd::notifier` gives a cloneable `Send + Sync` `wait::NetNotifier` whose `notify` ends the pending wait, or the next one, with `NetWoken::Notified`. Deadlines and each wake's clock are io-time-std's `now()`, the one process-wide clock, so the net and time hosts agree: the crate now depends on io-time-std and `polling`.

- Added the blocking std host of the io-net requests, carved out of io-free-hosts' `net` and `tls` modules: `NetHostStd`, its view, profiles, proxies, connect front and TLS settings, behaviour unchanged.

  The crate is the net module itself: a catalogue names `net: io_net_std;`, the root exporting `Module<'a>` (`NetHostStd`) and `Slot` (`io_net::NetSlot`). Paths `io_free_hosts::net::std` become `io_net_std` (`NetHostStd`, `NetProfileAddError`), `io_free_hosts::net::view` becomes `io_net_std::view`, `io_free_hosts::net::proxy` becomes `io_net_std::proxy`, `io_free_hosts::net::connect` becomes `io_net_std::connect`, and `io_free_hosts::tls` becomes `io_net_std::tls`.

  The features are the TLS providers alone, as in io-free-hosts: `rustls-ring` (default), `rustls-aws`, `native-tls` and `vendored`. The `net`, `std` and `env` features are gone: the crate is the net domain's std host, and its front asks io-env's `EnvGet`, so a catalogue names an env module beside it (io-env-std).

- Added public access to the provider configurations built from the TLS settings, for the net hosts of other runtimes: `tls::tls_provider`, `tls::rustls::client_config` and `server_config`, `tls::native_tls::connector_builder` and `acceptor`. These return rustls and native-tls types, so a major release of either is a major release of this crate (as `TlsError`, holding their errors, already made it). `client_config` and `server_config` install their crypto provider as the process default when none is.

### Changed

- A connection that fails names what it tried to reach, one level above its cause, in the words of pimalaya-stream 0.4: `connect HOST:PORT`, or `connect socks5 proxy HOST:PORT` and `connect http proxy HOST:PORT` when the proxy is the one down. The level is the new `connect::NetConnectError`, inside an `io::Error` of the cause's kind, so the kind reads as before. A connect timeout stays `NetError::TimedOut`, its address logged at debug.

- A proxy refusing the target reads `socks5 handshake to HOST:PORT` or `http connect to HOST:PORT`, where it read `SOCKS5 handshake to HOST:PORT failed` and `HTTP proxy tunnel to HOST:PORT failed`.

- Datagram sockets are non-blocking for their whole life and stay registered in the host's poller while waits name them, re-armed only after an event, so a datagram waiting in a queue costs one syscall instead of about ten (queued datagrams on loopback: 335000 to 575000 per second). A wait tries the datagram sockets it names before polling. `send_to` on a full send buffer waits for writability on the poller, for the write timeout at most, then answers `TimedOut`.

- The host no longer removes a stream's read buffer when it answers its close: the pump forgets it as it hands the close out (io-free's `App::close` is gone).

- Changed the causes `proxy::NetProxyError` wraps to `Arc<dyn Error + Send + Sync>`, so a release of io-http or io-socks is not one of this crate: `source` still gives them, `downcast_ref` still tells their type.
