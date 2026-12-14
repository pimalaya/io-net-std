# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Added the blocking std host of the io-net requests, carved out of io-free-hosts' `net` and `tls` modules: `NetHostStd`, its view, profiles, proxies, connect front and TLS settings, behaviour unchanged.

  The crate is the net module itself: a catalogue names `net: io_net_std;`, the root exporting `Module<'a>` (`NetHostStd`) and `Slot` (`io_net::NetSlot`). Paths `io_free_hosts::net::std` become `io_net_std` (`NetHostStd`, `NetProfileAddError`), `io_free_hosts::net::view` becomes `io_net_std::view`, `io_free_hosts::net::proxy` becomes `io_net_std::proxy`, `io_free_hosts::net::connect` becomes `io_net_std::connect`, and `io_free_hosts::tls` becomes `io_net_std::tls`.

  The features are the TLS providers alone, as in io-free-hosts: `rustls-ring` (default), `rustls-aws`, `native-tls` and `vendored`. The `net`, `std` and `env` features are gone: the crate is the net domain's std host, and its front asks io-env's `EnvGet`, so a catalogue names an env module beside it (io-env-std).

- Added public access to the provider configurations built from the TLS settings, for the net hosts of other runtimes: `tls::tls_provider`, `tls::rustls::client_config` and `server_config`, `tls::native_tls::connector_builder` and `acceptor`. These return rustls and native-tls types, so a major release of either is a major release of this crate (as `TlsError`, holding their errors, already made it). `client_config` and `server_config` install their crypto provider as the process default when none is.

- Added the `script` feature and its `script` module: `NetScript`, an in-memory network answering every io-net request from a script and recording them, for the tests of the crates on io-net (GUIDELINES tests-002). It is the net module of a test catalogue (`net: io_net_std::script;`, built from the script itself) and a value an application's own net module holds beside `NetHostStd`, whose request methods it shares. Each connection plays its scripted steps (`NetScriptStep`: a reply, a close, a reset, an end, a read or write failure, a hang), then the shared steps, then a responder, else its stream ends; a zero-timeout read sees only what the server did while idle; peers route connections by host or host and port; `events`, `connections`, `requests` and `left` tell what happened. No new dependency.

### Changed

- The host no longer removes a stream's read buffer when it answers its close: the pump forgets it as it hands the close out (io-free's `App::close` is gone).
