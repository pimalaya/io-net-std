---
cairn: spec
capability: features
status: current
---

# Features

The cargo features pick the TLS provider, and add the scripted network for tests: the crate is the net domain's std host, so no feature names a domain or a runtime.

### Requirement: TLS providers alone

The crate SHALL offer `rustls-ring` (rustls on ring), `rustls-aws` (rustls on aws-lc-rs) and `native-tls` (the platform library, its ALPN support on), alone or together, and `vendored`, which builds the Native TLS library from source when `native-tls` is on. The default SHALL be `rustls-ring`. Without any provider, the crate SHALL still build with its host, its view, its proxies and its TLS settings, every handshake failing with `TlsError::MissingFeature` naming the features (see tls). Every combination, none included, SHALL build, and the suite of each provider set SHALL pass.

#### Scenario: No provider
- GIVEN an application enabling no default feature
- WHEN a session connects to an implicit TLS endpoint
- THEN the connect fails naming `rustls-aws`, `rustls-ring` or `native-tls`, and a plain TCP connect still succeeds

#### Scenario: Native TLS alone
- GIVEN an application enabling `native-tls` alone
- WHEN it builds
- THEN it pulls no rustls, and its TLS sessions run on the platform library

### Requirement: The scripted network feature

The crate SHALL offer `script`, off by default and pulling no dependency, which adds the `script` module, the scripted network for tests (see script). It names no domain or runtime: it is the net module a test catalogue holds in place of the std host.

#### Scenario: A test enabling the feature
- GIVEN a crate whose tests take io-net-std with the `script` feature
- WHEN a test names `net: io_net_std::script;` in its catalogue
- THEN its coroutines run on a scripted network, no socket opened
