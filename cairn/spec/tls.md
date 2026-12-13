---
cairn: spec
capability: tls
status: current
---

# TLS

The provider-agnostic vocabulary a consumer fills in to say how a session should be secured (`tls::Tls`, `tls::TlsAccept`), and the two backends that read it. An application SHALL name what it wants, never the library that will do it: no setting holds a backend type. The configurations built from the settings (`tls::tls_provider`, `tls::rustls::client_config` and `server_config`, `tls::native_tls::connector_builder` and `acceptor`, each behind its provider's feature) SHALL be public, for the net hosts of other runtimes to secure their streams exactly as this host does (see net, "What every net host shares"); a major release of rustls or native-tls is therefore a major release of this crate. `client_config` and `server_config` SHALL install their crypto provider as the process default when none is.

### Requirement: Provider selection

The provider SHALL be selectable, and an unset provider SHALL fall back to the first enabled feature, rustls with ring first, then rustls with aws-lc-rs, then native-tls.

Asking for a provider whose feature is off SHALL fail with a message naming the missing feature rather than silently using the other one.

#### Scenario: A build without native-tls
- GIVEN a consumer selecting the native-tls provider
- WHEN the crate was built without that feature
- THEN the connect fails, saying which cargo feature is missing

### Requirement: Trust

Server certificates SHALL be verified against the platform trust store by default.

A consumer MAY name one extra certificate to trust in the server, as a PEM path held apart from the client's own certificate so neither can be mistaken for the other. Under rustls it SHALL be pinned to the server's leaf and also offered as an extra trust anchor, which is what a self-signed CA-marked leaf (Proton Bridge) needs, a normal chain build rejecting it. Under native-tls it SHALL be added as a root certificate.

#### Scenario: A pinned self-signed leaf
- GIVEN a PEM holding the certificate a local bridge presents as its leaf
- WHEN the session is opened against that bridge
- THEN the certificate is accepted verbatim, where a chain build would have refused it

### Requirement: ALPN

The TLS settings SHALL hold no ALPN list: each handshake offers the identifiers its request names, under rustls and native-tls alike (see net), the `native-tls` feature turning on the ALPN support of native-tls, and an empty list skips ALPN negotiation. Protocol crates ship their own default identifiers.

### Requirement: Client certificate

A consumer MAY name a client certificate and its private key as two PEM paths, presented when the server asks for one during the handshake. The certificate file MAY carry the intermediates after the leaf. Without one, nothing SHALL be presented, which is the default.

Both backends SHALL present it. Under native-tls the key SHALL be PKCS#8; under rustls PKCS#1 and SEC1 keys SHALL be read too.

#### Scenario: A server requiring a client certificate
- GIVEN a server that refuses any handshake without a client certificate its CA signed
- WHEN the session is opened with such a certificate and its key
- THEN the handshake completes, where without them the server refuses it

### Requirement: One rustls configuration per profile

Under rustls, `NetHostStd` SHALL build the client configuration of a profile (crypto provider, trust, client certificate) at its first handshake offering a given ALPN list, and SHALL share it with the next handshakes of that profile offering the same list, so the TLS sessions it remembers are resumed between the connections of one host and the platform verifier is built once. The configurations SHALL be kept for the host's life: a server or client certificate file changed on disk is read again by a new host, an application building its `App` again. A configuration failing to build is not kept, the next handshake building it again.

Under native-tls the connector is built, and the files read, at each handshake.

#### Scenario: Two handshakes of one profile
- GIVEN a host and one of its profiles
- WHEN two handshakes of that profile offer the same ALPN list
- THEN both run on the same configuration, where a third offering another list, or one of another host, runs on its own

### Requirement: Server certificate

A host accepting TLS as the server SHALL name its certificate in `TlsAccept`: a PEM certificate path, which MAY carry the intermediates after the leaf, a PEM private key path, and the provider and rustls crypto, falling back as `Tls` does. Under native-tls the key SHALL be PKCS#8; under rustls PKCS#1 and SEC1 keys SHALL be read too. Under rustls, `NetHostStd` SHALL build the server configuration at the first accept offering a given ALPN list and share it with the next accepts offering the same list, for the host's life. Under native-tls the acceptor is built, and the files read, at each accept.

### Requirement: Errors

Building a provider's configuration SHALL fail with `tls::error::TlsError`, a type of this crate written by hand: a provider not compiled in (`MissingFeature`, naming the cargo features), a file that cannot be read (`Read`, naming it, the `io::Error` its source), a certificate file holding none (`CertEmpty`), a file that is not PEM (`Pem`), and the provider's own error as the source of `Rustls` or `NativeTls`. A host answers it to the coroutine inside `NetError::Failed`.
