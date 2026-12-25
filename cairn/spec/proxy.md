---
cairn: spec
capability: proxy
status: current
---

# Proxy

How a connection reaches its endpoint: directly, through a SOCKS5 tunnel, through an HTTP `CONNECT` tunnel, or as the environment says. The decision is a coroutine, `connect::net_connect`, which every net module runs as the front of `NetConnect` (see net, "A connection decided by the front"): it reads the profile's proxy from the `NetView`, asks the environment through io-env's `EnvGet`, and asks a plain host to open the streams, run the handshakes and secure the tunnel. The host knows no proxy. The proxy shape, `NetProxy` with its URL parsing and `net_proxy_bypass`, is in `proxy`, runtime-free, for every net host to share.

### Requirement: The route decided by a coroutine

`net_connect` SHALL be runtime-free and bounded by io-net's `NetOpenIo` and io-env's `EnvGet` only, never by `NetConnect`, so a front asking the request it fronts fails to compile there. It SHALL open a Unix-domain endpoint itself, whatever the profile, and a TCP or TLS endpoint as the profile's proxy says: itself for `NetProxy::None`, through the proxy for `Socks5` and `Http`, as the environment says for `System`. A profile the view lacks SHALL fail with `NetError::Failed` before anything is asked.

#### Scenario: No proxy
- GIVEN a profile whose proxy is `NetProxy::None`
- WHEN a session connects
- THEN the host sees a single `NetOpen` to the endpoint, and no environment variable is read

#### Scenario: A profile the view lacks
- WHEN a session connects with a profile the view has not
- THEN the connect fails, nothing opened and no variable read

### Requirement: Tunnels only

A proxy SHALL be used as a tunnel: the target host and port stay opaque to it, TLS still ends at the target, verified against the target's name with the TLS of the connection's profile. Plaintext HTTP forward proxying SHALL NOT be supported.

### Requirement: A SOCKS5 tunnel

Through a SOCKS5 proxy, `net_connect` SHALL open the proxy's TCP endpoint with the connection's profile, run io-socks' `socks5_connect` over it, offering the profile's credentials when it has some, and, for an implicit TLS endpoint, upgrade the stream to TLS asking the target's name and ALPN. The target SHALL reach the proxy by name (`socks5h`), an IP literal as an address, an IPv6 literal taken with or without brackets. The tunnel SHALL start at the target's first byte: bytes the proxy relays with its reply reach the session through the read buffer. A handshake or upgrade failing SHALL close the proxy's stream; a handshake failing SHALL be `NetProxyError::Socks5Handshake`, naming the target, except a timeout or an interruption of the host, answered as they came (`NetError::TimedOut`, `NetError::Interrupted`). A target or credentials a SOCKS5 request cannot carry SHALL fail before the proxy is opened.

#### Scenario: A greeting in the segment of the reply
- GIVEN a SOCKS5 proxy writing its success reply and the target's greeting in one read
- WHEN a session connects through it and reads
- THEN it reads the greeting, and the host saw no further read

#### Scenario: An implicit TLS endpoint through the proxy
- GIVEN a profile through a SOCKS5 proxy, trusting a private CA, and a TLS server for `localhost` signed by it
- WHEN a session connects to `localhost` over implicit TLS offering `imap`
- THEN the proxy is asked `localhost`, the stream is secured past the tunnel, and the server negotiates `imap`

#### Scenario: A proxy refusing every method
- GIVEN a SOCKS5 proxy accepting no offered method
- WHEN a session connects through it
- THEN the stream to the proxy is closed and the connect fails with `socks5 handshake to imap.example.org:143`

### Requirement: An HTTP CONNECT tunnel

Through an HTTP proxy, `net_connect` SHALL open the proxy's TCP endpoint with the connection's profile, run io-http's `http11_connect` over it, the target in authority form, sending the profile's credentials as `Proxy-Authorization: Basic` when it has some, and, for an implicit TLS endpoint, upgrade the stream to TLS asking the target's name and ALPN. Any `2xx` SHALL open the tunnel. The tunnel SHALL start at the target's first byte: bytes the proxy relays past its answer's head reach the session through the read buffer. Credentials Basic cannot carry (a username holding a colon) SHALL fail with `NetProxyError::HttpCredentials` before the proxy is opened. A handshake or upgrade failing SHALL close the proxy's stream; a handshake failing, a non-`2xx` answer or a target that is not a name or an IP literal included, SHALL be `NetProxyError::HttpHandshake`, naming the target, except a timeout or an interruption of the host, answered as they came.

#### Scenario: A greeting past the proxy's answer
- GIVEN an HTTP proxy writing `200` and the target's greeting in one read
- WHEN a session connects to `imap.example.org:143` through it and reads
- THEN the proxy was asked `CONNECT imap.example.org:143 HTTP/1.1`, the session reads the greeting, and the host saw no further read

#### Scenario: A proxy asking credentials
- GIVEN an HTTP proxy with user `test` and password `secret`
- WHEN a session connects through it
- THEN the request carries `Proxy-Authorization: Basic dGVzdDpzZWNyZXQ=`, and with a wrong password the connect fails with the proxy's status, 407

#### Scenario: A tunnel refused
- GIVEN an HTTP proxy answering `407`
- WHEN a session connects to `imap.example.org:143` through it
- THEN the stream to the proxy is closed and the connect fails with `http connect to imap.example.org:143: HTTP CONNECT failed: proxy refused the tunnel with status 407`

### Requirement: The system's proxy

For `NetProxy::System`, the default, `net_connect` SHALL read the environment through `EnvGet` at each connection, so the decision sees the target, as io-free-hosts' `Proxy::System` read it before the app catalogue (io-free-hosts ccb8bfb), one behaviour for every library and connection: a target that the bypass rule sends direct (see "Bypass") SHALL open directly; else the first variable set of `all_proxy`, `ALL_PROXY`, `https_proxy`, `HTTPS_PROXY`, in that order and for every target whatever its protocol, SHALL name the proxy, an empty value counting as unset, and none set SHALL go direct. `http_proxy` SHALL NOT be read. The first variable set SHALL be the only one read: a value that is not a proxy URL, or that is not valid Unicode (`EnvGetError::NotUnicode`, `NetProxyError::NotUtf8`), SHALL fail the connection, never fall through to the next variable or to a direct connection, its error naming the variable as spelled. The decision SHALL log where its route came from: `no_proxy` for a bypass, the variable's name, `direct` when none is set, `config` for a profile's own proxy.

#### Scenario: The proxy of the environment
- GIVEN `ALL_PROXY=socks5h://proxy.test:1080`
- WHEN a session connects to `imap.example.org`
- THEN the env module is asked `no_proxy`, `NO_PROXY`, `all_proxy` and `ALL_PROXY`, and the host opens `proxy.test:1080`

#### Scenario: Every target reads all_proxy first
- GIVEN `HTTPS_PROXY=http://proxy.test:3128` and `all_proxy=socks5://socks.test`
- WHEN a session connects to `imap.example.org` plain, over implicit TLS offering `imap`, or to `dav.example.org:443` offering `http/1.1`
- THEN the env module is asked `no_proxy`, `NO_PROXY` and `all_proxy`, and the host opens `socks.test:1080`

#### Scenario: https_proxy for every target
- GIVEN `https_proxy=http://proxy.test:3128` alone
- WHEN a session connects to `imap.example.org`
- THEN the host opens `proxy.test:3128`

#### Scenario: A malformed variable
- GIVEN `all_proxy=htp://alice:secret@proxy.test` and `ALL_PROXY=socks5://proxy.test`
- WHEN a session connects
- THEN it fails with ``Invalid all_proxy: Unsupported proxy scheme `htp` in htp://proxy.test``, nothing opened

#### Scenario: A variable that is not valid Unicode
- GIVEN `all_proxy` set to bytes that are not UTF-8, and `https_proxy` set
- WHEN a session connects
- THEN it fails with `Invalid all_proxy: Value is not UTF-8`, nothing opened

### Requirement: Bypass

`net_proxy_bypass` SHALL be a pure function of a target host and a `no_proxy` value. A bracketed IPv6 literal SHALL be taken without its brackets, then the host trimmed of spaces and trailing dots and lowercased. Loopback targets, `localhost`, a name under `.localhost`, `127.0.0.1` and `::1` as spelled, SHALL always bypass, before any variable is read; the rest of 127/8 and other spellings of `::1` SHALL NOT. Beyond them, an entry of the comma-separated `no_proxy`, read from `no_proxy` then `NO_PROXY`, an empty value or one that is not valid Unicode counting as unset, SHALL bypass a target it matches exactly or as a domain suffix, case and surrounding dots aside, and `*` SHALL bypass every target.

#### Scenario: A suffix entry
- GIVEN `NO_PROXY=localdomain, example.org` and `all_proxy` set
- WHEN a session connects to `imap.example.org`
- THEN the host opens `imap.example.org:143` directly, and `all_proxy` is never read

#### Scenario: Loopback as spelled
- GIVEN `all_proxy` set
- WHEN a session connects to `127.0.0.1`, then to `127.1.2.3`
- THEN the first opens directly reading no variable, the second goes through the proxy

### Requirement: Proxy URLs

`NetProxy::from_url` SHALL parse `scheme://[user[:pass]@]host[:port]`, ignoring any path, query or fragment. `socks5`, `socks5h` and `socks`, in any case, SHALL mean SOCKS5, port 1080 by default; `http` SHALL mean HTTP `CONNECT`, port 8080 by default; a port the URL names SHALL be the one reached, the scheme's default included. `https` SHALL be refused: TLS to the proxy is not supported, and the error SHALL say that a proxy speaking plain HTTP is named `http://`. Any other scheme, a value with no `scheme://`, a host that is not a name of letters, digits, `-`, `.` and `_` or a bracketed IPv6 literal, and a port out of range SHALL be refused. A username SHALL become the proxy's credentials, the password empty when the URL has none, both percent-decoded as UTF-8 and the password held as a `SecretString`, never shown by `Debug`. Credentials that could never authenticate SHALL be refused: a field that does not decode as UTF-8, SOCKS5 fields outside RFC 1929's 1 to 255 bytes, an HTTP username holding a colon.

An error about a proxy URL SHALL show its scheme, host and port only, never its userinfo, path or query; a URL whose host is not valid SHALL show its scheme only.

#### Scenario: Percent-encoded credentials
- GIVEN `socks5://al%40ice:p%3Ass@10.0.0.1`
- WHEN it is parsed
- THEN it names a SOCKS5 proxy at `10.0.0.1:1080` for the user `al@ice` with the password `p:ss`, and its `Debug` shows no password

#### Scenario: A SOCKS5 username without a password
- GIVEN `socks5://alice@proxy.corp:1080`
- WHEN it is parsed
- THEN it fails with `Proxy url socks5://proxy.corp:1080 has invalid SOCKS5 credentials: SOCKS5 password empty (min 1 byte)`

### Requirement: Errors

The proxy failures SHALL be `proxy::NetProxyError`, a type of this crate written by hand, one variant per cause, the error it wraps as its `source`, held as `Arc<dyn Error + Send + Sync>` so that no type of io-http nor io-socks shows in the API, reaching a session inside `NetError::Failed`. A proxy that cannot be reached is a `connect::NetConnectError` naming it instead (see net, "A failed connect names its peer"). A message shown in this spec is its own followed by those of its sources, each after a colon.
