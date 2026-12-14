---
cairn: change
id: two-level-tests
status: active
created: 2026-12-14
---

# Tests on two levels (GUIDELINES tests-002)

## Why

GUIDELINES tests-002 (ruled 2026-12-14, uncommitted in .github) and the owner's rulings 1 to 9 of io-free cairn/changes/family-two-level-tests leave a crate two levels of tests: unit tests in src/ with no network, a coroutine driven by hand (the peer's bytes in, the bytes it writes out, a reset or a timeout as an answer), and integration tests in tests/ running production code through the public interface against real implementations. The scripted network tried here was withdrawn the same day (log 2026-12-14-scripted-network-withdrawn.md). This change is the inventory of what the crate tests today and where each test goes. It changes no code.

io-net-std is a host: its own I/O (std sockets, rustls and native-tls sessions, socket timeouts) is the thing under test. Ruling 2 names the level for it: the OS is a real implementation (a loopback socket to a real peer such as a rustls server, a temporary directory). So:

- unit tests in src/ for every decision the host takes (deadline per profile, the read wait, the socket timeout to set, proxy URLs, bypass, the rustls configuration cache), with no socket;
- `net_connect`, the one coroutine of the crate, driven by hand with io-free's `Pump` in the test module of src/connect.rs;
- integration tests in tests/ through the public API (`NetHostStd`, the net module through `app!`) against the OS's loopback and a real TLS library peer generated per run (rcgen, rustls, native-tls);
- integration tests against real proxies (tests/proxy.rs, 3proxy in Docker).

Revised on 2026-12-14 after rulings 2, 5, 6, 8, 9 and the correction of the family change. The old C rows of tests/connect.rs are F rows: `net_script` and `env_script` are modules of an `app!` catalogue standing in for the net and env hosts, the case the correction names a fake (like io-jmap's `NetServer`), not a hand driver. The old "L (host)" rows are I. Two tests of tests/proxy.rs read the system proxy through a fake env module and become F.

## Counts

Pure unit tests in src/, counted only: 11 (src/proxy.rs 6, src/socket.rs 4, src/secure.rs 1).

Classified: 88 tests, 2 in src/lib.rs and 86 in tests/.

| Category | Count | Where |
| --- | --- | --- |
| D, duplicate | 10 | connect.rs 3, module.rs 6, answer.rs 1 |
| U, unit | 9 | module.rs 2, answer.rs 1, datagram.rs 2, no_provider.rs 1, net.rs 3 |
| H, hand driver in tests/ | 0 | |
| F, fake module | 24 | connect.rs 22 (rewrite by hand), proxy.rs 2 (rewrite as integration with the real env module) |
| C, coroutine by hand needed | 0 | |
| P, policy | 11 | net.rs 10, src/lib.rs 1 |
| G, global instrument | 0 | |
| I, integration | 33 | OS loopback and real TLS peer 27 (net.rs 21, client.rs 2, answer.rs 1, datagram.rs 3), 3proxy container 6 (proxy.rs) |
| K, keep otherwise | 1 | src/lib.rs 1 |

Per test binary today (test attributes counted, no build): answer 3, client 2, connect 25, datagram 5, module 8, net 34, no_provider 1, proxy 8 (all `#[ignore]`, not run by CI), lib 13 (src). After the change: the connect, module and no_provider binaries are gone; the 22 F tests of connect.rs are rewritten in src/connect.rs, the U and P tests land in src/lib.rs, src/socket.rs and src/secure.rs, 10 D tests are deleted (each named below with its cover). lib 54 (13 today, plus 22 F rewritten, 9 U and 10 P moved; the src/lib.rs P is rewritten in place); answer 1, client 2, datagram 3, net 21, proxy 6, proxy_system 1 (the two system-proxy tests merged into one so `set_var` runs single-threaded, Q4), plus the gap tests.

## Test-only code

Production code: none. The `script` feature was reverted (a952e24); no `#[cfg(test)]` item, test-only constructor or constant is left outside the closing test modules (src/secure.rs closes on `#[cfg(all(test, feature = "rustls-ring"))]`, a test module). The two tests of src/lib.rs open loopback sockets inside a unit test (rows below).

Fakes in tests/:

| File | Lines | Count | What | Removal needs |
| --- | --- | --- | --- | --- |
| tests/connect.rs | 25-138 | 114 | `net_script`, a net module of the catalogue fronting `NetConnect` with `net_connect` over a scripted peer | the 22 F tests rewritten by hand with `Pump` in src/connect.rs |
| tests/connect.rs | 140-191 | 52 | `env_script`, an env module answering from the test, `NOT_UNICODE` | the same rewrite answers `EnvGet` by hand |
| tests/connect.rs | 193-289 | 97 | `app!`, `Script`, SOCKS5 and HTTP reply constants, endpoints, `chain` | constants and `chain` move into the test module of src/connect.rs |
| tests/module.rs | 40-74, 84-91 | 43 | `env_map`, an env module overriding the process's, and its catalogue | the module binary deleted (D and U) |
| tests/module.rs | 111-264 | 154 | a line server and hand-written SOCKS5 and HTTP `CONNECT` proxies on loopback | the same; real proxies stay in tests/proxy.rs |
| tests/proxy.rs | 28-67 | 40 | `env_map`, an env module answering from the configuration, in the catalogue of every proxy test | the 2 F tests rewritten with the real env module; the 6 others never ask `EnvGet` and take tests/env_std/mod.rs |

Not fakes (kept):

| File | Lines | Count | What | Why |
| --- | --- | --- | --- | --- |
| tests/env_std/mod.rs | 1-45 | 45 | a copy of io-env-std's env module, reading the process's environment | the real implementation, copied so the suites depend on no other host; Q5 |
| tests/net.rs | 72-201 | 130 | rcgen PKI per run, a rustls `ServerConnection` echoing a line behind its ALPN, preceded for STARTTLS by one `STARTTLS` / `220 Go` line | the real TLS library as peer (ruling 2); the one-line STARTTLS preamble is Q2 |
| tests/client.rs | 45-117 | 73 | rcgen PKI and a rustls server requiring a client certificate | real TLS peer |
| tests/answer.rs, tests/datagram.rs, tests/net.rs | various | | std `TcpListener` echoing a line, a std `UdpSocket`, silent or non-reading peers | plain OS sockets speaking no protocol; Q2 |

## Tables

### src/lib.rs (unit tests opening loopback sockets)

| Test | Cat. | Reason | Target |
| --- | --- | --- | --- |
| a_failed_restore_keeps_the_bytes_read | P | Tests the decision to keep a read's answer and break the stream when its blocking mode is not restored; the loopback socket only builds a `NetTransport`. | extract `fn net_restored<T>(answer: io::Result<T>, restored: io::Result<()>) -> (io::Result<T>, bool)` from `NetTransport::restored`, unit tested with no socket |
| a_write_made_by_a_tls_read_waits_the_write_timeout_at_most | K | A rustls read that must send a record against a peer whose kernel buffer is full: needs a real socket filled to the brim and a live rustls session, built from crate internals the public API does not reach. | stays in src/lib.rs; Q3 |

### tests/connect.rs (F: net_connect fronted by a fake net module and a fake env module in an `app!` catalogue)

Every rewrite target is `net_connect` in the test module of src/connect.rs, driven by hand with `Pump`: each `NetYield` (open, write, read, upgrade, close) and `EnvGet` answered by the test, the proxy's bytes given in as the read's answer.

| Test | Cat. | Reason | Hand-driven scenario |
| --- | --- | --- | --- |
| without_proxy_the_endpoint_itself_is_opened | F | Route decision, no proxy. | one open of the target, no env asked |
| a_socks5_proxy_tunnels_to_the_target | F | SOCKS5 handshake and the target's first bytes left in the buffer. | open proxy, write greeting, read `[5,0]`, write request, read grant plus `* OK` |
| a_socks5_proxy_asking_credentials_gets_them | F | RFC 1929 sub-negotiation. | read `[5,2]`, write credentials, read `[1,0]` |
| an_implicit_tls_endpoint_is_upgraded_past_the_tunnel | F | Upgrade asked on the proxy's handle with the target's name and ALPN. | the `NetTlsUpgrade` request seen after the grant |
| a_failed_handshake_closes_the_proxy_stream | F | Failure path: a refused SOCKS5 reply closes the stream. | refusal read in, `NetClose` out, error names the target |
| the_system_proxy_is_read_through_the_env_module | F | System proxy read via `EnvGet`. | env answered `ALL_PROXY`, open of the proxy |
| no_proxy_sends_its_hosts_direct_before_any_proxy_is_read | F | `no_proxy` read before the proxy variables. | env asks in order, direct open |
| a_loopback_target_reads_no_environment | D | Covered by loopback_is_the_names_and_two_literals (same file, rewritten), whose list holds `[::1]`. | delete |
| a_malformed_system_proxy_fails_the_connect | D | Covered by a_malformed_proxy_variable_fails_naming_it and only_the_first_proxy_variable_set_is_read (rewritten). | delete |
| an_http_proxy_tunnels_to_the_target | F | HTTP `CONNECT` in authority form, first bytes kept. | write `CONNECT`, read `200` plus greeting |
| an_http_proxy_gets_its_credentials_as_basic | F | `Proxy-Authorization: Basic`. | the bytes written |
| an_implicit_tls_endpoint_is_upgraded_past_the_http_tunnel | F | Upgrade after the HTTP tunnel. | upgrade request after `200` |
| a_refused_http_tunnel_closes_the_proxy_stream | F | Failure path: a non-2xx closes and names the status. | `407` read in, close out |
| an_http_username_holding_a_colon_fails_before_anything_is_opened | F | Credentials refused before any request. | the first resume completes with the error |
| every_target_reads_all_proxy_before_https_proxy | F | Variable order. | the `EnvGet` names asked in order |
| https_proxy_serves_every_target | F | `https_proxy` for non-HTTPS targets. | env answered, proxy opened |
| a_proxy_variable_not_unicode_fails | F | Failure path: `EnvGetError::NotUnicode` answered. | error names the variable |
| a_no_proxy_not_unicode_reads_as_unset | F | `no_proxy` not Unicode reads as unset. | `NO_PROXY` asked next |
| a_malformed_proxy_variable_fails_naming_it | F | Ten malformed values, no credentials shown. | each env answer in, the error out, nothing opened |
| an_empty_proxy_variable_reads_as_unset | F | Empty value skipped. | next variable asked |
| only_the_first_proxy_variable_set_is_read | F | Later variables never asked. | the asked list |
| loopback_is_the_names_and_two_literals | F | Loopback bypass before any env read, 127/8 otherwise proxied. | per host: open seen, env asked |
| a_unix_socket_never_goes_through_the_proxy | F | Unix endpoint opened as is. | one open, no env |
| a_profile_the_view_lacks_fails_before_anything_is_asked | F | Unknown profile fails at the first resume. | completes with the error, no request |
| the_decision_runs_under_any_vocabulary_holding_its_requests | D | Driving `net_connect` by hand under the test's own vocabulary is what every rewritten test does: covered by the rewrite of without_proxy_the_endpoint_itself_is_opened. | delete |

### tests/module.rs (net module on loopback through hand-written proxies and a fake env module)

| Test | Cat. | Reason | Target |
| --- | --- | --- | --- |
| a_loopback_target_is_reached_directly | D | Bypass covered by connect.rs loopback_is_the_names_and_two_literals (rewritten), the open by answer.rs every_request_of_the_group_is_answered (I). | delete |
| a_socks5_profile_tunnels_through_its_proxy | D | connect.rs a_socks5_proxy_tunnels_to_the_target (rewritten) and proxy.rs tunnels_without_authentication (I). | delete |
| a_profile_added_to_a_built_app_connects_through_its_proxy | U | The tunnel part is D (as above); what is left is `profile_add` refusing an existing profile and an unknown profile failing, both without a socket. | `NetHostStd::profile_add` and `settings` in src/lib.rs |
| a_profile_of_the_view_is_refused | U | `profile_add` refusing a profile of the view, settings kept. | `NetHostStd::profile_add` |
| the_system_proxy_comes_from_the_env_module | D | connect.rs the_system_proxy_is_read_through_the_env_module (rewritten) and proxy.rs the_system_proxy_carries_its_credentials (rewritten as I). | delete |
| an_http_profile_tunnels_through_its_proxy | D | connect.rs an_http_proxy_gets_its_credentials_as_basic (rewritten) and proxy.rs http_tunnels_with_credentials (I). | delete |
| a_tls_profile_secures_the_tunnel_to_the_target | D | connect.rs an_implicit_tls_endpoint_is_upgraded_past_the_tunnel (rewritten) and net.rs an_upgrade_verifies_the_name_it_asks (I); end to end becomes gap 2. | delete |
| a_tls_profile_secures_the_http_tunnel_to_the_target | D | connect.rs an_implicit_tls_endpoint_is_upgraded_past_the_http_tunnel (rewritten) and net.rs an_upgrade_verifies_the_name_it_asks; end to end becomes gap 2. | delete |

### tests/answer.rs

| Test | Cat. | Reason | Target |
| --- | --- | --- | --- |
| every_request_of_the_group_is_answered | I | The module's `serve` answering connect, write, read and close on a real loopback stream (OS). | keep in tests/ |
| an_app_outlives_the_configuration_it_was_built_from | U | An ownership property: `App<'static>` from a dropped configuration, the view shared by `Arc`; no connect needed to show it. | `Module::new` of src/lib.rs |
| a_read_asking_none_is_answered_under_the_read_deadline | D | Covered by net.rs a_read_asking_none_times_out_under_the_read_deadline (P, `net_read_wait`) and every_request_of_the_group_is_answered. | delete |

### tests/client.rs

| Test | Cat. | Reason | Target |
| --- | --- | --- | --- |
| presents_the_client_certificate | I | A real rustls handshake requiring a client certificate (OS loopback, rustls peer). | keep |
| without_one_the_server_refuses | I | The refusal on the first TLS 1.3 read. | keep |

### tests/datagram.rs

| Test | Cat. | Reason | Target |
| --- | --- | --- | --- |
| a_datagram_reaches_its_peer_whole | I | A real UDP send to a std socket, the buffer handed back emptied. | keep |
| a_closed_socket_sends_nothing | I | A real socket closed then refused. | keep |
| datagram_sockets_and_streams_share_no_handle | U | Handle numbering is a counter. | `NetHostStd::handle` in src/lib.rs |
| a_wait_is_refused_after_the_requests_answered | U | The module's refusal of `NetWait`, `Unsupported`. | the `NetYield::Wait` arm of `Module::serve`, driven by hand with a coroutine asking one wait |
| the_net_module_numbers_and_closes_sockets_and_streams_together | I | The net slot's `NetClose` closing a real socket and a real stream. | keep |

### tests/no_provider.rs

| Test | Cat. | Reason | Target |
| --- | --- | --- | --- |
| a_tls_connect_names_the_features_and_tcp_still_works | U | The refusal names the three features; plain TCP is covered by every I test. | `missing_provider` in src/secure.rs, under the same no-provider cfg |

### tests/net.rs (NetHostStd on loopback, real rustls and native-tls peers)

| Test | Cat. | Reason | Target |
| --- | --- | --- | --- |
| implicit_tls_negotiates_the_asked_alpn | I | Real rustls handshake and ALPN. | keep |
| starttls_secures_the_stream_under_its_handle | I | Real upgrade of a plain stream. | keep |
| an_upgrade_verifies_the_name_it_asks | I | Certificate name check by the TLS library. | keep |
| a_silent_peer_times_the_read_out | I | The socket's read timeout honoured. | keep |
| two_reads_asking_different_timeouts_each_honour_their_own | I | Each read's timeout set on the socket and honoured. | keep |
| a_read_asking_none_after_one_asking_a_timeout_waits_for_late_bytes | P | The socket timeout to set when a read asks none after one asking some. | extract from `NetSocket::wait_read`: `fn net_timeout_change(current: Option<Duration>, wait: NetSocketWait) -> Option<Option<Duration>>` |
| an_unknown_handle_is_refused | U | No socket at all: the handle lookup. | `NetHostStd::index` in src/lib.rs |
| each_profile_connects_with_its_own_trust | I | Trust anchors per profile in a real handshake. | keep |
| an_upgrade_takes_the_tls_of_its_streams_profile | I | The upgrade under the stream's profile trust. | keep |
| an_unknown_profile_is_refused_before_connecting | U | The profile lookup precedes the open; the listener only shows nothing was opened. | `settings` in src/lib.rs |
| native_tls_secures_the_same_way | I | Native TLS STARTTLS. | keep |
| a_zero_timeout_read_of_an_idle_stream_times_out_at_once | I | The non-blocking path's cost on a real socket. | keep |
| a_zero_timeout_read_takes_what_is_there_then_blocks_again | I | Blocking mode restored on a real socket. | keep |
| a_zero_timeout_read_of_an_idle_tls_stream_times_out_at_once | I | Same, under rustls. | keep |
| a_silent_tls_server_fails_the_connect_within_the_deadline | I | Connect deadline across a real handshake. | keep |
| a_silent_tls_server_fails_the_native_tls_connect_within_the_deadline | I | Same under native-tls. | keep |
| a_starttls_upgrade_against_a_silent_peer_fails_within_the_deadline | I | Upgrade deadline on a real socket. | keep |
| a_starttls_upgrade_without_a_connect_deadline_waits_the_read_one | P | Which timeout bounds a handshake. | `NetDeadlines::handshake(&self) -> Option<Duration>` (exists, private) |
| a_tls_accept_without_a_connect_deadline_waits_the_read_one | P | Same decision for an accept. | `NetDeadlines::handshake` |
| a_peer_not_reading_fails_a_large_write_within_the_deadline | I | Write timeout on a full kernel buffer. | keep |
| a_tls_peer_not_reading_fails_a_large_write_within_the_deadline | I | Same under rustls. | keep |
| a_large_write_reaches_the_tls_peer_whole | I | A write rustls cannot buffer in one go. | keep |
| without_deadlines_a_peer_reading_late_takes_the_whole_write | I | No write timeout without a deadline. | keep |
| the_connect_deadline_leaves_no_timeout_on_a_tls_stream | P | A connect timeout not bounding a later read. | `net_timeout_change` (above), from the timeout `NetSocket::opened` carries |
| a_read_asking_none_times_out_under_the_read_deadline | P | The read wait: none asked takes the deadline. | extract from `NetHostStd::read`: `fn net_read_wait(asked: Option<Duration>, deadline: Option<Duration>) -> NetSocketWait` |
| a_read_asking_a_timeout_keeps_it_under_the_read_deadline | P | An asked timeout wins over the deadline. | `net_read_wait` |
| a_profile_read_deadline_replaces_the_view_one_for_its_streams | P | Profile deadline over the view's. | `NetHostStd::deadlines` made a free `fn net_deadlines(view: &NetView, profile: NetProfile) -> NetDeadlines` |
| a_zero_timeout_read_waits_for_none_under_the_read_deadline | P | A zero asked timeout reads without blocking under a deadline. | `net_read_wait` |
| the_deadlines_leave_no_timeout_on_a_plain_stream | P | Connect and write deadlines not bounding a read. | `net_timeout_change` |
| a_server_stream_accepts_tls_under_its_handle | I | Real server-side rustls accept. | keep |
| native_tls_accepts_the_same_way | I | Same under native-tls. | keep |
| a_server_coroutine_accepts_tls_through_the_net_module | I | `NetTlsAccept` through the module with a real client. | keep |
| an_accept_without_a_certificate_is_refused | U | The refusal is a check of `NetView::tls_accept` before any byte. | extract `fn net_acceptor(view: &NetView) -> Result<&TlsAccept, NetError>` from `NetHostStd::tls_accept` |
| an_attached_stream_keeps_the_timeout_of_its_last_read | P | The timeout left on the socket after each read. | `net_timeout_change`, and `NetSocket::attached` reading the carried timeouts |

### tests/proxy.rs (3proxy in Docker via tests/proxy.sh)

| Test | Cat. | Reason | Target |
| --- | --- | --- | --- |
| tunnels_without_authentication | I | Real SOCKS5 proxy; never asks `EnvGet`. | keep; catalogue on tests/env_std |
| tunnels_with_credentials | I | Same with RFC 1929. | keep |
| wrong_credentials_are_rejected | I | Real refusal (sub-negotiation or reply). | keep |
| the_system_proxy_carries_its_credentials | F | Real proxy, but `all_proxy` answered by the fake `env_map`. | rewrite with the real env module (tests/env_std) and the variable set in the process, alone in its binary (tests/proxy_system.rs, one test running the SOCKS5 then the HTTP case so `set_var` runs single-threaded); Q4 |
| http_tunnels_without_authentication | I | Real HTTP `CONNECT`. | keep |
| http_tunnels_with_credentials | I | Basic credentials. | keep |
| wrong_http_credentials_are_rejected | I | Real `407`. | keep |
| the_system_http_proxy_carries_its_credentials | F | Same as the SOCKS5 case, `ALL_PROXY` from `env_map`. | merged into the tests/proxy_system.rs test above; Q4 |

## Integration gaps (ruling 8)

1. tests/proxy.rs is `#[ignore]` and no CI job runs it (tests.yml runs `cargo test` only); io-socks already has the job to copy (proxy-tests: tests/proxy.sh, then `cargo test --test proxy -- --ignored`). Several D deletions of tests/module.rs lean on it.
2. A TLS upgrade past a real tunnel end to end: once tests/module.rs goes, `net_connect`'s upgrade request (hand-driven) and the host's upgrade (I on loopback) are tested apart. Add a TLS target (rcgen leaf, the CA handed to the test) behind the 3proxy container and one test per tunnel (SOCKS5, HTTP).
3. The system proxy read from the real environment (the two F rows of proxy.rs rewritten): `NetProxy::System` through the real env module to a real proxy, credentials in the URL.
4. `no_proxy` bypass end to end: a target listed in `no_proxy` reached directly while `all_proxy` points at 3proxy (the hand-driven rows pin the decision, nothing pins it against the real environment).
5. A Unix endpoint (`NetEndpoint::Unix`) connected on a real socket in a temporary directory: only the fake catalogue of connect.rs names one today; no test opens a real Unix stream.

## Questions for the owner

- Q2: the plain loopback peers (std `TcpListener` echoing a line in answer.rs, a std `UdpSocket` in datagram.rs, silent or non-reading peers in net.rs) and the one-line `STARTTLS` / `220 Go` preamble before the real rustls session of tests/net.rs `serve`: read as the OS and the real TLS library (I), since a host's subject is its own socket I/O and these peers speak no protocol. Ruling 2 also lists "stub on a loopback socket" as a fake: confirm they are I. If the STARTTLS preamble counts as a fake, the 4 STARTTLS rows of net.rs would need a real STARTTLS server (a Stalwart or maddy container), which costs more than the line it replaces.
- Q3: src/lib.rs a_write_made_by_a_tls_read_waits_the_write_timeout_at_most opens a loopback socket inside a unit test (against "no network" in src/) because it builds a rustls transport from crate internals. Keep it as the one K, move it to tests/ through the public API (needs a peer that triggers a rustls write during a read, such as a TLS 1.3 key update, while not reading: not reachable with today's API), or drop it (the behaviour would then be covered by no test)?
- Q4: the two system-proxy tests need the process environment set: `std::env::set_var` is `unsafe` in edition 2024 and the suites run threaded. Proposed: their own binary with one test setting the variables before anything runs. Alternative: set `ALL_PROXY` in the CI job's environment for that binary only.
- Q5: tests/env_std/mod.rs copies io-env-std's env module so the suites depend on no other host. Keep the copy, or take io-env-std as a dev-dependency?
- Uncovered if nothing is added: the HTTP proxy's `Proxy-Authorization` header bytes and the SOCKS5 sub-negotiation bytes are pinned by the hand-driven rows, the acceptance by the 3proxy rows; no test is lost by deleting tests/module.rs except the TLS-past-tunnel end to end (gap 2).
