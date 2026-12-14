---
cairn: tasks
change: two-level-tests
---

# Tasks

- [ ] Owner rulings on Q2 to Q5 of the proposal (Q2 decides whether the plain loopback peers and the STARTTLS preamble stay I).
- [x] Rewrite the 22 F tests of tests/connect.rs as unit tests closing src/connect.rs, driving `net_connect` by hand with io-free's `Pump`: answer each `NetYield` and `EnvGet`, give the proxy's bytes as each read's answer, assert the requests out. Move the SOCKS5 and HTTP reply constants and `chain` with them. (the_system_proxy_is_read_through_the_env_module is renamed the_system_proxy_is_read_through_env_get: no env module is left in the test.)
- [x] Delete tests/connect.rs with its `net_script` and `env_script` modules (3 D tests named in the proposal).
- [x] Extract the pure decisions as free functions or methods with unit tests in their file: `net_deadlines(view, profile)`, `net_read_wait(asked, deadline)` (src/lib.rs), `net_timeout_change(current, wait)` (src/socket.rs), `net_acceptor(accept)` (src/secure.rs, over the host's `Option<NetAccept>`, which is what the call site checks, rather than the view), `NetDeadlines::handshake`, `net_restored(answer, restored)` (src/transport.rs); rewrite the 10 P tests of tests/net.rs and src/lib.rs a_failed_restore_keeps_the_bytes_read against them. Production behaviour unchanged.
- [x] Move the U tests into the test modules of their files: `profile_add` and `settings` (2 from tests/module.rs, 1 from tests/net.rs), `index` and `handle` (net.rs, datagram.rs), the `NetYield::Wait` refusal (datagram.rs, driven by hand through `Serve::serve`), `net_acceptor`, `missing_provider` under the no-provider cfg (no_provider.rs). answer.rs an_app_outlives_the_configuration_it_was_built_from stays in tests/ as I: it is the cover of io-free's an_app_owning_its_views_outlives_its_configuration, which needs `app!` and a real connect.
- [x] Delete tests/module.rs (6 D, 2 U moved) with `env_map` and its hand-written SOCKS5 and HTTP proxies, tests/no_provider.rs, and the D test of tests/answer.rs.
- [x] tests/proxy.rs: replace `env_map` by tests/env_std in the catalogue of the 6 I tests. The 2 F system-proxy tests stay on `env_map`, in a catalogue of their own, until Q4 is ruled.
- [x] Gap 1: add a CI job running tests/proxy.sh then `cargo test --test proxy -- --ignored`, copied from io-socks's proxy-tests (in this workflow's toolchain style).
- [ ] Gap 2: a TLS target behind the 3proxy container needs a new target container serving TLS with a certificate the test trusts (3proxy resolves names through Docker's DNS, so an in-test server on the host is out of reach by name): left for the owner.
- [ ] Gaps 3 and 4 (system proxy and `no_proxy` against the real environment): bound to Q4.
- [x] Gap 5: a Unix endpoint on a real socket in a temporary directory (tests/answer.rs a_unix_endpoint_connects_to_its_socket).
- [ ] Following Q3, keep, move or drop src/lib.rs a_write_made_by_a_tls_read_waits_the_write_timeout_at_most (kept as is meanwhile).
- [x] Gate: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` per TLS feature set alone, all and none, `cargo test` the same, `cargo deny check`, cairn/verify.sh; counts per binary before and after in the log.
- [x] Log 2026-12-14-two-level-tests.md. No requirement of spec/ moves (the extracted decisions are private and behave as before). The change stays active for Q2 to Q5 and gap 2.

## io-free ruling-11 moves (from, to)

| io-free test | io-net-std test |
| --- | --- |
| tests/app.rs a_library_coroutine_runs_on_the_catalogue | tests/answer.rs every_request_of_the_group_is_answered (existing) |
| tests/app.rs a_connect_goes_through_the_module_front | tests/proxy.rs tunnels_without_authentication (existing, 3proxy): the front nested on the catalogue, its open answered by the plain host, the tunnel and the target's banner read through the lent buffer. Its `EnvGet` reaching a real env module is not carried: only the system-proxy tests ask it, and they answer from `env_map` until Q4 |
| tests/app.rs an_app_owning_its_views_outlives_its_configuration | tests/answer.rs an_app_outlives_the_configuration_it_was_built_from (existing) |
| tests/app.rs closing_a_stream_clears_its_out_of_step_mark | tests/catalogue.rs closing_a_stream_clears_its_out_of_step_mark |
| tests/app.rs an_application_sizes_the_read_buffers | tests/catalogue.rs an_application_sizes_the_read_buffers |
| tests/app.rs buffers_moved_into_the_app_lose_their_mark_on_a_panic | tests/catalogue.rs buffers_moved_into_the_app_lose_their_mark_on_a_panic (the run after the lost mark reaches the host, which waits on the stream into the placeholder's zero capacity until the read deadline: `TimedOut`; io-free's fake answered `BufferFull`) |
| tests/app.rs a_run_over_borrowed_buffers_keeps_its_mark_on_a_panic | tests/catalogue.rs a_run_over_borrowed_buffers_keeps_its_mark_on_a_panic |
| tests/app.rs unread_bytes_cross_apps_through_borrowed_buffers | tests/catalogue.rs unread_bytes_cross_apps_through_borrowed_buffers |
| tests/app.rs one_module_owns_every_stream_of_its_slot | tests/datagram.rs the_net_module_numbers_and_closes_sockets_and_streams_together (existing; the module refuses `NetWait`, so the wait of io-free's test is not carried) |
| tests/app.rs a_layer_forwards_its_requests_into_the_catalogue | tests/catalogue.rs a_layer_forwards_its_requests_into_the_catalogue (an open and an env read; no notify module in this crate's catalogue) |

## D covers

| Deleted row | Cover |
| --- | --- |
| tests/connect.rs a_loopback_target_reads_no_environment | src/connect.rs loopback_is_the_names_and_two_literals |
| tests/connect.rs a_malformed_system_proxy_fails_the_connect | src/connect.rs a_malformed_proxy_variable_fails_naming_it, only_the_first_proxy_variable_set_is_read |
| tests/connect.rs the_decision_runs_under_any_vocabulary_holding_its_requests | every test of src/connect.rs (net_connect driven by hand under the test's own vocabulary) |
| tests/module.rs a_loopback_target_is_reached_directly | src/connect.rs loopback_is_the_names_and_two_literals, tests/answer.rs every_request_of_the_group_is_answered |
| tests/module.rs a_socks5_profile_tunnels_through_its_proxy | src/connect.rs a_socks5_proxy_tunnels_to_the_target, tests/proxy.rs tunnels_without_authentication |
| tests/module.rs the_system_proxy_comes_from_the_env_module | src/connect.rs the_system_proxy_is_read_through_env_get, tests/proxy.rs the_system_proxy_carries_its_credentials |
| tests/module.rs an_http_profile_tunnels_through_its_proxy | src/connect.rs an_http_proxy_gets_its_credentials_as_basic, tests/proxy.rs http_tunnels_with_credentials |
| tests/module.rs a_tls_profile_secures_the_tunnel_to_the_target | src/connect.rs an_implicit_tls_endpoint_is_upgraded_past_the_tunnel, tests/net.rs an_upgrade_verifies_the_name_it_asks (end to end: gap 2) |
| tests/module.rs a_tls_profile_secures_the_http_tunnel_to_the_target | src/connect.rs an_implicit_tls_endpoint_is_upgraded_past_the_http_tunnel, tests/net.rs an_upgrade_verifies_the_name_it_asks (end to end: gap 2) |
| tests/answer.rs a_read_asking_none_is_answered_under_the_read_deadline | src/lib.rs a_read_asking_none_times_out_under_the_read_deadline, tests/answer.rs every_request_of_the_group_is_answered |

## Merged rows

- tests/net.rs a_starttls_upgrade_without_a_connect_deadline_waits_the_read_one and a_tls_accept_without_a_connect_deadline_waits_the_read_one: one decision, `NetDeadlines::handshake`, shared by the upgrade and the accept, so one unit test, src/lib.rs a_handshake_without_a_connect_deadline_waits_the_read_one.
- tests/net.rs the_connect_deadline_leaves_no_timeout_on_a_tls_stream and the_deadlines_leave_no_timeout_on_a_plain_stream: one decision, a read asking none removing the timeout the socket was opened under, plain or secured, so one unit test, src/socket.rs the_connect_deadline_leaves_no_timeout_on_a_stream, with src/lib.rs a_read_asking_none_without_a_read_deadline_waits_for_ever.
