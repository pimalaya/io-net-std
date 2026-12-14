---
cairn: log
change: two-level-tests
landed: 2026-12-14
---

# Tests on two levels

The suites follow GUIDELINES tests-002 (change two-level-tests, still active for the owner's questions Q2 to Q5 and gap 2).

`net_connect` is now unit tested by hand in src/connect.rs: a `Pump` over a vocabulary of the test, each `NetYield` and `EnvGet` answered in process, the proxy's bytes given as each read's answer. tests/connect.rs and its fake net and env modules are gone, and so is tests/module.rs with its hand-written SOCKS5 and HTTP proxies and its fake env module. The decisions the host takes are pure functions unit tested in their file: the read wait (`net_read_wait`), the deadlines of a profile (`net_deadlines`), the socket timeout to set (`net_timeout_change`), the restore of a non-blocking read (`net_restored`) and the acceptor of a TLS accept (`net_acceptor`); each call site uses its function, the behaviour unchanged. tests/no_provider.rs is a unit test of `missing_provider`.

tests/proxy.rs names the real env module for its six tunnels; the two system-proxy tests keep the configuration's environment until Q4 is ruled. A CI job now runs the 3proxy suite. A Unix-domain endpoint is tested on a real socket in a temporary directory. tests/catalogue.rs carries io-free's catalogue tests that need a real module (out-of-step marks, sized buffers, buffers kept across `App`s, a layer forwarding into the catalogue) over the net module on loopback, for io-free to delete its fakes.

Test counts per binary with all features, before then after: lib 13 then 52, answer 3 then 3, client 2 then 2, connect 25 then gone, datagram 5 then 3, module 8 then gone, net 34 then 21, no_provider 0 (1 without a TLS feature) then gone, proxy 8 ignored then 8 ignored, catalogue new with 6. The mapping of every test is in the change's tasks.md.
