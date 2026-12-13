---
cairn: log
change: bootstrap
landed: 2026-12-13
---

# Bootstrap

Carved out of io-free-hosts' `net` and `tls` modules (io-free-hosts 94a82b2, master), whose history holds this code's past. io-free's change the-core-knows-no-request (rulings of 2026-12-13) leaves the core naming no request: each domain becomes a crate of its own, `io-<id>`, and each host one more, `io-<id>-<host>`. This is the network domain's blocking std host, and the base of its hosts on other runtimes.

The host, its settings, its proxies, its connect front and its TLS came over unchanged in behaviour. What changed is the shape around them:

- paths: the crate root is the net module (`NetHostStd`, `NetProfileAddError`, `Module<'a>`, `Slot`), so a catalogue reads `net: io_net_std;`; `io_free_hosts::net::view`, `net::proxy`, `net::connect` and `tls` became `io_net_std::view`, `proxy`, `connect` and `tls`; the host's own submodules (open, secure, datagram, socket, transport) stay private;
- requests: from io-net (`io_net::*`, `NetAsk`, `NetAnswer`, `NetSlot`) and io-env (`EnvGet`, `EnvAsk`), `Handle` and `ReadView` from `io_free::buffer`, failures through io-free's `Fallible` (`answer.fail::<Q>(err)`);
- features: the TLS providers alone (`rustls-ring` by default, `rustls-aws`, `native-tls`, `vendored`); the `net`, `std` and `env` features of io-free-hosts are gone, the crate being the net std host and its front asking io-env's `EnvGet`;
- closes: the host no longer removes a stream's read buffer when it answers its close, the pump forgetting it as it hands the close out (io-free's `App::close` is gone); handles are never minted again, so the host has no buffer to forget;
- the provider configurations (`tls::tls_provider`, `tls::rustls::client_config` and `server_config`, `tls::native_tls::connector_builder` and `acceptor`) became public, for the net hosts of other runtimes;
- the devshell puts OpenSSL on `LD_LIBRARY_PATH`, which the `native-tls` test binaries load;
- Cargo.lock holds rustls at 0.23.46, as io-free-hosts' did: 0.23.49 deprecates `ClientConfig::builder` and ring's `default_provider`, which `-D warnings` refuses, and moving off them is a change of its own.

The net tests of io-free-hosts came over with the host (answer, client, connect, datagram, module, net, proxy and its Docker script, and the unit tests of the proxy, socket, secure and host modules), each catalogue naming a test-local env module serving `EnvGet` where io-free-hosts named its `env::std`. The tls and starttls examples came over the same way.

Capabilities recorded: net, proxy, tls, features.
