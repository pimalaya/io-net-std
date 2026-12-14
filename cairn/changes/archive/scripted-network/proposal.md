---
cairn: change
id: scripted-network
status: landed
created: 2026-12-14
---

# A scripted network for tests

## Why

GUIDELINES tests-002, ruled on 2026-12-14, keeps every test going through a host or a network in tests/, and says a test scripting the answers to io-net's requests takes io-net-std's `script` module, never a copy of its own. The family held about twenty copies: neverest's scripted server and its `Streams`, the HTTP scripts of cardamum, calendula, carillon and himalaya, and the canned, scripted, wire and fake net modules of the libraries' tests (io-http, io-imap, io-smtp, io-managesieve, io-oauth, io-gmail, io-gcal, io-gpeople, io-gtasks, io-msgraph, io-jmap, io-webdav, io-pim-discovery), plus io-net-std's own tests/connect.rs. They agreed on most of the semantic and differed on the rest.

## What

A `script` feature, off by default and pulling no dependency, adding `io_net_std::script`:

- `NetScript`, a cloneable handle on one in-memory network: the module of a test catalogue (`net: io_net_std::script;`, built from a configuration `AsRef<NetScript>`), blocking and asynchronous, and a value an application's own net module holds beside `NetHostStd`, sharing its request methods;
- connections scripted in turn (`connection`, `refuse`, `refuse_others`), steps per connection (`NetScriptStep`: `Reply`, `Close`, `Reset`, `End`, `Fail`, `FailWrite`, `Hang`), shared steps any connection draws from (`shared`, `reply`, `replies`), a responder past them (`respond`), else the stream ends;
- the probe semantic the copies agreed on: a zero-timeout read sees only what the server did while idle;
- peers routing by host or host and port (`peer`);
- records: every request in order (`events`), each connection and its requests split at each read answered (`connections`, `requests`), the steps left (`left`);
- datagram sockets bound and sent from, recorded only; `NetWait` refused.

Bytes only: no HTTP, JSON or IMAP helper.

Consumers moved: none in this change. Every crate holding a copy at io-net's level may take the module (see the log entry for the mapping); io-net-std's tests/connect.rs, a copy fronting `NetConnect` with `net_connect`, is left for its own change since moving it gates its 25 tests behind the feature.
