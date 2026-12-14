---
cairn: log
change: scripted-network
landed: 2026-12-14
---

# A scripted network for tests

The `script` feature adds `io_net_std::script`, the one scripted network GUIDELINES tests-002 asks every test scripting io-net's answers to take (capability script, features requirement "The scripted network feature"). No dependency was added.

Decisions taken while deriving it from the copies:

- One handle type, `NetScript`, cloneable, the network behind a mutex: a test keeps a clone to inspect, the `App`s of several threads share one network (io-pim-discovery's compose orchestrator). The module is built from a configuration `AsRef<NetScript>`, so `App::new(&script)`, or a configuration the library builds its `App`s from.
- Method parity with `NetHostStd` (`read(handle, spare, timeout)` and the others), so a wrapper records the bytes a read filled (neverest's `Exchange`) or slices a read (carillon's shutdown flag) on either.
- A reply is handed as a real socket would, as many bytes as the buffer takes, the rest to the next reads; most copies grew the buffer to hand it whole. A full buffer fails the read with `BufferFull` rather than panicking.
- A connection past the scripted ones opens on the shared steps by default (the canned modules, cardamum, himalaya); neverest's refusal is `refuse_others`, cardamum's `once` and io-webdav's `max_connects` are scripted connections followed by `refuse_others`.
- Neverest's probe semantic: a zero-timeout read sees only a `Close` or a `Reset` scripted next. Neverest's `EndUnseen` is `End`, `ResetUnseen` a `Fail` of a reset, `Timeout` a `Fail(TimedOut)`, `Broken` a `FailWrite`.
- The responder gets the connection's last request as bytes, not an HTTP request line, and returns a step; it runs with the network unlocked.
- A request is the bytes written between two reads answered, as cardamum's `answered` flag split them; neverest split at an HTTP request line, which a byte-level script cannot know.
- Expectations are records asserted after the run (`events`, `connections`, `requests`, `left`), not panics at the request that differs, as the strict scripts of io-http, io-smtp, io-managesieve and io-oauth did.

Copies at io-net's level, which may take the module: neverest's `scripted::Server` (its `NEVEREST_SCRIPT_DUMP` file and the HTTP request-line helpers stay the application's), cardamum, calendula, carillon and himalaya's `http_script` (their HTTP response builders stay theirs), the net modules of io-gmail, io-gcal, io-gpeople, io-gtasks, io-msgraph (`NetCanned`), io-jmap (`NetServer`), io-webdav (`NetWire`), io-imap (`NetReplies`, `hang` being `Hang`), io-pim-discovery (`NetFake`, its HTTP and DNS framing becoming responders), io-http, io-smtp, io-managesieve and io-oauth (`NetScripted`, their in-flight checks becoming assertions on the records), and io-net-std's own tests/connect.rs. The hand-written pumps of io-http, io-smtp, io-managesieve and io-imap over their own vocabularies may call the methods with their `Answer`.

Copies at another level, which cannot: the `script` runners answering io-http's `Http` vocabulary in io-http, io-gmail, io-gcal, io-gpeople, io-gtasks, io-msgraph, io-jmap, io-webdav and io-pim-discovery; io-imap's body stream host (its own vocabulary of body requests); the filesystem scripts of io-vdir and io-maildir (io-fs); neverest's `Streams`, which serves connections over a test's own `Read + Write` streams rather than a script.

Left out: a chronological log with outcomes per request (the events carry the requests only), failures scripted for a TLS upgrade or a close (no copy scripts one), datagrams received through `NetWait`, and neverest's per-connection `answer` appending to the connection opened last (its uses map to the shared steps).
