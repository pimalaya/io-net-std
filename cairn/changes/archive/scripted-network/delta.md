---
cairn: delta
change: scripted-network
---

## ADDED Requirements

### Requirement: The scripted network feature

The crate SHALL offer `script`, off by default and pulling no dependency, which adds the `script` module, the scripted network for tests (see script). It names no domain or runtime: it is the net module a test catalogue holds in place of the std host.

#### Scenario: A test enabling the feature
- GIVEN a crate whose tests take io-net-std with the `script` feature
- WHEN a test names `net: io_net_std::script;` in its catalogue
- THEN its coroutines run on a scripted network, no socket opened

### Requirement: The module of a test catalogue

Under the `script` feature, `io_net_std::script` SHALL export `Module<'a>`, naming `NetScript`, and `Slot`, naming io-net's `NetSlot`, so a test catalogue names it as `net: io_net_std::script;`, blocking (`app!`) or asynchronous (`app_async!`). The module SHALL be built from a configuration that is `AsRef<NetScript>`, `NetScript` itself included, by cloning it. `NetScript` SHALL be a handle: its clones share one network, so a test keeps one to script and inspect while the `App` holds another, and the `App`s of several threads may share one network. Its `Serve` and `ServeAsync` SHALL ask the vocabulary for io-net's `Net` group alone, no env module.

#### Scenario: A greeting read on a test catalogue
- GIVEN a catalogue holding the script, built from a script whose first connection replies `* OK ready`
- WHEN a coroutine connects, writes a command and reads
- THEN it reads `* OK ready`, and the script's first connection was written the command

#### Scenario: Two threads on one network
- GIVEN a script whose responder echoes each request, and an `App` per thread built from its clones
- WHEN each thread connects, writes and reads
- THEN each reads its own echo, and the script records both connections

### Requirement: A value beside the host

`NetScript` SHALL answer the requests through the methods `NetHostStd` answers them with, of the same shapes (`connect`, `tls_upgrade`, `tls_accept`, `read`, `write`, `close`, `bind`, `send_to`), and through `Serve<Net, V>`, so an application's own net module holds it in a variant beside `NetHostStd` and delegates to either. It SHALL have no front: `NetConnect` and `NetOpen` SHALL both open a scripted connection, so a module wrapping it may front `NetConnect` with `connect::net_connect`. A TLS upgrade and a TLS accept SHALL succeed on any connection open. Handles SHALL count from 0, connections and datagram sockets together, and never be minted again; a request on a handle closed or never opened SHALL fail with `NetError::Failed` over an `io::Error` of kind `NotFound`.

#### Scenario: An application's module in script mode
- GIVEN an application's net module holding `NetHostStd` or a script, set to a script replying `pong`
- WHEN a coroutine connects, writes `ping` and reads
- THEN it reads `pong`, and the script records the request `ping`

### Requirement: Connections scripted in turn

Each connection to a peer SHALL take the next connection scripted for it, with `NetScript::connection` (its steps) or `NetScript::refuse` (the connection fails with the error given). Past them, a connection SHALL open with no step of its own, unless the peer refuses the others (`NetScript::refuse_others`), which fails it with an `io::Error` of kind `ConnectionRefused`. A refused connection SHALL take no handle and SHALL be recorded.

#### Scenario: Refusals
- GIVEN a script refusing its first connection with `Interrupted`, scripting a second, and refusing the others
- WHEN three connections are asked
- THEN the first fails `Interrupted`, the second gets handle 0, the third is refused, and the three are recorded

### Requirement: Steps

A connection SHALL play its own steps in order, then the peer's shared steps (`NetScript::shared`), each taken by the first connection reaching it. A read SHALL first take what a reply left. Then the next step SHALL answer it:

- `Reply(bytes)`: the read gets as many as its buffer takes, the rest going to the next reads; none ends the stream;
- `Close`: the stream ends, as a server that closed it while it idled;
- `Reset`: the read fails with an `io::Error` of kind `ConnectionReset`, as a server that reset it while it idled;
- `End`: the stream ends, the server closing once the request came;
- `Fail(err)`: the read fails with `err`;
- `FailWrite(err)`: the next write fails with `err`, writing nothing, and a read meeting it ends the stream;
- `Hang`: an asynchronous catalogue never answers the read; a blocking read panics, since it cannot hang.

#### Scenario: A reply larger than the buffer
- GIVEN a connection replying `hello world`
- WHEN it is read into 4 bytes, then into 64
- THEN the first read gets `hell`, the second `o world`

#### Scenario: A hang under an asynchronous catalogue
- GIVEN a connection replying `ready`, then hanging
- WHEN an asynchronous catalogue reads it twice
- THEN the first read gets `ready` and the run stays pending at the second, never asking the script

### Requirement: A probe sees only the idle server

A read asking a zero timeout, the probe an HTTP layer sends to find whether an idle connection is still open, SHALL take what a reply left, else play a `Close` or a `Reset` scripted next, else answer `NetError::TimedOut`, playing nothing and asking no responder.

#### Scenario: A reply to come is not seen
- GIVEN a connection whose next step replies
- WHEN it is probed, then read
- THEN the probe answers `TimedOut` and the read gets the reply

#### Scenario: A close after the request is not seen
- GIVEN a connection whose next step is `End`
- WHEN it is probed, then read
- THEN the probe answers `TimedOut` and the read ends the stream

### Requirement: A script running dry

A read finding no step left SHALL be answered by the peer's responder (`NetScript::respond`), given the connection's last request, empty when none was written; the step it gives SHALL be played. The responder SHALL run with the network unlocked, so it may script or inspect it. Without a responder, the stream SHALL end, as a server closing it.

#### Scenario: A responder past the steps
- GIVEN a connection replying `first`, and a responder answering each request back
- WHEN `GET /a` is written and read, then `GET /b`
- THEN the reads get `first`, then `GET /b`

### Requirement: Peers

`NetScript::peer` SHALL give the same network scripting the connections to one name: `host`, `host:port` or a Unix socket's path. A connection SHALL go to the peer naming its host and port, else to the one naming its host, else to the network itself. The inspections of a peer SHALL see its own connections, those of the network every one.

#### Scenario: A port of its own
- GIVEN a peer `api.test` replying `api`, a peer `api.test:8443` replying `batch`, and the network replying `any`
- WHEN connections go to `api.test:443`, `api.test:8443` and `other.test:443`
- THEN they read `api`, `batch` and `any`

### Requirement: Records

`NetScript` SHALL record every request asked, in order, as a `NetScriptEvent` (`events`): connections with their handle or none, TLS upgrades with the name and ALPN asked, TLS accepts, writes with their bytes (failed ones included), reads with the timeout asked, closes, binds and datagrams sent. It SHALL record each connection asked (`connections`): its endpoint and profile, its handle, whether it was closed, and its requests, a request being the bytes written between two reads answered (a probe answered `TimedOut` answers none). `requests` SHALL give every request in the order each began, whatever its connection; `left` the steps no request played, of the connections opened and to open and the shared ones, a refusal to come counting one.

#### Scenario: Requests across connections
- GIVEN two connections
- WHEN the first is written `GET /1 ` and `HTTP/1.1`, the second probed then written `GET /2`, the first read then written `GET /3`
- THEN the requests are `GET /1 HTTP/1.1`, `GET /2` and `GET /3`, the first connection holding the first and the third

### Requirement: Datagrams and no wait

`NetScript::bind` SHALL give a datagram socket the next handle and the address asked, port 0 taking the next port from 49152 on. `send_to` SHALL record the datagram and hand the buffer back emptied, a socket closed or unknown failing. `NetWait` SHALL be refused with `NetError::Failed` over an `io::Error` of kind `Unsupported`: the script holds no datagram to receive and no clock.

### Requirement: Bytes only

The script SHALL know no protocol: it scripts and records bytes, a test building the HTTP, IMAP or SMTP answers it scripts.

## MODIFIED Requirements

## REMOVED Requirements
