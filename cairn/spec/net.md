---
cairn: spec
capability: net
status: current
---

# Net

The blocking net module of an application's catalogue: this crate. A protocol crate on io-net opens no socket: its coroutines ask to connect, to secure a stream with TLS, to read, to write, to close and to send datagrams, and the application's catalogue answers. `NetHostStd`, built from the application's `NetView`, answers every request plainly but `NetConnect`, which its front answers by deciding the route (see proxy), so a protocol crate declares no TLS feature and no proxy, and the application picks the provider here (see features). A stream is a plain socket, TCP or Unix-domain, secured in place when asked, as the client or as the server of the handshake: under Rustls the session sits beside the socket, ciphering each write and deciphering each read, under Native TLS it owns the socket, and either way the handle the coroutine holds never changes.

### Requirement: The net module of a catalogue

The crate root SHALL export `Module<'a>`, naming `NetHostStd`, and `Slot`, naming io-net's `NetSlot`, so an application names it in its `app!` as `net: io_net_std;`. `NetHostStd` SHALL be built from a `NetView` only, which it shares (`NetHostStd::new(Arc<NetView>)`, or `Module::new` from the application's configuration through `AsRef<Arc<NetView>>`), its profiles, deadlines and server certificate read from it for the host's life: no constructor argument and no setter SHALL be left for an application to pass, since a forgotten proxy would connect directly and silently. `NetHostStd` SHALL borrow nothing, so an `App` holding it outlives the configuration it was built from and an application keeps it beside a long-lived session without leaking its view. `NetView` SHALL keep implementing `AsRef<NetView>` for modules borrowing it; no crate can implement `AsRef<Arc<NetView>>` for an `Arc`, so a configuration that is the view alone is a newtype of the application's. The module's `Serve<Net, V>` SHALL ask the catalogue's vocabulary for every request of io-net's `Net` group and io-env's `EnvGet`: a catalogue naming it names an env module too (io-env-std, or any module serving `EnvGet`).

#### Scenario: A configuration projecting its network settings
- GIVEN an application whose configuration implements `AsRef<Arc<NetView>>`
- WHEN it builds its `App` holding io-net-std and an env module
- THEN a library's session runs on it with the TLS, the proxy and the deadlines of that view, and nothing else to set

#### Scenario: An App outliving its configuration
- GIVEN an `App` holding io-net-std, built from a configuration dropped right after
- WHEN a session connects on it
- THEN it connects with that configuration's view, which no application leaked

### Requirement: What every net host shares

io-net-std SHALL be the base of the net hosts of other runtimes (io-net-tokio, io-net-smol), which cannot take these items from io-net since io-socks and io-http depend on it. It SHALL keep public, runtime-free where they are coroutines or data: the settings (`view::NetView`, `view::NetProfileView`), the proxies (`proxy`), the front deciding a connection's route (`connect::net_connect`), and the TLS settings with the provider configurations built from them (`tls`, see tls). The std sockets, transports and the host's own state SHALL stay private. No module SHALL re-export another's items.

### Requirement: A connection decided by the front

`NetHostStd` SHALL answer every `NetConnect` through its front, `connect::net_connect` run on the same catalogue over the view it was built from, the handle that coroutine ends with answering the library. A `NetConnect` reaching `serve`, which no catalogue does, SHALL be refused with `NetError::Failed` over an `io::Error` of kind `Unsupported`, never opened directly. `NetOpen` SHALL open the endpoint itself, as `connect` does.

#### Scenario: A library connecting
- GIVEN an `App` holding io-net-std, whose view names a SOCKS5 proxy
- WHEN a library's session asks `NetConnect` to a server
- THEN the host sees a `NetOpen` to the proxy, the handshake's writes and reads, and the session gets the stream to the server

### Requirement: io-net network answers

`NetHostStd` SHALL answer the io-net network requests for a blocking std application, one public method per request: `connect`, `tls_upgrade`, `tls_accept`, `read`, `write`, `close`, `bind` and `send_to`.

- `connect` opens TCP directly (an IPv6 literal taken with or without brackets), implicit TLS with the provider the TLS of its profile picks, or a Unix-domain socket, and returns a new handle; handles count from 0, streams and datagram sockets counting together.
- `tls_upgrade` secures a plain TCP stream in place under the same handle as the client of the handshake, verifying the certificate against the name its request asks, whatever the stream connected to (through a proxy, the stream connected to the proxy and the name is the target's), and refuses a stream naming no host (an attached one) and any stream that is not plain TCP.
- `tls_accept` secures a plain TCP stream in place under the same handle as the server of the handshake (see "TLS accepted as the server").
- `read` deciphers when the stream is secured; under a timeout, the one the read asks or else the host's read deadline, a socket read that waits longer answers `NetError::TimedOut`.
- `write` sends every byte, ciphered when secured, before returning.
- `close` drops a stream or a datagram socket.
- The ALPN list of each handshake is the one its request names, under Rustls and Native TLS alike.
- A timeout passing answers `NetError::TimedOut`; every other failure keeps its source chain inside `NetError::Failed`.

- A TCP connect failing SHALL name what it was opened to (see "A failed connect names its peer").

#### Scenario: An upgrade verifying the name it asks
- GIVEN two plain streams opened to `127.0.0.1`, a server there holding a certificate for `localhost` alone
- WHEN one is upgraded asking `localhost` and the other asking `example.org`
- THEN the first handshake succeeds and the second fails

### Requirement: A failed connect names its peer

A TCP connect that fails (refused, unreachable, given up by the system, a name that does not resolve) SHALL answer `NetError::Failed` over an `io::Error` of the kind of its cause, holding a `connect::NetConnectError`: `connect HOST:PORT` for the endpoint, `connect socks5 proxy HOST:PORT` or `connect http proxy HOST:PORT` for a proxy, its source the cause. These are the words of pimalaya-stream 0.4.1. The peer SHALL be one level of the chain. The host is the one asked, an IPv6 literal without its brackets, and no credentials SHALL be held or shown. The host names the endpoint, `NetConnectError::target` building the answer for the hosts of other runtimes too; `net_connect` puts the proxy in its place, or above the answer of a host that names nothing.

The connect timeout passing SHALL stay `NetError::TimedOut`, which holds no source and so names no peer; the host SHALL log the address at debug. A failed TLS handshake and a failed Unix-domain connect SHALL name no address.

#### Scenario: A refused connection
- GIVEN a port of `127.0.0.1` nobody listens on
- WHEN a session connects to it, plain or over implicit TLS
- THEN the sources of the error read `connect 127.0.0.1:PORT`, then `Connection refused (os error 111)`, and the first is an `io::Error` of kind `ConnectionRefused`

#### Scenario: A proxy that is down
- GIVEN a profile through a SOCKS5 proxy with credentials, on a port of `127.0.0.1` nobody listens on
- WHEN a session connects to `mail.test`
- THEN the sources of the error read `connect socks5 proxy 127.0.0.1:PORT`, then `Connection refused (os error 111)`, and neither the messages nor the `Debug` of the error show the credentials

#### Scenario: A name that does not resolve
- WHEN a session connects to a host the resolver refuses
- THEN the sources of the error read `connect HOST:PORT`, then the resolver's error

### Requirement: One answer per network request

`NetHostStd` SHALL implement io-free's `Serve` for io-net's `Net` group alone, which holds every network request, as one module: streams and datagram sockets in one handle table. It SHALL answer `NetConnect` through its front (see "A connection decided by the front"), `NetTlsAccept` with `tls_accept` (see "TLS accepted as the server"), `NetBind` and `NetSendTo` with `bind` and `send_to` (see "Datagram sockets"), `NetWait` with `wait` (see "A wait on a poller"), and answer each other request with the method matching it. Answering a close, it SHALL drop the socket alone and leave the read buffers: the pump forgets the stream's buffer and out-of-step mark as it hands the close out, whatever the host answers. Handles SHALL never be minted again, so the host never has to forget a buffer for a number reused.

#### Scenario: A stream closed
- GIVEN a stream whose read buffer holds unread bytes
- WHEN the host serves its close
- THEN the socket is closed and the pump forgot the buffer, the host leaving the buffers alone

#### Scenario: Sockets and streams in one table
- GIVEN an `App` holding io-net-std
- WHEN a coroutine connects a stream, binds a socket, then closes both
- THEN the socket takes the handle after the stream's, and a send on it after its close fails

#### Scenario: A server coroutine on a catalogue
- GIVEN an `App` holding io-net-std, whose view holds a server certificate, and a stream attached to it
- WHEN a server coroutine run on the `App` accepts TLS offering `smtp`, then echoes a line
- THEN the client negotiates `smtp` and reads the echo

### Requirement: Network settings per profile

`NetHostStd` SHALL hold one TLS configuration per profile of its view (`NetView::profiles`, profile 0 alone with the default TLS in `NetView::default`). Each profile also names its proxy (see proxy), which the host never reads: the front decides the route, the host opens what it is asked. A connection over implicit TLS SHALL be secured with its profile's TLS; a STARTTLS upgrade, and the upgrade past a tunnel, SHALL use the TLS of the profile its stream was opened with. A connection naming a profile the host does not hold SHALL fail. Under rustls, the handshakes of one profile share one configuration per ALPN list (see tls, "One rustls configuration per profile").

`NetHostStd::profile_add` SHALL add a profile and its settings (`NetProfileView`) to a host already built, for a connection whose settings are known late: its TLS secures its streams as a profile of the view does, the front reads its proxy, and its deadlines apply. A profile the host holds, of the view or added before, SHALL be refused with `NetProfileAddError::Exists`, its settings kept: no setting the host was built with is ever replaced. The host SHALL take its own copy of a shared view, so the configuration it was built from does not change.

#### Scenario: A profile added to a built App
- GIVEN an App whose view holds profile 0 alone
- WHEN profile 1 is added with a SOCKS5 proxy, then added again
- THEN the second add is refused, a connection of profile 1 tunnels through that proxy, and the configuration still holds profile 0 alone

#### Scenario: Two trusts on one host
- GIVEN a host whose profile 0 trusts the system roots and whose profile 1 trusts a private CA
- WHEN it connects to a server holding a certificate of that CA, once with each profile
- THEN the connection of profile 1 succeeds and the one of profile 0 fails

#### Scenario: Unknown profile
- WHEN a connection names a profile the host was never given
- THEN it fails before opening any socket

### Requirement: A zero read timeout reads without blocking

`NetHostStd::read` asking a zero timeout SHALL hand the plaintext a TLS session already holds, else read the socket without blocking, and SHALL answer `NetError::TimedOut` at once when nothing came, arming no socket timeout. The socket SHALL block again once the read is answered. When its blocking mode cannot be restored, the read SHALL be answered as it came, its bytes kept, and the stream SHALL be dropped, its next request failing. The read SHALL NOT ask again a socket that is not ready, nor change the timeouts its socket carries.

#### Scenario: An idle connection probed
- GIVEN a TLS stream whose server sent nothing since the handshake
- WHEN a coroutine reads it a hundred times with a zero timeout
- THEN each read answers `TimedOut`, all of them within 50 ms, and the next blocking read gets the server's reply

### Requirement: Connect and write deadlines

`NetHostStd` SHALL hold a connect timeout and a write timeout, `NetView::connect_timeout` and `NetView::write_timeout`, both `None` by default, for every profile setting none of its own (see "Deadlines per profile"). Under a connect timeout, each socket operation of opening a stream SHALL wait that long at most: the TCP connect to each address the name resolves to and the TLS handshake of an implicit TLS endpoint, of `tls_upgrade` and of `tls_accept`, under each TLS provider. Without a connect timeout, each socket operation of the handshake of `tls_upgrade` and of `tls_accept` SHALL wait the read timeout at most, as a STARTTLS handshake of pimalaya-stream's `Stream` did under the read timeout its socket carried; the TCP connect and the handshake of an implicit TLS endpoint are then unbounded. Those timeouts SHALL NOT bound a later request, each setting the timeout it wants (see "Socket timeouts set only when they change"). Under a write timeout, each socket write of `write` SHALL wait that long at most, and a write timing out SHALL drop its stream. Under rustls, the records a session sends while `read` reads (an alert refusing a TLS 1.2 renegotiation) SHALL wait the write timeout too, a write failing there dropping the stream; rustls holds a key update back for the next write. Under native-tls the platform library decides what a read sends, each such write waiting the write timeout too, one timing out being a socket not ready to the read. A timeout passing SHALL answer `NetError::TimedOut`, and a zero timeout SHALL stand for the shortest a socket takes. Without timeouts, connects and writes SHALL wait as long as the peer takes. The connect timeout bounds each address apart, so a name resolving to several addresses may take it once per address. The name resolution and the connect of a Unix-domain socket are not bounded, std offering no timeout for either: only the system resolver's own timeouts end a resolution.

#### Scenario: A server that never answers the ClientHello
- GIVEN a host with a connect timeout of 100 ms
- WHEN it connects to a TLS endpoint that accepts the connection and sends nothing
- THEN the connect answers `TimedOut` within seconds, not when the server closes

#### Scenario: A TLS read writing to a peer that reads nothing
- GIVEN a host with a write timeout of 100 ms and a rustls stream whose peer reads nothing, its socket buffers full
- WHEN a read processes a record the session must answer
- THEN the read answers `TimedOut` within seconds and the stream is dropped, its next request failing

#### Scenario: A peer that stops reading
- GIVEN a host with a write timeout of 100 ms and a stream whose peer reads nothing
- WHEN it writes 64 MiB
- THEN the write answers `TimedOut` and the stream's next write fails

#### Scenario: A stream opened under a deadline
- GIVEN a host with a connect timeout of 100 ms
- WHEN its stream is read with no timeout and the reply comes 300 ms later
- THEN the read gets the reply

#### Scenario: A STARTTLS peer that never answers, no connect timeout
- GIVEN a host with a read timeout of 100 ms and no connect timeout
- WHEN it upgrades a stream whose peer answered `STARTTLS` then sends nothing, or accepts TLS on a stream whose client sends nothing
- THEN the upgrade or the accept answers `TimedOut` within seconds

### Requirement: Read deadline

`NetHostStd` SHALL hold a read timeout, `NetView::read_timeout`, `None` by default, for every profile setting none of its own (see "Deadlines per profile"). A read asking no timeout, through `read` or the module's `serve`, SHALL take it: each socket read SHALL wait that long at most, then answer `NetError::TimedOut`. A read asking a timeout SHALL keep its own, a zero one still reading without blocking. Without a connect timeout, it SHALL also bound the handshakes of `tls_upgrade` and `tls_accept` (see "Connect and write deadlines"). A zero read timeout SHALL stand for the shortest a socket takes. Without it, a read asking none SHALL wait as long as the peer takes.

#### Scenario: A silent server
- GIVEN a host with a read timeout of 100 ms and a stream whose peer sends nothing
- WHEN a coroutine reads it with no timeout, through the catalogue
- THEN the read answers `TimedOut` within seconds

#### Scenario: A zero-timeout read
- GIVEN a host with a read timeout of 100 ms and an idle stream
- WHEN it is read 100 times with a zero timeout
- THEN every read answers `TimedOut` at once, the 100 under 50 ms

### Requirement: Deadlines per profile

A profile MAY replace the view's deadlines for the streams opened with it: `NetProfileView::connect_timeout`, `read_timeout` and `write_timeout`, each `None` by default, taking the view's. `NetHostStd` SHALL apply the timeouts of the profile a stream was opened with: the connect timeout to its connect and to the handshakes of `tls_upgrade` and `tls_accept`, the read timeout to a read asking none and, without a connect timeout, to those handshakes, the write timeout to its writes and to the records a TLS read sends. A stream attached is of profile 0, taking the view's timeouts when the view holds no profile 0. Since `None` takes the view's, a profile cannot wait for ever under a view's timeout. A profile setting none SHALL behave exactly as the view's deadlines say.

#### Scenario: Two read deadlines on one host
- GIVEN a host with a read timeout of 60 s, whose profile 1 sets its own of 100 ms
- WHEN a stream of profile 1 and a stream of profile 0 are read with no timeout, the peer of profile 0 replying 300 ms later
- THEN the read of profile 1 answers `TimedOut` after 100 ms at least and within seconds, and the read of profile 0 gets the reply

### Requirement: A write of any size

`write` SHALL send every byte whatever its size, under Rustls feeding the session what it takes and sending its records in turn.

#### Scenario: A write larger than the session buffers
- GIVEN an implicit TLS stream under Rustls
- WHEN a coroutine writes 1 MiB
- THEN the write succeeds and the server reads the 1 MiB whole

### Requirement: Socket operations run again

A socket operation of `NetHostStd` that a signal interrupted (`io::ErrorKind::Interrupted`) SHALL run again: the reads of plain, rustls and native-tls streams, the writes and flushes of plain and rustls streams, each step of a rustls handshake.

A read under a timeout, the one it asks or the host's, SHALL take a monotonic deadline at its start, shared by every socket read of the request. A socket answering not ready (`WouldBlock` or `TimedOut`) before that deadline SHALL be read again for the time left, after a pause of 1 ms doubling up to 250 ms and never longer than the time left; at or past the deadline the read SHALL answer `NetError::TimedOut`. Under a write timeout each socket write and flush of a plain or rustls stream, and under the deadline of a handshake (its connect timeout, or the read timeout of an upgrade or an accept) each step of a rustls handshake, SHALL take its own deadline the same way, so a write that progresses never runs out. No byte SHALL be sent twice: a plain write resumes after the bytes its socket took, and a rustls session keeps the records it has not sent.

Without a timeout a socket not ready SHALL NOT be asked again, its failure answered as it came; a zero-timeout read SHALL answer `NetError::TimedOut` at once.

A native-tls write SHALL NOT be run again on a socket not ready: native-tls documents no rule for repeating a write its socket refused, so it fails as it came, a timeout dropping the stream; std's `write_all` runs an interrupted one again. A native-tls handshake is not run again either.

#### Scenario: A read interrupted by a signal
- GIVEN a stream read under a timeout
- WHEN the socket read answers `Interrupted`, then bytes
- THEN the read answers the bytes

#### Scenario: A socket not ready before the deadline
- GIVEN a stream read under a timeout of 5 s
- WHEN the socket answers not ready at once, twice, then bytes
- THEN the read answers the bytes, each further attempt waiting the time left at most

#### Scenario: A socket not ready until the deadline
- GIVEN a stream read under a timeout of 40 ms
- WHEN the socket answers not ready every time
- THEN the read answers `TimedOut` once 40 ms have passed, not before

### Requirement: Socket timeouts set only when they change

`NetHostStd` SHALL remember the read and write timeouts the socket of each stream carries, and SHALL set one only when a request wants another: a read its read timeout, a write, a handshake and what a TLS session sends while reading its write timeout. No request SHALL remove a timeout once answered; a request asking none SHALL remove the one its socket carries before it runs. A zero-timeout read SHALL leave both timeouts as they are. A TCP socket opened under a connect timeout SHALL be given it as its read and write timeouts. A timeout that cannot be set SHALL fail the request.

#### Scenario: A timeout kept, then removed
- GIVEN a stream read with a timeout of 100 ms, which timed out
- WHEN it is read with a zero timeout, then with none once the peer wrote
- THEN its socket still carries the 100 ms after the zero-timeout read, and none after the last

#### Scenario: Two timeouts in turn
- GIVEN a stream whose peer sends nothing
- WHEN it is read with a timeout of 50 ms, then 400 ms, then 50 ms
- THEN each read answers `TimedOut` after its own timeout

#### Scenario: A read asking none after one asking a timeout
- GIVEN a stream read with a timeout of 50 ms, which timed out
- WHEN it is read with no timeout and the peer writes 300 ms later
- THEN the read gets the bytes

### Requirement: TLS accepted as the server

The view's `NetView::tls_accept` SHALL give the host the certificate chain and key it presents when it accepts TLS (`TlsAccept`, see tls), `None` by default. `NetHostStd::tls_accept` SHALL run the server side of the handshake over a plain TCP stream with the provider `TlsAccept` picks, accepting the ALPN list its request names, under the connect timeout, else the read timeout, and keep the stream's handle. Without a certificate it SHALL fail with `NetError::Failed` over an `io::Error` of kind `Unsupported`, the stream left plain; a stream that is not plain TCP SHALL be refused as `tls_upgrade` refuses it.

#### Scenario: STARTTLS on a server
- GIVEN a host holding a certificate for `localhost` and a stream it attached from a listener
- WHEN it accepts TLS on the stream with the ALPN list `smtp`, and a rustls client offering `smtp` connects
- THEN the handshake completes with `smtp` negotiated, under Rustls and Native TLS alike, and the stream reads and writes through the session under its handle

#### Scenario: No certificate
- GIVEN a host never given a certificate
- WHEN it accepts TLS on a stream
- THEN it fails as `Unsupported` and the stream still writes in plain

### Requirement: Streams the application opened

`NetHostStd::attach` SHALL take in a TCP stream the application opened, a server's accepted connection, give it the next handle and answer its requests as those of a stream the host connected, the timeouts the socket carries being the ones the host starts from. An attached stream names no host, so `tls_upgrade` refuses it.

#### Scenario: A socket keeping its last timeout
- GIVEN an attached stream read with a timeout of 100 ms, which timed out
- WHEN it is read with a zero timeout, then with none once the peer wrote
- THEN its socket still carries the 100 ms after the zero-timeout read, and none after the last

### Requirement: Datagram sockets

`NetHostStd::bind` SHALL bind a UDP socket on the address `NetBind` names and answer its handle with the address bound, the port the system picked for port 0. `NetHostStd::send_to` SHALL send a datagram whole from the socket named, a datagram sent in part failing, and hand the buffer back emptied. When the socket send buffer is full, `send_to` SHALL wait for the socket to be writable on the poller, for the write timeout of the default profile at most, then answer `NetError::TimedOut`, the datagram never sent in part. `close` SHALL drop a datagram socket as it drops a stream, taking it out of the poller first.

#### Scenario: A datagram to a peer
- GIVEN a socket bound on `127.0.0.1:0`
- WHEN it sends `hello` to a peer
- THEN the peer receives `hello` from the address bound, and the buffer comes back empty

#### Scenario: A send into a full buffer
- GIVEN a socket whose send buffer is full and a write timeout of 100 ms
- WHEN a coroutine sends a datagram
- THEN the send waits for writability on the poller and answers `TimedOut` after 100 ms if the buffer stays full, else sends the datagram whole

### Requirement: Datagram buffer sizes

The host MAY be told the buffer sizes of every datagram socket it binds: `NetHostStd::datagram_buffers(recv, send)`, in bytes, both `None` by default, keeping the system's sizes. The setting lives on the host, next to `profile_add`, not on `NetView`. `bind` SHALL set each size the host holds on the socket (`SO_RCVBUF`, `SO_SNDBUF`, through the `socket2` crate) before answering, and SHALL fail with `NetError::Failed` when the system refuses one, the socket dropped. The system decides what it keeps: Linux caps a size at `net.core.rmem_max` or `net.core.wmem_max` without failing and doubles it for its bookkeeping, so a size asked is a request, not a guarantee. Streams keep the system's buffers, which TCP tunes itself.

#### Scenario: Small buffers asked
- GIVEN a host told a receive buffer of 4096 bytes and a send buffer of 8192
- WHEN the host binds a socket
- THEN the socket's buffers are at least those sizes and smaller than the system's defaults

### Requirement: A wait on a poller

`NetHostStd::wait` SHALL answer `NetWait` on a poller (the `polling` crate: epoll, kqueue, IOCP or poll), watching the datagram sockets and streams (plain, TLS, Unix-domain) of the wait for readability. It SHALL answer, in this order of priority, `NetWoken::Notified` when a notification is pending, else the first datagram or the stream bytes ready on a handle (`NetAnswer::received`, one datagram whole with its peer, or `NetAnswer::streamed`, each with the clock), else `NetWoken::Deadline` once the deadline has passed. The deadline and every `now` answered SHALL be on io-time-std's `now()`, the process-wide clock `TimeNow` answers (see the io-time-std spec), so a coroutine mixing both sees one clock. A datagram not matching the wait's `NetFilter` SHALL be dropped, the filter being plain data the host applies, and the wait SHALL go on for the time left. A datagram SHALL be read whole and alone: one per wait, the next left in the socket, so two waits in a row lose none. A stream read by a wait SHALL answer as a read does (zero bytes at its end).

A stream whose transport may hold decrypted plaintext the socket does not show (TLS under Rustls or Native TLS) or is lost SHALL be read without blocking before the host polls, so plaintext already decrypted and buffered ends the wait at once, as unread bytes do in the pump; a plain stream is read once the poller tells it readable. A handle the host does not hold SHALL fail the wait as `NetError::Failed` over an `io::Error` of kind `NotFound`. A poll interrupted by a signal SHALL answer `NetError::Interrupted`. A datagram socket SHALL be non-blocking for its whole life and stay registered in the poller across waits while a wait watches it, re-armed only after an event was delivered (events being oneshot), and taken out when a wait no longer names it or it is closed. Before polling, a wait SHALL try each datagram socket it names with a non-blocking receive, so a datagram already queued answers it with no poll. A wait SHALL leave no stream registered in the poller once it returns: streams are registered for each poll and taken out after.

`NetHostStd::notifier` SHALL give a `NetNotifier`, cloneable, `Send` and `Sync`, whose `notify` ends the wait pending on the host, or the next one if none is, with `NetWoken::Notified`: notifications sent before it count as one. The poller is created at the first `notifier` or the first wait.

#### Scenario: A datagram on one of several handles
- GIVEN two bound sockets and a peer sending `hello` to the second
- WHEN a coroutine waits on both with a deadline far ahead
- THEN the wait answers a datagram on the second socket, from the peer, holding `hello` whole, with the host's clock

#### Scenario: The deadline
- GIVEN a wait on a bound socket with nothing sent, its deadline 80 ms ahead on io-time-std's clock
- WHEN no datagram comes
- THEN the wait answers `Deadline` after 80 ms with a clock past the deadline

#### Scenario: A notification from another thread
- GIVEN a wait with no deadline, and a notifier from the host
- WHEN another thread calls `notify` 80 ms later
- THEN the wait answers `Notified`; a `notify` sent while no wait is pending ends the next wait only

#### Scenario: Decrypted plaintext in a TLS session
- GIVEN a TLS stream whose session holds plaintext past what the last read took, the socket silent
- WHEN a coroutine waits on it
- THEN the wait answers those bytes at once, without waiting for the socket

#### Scenario: A filter dropping a datagram
- GIVEN a wait filtering datagrams from peer A, datagrams from peer B queued before and after A's
- WHEN the wait runs
- THEN it answers A's datagram, B's before it dropped, and B's after it is still there for the next wait

#### Scenario: Two waits in a row
- GIVEN five datagrams queued on a socket
- WHEN a coroutine waits five times in a row
- THEN each wait answers one datagram, in order, and a sixth times out

#### Scenario: A socket watched, unwatched, then watched again
- GIVEN two bound sockets, a wait on the first ended by its deadline, then a wait on the second alone, a datagram queued for the first meanwhile
- WHEN a wait names the first again
- THEN it answers that datagram, the first socket having left the poller for the second wait and come back

#### Scenario: A closed socket
- GIVEN a socket a wait watched, then closed
- WHEN a later wait names another socket
- THEN the closed socket is out of the poller, its datagrams ignored, and a wait naming it fails as `NotFound`

Platform notes: a Windows build polls AF_UNIX sockets (uds_windows) through IOCP and the BSDs and macOS through kqueue; both are built on the `polling` crate's backends and only the Linux backend is exercised by this repository's tests.
