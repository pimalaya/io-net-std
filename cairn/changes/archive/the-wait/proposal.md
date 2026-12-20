---
cairn: change
id: the-wait
status: landed
created: 2026-12-20
---

# The wait

## Why

io-net's `NetWait` (cairn/spec/push.md in io-net) is the one request a push protocol loops on: the first of a datagram or a stream's bytes on up to `NET_WAIT_HANDLES` handles, an absolute deadline on the host's clock, or a notification from the application. No host answers it today: io-net-std refuses it as `Unsupported` ("std's blocking sockets cannot watch several handles against a deadline without a poller"), and so does stream's datagram host.

Pimalaya Server needs it first: its calls run as a sans-IO hall over one UDP port (crates/call), and the owner ruled on 2026-12-20 that the loop running it becomes an io-free coroutine on io-net, io-time and io-random, with `NetWait` answered here in io-net-std first, not in a host private to the server.

## What

- `NetHostStd` answers `NetWait` with a poller: the `polling` crate (epoll, kqueue, IOCP, poll; small, no runtime), unless reading shows a better fit.
- It watches datagram sockets and streams (plain, TLS, Unix) of the wait's handles, ends at the first readable one, its deadline, or a notification, and answers with `NetAnswer::received` (one datagram, whole, its peer) or `NetAnswer::streamed`, each with the host's clock.
- A datagram not matching the wait's `NetFilter` is dropped (as the spec's filter is plain data the host applies); say so in the spec.
- TLS: plaintext already decrypted and buffered ends the wait at once, as the pump does for unread bytes.
- Notification: the application gets a cloneable notifier from the host (for example `NetHostStd::notifier() -> NetNotifier`, `Send + Sync`, `notify()`), which ends a pending or the next wait with `NetWoken::Notified` (the poller's own notify).
- The clock: a wait's deadline and a wake's `now` are on io-time's `TimeNow` clock. io-time-std measures it from an `Instant` origin of its own host; the two hosts must agree. Make the smallest change that makes them agree for sure (for example one process-wide origin in io-time-std that io-net-std reads, or the origin given to both by the application) and write it in both specs.
- Interrupted: an interrupted poll answers `NetError::Interrupted` as the spec says.

## Not

- No async host here; no change to io-net's requests unless a defect is found (then report, do not change io-net).
- No release, no version bump: the owner releases.

## Tests

Two levels as the family does (cairn/changes/two-level-tests): units driving the host by hand, integration on real loopback sockets: a datagram whole on one of several handles, the deadline, a notification from another thread, a stream's bytes, a TLS stream with buffered plaintext, a filter dropping a datagram, two waits in a row with no lost datagram.
