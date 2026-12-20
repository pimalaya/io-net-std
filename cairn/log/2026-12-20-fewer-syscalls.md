---
cairn: log
change: the-wait
landed: 2026-12-20
---

# Fewer syscalls per datagram

A wait registered each watched socket in the poller, polled, deleted it, then flipped a UDP socket non-blocking around one `recv_from` and back: about ten syscalls for one datagram in a queue. Pimalaya Server forwards thousands of datagrams per second, so the path now costs what the datagram needs.

Datagram sockets are non-blocking from `bind` for their whole life, so the receive in a wait needs no flip. A socket stays registered in the host's poller while waits name it (`NetDatagram::watch`), armed for one readable event (`armed`): polling's events are oneshot, so the socket is re-armed with `modify` only after an event was delivered, never when a wait ended by its deadline or a notification. A wait takes out of the poller each datagram socket it does not name, and a closed socket (or a dropped host) leaves it in `Drop`, before its descriptor goes. Before polling, a wait tries every datagram socket it names with a non-blocking receive, so a datagram already queued answers it with one syscall and no poll.

`send_to` on a full send buffer (`WouldBlock`) waits for writability on the poller, bounded by the write timeout of the default profile, then answers `TimedOut`; a datagram is still sent whole or not at all. The wait for writability swaps the socket's interest to writable and leaves it unarmed for readability, so the next wait re-arms it; an event of another socket taken meanwhile marks that socket unarmed the same way, so no wakeup is lost.

Streams are unchanged: registered for each poll and deleted after. Their sockets are dropped in several places (close, a write timing out, a lost transport, a TLS upgrade moving the socket), and polling requires a registered source to be deleted before it is dropped; a persistent registration there would need every one of those paths to unwatch first, which is not simple. A stream wait costs an add and a delete per poll as before.

Behaviour changes: events are now looked at in two passes (a ready stream is taken after the poll, the datagrams at the top of the loop), so when a stream and a datagram socket are ready at once the datagram wins; a wait that was woken by an event no longer ends on its deadline in the same pass, it loops once more to read what is ready.

Measured on loopback, release build, 200000 datagrams of 64 bytes, pinned to two cores (tests/bench.rs, ignored; `strace -f -c`, 20000 datagrams, the peer's own syscalls subtracted):

| | before | after |
| --- | --- | --- |
| flood, 128 queued per round: datagrams per second | 335000 to 351000 | 550000 to 593000 |
| flood: host syscalls per datagram | 10 (4 epoll_ctl, 2 ioctl, timerfd, epoll_pwait, read, recvfrom) | 1 (recvfrom) |
| lockstep, wait then `send_to`: datagrams per second | 139000 to 154000 | 146000 to 157000 |
| lockstep: host syscalls per datagram | 11 | 8.4 (1.9 recvfrom, 1 sendto, 2.75 epoll_ctl, 0.9 each of timerfd_settime, epoll_pwait, read) |

Lockstep is bound by thread wake-ups between the host and its peer, so its rate hardly moves; what is left in it is the poll itself: a `modify` to re-arm, and the timerfd and eventfd calls the polling crate makes on each timed poll.

Tests: unit tests in src/wait.rs (a socket watched, unwatched and watched again; a closed socket leaving the poller, counted through the poller's references; a wait for writability leaving the socket to re-arm) and three integration tests in tests/wait.rs.

Not tested: a send that really blocks. A loopback UDP send never answers `WouldBlock` (a probe of two million 60 KB sends found none), so the writability wait is tested through `NetHostStd::writable` alone and the send's `TimedOut` is untested. Windows and macOS backends of `polling` are not run by CI; the persistent registration relies on `modify` after a delivered event, which the epoll and kqueue backends honour.
