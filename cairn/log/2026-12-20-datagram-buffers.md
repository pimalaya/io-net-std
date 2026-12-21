---
cairn: log
change: datagram-buffers
landed: 2026-12-20
---

# Datagram buffer sizes

Pimalaya Server's calls set 4 MiB receive and send buffers on their UDP socket while they ran on tokio; once the loop moved onto io-net's `NetBind`, nothing could ask for them, so a burst past the system's default (208 KiB on Linux) can be dropped by the kernel. io-net's `NetBind` names an address only, and the buffer size is a host setting, not a request: the application decides it once, as it decides deadlines.

`NetHostStd::datagram_buffers(recv, send)` sets them, in bytes, `None` by default. `bind` sets each one given on the socket through `socket2::SockRef` (`SO_RCVBUF`, `SO_SNDBUF`) before answering, and fails the bind with `NetError::Failed` when the system refuses one. Linux caps a size silently at `net.core.rmem_max` or `wmem_max` and doubles what it keeps, so the size is a request: a host that wants 4 MiB raises those limits too. Streams are left alone, since a fixed `SO_RCVBUF` turns TCP's own tuning off.

The setting first sat on `NetView` as two public fields. That would have broken calendula, cardamum, linux and neverest, which build `NetView` naming every field, at their next relock, so it moved onto the host, next to `profile_add`: `NetView` is unchanged and no consumer needs to move. An application sets it on its net module after building its app (`app.modules.net.datagram_buffers(..)`).

The crate depends on `socket2` (0.6, no features), std offering no buffer setting.

Test: a unit test in src/datagram.rs binds with 4096 and 8192 bytes asked and checks the socket's sizes are at least those and below the defaults; it fails without the setting (212992 of 212992).
