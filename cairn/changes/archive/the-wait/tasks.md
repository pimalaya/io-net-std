---
cairn: tasks
change: the-wait
---

# Tasks

- [x] io-time-std: one process-wide clock origin, public `io_time_std::now()`, `TimeHostStd::now` reading it; spec, README, CHANGELOG, log 2026-12-20-one-clock, tests (the_clock_never_goes_back, two_hosts_share_one_clock).
- [x] Cargo.toml: dependencies `io-time-std` and `polling`, patches `io-time-std` (path ../io-time-std until pushed) and `io-time` (git master).
- [x] src/wait.rs: `NetHostStd::wait`, `NetHostStd::notifier`, `NetNotifier`; `Serve` arm answers `NetYield::Wait`.
- [x] src/transport.rs: `socket` and `buffers` for the poller and the plaintext pre-read.
- [x] Unit tests in src/lib.rs (deadline with the clock, notification once, unknown handle) replacing the refusal test.
- [x] tests/wait.rs: datagram on one of several handles, deadline, deadline past, notification from a thread, notification before the wait, stream bytes and end, filter, five waits in a row, unknown handle, peer closing, TLS buffered plaintext (fails when the pre-read is removed).
- [x] Spec: net.md "No wait" replaced by "A wait on a poller"; lib.rs header; CHANGELOG; log 2026-12-20-the-wait.
- [x] Gate: fmt, clippy all targets and tests on the five feature sets, doc.
- [ ] Owner: push io-time-std, then replace the path patch of io-time-std by its git pin and relock; Windows and macOS runs of tests/wait.rs.
