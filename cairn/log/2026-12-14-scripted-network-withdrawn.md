---
cairn: log
change: scripted-network
landed: 2026-12-14
---

# The scripted network withdrawn

The `script` feature landed the same day (see 2026-12-14-scripted-network.md) is withdrawn by the owner before any crate used it. The family tests on two levels: unit tests in src/, which drive a coroutine by hand (the server's bytes in, the bytes it writes out, a reset or a timeout as an answer) and so cover the failure paths without a network, and live tests against the real test accounts. A scripted network between the two drove whole commands through the pump for what a unit test of the coroutine already covers, and the production host is no place for test code. The copies it was to replace are reviewed crate by crate instead (GUIDELINES tests-002).
