---
cairn: log
change: no-dependency-in-the-api
landed: 2026-12-26
---

# No dependency in the API

The audit before the merge listed every type of another crate the public API names: each one makes a breaking release of that crate one of this one.

- The causes `NetProxyError` wraps are `Arc<dyn Error + Send + Sync>`: `source` gives them, `downcast_ref` tells their type to who names the crate.
- `NetSettings` keeps its rustls configuration public: a host builds its TLS once and says so ([tls](../spec/tls.md)).

Capabilities touched: proxy.
