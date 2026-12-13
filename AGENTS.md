# AGENTS.md

This repository follows [Cairn](https://github.com/pimalaya/cairn) v0.2.0. By default, without being asked:

- Read [CAIRN.md](https://github.com/pimalaya/cairn/blob/master/CAIRN.md) in full, then all of cairn/spec/. Read cairn/changes/ and cairn/log/ only when the task needs them.
- Propose non-trivial work in cairn/changes/<id>/ and wait for review before coding.
- Land every behaviour change: fold the delta into the spec, write the log entry, set `status: landed`, move the folder to cairn/changes/archive/.
- Check conformance with cairn/verify.sh when the repository vendors it, else by reading CAIRN.md §4.
## Conventions

- The src/lib.rs header is the architecture entry point for the code.
- Run cargo through the devshell: `nix develop --command cargo <...>`.
- Run `nix develop --command cargo fmt` after code changes.
- Every application on io-free asking the network answers its coroutines with this host, and the net hosts of other runtimes build on its shared parts (view, proxy, connect, tls): a proposal names the consumers a behaviour change moves.
- The requests live in io-net and the machinery in io-free: a change there is theirs, proposed in their own repository.
- Each TLS provider feature set builds and passes alone (see CONTRIBUTING.md).
- Never adjust production code to fit a test: fix the test.
- No em dashes in prose.
- A user-facing change also lands in CHANGELOG.md, a release roll-up over the Cairn log.
