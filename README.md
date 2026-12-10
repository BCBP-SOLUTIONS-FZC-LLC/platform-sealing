# platform-sealing
Shared Go library for sealing evidence: per-tenant signing through OpenBao transit, PAdES PDF signatures and RFC 3161 timestamps, with offline verification.

> **Status:** `v0.1.0` in development. The design is `docs/lld/platform-sealing-lld.md` (rev 1.5).

## Integration guide

Stub. Filled in Phase 5 with a full wiring example (LLD §6.2).

## Development

```sh
make setup                          # install git hooks
make lint arch-lint test-ci         # the gates of LLD §13.2
```
