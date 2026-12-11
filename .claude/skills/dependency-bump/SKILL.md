---
name: dependency-bump
description: Bump a Go module or the Go toolchain in platform-sealing under its pinning policy (SL-OQ-10): digitorus/* modules parse untrusted PDF and CMS input, so every bump needs a source-diff review, vuln-check and fuzz-smoke. Also fixes govulncheck findings. Use when CI's govulncheck is red, or asked to update a dependency.
disable-model-invocation: true
argument-hint: [module@version | go 1.27.N] (optional)
---

# Dependency bump

Arguments: `$ARGUMENTS` (optional). **Use only the dependencies of LLD §3.1; adding a new module means stop and ask.** Bumping an existing one is fine under this procedure. The repository has three Go modules (root, `test/`, `tools/`): a bump may touch all three. The Go baseline (`go 1.27.0`) is a Platform decision (delta #49): do not change the `go` directive; a `toolchain` patch bump is fine.

## 1. Collect the findings

- From CI: `gh run view <id> --log-failed | grep -E "Vulnerability #|Fixed in|Found in"`. Locally: `make vuln-check` (blocking).
- Note for each: the module, the vulnerable and fixed versions, and whether the vulnerable code path is reachable from this library (govulncheck says).

## 2. Bump

```bash
go get <module>@<version>          # root module; repeat in test/ and tools/ if they use it
make tidy                           # all three modules
make toolchain-check                # the toolchain pin must be the same in all three go.mod
```

For a **toolchain** patch bump: change `toolchain go1.27.N` in `go.mod`, `test/go.mod` and `tools/go.mod` together; the Go 1.27 floor stays.

## 3. Review (for `digitorus/*`, always)

1. Use a released tag where one exists. Otherwise keep the pseudo-version, serve it through the organisation's Go module proxy, and **review the source diff** between the old and new revisions: `git diff` in the module cache (`go mod download -json <module>@<version>` gives the directory). Note what changed in the parsers (PDF, CMS, timestamp).
2. Run `make vuln-check fuzz-smoke`, then `make test-ci`. A change in pdfsign's output shows up in `test/contract`: **do not refresh goldens with `UPDATE_GOLDEN=1` to make a bump pass**. A golden diff after a bump is a possible sealed-format change; stop and tell the user.
3. Run `make test-e2e` for a bump of `pdfsign`, `pkcs7`, `timestamp` or anything on the signing path.
4. `make mod-verify lint arch-lint` (the forbidden-dependency list must stay satisfied).

## 4. Record it

- `CHANGELOG.md`: `### Security` for a vulnerability fix (name the CVE or GO id, the module and versions), otherwise `### Changed`.
- If a pin or the pseudo-version policy changed, note it in `docs/lld-delta.md` (LLD §3.1 pins).
- Commit `fix(security): bump <module> to <version>` (or `chore(deps): ...`) with the attribution line, using explicit `git add` paths: `go.mod`, `go.sum`, the same in `test/` and `tools/`, `CHANGELOG.md`. Push or open a pull request only when the user asks.
