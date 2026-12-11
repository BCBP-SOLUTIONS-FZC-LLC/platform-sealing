# Versioning and releases

This repository is a **Go module** consumed by platform services. Versions are published with **Git tags** and described in [CHANGELOG.md](./CHANGELOG.md). Nothing is deployed from it: the tag is the artefact.

## Semantic versioning (SemVer) and the v0 policy (LLD §13.1)

We use [SemVer 2.0.0](https://semver.org/): `MAJOR.MINOR.PATCH` (e.g. `v0.1.0`).

The module stays `v0.x` while the API settles with the first adopter, the Tender Service. `v1.0.0` follows 30 days of production use by that adopter and an API review by Platform and one other prospective adopter. A Go API change is allowed in a `v0` minor release. Breaking changes after `v1` need a `/v2` module path per Go module rules.

| Bump | When you change | Examples |
|------|------------------|----------|
| **MAJOR** (after `v1`) | Breaking change in the **public** API (`pkg/*`) | Removed export, changed constructor signature, changed `Seal` JSON field, changed the meaning of a `sealerr` reason |
| **MINOR** | New backward-compatible capability; in `v0.x`, also a Go API change | New option, new exported function, new optional `Config` field, a new `sealerr` reason |
| **PATCH** | Backward-compatible fix | Bug fix, performance, a stricter check that only refuses what was never valid, docs-only correction in published API behaviour |

### What counts as public API

| In scope (SemVer applies) | Out of scope (may change without MAJOR) |
|---------------------------|----------------------------------------|
| `pkg/seal`, `pkg/pades`, `pkg/transit`, `pkg/tsa`, `pkg/augment`, `pkg/trust`, `pkg/sealerr`, `pkg/config`, `pkg/sealing` | `internal/*` |
| `pkg/sealtest` (the fakes' constructors and their documented switches) | The fakes' internal behaviour beyond what the docs promise |
| The sealed formats below | Test-only code under `test/` and `tools/` |
| Documented environment variables (`OPENBAO_*`, `TSA_*`, `AUGMENTER_*`, `SEALING_*`) when behaviour is guaranteed in the README | Nothing: the `platform_sealing_*` entries are `approved` (platform-gincommon v2.10.2); a rename is a breaking change |
| The `sealerr` kinds and the bounded `Reason*` constants | Log message text |

Import `pkg/*` only. Do not import `internal/` from consumer services (Go enforces this for external modules).

### Guarantees

- **`v0.x`:** The Go API may change in a minor release, and each change is in the CHANGELOG. The **sealed formats never change** (next section).
- **MINOR:** Safe to upgrade with `go get` without code changes unless you opt into new features, except where a `v0` minor says otherwise in the CHANGELOG.
- **PATCH:** Drop-in replacement; upgrade recommended for security fixes.
- **`v1.0.0` and later:** No breaking change in `pkg/*` within a major line.

## Frozen sealed formats from v0.1.0 (LLD §13.1)

The `Seal` and `Anchor` fields and JSON names, the canonical form, the PAdES profile, the mark geometry (360, 36, 200×70) and the `Contact` attribute canonicalisation are part of the evidence, not just the API. A change that alters sealed bytes for the same input is not allowed and needs a new `Seal.Version`. The byte-compat reference is the library's own output frozen at `v0.1.0` (SL-P5), pinned by the fixtures in `test/contract`.

| Changes | Is |
|---------|----|
| Same input, same sealed bytes, a bug fixed in a check | PATCH |
| A new `Seal.Version` that the verifier also accepts alongside `1` | MINOR, with an LLD change; old seals keep verifying |
| A different canonical form, JSON name or PDF profile for version `1` | **Not allowed** |
| A verifier that stops accepting a version it once accepted | MAJOR, and only with a migration plan for stored evidence |

A seal made today must verify in a later release: a verifier release that refuses an earlier valid seal is a breaking change, whatever the Go API says.

## Dependency pinning policy (SL-OQ-10)

See [CONTRIBUTING.md](./CONTRIBUTING.md#dependency-pinning-policy-sl-oq-10). The Go baseline (`go 1.27.0`) is forced by `digitorus/pdfsign` and `pkcs7` (LLD Appendix B #49): moving it is a Platform decision and a CHANGELOG entry, never a silent bump.

## Supported releases

| Version | Status | Go module | Supported until |
|---------|--------|-----------|-----------------|
| `v0.1.x` | Current: `v0.1.0` (2026-12-12) | `github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing` | Active |
| `< v0.1.0` | n/a | n/a | No earlier releases |

While the module is `v0.x`, only the latest minor is supported. After `v1.0.0`, when a new **MAJOR** line ships the previous major receives **security fixes only** for a period defined by the platform team.

## Consume a release

Pin in your service `go.mod`:

```bash
go get github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing@v0.1.0
```

| Pin style | Use when |
|-----------|----------|
| `@v0.1.0` | Production; exact reproducibility |
| `@v0.1.3` | Production; latest patch on `0.1` |
| `@v0.2.0` | Accept a new `v0` minor after reading its CHANGELOG (a Go API change is allowed) |
| `@latest` | Experiments only; not recommended for prod |

Go resolves versions from **Git tags** (see [Go module versioning](https://go.dev/doc/modules/version-numbers)). The module is private: set `GOPRIVATE=github.com/BCBP-SOLUTIONS-FZC-LLC/*` and give the build a token that can read this repository.

## Maintainer release process (LLD §13.2)

The release workflow (`.github/workflows/release.yml`) automates validation and GitHub Release creation. Your job is to prepare the commit and push the tag. **A maintainer tags. Tags are never created by automation or by a contributor's tooling.**

1. **Merge** all changes for the release to `main`.

2. **Update CHANGELOG.md:** move `[Unreleased]` entries into a new `## [X.Y.Z] - YYYY-MM-DD` section, and fold the entries of LLD Appendix B into the body of the LLD (or tell the user what is left).
   The release workflow reads this section to populate the GitHub Release body; it fails with a clear error if the section is missing.

3. **Run all gates locally** to confirm everything is green before tagging:
   ```bash
   make tidy mod-verify toolchain-check fmt-check vet lint arch-lint docs-check metrics-lint test-ci vuln-check fuzz-smoke
   # or: make ci fuzz-smoke
   ```
   The end-to-end suite is a gate in `release.yml` too (job `validate-e2e`, against the published augmenter image), so run `make test-e2e` before tagging to avoid a failed release run. A release is held back if the image cannot be pulled; to release against an unpublished augmenter, run the manual **E2E** workflow first.

4. **Create and push an annotated tag** on `main`; this triggers the release workflow:
   ```bash
   git tag -a v0.1.0 -m "v0.1.0"
   git push origin v0.1.0
   ```

5. **The release workflow** (triggered by the tag) will:
   - Verify that the tag points at HEAD and is reachable from `origin/main`, and that the CHANGELOG has a section for it.
   - Re-run the test gate (race, coverage, fuzz smoke) and the quality gate (fmt, tidy, vet, lint, arch-lint, docs, metrics-lint, `govulncheck`) at the exact tagged commit.
   - Create a **GitHub Release** with the CHANGELOG section as release notes.

6. **Notify adopters** with upgrade notes if a `v0` minor changes the Go API, adds a `Seal.Version`, or moves the Go baseline.

`test/` and `tools/` are separate Go modules and are not tagged.

### Pre-release tags (optional)

| Tag pattern | Meaning |
|-------------|---------|
| `v0.2.0-rc.1` | Release candidate; may use its base version's CHANGELOG section; not for production unless approved |
| `v0.2.0-beta.1` | Early integration testing |

A pre-release is published as a GitHub pre-release.

## Compatibility matrix (library ↔ Go)

| platform-sealing | Go (`go.mod`) | platform-gincommon |
|------------------|---------------|--------------------|
| `v0.1.x` | `1.27+` (toolchain `go1.27.5`) | `v2.10.2` or newer in `v2.x` |

Consumer services must use the same or newer Go toolchain as stated in this module's `go.mod`. Sibling Platform modules that are still on Go 1.26 must move before they import this library.

## Related files

| File | Purpose |
|------|---------|
| [CHANGELOG.md](./CHANGELOG.md) | User-facing history per version |
| [README.md](./README.md#releases) | Summary and quick links |
| [CONTRIBUTING.md](./CONTRIBUTING.md) | Development guide and PR checklist |
| [LLD Appendix B](./docs/lld/platform-sealing-lld.md#appendix-b--implementation-delta-report) | Where the code departs from the LLD |
| [.github/workflows/release.yml](./.github/workflows/release.yml) | Automated release pipeline |
| [go.mod](./go.mod) | Module path and minimum Go version |
