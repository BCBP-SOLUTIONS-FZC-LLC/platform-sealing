# Versioning

## SemVer and the v0 policy (LLD §13.1)

SemVer. The module stays `v0.x` while the API settles with the first adopter, the Tender Service. `v1.0.0` follows 30 days of production use by that adopter and an API review by Platform and one other prospective adopter. A Go API change is allowed in a `v0` minor release. Breaking changes after `v1` need `/v2` per Go module rules.

## Frozen sealed formats from v0.1.0 (LLD §13.1)

The `Seal` and `Anchor` fields and JSON names, the canonical form, the PAdES profile, the mark geometry and the `Contact` attribute canonicalisation are part of the evidence, not just the API. A change that alters sealed bytes for the same input is not allowed and needs a new `Seal.Version`. The byte-compat reference is the library's own output frozen at `v0.1.0` (SL-P5).

## Dependency pinning policy (SL-OQ-10)

See `CONTRIBUTING.md`.

## Release process (LLD §13.2)

1. All gates pass: `make tidy mod-verify toolchain-check fmt-check vet lint arch-lint docs-check metrics-lint test-ci vuln-check fuzz-smoke`.
2. `CHANGELOG.md` is updated and `docs/lld-delta.md` is folded into the LLD.
3. A maintainer tags `vX.Y.Z`. Tags are never created by automation or by a contributor's tooling.
