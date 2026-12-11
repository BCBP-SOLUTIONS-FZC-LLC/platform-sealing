
## Description
Provide a clear description of the changes and the LLD section they implement (§ number).

---

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] Refactor
- [ ] Documentation
- [ ] Test
- [ ] Breaking change
- [ ] Sealed format change (needs a new `Seal.Version` and an LLD change)
- [ ] New metric or `sealerr` reason (registry entry, `make metrics-doc`)
- [ ] Dependency or Go toolchain bump

---

## Testing
- [ ] Unit tests added/updated, in the same commit (`make test-unit`)
- [ ] Contract (byte-compat) tests unchanged, or changed on purpose (`make test-contract`)
- [ ] Integration tests added/updated (`make test-integration`, real OpenBao)
- [ ] `make test-e2e` run if the change touches OpenBao, the TSA, the augmenter or `SealPDF` (or the manual E2E workflow)
- [ ] All tests passing with race detector and the coverage gate (`make test-ci`: ≥ 98% in `pkg/` (without `pkg/sealtest`) and `internal/core/`)
- [ ] `make fuzz-smoke` run if a parser changed (`internal/adapter/pdf`, token parsing)
- [ ] Manual testing performed (if required)

---

## Checklist

### Code Quality
- [ ] Code is properly formatted (`make fmt-check`)
- [ ] Linting passed (`make lint`, includes arch-lint)
- [ ] Vet passed (`make vet`)
- [ ] `make docs-check metrics-lint` pass
- [ ] No debug logs / commented-out code
- [ ] Constructors return `(*T, error)` and never panic
- [ ] No secrets hardcoded

### Public API and Sealed Formats (frozen from v0.1.0, LLD §13.1, §14.3)
- [ ] Every type in a `pkg/` signature is a `pkg/` type (an adopter never needs `internal/`), and new exported symbols have godoc
- [ ] No change to canonical bytes, the `Seal` / `Anchor` JSON, the PAdES profile, the mark geometry (360, 36, 200×70) or the `Contact` form
- [ ] If a golden fixture in `test/contract` changed: the change is deliberate, explained here, reviewed, and refreshed with `UPDATE_GOLDEN=1`
- [ ] If the change alters sealed bytes for the same input: a new `Seal.Version`, an LLD change, and old seals still verify

### Verification of Stored Evidence (a seal made today must verify later)
*Complete only when a verifier, a trust rule or a check changed (`seal.Verifier`, `pades.Verifier`, `internal/core/verify`, `internal/adapter/pdf`).*

A stricter check can make a release refuse evidence that an earlier release accepted. That is a
breaking change for every adopter's stored seals even when the Go API is unchanged, and no test
that only uses freshly made seals will notice it.

- [ ] **No previously valid seal is refused**: confirmed against the frozen goldens and the observed EU DSS output in `test/contract/testdata`
- [ ] **A new refusal is deliberate**: it is listed under `### Security` or `### Changed` in the CHANGELOG, names which stored evidence it affects, and has a regression test with a seal that must now fail
- [ ] **Outage is not tamper**: an unreachable peer is still `key_unavailable` or an `*Unavailable` kind, never `signature_invalid`, and tamper is never reported as an outage
- [ ] **Reasons are bounded**: a new reason is in the LLD, the registry and `sealerr`; no tenant id, digest or error text can reach a label

### Trust Boundary and Peers
- [ ] The augmenter's output is still re-checked (signed revision byte-identical, exactly one DSS-only update, complete long-term evidence), never trusted
- [ ] A TSA token is trusted only after the imprint, nonce, policy, EKU, clock skew and chain checks
- [ ] The sealing leaf is still an end-entity signing certificate whose key equals the transit key and that chains to the signing bundle; an intermediate is never an anchor
- [ ] Only digests go to OpenBao and the TSA; no private key or `crypto.Signer` outside `pkg/sealtest`

### Observability (IMPORTANT)
- [ ] Logs, metrics and traces go through `platform-gincommon` only (no `prometheus`, `otel`, `log`, `slog`)
- [ ] New metrics use registry names and label values (`make metrics-lint`); `outcome` is `success` or `error`
- [ ] No tenant id, digest, key name or free text as a label or span attribute

### Resources and Failure Modes
- [ ] Size limits and deadlines are checked before any call goes out; responses are read through caps; redirects are never followed
- [ ] A retry is bounded and only for network errors, 5xx and 429; a validation failure is never retried
- [ ] Any new cache or queue is bounded; concurrency stays bounded (`WithMaxConcurrentSeals`)
- [ ] Fails closed: no partial result on any error path

### Security
- [ ] No secrets hardcoded
- [ ] Nothing secret is logged: signatures, tokens, OpenBao tokens, PDF bytes, `Attributes` values, response bodies
- [ ] Only `internal/adapter/{transit,tsa,augment}` open network connections
- [ ] No dependency added outside LLD §3.1 (adding one needs approval)
- [ ] `digitorus/*` bumps: source diff reviewed, `make vuln-check fuzz-smoke` pass (SL-OQ-10)
- [ ] New config fields documented in the README env-var table and `config.FromEnv`

### Documentation
- [ ] `CHANGELOG.md` updated under Unreleased (CI requires it for `internal/`, `pkg/` and `go.mod`)
- [ ] LLD Appendix B (`docs/lld/platform-sealing-lld.md`) has a new entry if the code departs from the LLD
- [ ] README updated (if public API, env vars or defaults changed)
- [ ] ARCHITECTURE.md and `docs/architecture/mermaid/` updated (if layering, flows or key invariants changed)
- [ ] `docs/test-matrix.md` updated (if an invariant or canonical test changed)

---

## Related Issue
Closes #<issue-id>

---

## Deployment Notes
Mention anything important for adopters upgrading (Tender and others): new required env vars, changed defaults, a new `Seal.Version`, a Go baseline change, stored evidence that is now refused, and key or trust-bundle rotation steps.
