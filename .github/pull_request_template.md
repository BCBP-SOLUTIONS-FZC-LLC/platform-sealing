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

---

## Testing
- [ ] Tests added/updated in the same commit
- [ ] `make test-ci` passes (race, coverage ≥ 95% in `pkg/` and `internal/core/`)
- [ ] `make test-e2e` run if the change touches OpenBao, the TSA, the augmenter or `SealPDF` (or run the E2E workflow)

---

## Checklist

### Code Quality
- [ ] Formatted (`make fmt-check`), vetted (`make vet`), linted (`make lint`, includes arch-lint)
- [ ] `make docs-check metrics-lint` pass
- [ ] No debug logs / commented code
- [ ] Constructors return `(*T, error)` and never panic

---

### Sealed formats (frozen, LLD §14.3)
- [ ] No change to canonical bytes, the `Seal` JSON, the PAdES profile, the mark geometry or the `Contact` form
- [ ] If a golden fixture changed: the change is deliberate, reviewed, and refreshed with `UPDATE_GOLDEN=1`

---

### Observability (IMPORTANT)
- [ ] Logs, metrics and traces go through `platform-gincommon` only (no `prometheus`, `otel`, `log`, `slog`)
- [ ] New metrics use registry names and label values (`make metrics-lint`)
- [ ] No tenant id, digest or free text as a label or span attribute

---

### Security
- [ ] No secrets hardcoded
- [ ] Nothing secret is logged: signatures, tokens, OpenBao tokens, PDF bytes, `Attributes` values, response bodies
- [ ] Fails closed: no partial result on any error path
- [ ] Only `internal/adapter/{transit,tsa,augment}` open network connections
- [ ] No dependency added outside LLD §3.1 (adding one needs approval)

---

### Documentation
- [ ] `CHANGELOG.md` updated under Unreleased
- [ ] LLD Appendix B (`docs/lld/platform-sealing-lld.md`) has a new entry if the code departs from the LLD
- [ ] README / ARCHITECTURE updated (if needed)

---

## 🔗 Related Issue
Closes #<issue-id>

---

## Release Notes
Mention anything adopters (Tender and others) must do when they upgrade.
