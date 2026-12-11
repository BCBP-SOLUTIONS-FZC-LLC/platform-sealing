Add a new bounded failure reason to `pkg/sealerr`. A reason is also a metric label, so this is an LLD change: check first.

Given a reason name (e.g. "key_disabled"):

1. **Check the LLD** (`docs/lld/platform-sealing-lld.md`, §6 and §11): the reason must be specified there, or the user must have approved adding it. If neither, stop and ask. Do not invent reasons.
2. **Add the constant** `Reason<Name>` to `pkg/sealerr/sealerr.go`, snake_case value, with a doc comment naming the kind it belongs to. Add it to the list of reasons used for the metric label vocabulary.
3. **Registry:** add the value to the `reason` label of `platform_sealing_operations_total` in `internal/obsregistry/registry.go`, then run `make metrics-doc` and `make metrics-lint`.
4. **Use it** where the failure happens (adapter), wrapped in the right kind (`ErrSealingUnavailable`, `ErrTimestampUnavailable`, `ErrRevocationUnavailable`, `ErrInvalidInput`, `ErrVerification`). No secret, response body or user data in the message.
5. **Tests** in `test/unit/` (in the same commit): the failure path returns the kind and the reason, no partial output, and `sealerr_test.go` covers the new constant. `TestMetricsStandard_ScrapeValidates` must still pass.
6. **Docs:** `ARCHITECTURE.md` (error handling table), `README.md` (handling errors), LLD Appendix B (`docs/lld/platform-sealing-lld.md`) if it is not in the LLD, and `CHANGELOG.md` (a new reason is a MINOR change).
7. Run `make fmt-check vet lint test-unit metrics-lint docs-check`.
