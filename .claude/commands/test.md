Run the test suite for this project.

- Default: `make test-unit test-contract` (fast, no Docker).
- Full gate: `make test-ci` (unit + integration + contract with `-race`, merged coverage, the 98% gate in `pkg/` (without `pkg/sealtest`) and `internal/core/`). The integration suite needs Docker.
- If the user specifies a layer:
  - unit → `make test-unit`
  - contract → `make test-contract`
  - integration → `make test-integration` (OpenBao dev container)
  - e2e → `make test-e2e` (needs Docker and the `platform-pades-augmenter:dev` image, or `AUGMENTER_IMAGE`)
  - fuzz → `make fuzz-smoke`
- If the user specifies a package or test name: `cd test && go test ./unit -run <pattern> -count=1 -race -v`.
- After running, report: pass/fail count, any failure with the relevant output, and whether coverage dropped (`make test-ci` prints the `pkg/` and `internal/core/` figures).
- If tests fail, identify the root cause before suggesting fixes. A contract (golden) failure is a format change until proven otherwise: do not refresh with `UPDATE_GOLDEN=1` to make it pass.
- Tests live in the separate `test/` module, so plain `go test ./...` in the root shows nothing useful.
