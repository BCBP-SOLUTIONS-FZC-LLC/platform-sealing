Run the linters and fix all issues.

1. Run `make lint` (golangci-lint on every module, then arch-lint: component boundaries, the network-import rule and the forbidden-dependency list).
2. For each reported issue, apply the fix directly in the source file; do not just describe it.
3. After fixing, re-run `make lint` to confirm zero issues remain. Grep the log for `shouldn't|FAIL|issues`: condensed output once hid an arch-lint failure.
4. If a lint rule seems wrong for this codebase, flag it rather than suppressing it with a `nolint` comment. Never weaken `depguard` or `.go-arch-lint.yml` to make a change pass: those rules are the LLD §3.2 boundaries. If a boundary really has to move, stop and ask.
