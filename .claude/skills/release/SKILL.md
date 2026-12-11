---
name: release
description: Prepare a platform-sealing release: pick the version from [Unreleased], move the CHANGELOG entries into a [X.Y.Z] section, fold LLD Appendix B, run the gates, and hand the tag to a maintainer. Use when asked to release / prepare vX.Y.Z. Claude never pushes or tags unless the user explicitly asks.
disable-model-invocation: true
argument-hint: [vX.Y.Z | vX.Y.Z-rc.N] (optional; v0.1.0 is the first release)
---

# Release

Requested version: `$ARGUMENTS` (if empty, work it out in step 1). The module is `v0.x`: a Go API change is allowed in a minor. **The sealed formats are frozen**: if anything in this release changes sealed bytes for the same input, stop. That needs a new `Seal.Version` and an LLD change (see `VERSIONING.md`).

**Standing rules:** do not push, open a pull request or create a tag unless the user asks, in those words, for that step. A maintainer tags; tags are never created by automation. Use explicit `git add <paths>`, never `git add -A`.

## 1. Pre-flight

```bash
git fetch origin --tags && git switch main && git pull --ff-only
git log --oneline "$(git describe --tags --abbrev=0 2>/dev/null || git rev-list --max-parents=0 HEAD)"..HEAD
sed -n '/## \[Unreleased\]/,/^## \[/p' CHANGELOG.md
gh run list --branch main --workflow CI --limit 1   # main must be green
gh pr list --state open                              # anything that should go in first?
```

- `[Unreleased]` must not be empty and every merged change since the last tag should have a bullet. If one is missing, add it in the release commit.
- Version: **PATCH** = `### Fixed` / `### Security` only, no API change. **MINOR** = anything additive or, in `v0.x`, a Go API change. **MAJOR** (after `v1`) = removals or behaviour changes: stop and discuss; it needs a `/v2` module path.
- If `govulncheck` is red, do `/dependency-bump` first; the release workflow runs the same gate.

## 2. Release commit

Branch `chore/release-vX.Y.Z` from `main`. In `CHANGELOG.md`:

- Rename `## [Unreleased]` to `## [X.Y.Z] - <today, YYYY-MM-DD>` and add a new empty `## [Unreleased]` above it. For the first release, replace the "nothing is tagged yet" note with a versioning note such as `> **Versioning:** the first release; a v0 minor in which the Go API may still change. The sealed formats are frozen from this release.`
- Keep `### Not yet` under the new `[Unreleased]` if those items still stand.
- Update the link references at the bottom: add `[X.Y.Z]: https://github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/releases/tag/vX.Y.Z` and point `[Unreleased]` at `compare/vX.Y.Z...HEAD`.

Also: fold the entries of LLD Appendix B into the LLD body (LLD §13.2) or note to the user what is left; update `VERSIONING.md` (supported releases table, compatibility matrix) and the *Current Status* section of `.claude/CLAUDE.md`; update the README version table.

Check locally:

```bash
RELEASE_TAG=vX.Y.Z bash .github/scripts/verify-changelog-entry.sh   # must pass (an -rc.N may use its base section)
make tidy mod-verify toolchain-check fmt-check vet lint docs-check metrics-lint test-ci vuln-check fuzz-smoke
make test-e2e                                                       # release.yml runs the e2e suite as a gate too; run it first so the release run is not the first to find a failure
```

Grep the gate logs for `shouldn't|FAIL|issues`. Commit `chore(release): vX.Y.Z` with a body like `Moves <entries> from [Unreleased] into [X.Y.Z] - <date>.` and the session's attribution line. Open a pull request **only when the user asks**.

## 3. Tag (after the release commit is merged to `main`, only when the user asks)

```bash
git switch main && git pull --ff-only
git log --oneline -5                  # find the merged chore(release) commit
git tag -a vX.Y.Z -m "vX.Y.Z" <release-sha> && git push origin vX.Y.Z
```

Tag the merged `chore(release)` commit by its SHA. If library code changed after it, stop and ask: that code is not in the CHANGELOG section. `verify-release-tag.sh` refuses a tag that is not on HEAD of the checkout or not reachable from `origin/main`. Never tag a branch. If `release.yml` is started manually, it must be from `main` or from the tag.

Watch it: `gh run list --workflow release.yml --limit 1`, then `gh run watch <id> --exit-status`. The workflow runs verify → test, quality, dependency and e2e gates → GitHub Release. The e2e gate pulls the published augmenter image; if it fails because the image cannot be pulled, fix the package access, then re-run the failed jobs.

## 4. Afterwards

- `gh release view vX.Y.Z`, and confirm the module resolves: `GOPRIVATE=github.com/BCBP-SOLUTIONS-FZC-LLC/* go list -m github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing@vX.Y.Z`.
- Tell the user which adopters need to act: services moving to this release `go get` it; a Go baseline change (1.27) or a new `Seal.Version` needs upgrade notes.
