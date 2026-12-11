#!/usr/bin/env bash
# Extracts the RELEASE_TAG section from CHANGELOG.md into release-notes.md and
# appends the Go module install line.
set -euo pipefail

: "${RELEASE_TAG:?RELEASE_TAG is required}"

# shellcheck source=changelog-section.sh
source "$(dirname "$0")/changelog-section.sh"

VERSION="${RELEASE_TAG#v}"
if ! SECTION=$(changelog_section_version "$RELEASE_TAG"); then
  echo "::error file=CHANGELOG.md::Missing entry for ${VERSION}"
  exit 1
fi
# Plain redirects, not `| tee file | true`: under pipefail, `true` exits
# without reading, tee can die of SIGPIPE and fail the whole release.
changelog_section_body "$SECTION" > release-notes.md

if [ ! -s release-notes.md ]; then
  echo "::error file=CHANGELOG.md::Section [${SECTION}] for ${VERSION} is empty"
  exit 1
fi
if [ "$SECTION" != "$VERSION" ]; then
  release_notes_prefix="> Release candidate ${RELEASE_TAG} of ${SECTION}."
fi

{
  if [ -n "${release_notes_prefix:-}" ]; then
    echo "${release_notes_prefix}"
    echo ""
  fi
  cat release-notes.md
  echo ""
  echo "---"
  echo "**Go module:** \`go get github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing@${RELEASE_TAG}\`"
  echo "**Library only:** no image and no binary; the sealed formats are frozen per release (see Appendix B of \`docs/lld/platform-sealing-lld.md\` for what departs from the LLD)."
} > release-notes.md.tmp
mv release-notes.md.tmp release-notes.md
cat release-notes.md
