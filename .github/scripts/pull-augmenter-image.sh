#!/usr/bin/env bash
# Pull the published platform-pades-augmenter image for the e2e job.
#
# The image is a private GHCR package. A token that logs in to ghcr.io is not
# necessarily allowed to read that package, so each credential is tried in turn
# (the optional CI_REPO_READ_TOKEN, then GO_PRIVATE_TOKEN, then the job's own
# GITHUB_TOKEN) and the first one that can pull the image is kept. No token is
# ever printed. The image is linux/amd64 only.
#
# Usage: ACTOR=<user> CI_REPO_READ_TOKEN=... GO_PRIVATE_TOKEN=... GITHUB_TOKEN=... \
#        bash .github/scripts/pull-augmenter-image.sh
set -euo pipefail

IMAGE="${AUGMENTER_IMAGE:-ghcr.io/bcbp-solutions-fzc-llc/platform-pades-augmenter:latest}"
ACTOR="${ACTOR:-${GITHUB_ACTOR:-github-actions}}"

for name in CI_REPO_READ_TOKEN GO_PRIVATE_TOKEN GITHUB_TOKEN; do
  token="${!name:-}"
  [ -n "$token" ] || { echo "$name: not set"; continue; }
  if ! printf '%s' "$token" | docker login ghcr.io -u "$ACTOR" --password-stdin >/dev/null 2>&1; then
    echo "$name: cannot log in to ghcr.io"
    continue
  fi
  if docker pull --platform linux/amd64 "$IMAGE" >/dev/null 2>&1; then
    echo "pulled $IMAGE with $name"
    exit 0
  fi
  echo "$name: logs in but cannot pull $IMAGE"
  docker logout ghcr.io >/dev/null 2>&1 || true
done

echo "::error title=augmenter image::no available token can pull ${IMAGE}. The package is private: grant this repository read access under the package's settings (Manage Actions access), or give CI_REPO_READ_TOKEN or GO_PRIVATE_TOKEN the read:packages scope with access to platform-pades-augmenter"
exit 1
