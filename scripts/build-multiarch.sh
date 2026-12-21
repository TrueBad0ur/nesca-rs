#!/usr/bin/env bash
# Multi-platform build (linux/amd64 + linux/arm64) from source via Docker buildx.
# Produces a multi-platform OCI archive in dist/ by default; set PUSH=1 with IMAGE
# pointing at a registry to push the manifest list instead.
set -euo pipefail
cd "$(dirname "$0")/.."

PLATFORMS="${PLATFORMS:-linux/amd64,linux/arm64}"
IMAGE="${IMAGE:-nesca-rs:multiarch}"
OUT="${OUT:-dist/nesca-rs-multiarch.oci.tar}"
mkdir -p dist

args=(docker buildx build -f Dockerfile.multiarch --platform "$PLATFORMS" -t "$IMAGE")
if [ -n "${BUILDX_BUILDER:-}" ]; then
  args+=(--builder "$BUILDX_BUILDER")
fi
if [ "${PUSH:-0}" = "1" ]; then
  args+=(--push)
else
  args+=(--output "type=oci,dest=${OUT}")
fi
"${args[@]}" "$@" .

if [ "${PUSH:-0}" != "1" ]; then
  echo "Wrote multi-platform OCI archive: ${OUT}"
fi
