#!/bin/sh
# Builds the image from the Containerfile and copies the koffer binary out of
# it, so the tests run against exactly what ships.
#
#   ci/build-image.sh <image> [<binary-out>]
#
# In CI podman runs as a client of the runner's Podman socket (CONTAINER_HOST,
# or the socket the runner mounts at /var/run/docker.sock). Locally plain
# `podman` (or PODMAN="docker") is used. BUILD_OPTS adds options to the build,
# e.g. BUILD_OPTS="--platform linux/arm64" or "--dns 1.1.1.1".
set -eu
cd "$(dirname "$0")/.."

image=${1:?usage: ci/build-image.sh <image> [<binary-out>]}
out=${2:-target/ci/koffer}

. ci/podman.sh

# Version and source in the image metadata; --pull=newer keeps the base images
# (rust:1-alpine) current on the runner instead of using whatever is cached.
# Docker format keeps the HEALTHCHECK, which OCI images cannot hold.
revision=$(git rev-parse HEAD 2>/dev/null || echo unknown)
# shellcheck disable=SC2086 # BUILD_OPTS holds several words
$PODMAN build --pull=newer --format docker ${BUILD_OPTS:-} \
  --label "org.opencontainers.image.revision=$revision" \
  ${IMAGE_SOURCE:+--label "org.opencontainers.image.source=$IMAGE_SOURCE"} \
  ${IMAGE_VERSION:+--label "org.opencontainers.image.version=$IMAGE_VERSION"} \
  -f Containerfile -t "$image" .

mkdir -p "$(dirname "$out")"
container=$($PODMAN create "$image")
trap '$PODMAN rm -f "$container" >/dev/null' EXIT
$PODMAN cp "$container:/koffer" "$out"
chmod +x "$out"
echo "Built $image; binary at $out: $("$out" --version)"
