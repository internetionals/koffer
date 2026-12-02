#!/bin/sh
# Installs what the CI jobs need on top of docker.io/library/rust:trixie:
# podman (used as a client of the runner's Podman socket), Python for the
# smoke test, Firefox ESR for the browser test, jq for the Forgejo API, and
# rustfmt/clippy.
set -eu
cd "$(dirname "$0")/.."

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -qq -y --no-install-recommends \
  podman python3 firefox-esr jq ca-certificates curl git >/dev/null
rustup component add rustfmt clippy >/dev/null 2>&1 || true

. ci/podman.sh
$PODMAN version --format 'Podman client {{.Client.Version}}, server {{.Server.Version}}'
cargo --version
firefox-esr --version
