#!/bin/sh
# End-to-end tests against a koffer binary: the API smoke test and, when a
# Firefox is available, the browser test (E2E crypto, service worker downloads).
#
#   ci/test-binary.sh [<binary>]       FIREFOX=/path/to/firefox to choose one
set -eu
cd "$(dirname "$0")/.."

bin=$(realpath "${1:-target/ci/koffer}")
firefox=${FIREFOX:-$(command -v firefox-esr || command -v firefox || true)}

echo "== smoke test"
python3 tests/smoke.py "$bin"

if [ -n "$firefox" ]; then
  echo "== browser test ($firefox)"
  python3 tests/browser.py "$bin" "$firefox"
elif [ -n "${CI:-}" ]; then
  echo "No Firefox found for the browser test." >&2
  exit 1
else
  echo "== browser test skipped: no Firefox (set FIREFOX)"
fi
