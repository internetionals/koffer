#!/bin/sh
# The image tag of a branch: branch-<name> in lower case, with every character
# an image tag cannot hold (such as /) replaced by -, at most 128 characters.
#
#   ci/branch-tag.sh <branch>
set -eu
name=${1:?usage: ci/branch-tag.sh <branch>}
printf 'branch-%s' "$name" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9_.-' '-' | cut -c1-128
echo
