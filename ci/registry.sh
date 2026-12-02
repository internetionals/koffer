#!/bin/sh
# The image in the Forgejo container registry: push tags, delete tags, and
# sweep away the tags of branches and pull requests that are gone.
#
#   ci/registry.sh push <local-image> <tag>...
#   ci/registry.sh delete <tag>...
#   ci/registry.sh sweep              DRY_RUN=1 only lists what it would delete
#
# Environment:
#   FORGEJO_URL     e.g. https://code.i10s.nl            (github.server_url)
#   REPOSITORY      owner/repo, e.g. Internetionals/koffer (github.repository)
#   TOKEN           token with write:package (and, for the sweep of a private
#                   repository, read:repository)
#   REGISTRY_USER   user the token belongs to (default: the repository owner)
#   PACKAGE         package name (default: the repository name)
#   REGISTRY        registry host (default: the host of the repository's public
#                   URL, which can differ from FORGEJO_URL when the runner
#                   reaches Forgejo at an internal address)
#
# The image is <registry>/<owner>/<package> in lower case, e.g.
# code.i10s.nl/internetionals/koffer.
set -eu
cd "$(dirname "$0")/.."

: "${FORGEJO_URL:?}" "${REPOSITORY:?}" "${TOKEN:?TOKEN (a token with write:package) is not set}"
owner=${REPOSITORY%%/*}
repo=${REPOSITORY#*/}
package=${PACKAGE:-$repo}
user=${REGISTRY_USER:-$owner}
api="${FORGEJO_URL%/}/api/v1"

request() { # request <token-or-empty> <method> <path> → body on stdout
  body=$(mktemp)
  status=$(curl --silent --show-error -o "$body" -w '%{http_code}' -X "$2" \
    ${1:+-H} ${1:+"Authorization: token $1"} -H "Accept: application/json" "$api$3") ||
    { rm -f "$body"; return 1; }
  if [ "$status" -ge 400 ]; then
    echo "$2 $3: HTTP $status $(head -c 500 "$body")" >&2
    rm -f "$body"
    return 1
  fi
  cat "$body"
  rm -f "$body"
}

# With the token; fails on HTTP errors, showing the response.
call() { request "$TOKEN" "$@"; }

# Anonymously first: a public repository needs no token for this, and a token
# for packages only may not read repositories. Then with the token.
read_public() { request "" GET "$1" 2>/dev/null || call GET "$1"; }

# Forgejo's registry sends clients to its public URL to log in, so the image
# is named after that host, not after the address this job reaches it at.
if [ -z "${REGISTRY:-}" ]; then
  REGISTRY=$(read_public "/repos/$REPOSITORY" | jq -r '.html_url // empty') || true
  if [ -z "$REGISTRY" ]; then
    echo "Can't read the public URL of $REPOSITORY (set REGISTRY, or give the token read:repository)." >&2
    exit 1
  fi
  REGISTRY=${REGISTRY#*://}
  REGISTRY=${REGISTRY%%/*}
fi
host=$REGISTRY
image=$(printf '%s/%s/%s' "$host" "$owner" "$package" | tr 'A-Z' 'a-z')

# Fetches every page of a list endpoint as one JSON array.
call_all() { # call_all call|read_public <path-with-?>
  page=1
  all='[]'
  while :; do
    case $1 in
      call) part=$(call GET "$2&limit=50&page=$page") || return 1 ;;
      *) part=$(read_public "$2&limit=50&page=$page") || return 1 ;;
    esac
    all=$(printf '%s\n%s\n' "$all" "$part" | jq -s 'add')
    [ "$(printf '%s' "$part" | jq length)" -lt 50 ] && break
    page=$((page + 1))
  done
  printf '%s\n' "$all"
}

delete_tag() {
  if [ -n "${DRY_RUN:-}" ]; then
    echo "Would delete $image:$1"
    return
  fi
  status=$(curl --silent --show-error -o /dev/null -w '%{http_code}' -X DELETE \
    -H "Authorization: token $TOKEN" "$api/packages/$owner/container/$package/$1")
  case $status in
    204) echo "Deleted $image:$1" ;;
    404) echo "$image:$1 does not exist (any more)" ;;
    *) echo "Deleting $image:$1 failed: HTTP $status" >&2; return 1 ;;
  esac
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
  push)
    local_image=${1:?usage: ci/registry.sh push <local-image> <tag>...}
    shift
    [ $# -gt 0 ] || { echo "No tags to push." >&2; exit 1; }
    . ci/podman.sh
    # Credentials stay in this job: with a remote podman they travel with each
    # request instead of being stored on the runner.
    authfile=$(mktemp)
    trap 'rm -f "$authfile"' EXIT
    # podman refuses an empty auth file (mktemp creates one): start from {}.
    echo '{}' >"$authfile"
    printf '%s' "$TOKEN" | $PODMAN login --authfile "$authfile" -u "$user" --password-stdin "$host"
    for tag in "$@"; do
      $PODMAN push --authfile "$authfile" "$local_image" "docker://$image:$tag"
      echo "Pushed $image:$tag"
    done
    # Show the package with the repository (once is enough; later calls fail
    # harmlessly because it is linked already).
    call POST "/packages/$owner/container/$package/-/link/$repo" >/dev/null 2>&1 || true
    ;;

  delete)
    [ $# -gt 0 ] || { echo "usage: ci/registry.sh delete <tag>..." >&2; exit 1; }
    for tag in "$@"; do delete_tag "$tag"; done
    ;;

  sweep)
    # Each listing on its own, so a failing API call stops the sweep.
    packages=$(call_all call "/packages/$owner?type=container&q=$package")
    branches=$(call_all read_public "/repos/$REPOSITORY/branches?")
    open_prs=$(call_all read_public "/repos/$REPOSITORY/pulls?state=open")
    tags=$(printf '%s' "$packages" | jq -r --arg p "$package" '.[] | select(.name == $p) | .version')
    branches=$(printf '%s' "$branches" | jq -r '.[].name')
    open_prs=$(printf '%s' "$open_prs" | jq -r '.[].number')
    # Without branches the listing went wrong (there is always a default
    # branch): don't take that as "every branch is gone".
    if [ -z "$branches" ]; then
      echo "No branches found; not sweeping." >&2
      exit 1
    fi
    keep=$(
      for b in $branches; do ci/branch-tag.sh "$b"; done
      for n in $open_prs; do echo "pr-$n"; done
    )
    failed=0
    for tag in $tags; do
      case $tag in
        branch-* | pr-*)
          printf '%s\n' "$keep" | grep -qxF "$tag" || delete_tag "$tag" || failed=1
          ;;
      esac
    done
    exit $failed
    ;;

  *)
    echo "usage: ci/registry.sh push|delete|sweep ..." >&2
    exit 1
    ;;
esac
