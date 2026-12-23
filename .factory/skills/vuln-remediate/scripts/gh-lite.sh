#!/usr/bin/env bash
# Minimal GitHub PR helper for sandboxed sessions. The gh CLI can't verify TLS inside the macOS
# sandbox (Go uses a system service the sandbox blocks), so this uses curl and the REST API.
# It only ever targets the clone's own repository (origin), never an upstream parent.
#
# Usage:
#   gh-lite.sh repo                                   # print repo, default branch, fork parent
#   gh-lite.sh create --head <branch> --title <t> --body-file <f>
#   gh-lite.sh view <number>                          # print url, state, base, head
#
# Needs GH_TOKEN in the environment: ideally a fine-grained token scoped to this fork with
# Contents and Pull requests read/write. Without it, `create` prints a link to open the PR by hand.
set -euo pipefail

API="https://api.github.com"
die() { echo "gh-lite: $*" >&2; exit 1; }

origin_url="$(git remote get-url origin)"
REPO="$(printf '%s' "$origin_url" | sed -E 's#^(https://github\.com/|git@github\.com:)##; s#\.git$##')"
[[ "$REPO" == */* ]] || die "origin is not a github.com repository: $origin_url"
[[ "$REPO" != "juice-shop/juice-shop" ]] || die "refusing to operate on upstream juice-shop/juice-shop"

api() {
  local method="$1" path="$2"; shift 2
  local auth=()
  [[ -n "${GH_TOKEN:-}" ]] && auth=(-H "Authorization: Bearer $GH_TOKEN")
  curl -sS -m 30 -X "$method" ${auth[@]+"${auth[@]}"} -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: 2022-11-28" "$API$path" "$@"
}
field() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {"d": d}))' "$1"; }

cmd="${1:-}"; shift || true
case "$cmd" in
  repo)
    api GET "/repos/$REPO" | field '"repo=" + d["full_name"] + " default_branch=" + d["default_branch"] + " fork=" + str(d["fork"]) + " parent=" + (d.get("parent") or {}).get("full_name", "-")'
    ;;
  create)
    head="" title="" body=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --head) head="$2"; shift 2 ;;
        --title) title="$2"; shift 2 ;;
        --body-file) body="$2"; shift 2 ;;
        *) die "unknown argument: $1" ;;
      esac
    done
    [[ -n "$head" && -n "$title" && -f "$body" ]] || die "create needs --head, --title, and an existing --body-file"
    [[ "$head" == vuln-fix/* || "$head" == vuln-sweep/* ]] || die "head branch must start with vuln-fix/ or vuln-sweep/"
    base="$(api GET "/repos/$REPO" | field 'd["default_branch"]')"
    if [[ -z "${GH_TOKEN:-}" ]]; then
      echo "GH_TOKEN is not set, so I can't open the PR. Open it here:"
      echo "https://github.com/$REPO/compare/$base...$head?expand=1"
      exit 3
    fi
    payload="$(python3 -c 'import json,sys; print(json.dumps({"title": sys.argv[1], "head": sys.argv[2], "base": sys.argv[3], "body": open(sys.argv[4]).read()}))' "$title" "$head" "$base" "$body")"
    resp="$(api POST "/repos/$REPO/pulls" -d "$payload")"
    url="$(printf '%s' "$resp" | field 'd.get("html_url") or ""')"
    [[ -n "$url" ]] || die "PR creation failed: $(printf '%s' "$resp" | field 'd.get("message")') $(printf '%s' "$resp" | field 'd.get("errors","")')"
    echo "$url"
    ;;
  view)
    n="${1:?view needs a PR number}"
    api GET "/repos/$REPO/pulls/$n" | field '"url=" + d["html_url"] + " state=" + d["state"] + " base=" + d["base"]["ref"] + " head=" + d["head"]["ref"] + " base_repo=" + d["base"]["repo"]["full_name"]'
    ;;
  *)
    sed -n '2,13p' "$0"; exit 2 ;;
esac
