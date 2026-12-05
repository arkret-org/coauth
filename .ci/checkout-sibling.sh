#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
server="${GITHUB_SERVER_URL:-https://github.com}"
owner="${GITHUB_REPOSITORY_OWNER:-arkret-org}"
token="${CI_REPO_TOKEN:-}"
repo="${1:?repo name is required}"
dest="${2:?destination path is required}"
[[ -n "$token" ]] || { echo "CI_REPO_TOKEN is required for private sibling sources" >&2; exit 1; }

checkout_exact() {
  local repository="$1" destination="$2" revision="$3" url actual_root actual_remote
  [[ "$revision" =~ ^[0-9a-f]{40}$ ]] || { echo "Expected an immutable commit for $repository" >&2; return 1; }
  [[ ! -L "$destination" ]] || { echo "Dependency destination cannot be a symlink" >&2; return 1; }
  local remote_name="$repository"
  if [[ "$repository" == arkret && "${GITEA_ACTIONS:-}" == true ]]; then
    remote_name=arkret-spec
  fi
  url="${server}/${owner}/${remote_name}.git"
  if [ -e "$destination" ]; then
    actual_root="$(git -C "$destination" rev-parse --show-toplevel)" || return 1
    actual_root="$(cd "$actual_root" && pwd -P)" || return 1
    [[ "$actual_root" == "$(cd "$destination" && pwd -P)" ]] || { echo "Destination is not its own Git repository" >&2; return 1; }
    actual_remote="$(git -C "$destination" remote get-url origin)" || return 1
    actual_remote="${actual_remote%/}"
    [[ "${actual_remote%.git}" == "${url%.git}" ]] || { echo "Dependency origin differs from its declared repository" >&2; return 1; }
    [[ -z "$(git -C "$destination" status --porcelain=v1 --untracked-files=all)" ]] || { echo "Dependency checkout contains local changes" >&2; return 1; }
    [[ "$(git -C "$destination" rev-parse HEAD)" == "$revision" ]] || { echo "Dependency checkout is not the pinned commit; keep it unchanged" >&2; return 1; }
    return
  fi
  mkdir -p -- "$(dirname -- "$destination")"
  git init --quiet "$destination"
  git -C "$destination" remote add origin "$url"
  git_with_auth -C "$destination" fetch --depth 1 origin "$revision"
  git -C "$destination" -c advice.detachedHead=false checkout --detach FETCH_HEAD
  [[ "$(git -C "$destination" rev-parse HEAD)" == "$revision" ]] || { echo "Fetched commit differs from the pinned revision" >&2; return 1; }
}

git_with_auth() {
  if [[ -n "$token" ]]; then
    local auth
    auth="$(printf 'x-access-token:%s' "$token" | base64 | tr -d '\n')"
    git -c "http.${server}/.extraheader=AUTHORIZATION: basic ${auth}" "$@"
  else
    git "$@"
  fi
}

revision_for() {
  local repository="$1" branch="${SIBLING_REF:-main}" result
  local remote="$repository"
  if [[ "$repository" == arkret && "${GITEA_ACTIONS:-}" == true ]]; then
    remote=arkret-spec
  fi
  git check-ref-format "refs/heads/$branch" >/dev/null || return
  result="$(git_with_auth ls-remote --exit-code "${server}/${owner}/${remote}.git" "refs/heads/$branch")" || return
  printf '%s' "${result%%$'\t'*}"
}

revision="${3:-$(revision_for "$repo")}"
checkout_exact "$repo" "$dest" "$revision"

# Complete the same Coland dependency layout for every branch run.
if [[ "$repo" == coland ]]; then
  for sibling in arkret-rust-sdk floria arkret garth bridges; do
    bash "$script_dir/checkout-sibling.sh" "$sibling" "$(dirname -- "$dest")/$sibling"
  done
fi
