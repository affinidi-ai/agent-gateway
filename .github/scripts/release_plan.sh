#!/usr/bin/env bash
# Release PR decisions for .github/workflows/release.yml, kept here so test_release_plan.py can
# run them against a scratch git origin and a stubbed `gh`.
#
#   release_plan.sh plan        decide whether to prepare a release (writes go, release_type,
#                               rebuild_pr and rebuild_version to $GITHUB_OUTPUT)
#   release_plan.sh check-open  stop unless the open release PRs are what the plan expects
#   release_plan.sh retire      close the release PR being replaced and delete its branch
#
# Environment: GITHUB_REPOSITORY, GH_TOKEN; plan also reads GITHUB_OUTPUT, EVENT, RELEASE_TYPE and
# RELEASE_BOT_LOGIN, check-open reads REBUILD_PR and GITHUB_RUN_ATTEMPT, retire reads REBUILD_PR
# and REBUILD_VERSION.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Open release/* PRs from this repository (not forks), as [{number, ref, user}].
open_release_prs() {
  gh api --paginate "repos/${GITHUB_REPOSITORY}/pulls?state=open&base=main&per_page=100" \
    | jq -s --arg repo "${GITHUB_REPOSITORY}" '[.[][]
      | select(.head.repo.full_name == $repo and (.head.ref | startswith("release/")))
      | {number, ref: .head.ref, user: .user.login}]'
}

entry_count() {
  python3 "${here}/changelog.py" entry-count
}

plan() {
  local prs count number ref version failed entries release_type
  prs="$(open_release_prs)"
  count="$(jq length <<< "${prs}")"
  number="$(jq -r '.[0].number // empty' <<< "${prs}")"

  if [[ "${EVENT}" != "schedule" ]]; then
    if (( count > 0 )); then
      echo "::error::Release PR #${number} is already open; merge or close it first."
      return 1
    fi
    release_type="${RELEASE_TYPE}"
  elif (( count > 1 )); then
    echo "::error::${count} release PRs are open; close all but one."
    return 1
  elif (( count == 1 )); then
    ref="$(jq -r '.[0].ref' <<< "${prs}")"
    if [[ "$(jq -r '.[0].user' <<< "${prs}")" != "${RELEASE_BOT_LOGIN}" \
      || ! "${ref}" =~ ^release/v([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
      echo "::error::Release PR #${number} was not opened by the release app; merge or close it first."
      return 1
    fi
    version="${BASH_REMATCH[1]}"
    git fetch --no-tags --quiet origin "refs/heads/${ref}"
    # With --json, gh reports failed and pending checks in the output, not in its exit code.
    failed="$(gh pr checks "${number}" --repo "${GITHUB_REPOSITORY}" --required --json bucket \
      --jq '[.[] | select(.bucket == "fail" or .bucket == "cancel")] | length')"
    if git merge-base --is-ancestor HEAD FETCH_HEAD && (( failed == 0 )); then
      echo "::notice::Release PR #${number} already holds everything on main and none of its required checks failed; leaving it."
      echo "go=false" >> "${GITHUB_OUTPUT}"
      return 0
    fi
    entries="$(entry_count)"
    if (( entries == 0 )); then
      echo "::error::Release PR #${number} is out of date, but no pending changelog fragment on main has an entry; close it by hand."
      return 1
    fi
    echo "rebuild_pr=${number}" >> "${GITHUB_OUTPUT}"
    echo "rebuild_version=${version}" >> "${GITHUB_OUTPUT}"
    release_type="replacement"
  else
    entries="$(entry_count)"
    if (( entries == 0 )); then
      echo "::notice::No pending changelog fragment has an entry; nothing to release."
      echo "go=false" >> "${GITHUB_OUTPUT}"
      return 0
    fi
    release_type="${RELEASE_TYPE}"
  fi
  echo "go=true" >> "${GITHUB_OUTPUT}"
  echo "release_type=${release_type}" >> "${GITHUB_OUTPUT}"
}

check_open() {
  local open state
  open="$(open_release_prs | jq -r '[.[].number | tostring] | join(" ")')"
  if [[ -z "${REBUILD_PR:-}" ]]; then
    [[ -z "${open}" ]] && return 0
    echo "::error::Release PR #${open// /, #} is already open; merge or close it first."
    return 1
  fi
  [[ "${open}" == "${REBUILD_PR}" ]] && return 0
  # Re-running a failed replacement, which a person starts: an earlier attempt closed the old PR
  # but opened no new one. A merged PR is never replaced.
  if [[ -z "${open}" ]] && (( ${GITHUB_RUN_ATTEMPT:-1} > 1 )); then
    state="$(gh pr view "${REBUILD_PR}" --repo "${GITHUB_REPOSITORY}" --json state --jq .state)"
    if [[ "${state}" == "CLOSED" ]]; then
      echo "::notice::Release PR #${REBUILD_PR} is closed and no release PR is open; this re-run replaces it."
      return 0
    fi
  fi
  echo "::error::Release PR #${REBUILD_PR} is no longer the only open release PR (open: ${open:-none}); nothing was changed."
  return 1
}

# Moving an open PR's head onto a commit already on main can close it or mark it merged, so the
# release PR being replaced is closed and its branch deleted before its replacement is opened.
# Each part is skipped when an earlier attempt already did it, so a failed run can be re-run.
retire() {
  [[ -n "${REBUILD_PR:-}" ]] || return 0
  local branch="heads/release/v${REBUILD_VERSION}" state
  state="$(gh pr view "${REBUILD_PR}" --repo "${GITHUB_REPOSITORY}" --json state --jq .state)"
  if [[ "${state}" == "OPEN" ]]; then
    gh pr close "${REBUILD_PR}" --repo "${GITHUB_REPOSITORY}" \
      --comment "main changed or a check failed since this release PR was prepared; the scheduled release run replaces it."
  fi
  if gh api "repos/${GITHUB_REPOSITORY}/git/ref/${branch}" >/dev/null 2>&1; then
    gh api --method DELETE "repos/${GITHUB_REPOSITORY}/git/refs/${branch}" >/dev/null
  fi
}

case "${1:-}" in
  plan) plan ;;
  check-open) check_open ;;
  retire) retire ;;
  *)
    echo "usage: release_plan.sh plan|check-open|retire" >&2
    exit 2
    ;;
esac
