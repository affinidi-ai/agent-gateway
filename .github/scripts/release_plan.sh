#!/usr/bin/env bash
# Release PR decisions for .github/workflows/release.yml, kept here so test_release_plan.py can
# run them against a scratch git origin and a stubbed `gh`.
#
#   release_plan.sh plan        decide whether to prepare a release (writes go, release_type,
#                               rebuild_pr and rebuild_version to $GITHUB_OUTPUT)
#   release_plan.sh check-open  stop unless the open release PRs are what the plan expects
#   release_plan.sh retire      close the release PR being replaced and delete its branch
#   release_plan.sh version     work out the version to prepare (writes version and tag to
#                               $GITHUB_OUTPUT)
#   release_plan.sh check-release-diff
#                               fail if a release PR changes more than the version and changelog
#   release_plan.sh publish-gate
#                               decide whether a push to main is a release PR's merge (writes
#                               release to $GITHUB_OUTPUT)
#
# Environment: GITHUB_REPOSITORY, GH_TOKEN; plan also reads GITHUB_OUTPUT, EVENT, RELEASE_TYPE (manual
# runs only) and RELEASE_BOT_LOGIN, check-open reads REBUILD_PR, REBUILD_VERSION and
# GITHUB_RUN_ATTEMPT, retire reads REBUILD_PR and REBUILD_VERSION, version reads GITHUB_OUTPUT,
# RELEASE_TYPE, REBUILD_PR and REBUILD_VERSION, check-release-diff reads BASE_REF, publish-gate reads
# GITHUB_OUTPUT, GITHUB_SHA and RELEASE_BOT_LOGIN.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "${here}/../.." && pwd)"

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

valid_release_type() {
  [[ "${RELEASE_TYPE:-}" =~ ^(patch|minor|major)$ ]]
}

# The plan job's outputs reach the prepare job through the workflow, so they are checked before use:
# both or neither of REBUILD_PR and REBUILD_VERSION, as a PR number and an X.Y.Z version.
check_rebuild_inputs() {
  local valid=true
  if [[ -n "${REBUILD_PR:-}" ]]; then
    [[ "${REBUILD_PR}" =~ ^[0-9]+$ && "${REBUILD_VERSION:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || valid=false
  elif [[ -n "${REBUILD_VERSION:-}" ]]; then
    valid=false
  fi
  if [[ "${valid}" != true ]]; then
    echo "::error::The plan named an invalid release PR to replace; nothing was changed."
    return 1
  fi
}

# A manual run uses the increment it was given. A scheduled run always prepares a patch release,
# whatever categories the pending fragments use: minor and major releases are started by hand.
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
    if ! valid_release_type; then
      echo "::error::Unknown release type; expected patch, minor or major."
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
    release_type="patch"
  else
    entries="$(entry_count)"
    if (( entries == 0 )); then
      echo "::notice::No pending changelog fragment has an entry; nothing to release."
      echo "go=false" >> "${GITHUB_OUTPUT}"
      return 0
    fi
    release_type="patch"
  fi
  echo "go=true" >> "${GITHUB_OUTPUT}"
  echo "release_type=${release_type}" >> "${GITHUB_OUTPUT}"
}

check_open() {
  local open state
  check_rebuild_inputs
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
# Each part is skipped when an earlier attempt already did it, so a failed run can be re-run. A PR
# merged since the plan stops the run: its version is released, so it must not be prepared again.
retire() {
  check_rebuild_inputs
  [[ -n "${REBUILD_PR:-}" ]] || return 0
  local branch="heads/release/v${REBUILD_VERSION}" state
  state="$(gh pr view "${REBUILD_PR}" --repo "${GITHUB_REPOSITORY}" --json state --jq .state)"
  case "${state}" in
    OPEN)
      gh pr close "${REBUILD_PR}" --repo "${GITHUB_REPOSITORY}" \
        --comment "main changed or a check failed since this release PR was prepared; the scheduled release run replaces it."
      ;;
    CLOSED) ;;
    *)
      echo "::error::Release PR #${REBUILD_PR} was merged after this run planned to replace it (state ${state}); nothing was changed."
      return 1
      ;;
  esac
  if gh api "repos/${GITHUB_REPOSITORY}/git/ref/${branch}" >/dev/null 2>&1; then
    gh api --method DELETE "repos/${GITHUB_REPOSITORY}/git/refs/${branch}" >/dev/null
  fi
}

# The increment is the one chosen for a manual run, and patch for a scheduled run, whatever the
# pending fragments' categories. The version in Cargo.toml is released as-is while it has no tag
# and no release PR for it was merged, which is the first release. A version whose release PR was
# merged but that has no tag yet is still to be published, so the run stops until it is.
version() {
  local current next bump version tag
  check_rebuild_inputs
  if ! valid_release_type; then
    echo "::error::Unknown release type; expected patch, minor or major."
    return 1
  fi
  current="$(sed -n '/^\[package\]/,/^\[/{s/^version = "\(.*\)"/\1/p;}' "${root}/Cargo.toml")"
  if git rev-parse --verify "refs/tags/v${current}" >/dev/null 2>&1; then
    next="$(python3 "${here}/changelog.py" next-version "${current}" --bump "${RELEASE_TYPE}")"
    read -r bump version <<< "${next}"
  elif [[ -d "${root}/.changelog/history/${current}" ]]; then
    echo "::error::v${current} was merged but has no tag: its Publish release run failed, was cancelled or is still running. Finish it, re-running it if needed, then prepare the next release."
    return 1
  else
    bump="none (v${current} is not yet tagged)"
    version="${current}"
  fi
  # A replacement never goes below the version of the release PR it replaces.
  if [[ -n "${REBUILD_VERSION:-}" ]]; then
    version="$(printf '%s\n%s\n' "${version}" "${REBUILD_VERSION}" | sort -V | tail -n 1)"
    bump="${bump}, replacing release PR #${REBUILD_PR} for v${REBUILD_VERSION}"
  fi
  if [[ ! "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "::error::Could not work out the next version from '${current}'."
    return 1
  fi
  tag="v${version}"
  if git rev-parse --verify "refs/tags/${tag}" >/dev/null 2>&1; then
    echo "::error::Tag ${tag} already exists."
    return 1
  fi
  echo "Preparing ${current} -> ${version} (${bump})"
  echo "version=${version}" >> "${GITHUB_OUTPUT}"
  echo "tag=${tag}" >> "${GITHUB_OUTPUT}"
}

# A release PR may change only what Prepare release writes: the package version in Cargo.toml and
# Cargo.lock, CHANGELOG.md and .changelog/. Approving a release PR then never approves code,
# dependencies or build settings with it. Run on the PR merged into its base branch, BASE_REF.
check_release_diff() {
  local base files manifests
  base="$(git merge-base "origin/${BASE_REF}" HEAD)"
  files="$(git diff --name-only --no-renames "${base}" HEAD \
    | awk 'NF && !/^(Cargo\.toml|Cargo\.lock|CHANGELOG\.md|\.changelog\/.*)$/ { print "  " $0 }')"
  # Compared as parsed TOML: only the root package's version may differ.
  manifests="$(python3 "${here}/release_manifest.py" "${base}" HEAD)"
  if [[ -z "${files}" && -z "${manifests}" ]]; then
    return 0
  fi
  echo "::error::A release PR may change only the package version, CHANGELOG.md and .changelog/, and this one changes more. Close it; the next release run prepares a new one."
  if [[ -n "${files}" ]]; then
    printf 'Other files:\n%s\n' "${files}"
  fi
  if [[ -n "${manifests}" ]]; then
    printf '%s\n' "${manifests}"
  fi
  return 1
}

# Publish release runs on every push to main that touches Cargo.toml or CHANGELOG.md. It publishes
# only when the pushed commit is the merge commit (squash, merge or rebase) of a release/v* PR into
# main that the release app opened from this repository, not merely a commit such a PR's branch
# shares. If GitHub can't be asked, this fails rather than deciding either way.
publish_gate() {
  if [[ ! "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ || -z "${RELEASE_BOT_LOGIN:-}" ]]; then
    echo "::error::publish-gate needs GITHUB_SHA as a full commit id and RELEASE_BOT_LOGIN."
    return 1
  fi
  local pulls match
  pulls="$(gh api "repos/${GITHUB_REPOSITORY}/commits/${GITHUB_SHA}/pulls")"
  match="$(jq --arg repo "${GITHUB_REPOSITORY}" --arg bot "${RELEASE_BOT_LOGIN}" \
    --arg sha "${GITHUB_SHA}" '[.[] | select(
      .merged_at != null
      and .merge_commit_sha == $sha
      and .base.ref == "main"
      and (.head.ref | startswith("release/v"))
      and .head.repo.full_name == $repo
      and .user.login == $bot
    )] | length' <<< "${pulls}")"
  if [[ "${match}" -ge 1 ]]; then
    echo "release=true" >> "${GITHUB_OUTPUT}"
  else
    echo "${GITHUB_SHA} is not the merge of a release/v* PR opened by ${RELEASE_BOT_LOGIN}; nothing to publish."
    echo "release=false" >> "${GITHUB_OUTPUT}"
  fi
}

case "${1:-}" in
  plan) plan ;;
  check-open) check_open ;;
  retire) retire ;;
  version) version ;;
  check-release-diff) check_release_diff ;;
  publish-gate) publish_gate ;;
  *)
    echo "usage: release_plan.sh plan|check-open|retire|version|check-release-diff|publish-gate" >&2
    exit 2
    ;;
esac
