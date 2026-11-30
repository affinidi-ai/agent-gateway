#!/usr/bin/env bash
# Tests for clean-stale.sh, the prune behind `make clean-stale`: each case
# builds a fake target/ whose incremental folders carry dated session locks,
# runs the script with cargo-sweep switched off, and checks what is left.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLEAN_STALE_SH="${HERE}/clean-stale.sh"
TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TEMP_DIR}"' EXIT
unset INCREMENTAL_KEEP_HOURS SWEEP_KEEP_DAYS CI_CLIPPY_TARGET_DIR
export CLEAN_STALE_SWEEP=0

STALE=202001010000
OLDER=201901010000

failures=0

fail() {
    echo "❌ $1" >&2
    failures=$((failures + 1))
}

folder() { # case, folder under the case's target/, lock date (now when empty; none: no lock)
    local dir="${TEMP_DIR}/$1/target/$2"
    mkdir -p "${dir}"
    case "${3-}" in
        none) ;;
        '') touch "${dir}/s-session.lock" ;;
        *) touch -t "$3" "${dir}/s-session.lock" ;;
    esac
}

run_case() { # name, expected exit status, VAR=value settings...
    local name=$1 want=$2 rc=0
    shift 2
    echo "▶ ${name}"
    mkdir -p "${TEMP_DIR}/${name}"
    (cd "${TEMP_DIR}/${name}" && exec env "$@" bash "${CLEAN_STALE_SH}") \
        >"${TEMP_DIR}/${name}.out" 2>&1 </dev/null || rc=$?
    [ "${rc}" = "${want}" ] || fail "${name}: exit status ${rc}, expected ${want}"
}

kept() { # case, folder under the case's target/
    [ -d "${TEMP_DIR}/$1/target/$2" ] || fail "$1: $2 was removed"
}

removed() { # case, folder under the case's target/
    if [ -e "${TEMP_DIR}/$1/target/$2" ]; then fail "$1: $2 was kept"; fi
}

said() { # case, text its output must contain
    grep -qF -- "$2" "${TEMP_DIR}/$1.out" || fail "$1: '$2' not in its output"
}

inc=debug/incremental
folder prune "${inc}/fresh-aaa"
folder prune "${inc}/fresh-bbb" "${STALE}"
folder prune "${inc}/idle-aaa" "${STALE}"
folder prune "${inc}/idle-bbb" "${OLDER}"
folder prune "${inc}/nolock-aaa"
folder prune "${inc}/nolock-bbb" none
folder prune "${inc}/alone-aaa" none
folder prune "${inc}/pre-aaa"
folder prune "${inc}/pre_a-aaa" "${STALE}"
folder prune "${inc}/pre-bbb" "${STALE}"
folder prune "rust-analyzer/${inc}/ra-aaa"
folder prune "rust-analyzer/${inc}/ra-bbb" "${STALE}"
folder prune "ci-clippy/${inc}/clippy-aaa"
folder prune "ci-clippy/${inc}/clippy-bbb" "${STALE}"
run_case prune 0
kept prune "${inc}/fresh-aaa"
removed prune "${inc}/fresh-bbb"
kept prune "${inc}/idle-aaa"
removed prune "${inc}/idle-bbb"
kept prune "${inc}/nolock-aaa"
removed prune "${inc}/nolock-bbb"
kept prune "${inc}/alone-aaa"
kept prune "${inc}/pre-aaa"
kept prune "${inc}/pre_a-aaa"
removed prune "${inc}/pre-bbb"
kept prune "rust-analyzer/${inc}/ra-aaa"
removed prune "rust-analyzer/${inc}/ra-bbb"
kept prune "ci-clippy/${inc}/clippy-aaa"
removed prune "ci-clippy/${inc}/clippy-bbb"
said prune "🧹 target/:"

folder keep-hours "${inc}/recent-aaa"
folder keep-hours "${inc}/recent-bbb" "${STALE}"
run_case keep-hours 0 INCREMENTAL_KEEP_HOURS=999999
kept keep-hours "${inc}/recent-bbb"

run_case no-target 0

for bad in '' 0 08 1.5 -1 abc; do
    name="bad-hours-${bad:-empty}"
    folder "${name}" "${inc}/bad-aaa"
    folder "${name}" "${inc}/bad-bbb" "${STALE}"
    run_case "${name}" 1 "INCREMENTAL_KEEP_HOURS=${bad}"
    kept "${name}" "${inc}/bad-bbb"
    said "${name}" "INCREMENTAL_KEEP_HOURS must be a positive whole number"
done

folder bad-days "${inc}/bad-aaa"
folder bad-days "${inc}/bad-bbb" "${STALE}"
run_case bad-days 1 SWEEP_KEEP_DAYS=0
kept bad-days "${inc}/bad-bbb"
said bad-days "SWEEP_KEEP_DAYS must be a positive whole number"

if [ "${failures}" -ne 0 ]; then
    echo "❌ clean-stale.sh: ${failures} check(s) failed" >&2
    exit 1
fi
echo "✅ clean-stale.sh: every case passed"
