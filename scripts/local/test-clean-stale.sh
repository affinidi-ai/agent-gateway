#!/bin/bash
# Tests for clean-stale.sh, the prune behind `make clean-stale`: each case
# builds a fake target/ whose incremental folders carry dated session locks,
# runs the script on it with cargo-sweep switched off unless the case stubs
# cargo, and checks what is left and what it printed.
set -euo pipefail

unset CDPATH
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLEAN_STALE_SH="${HERE}/clean-stale.sh"
TEMP_DIR="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf "${TEMP_DIR}"' EXIT
unset INCREMENTAL_KEEP_HOURS SWEEP_KEEP_DAYS CI_CLIPPY_TARGET_DIR SKIP_CLEAN_STALE CLEAN_STALE_ROOT CARGO_TARGET_DIR
export CLEAN_STALE_SWEEP=0

STALE=202001010000
OLDER=201901010000
two_days_ago=$(($(date +%s) - 172800))
RECENT=$(date -r "${two_days_ago}" +%Y%m%d%H%M 2>/dev/null || date -d "@${two_days_ago}" +%Y%m%d%H%M)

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
    (cd "${TEMP_DIR}" && exec env CLEAN_STALE_ROOT="${TEMP_DIR}/${name}" "$@" "${BASH}" "${CLEAN_STALE_SH}") \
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

not_said() { # case, text its output must not contain
    if grep -qF -- "$2" "${TEMP_DIR}/$1.out"; then fail "$1: '$2' in its output"; fi
}

inc=debug/incremental
folder prune "${inc}/fresh-aaa"
folder prune "${inc}/fresh-bbb" "${STALE}"
folder prune "${inc}/idle-aaa" "${STALE}"
folder prune "${inc}/idle-bbb" "${OLDER}"
folder prune "${inc}/swap-aaa" "${OLDER}"
folder prune "${inc}/swap-bbb" "${STALE}"
folder prune "${inc}/nolock-aaa"
folder prune "${inc}/nolock-bbb" none
folder prune "${inc}/mixed-aaa" none
folder prune "${inc}/mixed-bbb" "${STALE}"
folder prune "${inc}/bare-aaa" none
touch -t "${OLDER}" "${TEMP_DIR}/prune/target/${inc}/bare-aaa"
folder prune "${inc}/bare-bbb" none
folder prune "${inc}/bare2-aaa" none
folder prune "${inc}/bare2-bbb" none
touch -t "${OLDER}" "${TEMP_DIR}/prune/target/${inc}/bare2-bbb"
folder prune "${inc}/week-aaa"
folder prune "${inc}/week-bbb" "${RECENT}"
folder prune "${inc}/alone-aaa" none
# pre-* and pre_a-* catch a missing LC_ALL=C only in a locale that ignores
# punctuation when sorting, such as glibc's en_US.UTF-8, so this case runs
# under that locale where one is installed (CI's Ubuntu). macOS locales keep
# each crate's folders together, so there the case only documents the rule.
glibc_locale=$(grep -i -m 1 -x -E 'en_US\.utf-?8' < <(locale -a 2>/dev/null) || true)
folder prune "${inc}/pre-aaa"
folder prune "${inc}/pre_a-aaa" "${STALE}"
folder prune "${inc}/pre-bbb" "${STALE}"
folder prune "rust-analyzer/${inc}/ra-aaa"
folder prune "rust-analyzer/${inc}/ra-bbb" "${STALE}"
folder prune "llvm-cov-target/${inc}/cov-aaa"
folder prune "llvm-cov-target/${inc}/cov-bbb" "${STALE}"
folder prune "ci-clippy/${inc}/clippy-aaa"
folder prune "ci-clippy/${inc}/clippy-bbb" "${STALE}"
run_case prune 0 ${glibc_locale:+"LC_ALL=${glibc_locale}"}
kept prune "${inc}/fresh-aaa"
removed prune "${inc}/fresh-bbb"
kept prune "${inc}/idle-aaa"
removed prune "${inc}/idle-bbb"
removed prune "${inc}/swap-aaa"
kept prune "${inc}/swap-bbb"
kept prune "${inc}/nolock-aaa"
removed prune "${inc}/nolock-bbb"
removed prune "${inc}/mixed-aaa"
kept prune "${inc}/mixed-bbb"
removed prune "${inc}/bare-aaa"
kept prune "${inc}/bare-bbb"
kept prune "${inc}/bare2-aaa"
removed prune "${inc}/bare2-bbb"
kept prune "${inc}/week-aaa"
kept prune "${inc}/week-bbb"
kept prune "${inc}/alone-aaa"
kept prune "${inc}/pre-aaa"
kept prune "${inc}/pre_a-aaa"
removed prune "${inc}/pre-bbb"
kept prune "rust-analyzer/${inc}/ra-aaa"
removed prune "rust-analyzer/${inc}/ra-bbb"
kept prune "llvm-cov-target/${inc}/cov-aaa"
removed prune "llvm-cov-target/${inc}/cov-bbb"
kept prune "ci-clippy/${inc}/clippy-aaa"
removed prune "ci-clippy/${inc}/clippy-bbb"
said prune "after, 11 incremental folder(s) removed ("
said prune " KB) in "
said prune "🧹 Cleaning stale build artifacts in target/: incremental folders untouched for 168h..."
not_said prune "🧹 Sweeping"
not_said prune "🧹 Cleaning incremental folders"

folder cargo-target "../shared/${inc}/shared-aaa"
folder cargo-target "../shared/${inc}/shared-bbb" "${STALE}"
folder cargo-target "${inc}/repo-aaa"
folder cargo-target "${inc}/repo-bbb" "${STALE}"
run_case cargo-target 0 CARGO_TARGET_DIR=shared
kept cargo-target "../shared/${inc}/shared-aaa"
removed cargo-target "../shared/${inc}/shared-bbb"
kept cargo-target "${inc}/repo-aaa"
removed cargo-target "${inc}/repo-bbb"
said cargo-target "✅ Cleaned shared/, target/:"
said cargo-target "after, 2 incremental folder(s) removed ("

folder cargo-target-same "${inc}/same-aaa"
folder cargo-target-same "${inc}/same-bbb" "${STALE}"
run_case cargo-target-same 0 "CARGO_TARGET_DIR=${TEMP_DIR}/cargo-target-same/target"
removed cargo-target-same "${inc}/same-bbb"
said cargo-target-same "after, 1 incremental folder(s) removed ("
not_said cargo-target-same ", target/:"

folder cargo-target-missing "${inc}/missing-aaa"
folder cargo-target-missing "${inc}/missing-bbb" "${STALE}"
run_case cargo-target-missing 0 CARGO_TARGET_DIR=nowhere
removed cargo-target-missing "${inc}/missing-bbb"
said cargo-target-missing "CARGO_TARGET_DIR nowhere does not exist, so it is not pruned."
said cargo-target-missing "✅ Cleaned target/:"

folder clippy-dir "../clippy-out/${inc}/clip-aaa"
folder clippy-dir "../clippy-out/${inc}/clip-bbb" "${STALE}"
run_case clippy-dir 0 CI_CLIPPY_TARGET_DIR=clippy-out
kept clippy-dir "../clippy-out/${inc}/clip-aaa"
removed clippy-dir "../clippy-out/${inc}/clip-bbb"
said clippy-dir "🧹 Cleaning incremental folders untouched for 168h in clippy-out/${inc}/..."

folder keep-hours "${inc}/recent-aaa"
folder keep-hours "${inc}/recent-bbb" "${STALE}"
run_case keep-hours 0 INCREMENTAL_KEEP_HOURS=999999
kept keep-hours "${inc}/recent-bbb"

folder skip "${inc}/skip-aaa"
folder skip "${inc}/skip-bbb" "${STALE}"
run_case skip 0 SKIP_CLEAN_STALE=1
kept skip "${inc}/skip-bbb"
said skip "clean-stale skipped (SKIP_CLEAN_STALE=1)."

folder skip-off "${inc}/skip-aaa"
folder skip-off "${inc}/skip-bbb" "${STALE}"
run_case skip-off 0 SKIP_CLEAN_STALE=0
removed skip-off "${inc}/skip-bbb"

folder skip-bad "${inc}/skip-aaa"
folder skip-bad "${inc}/skip-bbb" "${STALE}"
run_case skip-bad 0 SKIP_CLEAN_STALE=1 INCREMENTAL_KEEP_HOURS=abc
kept skip-bad "${inc}/skip-bbb"
said skip-bad "clean-stale skipped"

echo "▶ repo-root"
mkdir -p "${TEMP_DIR}/repo-root/scripts/local"
cp "${CLEAN_STALE_SH}" "${TEMP_DIR}/repo-root/scripts/local/"
folder repo-root "${inc}/root-aaa"
folder repo-root "${inc}/root-bbb" "${STALE}"
rc=0
(cd "${TEMP_DIR}" && exec "${BASH}" repo-root/scripts/local/clean-stale.sh) \
    >"${TEMP_DIR}/repo-root.out" 2>&1 </dev/null || rc=$?
[ "${rc}" = 0 ] || fail "repo-root: exit status ${rc}, expected 0"
kept repo-root "${inc}/root-aaa"
removed repo-root "${inc}/root-bbb"

run_case no-target 0
not_said no-target "🧹"

for bad in '' 0 08 1.5 -1 abc; do
    name="bad-hours-${bad:-empty}"
    folder "${name}" "${inc}/bad-aaa"
    folder "${name}" "${inc}/bad-bbb" "${STALE}"
    run_case "${name}" 1 "INCREMENTAL_KEEP_HOURS=${bad}"
    kept "${name}" "${inc}/bad-bbb"
    said "${name}" "INCREMENTAL_KEEP_HOURS must be a positive whole number without leading zeros"
done

folder bad-days "${inc}/bad-aaa"
folder bad-days "${inc}/bad-bbb" "${STALE}"
run_case bad-days 1 SWEEP_KEEP_DAYS=0
kept bad-days "${inc}/bad-bbb"
said bad-days "SWEEP_KEEP_DAYS must be a positive whole number without leading zeros"

stub_bin="${TEMP_DIR}/bin"
mkdir -p "${stub_bin}"
printf '#!/bin/sh\nexit 0\n' >"${stub_bin}/cargo-sweep"
cat >"${stub_bin}/cargo" <<'EOF'
#!/bin/sh
printf '%s\n%s\n' "${CARGO_TARGET_DIR-}" "$*" >>"${CARGO_STUB_LOG}"
[ -z "${CARGO_STUB_SAY-}" ] || echo "${CARGO_STUB_SAY}"
exit "${CARGO_STUB_EXIT:-0}"
EOF
chmod +x "${stub_bin}/cargo-sweep" "${stub_bin}/cargo"

sweep_case() { # name, cargo exit status, text cargo prints, VAR=value settings...
    local name=$1 rc=$2 say=$3
    shift 3
    folder "${name}" "${inc}/sweep-aaa"
    run_case "${name}" 0 CLEAN_STALE_SWEEP=1 PATH="${stub_bin}:${PATH}" \
        CARGO_STUB_LOG="${TEMP_DIR}/${name}.cargo" CARGO_STUB_EXIT="${rc}" CARGO_STUB_SAY="${say}" "$@"
}

swept() { # case, the target folders cargo sweep must run on, in order
    local name=$1 dir
    shift
    [ "$(cat "${TEMP_DIR}/${name}.cargo" 2>/dev/null)" = "$(for dir in "$@"; do
        printf '%s\nsweep --time 7 %s\n' "${dir}" "${TEMP_DIR}/${name}"
    done)" ] || fail "${name}: cargo was not run as 'cargo sweep --time 7 <root>' on exactly: $*"
}

sweep_case sweep-ok 0 'Cleaned 0 B'
swept sweep-ok "${TEMP_DIR}/sweep-ok/target"
said sweep-ok "Cleaned 0 B"
said sweep-ok "🧹 Cleaning stale build artifacts in target/: incremental folders untouched for 168h, then artifacts older than 7 days..."
said sweep-ok "🧹 Sweeping build artifacts older than 7 days in target/..."
not_said sweep-ok "cargo sweep failed"

sweep_case sweep-fails 1 ''
swept sweep-fails "${TEMP_DIR}/sweep-fails/target"
said sweep-fails "cargo sweep failed in target/, stale build artifacts kept."

sweep_case sweep-error 0 '[ERROR] x'
swept sweep-error "${TEMP_DIR}/sweep-error/target"
said sweep-error "[ERROR] x"
said sweep-error "cargo sweep failed in target/, stale build artifacts kept."

folder sweep-relative "../shared/${inc}/shared-aaa"
sweep_case sweep-relative 0 '' CARGO_TARGET_DIR=shared
swept sweep-relative "${TEMP_DIR}/sweep-relative/shared" "${TEMP_DIR}/sweep-relative/target"

folder sweep-absolute "../shared/${inc}/shared-aaa"
sweep_case sweep-absolute 0 '' "CARGO_TARGET_DIR=${TEMP_DIR}/sweep-absolute/shared"
swept sweep-absolute "${TEMP_DIR}/sweep-absolute/shared" "${TEMP_DIR}/sweep-absolute/target"

folder sweep-missing "${inc}/sweep-aaa"
run_case sweep-missing 0 CLEAN_STALE_SWEEP=1 PATH=/usr/bin:/bin
said sweep-missing "cargo-sweep is not installed"
not_said sweep-missing "🧹 Sweeping"
not_said sweep-missing "then artifacts older than"

if [ "${failures}" -ne 0 ]; then
    echo "❌ clean-stale.sh: ${failures} check(s) failed" >&2
    exit 1
fi
echo "✅ clean-stale.sh: every case passed"
