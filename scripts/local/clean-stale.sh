#!/bin/bash
# Prune stale cargo build artifacts under the repo's target/, for
# `make clean-stale` (run first by `make local` and `make ci-happy-*`), from
# whatever folder it is started in. CLEAN_STALE_ROOT names another folder whose
# target/ is pruned instead. CARGO_TARGET_DIR, when set, is pruned too, read
# from that folder as cargo reads it; the repo's target/ is still pruned beside
# it, since Clippy and mcp-conformance build there whatever it says. A
# CARGO_TARGET_DIR that does not exist is a warning. SKIP_CLEAN_STALE=1 makes it
# do nothing.
#
# Cargo gives each crate hash (version, Cargo.lock, features, flags, rustc) its
# own incremental folder and never removes old ones. Every build that runs
# rustc for a crate adds a session lock file, so a folder's newest lock dates
# its last build; the folder's own mtime does not, since copying target/ into
# a new worktree resets folder mtimes but keeps file mtimes. Per incremental
# root, one folder per crate name is always kept: the one with the newest lock
# or, when none has a lock, the newest folder, since an up-to-date build writes
# no lock and still uses it. Every other folder of that name goes once none of
# its locks is newer than INCREMENTAL_KEEP_HOURS (168). One crate name can have
# several live folders (binary, tests, check, Clippy), hence a week.
#
# cargo-sweep then removes artifacts older than SWEEP_KEEP_DAYS (7) in each
# target folder only, nested target folders (rust-analyzer's, coverage's,
# Clippy's) included: it walks the whole folder for every .fingerprint, without
# --recursive. It never touches incremental folders and takes no cargo build
# lock. Without cargo-sweep, or with CLEAN_STALE_SWEEP=0, that step is
# skipped; cargo-sweep exiting non-zero or logging [ERROR] is a warning.
# CI_CLIPPY_TARGET_DIR (target/ci-clippy) names Clippy's folder; set outside
# the target folder, its debug/incremental is still pruned, but not swept.
#
# As it starts it says which target folders it is cleaning and the incremental
# limit, plus the sweep limit when cargo-sweep will run, names Clippy's
# incremental folder when it lies outside them, and names each target
# folder again before cargo sweep runs on it. It prints the size of the target
# folders before and after, how many incremental folders it removed and their
# size, and how long it took.
#
# A bad INCREMENTAL_KEEP_HOURS, SWEEP_KEEP_DAYS or CLEAN_STALE_ROOT stops the
# script with an error before anything is deleted. Past that every step is best effort: a
# failure is a warning and the script exits 0, since a missed prune only costs
# disk and a wrong one only a rebuild.
# No -e or pipefail: being best effort is the point, so no failure stops it.
set -u
shopt -s nullglob
export LC_ALL=C

if [ -t 1 ]; then
    blue=$'\033[0;34m' green=$'\033[0;32m' yellow=$'\033[1;33m' red=$'\033[0;31m' off=$'\033[0m'
else
    blue='' green='' yellow='' red='' off=''
fi

warn() { echo "${yellow}⚠️  $1${off}"; }

if [ "${SKIP_CLEAN_STALE:-0}" = 1 ]; then
    echo "clean-stale skipped (SKIP_CLEAN_STALE=1)."
    exit 0
fi

hours=${INCREMENTAL_KEEP_HOURS-168}
days=${SWEEP_KEEP_DAYS-7}
for setting in "INCREMENTAL_KEEP_HOURS=${hours}" "SWEEP_KEEP_DAYS=${days}"; do
    case ${setting#*=} in
        '' | *[!0-9]* | 0*)
            echo "${red}❌ ${setting%%=*} must be a positive whole number without leading zeros; got '${setting#*=}'.${off}" >&2
            exit 1
            ;;
    esac
done
minutes=$((hours * 60))

unset CDPATH
cd "${CLEAN_STALE_ROOT:-$(dirname "${BASH_SOURCE[0]}")/../..}" || exit 1
targets=() n_targets=0
target_dir=${CARGO_TARGET_DIR:-target}
if [ -d "${target_dir}" ]; then
    targets+=("${target_dir}") n_targets=1
elif [ "${target_dir}" != target ]; then
    warn "CARGO_TARGET_DIR ${target_dir} does not exist, so it is not pruned."
fi
if [ "${target_dir}" != target ] && [ -d target ] &&
    [ "$(cd target && pwd -P)" != "$(cd "${target_dir}" 2>/dev/null && pwd -P)" ]; then
    targets+=(target) n_targets=$((n_targets + 1))
fi
[ "${n_targets}" -gt 0 ] || exit 0
removed=0 removed_kb=0

newest_lock() { # folder: prints its newest *.lock, nothing when it has none
    local newest='' lock
    for lock in "$1"/*.lock; do
        if [ -z "${newest}" ] || [ "${lock}" -nt "${newest}" ]; then newest=${lock}; fi
    done
    printf '%s' "${newest}"
}

# True only when find positively reports no lock newer than the limit; a find
# error keeps the folder.
is_stale() {
    local recent
    recent=$(find "$1" -maxdepth 1 -name '*.lock' -mmin "-${minutes}") || return 1
    [ -z "${recent}" ]
}

prune_crate() { # the folders of one crate in one incremental root
    local keep='' keep_lock='' dir lock kb
    for dir in "$@"; do
        lock=$(newest_lock "${dir}")
        if [ -n "${lock}" ]; then
            if [ -z "${keep_lock}" ] || [ "${lock}" -nt "${keep_lock}" ]; then
                keep=${dir} keep_lock=${lock}
            fi
        elif [ -z "${keep_lock}" ] && { [ -z "${keep}" ] || [ "${dir}" -nt "${keep}" ]; }; then
            keep=${dir}
        fi
    done
    for dir in "$@"; do
        [ "${dir}" = "${keep}" ] && continue
        is_stale "${dir}" || continue
        kb=$(du -sk "${dir}" 2>/dev/null | cut -f1)
        if rm -rf "${dir}"; then
            removed=$((removed + 1)) removed_kb=$((removed_kb + ${kb:-0}))
        else
            warn "Could not remove ${dir}."
        fi
    done
}

# Folders are <crate>-<hash> and crate names have no '-', so in C order each
# crate's folders are next to each other.
prune_root() {
    local crate='' dir name count=0 group=()
    for dir in "$1"/*/; do
        dir=${dir%/}
        name=${dir##*/}
        if [ "${name%-*}" != "${crate}" ] && [ "${count}" -gt 0 ]; then
            prune_crate "${group[@]}"
            group=() count=0
        fi
        crate=${name%-*}
        group+=("${dir}")
        count=$((count + 1))
    done
    [ "${count}" -eq 0 ] || prune_crate "${group[@]}"
}

size() { du -shc "${targets[@]}" 2>/dev/null | tail -n 1 | cut -f1; }

human() { # kilobytes
    awk -v k="$1" 'BEGIN {
        if (k >= 1048576) printf "%.1f GB", k / 1048576
        else if (k >= 1024) printf "%.1f MB", k / 1024
        else printf "%d KB", k
    }'
}

SECONDS=0
label=''
for target in "${targets[@]}"; do label="${label:+${label}, }${target}/"; done
sweep_clause=''
if [ "${CLEAN_STALE_SWEEP:-1}" != 0 ] && command -v cargo-sweep >/dev/null 2>&1; then
    sweep_clause=", then artifacts older than ${days} days"
fi
echo "${blue}🧹 Cleaning stale build artifacts in ${label}: incremental folders untouched for ${hours}h${sweep_clause}...${off}"
clippy_root="${CI_CLIPPY_TARGET_DIR:-target/ci-clippy}/debug/incremental"
if [ -d "${clippy_root}" ]; then
    clippy_outside=1
    clippy_abs=$(cd "${clippy_root}" && pwd -P)
    for target in "${targets[@]}"; do
        case ${clippy_abs}/ in "$(cd "${target}" && pwd -P)"/*) clippy_outside=0 ;; esac
    done
    if [ "${clippy_outside}" = 1 ]; then
        echo "${blue}🧹 Cleaning incremental folders untouched for ${hours}h in ${clippy_root}/...${off}"
    fi
fi
before=$(size)
for target in "${targets[@]}"; do
    for root in "${target}/debug/incremental" "${target}/llvm-cov-target/debug/incremental" \
        "${target}/rust-analyzer/debug/incremental"; do
        [ -d "${root}" ] && prune_root "${root}"
    done
done
[ -d "${clippy_root}" ] && prune_root "${clippy_root}"

if [ -n "${sweep_clause}" ]; then
    for target in "${targets[@]}"; do
        echo "${blue}🧹 Sweeping build artifacts older than ${days} days in ${target}/...${off}"
        sweep_rc=0
        sweep_out=$(CARGO_TARGET_DIR="$(cd "${target}" && pwd)" cargo sweep --time "${days}" "${PWD}" 2>&1) || sweep_rc=$?
        [ -z "${sweep_out}" ] || printf '%s\n' "${sweep_out}"
        if [ "${sweep_rc}" -ne 0 ] || [[ ${sweep_out} == *'[ERROR]'* ]]; then
            warn "cargo sweep failed in ${target}/, stale build artifacts kept."
        fi
    done
elif [ "${CLEAN_STALE_SWEEP:-1}" != 0 ]; then
    warn "cargo-sweep is not installed, stale build artifacts kept. Run 'make install-rust-deps'."
fi

echo "${green}✅ Cleaned ${label}: ${before:-?} before, $(size) after, ${removed} incremental folder(s) removed ($(human "${removed_kb}")) in ${SECONDS}s.${off}"
exit 0
