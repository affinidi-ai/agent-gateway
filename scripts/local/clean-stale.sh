#!/usr/bin/env bash
# Prune stale cargo build artifacts under ./target, for `make clean-stale`
# (run first by `make local` and `make ci-happy-*`). Run from the repo root.
#
# Cargo gives each crate hash (version, Cargo.lock, features, flags, rustc) its
# own incremental folder and never removes old ones. Every build that runs
# rustc for a crate adds a session lock file, so a folder's newest lock dates
# its last build; the folder's own mtime does not, since copying target/ into
# a new worktree resets folder mtimes but keeps file mtimes. Per incremental
# root, the folder with the newest lock of each crate is always kept, since an
# up-to-date build writes no lock and still uses it; every other folder of the
# crate goes once none of its locks is newer than INCREMENTAL_KEEP_HOURS (24).
#
# cargo-sweep then removes artifacts older than SWEEP_KEEP_DAYS (7) in
# ./target only, nested target folders (rust-analyzer's, coverage's, Clippy's)
# included. Without cargo-sweep, or with CLEAN_STALE_SWEEP=0, that step is
# skipped. CI_CLIPPY_TARGET_DIR (target/ci-clippy) names Clippy's folder; set
# outside target/, its debug/incremental is still pruned, but not swept.
#
# A bad INCREMENTAL_KEEP_HOURS or SWEEP_KEEP_DAYS stops the script with an
# error before anything is deleted. Past that every step is best effort: a
# failure is a warning and the script exits 0, since a missed prune only costs
# disk and a wrong one only a rebuild.
set -u
shopt -s nullglob
export LC_ALL=C

if [ -t 1 ]; then
    green=$'\033[0;32m' yellow=$'\033[1;33m' red=$'\033[0;31m' off=$'\033[0m'
else
    green='' yellow='' red='' off=''
fi

warn() { echo "${yellow}⚠️  $1${off}"; }

hours=${INCREMENTAL_KEEP_HOURS-24}
days=${SWEEP_KEEP_DAYS-7}
for setting in "INCREMENTAL_KEEP_HOURS=${hours}" "SWEEP_KEEP_DAYS=${days}"; do
    case ${setting#*=} in
        '' | *[!0-9]* | 0*)
            echo "${red}❌ ${setting%%=*} must be a positive whole number, not '${setting#*=}'.${off}" >&2
            exit 1
            ;;
    esac
done
minutes=$((hours * 60))

[ -d target ] || exit 0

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
    local keep='' keep_lock='' dir lock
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
        rm -rf "${dir}" || warn "Could not remove ${dir}."
    done
}

# Folders are <crate>-<hash> and crate names have no '-', so in C order each
# crate's folders are next to each other.
prune_root() {
    local crate='' dir name group=()
    for dir in "$1"/*/; do
        dir=${dir%/}
        name=${dir##*/}
        if [ "${name%-*}" != "${crate}" ] && [ "${#group[@]}" -gt 0 ]; then
            prune_crate "${group[@]}"
            group=()
        fi
        crate=${name%-*}
        group+=("${dir}")
    done
    [ "${#group[@]}" -eq 0 ] || prune_crate "${group[@]}"
}

size() { du -sh target 2>/dev/null | cut -f1; }

before=$(size)
for root in target/debug/incremental target/llvm-cov-target/debug/incremental \
    target/rust-analyzer/debug/incremental "${CI_CLIPPY_TARGET_DIR:-target/ci-clippy}/debug/incremental"; do
    [ -d "${root}" ] && prune_root "${root}"
done

if [ "${CLEAN_STALE_SWEEP:-1}" = 0 ]; then
    :
elif command -v cargo-sweep >/dev/null 2>&1; then
    CARGO_TARGET_DIR="${PWD}/target" cargo sweep --time "${days}" "${PWD}" ||
        warn "cargo sweep failed, stale build artifacts kept."
else
    warn "cargo-sweep is not installed, stale build artifacts kept. Run 'make install-rust-deps'."
fi

echo "${green}🧹 target/: ${before:-?} before, $(size) after.${off}"
exit 0
