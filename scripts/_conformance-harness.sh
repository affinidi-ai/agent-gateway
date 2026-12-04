# shellcheck shell=bash
# Sourced by scripts/a2a-conformance/run.sh and scripts/mcp-conformance/run.sh,
# with the harness name, the name of the environment variable that moves its
# ports and, optionally, the word for a successful result (PASS when left out):
# the run lock, the processes a run starts and stops, its ports, its output
# folder, its summary and how it ends on a signal.
#
# The sourcing script sets REPO and WORK (the folder its runs write to) first,
# sets RUN, LOGS and RESULTS (this run's outputs) before it calls
# new_run_folder, and defines summary_header, which prints the first lines of
# the summary. Sourcing sets the EXIT, HUP, INT and TERM traps, so it comes
# after option parsing: a run refused for its options prints no summary.
#
# ShellCheck cannot see either side of that contract from this file alone, so
# SC2154 and SC2034 are disabled for the file rather than per line.
# shellcheck disable=SC2154,SC2034

HARNESS_NAME="$1"
PORT_BASE_NAME="$2"
SUCCESS_RESULT="${3:-PASS}"
LOCK="${WORK}/.lock"
LOCK_CLEARING="${WORK}/.lock-clearing"

SUMMARY=()
FAILED=false
STARTED_PIDS=()
OWN_LOCK=false
OWN_LOCK_CLEARING=false
RUN_CREATED=false

record() {
    SUMMARY+=("$(printf '%-5s %s' "$1" "$2")")
    printf '[%s] %s\n' "$1" "$2"
}

fail() {
    record FAIL "$2"
    exit "$1"
}

relative() { echo "${1#"${REPO}"/}"; }

# Signal a PID only while it is a running child of this shell. Once the shell
# has reaped a child (after `wait`, or by itself when the child exits), the OS
# can hand its PID to a process the harness did not start.
running_child() {
    local job
    for job in $(jobs -pr); do
        if [[ "${job}" == "$1" ]]; then return 0; fi
    done
    return 1
}

forget_pid() {
    local kept=() p
    for p in "${STARTED_PIDS[@]+"${STARTED_PIDS[@]}"}"; do
        if [[ "${p}" != "$1" ]]; then kept+=("${p}"); fi
    done
    STARTED_PIDS=("${kept[@]+"${kept[@]}"}")
}

stop_pid() {
    local pid="$1" waited=0
    forget_pid "${pid}"
    running_child "${pid}" || return 0
    kill "${pid}" 2>/dev/null || true
    while running_child "${pid}" && [[ ${waited} -lt 20 ]]; do
        sleep 0.5
        waited=$((waited + 1))
    done
    if running_child "${pid}"; then kill -9 "${pid}" 2>/dev/null || true; fi
    wait "${pid}" 2>/dev/null || true
}

# Runs of one harness share everything it writes, whatever their options, so
# only one of them runs at a time. The lock is a symlink naming the holder's
# PID: creating it is atomic, so a lock never exists without its PID.
lock_holder() { readlink "${LOCK}" 2>/dev/null || true; }

# A lock left by a killed run names a PID the OS may since have given to an
# unrelated process, so the holder only counts while that PID runs this script.
lock_holder_running() {
    local pid="$1" command
    [[ "${pid}" =~ ^[0-9]+$ && "${pid}" -gt 1 && "${pid}" -ne $$ ]] || return 1
    kill -0 "${pid}" 2>/dev/null || ps -p "${pid}" > /dev/null 2>&1 || return 1
    if command="$(ps -o command= -p "${pid}" 2>/dev/null)" && [[ -n "${command}" ]]; then
        if [[ "${command}" != *run.sh* ]]; then return 1; fi
    fi
    return 0
}

take_lock() {
    local holder
    mkdir -p "${WORK}"
    # ln would create its link inside a real directory instead of failing.
    if [[ -e "${LOCK}" && ! -L "${LOCK}" ]]; then
        fail 2 "preflight: $(relative "${LOCK}") is not a lock this harness created; remove it"
    fi
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        if ln -sn "$$" "${LOCK}" 2>/dev/null; then
            OWN_LOCK=true
            return
        fi
        holder="$(lock_holder)"
        if lock_holder_running "${holder}"; then
            fail 2 "preflight: another ${HARNESS_NAME} run (PID ${holder}) is in progress; wait for it to finish"
        fi
        # Stale. Only one run clears it, and only while it names the same holder,
        # so two runs that both found it stale cannot remove each other's lock.
        if mkdir "${LOCK_CLEARING}" 2>/dev/null; then
            OWN_LOCK_CLEARING=true
            if [[ "$(lock_holder)" == "${holder}" ]]; then rm -f "${LOCK}"; fi
            rmdir "${LOCK_CLEARING}"
            OWN_LOCK_CLEARING=false
        else
            sleep 0.5
        fi
    done
    fail 2 "preflight: could not take $(relative "${LOCK}"); if no run is in progress, remove it and $(relative "${LOCK_CLEARING}")"
}

release_lock() {
    if [[ "${OWN_LOCK_CLEARING}" == true ]]; then rmdir "${LOCK_CLEARING}" 2>/dev/null || true; fi
    if [[ "${OWN_LOCK}" == true && "$(lock_holder)" == "$$" ]]; then rm -f "${LOCK}"; fi
    OWN_LOCK=false
}

# The previous run's outputs are removed here, so a run calls this only once
# every preflight check has passed.
new_run_folder() {
    rm -rf "${RUN}"
    mkdir -p "${LOGS}" "${RESULTS}"
    RUN_CREATED=true
}

write_summary() {
    summary_header
    echo
    printf '%s\n' "${SUMMARY[@]+"${SUMMARY[@]}"}"
    echo
    case "$1" in
        0) echo "RESULT: ${SUCCESS_RESULT} (exit 0)" ;;
        2) echo "RESULT: PRECONDITION NOT MET (exit 2)" ;;
        3) echo "RESULT: DEPENDENCY FETCH FAILED (exit 3)" ;;
        *) echo "RESULT: FAIL (exit $1)" ;;
    esac
}

cleanup() {
    local code=$?
    local pid
    # A second signal must not cut the cleanup short and leave processes on the
    # ports, and neither may a failed write: after a hangup the terminal is gone.
    trap '' HUP INT TERM
    set +e
    for pid in "${STARTED_PIDS[@]+"${STARTED_PIDS[@]}"}"; do
        stop_pid "${pid}"
    done
    if [[ ${code} -eq 0 && "${FAILED}" == true ]]; then
        code=1
    fi
    echo
    # A run that stopped before creating ${RUN} leaves the previous run's
    # outputs alone and only prints its summary.
    if [[ "${RUN_CREATED}" == true ]]; then
        write_summary "${code}" > "${RUN}/summary.txt"
        cat "${RUN}/summary.txt"
    else
        write_summary "${code}"
    fi
    release_lock
    exit "${code}"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

port_open() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

# Preflight checks every port, and each step checks its own again just before
# starting the process that listens on them, because builds and fetches run in
# between. The harness never stops a process it did not start.
require_free_ports() {
    local step="$1" port
    shift
    for port in "$@"; do
        if port_open "${port}"; then
            fail 2 "${step}: port ${port} is already in use; free it or set ${PORT_BASE_NAME}"
        fi
    done
}

# The process must still be running once its ports accept connections: if it
# exited, a listener another process opened on them would be tested instead.
wait_for_ports() {
    local pid="$1" deadline=$((SECONDS + 120))
    shift
    local port
    for port in "$@"; do
        until port_open "${port}"; do
            running_child "${pid}" || return 1
            [[ ${SECONDS} -lt ${deadline} ]] || return 1
            sleep 0.5
        done
    done
    running_child "${pid}"
}
