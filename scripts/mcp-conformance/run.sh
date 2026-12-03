#!/usr/bin/env bash
#
# Run the published MCP conformance suite (frozen 2026-07-28 requirement set)
# against Agent Trust Gateway, then the checks the suite does not make and the
# legacy compatibility checks. See scripts/mcp-conformance/README.md.
#
# Exit codes: 0 pass, 1 failure, 2 invalid options or precondition not met,
# 3 dependency fetch failed, 129 SIGHUP, 130 SIGINT, 143 SIGTERM.

set -euo pipefail
unset CDPATH

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "${HERE}/../.." && pwd)"
WORK="${REPO}/target/mcp-conformance"
RUN="${WORK}/run"
LOGS="${RUN}/logs"
RESULTS="${RUN}/results"

SPEC_VERSION="2026-07-28"
REFERENCE_SHA="7169291ec0b68eb370fddcd9947313ab0d5e4156"
REFERENCE_REPO="${MCP_CONFORMANCE_REFERENCE_REPO:-https://github.com/modelcontextprotocol/conformance.git}"
REFERENCE_DIR="${WORK}/reference"
REFERENCE_SERVER_DIR="${REFERENCE_DIR}/examples/servers/typescript"
# The binary name is read from Cargo.toml.
BIN_NAME="$(sed -n 's/^name = "\(.*\)"/\1/p' "${REPO}/Cargo.toml" | head -1)"
DEFAULT_BINARY="${REPO}/target/debug/${BIN_NAME}"
NODE_MIN="22.0.0"
SUITE_VERSION="$(sed -n 's|.*"@modelcontextprotocol/conformance": "\(.*\)".*|\1|p' "${HERE}/package.json")"
SUITE_TARGETS=(direct access-point transit owned-proxy proxy-surface fabric)
OWNED_SCENARIOS=(tools-list tools-call-simple-text caching)

PORT_BASE="${MCP_CONFORMANCE_PORT_BASE:-18760}"
REFERENCE_PORT=$((PORT_BASE))
FIXTURE_PORT=$((PORT_BASE + 1))
SHIM_PORT=$((PORT_BASE + 2))
MODERN_INBOUND_PORT=$((PORT_BASE + 10))
MODERN_OUTBOUND_PORT=$((PORT_BASE + 11))
LEGACY_INBOUND_PORT=$((PORT_BASE + 20))
LEGACY_OUTBOUND_PORT=$((PORT_BASE + 21))

usage() {
    cat <<EOF
Usage: scripts/mcp-conformance/run.sh [options]

  --skip-build            Use existing binaries instead of building them
  --binary PATH           Gateway binary for the modern and legacy phases;
                          the fabric target always builds its own through Cargo
  --only LIST             Comma-separated, non-empty subset of:
                          direct,access-point,transit,owned-proxy,proxy-surface,fabric,legacy
                          (fabric needs Docker for the mediator between its two gateways)
  --unit-tests            Also run the full binary test suite
                          (not run, with a warning, when LIST has no modern target)
  -h, --help              Show this help

Environment:
  MCP_CONFORMANCE_PORT_BASE       First of the local ports used (default 18760)
  MCP_CONFORMANCE_REFERENCE_REPO  Git URL or mirror of modelcontextprotocol/conformance
EOF
}

option_value() {
    if [[ -z "${2:-}" ]]; then
        echo "$1 needs a value" >&2
        usage >&2
        exit 2
    fi
}

SKIP_BUILD=false
UNIT_TESTS=false
BINARY=""
ONLY="direct,access-point,transit,owned-proxy,proxy-surface,fabric,legacy"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --skip-build) SKIP_BUILD=true ;;
        --unit-tests) UNIT_TESTS=true ;;
        --binary) option_value "$1" "${2:-}"; BINARY="$2"; shift ;;
        --only) option_value "$1" "${2:-}"; ONLY="$2"; shift ;;
        -h|--help) usage; exit 0 ;;
        --legacy-binary) echo "--legacy-binary was removed: --binary now runs both the modern and legacy phases" >&2; exit 2 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

selected() { [[ ",${ONLY}," == *",$1,"* ]]; }

for name in ${ONLY//,/ }; do
    case "${name}" in
        direct|access-point|transit|owned-proxy|proxy-surface|fabric|legacy) ;;
        *) echo "Unknown --only entry: ${name}" >&2; exit 2 ;;
    esac
done

MODERN_TARGETS=()
for name in "${SUITE_TARGETS[@]}"; do
    if selected "${name}"; then MODERN_TARGETS+=("${name}"); fi
done
if [[ ${#MODERN_TARGETS[@]} -gt 0 ]]; then RUN_MODERN=true; else RUN_MODERN=false; fi
if selected legacy; then RUN_LEGACY=true; else RUN_LEGACY=false; fi
if [[ "${RUN_MODERN}" != true && "${RUN_LEGACY}" != true ]]; then
    echo "--only selects no target: '${ONLY}'" >&2
    exit 2
fi

absolute_path() {
    local var="$1" option="$2" path="$3" dir
    dir="$(dirname -- "${path}")"
    [[ "${dir}" == /* ]] || dir="./${dir}"
    if ! dir="$(cd -- "${dir}" 2>/dev/null && pwd)"; then
        echo "${option}: the directory of ${path} does not exist" >&2
        exit 2
    fi
    printf -v "${var}" '%s/%s' "${dir}" "$(basename -- "${path}")"
}
[[ -z "${BINARY}" ]] || absolute_path BINARY --binary "${BINARY}"

summary_header() {
    echo "MCP conformance harness"
    echo "suite: @modelcontextprotocol/conformance@${SUITE_VERSION}, requirements ${SPEC_VERSION}"
    echo "reference: ${REFERENCE_REPO} @ ${REFERENCE_SHA}"
    echo "targets: ${ONLY}"
}

# The lock, the processes the run starts and stops, its ports, its summary and
# its exit on a signal are shared with the A2A conformance harness.
# shellcheck source=scripts/_conformance-harness.sh
source "${HERE}/../_conformance-harness.sh" mcp-conformance MCP_CONFORMANCE_PORT_BASE

check() {
    local name="$1" log="$2" skipped
    shift 2
    if "$@" 2>&1 | tee "${log}"; then
        record PASS "${name}"
    else
        record FAIL "${name} (log: $(relative "${log}"))"
        FAILED=true
    fi
    while read -r _ skipped; do
        record SKIP "${name%% (*}: ${skipped}"
    done < <(grep '^SKIP ' "${log}" || true)
}

start_process() {
    local log="$1" dir="$2"
    shift 2
    ( cd "${dir}" && exec "$@" ) > "${log}" 2>&1 &
    STARTED_PID=$!
    STARTED_PIDS+=("${STARTED_PID}")
}

# A fetch failure is soft in CI (exit 3); anything else, such as a lockfile out
# of sync with package.json, is a real failure.
npm_install() {
    local name="$1" dir="$2" log="${LOGS}/npm-${1}.log"
    if (cd "${dir}" && npm ci --include=dev --no-audit --no-fund --prefer-offline --cache "${WORK}/npm-cache") > "${log}" 2>&1; then
        record PASS "dependencies: ${name} (npm ci)"
        return
    fi
    tail -20 "${log}" >&2
    if grep -Eq 'E(NOTFOUND|AI_AGAIN|CONNRESET|CONNREFUSED|TIMEDOUT|NETUNREACH)|ETARGET|network|fetch failed|code E5[0-9][0-9]' "${log}"; then
        fail 3 "dependencies: ${name} npm ci could not fetch packages (log: $(relative "${log}"))"
    fi
    fail 1 "dependencies: ${name} npm ci failed (log: $(relative "${log}"))"
}

reference_git() {
    GIT_TERMINAL_PROMPT=0 git -c core.hooksPath=/dev/null -c advice.detachedHead=false \
        --git-dir="${REFERENCE_DIR}/.git" --work-tree="${REFERENCE_DIR}" "$@"
}

fetch_reference() {
    local log="${LOGS}/reference-fetch.log"
    if [[ "$(reference_git rev-parse -q --verify 'HEAD^{commit}' 2>/dev/null || true)" != "${REFERENCE_SHA}" ]]; then
        rm -rf "${REFERENCE_DIR}"
        mkdir -p "${REFERENCE_DIR}"
        {
            reference_git init -q &&
                reference_git remote add origin "${REFERENCE_REPO}"
        } > "${log}" 2>&1 || fail 1 "dependencies: could not initialise the reference checkout"
        if ! reference_git fetch -q --depth 1 origin "${REFERENCE_SHA}" >> "${log}" 2>&1; then
            cat "${log}" >&2
            rm -rf "${REFERENCE_DIR}"
            fail 3 "dependencies: could not fetch reference ${REFERENCE_SHA} from ${REFERENCE_REPO}"
        fi
        reference_git checkout -q --detach "${REFERENCE_SHA}" >> "${log}" 2>&1 ||
            fail 1 "dependencies: could not check out reference ${REFERENCE_SHA}"
    fi
    [[ "$(reference_git rev-parse HEAD)" == "${REFERENCE_SHA}" ]] ||
        fail 1 "dependencies: reference checkout is not at ${REFERENCE_SHA}"
    reference_git reset -q --hard "${REFERENCE_SHA}"
    record PASS "dependencies: reference server ${REFERENCE_SHA}"
}

gateway_cargo() {
    CARGO_TARGET_DIR="${REPO}/target" cargo "$1" --locked --bin "${BIN_NAME}" "${@:2}"
}

build_step() {
    local name="$1" log="$2"
    shift 2
    if (cd "${REPO}" && "$@") > "${log}" 2>&1; then
        record PASS "${name}"
    else
        tail -40 "${log}" >&2
        fail 1 "${name} (log: $(relative "${log}"))"
    fi
}

test_step() {
    local name="$1" log="$2"
    shift 2
    if (cd "${REPO}" && "$@") > "${log}" 2>&1; then
        record PASS "${name}: $(grep -E '^test result: ' "${log}" | tail -1)"
    else
        tail -40 "${log}" >&2
        record FAIL "${name} (log: $(relative "${log}"))"
        FAILED=true
    fi
}

start_gateway() {
    local phase="$1" binary="$2" inbound="$3" outbound="$4"
    local env_dir="${WORK}/env/${phase}"
    node "${HERE}/env.mjs" --dir "${env_dir}" --binary "${binary}" \
        --inbound-port "${inbound}" --outbound-port "${outbound}" \
        --reference-url "http://127.0.0.1:${REFERENCE_PORT}/mcp" \
        --upstream-url "http://127.0.0.1:${SHIM_PORT}/mcp" \
        --fixture-url "http://127.0.0.1:${FIXTURE_PORT}" > "${LOGS}/env-${phase}.log" 2>&1 ||
        fail 1 "${phase}: could not write the env (log: $(relative "${LOGS}/env-${phase}.log"))"
    require_free_ports "${phase}" "${inbound}" "${outbound}"
    (
        cd "${env_dir}/config"
        export "$(cat "${env_dir}/backup-key-var")=$(openssl rand -hex 32)"
        export RUST_LOG="${RUST_LOG:-info}"
        export AG_TEST_MODE=true AG_BDD_EGRESS_ALLOWLIST="http://127.0.0.1:${FIXTURE_PORT}"
        exec "${binary}" --config config.toml
    ) > "${LOGS}/gateway-${phase}.log" 2>&1 &
    GATEWAY_PID=$!
    STARTED_PIDS+=("${GATEWAY_PID}")
    if ! wait_for_ports "${GATEWAY_PID}" "${inbound}" "${outbound}"; then
        tail -40 "${LOGS}/gateway-${phase}.log" >&2
        fail 1 "${phase}: gateway did not start (log: $(relative "${LOGS}/gateway-${phase}.log"))"
    fi
    record PASS "${phase}: gateway started ($(relative "${binary}"))"
    TARGETS_FILE="${env_dir}/targets.json"
}

stop_gateway() {
    stop_pid "${GATEWAY_PID}"
}

suite_detail() {
    local log="$1" ran expected
    ran="$(grep -cE '^=== Running scenario: ' "${log}" || true)"
    expected="$(grep -cE '^  ~ ' "${log}" || true)"
    echo "${ran} scenarios run; ${expected} expected failure(s)"
}

run_suite() {
    local name="$1" url="$2" baseline="$3" log="${LOGS}/suite-${1}.log"
    local out="${RESULTS}/${name}"
    if "${CONFORMANCE}" server --url "${url}" --requirements "${SPEC_VERSION}" \
        --expected-failures "${HERE}/expected-failures/${baseline}.yaml" -o "${out}" > "${log}" 2>&1; then
        record PASS "suite ${name}: $(suite_detail "${log}")"
    else
        tail -40 "${log}"
        record FAIL "suite ${name}: $(suite_detail "${log}") (log: $(relative "${log}"))"
        FAILED=true
    fi
}

run_owned_suite() {
    local name="$1" url="$2" log="${LOGS}/suite-${1}.log" scenario ok=true
    : > "${log}"
    for scenario in "${OWNED_SCENARIOS[@]}"; do
        echo "=== ${scenario} ===" >> "${log}"
        if ! "${CONFORMANCE}" server --url "${url}" --scenario "${scenario}" --spec-version "${SPEC_VERSION}" \
            --expected-failures "${HERE}/expected-failures/owned.yaml" -o "${RESULTS}/${name}" >> "${log}" 2>&1; then
            ok=false
        fi
    done
    if [[ "${ok}" == true ]]; then
        record PASS "suite ${name}: ${OWNED_SCENARIOS[*]}; $(grep -cE '^  ~ ' "${log}" || true) expected failure(s)"
    else
        tail -40 "${log}"
        record FAIL "suite ${name}: ${OWNED_SCENARIOS[*]} (log: $(relative "${log}"))"
        FAILED=true
    fi
}

# The fabric target runs through the g2g BDD runner (fabric.feature): it starts
# two gateways paired over a managed mediator in Docker, and a
# step runs the suite against gateway 1, whose Access Point targets fabric:// to
# gateway 2. Gateway 2 forwards to the reference server through the shim.
run_fabric_suite() {
    local log="${LOGS}/suite-fabric.log" bdd_log="${LOGS}/g2g-fabric.log"
    : > "${log}"
    if (cd "${REPO}" && env \
        G2G_BDD_PARALLELISM=1 FABRIC_BDD_MANAGED_MEDIATOR=1 FABRIC_BDD_DID_METHOD=peer \
        RUST_LOG="${RUST_LOG:-info}" G2G_BDD_GATEWAY_LOG_LEVEL="${G2G_BDD_GATEWAY_LOG_LEVEL:-warn}" \
        BDD_FEATURE_PATH="${HERE}/fabric.feature" \
        MCP_CONFORMANCE_UPSTREAM_URL="http://127.0.0.1:${SHIM_PORT}/mcp" \
        MCP_CONFORMANCE_CLI="${CONFORMANCE}" \
        MCP_CONFORMANCE_REQUIREMENTS="${SPEC_VERSION}" \
        MCP_CONFORMANCE_EXPECTED_FAILURES="${HERE}/expected-failures/fabric.yaml" \
        MCP_CONFORMANCE_OUTPUT="${RESULTS}/fabric" \
        MCP_CONFORMANCE_LOG="${log}" \
        CARGO_TARGET_DIR="${REPO}/target" \
        cargo test --locked --test g2g_bdd) > "${bdd_log}" 2>&1 &&
        grep -qE '^=== Running scenario: ' "${log}"; then
        record PASS "suite fabric: $(suite_detail "${log}")"
    else
        tail -40 "${bdd_log}"
        record FAIL "suite fabric: $(suite_detail "${log}") (logs: $(relative "${bdd_log}"), $(relative "${log}"))"
        FAILED=true
    fi
}

# 1. Preflight. Apart from the lock, nothing under ${WORK} changes until this
# run holds it and every check has passed.
take_lock

# --skip-build uses the binary a build would write, so it is checked below like
# one passed in. While the binary is still unset, the first phase builds it.
if [[ "${SKIP_BUILD}" == true && -z "${BINARY}" ]]; then BINARY="${DEFAULT_BINARY}"; fi
NEED_CARGO=false
if [[ -z "${BINARY}" ]] || [[ "${RUN_MODERN}" == true && "${UNIT_TESTS}" == true ]]; then
    NEED_CARGO=true
fi
if selected fabric; then NEED_CARGO=true; fi
TOOLS=(node npm git openssl)
[[ "${NEED_CARGO}" == true ]] && TOOLS+=(cargo)
selected fabric && TOOLS+=(docker)
for tool in "${TOOLS[@]}"; do
    command -v "${tool}" > /dev/null 2>&1 || fail 2 "preflight: ${tool} is required"
done
if [[ "${NEED_CARGO}" == true && ( -n "${RUSTFLAGS:-}" || -n "${CARGO_ENCODED_RUSTFLAGS:-}" ) ]]; then
    fail 2 "preflight: unset RUSTFLAGS and CARGO_ENCODED_RUSTFLAGS; Cargo would use them instead of the rustflags in .cargo/config.toml"
fi
node -e '
const [a, b, c] = process.versions.node.split(".").map(Number);
const [x, y, z] = process.argv[1].split(".").map(Number);
process.exit(a > x || (a === x && (b > y || (b === y && c >= z))) ? 0 : 1);
' "${NODE_MIN}" || fail 2 "preflight: node >= ${NODE_MIN} is required (found $(node --version))"
require_free_ports preflight "${REFERENCE_PORT}" "${FIXTURE_PORT}" "${SHIM_PORT}" "${MODERN_INBOUND_PORT}" "${MODERN_OUTBOUND_PORT}" \
    "${LEGACY_INBOUND_PORT}" "${LEGACY_OUTBOUND_PORT}"
[[ -z "${BINARY}" || ( -f "${BINARY}" && -x "${BINARY}" ) ]] || fail 2 "preflight: $(relative "${BINARY}") is not an executable file"
if selected fabric && ! docker info > /dev/null 2>&1; then
    fail 2 "preflight: the fabric target needs a running Docker daemon for its mediator"
fi
record PASS "preflight: node $(node --version), ports ${PORT_BASE}+ free"
if [[ "${UNIT_TESTS}" == true && "${RUN_MODERN}" != true ]]; then
    record WARN "unit tests: not run; --unit-tests needs a modern target in --only (${ONLY})"
fi
new_run_folder

# 2. Pinned dependencies
npm_install harness "${HERE}"
CONFORMANCE="${HERE}/node_modules/.bin/conformance"
fetch_reference
npm_install reference-server "${REFERENCE_SERVER_DIR}"

# 3. Fixtures
require_free_ports fixtures "${FIXTURE_PORT}" "${REFERENCE_PORT}" "${SHIM_PORT}"
start_process "${LOGS}/fixture.log" "${HERE}" node fixture.mjs --port "${FIXTURE_PORT}"
FIXTURE_PID="${STARTED_PID}"
start_process "${LOGS}/reference-server.log" "${REFERENCE_SERVER_DIR}" \
    env PORT="${REFERENCE_PORT}" node --import tsx everything-server.ts
REFERENCE_PID="${STARTED_PID}"
wait_for_ports "${FIXTURE_PID}" "${FIXTURE_PORT}" || fail 1 "fixtures: REST fixture did not start"
wait_for_ports "${REFERENCE_PID}" "${REFERENCE_PORT}" || fail 1 "fixtures: reference server did not start"
node --test "${HERE}/shim.test.mjs" > "${LOGS}/shim-test.log" 2>&1 ||
    fail 1 "fixtures: upstream shim tests failed (log: $(relative "${LOGS}/shim-test.log"))"
start_process "${LOGS}/shim.log" "${HERE}" node shim.mjs --port "${SHIM_PORT}" \
    --upstream "http://127.0.0.1:${REFERENCE_PORT}"
SHIM_PID="${STARTED_PID}"
wait_for_ports "${SHIM_PID}" "${SHIM_PORT}" || fail 1 "fixtures: upstream shim did not start"
record PASS "fixtures: reference server :${REFERENCE_PORT}, upstream shim :${SHIM_PORT}, REST fixture :${FIXTURE_PORT}"

# 4. Modern phase
if [[ "${RUN_MODERN}" == true ]]; then
    if [[ -z "${BINARY}" ]]; then
        BINARY="${DEFAULT_BINARY}"
        build_step "modern: build" "${LOGS}/build.log" gateway_cargo build
    fi
    if [[ "${UNIT_TESTS}" == true ]]; then
        test_step "modern: cargo test --bin ${BIN_NAME}" "${LOGS}/unit-tests.log" gateway_cargo test
    fi

    start_gateway modern "${BINARY}" "${MODERN_INBOUND_PORT}" "${MODERN_OUTBOUND_PORT}"
    probe_log="${LOGS}/compat-probe.log"
    set +e
    node "${HERE}/compat.mjs" probe --targets "${TARGETS_FILE}" > "${probe_log}" 2>&1
    probe_status=$?
    set -e
    cat "${probe_log}"
    case "${probe_status}" in
        0) record PASS "modern: probe admits ${SPEC_VERSION}" ;;
        2) fail 2 "modern: the binary does not admit ${SPEC_VERSION} (probe got -32022)" ;;
        *) fail 1 "modern: probe failed (log: $(relative "${probe_log}"))" ;;
    esac

    for name in "${MODERN_TARGETS[@]}"; do
        url="$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"))[process.argv[2]])' "${TARGETS_FILE}" "${name}")"
        case "${name}" in
            direct) run_suite direct "${url}" direct ;;
            access-point|transit) run_suite "${name}" "${url}" forwarding ;;
            owned-proxy|proxy-surface) run_owned_suite "${name}" "${url}" ;;
            fabric) run_fabric_suite ;;
        esac
    done

    targets_csv="$(IFS=,; echo "${MODERN_TARGETS[*]}")"
    owned_csv="$(IFS=,; echo "${OWNED_SCENARIOS[*]}")"
    check "modern: check-results (caching parity, real owned calls, results present)" "${LOGS}/check-results.log" \
        node "${HERE}/check-results.mjs" --results "${RESULTS}" --targets "${targets_csv}" \
        --owned-scenarios "${owned_csv}" --requirements "${HERE}/node_modules/@modelcontextprotocol/conformance/requirements/${SPEC_VERSION}.yaml"
    check "modern: compat admitted (every endpoint admits ${SPEC_VERSION})" "${LOGS}/compat-admitted-modern.log" \
        node "${HERE}/compat.mjs" admitted --targets "${TARGETS_FILE}"
    check "modern: compat legacy session (2024-11-05)" "${LOGS}/compat-legacy-modern.log" \
        node "${HERE}/compat.mjs" legacy --targets "${TARGETS_FILE}"
    stop_gateway
fi

# 5. Legacy phase: the legacy regression checks on their own gateway
if [[ "${RUN_LEGACY}" == true ]]; then
    if [[ -z "${BINARY}" ]]; then
        BINARY="${DEFAULT_BINARY}"
        build_step "legacy: build" "${LOGS}/build.log" gateway_cargo build
    fi
    start_gateway legacy "${BINARY}" "${LEGACY_INBOUND_PORT}" "${LEGACY_OUTBOUND_PORT}"
    check "legacy: compat rejected (every endpoint -32022 for 2099-01-01)" "${LOGS}/compat-rejected-legacy.log" \
        node "${HERE}/compat.mjs" rejected --targets "${TARGETS_FILE}"
    check "legacy: compat legacy session (2024-11-05)" "${LOGS}/compat-legacy-legacy.log" \
        node "${HERE}/compat.mjs" legacy --targets "${TARGETS_FILE}"
    stop_gateway
fi

[[ "${FAILED}" == true ]] && exit 1
exit 0
