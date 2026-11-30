#!/bin/bash
#
# Run a command with public https tunnels for the g2g_bdd mediators.
#
# A mediator forwards only to https URLs that resolve to public addresses, so the
# mediator-to-mediator relay scenarios (tagged @public-mediators) need each
# mediator reachable at one. This script creates two short-lived
# affinidi-simple-proxy tunnels with an access token (PAT), enrolls a client for
# each, runs the command with G2G_BDD_MEDIATOR_TUNNELS set, and deletes the
# tunnels when the command ends, whatever its result.
#
# Usage:
#   scripts/g2g-tunnels.sh run -- <command...>
#   scripts/g2g-tunnels.sh cleanup-run     # CI: delete this workflow run's tunnels
#
# Without a token the command still runs, minus the @public-mediators scenarios,
# and a warning says so, also when the tunnels cannot be set up. With
# G2G_REQUIRE_PUBLIC_MEDIATORS=1 (set in CI) a missing token or a tunnel that cannot
# be created fails instead.
#
# Environment:
#   ASP_PAT                    Access token with tunnels.manage and tunnels.read.
#                              Read from the environment or from ASP_PAT= in the
#                              repo's .env (gitignored). Never printed.
#   G2G_REQUIRE_PUBLIC_MEDIATORS  1 = fail instead of skipping (default: skip)
#   G2G_TUNNEL_DOMAIN          Proxy base domain (default: proxy.octo.affinidi.io);
#                              the dashboard is dashboard.<domain>, tunnels are
#                              <label>.<domain>
#   G2G_TUNNEL_PORTS           Host ports the tunnels forward to, one per mediator
#                              (default: "17037 17038")
#   G2G_TUNNEL_STALE_HOURS     Delete leftover tunnels older than this before creating
#                              new ones (default: 3). A CI run (GITHUB_RUN_ID set)
#                              removes only CI-created ones, a local run only local ones.
#
# Tunnel names: g2g-bdd-<GITHUB_RUN_ID or "local">-<GITHUB_RUN_ATTEMPT or 0>-<6 hex>-<n>.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DOMAIN="${G2G_TUNNEL_DOMAIN:-proxy.octo.affinidi.io}"
DASH="https://dashboard.${DOMAIN}"
SERVER="wss://${DOMAIN}"
read -r -a PORTS <<<"${G2G_TUNNEL_PORTS:-17037 17038}"
STALE_HOURS="${G2G_TUNNEL_STALE_HOURS:-3}"
REQUIRED=0
case "${G2G_REQUIRE_PUBLIC_MEDIATORS:-}" in 1|true|TRUE|yes|YES) REQUIRED=1 ;; esac

SUBCOMMAND="${1:-}"
case "${SUBCOMMAND}" in
  run|cleanup-run) ;;
  *) sed -n '2,36p' "$0"; exit 2 ;;
esac
shift
[[ "${1:-}" == "--" ]] && shift

# Delete this workflow run's tunnels (and any client containers). A CI step with
# `if: always()` calls this, so a cancelled or failed run frees its tunnels at
# once instead of waiting for the next run's stale sweep. Never fails the job.
if [[ "${SUBCOMMAND}" == "cleanup-run" ]]; then
  if [[ -z "${GITHUB_RUN_ID:-}" ]]; then
    echo "g2g-tunnels: cleanup-run is for GitHub Actions (GITHUB_RUN_ID is not set)" >&2
    exit 0
  fi
  if [[ -z "${ASP_PAT:-}" ]]; then
    echo "g2g-tunnels: no ASP_PAT, nothing to clean up" >&2
    exit 0
  fi
  prefix="g2g-bdd-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT:-0}-"
  # grep finds nothing when teardown already removed the clients, which is not an error.
  { docker ps -a --format '{{.Names}}' 2>/dev/null | grep "^g2g-tunnel-${prefix}" || true; } | while read -r container; do
    docker rm -f "${container}" >/dev/null 2>&1 || true
  done
  auth="$(mktemp)"
  chmod 600 "${auth}"
  printf 'header = "Authorization: Bearer %s"\n' "${ASP_PAT}" >"${auth}"
  curl -sS --max-time 30 -f -K "${auth}" "${DASH}/api/tunnels" 2>/dev/null \
    | python3 -I -c '
import json, sys
prefix = sys.argv[1]
try:
    tunnels = json.load(sys.stdin)
except Exception:
    sys.exit(0)
for t in tunnels:
    if t.get("name", "").startswith(prefix):
        print(t["id"])
' "${prefix}" | while read -r id; do
    if curl -sS --max-time 30 -f -X DELETE -o /dev/null -K "${auth}" "${DASH}/api/tunnels/${id}" 2>/dev/null; then
      echo "g2g-tunnels: deleted tunnel ${id}" >&2
    else
      echo "WARNING: g2g-tunnels: could not delete tunnel ${id}; delete it in the dashboard" >&2
    fi
  done || true
  rm -f "${auth}"
  exit 0
fi
[[ $# -gt 0 ]] || { echo "g2g-tunnels: no command given" >&2; exit 2; }
COMMAND=("$@")

# Without a usable setup: fail when the relay scenarios are required, otherwise
# warn loudly and run the command without them.
without_tunnels() {
  local reason="$1"
  shift
  if [[ "${REQUIRED}" -eq 1 ]]; then
    echo "::error::g2g-tunnels: ${reason}; the @public-mediators scenarios are required" >&2
    echo "g2g-tunnels: ${reason}; the @public-mediators scenarios are required" >&2
    exit 1
  fi
  echo "WARNING: g2g-tunnels: ${reason}." >&2
  echo "WARNING: the @public-mediators relay scenarios will be skipped. Set ASP_PAT (in .env or the environment) to run them." >&2
  unset ASP_PAT G2G_BDD_MEDIATOR_TUNNELS
  exec "$@"
}

if [[ -z "${ASP_PAT:-}" && -f "${REPO_ROOT}/.env" ]]; then
  # Accepts `ASP_PAT=...` and `export ASP_PAT=...`, with leading blanks.
  ASP_PAT="$(grep -E '^[[:space:]]*(export[[:space:]]+)?ASP_PAT=' "${REPO_ROOT}/.env" | tail -1 | cut -d= -f2- | sed 's/[[:space:]]#.*$//' | tr -d "\"' \r" || true)"
fi
if [[ -z "${ASP_PAT:-}" ]]; then
  without_tunnels "ASP_PAT is not set" "$@"
fi
for tool in curl docker python3; do
  command -v "${tool}" >/dev/null 2>&1 || without_tunnels "${tool} is required to create tunnels" "$@"
done

# Check the token before creating anything, so an expired one is reported as such.
preflight="$(curl -sS --max-time 30 -o /dev/null -w '%{http_code}' \
  -K <(printf 'header = "Authorization: Bearer %s"\n' "${ASP_PAT}") "${DASH}/api/tunnels" 2>/dev/null || true)"
case "${preflight}" in
  200) ;;
  401|403) without_tunnels "the proxy rejected ASP_PAT (expired or revoked, or missing the tunnels.read scope)" "$@" ;;
  *) without_tunnels "could not reach ${DASH} (HTTP ${preflight:-none})" "$@" ;;
esac

STATE_DIR="$(mktemp -d "${REPO_ROOT}/tmp/g2g-tunnels.XXXXXX" 2>/dev/null || { mkdir -p "${REPO_ROOT}/tmp" && mktemp -d "${REPO_ROOT}/tmp/g2g-tunnels.XXXXXX"; })"
chmod 700 "${STATE_DIR}"
# The token goes to curl through a private config file, never the command line.
printf 'header = "Authorization: Bearer %s"\n' "${ASP_PAT}" >"${STATE_DIR}/auth.curl"
chmod 600 "${STATE_DIR}/auth.curl"

api() { curl -sS --max-time 30 -K "${STATE_DIR}/auth.curl" "$@"; }

TUNNEL_IDS=()
CONTAINERS=()

# Remove everything this run created. Kept apart from the exit trap so a failed
# setup can clean up and still run the command without tunnels.
cleanup() {
  local container id
  for container in ${CONTAINERS[@]+"${CONTAINERS[@]}"}; do
    docker rm -f "${container}" >/dev/null 2>&1 || true
  done
  for id in ${TUNNEL_IDS[@]+"${TUNNEL_IDS[@]}"}; do
    if ! api -X DELETE -o /dev/null -f "${DASH}/api/tunnels/${id}" 2>/dev/null; then
      echo "WARNING: g2g-tunnels: could not delete tunnel ${id}; delete it in the dashboard" >&2
    fi
  done
  rm -rf "${STATE_DIR}"
}

teardown() {
  local rc=$?
  trap - EXIT INT TERM HUP
  cleanup
  exit "${rc}"
}
trap teardown EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

# A setup failure fails the run when the relay scenarios are required (CI).
# Otherwise it must not cost a developer the whole suite: warn, clean up, and run
# the command without the tunnels, so the relay scenarios are skipped.
fail() {
  echo "g2g-tunnels: $1" >&2
  if [[ "${REQUIRED}" -eq 1 ]]; then
    echo "::error::g2g-tunnels: $1" >&2
    exit 1
  fi
  echo "WARNING: the @public-mediators relay scenarios will be skipped." >&2
  trap - EXIT INT TERM HUP
  cleanup
  unset ASP_PAT G2G_BDD_MEDIATOR_TUNNELS
  exec "${COMMAND[@]}"
}

json() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

# CI sweeps only tunnels CI created, a local run only local ones, so neither
# deletes the other's live tunnels.
if [[ -n "${GITHUB_RUN_ID:-}" ]]; then SWEEP_PATTERN='^g2g-bdd-[0-9]+-'; else SWEEP_PATTERN='^g2g-bdd-local-'; fi

# A cancelled or crashed run leaves its tunnels behind, and a developer may hold
# only a few, so remove old ones this script made before creating more.
api -f "${DASH}/api/tunnels" 2>/dev/null | python3 -I -c '
import json, re, sys, datetime
hours = float(sys.argv[1])
pattern = sys.argv[2]
now = datetime.datetime.now(datetime.timezone.utc)
try:
    tunnels = json.load(sys.stdin)
except Exception:
    sys.exit(0)
for t in tunnels:
    name = t.get("name", "")
    if not re.match(pattern, name):
        continue
    created = t.get("created_at") or t.get("meta", {}).get("created_at")
    try:
        # Python before 3.11 accepts only 3 or 6 fractional digits, so drop them.
        stamp = re.sub(r"\.\d+", "", created).replace("Z", "+00:00")
        age = now - datetime.datetime.fromisoformat(stamp)
    except Exception:
        print("WARNING: g2g-tunnels: cannot read the age of tunnel " + name + "; not sweeping it", file=sys.stderr)
        continue
    if age > datetime.timedelta(hours=hours):
        print(t["id"])
' "${STALE_HOURS}" "${SWEEP_PATTERN}" | while read -r stale; do
  api -X DELETE -o /dev/null "${DASH}/api/tunnels/${stale}" 2>/dev/null || true
done || true

# The proxy serves the client; fetch it with the same token and check it.
case "$(uname -m)" in
  aarch64|arm64) PLATFORM_ARGS=() ;;
  *) PLATFORM_ARGS=(--platform linux/arm64) ;; # the proxy serves an arm64 client only; needs qemu binfmt
esac
CLIENT="${STATE_DIR}/proxy-client"
api -f -o "${CLIENT}" "${DASH}/download/proxy-client-headless-linux-arm64" || fail "could not download the proxy client from ${DASH}"
api -f -o "${CLIENT}.sha256" "${DASH}/download/proxy-client-headless-linux-arm64.sha256" || fail "could not download the proxy client checksum"
expected="$(cut -d' ' -f1 "${CLIENT}.sha256")"
if command -v sha256sum >/dev/null 2>&1; then actual="$(sha256sum "${CLIENT}" | cut -d' ' -f1)"; else actual="$(shasum -a 256 "${CLIENT}" | cut -d' ' -f1)"; fi
[[ -n "${expected}" && "${expected}" == "${actual}" ]] || fail "the proxy client checksum does not match"
chmod 755 "${CLIENT}"

# The client is a glibc binary and needs CA certificates to reach the proxy.
if ! docker image inspect g2g-tunnel-client:local >/dev/null 2>&1; then
  printf 'FROM debian:stable-slim\nRUN apt-get update -qq && apt-get install -y -qq ca-certificates >/dev/null && rm -rf /var/lib/apt/lists/*\n' \
    | docker build -q ${PLATFORM_ARGS[@]+"${PLATFORM_ARGS[@]}"} -t g2g-tunnel-client:local - >/dev/null \
    || fail "could not build the tunnel client image"
fi

RUN_ID="${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-0}-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
URLS=()
index=0
for port in "${PORTS[@]}"; do
  index=$((index + 1))
  label="g2g-bdd-${RUN_ID}-${index}"
  response="${STATE_DIR}/create-${index}.json"
  # A developer may hold only a few tunnels and concurrent runs share the token,
  # so wait for a place to free up before giving up on a refusal.
  # CI waits longer: a run that must have its tunnels (REQUIRED) can outlast several
  # runs that hold them for the couple of minutes the relay pass takes.
  max_attempts=8
  [[ "${REQUIRED}" -eq 1 ]] && max_attempts=20
  for attempt in $(seq 1 "${max_attempts}"); do
    status="$(api -o "${response}" -w '%{http_code}' -H 'Content-Type: application/json' \
      -d "{\"name\":\"${label}\",\"custom_subdomain\":\"${label}\",\"description\":\"g2g_bdd mediator relay test\"}" \
      "${DASH}/api/tunnels")" || fail "could not reach ${DASH}"
    [[ "${status}" == "403" && "${attempt}" -lt "${max_attempts}" ]] || break
    echo "g2g-tunnels: tunnel creation refused (quota or scope), retrying in 15s (${attempt}/${max_attempts})" >&2
    sleep 15
  done
  case "${status}" in
    201) ;;
    401) fail "the proxy rejected ASP_PAT (expired or revoked?)" ;;
    403) fail "creating a tunnel was refused (ASP_PAT needs the tunnels.manage scope, and a developer may hold only a few tunnels): $(head -c 300 "${response}")" ;;
    *) fail "creating tunnel ${label} failed with HTTP ${status}" ;;
  esac
  id="$(json "d['id']" <"${response}")" || fail "tunnel ${label} was created but the response has no id; delete it in the dashboard"
  TUNNEL_IDS+=("${id}")
  # One directory per client: the enrollment token in, the identity key out.
  mkdir "${STATE_DIR}/client-${index}" && chmod 777 "${STATE_DIR}/client-${index}"
  json "d['token']" <"${response}" >"${STATE_DIR}/client-${index}/enroll.token" || fail "the response for tunnel ${label} has no enrollment token"
  chmod 644 "${STATE_DIR}/client-${index}/enroll.token"
  rm -f "${response}"

  api -f -X POST -o /dev/null "${DASH}/api/tunnels/${id}/resume" || fail "could not resume tunnel ${label}"

  container="g2g-tunnel-${label}"
  CONTAINERS+=("${container}")
  docker run -d --name "${container}" ${PLATFORM_ARGS[@]+"${PLATFORM_ARGS[@]}"} \
    --add-host host.docker.internal:host-gateway \
    -v "${CLIENT}:/usr/local/bin/proxy-client:ro" \
    -v "${STATE_DIR}/client-${index}:/work" \
    g2g-tunnel-client:local \
    /usr/local/bin/proxy-client --server "${SERVER}" --tunnel-id "${id}" \
    --local-host host.docker.internal --local-port "${port}" \
    --token-file /work/enroll.token --key-file /work/identity.key --name "g2g-${port}" >/dev/null \
    || fail "could not start the client for tunnel ${label}"
  URLS+=("https://${label}.${DOMAIN}=${port}")
done

# Wait until every client is connected to the proxy.
for id in "${TUNNEL_IDS[@]}"; do
  connected=0
  for _ in $(seq 1 60); do
    # Capture the answer instead of piping into `grep -q`, which can end the
    # pipeline early and make `pipefail` report a connected tunnel as failed.
    state="$(api -f "${DASH}/api/tunnels/${id}" 2>/dev/null | json "d.get('connected')" 2>/dev/null || true)"
    if [[ "${state}" == "True" ]]; then
      connected=1
      break
    fi
    sleep 1
  done
  [[ "${connected}" -eq 1 ]] || fail "the client for tunnel ${id} did not connect within 60s"
done

G2G_BDD_MEDIATOR_TUNNELS="$(IFS=,; echo "${URLS[*]}")"
export G2G_BDD_MEDIATOR_TUNNELS
echo "g2g-tunnels: ${#TUNNEL_IDS[@]} tunnels up (${G2G_BDD_MEDIATOR_TUNNELS})" >&2

# The command has no use for the token, and its logs and environment dumps must
# not carry it; teardown reads it from the private curl config instead.
unset ASP_PAT
set +e
"$@"
exit $?
