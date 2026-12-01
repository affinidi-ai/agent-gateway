#!/bin/bash
#
# Generate a DIDComm mediator stack for the gateway-to-gateway BDD E2E test
# (g2g_bdd). Produces a self-contained mediator under a target
# directory (default: tmp/g2g-mediator/) using bridged docker networking so it
# works on macOS and Linux. Uses `mediator-setup --non-interactive` from the
# mediator image to provision keys into a file-based secrets backend.
#
# Idempotent: if conf/mediator.toml already exists, skips regeneration
# unless --force is passed.
#
# Usage:
#   scripts/g2g-mediator.sh [--target-dir DIR] [--force]
#
# Environment overrides:
#   G2G_MEDIATOR_DIR         Target directory (default: tmp/g2g-mediator)
#   G2G_MEDIATOR_PORT        Host port to publish (default: 7037)
#   G2G_MEDIATOR_NAME        Docker Compose project/container prefix (default: g2g-mediator)
#   G2G_MEDIATOR_EXTRA_PORTS Space-separated list of extra host ports to also
#                            publish on the mediator container. Used when
#                            other containers piggyback on the mediator's
#                            netns via `network_mode: container:<mediator>`
#                            (they can't publish their own ports in that mode).
#   G2G_MEDIATOR_PUBLIC_URL  Public URL the mediator advertises and treats as itself
#                            (default: http://localhost:<port>). A mediator that
#                            must forward to another one needs a public https URL:
#                            its egress policy refuses http and private addresses.
#                            Applied when the config is generated: pass --force
#                            to regenerate an existing target dir after changing it.
#   MEDIATOR_VERSION         Mediator image tag (default: v0.33.2)
#   VALKEY_VERSION           Valkey image tag (default: 8.1.4)

set -euo pipefail

if ! command -v docker >/dev/null 2>&1; then
  echo "docker CLI is required to generate the G2G mediator stack" >&2
  exit 127
fi

MEDIATOR_VERSION="${MEDIATOR_VERSION:-v0.33.2}"
VALKEY_VERSION="${VALKEY_VERSION:-8.1.4}"
MEDIATOR_PORT="${G2G_MEDIATOR_PORT:-7037}"
PUBLIC_URL_OVERRIDE="${G2G_MEDIATOR_PUBLIC_URL:-}"
MEDIATOR_NAME="${G2G_MEDIATOR_NAME:-g2g-mediator}"
TARGET_DIR="${G2G_MEDIATOR_DIR:-tmp/g2g-mediator}"
# Extra ports to publish on the mediator container (for services that share its
# network namespace via network_mode: container:). Space-separated.
EXTRA_PORTS="${G2G_MEDIATOR_EXTRA_PORTS:-}"
FORCE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target-dir)
      TARGET_DIR="$2"; shift 2 ;;
    --force)
      FORCE=1; shift ;;
    -h|--help)
      sed -n '2,22p' "$0"; exit 0 ;;
    *)
      echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ABS_TARGET="${REPO_ROOT}/${TARGET_DIR}"
CONF_DIR="${ABS_TARGET}/conf"

mkdir -p "${CONF_DIR}"

MEDIATOR_IMAGE="public.ecr.aws/affinidi/messaging-mediator:${MEDIATOR_VERSION}"

needs_regen=1
if [[ -f "${CONF_DIR}/mediator.toml" && "${FORCE}" -eq 0 ]]; then
  if grep -q "listen_address" "${CONF_DIR}/mediator.toml" 2>/dev/null; then
    needs_regen=0
  fi
fi

if [[ "${needs_regen}" -eq 1 ]]; then
  echo "🔧 Generating mediator config in ${ABS_TARGET} via mediator-setup"
  pushd "${ABS_TARGET}" >/dev/null

  # Newer wizards refuse an unencrypted file:// secret store for a container
  # deployment unless it is accepted explicitly. This stack is a throwaway test
  # mediator whose keys are generated per scenario and deleted with the temp
  # dir, so the acceptance is made here rather than asked of the caller; a
  # mediator meant to outlive a test is provisioned by
  # scripts/mediator/user-data-v2.sh, which asks. Older wizards reject the flag
  # as unknown, so pass it only when this image advertises it. Read the help into a
  # variable rather than piping it: a probe the daemon refused — which happens
  # under a parallel run — would otherwise be indistinguishable from an image
  # without the flag, and the setup that follows would fail on the refusal.
  setup_help=""
  for _ in 1 2 3; do
    if setup_help="$(docker run --rm --entrypoint mediator-setup "${MEDIATOR_IMAGE}" --help 2>/dev/null)" \
      && [[ -n "${setup_help}" ]]; then
      break
    fi
    sleep 2
  done
  if [[ -z "${setup_help}" ]]; then
    echo "❌ could not read mediator-setup --help from ${MEDIATOR_IMAGE}" >&2
    exit 1
  fi
  SETUP_FLAGS=()
  case "${setup_help}" in
    *--allow-plaintext-file*) SETUP_FLAGS+=(--allow-plaintext-file) ;;
  esac

  # Use the mediator image's own setup wizard to provision keys + config.
  # Do NOT pass --database-url: redis isn't running yet during setup.
  # The database URL is provided via env var at container runtime.
  # Mount the entire target dir as /app so the tool can write mediator.toml,
  # build recipes, and secrets all under its working directory.
  docker run --rm \
    --user "$(id -u):$(id -g)" \
    --entrypoint mediator-setup \
    --volume "$(pwd):/app" \
    --workdir /app \
    "${MEDIATOR_IMAGE}" \
    ${SETUP_FLAGS[@]+"${SETUP_FLAGS[@]}"} \
    --non-interactive \
    --deployment container \
    --protocol didcomm \
    --did-method webvh \
    --public-url "${PUBLIC_URL_OVERRIDE:-http://localhost:${MEDIATOR_PORT}}" \
    --secret-storage file \
    --ssl none \
    --admin generate \
    --listen-address "0.0.0.0:${MEDIATOR_PORT}" \
    2>&1 | tee mediator_config_output.txt

  # A gateway deletes a fabric message only after processing it, so concurrent
  # requests to one peer stay queued and a burst exceeds the mediator's default
  # per-peer cap of 50. Raise it, staying below the default receive limit (200).
  # Rewrite the file in place: replacing it (sed -i) leaves Docker Desktop bind
  # mounts briefly serving the old, deleted file.
  PATCHED_TOML="$(sed 's/^queued_send_messages_per_peer = .*/queued_send_messages_per_peer = "150"/' "${CONF_DIR}/mediator.toml")"
  printf '%s\n' "${PATCHED_TOML}" > "${CONF_DIR}/mediator.toml"
  if ! grep -q '^queued_send_messages_per_peer = "150"$' "${CONF_DIR}/mediator.toml"; then
    echo "❌ ${CONF_DIR}/mediator.toml has no queued_send_messages_per_peer to raise" >&2
    exit 1
  fi

  # Ensure config files are accessible by the mediator container's non-root user.
  # In CI (running as root), mediator-setup writes root-owned files that the
  # mediator image's runtime user cannot access without this.
  # secrets.json needs write access (the secrets backend probes by writing/locking).
  chmod -R a+rwX "${CONF_DIR}"

  # Extract the mediator DID from the generated config (macOS-compatible)
  SETUP_DID=$(sed -n 's/^mediator_did *= *"did:\/\/\(did:[^"]*\)"/\1/p' "${CONF_DIR}/mediator.toml" | head -1)
  if [[ -z "${SETUP_DID}" ]]; then
    SETUP_DID=$(sed -n 's/^mediator_did *= *"\(did:[^"]*\)"/\1/p' "${CONF_DIR}/mediator.toml" | head -1)
  fi
  if [[ -z "${SETUP_DID}" ]]; then
    SETUP_DID=$(sed -n 's/.*Mediator DID: *//p' mediator_config_output.txt | head -1)
  fi
  if [[ -n "${SETUP_DID}" ]]; then
    echo "  Mediator DID from setup: ${SETUP_DID}"
  fi

  # The conf dir is mounted at both paths: the entrypoint reads
  # conf/mediator.toml relative to /app, while a config a newer wizard wrote
  # for a container deployment points its secret store and DID log at
  # /etc/mediator/conf.
  cat > docker-compose.yml <<EOF
name: ${MEDIATOR_NAME}
networks:
  mediatornet:
    driver: bridge
services:
  redis:
    image: valkey/valkey:${VALKEY_VERSION}
    container_name: ${MEDIATOR_NAME}-redis
    networks: [mediatornet]
    environment:
      ALLOW_EMPTY_PASSWORD: "yes"
  mediator:
    image: ${MEDIATOR_IMAGE}
    container_name: ${MEDIATOR_NAME}
    networks: [mediatornet]
    depends_on: [redis]
    ports:
      - "${MEDIATOR_PORT}:${MEDIATOR_PORT}"
$(for p in ${EXTRA_PORTS}; do echo "      - \"${p}:${p}\""; done)
    volumes:
      - ./conf:/app/conf
      - ./conf:/etc/mediator/conf
    working_dir: /app
    environment:
      RUST_LOG: info
      DATABASE_URL: redis://redis:6379/
      LISTEN_ADDRESS: 0.0.0.0:${MEDIATOR_PORT}
      MEDIATOR_ACL_MODE: explicit_deny
      GLOBAL_DEFAULT_ACL: "ALLOW_ALL"
EOF

  popd >/dev/null
  echo "✅ Mediator config generated"
else
  echo "✅ Mediator config already present at ${ABS_TARGET} (use --force to regenerate)"
fi

# A gateway whose peer is on another mediator sends a routing/2.0/forward to its
# own mediator, so the mediator must recognise its public URL (the --public-url
# host) as itself.
# Reconcile on every run so cached configs are repaired too.
CONFIG_PORT="$(sed -n 's/^listen_address *= *"[^"]*:\([0-9]*\)"/\1/p' "${CONF_DIR}/mediator.toml" | head -1)"
"${REPO_ROOT}/scripts/mediator/reconcile-mediator-config.sh" \
  "${CONF_DIR}/mediator.toml" \
  "${PUBLIC_URL_OVERRIDE:-http://localhost:${CONFIG_PORT:-${MEDIATOR_PORT}}}"

echo "TARGET_DIR=${ABS_TARGET}"
