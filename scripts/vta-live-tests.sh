#!/usr/bin/env bash
# Run the gateway's live trust agent tests against a real VTA built from a
# verifiable-trust-infrastructure checkout.
#
# Builds `vta` from VTA_REPO (default ../verifiable-trust-infrastructure, at
# whatever it has checked out), sets up a throwaway trust agent in a temporary
# directory, grants the live tests' control DID the grant the gateway prints,
# gives the granted context a did:key, starts it on VTA_PORT and runs
# `vta::context_creator::live_tests`. Where the VTA knows `context-did-create`
# it then swaps the grant for the did:webvh one, under which a context cannot
# take a did:key, and runs `vta::context_did::live_tests` for an Ed25519 context
# and, where the VTA has the template for it, an ML-DSA-87 one.
# Everything is removed afterwards.
#
#   VTA_REPO=~/src/verifiable-trust-infrastructure make test-vta-live
#
# The trust agent keeps its master seed in a plaintext file: it is a test
# instance that lives for one run, so the hardened check is waived for it.

set -euo pipefail

gateway_dir=$(cd "$(dirname "$0")/.." && pwd)
vta_repo=${VTA_REPO:-${gateway_dir}/../verifiable-trust-infrastructure}
port=${VTA_PORT:-3300}
context=gateway
capabilities="context-create,key-mint,sign-jws,sign-document"

if [[ ! -d "${vta_repo}/vta-service" ]]; then
  echo "VTA_REPO=${vta_repo} is not a verifiable-trust-infrastructure checkout" >&2
  exit 1
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/vta-live.XXXXXX")
vta_pid=
cleanup() {
  local status=$?
  if [[ ${status} -ne 0 ]]; then
    for log in setup did-key; do
      if [[ -s "${work}/${log}.log" ]]; then
        echo "--- trust agent ${log} log (last 20 lines) ---" >&2
        tail -20 "${work}/${log}.log" >&2
      fi
    done
  fi
  if [[ -n "${vta_pid}" ]]; then
    kill "${vta_pid}" 2>/dev/null || true
    wait "${vta_pid}" 2>/dev/null || true
  fi
  rm -rf "${work}"
}
trap cleanup EXIT

export VTA_HARDENED_ALLOW_INSECURE_SEED_BACKEND=1

echo "Building vta from ${vta_repo} ($(git -C "${vta_repo}" describe --always --dirty 2>/dev/null || echo unknown))"
CARGO_TARGET_DIR="${vta_repo}/target" cargo build --quiet \
  --manifest-path "${vta_repo}/Cargo.toml" -p vta-service --features webvh --bin vta
vta="${vta_repo}/target/debug/vta"
"${vta}" --version

cd "${gateway_dir}"
live_dids=$(cargo test --quiet --bin agent-gateway \
  vta::context_creator::live_tests::print_live_control_dids -- --ignored --nocapture 2>/dev/null)
control_did=$(sed -n 's/^LIVE_CONTROL_DID=//p' <<<"${live_dids}")
operator_did=$(sed -n 's/^LIVE_ADMIN_DID=//p' <<<"${live_dids}")
if [[ -z "${control_did}" || -z "${operator_did}" ]]; then
  echo "could not read the live tests' control DID" >&2
  exit 1
fi

cat >"${work}/setup.toml" <<EOF
config_path      = "${work}/config.toml"
data_dir         = "${work}/data"
public_url       = "http://127.0.0.1:${port}"
data_dir_exists  = "delete"
overwrite_config = true

[server]
host = "127.0.0.1"
port = ${port}

[log]
level  = "info"
format = "text"

[secrets]
backend = "plaintext"

[messaging]
kind = "skip"

[vta_did]
kind = "create_did_key"
EOF

vta_cli() { "${vta}" -c "${work}/config.toml" "$@" >>"${work}/setup.log" 2>&1; }

"${vta}" setup --from "${work}/setup.toml" >"${work}/setup.log" 2>&1
vta_cli contexts create --id "${context}" --name "${context}"
vta_cli acl create --did "${control_did}" --role initiator --contexts "${context}" \
  --capabilities "${capabilities}" --label agent-gateway
vta_cli acl create --did "${operator_did}" --role admin --contexts "${context}" --label live-operator
"${vta}" -c "${work}/config.toml" create-did-key --context "${context}" --label gateway-issuer >"${work}/did-key.log" 2>&1
context_did=$(grep -oE 'did:key:z[1-9A-HJ-NP-Za-km-z]+' "${work}/did-key.log" | head -1)
vta_cli contexts update "${context}" --did "${context_did}"
vta_did=$(sed -nE 's/^[[:space:]]*vta_did[[:space:]]*=[[:space:]]*"(did:[^"]+)".*/\1/p' "${work}/config.toml" | head -1)

start_vta() {
  "${vta}" -c "${work}/config.toml" >>"${work}/server.log" 2>&1 &
  vta_pid=$!
  if ! curl -fsS --retry 30 --retry-connrefused --retry-delay 1 -o /dev/null "http://127.0.0.1:${port}/health"; then
    echo "the trust agent did not start; its log:" >&2
    tail -20 "${work}/server.log" >&2
    exit 1
  fi
}
start_vta

VTA_LIVE_URL="http://127.0.0.1:${port}" \
  VTA_LIVE_DID="${vta_did}" \
  VTA_LIVE_PARENT_CONTEXT="${context}" \
  cargo test --bin agent-gateway vta::context_creator::live_tests -- \
  --ignored --test-threads=1 \
  --skip print_live_control_dids \
  --skip live_the_gateway_may_name_only_a_did_its_context_controls

if grep -qs "ContextDidCreate" "${vta_repo}/vti-common/src/acl/mod.rs"; then
  # The offline CLI needs the store the running server holds.
  kill "${vta_pid}"
  wait "${vta_pid}" || true
  vta_cli acl update "${control_did}" --capabilities "${capabilities},service-owner,context-did-create"
  start_vta
  context_keys=(ed25519)
  if [[ -f "${vta_repo}/vta-sdk/templates/context-signer-ml-dsa-87.json" ]]; then
    context_keys+=(mldsa87)
  else
    echo "Skipping the ML-DSA-87 did:webvh context test: this VTA has no template for it"
  fi
  for context_key in "${context_keys[@]}"; do
    VTA_LIVE_URL="http://127.0.0.1:${port}" \
      VTA_LIVE_DID="${vta_did}" \
      VTA_LIVE_PARENT_CONTEXT="${context}" \
      VTA_LIVE_OPERATOR=1 \
      VTA_LIVE_CONTEXT_KEY="${context_key}" \
      cargo test --bin agent-gateway vta::context_did::live_tests -- \
      --ignored --test-threads=1 --nocapture
  done
else
  echo "Skipping the did:webvh context test: this VTA has no context-did-create"
fi
