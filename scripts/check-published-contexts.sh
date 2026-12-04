#!/usr/bin/env bash
# Published-contexts guard: each JSON-LD context credentials are issued with is
# built into the gateway (src/identity/ssi/contexts) and must be byte-identical
# to the file published at its URL, or a verifier outside the gateway
# canonicalizes different statements than were signed. Identical bytes expand
# identically, so the unit test that checks every issued term against the
# built-in copies covers the published ones too. Pure bash — no Rust build.
set -euo pipefail
cd "$(dirname "$0")/.."

dir=src/identity/ssi/contexts
# The URL and file of each entry of PUBLISHED_CONTEXTS in src/identity/ssi/context.rs, which a unit
# test there checks against this list.
pairs=(
  "https://schema.affinidi.io/TAgentIdentityCredentialV1R1.jsonld agent-identity-v1r1.jsonld"
  "https://schema.affinidi.io/TWorkloadAttestationCredentialV1R0.jsonld workload-attestation-v1r0.jsonld"
  "https://schema.affinidi.io/TAgentDelegationCredentialV1R0.jsonld agent-delegation-v1r0.jsonld"
)

# A published context added without a line above fails here instead of going unchecked.
files=("$dir"/*.jsonld)
if [[ "${#files[@]}" -ne "${#pairs[@]}" ]]; then
  echo "::error::${#files[@]} published contexts in ${dir}, but ${#pairs[@]} are checked; add the new one to $0" >&2
  exit 1
fi

published=$(mktemp)
trap 'rm -f "$published"' EXIT

for pair in "${pairs[@]}"; do
  read -r url file <<<"$pair"
  curl -fsS --max-time 30 --retry 2 "$url" -o "$published"
  if ! cmp "$published" "${dir}/${file}"; then
    echo "::error file=${dir}/${file}::the built-in copy differs from ${url}" >&2
    exit 1
  fi
  echo "${file} matches ${url}"
done
