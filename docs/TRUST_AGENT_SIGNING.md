# Trust agent signing

The gateway signs tokens, credentials and presentations either with its own keys (local
signing) or through a Verifiable Trust Agent (VTA) that holds the keys and signs on request,
within the grant its operator gave the gateway. This document describes both, how a trust agent
is connected and chosen, and the limits. The terms are defined in
[`CONTEXT.md`](../CONTEXT.md#trust-agent); the control key is explained in plain words in
[how the control key rotates](vta-auth-key-rotation/how-it-works.md).

Signing through a trust agent is a key-management improvement: many keys on the gateway's disk
become one authority that its operator can withdraw. It is not, by itself, a custody claim: the
gateway still holds the control key it authenticates with and can ask the trust agent to sign
anything within its grant until that grant is revoked.

## Local signing

With no trust agent chosen, the gateway signs with its own keys: the same keys, the same DIDs,
the same JWKS and the same `kid`s as always. Every Ed25519 signature is made by the VTA signing
library, `vta-signing`, running inside the gateway process, so local and remote signing share one
code path; ML-DSA-87 signatures (below) are made in the gateway process too.

- The key files stay the source of truth (`issuer_config.json`, agent identity records,
  `did:webvh` key pairs). Nothing new is persisted: the gateway holds each private key in
  memory only while it signs. There is no key store, database or working directory, and no
  setting for one.
- The gateway links the library alone, not the VTA service, so none of the VTA's storage, access
  control or audit code runs in the gateway process.
- Tokens are signed over the exact payload bytes the gateway builds, so claims are not
  reserialised. The only difference a verifier can see is the order of the header members,
  which the library sorts.
- With the Ed25519 key, credential and presentation proofs are `eddsa-rdfc-2022`: the gateway
  builds the canonical hash data and the library signs those bytes, so gateways that predate
  `eddsa-jcs-2022` verification still accept them. `did:webvh` log entries are signed with
  `eddsa-jcs-2022`: an agent's by the agent's Ed25519 key, the gateway's own by pre-rotated update
  keys, never its signing key (see [Update keys and pre-rotation](#update-keys-and-pre-rotation)).
- **ML-DSA-87.** `did.signing_key_algorithm` in `gateway.json` (`ed25519` or `mldsa87`) chooses
  the key the gateway signs with, and is fixed when the gateway creates its identity. Only
  `mldsa87` opts in to ML-DSA-87: a gateway creating its identity with it mints an ML-DSA-87 key
  beside its Ed25519 one. Absent or `ed25519`, a new gateway mints none. Either way its DID
  document lists only the key that signs its credentials under `assertionMethod`, so a verifier
  that requires a proof per algorithm published there accepts their single proof. An existing
  gateway signs with the algorithm its identity was created with when the setting is absent;
  set to the other one, it refuses to start: switching algorithm takes a new gateway identity.
  The ML-DSA-87 seed is stored in `issuer_config.json`, encrypted at rest like the other keys,
  and the gateway's `did:webvh` publishes the key as the Multikey `{did}#key-3`, the only key
  under `assertionMethod`; the Ed25519 keys stay under `authentication` beside it, and the
  startup repair never lists `#key-2` under its `assertionMethod`. Credentials then carry an
  `mldsa87-jcs-2024` proof (SHA-512 over the JCS proof configuration, which carries the
  credential's `@context`, and the JCS credential; `proofValue` base58btc), and tokens
  (agent identity credentials, STS access tokens, ID-JAGs, the Fabric issuer attestation) name
  `alg: ML-DSA-87` with `kid` `{did}#key-3`, the same values a trust agent's ML-DSA-87 key gives.
  The JWKS publishes only that key, as an `AKP` JWK: the Ed25519 `key-1` signs no token on such
  a gateway, so an EdDSA token under it is not taken as the gateway's. Signing is done in the
  gateway with `affinidi-data-integrity` (`mldsa87-jcs-2024` named explicitly) and
  `affinidi-crypto`, since the released `vta-signing` has no ML-DSA. A peer gateway verifies
  them only from the release that verifies `mldsa87-jcs-2024` and ML-DSA-87 tokens; to serve an
  older one, create a new gateway identity without `mldsa87`.
- **DIDComm.** Only an ML-DSA-87 identity signs DIDComm; Ed25519 identities send and log in
  unsigned, as before. On a gateway whose identity signs with ML-DSA-87, each new `did:web` or
  `did:webvh` connection point publishes an ML-DSA-87 Multikey `{did}#key-ml-dsa-87` after its
  Ed25519 `#key-1` under `authentication` and `assertionMethod`. The messages sent from such a
  connection point, Fabric stream frames included, are signed with it (JWS `alg: ML-DSA-87`)
  before they are encrypted, and its mediator login is signed with it too. `did:peer` connection
  points, connection points created earlier, trust registry identities (minted without an
  ML-DSA-87 key) and Ed25519 gateways send and log in unsigned. Key agreement is set separately
  by `did.key_agreement_algorithm`. A peer gateway before this release cannot verify these
  messages, and the mediator must be 0.62.0 or later to admit an ML-DSA-87 connection point;
  messages from peers that do not sign are still accepted.
  Signing grows an envelope: the signed message is base64url-encoded inside the encrypted one, so
  a 48 KiB Fabric stream frame goes from 66,823 to 97,522 (99,726 with the hybrid ML-KEM envelope) bytes
  (see [`MCP_METADATA.md`](MCP_METADATA.md#framed-fabric-limits)).
  Accepted risk: receivers do not require or use the inner signature, since authcrypt already
  authenticates the sender, so ML-DSA-87 adds non-repudiation only and sender authentication
  stays the key agreement. Any future use of the signers a receiver reads must check that the
  signer is the message's `from`.
- Not covered: DIDComm, signing and key agreement alike (the messaging library signs with the
  connection point's own keys, which the gateway holds even when Gateway signing is a trust
  agent), the HMAC transit token, third-party client assertion keys, x402 chain keys, and the
  control key the gateway authenticates to a trust agent with.

## Which signer is used

A signing key resolves in this order, first match wins:

1. the surface's `signing` block;
2. the owning issuer's `signing` block (`PUT /v1/issuers/{id}`, `signing`; an empty block clears
   it);
3. the gateway-wide default, **Gateway signing** (`default_signing` in the settings, Settings →
   Security → Gateway signing);
4. the `[vta]` block, when it is enabled;
5. the gateway's own key.

A surface variant cannot set `signing` (a save that does is refused with `400`, and a block written
to storage directly is ignored); it signs with its surface's choice. Signing follows the stored
surface: a choice saved or cleared takes effect on the next signature, with no restart.

A `signing` block names `backend` (`local` or `vta`) and, for a trust agent, `connection_id`,
`context_id` and `key_id`. Surface, issuer and Gateway signing saves run one check: a trust agent
choice must name `key_id`, and `context_id` unless it goes through an enabled `[vta]` block with
`auto_provision_contexts` (contexts are created only through that connection); a choice that names
no connection, `default` or `vta-bootstrap` signs tokens and issues credentials through the `[vta]`
block and is refused while the
block is off; a surface or issuer may sign only through its own tenant's connection or an
appliance-wide one; Gateway signing must name an existing appliance-wide connection. Changing a surface's, an issuer's or the gateway-wide
signing choice needs `key_management.edit` on top of the route's own permission; a save that sends
the stored choice back unchanged does not. For a surface the choice compared is the one it signs
with: its own block, or else its issuer's, so moving a surface that sets none onto an issuer with
another signer needs it too, and moving it between issuers that sign alike does not. In the
dashboard this is the **Signing key source** field: **Gateway secret** or **Verifiable Trust
Agent**, which picks one of the connected agents.

The gateway-wide signer (`ApplianceAuthority`) is resolved on every call, so changing Gateway
signing moves STS access tokens, ID-JAGs, MCP access tokens, payment receipts, the agent identity
credential and the Fabric issuer attestation to the new signer with no restart. Changing it needs
both `settings.edit` and `key_management.edit` (see [`RBAC.md`](RBAC.md#trust-agents-and-key-management)),
and the dashboard asks for confirmation first, because it changes the issuer of everything issued
from then on.

A Gateway signing default of **Gateway secret** signs credentials and the Fabric issuer
attestation with the gateway's key too, even while `[vta]` is enabled. A default that cannot sign
tokens refuses every signing purpose rather than falling back; Data Integrity proofs, which a
trust agent's token key does not make, still follow `[vta]`. The key inventory's `tier`,
`custody_claim` and key surfaces, and `GET /v1/vta/status`, follow the same effective default.
`custody_claim` is `true` only while the gateway signs through a trust agent, no surface chooses
**Gateway secret** (itself or through its issuer), and no token the gateway's own key signed may
still be outstanding; the Key Management tab words its custody line from it.

The identity credential the gateway injects into a request, response, stream, Transit Point call,
Fabric message, MCP exchange or served agent card is issued under the signing of the surface
serving it. When that surface's trust agent cannot be used, no credential is injected; one from
the gateway's key is never substituted. A caller whose identity needs that credential is answered
`503` (`identity_did_failed`), which is worth retrying; a payload the identity schema refuses is
still `422`.

On an Access Point and on Fabric send, a request is never sent without the presentation its
surface puts in it. A Transit Point's own caller identity follows
[Transit Point identity from its caller](SOURCE_AUTH.md#transit-point-identity-from-its-caller). When
the trust agent cannot be used (unreachable, a grant without `sign-jws` and `sign-document`, a
context with no DID, a connection that is revoked, disabled or gone, or a used-up signing quota):

- a caller whose DID the gateway derives (from its API key, client certificate or a JWT claim)
  and cannot issue is refused before policy with `503` and the body
  `Caller identity could not be resolved`, recorded as `request_rejected` with reason
  `caller_identity_unresolved`;
- a request whose presentation for the Target, or for the peer gateway of a `fabric://` Target,
  cannot be signed is refused with `503` (`identity_did_failed`) and not sent, before any payment
  is taken, recorded as `request_rejected` at the `forward` stage with reason
  `identity_presentation_unavailable`. A presentation that cannot be signed for another reason, or
  cannot be put in the request body (a body that is not JSON, or an A2A message whose `metadata`
  or `extensions` has the wrong type), is refused the same way with `500`, on every protocol.

No `vp_injected` record is written for a request that was not sent. A presentation the gateway
signs only for the audit trail (`inject_vp` off and no Workload Binding) refuses nothing: the
request is sent and its delegation records go out without a presentation. Neither does a caller
DID the gateway holds no key for and no trust agent signs for, such as a `static` one: no
presentation can be made for it, so the request is sent without one. A request with
no place for a presentation, such as an A2A `tasks/get` with no message, is sent as it is, and no
`vp_injected` record says a presentation went with it. The identity credential
the gateway puts in an A2A response or stream is left out when it cannot be signed and the response
is still answered; an MCP response whose presentation cannot be signed is answered `502`, and a
served agent card `502`.

When Gateway signing names a trust agent that cannot be used (no connection or context, or a
connection that is disabled, unpaired, revoked or unreachable), the agent identity credential is
not issued; the gateway's own key never stands in for it.

A context `did:webvh` is verified the same way on both sides: the gateway checks a log it
publishes with the `didwebvh-rs` library, and a verifier inside the gateway resolves a
`did:webvh` through the DID resolver, whose `did:webvh` method resolves with the same library's
`resolve`, which validates every log entry's proof and hash chain before returning a document.

Signing fails closed. A choice that cannot be resolved refuses to sign rather than signing
locally; a surface whose mapping cannot be read (a surface or issuer store error) or names a block
that cannot sign refuses the request; an unreachable trust agent yields an error, never a
fabricated token. Inputs are verified before any signing call, so the gateway is never a signing
oracle. A scope nobody chose a trust agent for issues under the gateway-wide signer.

### What moves to a trust agent, and what stays

| | Effect of choosing a trust agent |
| --- | --- |
| Tokens and credentials the gateway signs | Signed by the trust agent |
| The Fabric issuer attestation | Signs as, and claims, the trust agent context |
| Agents onboarded from then on | Their key is created inside the trust agent that signs for the gateway at that moment (the one Gateway signing names, else the `[vta]` block's, whether or not it auto-provisions contexts); the gateway never holds the private half. When that agent cannot create it (a refusal such as a grant without `context-create`, an unreachable agent, or a Gateway signing choice that names no context) onboarding fails with the reason; the gateway never mints the key itself instead. A gateway signing with its own key mints agents' keys as before |
| Agents that already exist | Unchanged: they keep their gateway-held keys, since moving them would change their DIDs |
| TLS, SAML, x402 and DIDComm keys | Unchanged; `vta::key_surfaces` computes which keys stay local and why |

`GET /v1/key-management/inventory` lists, per kind of key, which stay on the gateway's disk and why
(`key_surfaces`), with `migrated` set when one answer holds for the whole deployment. For agent
holder keys it is `null`: the answer differs per agent and the inventory does not list agents, so
it does not say which existing agents still keep their key on this disk. The dashboard shows it on
Secrets → Key Management.

## Issuer DIDs

What a trust agent signs is attributed to the trust agent's key or context, never to the gateway
DID.

| Artifact | Issuer when a trust agent signs |
| --- | --- |
| STS access token, ID-JAG, MCP access token, payment receipt (`keys/sign-jws/0.1`, `0.3` for an ML-DSA-87 key) | `iss` is the `did:key` of the trust agent key that signed, or for an ML-DSA-87 key the `did:webvh` the key is a verification method of (see [ML-DSA-87 token keys](#ml-dsa-87-token-keys)); `kid` is that key's record id, or for an ML-DSA-87 key the `did:webvh` method that publishes it; `alg` is set by the trust agent from the key record |
| Agent identity credential, presentation, issuer attestation (`keys/sign-document/0.1`, `0.3` for an ML-DSA-87 key) | The DID of the context it was signed in: a `did:key` or a `did:webvh` (see [Context DIDs](#context-dids)) |

A `did:key` is the public key written as a DID: it resolves with no hosting, nobody can repoint
it, and two gateways sharing one trust agent never claim the same issuer. The gateway DID's
document and the JWKS are served by the gateway, so anything anchored there can be rewritten by
whoever controls the host; the trust agent's own DID does not list the signing key at all. A
verifier that wants this protection resolves `iss` rather than trusting the gateway's JWKS.

The `iss` value and the verification keys come from the same authority, so they never disagree:

- `/oauth2/jwks.json` publishes the gateway-wide signer's key set (the active key, the retiring
  keys, and the gateway's own key while it is in use; see [Publication](#publication)), so a
  resource server verifies by selecting on `kid`. When the signer's keys cannot be read (its
  trust agent cannot be reached or refuses the gateway) and no earlier key is still published, it
  answers `503` with `Retry-After: 30` (the trust agent client's circuit breaker), never an empty
  set.
- `/.well-known/oauth-authorization-server` advertises the same `issuer`.
- The gateway's MCP Resource Server and loopback ID-JAG redemption resolve self-trust from the
  same authority. A token issued under the gateway DID, an issuer DID the gateway signed as
  before Gateway signing last changed (its own `did:web` included), or the `did:key` of any key it
  publishes (retired keys included) is the gateway's own, both when it is verified and when token exchange
  refuses self-issued subject and actor tokens; an ID-JAG signed by a retired key is redeemed
  through jwt-bearer, never exchanged.

A different key is a different issuer, so rotating the signing key or changing the signer
changes `iss`. Anything that verifies by `iss` and `jwks_uri` keeps working; anything that
hard-codes the gateway's issuer DID must be updated. A Fabric peer pins the issuer it was
attested, so after the gateway-wide signer changes each peer pairing must be re-attested:
`DELETE` then `POST /v1/gateways/{id}/issuer`, or add the new issuer with
`POST /v1/gateways/{id}/trusted-issuers`. Until then presentations from those peers fail
attribution, and the error names the fix.

A peer is attested only the gateway-wide issuer. A surface or issuer that signs through its own
trust agent issues its identity credentials under that context's DID, which a Fabric peer does not
know, so a presentation it sends or returns over Fabric fails attribution at that peer. On each
peer that should accept it, add the context's DID to that connection with
`POST /v1/gateways/{id}/trusted-issuers` (see
[Peer issuer DIDs](FABRIC.md#peer-issuer-dids)).

### ML-DSA-87 token keys

A token key's type decides the algorithm of every token it signs (RFC 9964): an Ed25519 key signs
`EdDSA`, an ML-DSA-87 key (`mldsa87`) signs `ML-DSA-87`. Naming an ML-DSA-87 key as the signing
key (`signing_key_id`, a `signing` block or **Rotate**) is the opt-in. It does not depend on the
control key: a connection, or the `[vta]` block on a `did:key`, whose control key is Ed25519 signs
with and publishes an ML-DSA-87 key it names, as one with an ML-DSA-87 control key does.

An ML-DSA-87 `did:key` is about 3.5 KB, so the issuer would not fit a token. An ML-DSA-87 token key
must therefore be a verification method of a `did:webvh`, which is how the trust agent names such
a key (`{did}#key-N`): tokens carry `kid: {did}#key-N` and `iss: {did}`, never an embedded key, and
never a `did:key`. Before a key named as a `did:webvh` method signs or is published, the gateway
reads that DID's log from the trust agent, verifies it, and checks that the method with that id is
the same key; otherwise it signs nothing with it. A trust agent also records the keys it mints for a
DID under `#key-N` ids the document need not list (its Ed25519 update key is `#key-0`), so a name
alone does not say which key it is.

An ML-DSA-87 key named by its trust agent record instead, such as the one the gateway provisions
for a context (`…-issuer-mldsa87`, published as `{did}#mldsa87-0`), signs as its context's
`did:webvh`: the gateway reads the key's context from `keys/show`, verifies that context's DID log,
and uses the `assertionMethod` carrying the key's public key as `kid`, with `iss: {did}`. A context
with no `did:webvh`, or one that publishes no such method, signs nothing. A key the trust agent does
not hold is reported as not found, and is asked for again at most once a minute.

The gateway asks for an ML-DSA-87 key's tokens through `keys/sign-jws/0.3`, the first version that
lists `mldsa87`, so the trust agent must serve it (see [Set up](#set-up)); an Ed25519 key keeps `0.1`.

A connection's **Provision a signing key** still mints an Ed25519 key, since a key created alone
is not a method of any `did:webvh`. Name an ML-DSA-87 key a `did:webvh` publishes instead, by
its method or its record `key_id`, with **Rotate** (`POST /v1/vta/connections/{id}/rotate`; given its
`public_key`, the trust agent first signs with the key under it) or in a `signing` block.

`/oauth2/jwks.json` publishes the key as an `AKP` JWK (`kty`, `alg: ML-DSA-87`, `pub`). The
gateway's own checks (token exchange and ID-JAG redemption, the MCP Resource Server) accept
exactly the algorithm of the key a token's `kid` selects: a token whose header names another
algorithm, `none`, or a signature the key does not verify is refused, and so is a token whose
`AKP` key carries the private key (`priv`).

An ML-DSA-87 signature is 4,627 bytes, so a token is about 7 KB. Each kind of token fits where it
travels:

| Token | Where it travels | ML-DSA-87 |
| --- | --- | --- |
| STS access token | Token endpoint response body; then an `Authorization` header to the resource | Yes. About 7 KB of the 16 KiB MCP header limit; a proxy with an 8 KB header line (nginx `large_client_header_buffers` default) leaves under 1 KB for the rest |
| MCP access token (`at+jwt`) | `Authorization` header to the gateway's MCP Resource Server, which takes tokens up to 16 KiB | Yes, with the same proxy caveat |
| ID-JAG | Token endpoint response and the `jwt-bearer` form body | Yes |
| Payment receipt | Stays in the VP Audit Log; only its fingerprint leaves | Yes |

Two ML-DSA-87 tokens in one request's headers take about 14 KB of the 16 KiB default
(`[mcp_http] max_header_bytes`); raise it where that happens.

## How the gateway signs through a trust agent

Every Trust Task the gateway sends on the signing path is DI-signed by its control key, because
`keys/sign-jws` declares its request proof mandatory; the bearer token says a session exists,
the proof says this request came from the key behind it.

**Tokens** (`keys/sign-jws`: `0.1` for an Ed25519 key, `0.3` for an ML-DSA-87 one, the first
version that lists it). The gateway sends `keyId`, a header of `typ` and `kid` only,
and the payload; it never sends `alg`, which the trust agent sets from the key, and the task refuses `alg`, `crit`, `b64`, `jwk`, `jku`
and `x5u` in the header. The trust agent echoes the `alg` and `keyId` it signed with, and both
are checked against what was requested before the signature is attributed: a mismatch is
refused. The payload is JCS-canonicalised by the trust agent, so the returned `jws` is used as
it is.

**Credentials** (`keys/sign-document`, [`src/vta/context_identity.rs`](../src/vta/context_identity.rs)).
The gateway builds the credential with the same builder the local issuer uses and names the
context's DID as its `issuer`. The trust agent builds the proof and signs only as the DID the
document names, with a key that DID's document lists for the requested relationship. The key
decides the cryptosuite: an Ed25519 key signs `eddsa-jcs-2022` through `keys/sign-document/0.1`,
and an ML-DSA-87 key signs `mldsa87-jcs-2024` (SHA-512 hash data, base58btc `proofValue`, the
document's `@context` copied into the proof) through `keys/sign-document/0.3`, the first version
that signs with it. The gateway checks the answer against what it asked for (key, signer,
verification method, purpose, challenge and domain, the cryptosuite of the context's key and no
other, and that the document is exactly what it sent) and verifies the proof under the context's
key before attributing anything to the context.

**Presentations** of an agent whose key lives in the trust agent are signed in the agent's own
context with `keys/sign-document`, chosen by the context's key as above. That task reads the signer from `issuer` or `controller`,
so the presentation carries both `holder` and `controller`, set to the same agent DID: the
trust agent signs only as that DID, with a key its document lists under `authentication`, and the
gateway's verifier, which reads `holder`, is unchanged. The extra `controller` member is the
only visible difference from a presentation the gateway signs itself. A challenge and a domain
are bound into the proof when the caller supplies them, and the gateway's verifier
([`src/identity/ssi/di_jcs.rs`](../src/identity/ssi/di_jcs.rs)) checks `eddsa-jcs-2022` and
`mldsa87-jcs-2024` itself, each only under a key of its own type (Ed25519, ML-DSA-87). The
presentation replay check keys an `mldsa87-jcs-2024` proof by its signature, as it does an
`eddsa-jcs-2022` one.
The gateway refuses to sign if the context's DID is not the holder the presentation names. The
same agent's JWTs (`sign-jwt` in the agents API, the AP2 presentation) are signed in its context
too.

Each trust agent client bounds its calls: a per-call timeout (`[vta] timeout_ms`), at most
`max_concurrent` calls in flight (excess fails fast), one retry of a transient failure (after
the trust agent's `retryAfterSecs` on a `429`), and a circuit breaker that opens for 30 seconds
after five consecutive failures. A sign-in the trust agent refuses (`4xx`) is the answer to every
call that needs a session for the next 5 seconds, so one request does not sign in again for each
key it reads; a new control key signs in at once. A signing quota (`sign_quota_max` per `sign_quota_window_secs`,
600 per minute by default) bounds what a looping or compromised caller can mint, and fails
closed. A request's identity presentation is signed after policy and before any payment, so a
request whose payment is then refused has still used the signatures it took. The calls are counted in the [trust agent metrics](OBSERVABILITY.md#trust-agent-metrics).

## Credential contexts

The Data Integrity credentials in the table below name, after the VC 2.0 context, a JSON-LD
context published at its URL. The gateway builds each context into its binary, byte-identical to
the published file, and never fetches one, so signing and verifying do not depend on the network,
while a verifier outside the gateway that loads the URL canonicalizes the same statements that
were signed. Every term these credentials carry is defined by their context; none falls back to
the VC 2.0 `issuer-dependent` vocabulary
([`src/identity/ssi/context.rs`](../src/identity/ssi/context.rs)). The JWT agent identity
credential and the payment credentials do not use these contexts.

| Credential | `type` | Context |
| --- | --- | --- |
| Agent identity, without a Workload Binding | `AgentIdentityCredential` | `https://schema.affinidi.io/TAgentIdentityCredentialV1R1.jsonld` |
| Agent identity with a Workload Binding | `WorkloadAttestationCredential` | `https://schema.affinidi.io/TWorkloadAttestationCredentialV1R0.jsonld` |
| Credential delegation | `AgentDelegationCredential` | `https://schema.affinidi.io/TAgentDelegationCredentialV1R0.jsonld` |

The gateway issues the agent identity credentials in the table only while the
`published_credential_contexts` feature flag is on (Settings › System › Feature Flags, default
off, read from the system settings for each credential). While it is off, both are an
`AgentIdentityCredential` under the earlier context,
`https://d2oeuqaac90cm.cloudfront.net/TAgentIdentityCredentialV1R0.jsonld`, which signs a
Workload Binding as one JSON literal; gateways on every release verify it, but the copy published
at that URL does not define `workloadBinding`, so a verifier outside the gateway cannot. The
delegation credential is issued under its published context either way, since it stays in the
delegation vault and is never presented to a peer. The same applies whether the gateway signs
(`eddsa-rdfc-2022`) or a trust agent does (`eddsa-jcs-2022`, which reads no context but carries
the same document). A published context is never changed: a change to a credential's terms is a
new context at a new URL.

The gateway verifies credentials under the earlier contexts too: the identity context above and
the delegation context `https://fabric.affinidi.io/credentials/delegation/v1`, which it never
issues. A gateway that predates the published contexts cannot verify an `eddsa-rdfc-2022` proof
over a credential that names them: a credential the gateway signs itself, or a credential a trust
agent signs inside a presentation the gateway signs, since that presentation's proof covers the
credential too. Only a presentation a trust agent signs (`eddsa-jcs-2022`) around a credential it
also signs verifies on such a gateway. Turn the flag on once every gateway this one exchanges
presentations with runs a release that verifies the published contexts; until then a peer on an
earlier release forwards the request with no caller identity.

Under the published workload context, `delegated`, `traceId`, `target` and the `caller` fields
`user_hash`, `identity_source` and `assurance` are signed as RDF statements rather than JSON, and
`eddsa-rdfc-2022` cannot tell `true` from `[true]` or `{"@value": true}`, nor a term from its
compact IRI (`wa:delegated`), its IRI, a term nested under `@nest`, a term an inline context
maps to it, or a binding moved out of `credentialSubject` into an `@included` node. After an
`eddsa-rdfc-2022` credential proof verifies, under either context, the verifier therefore
refuses a credential that is not in the JSON shape the gateway issues:
- its `@context` lists context URLs only, never an inline context;
- every key anywhere in the credential, outside `@context` and the values of terms signed as
  JSON literals (such as `identityFields`), is a plain term, never a keyword, a compact IRI or an
  IRI;
- `credentialSubject`, its Workload Binding and the binding's `caller` are objects;
- `delegated` is a boolean and the other binding terms above are strings.

## Context DIDs

A context the gateway creates (its issuer context, a surface's, an agent's) signs as one DID, set
for the whole deployment by `[vta] context_did_method`:

- `did_key` (default): the `did:key` of a key the context holds. Nothing to host; rotating the key
  changes the DID, so peers that pinned it pair again.
- `did_webvh`: a `did:webvh` the trust agent creates in the context (`webvh/dids/create`) and
  records as the context's DID. It needs a wider [grant](#the-grant). The trust agent holds its
  signing key and its update key; the gateway never does. Its operator can rotate the key
  (`webvh/dids/rotate-keys`, an administrator's task) without changing the DID, so peers keep
  working.

`[vta] context_key_algorithm` (`"ed25519"` or `"mldsa87"`, default `"ed25519"`) is the issuer key
of a `did:webvh` context the gateway creates from then on, on every connection, independent of the
control key. A context that already has a DID keeps its key: signing reads the key type the
context holds. With `mldsa87` the context signs with ML-DSA-87. The gateway names the trust agent's
built-in DID template `context-signer-ml-dsa-87` in `webvh/dids/create`, and the trust agent makes
every key: an ML-DSA-87 key, the only one in the document, under `assertionMethod` and
`authentication`, and an Ed25519 update key that signs the log only. The gateway checks that every
assertion method of the published document is an ML-DSA-87 key.
Only when the trust agent answers that it has no such template does the gateway mint an `mldsa87`
key in the context (`keys/create/0.3`, the first version that lists `mldsa87`) and send a document that lists
only that key, as `#mldsa87-0`. It never falls back to Ed25519. With `ed25519` the gateway leaves
the document to the trust agent.
The operator can rotate the key of a context made from the template. A 0.111.0 trust agent refuses
to rotate one whose document the gateway sent. The key type is checked when the DID is created, not
when the gateway later uses a context that already has a DID.
An ML-DSA-87 context needs a trust agent that serves `keys/sign-document/0.3`, `keys/sign-jws/0.3`,
`keys/list/0.4` and `keys/show/0.3`, which releases from 0.101.0 on do; against one that does not,
every credential and presentation it signs fails with `UnsupportedTaskType`. Set
`context_key_algorithm = "mldsa87"` only against a trust agent that serves them.
Such a context signs its tokens, including the fabric issuer attestation, with `ML-DSA-87`, and
names its `did:webvh` as their issuer, so a peer verifies the attestation against that DID's key.
A `did:key` context is always Ed25519: an ML-DSA-87 `did:key` is longer than a DID resolver or
`keys/sign-document/0.3` accepts.

With `did_webvh` the log must be reachable by every verifier: `context_did_hosting = "gateway"`
serves it at `/vta-issuer/{token}/did.jsonl` (the token is a digest of the trust agent and the
context), and `"vta_server"` publishes it through a webvh server registered on the trust agent
(`context_did_server_id`). The gateway signs as a context's `did:webvh` with the
`assertionMethod` of its verified log whose key the context holds, Ed25519 or ML-DSA-87; before each signature it
checks whether the log grew, and re-reads it and republishes the hosted copy when it did. A
context whose record names no DID signs as its `did:webvh` only when that is the only one it
holds.

The setting applies to contexts created after it is set: existing contexts and agents keep their
DID, because changing an agent's DID would invalidate credentials already issued to it.
`GET /v1/vta/status` and the key inventory say which method is in use.

A VTA-built `did:webvh` uses one key as its signing key and its log's update key, so a trust
agent whose `keys/sign-document` signed a caller's document as that key's `did:key` would let
anyone holding the gateway's grant forge a log entry that rewrites the DID. The VTA refuses this
(`failedPrecondition` for a key any held `did:webvh` log names as an update or pre-rotation key)
from VTA 0.84.0 on; use `did_webvh` only with a trust agent at 0.84.0 or later.

Which grant a new `did:webvh` context needs depends on the trust agent's release:

| Trust agent | Grant |
| --- | --- |
| 0.84.0 to 0.111.0 | The four capabilities. It does not know `service-owner` and `context-did-create`: leave them out of the printed command |
| 0.112.0 | None works: only an administrator may set a context's DID. Use a later release |
| Later | The printed command, all six capabilities, with a `pnm` later than 0.91.0 |

With `context_key_algorithm = "mldsa87"` a trust agent from 0.112.0 on must also have the built-in
template `context-signer-ml-dsa-87`: under this grant it refuses a DID document the gateway
composes. One without the template refuses the context, and the gateway's error names the grant and
the template.

The gateway asks for the newest version of a task first and falls back to the older one only
when the trust agent answers `unsupportedVersion` or `unsupportedType`: `contexts/update-did` 1.2
then 1.1, and `vta/dids/list` 0.1 then `webvh/dids/list` 1.0. Any other refusal is final.

## Connections

A trust agent is reached through a **connection**. Connections are added on **Connections →
Verifiable Trust Agent** (`/v1/vta/connections`), or by the `[vta]` block, which the gateway
mirrors as the read-only connection `vta-bootstrap`. Connecting is optional and forward-only: it
changes what the gateway does from then on and moves nothing that already exists.

### The grant

The trust agent's operator runs the grant command the gateway prints, as an administrator; it is
the one consent step, and the gateway never holds admin on the trust agent. It confers the
`initiator` role, scoped to one context, with four capabilities: `context-create`, `key-mint`,
`sign-jws` and `sign-document`. The operator runs it with `pnm`, which reaches the trust agent over
the network (`pnm acl create`); `vta` is the trust agent's server binary, on its own host only. `context-create` lets the gateway create sub-contexts under its own
context, through `vta/contexts/create`, and never a top-level one; `[vta] max_contexts` bounds how
many it creates. `sign-jws` and `sign-document` are not implied by `sign`: a grant with only
`sign` passes pairing and then refuses every token or credential signature.

With `[vta] context_did_method = "did_webvh"` the printed command adds `service-owner` and
`context-did-create`:

- **What they allow.** The gateway may give a context that has no DID, at or beneath its own, a
  `did:webvh` the trust agent creates; changing that DID later stays with an administrator. It also
  administers the contexts beneath its own: it may write access entries there, and grant them these
  two capabilities. It gets neither the administrator role nor `key-export`, and no private key.
- **After a suspected compromise** of such a gateway, review and revoke the entries it wrote beneath
  its context as well as its own: rotating its control key does not remove them.
- **Granting them** needs an administrator with no context limit. `pnm` shows what they reach and
  asks before it sends the grant.
- **From `did_key` to `did_webvh`**, or for a gateway granted before they existed, run the command
  the gateway prints; it widens the existing entry.
- **From `did_webvh` back to `did_key`**, narrow the entry, because the trust agent refuses a
  `did:key` for a context created under `service-owner` and `pnm acl create` never narrows:

  ```bash
  pnm acl update <control-did> --capabilities context-create,key-mint,sign-jws,sign-document
  ```

  Do not delete the entry and create it again: a deleted entry bars its DID from a new grant.

### Control identities

Each connection mints its own control key. A trust agent supersedes a control DID's session when
that DID authenticates again (the older token gets `401 unauthorized: token superseded`), so two
gateways, or two connections, sharing a control key would keep evicting each other, and revoking
one grant would strand them all.

A connection added from the dashboard authenticates as a `did:webvh` the gateway publishes at
`/vta-auth/{connection_id}/did.jsonl` (and under `/.well-known/`), under the domain the gateway's
own DID names. That DID is the one the pairing step shows and the grant command names, and it
stays the same when the control key is replaced. A gateway whose own DID names no domain, or a
connection created through the API with `"control_identity": "did_key"`, authenticates as the
`did:key` of its control key instead; a connection created before published identities existed
keeps the `did:key` it was granted.

The `[vta]` block chooses with `control_did_method = "did_key" | "did_webvh"`. Absent, a
configured `auth_did` (a DID you host yourself) wins, then the older `publish_auth_did` (`false`
means `did_key`), otherwise `did_webvh`, published at `/vta-auth/did.jsonl`.

#### Control key algorithm

A new control key is Ed25519 unless ML-DSA-87 is asked for. ML-DSA-87 needs a trust agent that
accepts `mldsa87-jcs-2024` sign-ins and serves `keys/sign-document/0.3`. No released trust agent
does yet, and a refused ML-DSA-87 sign-in has no fallback, so an ML-DSA-87 default would leave a
fresh install unable to sign in. ML-DSA-87 is used only behind a `did:webvh`: an ML-DSA-87 public
key is about 2.6 KB, so its `did:key` is too large for a trust agent's resolver and for request
headers. An ML-DSA-87 key signs the sign-in and
every Trust Task with the `mldsa87-jcs-2024` cryptosuite (ML-DSA-87 over JCS, SHA-512, `proofValue`
in base58btc); an Ed25519 key signs `eddsa-jcs-2022` as before. Its DID document declares it as a
`Multikey` at `{did}#key-N`. A `did:webvh` log is signed with `eddsa-jcs-2022`, so an ML-DSA-87
control key carries a separate Ed25519 key, which signs its log's first entry.

#### Update keys and pre-rotation

Every `did:webvh` log the gateway publishes for a control key, and the gateway's own `proxy_did`
log, uses key pre-rotation (`nextKeyHashes`). Each entry commits to the SHA-256 hash of one fresh Ed25519 update key, and the
next entry must be signed by that key, which it reveals in its `updateKeys` and uses only once. An
update key's public key is therefore published only in the entry it signs, and no key published
so far can sign a later entry: forging an entry needs the private key behind a hash, not a key
anyone can read. The first entry is signed by a fresh update key used only for it (Ed25519
control key) or the update key an ML-DSA-87 control key carries, so no entry of a log written
since is signed by a published control key; a log whose first entry the Ed25519 control key
signed keeps working. The first entry of the gateway's own log, written when it is created
or upgraded from `did:web`, is also signed by a fresh update key used only for it, so none of the gateway's log
entries is signed by its published signing key (`#key-1`, `#key-2`). The seed of the next update key is kept beside the log in an
owner-only secret file, encrypted at rest when encryption is on, and is stored before the entry
that commits to it is published, so a restart at any point leaves the log updatable. Once an
entry is published, the file is cut to the one seed that entry commits to, read back from the
published log; when the log does not show the entry, only the spent seed is dropped. A log
written before pre-rotation turns it on at its next entry, which the key it already trusts signs.

The update keys stay Ed25519: `did:webvh` 1.0 signs logs with `eddsa-jcs-2022` only. Pre-rotation
keeps each one hidden behind a hash until it signs; once revealed it can no longer sign, so a key
broken from its published public key cannot rewrite the log.

The `update_keys` file beside each log (`<issuers>/vta_auth/update_keys` for the `[vta]` block,
`<issuers>/vta_auth/connections/<id>/update_keys` for a connection) is the only thing that can
update that DID. A full `.agbak` backup covers it, since it lies under `_storage`; a volume
snapshot or file copy must include it with its log, from the same moment. If it is lost, the DID
can no longer be changed: its control key cannot be rotated, and the connection has to be added
again (for the `[vta]` block, a new `did:webvh` granted again on the trust agent). The gateway's
own `did:webvh` log keeps its `update_keys` file beside its `did.jsonl`, in the `[storage_paths]
vc_keys` folder, and the same applies: back it up with the log, and if it is lost the gateway DID
can no longer be changed, so its document can no longer be repaired or get a new key.

Each file keeps every unspent seed: a write adds the next one, and a seed is removed only once an
entry it signed is published. The gateway's own log is appended to only under the gateway DID
lock; on a volume without file locks its repair waits for the next start or promotion. A
control key's log is appended to only under the `.did_log.lock` beside it: on a volume without
file locks its rotation is refused.

- A connection created through the API takes `"control_key_algorithm": "ed25519" | "mldsa87"`.
  Absent, it is `ed25519`. `mldsa87` for a connection that would authenticate as a `did:key`
  (`"control_identity": "did_key"`, or a gateway whose own DID names no domain) is refused with
  `400` before a key is stored.
- The `[vta]` block takes `control_key_algorithm = "ed25519" | "mldsa87"`. Absent, a key the
  gateway mints is `ed25519`. `mldsa87` with `control_did_method = "did_key"` stops
  startup. An ML-DSA-87 key whose `did:webvh` cannot be published leaves the connector unable to
  start, instead of authenticating as a `did:key`.

The key is stored with its algorithm: an Ed25519 key as its bare 64-character hex seed, as before,
and an ML-DSA-87 key as `mldsa87:<seed>:<log key seed>`, in the secrets store for a connection and
in the `auth_key_source` file or variable for the `[vta]` block. The setting only chooses the
algorithm of a key the gateway mints; a stored key is always read as the algorithm it was stored
with, so changing the setting never changes an existing key.

A trust agent answers a sign-in whose cryptosuite it does not have exactly as it answers a proof
that does not verify. When it refuses an ML-DSA-87 sign-in, verifying the connection fails with
`VTA refused the ML-DSA-87 sign-in (HTTP …): this VTA may not support ML-DSA-87 control keys
(mldsa87-jcs-2024), or has not granted this control DID`, the connection stays unusable, and the
gateway never signs in with Ed25519 instead.

> **Check the trust agent first.** Opt in to ML-DSA-87 with `control_key_algorithm = "mldsa87"`
> (`[vta]`) or `"control_key_algorithm": "mldsa87"` (the connection) only against a trust agent
> that verifies `mldsa87-jcs-2024`. A key already minted keeps its algorithm, so changing the
> setting afterwards does not help: add the connection again with Ed25519, or give `[vta]` a new
> key in its `auth_key_source`. An existing Ed25519 key moves to ML-DSA-87 by a rotation that asks
> for it (below), once the trust agent accepts it.

The trust agent resolves a published `did:webvh` on every authentication, so that path must be
reachable from it and publicly resolvable: a trust agent's DID resolver blocks loopback and
private hosts by default, and refuses before any signature is checked, so the failure looks like
a proof error. The DID's address is `http://` for `localhost` and `https://` for every other
host, on the port the gateway's own DID names. A deployment that cannot expose the path uses
`did_key` and accepts that replacing the key needs a new grant. A startup warning that the auth
DID could not be resolved is expected: the listener is not up when the check runs.

### Verifying

The trust agent signs its answer to the gateway's authentication with an `eddsa-jcs-2022` proof
made by the key of its DID. Verifying a connection checks that proof against the resolved DID
document and pins the DID that signed it: an unsigned answer fails verification (`502`), and an
answer signed as another DID takes the connection out of use (`409`, naming that DID). The signed
answer must also be for this sign-in: its `threadId` names the authenticate request the gateway
sent, and its `session.subject` is the connection's control DID; an answer that is not fails
verification (`502`). A trust
agent that cannot be reached, a DID that cannot be resolved for now, or a tenant endpoint whose
name does not resolve leaves the stored state as it was (`502`). A Verify whose connection was
pointed at another agent, disabled or revoked while it ran is not saved (`409`). `pairing.last_error` holds
a summary (status and error code), never the trust agent's response body. The `[vta]` block is
never verified this way: its identity rests on TLS to `base_url`.

A connection's `endpoint`, and the `[vta]` block's `base_url`, must be `https`; plain `http` is
accepted only to a loopback address (`127.0.0.0/8`, `::1`, `localhost`), so the session token
never crosses the network in clear, and cloud metadata hosts are refused. An endpoint carries no
query or fragment. A tenant's connection is held to public addresses, as a webhook is: its
endpoint may not name a loopback, private or link-local address when saved, and its host is
resolved and checked each time the gateway builds a client for it (Verify, and after every edit,
revoke or promotion), and that client connects only to the addresses checked, never resolving the
name again, so a name re-pointed at an internal address later is never dialled. Appliance-wide
connections may still reach a trust agent on the gateway's own network.

### Disconnecting

Editing a connection (`PUT`) changes only the fields sent, and a field sent as `null` is cleared;
its pairing, keys and control key state stay,
so a renamed connection keeps signing and tokens its keys signed keep verifying. An edit that
points it at another endpoint, agent DID or transport resets its pairing, so the new agent has to
be granted and verified again.

Revoking, deleting, disabling or repointing a connection is refused with `409` while Gateway signing, a
surface or an issuer signs through it (`signing_users`, and `hidden_signing_users` for those the
caller may not see), while agents onboarded through it keep their key there
(`stranded_agents`; revoking strands them, and the only recovery is re-onboarding with a new DID),
or when either cannot be checked. Once a connection is revoked or disabled, its agents stop
signing presentations and agent JWTs on their next use, even agents that have already signed
through it. Repeating the request with `?acknowledge_signing_users=true`
and/or `?acknowledge_stranded_agents=true` proceeds; the dashboard asks for a second click on
Revoke, naming what stops signing, and sends both.

A revoked connection stays revoked until it is paired again: Verify answers `409` for it, and a
revoke that lands while Verify is talking to the agent is kept. The `[vta]` block's own record
(`vta-bootstrap`) cannot be revoked, deleted, edited or verified (`409`); it follows the block.

### A trust agent for one surface or issuer

A surface's `signing.connection_id` (with its `context_id` and `key_id`) has its identity
credential issued and signed by that trust agent, under the DID of the context it names; every
other surface keeps the default. An issuer's `signing` block applies the same to every surface
it owns that sets none of its own. A Fabric peer accepts that context's DID only once it is added to
the peer's connection; see [Issuer DIDs](#issuer-dids).

### Tenancy

Connections are tenant-owned records (resource kind `vta-connections`): a tenant PAT reads its own
tenant's connections and appliance-wide ones, and a surface's or issuer's `signing.connection_id`
must name a connection of its own tenant or an appliance-wide one. A tenant PAT may read an
appliance-wide connection but not change, pair, verify, revoke, rotate or delete it (`403`), and
cannot call `POST /v1/vta/control-key/rotate`. A connection that something signs through cannot be
moved to a tenant that may not use it. `GET /v1/key-management/inventory` lists only the surfaces
and issuers the caller may see, and for a tenant PAT only its own orphaned contexts. A connection's
`control_key_ref` must name a secret its tenant may reference. Gateway signing, the `[vta]` block
and its control key are appliance-wide. A tenant's surface or issuer that signs through the
appliance's own trust agent (no connection, `default` or `vta-bootstrap`), or through any other
appliance-wide connection, cannot name a context: the agent's grant covers every context, so a named
one could be the appliance's or another tenant's. Through the appliance's own trust agent the
gateway creates the tenant's own context; through another appliance-wide connection a tenant's
resource cannot sign unless the gateway creates contexts on it. A gateway whose connection store
could not be opened lets a tenant's resource sign only through the appliance's own trust agent. A tenant's surface
may still follow an appliance-wide issuer, or the Gateway signing default, that signs in an
appliance context: choosing that issuer means signing as it, so the credential names that
context's DID, as it named the issuer's before trust agents. The tenant only chooses the shared
issuer as the operator set it up; it cannot change it, name its context, or have the context sign
anything but that surface's own identity credential. Two things follow: the shared issuer vouches
for the identity fields the tenant writes on its own surface, so an operator who does not want
that keeps the issuer tenant-owned, and every surface signing in one context shares that
context's signing quota. A surface's
created context is named for its owner and id, `ctx:<tenant>/<surface id>` (`_global` for an
appliance-wide surface), with the owner read from the stored surface, so a surface created under
another tenant with a deleted surface's id never signs in that surface's context. The name is
derived, not stored: within one owner, a surface created with a deleted surface's id signs in that
surface's context and as its DID, and a surface moved to another tenant signs in the new tenant's
context and as a new DID, never in the old tenant's. A surface that must keep its signing DID
across a move names its `context_id`; a new identity needs a new id or a named context. For a tenant PAT,
`GET /v1/vta/status` lists only the reserved addresses of the connections it may see, and leaves out
the appliance control DID and control key. See
[`ACCESS_TOKENS.md`](ACCESS_TOKENS.md#trust-agent-connections) and
[`RBAC.md`](RBAC.md#trust-agents-and-key-management).

### Security records

Every change made through the connection routes (create, update, delete, pair, verify, revoke,
signing key provision and rotation, control key rotation and its cancel, and
`POST /v1/vta/control-key/rotate`) and every refusal of one (`401`, `403`, `409`, and a `404` for
a connection the caller may not see) is a security record, and so is a surface, issuer or settings
save refused for changing a signing choice without `key_management.edit`. Each names who acted,
is appended to a hash chain kept under the audit directory before the response is sent, is
logged on the `security_audit` target and goes to the VP Audit Log and integrations that select
its event (group Key management). See
[`OBSERVABILITY.md`](OBSERVABILITY.md#governance-audit-forwarding) for the events, their fields
and the chain.

### Isolation

The gateway reserves the trust agent addresses it knows and refuses them on both pinned egress
paths, so no surface, MCP proxy or A2A proxy can be pointed at a trust agent. A stored connection
reserves its endpoint once it is verified (connected or degraded), enabled or not, and the
reservation is released when no verified connection uses that origin; the `[vta]` block's
`base_url` stays reserved while the gateway runs. See
[`POLICY.md`](POLICY.md#trust-agent-addresses).

## Control key rotation

Rotating a control key is hygiene, not recovery from a leak: whoever holds the current key can
rotate it to one of their own. Recovery is the trust agent's operator revoking the grant and
granting the gateway again.

### A connection you added

A connection that authenticates as a published `did:webvh` can replace its control key without a
new grant: the DID, and so the access entry on the trust agent, do not change. Use **Rotate
control key** on the connection's row on Connections → Verifiable Trust Agent, or
`POST /v1/vta/connections/{id}/control-key/rotate` (`key_management.edit`).

Three steps, each saved on the connection record before the action that follows it, so a restart
resumes the rotation instead of repeating it. A Standby node promoted to Active resumes the
rotations it finds under way, and **Rotate control key** on a connection whose rotation is under way
answers `409` and drives that rotation again. The connection's `control_key_state` reports
`pqc_rotation_available`, derived when it is read and never stored: `true` when a rotation to
ML-DSA-87 can be attempted now (a connection you added, enabled, connected, holding its key, with
no rotation under way, on a gateway that can publish a `did:webvh` for it):

1. **Introduce**: a log entry adds the new key to the DID document
   beside the old one. A trust agent re-reads a cached document that does not define the key a
   proof names, so it accepts the new key at once.
2. **Switch**: the connection's one cached client moves to the new key and signs in with it. A
   call that took the old token a moment earlier is retried once.
3. **Retire**: a log entry removes the old key, and the old seed is deleted.

The new key has the algorithm of the key it replaces, unless the request names another with
`{"algorithm": "ed25519" | "mldsa87"}`. Each log entry is signed by the update key the entry before committed to (see
[Update keys and pre-rotation](#update-keys-and-pre-rotation)); an entry of a log that predates
pre-rotation is signed by the current key, or its Ed25519 update key for ML-DSA-87.

If the trust agent refuses the new key, the gateway retries (10 s, doubling to 60 s) until
`[vta] connection_key_switch_timeout_secs` (default 330) has passed, then rolls back: the old key
is the only one published again and the new seed is deleted, so signing never stopped. A trust
agent that cannot be reached leaves the rotation under way, with the last error on the
connection; **Cancel** (`POST …/control-key/rotate/cancel`) puts the old key back until the switch
has happened. The request answers `200` when the rotation finished within 15 seconds, `202` while
it carries on, `502` when it was rolled back. It is refused with `409` for a connection that is
disabled or not connected, one already rotating, and `vta-bootstrap`, and on a gateway with no
domain to publish a `did:webvh` under, where the connection keeps its Ed25519 key. A body that is
not `{"algorithm": …}` with a known algorithm is refused with `400`.

A connection that authenticates as a `did:key` (created through the API with
`"control_identity": "did_key"`) rotates only to ML-DSA-87 (`{"algorithm": "mldsa87"}`; without
it the request is refused with `409`), and moves to a `did:webvh` on the same request, with no new
grant:

1. The gateway publishes a `did:webvh` for the connection declaring the current Ed25519 key as
   `#key-1` and the new ML-DSA-87 key as `#key-2`.
2. It saves the rotation as `swapping`, then sends `acl/swap-key` once through the connection's
   session, from the `did:key` to the `did:webvh`, with a link proof (an EdDSA JWS) signed by
   `#key-1`. The trust agent resolves the `did:webvh` to check that proof and moves the grant
   exactly as it is.
3. The connection now authenticates as the `did:webvh`; switch and retire follow as above, so it
   ends with only the ML-DSA-87 key published. The `did:webvh`'s first entry is signed by
   a fresh update key, not `#key-1`, and commits to the next one, as in
   [Update keys and pre-rotation](#update-keys-and-pre-rotation).

A swap the trust agent refuses (`400`, `401`, `403`) takes the `did:webvh` down, deletes the new
seed and leaves the connection on its `did:key` (`502`). Any other answer may follow an applied
swap, so the rotation stays `swapping` and the next attempt signs in to find out. It signs in as the
`did:key` first: accepted means the grant did not move, and the move is undone. Refused, it signs in
as the `did:webvh` with `#key-1`: accepted means the grant moved and the rotation carries on. A
refused `did:webvh` proves nothing (the trust agent may not resolve it yet), so when both are
refused the `did:webvh` stays published, the rotation stays `swapping` with the reason in
`last_error`, and it is asked again (10 s, doubling to 60 s) until
`connection_key_switch_timeout_secs` has passed; after that it is left for the next
**Rotate control key** or restart. A rotation that is `swapping` cannot be cancelled.

`GET /v1/vta/connections` reports, for a connection whose control key is in the secrets store,
`control_key_state.control_key_algorithm`: the algorithm of that key (`ed25519` or `mldsa87`). It
is derived when the connection is shown, from the key's public half (its `did:key`, or the key its
published `did:webvh` declares), never by reading the secret, and never stored. When `pqc_rotation_available` is `true`
and the algorithm is not `mldsa87`, the connection's row asks a key management editor to
**Rotate key to be PQC safe**, which rotates with `{"algorithm": "mldsa87"}`.

### The `[vta]` block's control key

The gateway rotates the `[vta]` block's control key while it runs when it holds that key in a file
(`auth_key_source = "file://<path>"`, which is where a key the gateway minted lives):

- Behind a `did:key` (`control_did_method = "did_key"`, no `auth_did`), it moves the access entry
  to a new Ed25519 `did:key` with `acl/swap-key`, as below.
- Behind the `did:webvh` the gateway publishes at `/vta-auth/did.jsonl`, it keeps the DID and
  replaces the key inside it with a new key of the algorithm the request names
  (`{"algorithm": "ed25519" | "mldsa87"}`), else of `control_key_algorithm` when it is set, else
  of the current key's algorithm. A scheduled rotation always keeps the current key's algorithm,
  so it never undoes a move to ML-DSA-87 made on demand; moving between algorithms is an
  on-demand rotation. This is as for a
  connection you added: a log entry adds the new key beside the current one, the running client
  signs in with it, the new key is saved over the old one in the key file and a log entry retires
  the old one. Both entries are signed by pre-rotated update keys. A refused sign-in puts the current key back as the only one published, and nothing
  is retried. The key file and the log are the whole state: at start the gateway makes the log
  declare only the key in the file, which finishes or undoes a rotation a restart cut short, and
  authenticates as that key's `#key-N`. A node still holding a key that another node's rotation
  retired, such as a Standby promoted to Active, reads the key file and the fragment the log
  declares it under when the trust agent refuses its sign-in, and signs in once more as that key;
  it writes nothing.

It is refused with `409` and the reason when the key cannot be rotated here: a key from
`env://` or one generated at each start has nowhere to keep a new key, a `did:webvh` the
operator hosts (`auth_did`) is rotated where it is published, and a `did:key` rotates only to
another Ed25519 `did:key`, so `{"algorithm": "mldsa87"}` is refused for it.
`GET /v1/vta/status` reports `control_key.pqc_rotation_available`, derived when it is read:
`true` only behind the `did:webvh` the gateway publishes, on the active node, with no rotation
running and none in the last 10 minutes (when an on-demand rotation would answer `429`).

- **On demand**: the **Rotate control key** button on the tab's Control key card, or
  `POST /v1/vta/control-key/rotate` (`key_management.edit`). It answers `404` when `[vta]` holds
  no control key, `409` while a rotation is running or when the key cannot be rotated here, `429`
  with a `Retry-After` within ten minutes of the last rotation, `503` on a standby gateway and
  `502` when the trust agent refuses the swap or the new key.
- **On a schedule**, only when `[vta] control_key_rotation_days` is above `0` (default `0`; at
  most `3650`). It runs on the active gateway only, with a random delay of up to six hours. A
  failure keeps the current key, retries after an hour, doubling up to a day, and logs an error
  after three failures in a row.

**The `did:webvh` log has a size budget.** Each rotation behind a `did:webvh` adds two entries,
and each entry carries the whole document: a rotation between ML-DSA-87 keys adds about 13.5 KB.
A resolver fetches at most 200 KiB of log (the `didwebvh-rs` cap), so a log allows about 14 such
rotations: about 3.5 years on a 90-day schedule, about a year on a monthly one. From 75% of the
budget every entry written logs `did_log_nearly_full` (`vta_audit`) and the status reports
`control_key.did_log_nearly_full: true`. A rotation, scheduled or on demand, whose entries would
pass the budget is refused before anything is written (`409`, "log nearly full; move the
connection to a fresh DID"); so is a connection's. To keep rotating, add the connection again,
which publishes a fresh DID, and grant that DID on the trust agent.

For a `did:key`, the new key signs a short proof that it takes the access entry over, and the trust agent copies
the entry exactly, so the grant cannot widen; signing keys, the issuer and agents' keys are
untouched. The swap goes through the session the gateway already has, so nothing in flight is
superseded. The new key is stored as pending before the swap is sent, and the swap is sent once,
never retried automatically. The pending key is dropped only when the trust agent refuses the swap
outright (`400`, `401` or `403`); any other answer, a timeout included, may come after the swap
was applied, so the rotation is settled at the next start, on the next refused sign-in or before
the next rotation, by asking the trust agent which key is live. Only the Active node settles it: a
Standby sharing storage leaves the pending key alone, since the Active node may be switching to it.

`vta_control_key_rotation.json`, beside the key file, records when the gateway began holding the
key and when it last rotated. `GET /v1/vta/status` reports it as
`control_key: {control_did, control_key_algorithm, rotated_at?, next_rotation_at?, rotation_days,
pqc_rotation_available, did_log_nearly_full}`, or `null` when the gateway holds no key it can rotate;
`control_key_algorithm` is the algorithm of the key it signs in with now (`ed25519` or `mldsa87`).
A `did:webvh` rotation keeps `control_did`. Each rotation logs `vta_control_key_rotated` (old and new DID, what
triggered it) on the `vta_audit` target. After restoring a backup taken before the last rotation,
print the stored key's DID with `agent-gateway --vta-print-control-did` (the `auth_key_source`
file, or the appliance's stored key when `[vta]` names none), grant that DID on the
trust agent again, and start the gateway.

## Signing keys and recovery

Provision the gateway's signing key as an **internal** key: generated from the trust agent's
system CSPRNG, never derived from its master seed, and never exported to anybody at any role.
Key Management's **Provision a signing key** does this for a connection
(`POST /v1/vta/connections/{id}/keys`). For the `[vta]` block, create it on the trust agent:

```jsonc
// keys/create payload: an internal key has no derivation path, so it is named explicitly
{ "keyType": "ed25519", "keyId": "gateway-jwt", "label": "gateway-jwt", "internal": true }
```

and record the `publicKey` the response returns in `signing_key_public`: the trust agent refuses
to return an internal key's record later, and with it the gateway publishes its JWKS with no
trust agent call.

An internal key cannot be recovered if the trust agent is lost. Recovery is re-provision and
rotate: mint a new key, sign with it, and keep the old one published as a retiring key
(`[[vta.retiring_keys]]` with its `public_key`, or the connection's retired keys after
`POST /v1/vta/connections/{id}/rotate`) until every token it signed has expired. A retired key
no longer signs: a surface, issuer or Gateway signing choice that names it signs with the
connection's active key from then on, so a rotation or a newly provisioned key moves everything
that signed with the old one, and the saved choices that named the old key (a surface's, an
issuer's, Gateway signing) are moved to the new one, so the dashboard shows the key that signs. A
rotation that supplies `public_key` is recorded only once the trust agent signs a fresh nonce with
`key_id` that verifies under it (`400` otherwise, `503` while the agent cannot be reached), so the
published key and issuer `did:key` are always ones the agent signs with; a rotation without it
reads the public key from the trust agent. A rotation or provisioning that finds the connection
pointed at another agent, disabled or revoked meanwhile is not recorded (`409`). Every token the trust agent returns is checked before it is
published: its header must name the requested key, algorithm and type, its payload must be the
claims sent, and the key's public key (recorded with the key id, or else read from the trust agent
once; for a context, the key its DID names) must verify its signature; anything else is refused.
This covers tokens a context signs, such as agent JWTs, as well as the gateway's own, and a
credential or presentation a context returns must carry a Data Integrity proof that verifies under
the context's own key over exactly the document sent. Name an owner
for the trust agent's encrypted backup (`pnm backup export`) and its restore test. A trust agent
operator with host access can still use the key, though not extract it.

## Set up

The gateway needs a trust agent at VTA 0.79.0 or later, and the operator needs `pnm` 0.58.0 or
later to grant it: these are the first releases with `context-create`. A gateway that creates
`did:webvh` contexts needs other releases; see [Context DIDs](#context-dids). An older trust agent cannot
grant the gateway what it asks for (an older `pnm` refuses the grant with `unknown capability
context-create`), and one older than 0.67.0 also refuses `keys/list/0.2` with
`unsupportedVersion`. The gateway names such a refusal in its log: the task it asked for and the
versions the trust agent serves instead. When every served version is older than the one asked
for, it adds the oldest release that works; when every one is newer, it says to upgrade the
gateway; otherwise it names no side.

An Ed25519 key is minted and signs through `keys/create/0.1`, `keys/sign-jws/0.1` and
`keys/sign-document/0.1`, the versions those releases serve. The gateway reads keys through
`keys/list/0.4` and `keys/show/0.3`, and through `keys/list/0.2` and `keys/show/0.1` when the trust
agent refuses the newer version as `unsupportedVersion` or `unsupportedType`. An ML-DSA-87 key
needs a trust agent that serves `keys/create/0.3`, `keys/sign-jws/0.3`, `keys/sign-document/0.3`,
`keys/list/0.4` and `keys/show/0.3`, the first versions that list `mldsa87`; a conforming trust
agent refuses `mldsa87` at the older create and sign versions, leaves it out of older `keys/list`
pages and answers it absent at older `keys/show`. No released trust agent serves them yet.

### From the dashboard

1. **Connections → Verifiable Trust Agent → Add VTA** opens the connect wizard
   (`/connections/trust-agents/connect`). Enter a name, the trust agent's address and DID, and the
   context it granted, then **Create and pair**.
2. Run the printed `pnm acl create` command against the trust agent, as its administrator.
3. **Verify** checks the grant; a refusal shows its reason. An agent that cannot answer for now
   (not reached, or `408`, `429` or a `5xx`) leaves a connected connection connected; only a
   definite refusal degrades it.
4. **Complete** provisions the connection's signing key and offers **Use this agent for all
   signing**, pre-checked only while no default is stored. **Done** applies it.

Opening a revoked or degraded connection from its row shows its state and reason, with **Pair
again**; pairing it replaces the state and the agent DID it pinned, so it never starts unasked.

Settings → Security → Gateway signing then shows **Verifiable Trust Agent** with the connection.
To check it, issue a credential (`POST /v1/identity/issue` with a new `agent_identity.sub`): its
`kid` is the key the wizard provisioned and its `issuer` (the credential field, not `iss`) is the
context's DID. That endpoint is appliance-scoped, so a surface's own Signing key source does not
apply there; a surface's choice shows in the presentation it injects on a request, which needs an
Identity element that produces an identity and **Inject VP** on the Target.

### From the configuration file

For fleet or infrastructure-as-code installs, set the `[vta]` block (see
[`CONFIGURATION_REFERENCE.md`](CONFIGURATION_REFERENCE.md)):

```toml
[vta]
enabled = true
base_url = "https://vta.internal:8443"
vta_did  = "did:webvh:<scid>:vta.internal"
context_id = "ctx-gateway"
signing_key_id = "gateway-jwt"
signing_key_public = "z6Mk…"
auth_key_source = "file:///var/lib/agw/vta_control_key"

[[vta.retiring_keys]]
key_id = "gateway-jwt-previous"
public_key = "z6Mk…"
```

An enabled block missing `base_url`, `vta_did`, `context_id` or `signing_key_id`, a retiring key
naming the active key, or a quota with a zero window is a startup error, never a fallback to local
signing. On first boot the gateway logs the control DID to grant and, for a published one, the URL
it is served at. Make that URL reachable from the trust agent, run the grant, then check
`GET /v1/vta/status` (the resolution in use) and `GET /v1/key-management/inventory`. Setting
`enabled = false` returns to local signing; nothing is migrated or deleted, and the local key is
still published while a trust agent key is active.

### Rolling back

Returning to the gateway's own key is not a clean undo once agents were onboarded through a
trust agent: their keys exist only there, so they must be re-onboarded with new DIDs. Agents that
predate the connection are unaffected, and the gateway's own key was never deleted. The safe
order is: stop onboarding new agents, re-attest peer pairings, change the signer, then re-onboard
the agents created while connected.

### Troubleshooting

| Symptom | Cause |
| --- | --- |
| `proofInvalid` on pairing | The trust agent cannot resolve the control `did:webvh` (a private address, or the path not exposed). Development trust agents need `VTA_ALLOW_PRIVATE_ENDPOINTS=1` |
| Pairing verifies, then every signature fails | The grant lacks `sign-jws` or `sign-document`; `sign` substitutes for neither. Grant again with both |
| `context … has no DID, so it cannot sign as itself` | The gateway could not give the context a DID; check the grant carries `context-create` |
| A request answered `503` with `Caller identity could not be resolved`, or `503` `identity_did_failed`, and not sent to the Target | The trust agent the surface signs through cannot be used for the caller's DID or presentation: check it is reachable, the grant carries `sign-jws` and `sign-document`, and the connection is connected; the VP Audit Log records `caller_identity_unresolved` or `identity_presentation_unavailable` |
| `VTA refused context … a did:webvh (HTTP 403)` in the gateway log | The grant lacks `service-owner` or `context-did-create`, or the trust agent is 0.112.0, which has neither; see [Context DIDs](#context-dids) |
| `service-owner, context-did-create are not in this VTA's capability registry`, or `role initiator does not carry …`, when running the grant | The trust agent, or `pnm`, is too old for them; see [Context DIDs](#context-dids) for the grant each release takes |
| `this grant would narrow …` when running the grant | The entry holds `service-owner` from `did_webvh` contexts; narrow it as [The grant](#the-grant) says |
| `unknown capability context-create` when running the grant | `pnm` is older than 0.58.0, or the trust agent older than 0.79.0; upgrade both |
| `the trust agent does not serve keys/list/0.2 …; this gateway needs VTA 0.79.0 or later` in the gateway log, and the agent card answers `502` | The trust agent is older than the gateway supports; upgrade it |
| `the trust agent does not serve … ; the trust agent is newer than this gateway, so upgrade the gateway` in the gateway log | The trust agent no longer serves a task version this gateway sends; upgrade the gateway |
| `422 proofRequired` on a signing call | The request reached the trust agent without its control-key proof |
| `429 rate_limited` | The trust agent's authentication rate limit. The gateway honours `retryAfterSecs` and retries once |
| `401 unauthorized: token superseded` | Another process authenticated as the same control DID; give each its own control key |
| A surface's presentation is not signed | No identity was resolved (`inject_vp is enabled but no identity binding VP was produced` in the gateway log); **Inject VP** only injects a presentation once an Identity element produces one |
| `FjallError: Locked` on a trust agent CLI write | The trust agent holds a lock on its store while running; stop it first |

### Testing against a real trust agent

`make test-vta-live` builds `vta` from a `verifiable-trust-infrastructure` checkout (`VTA_REPO`,
by default `../verifiable-trust-infrastructure`, at whatever it has checked out), sets up a
throwaway trust agent on `VTA_PORT` (default `3300`), grants it the grant the gateway prints and a
`did:key` on the granted context, and runs the `vta::context_creator::live_tests` against it. When
the checkout has `context-did-create`, it then widens the grant as for `did_webvh` contexts and runs
the `did:webvh` rotation test of `vta::context_did::live_tests`. It removes the trust agent
afterwards. Check out the release under test, such as the oldest supported one
(`vta-service-v0.79.0`), to run them against it; `live_a_forged_log_entry_is_not_signed_by_the_update_key`
fails before 0.84.0, the first release that refuses that signature.

Three of these tests cover token signing with the gateway's grant alone: an internal Ed25519 key
signs a token whose `typ` is `oauth-wag+jwt` (a Workload Authorization Grant), an internal P-256
key signs the same token as ES256, and a header that names its own `alg` is refused. The gateway
does not issue this grant. It never creates a P-256 key or accepts an ES256 token from a trust
agent, so the two P-256 tests check the trust agent, not a path the gateway takes.

The ignored `live_*` tests under `src/vta/` run against a real trust agent, with
`VTA_LIVE_URL`, `VTA_LIVE_DID` and, for some, `VTA_LIVE_PARENT_CONTEXT` or
`VTA_LIVE_OPERATOR` set. Run them with `-- --ignored --test-threads=1`: they authenticate as the
same seeded control key, and a parallel run supersedes their sessions. A local trust agent for
them is built from `verifiable-trust-infrastructure` with
`cargo build -p vta-service --features webvh --bin vta` (building that target alone keeps test
features out of the binary), set up with `vta setup`, given a context, and granted the control
`did:key` of the fixed test seed with the command above. Use `http://127.0.0.1:3000`, not
`localhost`, so the gateway dials IPv4. A few tests also need the grant raised to `admin` while
staying scoped to one context, which each such test names.

## Limits

### On the trust agent

- **A missing access entry does not stop signing at once.** The trust agent's signing gates read
  the entry live but, when it is missing, fall back to the role in the caller's access token, so a
  revoked or swapped-away DID can keep signing until its token expires (up to 15 minutes). Treat a
  suspected leak as "revoke, then wait out the token".
- **A rotated control key's old session lives on for up to 15 minutes**, for the same reason.
  Rotation protects against old copies of the key (backups, snapshots), not against a session
  already open. After a rotation the trust agent also keeps accepting the old key for its DID cache
  time (`[did_cache] ttl_secs`, 60 seconds by default, 300 at most).
- **The control key stays on the gateway.** It is what authenticates to the trust agent, so a
  compromised gateway can still ask the trust agent to sign within its grant. The grant is
  bounded, revocable and every use is attributable.
- **A published control `did:webvh`'s next update key is on this host**, beside its log. Revoking
  the access entry ends access whatever the document says, so revoke and grant again rather than
  rotating after a compromise.
- **The gateway's own `proxy_did` next update key is on this host too**, beside its log in the
  issuer storage. Pre-rotation keeps a published key from rewriting the log, not a compromise of
  the host. A log the gateway published before pre-rotation keeps its issuer key as update key
  until its next entry. Nothing resolves that DID for a trust decision today; anything that starts
  to would re-arm the exposure.

### Connections and surfaces

- **An agent's own key stays where it was created.** A surface that signs through its own
  connection has its identity credential issued by that trust agent, but each agent's own key,
  and so the presentation it makes, stays with the signer it was onboarded under, so one request
  can touch two signers.
- **A custom connection's control key is rotated by hand only**, with no schedule, and one that
  authenticates as a `did:key` cannot be rotated without a new grant.
- **A local development gateway's published control DID names its TLS port**, which a trust agent
  resolving a `localhost` DID over plain `http` cannot reach; development connections use
  `"control_identity": "did_key"`.
- **No per-tenant default.** A signing key is chosen per surface, per issuer or gateway-wide.

### Publication

- **The token endpoint publishes one key set.** `/oauth2/jwks.json` serves the gateway-wide
  signer's keys (with a connection's retired keys), the gateway's own key, the `[vta]` key and the
  keys of the signer used before Gateway signing last changed, so a token a surface signs with
  another trust agent key may not verify through it; such a token verifies by resolving its
  `iss`. An earlier signer stays published, and token exchange accepts a token claiming its
  issuer DID, for 20 minutes after Gateway signing moved off it (the 15-minute longest access
  token lifetime plus clock leeway). That covers what is verified against this key set: access
  tokens, ID-JAGs and MCP access tokens. Agent identity credentials and payment receipts, which
  live longer, name the trust agent key's `did:key` or context DID as their issuer and verify by
  resolving it, so they do not depend on the window. An earlier signer is dropped at once, and for
  good, when its connection is deleted, disabled, revoked or pointed at another agent: the record
  keeps when it was last retired (`retired_at`), so enabling or pairing it again, even before
  anything read the history, does not bring its earlier keys back. A record that is stored but
  cannot be read leaves its signer out without forgetting it. So retiring an agent (move Gateway signing off
  it, then revoke it) stops the gateway trusting its key. The current signer is recorded the first
  time it resolves, and with the earlier signers (the connection each signed through and when it
  expires) kept in `appliance_signer_history.json` in the storage directory. So a change of
  Gateway signing made while the gateway was down, or before the new signer signed anything,
  still keeps the one it replaced, and the earlier signers stay published across a restart. A
  current signer that cannot be resolved, such as one whose trust agent is unreachable, stays
  published and its issuer DID accepted for 21 minutes after it last signed (the same 20 minutes
  plus the one minute to which when it last signed is saved), also across a restart, and is
  dropped at once when its connection is deleted, disabled or revoked. A key rotation that keeps
  the choice and changes the key refreshes the saved current signer at once. Each save re-reads
  the file and keeps what another node sharing the storage wrote to it.
- **The gateway's own key is published while it is in use.** Once Gateway signing is on a trust
  agent, `/oauth2/jwks.json` and token exchange self-trust include the gateway's own key and DID
  only while a token it signed may be outstanding: for 21 minutes after it last signed one (the
  20-minute window plus the minute between saves of its last use). Its last use is saved in the
  signer history when the key set or self-trust is next read (serving the JWKS, verifying a token,
  a token exchange), at most once a minute, so a restart right after a token was handed out, with
  no such read in between, forgets that use.
  A surface or issuer that chooses **Gateway secret** keeps it in use by signing with it, and it
  is published again before its first new token. A gateway that signs with its own key keeps it
  published as its current signer, so nothing changes for it. Credentials, presentations and
  receipts it signed name a DID and verify by resolving it, so they are not affected.
- **Context `did:webvh` logs hosted by the gateway are republished on the next signature.** After
  the trust agent's operator rotates a context's key, a verifier resolving the DID sees the
  previous key, which signed everything so far, until the gateway next signs as it. Hosting on the
  trust agent's webvh server has no such window.
- **The trust agent hosts only its own DID.** Context `did:webvh` logs are served by the gateway
  or by a webvh server registered on the trust agent.
- **Issuer records keep their private keys on the gateway's disk** and are not in the key
  inventory.

### Local signing

- **The gateway's own keys live in its files.** Local signing is one code path, not a custody
  improvement; a KMS or HSM would plug in behind the library's `Signer` trait.
- **Ed25519 credential proofs are `eddsa-rdfc-2022`** until every peer verifies `eddsa-jcs-2022`.
- **An existing gateway does not move to ML-DSA-87.** The algorithm is fixed when the identity
  is created: a gateway set to the other algorithm refuses to start, so switching takes a new
  gateway identity.
- **Agent presentations stay Ed25519.** The holder proof of a presentation is made with the
  agent's own key, which the gateway mints as Ed25519, so a presentation it signs locally is
  `eddsa-rdfc-2022` whichever key signs its credentials.
- **AP2 gateway presentations always sign locally**, even when a trust agent is chosen.

### Transports

- DIDComm needs an adapter over the mediator client. A `didcomm` connection can be created, but
  with no channel it fails closed when used.
- `[vta] expect_pcr0` is refused at startup: the gateway does not check a trust agent's enclave
  attestation.
