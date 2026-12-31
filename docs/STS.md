# Security Token Service (STS)

Revision-specific internals of the Agent Gateway Security Token Service
(RFC 8693 token exchange + ID-JAG). This documents the behavior of the
checked-out source.

`src/sts/` is an identity-native OAuth **token service**: it accepts a caller's
identity assertion, runs it through client and policy checks, and mints a
short-lived, audience-scoped token carrying an RFC 8693 delegation chain. The
pure, dependency-light core (URN vocabulary, request validation, `act`-chain
composition, ID-JAG build/validate) lives in `types.rs` / `errors.rs` /
`token_exchange.rs` / `id_jag.rs`; ports and Axum handlers in `handlers.rs`;
persistence in `store.rs`; admin CRUD in `admin.rs`; a client-side helper in
`client.rs`.

## Endpoints

Built by `build_sts_router`, merged into the identity API in
`src/identity/router.rs`. `/oauth2/` and `/api/oauth2/` are in
`PUBLIC_PATH_PREFIXES` in `src/auth_manager/middleware.rs` because the caller
authenticates as an OAuth client, not a dashboard session.

- `POST /oauth2/token` — RFC 8693 token exchange
  (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`) and RFC 7523
  ID-JAG redemption (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`).
- `GET /oauth2/jwks.json` — public keys for verifying issued tokens
  (`VCIssuer::signing_public_jwks`, strips the private `d`, `kid` defaults to
  `key-1`; a gateway whose identity is ML-DSA-87 publishes only its `AKP` key). `503` with
  `Retry-After` when the signer's keys cannot be read and no earlier key is published.
- `GET /.well-known/oauth-authorization-server` — RFC 8414 metadata;
  `token_endpoint` / `jwks_uri` are returned as absolute URLs. The base is
  resolved in precedence order: **(1) the gateway's configured public origin** —
  the first inbound listener `external_urls` entry, threaded into
  `StsConfig.public_base_url` (`compose_configured_base` keeps only its
  scheme+authority and appends the request mount prefix such as `/api`) — then
  **(2) request-derived** host/scheme (`metadata_base_url`), then **(3) relative
  paths** when neither yields a host. The configured origin is primary because
  behind a terminating HTTP proxy/tunnel the request carries neither the public
  host (`Host` is the internal `127.0.0.1:PORT`) nor the public scheme (the local
  hop is plain HTTP), and the tunnel may drop forwarding headers. The
  request-derived fallback reads forwarding headers only from a connecting peer
  in `client_ip.trusted_proxies`, which the client IP layer marks with
  `FromTrustedProxy`, so discovery and the throttle use the same list after a
  reload: host prefers
  `X-Forwarded-Host` (first comma-separated entry), then RFC 7239 `Forwarded
  host=`, else `Host`; scheme prefers `X-Forwarded-Proto`, then `Forwarded
  proto=`, else `https`. Any other caller's forwarding headers are ignored, so
  it gets its own `Host` and `https`. Deployments with no inbound
  `external_urls` and no trusted proxy behave as `Host`-derived.

## Token types

In `types.rs`, subject/actor/requested URNs — JWT
(`urn:ietf:params:oauth:token-type:jwt`), ID-JAG
(`urn:ietf:params:oauth:token-type:id-jag`,
`draft-ietf-oauth-identity-assertion-authz-grant`), and the Affinidi extension
VP (`urn:affinidi:params:oauth:token-type:vp`).

- **Subject verification**: a JWT/ID-token is verified via a `jwt_bearer`
  strategy whose `expected_issuer` is the token's `iss`
  (`JwtBearerSubjectVerifier`), chosen for the authenticated client's tenant
  (`strategies_for_client`): the tenant's own strategies for that issuer or, when
  it has none, the appliance-global ones. An appliance-global client uses only
  appliance-global strategies, so a tenant's strategy can never shadow another
  tenant's issuer or the appliance's. The token is accepted when any of those
  strategies verifies it. The jwt-bearer grant therefore authenticates the client
  before it verifies the assertion. A token whose `iss` is this gateway is
  verified against the gateway's own JWKS. Verification itself checks no
  audience; the grant checks it afterwards: a redeemed ID-JAG's `aud` must be
  this gateway (`validate_id_jag`), and a token-exchange subject token's `aud`
  is checked against the client's `allowed_subject_audiences` (opt-in, see
  below). A VP is
  verified via `VCIssuer::verify_agent_presentation_full` (`VcIssuerVpVerifier`),
  which refuses, with `invalid_grant`, a proof that outlives the 5 minute VP
  lifetime (including a `created`-to-`expires` span over 7 minutes or a
  `created` more than 2 minutes ahead) and one whose `domain` is
  `urn:affinidi:audit-only` (see
  [Who an identity presentation is for](SOURCE_AUTH.md#who-an-identity-presentation-is-for)),
  and the exchanged token's subject becomes the cryptographically-proven
  credential-subject DID. The VP's proof `domain` must name this gateway: its DID, the `id` of
  its stored DID document, or one of the DIDs or http(s) origins that document also names it by
  (`alsoKnownAs`); a
  missing, empty, reserved-label (`urn:affinidi:audit-only` included) or other `domain` is
  `invalid_grant`. Any other verification failure is `invalid_grant` ("VP subject_token could not
  be verified"), its reason logged, not sent. A VP whose proof is in a format whose
  signature can be encoded another way is `invalid_grant` too, counted as `suite`; the accepted
  formats are listed under
  [Identity presentation receiver and single use](SOURCE_AUTH.md#identity-presentation-receiver-and-single-use).
  A VP is accepted once: a repeat is
  `invalid_grant` ("VP subject_token was already used"), a client over its limit
  (`presentation_replay.max_per_caller` VP proofs within 420 seconds, 25,000 by default) or a gateway
  that cannot record the VP gets `temporarily_unavailable` (`429` or `503`, with `Retry-After`:
  420 seconds for the client limit, 540 when the record has no room for the token exchange (past
  its reservation, a tenth of the total, with no shared room left), 5 when it cannot record), and
  the refusals are
  logged and counted only (see
  [Identity presentation receiver and single use](SOURCE_AUTH.md#identity-presentation-receiver-and-single-use)).
  Each proof in the VP must be signed with a key its
  signer's DID document lists under the proof's purpose (`assertionMethod` for a
  credential, `assertionMethod` or `authentication` for the presentation); a VP
  that breaks this is refused like one with a bad signature (see
  [Peer issuer DIDs](FABRIC.md#peer-issuer-dids)).
- **Issued tokens** are EdDSA-signed via `VCIssuer::sign_jwt_with_gateway_key`, which signs through the VTA signing library (see [Local signing](TRUST_AGENT_SIGNING.md#local-signing)),
  or, through a trust agent, under the algorithm of its key: `ML-DSA-87` for an ML-DSA-87 key
  (see [ML-DSA-87 token keys](TRUST_AGENT_SIGNING.md#ml-dsa-87-token-keys)),
  verifiable by resolving the gateway DID document or the JWKS endpoint. An
  issued **ID-JAG additionally carries the explicit JOSE `typ:
  oauth-id-jag+jwt` header** (`ID_JAG_JWT_TYP`, via
  `sign_jwt_with_gateway_key_typ`; RFC 8725 explicit typing) so redemption can
  reject a plain access/ID token presented in its place.

## Delegation

Delegation is an RFC 8693 §4.1 nested `act` chain, delegation-by-default: the
authenticated `client_id` becomes the implicit actor unless the managed
connection sets `allow_impersonation`; an explicit `actor_token` (with
`actor_token_type`) overrides it.

**The delegation actor survives the ID-JAG round-trip.** `handle_token_exchange`
composes the `act` (`compose_delegation_chain(subject_act, actor_sub)`) and
**embeds it in the issued ID-JAG** (`IdJagParams.act` → `build_id_jag_claims`),
so the actor (an agent DID presented via `actor_token`, or the implicit client)
is carried by the grant rather than being a config-only / audit-only value. On
redemption, `handle_jwt_bearer` **preserves that `act` verbatim** into the
minted resource token (`AccessTokenParams.subject_act = id_jag.act`, `actor_sub
= None`) so `sub` = the user and `act` = the proven agent DID; the redeeming
OAuth client stays in the separate `client_id` claim (it is the same principal
as the agent — provably so, since redemption is client-bound — so it is **not**
nested as a second actor). A **legacy ID-JAG with no `act`** falls back to the
redeeming `client_id` as the implicit actor, so old grants redeem unchanged.
`IdJagClaims.act: Option<Value>` is extracted by `validate_id_jag`.

Every access token and ID-JAG also carries `connection_id`, the record id of the
managed connection it was minted for. Unlike `client_id`, which an administrator can
rename and which can be reused once its connection is deleted, the record id never
changes, so surfaces resolve a token's connection by it (see
[Tenant check of STS tokens](SOURCE_AUTH.md#tenant-check-of-sts-tokens)).

## Token-exchange order

In `handlers.rs`, `handle_token_exchange` runs: validate params → authenticate
client (missing/bad creds → `invalid_client`, 401) → subject-token-type
allowlist (`unauthorized_client`; a token whose JOSE `typ` is the ID-JAG media
type counts as `id-jag` whatever type the client declares) → verify subject
assertion + extract the subject (the value of the verifying strategy's
`principal_claim`, `sub` by default, or `sub` for the gateway's own tokens and a VP; an issuer
names callers by one claim in a tenant scope, so when the strategies for the issuer that the
client's tenant may use, its own or else the appliance-global ones, name different claims, the
assertion is refused with `invalid_grant` before any is tried) and `act` →
resolve actor, named the same way; a verified JWT subject or actor
the gateway signed itself (under its DID or the MCP issuer) is refused
(`reject_self_issued`, `invalid_request`) unless, on `/oauth2/token`, it is one
of the gateway's own access tokens (`typ: JWT`), so its ID-JAGs are consumed only
through `jwt-bearer` and its peer issuer attestations never become subjects →
enforce audience/resource against the allowlist (`invalid_target`; the gateway's
own issuer DID is always accepted, so self-audienced ID-JAG issuance needs no
allow-list entry) → narrow scopes → run the connection's Trust Check list →
authorize against gateway OPA policy (`unauthorized_client` on deny) → cap TTL,
never past a JWT subject's or actor's `exp` (`invalid_grant` once it has passed)
→ on `requested_token_type = id-jag`,
require `issue_id_jag` on the connection (`unauthorized_client`) and a non-empty
audience, then build + sign the ID-JAG (embedding the composed `act`). Errors
follow the OAuth model (`errors.rs`) and every response carries
`Cache-Control: no-store`.

```mermaid
flowchart TB
    subgraph CL["Client"]
        direction LR
        A[Validate parameters] --> B["Authenticate client<br/>fails: invalid_client, 401"] --> C["Check subject token type<br/>fails: unauthorized_client"]
    end
    subgraph SU["Subject"]
        direction LR
        D["Verify subject assertion,<br/>extract sub and act"] --> E[Resolve actor]
    end
    subgraph SC["Scope"]
        direction LR
        F["Check audience and resource<br/>fails: invalid_target"] --> G[Narrow scopes]
    end
    subgraph GT["Gates"]
        direction LR
        H["Run the connection's<br/>Trust Check list"] --> I["Gateway OPA<br/>deny: unauthorized_client"] --> J[Cap TTL]
    end
    subgraph IS["Issue"]
        direction LR
        K{ID-JAG requested?} -- no --> Z1["Mint token carrying<br/>the act chain"]
        K -- yes --> L["Require issue_id_jag and an audience<br/>fails: unauthorized_client"] --> Z2[Build and sign the ID-JAG]
    end
    CL --> SU --> SC --> GT --> IS
```

## ID-JAG redemption hardening

`handle_jwt_bearer` (RFC 7523 `jwt-bearer`): the assertion is
signature-verified — a **gateway-issued** ID-JAG (whose `iss` is the gateway's
own DID) is verified against the gateway's **own published JWKS automatically**
(`JwtBearerSubjectVerifier` synthesizes an in-memory `Static` self-trust
strategy from the published keys of `iss` when `iss` is the signing authority's issuer DID), so
loopback redemption where the issuer and the redeeming resource-AS are the same
gateway needs **no** operator-configured verification strategy for the gateway's
own DID. The same self-trust covers an `iss` that is an earlier issuer DID of this
gateway (a signer Gateway signing moved off within the last 20 minutes, or the current
signer while it cannot be resolved, each only while its trust agent connection is still in
use, the `[vta]` key, or the gateway's own key while a token it signed may be outstanding), a
`did:key` whose key the gateway publishes, and a `did:webvh` one of whose methods it publishes.
Each is verified only against the published keys of its `iss` (`CredentialAuthority::issuer_jwks_of`):
the gateway's own keys for the gateway DID (its Ed25519 key under its bare `kid` `key-1`, or
only its ML-DSA-87 key on an ML-DSA-87 identity), the
key a `did:key` is, and for a `did:webvh` the keys whose `kid` is one of its methods (`{iss}#…`).
A token signed by any other published key is refused with `invalid_grant`, so no signer's key,
such as a trust agent's, can sign as another signer's DID or as the gateway's. A token whose
`iss` is the MCP issuer profile's `issuer` is the exception: that issuer is not a DID and names
no key of its own, so it is verified against every key the gateway publishes, all of them its
own. When the
gateway's own keys cannot be read, the request answers `503` with `Retry-After`, as the JWKS does;
see [`TRUST_AGENT_SIGNING.md`](TRUST_AGENT_SIGNING.md#publication). Genuinely external issuers still resolve a configured strategy by `iss`
— then required to be an actual ID-JAG — explicit `typ: oauth-id-jag+jwt`
(`parse_jose_typ`), `aud` = this gateway, present `jti`, unexpired `exp`
(`validate_id_jag`, which **requires `jti`**). The grant's remaining lifetime
(`exp` minus now) may not exceed `sts.id_jag_max_lifetime_secs` in
`gateway.json` (1 to 3600, default 900); a longer-lived grant is refused with
`invalid_grant`. A value outside that range stops the gateway at startup.

- It is **bound to its `client_id`**: a different authenticated client cannot
  redeem it.
- It is **single-use**: redemption records the SHA-256 digest of the
  canonical (`iss`, `jti`) pair until the grant's `exp` in the gateway's
  single-use store (`src/storage/single_use.rs`, namespace `id-jag`), so the
  same `jti` from two issuers is two grants and a replay is refused within the
  validity window, after a restart too. The store is chosen by `gateway.json`
  `single_use_store`: this node's disk by default, or a DynamoDB table shared
  by every node (see
  [`CONFIGURATION_REFERENCE.md`](CONFIGURATION_REFERENCE.md#single-use-store)).
  The record is atomic per grant, so concurrent redemptions of one ID-JAG
  cannot both succeed. A store that cannot record the redemption fails closed:
  `server_error`, and no token is issued.
  `sts.replay_protection.backend` is still accepted but no longer used; any
  value other than `in_process` logs a startup warning.
- The grant is consumed only after every other check passes, so a benign failure
  (e.g. wrong audience) never burns a valid ID-JAG.
- The issued access token's scope is **ceilinged to the grant**: `ceiling_scopes`
  (`token_exchange.rs`) computes requested ∩ ID-JAG-scope, then the client
  allowlist narrows further, so redemption can never widen the authorization.
  The issued token's lifetime is also capped at the ID-JAG's `exp`
  (`invalid_grant` once it has passed), so exchanging and redeeming in turn
  cannot outlive the original assertion.

## Policy gate

In `src/sts/policy.rs`: before any token is minted — on **both** the
token-exchange and `jwt-bearer` paths, after subject/actor verification and
audience/scope resolution — the issuance is authorized against the **gateway OPA
policy** (the same `GatewayPolicyManager` engine that gates proxy traffic,
evaluated against the self-gateway id). Rego reads the request context under
`input.sts.*` (`grant`, `client_id`, `subject`, `actor`, `audience`, `scope`,
`requested_token_type`; built by `build_policy_input`). A policy deny →
`unauthorized_client` carrying the policy's `deny_reason` (logged once under
`sts_audit`); an unconfigured gateway policy (or no policy manager wired) allows
by default, so issuance still runs under the static managed-connection
allowlists. The evaluator is a port (`StsPolicyEvaluator`) so the handler flow
stays unit-testable; production wraps the manager via `GatewayPolicyEvaluator`,
wired in `build_sts_router` from `IdentityApiState.gateway_policy_manager`.

## Trust Check on issuance

In `src/sts/trust_check.rs`: an STS managed connection may carry a
`trust_check_list` — the same `TrustCheckElement` vocabulary an Agent Surface
uses on its caller leg (`StsClient.trust_check_list`, validated on the admin API
via the shared `validate_trust_check_list` — unique ids and per-element
`validate()`). Immediately **before** the policy gate, the list
is evaluated over TRQP via `run_trust_check_stage` (caller leg, over a
`TrqpListenerClient` scoped to the client's tenant, so a check naming another
tenant's trust registry answers as unreachable) and the verdict is merged into
the OPA input at `input.trust_check_results.caller[]`, so the gateway policy can allow/deny on a
recognition/authorization result. Element template strings resolve against the
issuance input (`{{ input.sts.* }}`). Like the proxy pipeline, the stage never
denies — OPA decides. The checker is a port (`StsTrustChecker`); production wraps
the trust-registry listener manager (`ListenerTrustChecker`, wired in
`build_sts_router` from `create_identity_api_router`'s
`trust_registry_listener_manager`), and when no manager is wired the list is
skipped (`DisabledTrustChecker`). A client's Trust Checks record and check their
`authority_source` on save as a surface's do, an Authority they name cannot be
deleted without force, and a check linked to an Authority that is gone fails with
`AUTHORITY_NOT_FOUND`; see
[_The authority of a Trust Check_](POLICY.md#the-authority-of-a-trust-check).

## Managed connections

The STS clients allowed to exchange tokens are `StsClient` records in
`FileSystemStsClientStore` at `<storage_base>/sts_clients`; the client secret is
resolved from the secrets store by reference and compared with
`constant_time_eq` (`StoreBackedClientRegistry`). A connection with **no
`client_secret_ref` is rejected at authentication (fail-closed)** — the token
endpoint has no alternative client-auth, so a secretless connection is treated as
misconfigured, not public.

Per-connection controls:

- `allowed_audiences` — when non-empty, the requested audience/resource must
  match an entry, else `invalid_target`. The gateway's own issuer DID is always
  accepted as an audience even when not listed, so ID-JAG issuance (whose `aud`
  is the gateway acting as Resource AS) needs no redundant self-allow-listing;
  genuinely external audiences still require an entry. On a connection that
  carries a `tenant_id`, the token endpoint refuses, with `invalid_target`,
  a resource served by a surface or standalone MCP Proxy of a tenant the
  connection **cannot** reference. This covers the base Access Point, enabled
  variants and their Transit Points. Create and update reject such an entry
  with `400` as early feedback. Minting checks again, so it also covers
  resources declared after the connection was saved and endpoints moved
  between tenants. A Resource Server accepts a token on issuer, audience and
  scope alone, so without this a tenant could mint tokens another tenant's
  endpoint would take. A declaration counts only when its endpoint serves it:
  a public origin of the endpoint's listener plus its own path, whatever the
  endpoint's status. So declaring another tenant's URL never blocks that
  tenant. Saving a surface or Proxy with such a declaration is refused (see
  `docs/MCP_METADATA.md`). Entries that name no resource this appliance serves
  are third-party audiences and are not restricted, so a connection can still
  be created before the surface it will target exists. Appliance-global
  connections are administrator-created and unrestricted. Ownership reads the
  network configuration loaded at startup, so restart after changing listener
  `external_urls`. Every grant runs this ownership check: token exchange,
  ID-JAG issuance and jwt-bearer redemption, whether `allowed_audiences` is
  empty or lists the resource.
  JWT Bearer audiences, static ones and surface agent DIDs alike, are not
  owned: nothing shows that a surface serves a string it names, and surfaces
  of several tenants may share one managed DID, so owning them would let one
  tenant block another's minting. A token minted for one is refused where it
  is used instead (see [Tenant check of STS tokens](SOURCE_AUTH.md#tenant-check-of-sts-tokens)).
- `allowed_scopes`
- `allowed_subject_token_types` — matched against the declared
  `subject_token_type`, except that an ID-JAG-typed token counts as `id-jag`.
- `allowed_subject_audiences` — opt-in; when non-empty, a JWT subject token's
  `aud` must include one, else `invalid_grant`. VP subjects are exempt: a VP's proof `domain`
  must name this gateway instead.
- `max_ttl_secs`
- `issue_id_jag`
- `allow_impersonation`

CRUD is `/v1/sts/clients` (admin-only, RBAC `StsClientsView/Edit/Delete` in
`src/rbac/mod.rs`) via `create_sts_client_router`.

## Workload Authorization Grants

The MCP issuer (`sts.mcp_issuer`, see
[MCP Resource Authorization](MCP_METADATA.md#mcp-resource-authorization)) also accepts
Workload Authorization Grants (`draft-carleton-workload-authz-grant-02`, an exploratory
individual draft), in `src/sts/workload_grant.rs`. An agent platform, the workload issuer,
signs a short-lived JWT whose JOSE `typ` is `oauth-wag+jwt` naming one of its agents in `sub`. The
agent posts it to the MCP issuer's token endpoint with
`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, the grant in `assertion` and the
MCP Access Point in `resource`, and authenticates no client: a grant sent with a client secret
or an `Authorization` header is refused with `invalid_request`, and a `client_id` alone is
ignored. `/oauth2/token` does not accept grants. While grants are turned on, the MCP issuer's metadata lists
`urn:ietf:params:oauth:grant-profile:wag` in `authorization_grant_profiles_supported`.

Grants are turned on by the `workload_authorization_grants` feature flag (Settings › Admin ›
Feature Flags), default off and read from the system settings on every request
(`grants_enabled`). While it is off, the token endpoint routes every `jwt-bearer` request as it
did before grants existed (a grant, with no client authentication, is `401 invalid_client`), the
MCP issuer's metadata does not list the grant profile, and the tokens already issued for grants
reach no surface, so turning it off acts at once. Workload issuers stay stored, and the
`/v1/sts/workload-issuers` API keeps working, so registrations can be prepared before the flag is
turned on.

A `jwt-bearer` request at the MCP issuer is checked as a grant when its assertion's `typ` is
`oauth-wag+jwt`, compared as a media type, and also when the request authenticates no client and
the assertion is not typed as an ID-JAG, since redeeming an ID-JAG always authenticates a client.
The checks run in this order:

1. **Issuer.** `resource` must be a canonical https URL (`invalid_target`). The grant's `iss`,
   compared exactly, the registration's required claim, when it has one, and a `resource` its
   `allowed_resources` lists pick the one workload issuer the grant belongs to. A tenant's
   workload issuer is left out once another tenant serves the `resource`.
2. **Signature.** Only the keys that workload issuer lists verify the grant (its `jwks_source`,
   static or a fetched `jwks_uri`, through the JWT verifier caller authentication uses, with its
   60 second leeway on `exp` and `nbf`), and its `aud` must be the MCP issuer alone, as a string
   or a one-item array.
3. **Type and claims.** A grant whose header has no `typ`, or `typ: JWT`, is accepted only from a
   workload issuer with `accept_untyped_grants`, and one typed as any other kind of token never
   is. It needs `sub`, `jti`, `iat` (no more than 60 seconds ahead) and an `exp` no further away
   than `sts.id_jag_max_lifetime_secs` (900 seconds by default), and must still carry the
   required claim.

Until the signature is verified, every refusal the registrations decide is the same
`invalid_grant`: an unregistered issuer, a claim or `resource` no registration accepts, two that
accept it, and a signature, `aud`, `exp` or `nbf` that fails. So a caller without a grant the
platform signed cannot learn which platforms are registered from the answer, though response
times can differ. The log says which it was.

4. **Scope.** A requested `scope` must be within the grant's `scope`, when it has one, and the
   workload issuer's `allowed_scopes` (`invalid_scope`). Without one, the token gets the grant's
   scopes the issuer allows, or every scope the issuer allows when the grant has none.
5. **Policy.** The gateway policy decides, as for every issuance, with `input.sts.grant` set to
   `workload_authorization_grant`, `input.sts.client_id` `null`, and
   `input.sts.workload` holding the workload issuer's `issuer_id`, the grant's `iss` and `sub`,
   and its `claims` without `nickname`, which never decides access. A deny is `invalid_grant`
   with the policy's `deny_reason`, since there is no client to be unauthorized.
6. **Once.** A grant already recorded as redeemed is `invalid_grant`, read before a token is
   signed, so a replay costs no signature. That read only saves a signature: a store that cannot
   be read (a DynamoDB table without `dynamodb:GetItem`, for example) logs a warning and leaves
   the decision to the record below. The token is then signed, and only once it is the
   grant recorded as redeemed under its `iss`, `sub` and `jti`, so it is spent whichever
   registration matched it, in the MCP replay store
   (`sts.mcp_replay`), in its own namespace (`workload-grant`, or the `StsWorkloadGrant` item
   type on DynamoDB), until 60 seconds after its `exp`. That record is atomic: of two
   redemptions at once, one gets the token and the other `invalid_grant`, its signed token
   discarded. A grant refused earlier, or whose token could not be signed (a trust agent that
   cannot be reached, for example), is not recorded and can be presented again. A record that
   fails is `server_error`, and no token is returned.

The issued `at+jwt` names the MCP issuer as `iss` and the resource as `aud`. Its `sub` is
`urn:affinidi:mcp:workload:` and the SHA-256 of the JCS array `[tenant, iss, sub, claim]`, where
`tenant` is the workload issuer's owning tenant and `claim` is `[name, value]` of its required
claim, each `null` when it has none. No user subject has that prefix (a user's is
`urn:affinidi:mcp:subject:`), so whoever registers a workload issuer cannot sign a grant that
reaches a user's consents or delegated credentials, even for the issuer and `sub` of that user's
identity provider. Agents of two tenants, or of two platforms sharing one issuer, never share a
subject, and an issuer deleted and registered again by the same tenant names its agents as before.
It carries the grant's own `iss` and `sub` in `workload`, and
`workload_issuer_id` in place of `connection_id`: an MCP Access Point accepts the token only
while that workload issuer exists and its tenant may reach the Access Point, as for an STS
client's token (see [Tenant check of STS tokens](SOURCE_AUTH.md#tenant-check-of-sts-tokens)).
It has no `client_id` and no `act`. An MCP Access Point whose inbound identity is `from_jwt_claim`
with `claim: "sub"` gives each agent a DID of its own from that subject (see
[`from_jwt_claim`](SOURCE_AUTH.md#from_jwt_claim)). Its lifetime is the STS default (300 seconds), capped by the
workload issuer's `max_ttl_secs` and the STS maximum, and is not cut to the grant's `exp`: a
grant may live 45 seconds and its agent still needs a usable token. No refresh token is issued.

Each refusal's `error_description` says who must act, except a gateway policy deny, which carries
the policy's own reason; no `error_uri` is sent. The gateway logs
each refusal at `info` (`sts_audit`) with the error and the grant's unverified `iss`, `sub` and
`jti`, never the grant.

A grant names no client, so the token endpoint throttle counts it by source alone, and only
while `failed_attempts_only` is `false`. A refused grant is not a failed client authentication: a
grant's signature cannot be guessed as a client secret can, and a platform's agents often reach
the gateway from a few shared addresses, so counting refusals would let one agent lock the
others out.

### Workload issuers

A workload issuer (`src/sts/workload_issuers.rs`) is one registered agent platform, stored in
`<storage_base>/sts_workload_issuers` and managed through `/v1/sts/workload-issuers` with the
`workload_issuers.*` permissions (see [`RBAC.md`](RBAC.md#workload-issuers)):

```json
{
  "name": "Claude Managed Agents",
  "issuer": "https://identity.anthropic.com/issuers/iss_abc",
  "jwks_source": { "type": "remote", "jwks_uri": "https://identity.anthropic.com/issuers/iss_abc/jwks.json" },
  "allowed_resources": ["https://gateway.example/mcp/alpha"],
  "allowed_scopes": ["tickets:read"],
  "max_ttl_secs": 300
}
```

- `issuer` is a canonical https URL; `jwks_source` is `static` with at least one key, or
  `remote` with an https `jwks_uri`, vetted on save as a JWT verification strategy's is.
- `required_claim` (`{ "name": "tenant", "value": "org_1" }`) picks out one customer of an
  issuer several share, such as Claude Tag's `https://identity.anthropic.com/agents`; without
  it, every grant the issuer signs is accepted. It cannot name `iss`, `sub`, `aud`, `exp`,
  `iat`, `nbf`, `jti`, `scope` or `nickname`.
- `accept_untyped_grants` (default `false`) accepts this issuer's grants whose header has no
  `typ` or `typ: JWT`, for a platform that does not type its grants as the draft requires, such
  as Claude Tag, whose documentation names no `typ`. Explicit typing stops a token the platform
  signed for another purpose from being presented as a grant; without it, the grant's `aud`,
  which must name this MCP issuer alone, does that job, along with single use and a limit on the
  grant's whole lifetime: an untyped grant whose `exp` is more than
  `sts.id_jag_max_lifetime_secs` after its `iat` is refused. A `typ` that is not a string counts
  as another kind of token and is refused.
  Turn it on only for a platform whose issuer signs nothing but agent tokens.
- `allowed_resources` lists 1 to 64 canonical https resources; a tenant's workload issuer cannot
  list one another tenant serves. `allowed_scopes` lists up to 128 scopes.
- Two workload issuers that could accept the same token request cannot both be saved (`409`).
  One whose tenant can no longer reach the shared resource does not count.
  One issuer URL may be registered more than once when the registrations list no resource in
  common, or every one of them requires the same claim with a different value. A request is
  matched by the grant's issuer, its required claim and the `resource` asked for, so tenants
  register a shared platform for their own resources without seeing each other. Registrations
  that share a resource, such as one no tenant owns, still need the claim.
- A workload issuer has no secret, and nothing authenticates as it. Deleting it refuses its
  agents' grants at once and the tokens already issued for them wherever they are presented.

## Token-endpoint throttle

In `src/sts/throttle.rs`: `POST /oauth2/token` is rate-limited per client id from
each source, and per source. The source is the caller's IP as
`src/source_auth/client_ip.rs` resolves it, so `X-Forwarded-For` and `Forwarded`
count only from `client_ip.trusted_proxies`, and an IPv6 address counts by its
/64, since one host usually holds the whole /64. Without a resolved source (a
server not built with `ConnectInfo`) a client id is counted on its own and there
is no ip key. Counting a client id per source means failed attempts from one
source, even with a known client id, never lock that client out for its other
sources; the flip side is that `per_client` no longer bounds guessing one client's
secret from many sources, so give each client a long random secret. Behind a load
balancer that is not in `client_ip.trusted_proxies`, every caller it forwards is
one source and shares both limits, so a burst of failed client logins through it
locks every client out for `lockout_secs`; a lockout of a caller that no trusted
proxy forwarded logs a `WARN` naming `client_ip.trusted_proxies`.
Every value comes from `gateway.json` (`sts.token_endpoint_throttle`: `enabled`,
`failed_attempts_only`, `per_client` / `per_ip` each `{requests, window_secs}`,
`lockout_secs`) — nothing is hardcoded.
A caller over its window limit is locked out for `lockout_secs` and receives
`429 Too Many Requests` with `Retry-After` + `Cache-Control: no-store` **before**
any dispatch (the token-exchange metric increments `result=denied` for that
grant). With `failed_attempts_only=true` only `invalid_client` rejections (bad
or missing client credentials) count toward the limit; otherwise every request
counts. `TokenEndpointThrottle` is a `DashMap` of per-key windows
(`from_config` / `retry_after` / `record`) with opportunistic pruning. Enabled by
default with conservative limits; `enabled=false` disables it entirely. SAML and
CLI login reuse the type through `per_client_ip` and `record_client_attempt`,
which limit client IPs only (resolved from the connection by
`src/source_auth/client_ip.rs`, IPv6 counted by /64). They track about 10,000 IPs
and, while that many are active, refuse a new IP until a slot frees up.

## Observability

One `agent_gateway_sts_token_exchange_total{grant,result}` Prometheus counter per
issuance (`grant ∈ token_exchange|jwt_bearer|other`; `result = denied` for any
client-side rejection — bad client, target/scope/grant denial, a client over its
limit (`429`) — and `error` for a server fault or a gateway-side unavailability
(`503`, such as a replay record that cannot record); `track_sts_token_exchange`, which also observes the
`agent_gateway_sts_token_exchange_duration_seconds{grant}` latency histogram)
plus one structured `sts_audit` event per mint (`emit_issuance_audit`: client,
subject, audience, issued token type, scope, actor, jti). A `server_error`
**never leaks internal detail to the client body** (`StsError::client_description`
returns a generic message; the detail is logged server-side under `sts_audit`).

## Dashboard

![The STS Clients tab of the Credentials page, listing one client with its audiences, scopes, and enabled ID-JAG, delegation, and secret options](assets/diagrams/screenshot-sts-clients.jpg)


In `www/default`: an "STS Clients" tab on the Credentials page plus a
create/edit page manage the connections, admin-gated by the `sts_clients.*`
permissions. The tab and page use the operator-facing term **"STS client"** (the
routes `/sts-clients`, the API `/api/v1/sts/clients`, and the `sts_clients.*`
permissions are unchanged). The create/edit page exposes the client id, secret
reference (required — a tag-filtered dropdown of Secrets-store entries,
defaulting to those tagged `sts` with a toggle to show all, reusing the shared
`SecretSelector`), allowed audiences/scopes/subject-token-types,
`allowed_subject_audiences`, the TTL cap, and the ID-JAG / impersonation toggles.
The same page's **Workload Issuers** tab lists the workload issuers and opens an editor for
one (`/workload-issuers/new`, `/workload-issuers/:id`), gated by the `workload_issuers.*`
permissions and shown only while the `workload_authorization_grants` feature flag is on; it offers as resources the ones the surfaces' MCP Access Points and Transit Points
declare. The Surface Builder's **Gateway Tokens (STS/WAG)** element protects an MCP Access Point
with the MCP issuer (`mcp_http.authorization`): its resource is the URL an STS client's
`allowed_audiences` or a workload issuer's `allowed_resources` lists, its panel shows which of
them may get a token, and the arrow it docks on takes it or a Caller Context, not both. The dashboard's permission gating depends on `GET /v1/permissions` enumerating
`sts_clients.view/edit/delete` (in `src/auth_manager/permissions.rs`) — a new
`Feature` must be added there as well as to the RBAC defaults, or the tab stays
hidden even for administrators.

## Tests

Pure and handler unit tests inline in `src/sts/*` (including redemption
hardening — single-use replay, client-binding, explicit typing, scope ceiling —
in `src/sts/handlers.rs::tests`, `src/sts/replay.rs::tests` (also the pluggable
replay-backend registry), and `src/sts/throttle.rs::tests` (the configurable
per-client / per-ip token-endpoint throttle)). Black-box BDD coverage in
`tests/features/surface/sts_token_exchange.feature` (10 scenarios driving a real
gateway through `POST /oauth2/token` — token exchange, ID-JAG issuance, and the
`jwt-bearer` redemption leg with single-use / client-binding / scope-ceiling /
fail-closed-client assertions; steps in `tests/surface_bdd/steps/sts.rs`).

## Known limitations

- **Client-side external STS is not wired to a provider grant type.** `client.rs`
  provides a token-exchange helper to consume an _external_ STS (e.g. Okta/Entra
  XAA) on an outbound leg. It is reusable but not yet connected to a provider
  grant type.
- **No dashboard editor for `trust_check_list`.** A client's `trust_check_list`
  is configured via the JSON API only.
- **Workload issuers cannot be moved to another tenant,** and have no Trust Check list. Delete
  one and create it again under the other tenant: the tokens issued for the old record stop
  being accepted, and its agents get new ones from their next grant.
- **A workload issuer's keys come from a static key set or a `jwks_uri`.** The gateway does not
  find them through the issuer's own metadata; give the `jwks_uri` that metadata names.
