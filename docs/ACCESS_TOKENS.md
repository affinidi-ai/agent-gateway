# Management Access Tokens and Tenant Ownership

Revision-specific internals of management personal access tokens (PATs) and
tenant ownership of management records. This documents the behavior of the
checked-out source. See
[`RBAC.md`](RBAC.md) for management RBAC enforcement and the permissions
response contract.

## Token contract

`src/access_tokens/` implements management PATs using a canonical
management-token contract: `agpat_` plus 32 random base64url bytes, `agat_`
record IDs, SHA-256 hash-only persistence, O(1) active-hash lookup, optional
immutable expiry, 60-second `last_used_at` write coalescing, immutable
user/expiry, and idempotent DELETE revocation. Per-token mutation locks serialize
update/revoke/rotate/usage writes so a stale usage write cannot undo revocation; revoked
hashes are removed from the authentication index. Create accepts only exact
RFC 3339 `expires_at`, bounded to the future and at most 3650 days; omission means
never, and the removed `expires_in_days` field is rejected so affected clients
must calculate an exact timestamp and reissue their tokens.

`POST /api/v1/access-tokens/{id}/rotate` (gated by `access_tokens.edit`) replaces the
secret of an active token in place and returns the new `token` once, in the create
response shape with status `200`. The record keeps its id, name, scopes, resource
scope, expiry, `parent_token_id`, and `delegation_depth`, so descendants keep working;
the old hash leaves the authentication index immediately and only the new hash is
persisted. The record tracks `rotation_generation`, `rotated_at`, and `rotated_by`,
and `last_used_at` resets. Rotation returns `409` for a revoked or expired token, a
token whose lineage is no longer valid, or a concurrent rotation that lost the race.
Rotating returns a working secret that authenticates as the token's owner. Any caller with
`access_tokens.edit` (administrator by default) may rotate a token they own. Rotating a token
owned by another user also requires the `Administrator` role, even when `rbac.json` grants
`access_tokens.edit` to a lower role, and the new secret acts as that owner; otherwise the
request is refused with `403`. A PAT caller can rotate only itself and its descendants, never
with a resource-scoped PAT. On rotate, update, and revoke, a PAT caller gets `403` for any
token id it does not control, including an id that does not exist, so it cannot probe which ids
exist; `404` for an unknown id is returned only to session callers.
`GET /api/v1/access-tokens/{id}` returns `404` to a PAT caller in both cases. The access-token
routes are not a resource-scoped path family, so a PAT with a `resource_pattern` is refused
with `403` by the authentication middleware before the rotate handler runs; only a PAT scoped
by `required_headers` alone reaches the handler's refusal. Rotation is appliance-wide and is
not limited by tenant. Responses that carry a secret are sent with `Cache-Control: no-store`.

Each rotation is emitted as a structured log event on the `audit` tracing target
(`access_token.rotated`, with the token id, owner, caller, auth method, and
`rotated_for_other_user`, logged at `warn` when the caller is not the owner). A rotation
refused by the handler is emitted as `access_token.rotate_denied` with the token id, caller,
auth method, status, and reason, but not the owner: a request with no authenticated caller
(`401`), a non-administrator rotating another user's token, a PAT caller rotating a token
id outside its lineage (including an unknown id) or using a PAT scoped by `required_headers`
alone (`403`), a session caller naming an unknown token id (`404`), and a revoked, expired,
inactive-lineage, or concurrently rotated token (`409`). A rotation that fails because the
caller cannot be loaded or the token cannot be saved is also emitted as
`access_token.rotate_denied` with status `500`; the error detail is logged only on the default
target. Requests refused before the handler runs emit no rotation event: the
`access_tokens.edit` route check and any refusal by the authentication middleware, for example
a missing or invalid credential, the `403` it returns to a PAT with a `resource_pattern`, a
required header that does not match, or Terms the token owner has not accepted. These events
are not stored in the delegation audit store or forwarded to Governance Audit integrations, so
operators should ship the `audit` target off the appliance
(see [`OBSERVABILITY.md`](OBSERVABILITY.md#access-token-rotation-events)). `rotated_by`,
`rotated_at`, and `rotation_generation` are returned to anyone with `access_tokens.view`.

A token authenticates only while its owner is approved. Deleting a user
(`DELETE /api/v1/users/{id}`) revokes every token bound to them and every token for another
owner, such as a service account, whose secret they last received, with the tokens delegated
from those. That is the person who created the token, or who rotated it if it was rotated: a
token someone else rotated keeps working, and one the deleted person rotated is revoked. A
service account's token the deleted person holds stops working, so another administrator
creates or rotates one. When the tokens cannot be revoked the delete answers `500` and changes
nothing. The tokens are revoked before the user record is written, so a deleted user never keeps
a working token: a delete that fails after revoking them, because the user record cannot be
written, answers `500` and leaves the tokens revoked and the user in place, and retrying the
delete completes it. Restoring the kept record of a deleted OIDC or SAML user revokes any token still
bound to them and ends their earlier sessions, so none comes back (see
[Deleting an OIDC or SAML user](CONFIGURATION_REFERENCE.md#deleting-an-oidc-or-saml-user)).

Operator advice:

- Keep `access_tokens.edit` administrator-only. A lower role granted it can rotate its own
  tokens but not another user's.
- On a suspected leak, revoke the parent token instead of rotating it. Revoke cascades to
  descendants, while rotation does not touch them.
- Before deleting a person, have an administrator rotate the service account tokens whose
  secret that person created or last rotated, and hand the new secrets to the services, since
  the delete revokes those tokens.

## Feature scopes

A token created with `scopes` acts with the permissions that are both in its owner's role and
among those scopes. A token created without `scopes` acts with its owner's full role.

The authentication middleware refuses a token with explicit scopes with `403` on any management
route that none of its scopes covers, before the route runs. Deny is the default: the permissions
that cover each route behind the session guard are listed in
[`route_scopes.rs`](../src/auth_manager/route_scopes.rs), and a route that is not listed is
refused to every token with explicit scopes. Most routes are covered by the permission they
already check. Two routes describe only the calling token and are reached whatever its scopes:
`GET /api/v1/token-info` and `GET /api/v1/permissions`. `HEAD` is answered like `GET`. A method
the route does not serve is answered `405` with an `Allow` header, as for any caller. A request
that matches no route is answered `404` by the middleware itself, so no fallback behind the guard
runs for a token with explicit scopes. A token without explicit scopes and a dashboard session are
not affected, and a token's resource pattern and required headers still apply as before.

Routes a signed-in operator reaches without any permission are covered for a scoped token by the
permission that names their area:

| Permission | Routes |
| --- | --- |
| `dashboard.view` | `GET /api/v1/dashboard/stats`, `/delta`, `/surface/{id}/metrics`, `/surface/{id}/ucp-operations`, `/metrics/hierarchical`, `/system-metrics` |
| `settings.view` | `GET /api/v1/settings`, `/api/v1/settings/audit-events`, `/api/v1/config/surface-routing`, `/api/v1/config/x402`, `/api/v1/config/networking` |
| `metrics.view` | `GET /api/v1/metrics/otlp-status` |
| `surfaces.edit` | `POST /api/v1/surfaces/validate-policy` |
| `surfaces.view` | `GET /api/v1/trust-check/predefined-queries` |
| `issuers.view`, `issuers.edit` or `issuers.delete` | any method on the legacy `/api/v1/departments` and `/api/v1/departments/{id}` redirects |
| `issuers.edit` | any method on `/api/v1/departments/{id}/register-trust-registry` and `/api/v1/admin/departments/migrate-to-webvh` |
| `trust_registries.view` | `GET /api/trust-registries/{tr_id}/did.json`, `/did.jsonl`, `/did-witness.json` |

No permission names the area of these routes, so no scope covers them and a token with explicit
scopes is always refused there: `GET /api/v1/identity/did-document`,
`GET /api/v1/identities/by-hash/{identity_hash}/rotations`, `GET` and `PUT /api/v1/profile`,
`POST /api/v1/profile/avatar`, `GET`, `POST` and `DELETE /api/v1/user-settings`,
`GET /api/v1/user-settings/overrides`, `GET /api/v1/terms/status`,
`POST /api/v1/terms/acceptances`, and `POST /api/v1/verify/{did}`. The routes on the caller's own
notifications answer only a session, so no scope covers them either: `GET` and
`POST /api/v1/notifications`, `GET`, `PUT` and `DELETE /api/v1/notifications/{id}`, and
`GET /api/v1/notifications/unread/count`.

Routes that authorize a session on its role only also need the permission among a scoped token's
scopes: `users.view`, `users.edit` or `users.delete` for `/api/v1/users` and `/api/v1/users/{id}`,
`settings.edit` for `POST` and `DELETE /api/v1/settings` and `POST /api/agents-api/v1/sign-jwt`,
and `storage.admin` for backup, restore, and storage export.

Each refusal is logged at `warn` as "Access token scopes do not cover the route" with the token id,
the method, and the route as registered (such as `/v1/surfaces/{surface_id}`), never the token,
and recorded like the middleware's other refusals. A new management route needs an entry in
`route_scopes.rs`: covered by a permission, listed in `CLOSED_TO_SCOPED_TOKENS`, or listed in
`SCOPED_TOKEN_ALLOWED_ROUTES` when it describes only the calling token. A test reads every
router's source and fails on a route behind the guard that has none of them, on an entry for a
route no router registers, on an entry whose permission is not the one its route names where it is
registered, and on a route registered with a path it cannot read from the source, such as a
constant or a built string, unless that route is listed as public or mounted outside the guard.
Register a guarded route with a string literal path.

## Resource patterns and required headers

`required_headers` and `resource_pattern` retain the shared wire fields, but
Agent Gateway constrains their values: blank means appliance-wide; every nonblank
pattern must be `TENANT:${one-header}:<bounded-resource-selector>`, where every
selector alternative starts with a canonical resource kind. Static patterns,
repeated/multiple placeholders, bare `.*`, tenant-wide catch-alls, and unknown
resource kinds are rejected. The holder chooses the validated header value on
each request, so Agent Gateway requires an exact-literal header pattern for
single-tenant tokens: a broad/multi-valued selector is rejected at issue time and
fails closed with `403` at auth time unless the deployment configures
`tenancy.trusted_tenant_header` (header name + an explicit
`edge_strips_client_values` assertion) for a proxy that authenticates the caller
and overwrites/strips the header before it reaches the gateway. UUID-backed
resources are matched as `TENANT:<tenant>:<resource-kind>:<resource-id>`.

`delegation-vault` is a resource kind for the connect API and the grants by binding only:
`POST /api/v1/delegation-vault/connects`, `POST .../connects/{id}/complete`, and `GET` and
`DELETE /api/v1/delegation-vault/grants[/{id}]`. Their handlers enforce it, naming a binding's
grants by the surface they serve (`TENANT:<tenant>:delegation-vault:<surface id>`), and a
tenant's token reaches only its own tenant's surfaces. Starting and completing a connect, and
the report of a surface's grants, need the `delegation_vault.connect` feature scope, so a PAT
provisioned for the connect API needs no `delegation_vault.view`; removing grants needs
`delegation_vault.delete`. The removal routes refuse a resource-scoped token that names no
tenant, as the vault's other writes do: only an operator purges a grant it cannot read. The
vault's other routes (the agent-keyed tokens, the mass revoke and the delegation audit) are not
a resource-scoped family, and a PAT with a `resource_pattern` is still refused there for
anything but a read. Those reads show a tenant's token only its own tenant's agent-keyed tokens
and delegation audit records; see [Delegation vault tokens](#delegation-vault-tokens),
[Delegation audit records](#delegation-audit-records) and
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#the-connect-api).

Header validation patterns are fully anchored and must match the entire sample
value (`\d` matches one digit; use `\d{4}` for four).

## PAT-to-PAT delegation

PAT-to-PAT delegation carries additive `parent_token_id` / `delegation_depth`
lineage, is capped at three hops, and is serialized under a store-wide delegation
lock. Authentication walks the bounded lineage and fails closed on an inactive,
missing, cyclic, scope-inconsistent, or depth-inconsistent ancestor; revocation
cascades to every transitive descendant under the same lock, so child creation
cannot race an ancestor revoke. A PAT carrying a resource pattern or required
headers cannot create or edit PATs; only appliance-wide/coarse feature-scoped
PATs can delegate non-empty feature-scope subsets. PAT-authenticated
list/get/update/revoke/rotate operations are confined to the caller token and its
descendants, while interactive administrators retain appliance-wide token
administration. Records predating lineage remain backward-compatible roots.

```mermaid
flowchart LR
    R["Root PAT<br/>depth 0"] --> C1["Delegated PAT<br/>depth 1"] --> C2["Delegated PAT<br/>depth 2"] --> C3["Delegated PAT<br/>depth 3, the maximum"]
```

Revoking any token revokes everything to its right. Authenticating a token walks back to
the root and fails if any ancestor is inactive, missing, or inconsistent.

## Inspecting the calling token

`GET /api/v1/token-info` returns the `user_id`, `token_id`, and granted `scopes` of the PAT making the
call (`token_id` and `scopes` are `null` for a session login). A PAT's required headers (such as
`x-external-account`) are not evaluated on this route, so a tenant-scoped PAT can call it without
them. Authentication, revocation, the Terms check, and the broad-selector fail-closed check still
apply. See [`RBAC.md`](RBAC.md#token-info-endpoint) for the response shape.

## Tenant ownership

Tenant-owned top-level management records carry an optional `tenant_id`. Its absence
means appliance-global, for backward compatibility.

A tenant PAT sees same-tenant records plus global ones (except agent-keyed vault tokens and the
records of `/api/v1/delegation-audit` and `/v1/audit`, [below](#delegation-vault-tokens)).
The dashboard routes (`/v1/dashboard/*`, which carry every surface's metrics, identities and last
request bodies) and the identity routes (`/v1/identities*`) span every tenant, so they are read
only by a dashboard session or an access token with no tenant, resource pattern or required
headers. A tenant or resource-scoped token answers `404` on a read and `403` on a write; a token
scoped by required headers alone answers `403`, because the identity routes and every dashboard
handler check it themselves.

Dashboard sessions remain appliance-wide. A record that belongs to another tenant answers `404` on read and on every
write (update, delete, trigger, reconnect, retry and the other record actions), with the same
body as a missing record, so its ID cannot be probed. A record whose ID falls outside the PAT's
resource pattern answers `404` on read and `403` on write; secrets, certificates and API keys
answer `404` on both. An appliance-wide record the PAT can read answers `403` on those writes. For API keys and
Connection Points, the parent Agent Surface or Gateway decides which applies.

Some settings are reserved for appliance-wide callers even on records a scoped PAT may write. A
PAT with a tenant or a resource scope, whether a resource pattern or required headers alone, that
sets an A2A surface's `access_point.a2a.validation` to `"off"` gets `403`, unless the surface was
already `"off"`; it may choose any other level. See
[A2A surface settings](PROTOCOLS.md#a2a-surface-settings).

### What a tenant PAT may do with global records

| Record kind | Read and reference | Create, update, delete |
| --- | --- | --- |
| Policy definitions, Agent Surfaces, MCP Proxies, A2A Proxies | Yes | No, including surface `PATCH` and variant writes |
| `/v1/policy-assignments` | Yes | No |
| JWT verification strategies, Secrets, Certificates, Credential Providers, STS clients, Mediators, Authorities, Issuers, Trust Registries, Surface Templates | Yes | No, `403` on update and delete, issuer trust-registry registration retry, and trust registry reconnect and access check |
| API keys of a global Agent Surface | List and read | No, `403` on create, revoke, rotate, and delete |
| Appliance-wide Gateway records (peer gateways) | Yes | No, `403` on update, exposure, policy, delete, issuer, `POST /v1/gateways/{id}/approve`, and `POST /v1/gateways/{id}/didcomm/ml-kem` |
| Integrations, their endpoints and event sets (`/v1/integrations`) | No, `403` | No, `403`; integrations describe the whole appliance, so a tenant or resource-scoped PAT can neither read nor change them, and none can be given a tenant owner |
| Connection Points of an appliance-wide Gateway | List, read, metrics and messages | No, `403` on create, update, delete, exposed surfaces, use, reconnect, and marking or deleting messages. Connection Points are created only on the appliance's own Gateway, which is appliance-wide, so a tenant PAT cannot create Connection Points |

A tenant surface may reference an appliance-wide record in general, but it may not send the
appliance's own credential upstream, with three exceptions (see
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#tenant-isolation-on-a-surfaces-upstream-legs)):
an appliance-wide A2A Proxy that an operator published, which a tenant surface uses with that
proxy's own shared appliance-wide Direct Line secret in both modes; a stored appliance-wide
reference kept in the default `warn` mode while its destination is unchanged (below); and an
appliance-wide `oauth2_authorization_code` provider without an `issuer`, whose gateway client ID
and client secret go only to that provider's own authorization and token endpoints for the code
exchange and refresh. An appliance-wide secret used as
`static_secret` Target authentication or named by a `$SECRET:<id>` value in custom metadata
(the Target's `custom_metadata` and `response_custom_metadata`, the Access Point's
`response_custom_metadata`, and the Transit Points' shared `custom_metadata`), and an
appliance-wide `api_key`, client-credentials or JWT bearer credential provider used for Target
authentication or in `outbound_credentials` or `transit_credentials`, are refused with `400` when
a save adds them, and a tenant credential provider may not reference an appliance-wide secret.
A tenant provider of those types that still holds a secret outside its tenant counts as
appliance-wide on a tenant surface.
Another tenant's secret is refused in custom metadata as everywhere else, and so is a
`$SECRET:<id>` that names no existing secret, new or already stored, with the same answer, so a
surface save never names an id before a secret with it exists and answers a missing secret and
another tenant's alike. Deleting a secret does not check the surfaces that name it, so a surface
stored before the deletion keeps the reference until its next save. Secret ids are one namespace
across tenants, so
`POST /v1/secrets/new` with an id that any tenant already uses answers that the secret already
exists. The `atgk_` prefix is reserved for API key ids: a new `secret_id` that starts with it is
refused with `400` (see [`SOURCE_AUTH.md`](SOURCE_AUTH.md#from_api_key-on-the-inbound-slot)). An appliance-wide reference the stored surface or provider already held is kept in the
default `warn` mode (on a provider, only in the same field and while the provider's type and
destination are unchanged; on a surface, only while every destination that sends it already
sent it: the endpoint of each Target and Transit Point, and the caller for response custom
metadata) and refused once `credential_policy.tenant_credential_isolation` is `enforce` (see
[`CONFIGURATION_RELOAD.md`](CONFIGURATION_RELOAD.md#credential-policy)). Appliance-wide
secrets stay usable for caller authentication, and an appliance-wide
`oauth2_authorization_code` provider stays usable, except a provider with an `issuer`, which
must be of the surface's own tenant. See
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#tenant-isolation-on-a-surfaces-upstream-legs).

The agent card preview follows the same rule (see
[`PROTOCOLS.md`](PROTOCOLS.md#agent-card-preview)). A tenant PAT reads and refreshes its own
tenant's cards; another tenant's surface is `404` to both. On an appliance-wide surface its read is
`200` with `unsupported_reason: "operator_only"` and nothing fetched, because the fetch would use the
appliance's Target credential, and its refresh is `403`.

Peers that arrive through the inbound Fabric handshake are always appliance-wide, so a tenant
PAT cannot approve, rename or reconfigure them. Approving one needs an appliance-wide
credential, because an active appliance-wide peer reaches every tenant's Fabric surfaces.

A tenant-owned Gateway record is limited the other way: its peer reaches only its own tenant's
Agent Surfaces and appliance-wide ones over Fabric, whatever its exposure mode says. See
[`FABRIC.md`](FABRIC.md#peer-exposure).

### Delegation vault tokens

An agent-keyed delegation vault token, read with `GET /api/v1/delegation-vault` and
`GET /api/v1/delegation-vault/{id}`, belongs to the tenant of its credential provider: the
provider's `tenant_id` must equal the PAT's tenant exactly. A tenant PAT lists only its own
tenant's tokens, and reading another answers `404` with the body of a missing token. A token
whose provider is appliance-wide, missing or deleted is shown only to appliance-wide callers
(sessions, and PATs with neither a resource pattern nor required headers): a tenant surface may
use an appliance-wide `oauth2_authorization_code` provider, so its tokens can belong to any
tenant's callers. A PAT scoped by required headers alone, or by a resource pattern without a
tenant, reads no token: its list is empty and every token answers `404`. The tenant is the only
boundary on these reads; the PAT's resource pattern is not matched against them. While the
credential providers cannot be read, a tenant PAT's read answers `500` and shows nothing. A
token follows its provider's current tenant, so moving a provider to another tenant moves its
tokens with it.

Only an appliance-wide caller revokes agent-keyed tokens, with
`DELETE /api/v1/delegation-vault/{id}` or `DELETE /api/v1/delegation-vault/by-user/{user_hash}`,
or brings the end of one consent forward, with
`PUT /api/v1/delegation-vault/{id}/consent-limit`.
A tenant PAT, and a PAT scoped by required headers alone or by a resource pattern, gets `403` and
the tokens are kept as they are, whichever tenant they belong to.

### Delegation audit records

This section covers the two routes that read the VP Audit Log as a delegation audit,
`GET /api/v1/delegation-audit` and `GET /v1/audit`. On them, a record belongs to the tenant of the
credential provider it names, matched exactly as for [vault tokens](#delegation-vault-tokens), and a
tenant PAT sees only its own tenant's records. Their `total`, `total_pages` and `category_counts`
count only those records, and the `filter` text search looks only among them. A record that names no
provider, such as a policy decision or the revoke of every token of a user (`user_tokens_revoked`),
and a record of an appliance-wide, missing or deleted provider, are shown only to appliance-wide
callers. A single revoke through the management API (`token_revoked`) and a limit on one consent
(`consent_limited`) name the provider of the token, so that provider's tenant reads them, with who
made the change in `caller`: the operator's user id and, for an access token, its id. The OAuth
callback's `consent_granted` names its provider's id, so the provider's tenant reads it; one written
by an earlier release names the provider's `provider_id` slug instead and is shown only to
appliance-wide callers, as is the `delegation_failed` of a refused consent, which names the provider
by its slug. A provider's slug never decides who reads a record, since two tenants can each have a
provider with the same slug. A line of the log that does not parse as a record names no provider, so
`dropped_records` counts it only for an appliance-wide caller. The policy version and content hash
a policy decision row stored without them takes from its trace's signed VP come only from a record
the caller reads by the same rule, never from another tenant's record that names the same trace
id. Only an appliance-wide caller is told the size of
the whole history, `history_bytes` and `soft_cap_bytes`; other callers read `0` for both. A PAT
scoped by required headers alone, or by a resource pattern without a tenant, reads no record. While
the credential providers cannot be read, a tenant PAT gets `500` from `/api/v1/delegation-audit` and
an empty page marked `truncated` from `/v1/audit`. A record follows its provider's current tenant,
as a vault token does. Each record is answered with its time as `occurred_at`, never `timestamp`,
whichever name it was stored under
([`OBSERVABILITY.md`](OBSERVABILITY.md#governance-audit-forwarding)).

### Ownership of child records

API keys and Connection Points take their ownership from their Agent Surface or Gateway
parent, and every child ID is checked against the PAT pattern independently.

A Credential Provider's `provider_id` slug is unique per tenant, and among the global
providers. A provider with an `issuer` keeps its endpoints and client fields for
life, so a PAT that may edit it can rename it but not repoint it; see
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#external-consent-providers).

MCP Proxy creation accepts an optional caller-chosen `id`, so a PAT's resource pattern can
confine it to a prefix such as `mcp-proxies:boris-.*`. The value is 1 to 128 letters,
digits, `-`, or `_`, starting with a letter or digit; a UUID is assigned when it is
absent. An `id` that already exists is refused with `409` rather than replacing the
record.

### Orphaned API keys

When an Agent Surface is deleted without its API-key records, parent ownership can no
longer be established.

| Caller | Access to the orphaned keys |
| --- | --- |
| Unrestricted session | List, get and delete, for cleanup |
| Appliance-wide PAT with neither a resource pattern nor required-header gates | List, get and delete, for cleanup |
| Tenant-, resource-, or header-gated PAT | None. It can neither see nor mutate them; a get answers `404`. |

`GET /v1/api-keys/{agent_id}/{key_id}` answers with `surface_deleted`: `true` for an
orphaned key, `false` while its surface exists. Deleting a surface revokes its keys, and
when the gateway becomes Active it revokes the keys of surfaces deleted before deletes did
(see [`SOURCE_AUTH.md`](SOURCE_AUTH.md#provider-keys-when-a-surface-goes-live)), so an
orphaned key is revoked too. A key whose owner the agent surface store does not hold but
another source does, such as the static configuration or the DynamoDB source, or an API Key
Provider of a surface names, reads `surface_deleted: true` and stays active. Revoke and
rotate stay parent-gated for every caller. A permanent deletion is attributed to the authenticated actor and records
whether it was orphan cleanup. Deleting a key a stored surface still names takes that surface
out of service; see [`SOURCE_AUTH.md`](SOURCE_AUTH.md#tenant-check-of-provider-keys).

### Trust agent connections

Trust agent connections (`/v1/vta/connections`, resource kind `vta-connections`) are tenant-owned
records: one a tenant PAT creates belongs to its tenant, and the `vta-bootstrap` record that
mirrors the `[vta]` block is appliance-wide. A tenant PAT lists and reads its own tenant's
connections and appliance-wide ones; another tenant's answers `404`, and so does a connection
outside the PAT's resource pattern on the pairing and rotation routes. A tenant's connection
may name only a public `https` endpoint, checked when saved and again each time a client is built
for it, which then connects only to the addresses checked (see
[`TRUST_AGENT_SIGNING.md`](TRUST_AGENT_SIGNING.md)). A connection's
`control_key_ref` must name a secret its tenant may reference. A surface's or issuer's
`signing.connection_id` (a variant sets none; it signs with its surface's) must name a connection of its own
tenant or an appliance-wide one, and an unknown id is refused the same way, so a save never
reveals whether another tenant's connection exists. The key inventory
(`GET /v1/key-management/inventory`) lists only the connections the caller may read. The status
(`GET /v1/vta/status`) lists the reserved addresses of only those connections for a tenant token
or a token limited to some connections, and shows the `[vta]` block's control DID and key only to
an appliance token that may read the `vta-bootstrap` connection. The
gateway-wide default signing key source and the `[vta]` block's control key are appliance-wide
settings, not tenant records. See [`TRUST_AGENT_SIGNING.md`](TRUST_AGENT_SIGNING.md#tenancy).
A token with explicit scopes reaches these routes with the permission each one checks, listed
in [`RBAC.md`](RBAC.md).

### References between records

- A tenant-owned resource may reference same-tenant or global dependencies.
- A global resource may reference only global dependencies.
- A referenced resource must also match the PAT pattern before the write is persisted.
  For a Connection Point created on a mediator the mediator directory offers, the pattern must
  match the `directory:` id, and a mismatch is refused before anything is stored. That grant
  also covers the stored mediator record created for the offer: its generated id is not matched
  against the pattern. The Connection Point itself must still match, so a token that matches only
  Connection Points cannot create one on a directory offer.
- A secret that another record uses is not deleted: `DELETE /v1/secrets/{id}` answers `409`
  while one does, as does a provider type change that a surface's Target authentication refuses
  (see [Records that are still in use](CREDENTIAL_DELEGATION.md#records-that-are-still-in-use)). The
  body lists, under `references`, only the referrers the caller may read (a kind whose view
  permission its role and token scopes hold, its tenant's records and appliance-wide ones,
  within its resource pattern), and counts the rest in `hidden_references`, so a tenant PAT
  learns that another tenant's record uses its secret without learning which.

### What tenancy does not partition

Runtime stores, listeners, policy compilation, hot reload, and the data-plane protocols
are unpartitioned. Tenancy constrains management records, not the running data plane. The
delegation vault's agent-keyed tokens and the audit log are stored unpartitioned too; the vault
reads and the two delegation audit routes filter them by the tenant of each record's credential
provider
([Delegation vault tokens](#delegation-vault-tokens),
[Delegation audit records](#delegation-audit-records)).

The server logs are unpartitioned as well and hold every tenant's request and credential
delegation detail, so `GET /v1/logs/download` serves them only to an appliance-wide caller: a
session, or a PAT with neither a resource pattern nor required headers. A tenant PAT, and a PAT
scoped by a resource pattern or by required headers alone, gets `403`, `audit.view` or not. The
dashboard follows the same rule: `GET /v1/dashboard/delta` and `GET /v1/dashboard/stats`, with
the log lines they carry, refuse such a PAT, `logs.view` or not
([`RBAC.md`](RBAC.md#dashboard-log-lines)).

So a tenant PAT has no way to read the per-call credential delegation events: `token_injected`,
`token_refreshed`, `refresh_failed`, `consent_required`, `token_not_found` and the five
`elicitation_*` events. They are written to the server log only
([`OBSERVABILITY.md`](OBSERVABILITY.md#governance-audit-forwarding)). An earlier release wrote
them, where an audit sink selected them, as audit records that named their provider, which that
provider's tenant read on the audit routes; the records written then stay readable there. A
tenant still reads what was decided about its providers' delegated access, such as
`consent_granted`, `consent_expired`, `consent_limited` and `token_revoked`
([Delegation audit records](#delegation-audit-records)). An operator who has to hand a tenant
its per-call events exports the `credential_delegation` log target and filters it by
`provider_id`. A `consent_required` line that asks for several providers at once names none of
them, so those lines are told apart by `surface_id`.

A feature-gated management route checks both the bound user's role and the PAT's feature
scopes. For a session or a PAT without explicit scopes, the role-only routes listed in
[`RBAC.md`](RBAC.md#permissions-endpoint) check only the owner's role, and routes open to any
signed-in caller, such as the caller's own profile and settings, need no feature. A PAT with
explicit scopes also needs a scope that covers each of those routes, and is refused on the
caller's own profile and settings whatever its scopes ([Feature scopes](#feature-scopes)). The
routes on the caller's own notifications need a session sign-in, not a PAT: a PAT with explicit
scopes gets `403` whatever its scopes, and a PAT without them gets an empty notification list, an
unread count of `0`, and `401` on reading, creating, updating or deleting a notification
(see [`INTEGRATIONS.md`](INTEGRATIONS.md#in-dashboard-notifications)). A scoped PAT may create or
update tokens only with a non-empty subset of its own scopes.

Resource-scoped PAT routing is fail-closed for unknown nested tenant-resource
paths: only an audited allowlist of handler-enforced actions may proceed. The surface
`agent-card` and `agent-card/refresh` actions are on it and check the surface id against the PAT
pattern. `GET /v1/connection-points/did-methods` is on it too: it returns only gateway-wide data
(the DID domain), so it needs no per-resource check. `GET /v1/payment-gateways/did-methods`
returns the same data; like every `/v1/payment-gateways` route it is outside the resource-path
check. Mediator
trust-ping, Issuer Trust Registry retry, and Trust Registry record-list/reconnect/check-access
enforce owning-record tenancy plus canonical scope, and record-list and check-access then talk
over that registry's own connection, never another one serving the same registry DID; an
Issuer's records go only to a registry of its own tenant, else an appliance-wide one, and so do a
surface's recognition queries, Trust Checks, Trust Recorder writes and published names, by the
surface's tenant, and an STS client's Trust Checks, by the client's; Trust Registry
list/get/action routes also carry explicit feature guards. Tenant-ownership
impact reads filter the root and every graph edge by tenant/scope, and
resource-scoped PATs cannot reassign ownership. A surface that signs through the appliance's own
trust agent without naming a context signs, once moved, in its new tenant's context and as a new
DID (see [`TRUST_AGENT_SIGNING.md`](TRUST_AGENT_SIGNING.md)). Surface reference validation
includes the caller Trust Check list, the Managed Agent target list, each Transit
Point's Trust Check list and the secrets, JWT verification strategies, API-key
parents and certificates its `source_auth` names, every Trust Recorder entry, and the
owning surface of each API Key Provider key a `from_api_key` identity or identity injection
derives a DID from, on the surface and in every variant, matched against the token's pattern as
`api-keys:<key id>`; see [`SOURCE_AUTH.md`](SOURCE_AUTH.md#tenant-check-of-provider-keys). MCP tool discovery
requires MCP Proxy edit plus Secret view authority, validates raw endpoints with
`validate_resolved_url`, dials through a per-request Strict-pinned,
redirect-disabled client (`egress::pinned_strict_client`), independently
authorizes stored Proxy and Secret references, and requires resource-scoped PATs
to discover through a stored MCP Proxy rather than a caller-supplied endpoint. A tenant PAT
may discover only with its own tenant's secrets: an appliance-wide secret is refused like
another tenant's, with `400` "Target auth secret is not accessible", whatever
`tenant_credential_isolation` says, because discovery sends the secret to an endpoint the
caller chose and stores nothing.
`GET /v1/agents`, `GET /v1/agents/{id}` and `GET /v1/agents/{id}/agent-card` are
handler-enforced over Surfaces: an agent groups the surfaces that target the same managed
agent, and its id is an opaque hash of that target. Each handler groups only the surfaces the
token can list, matching a PAT's resource pattern against `TENANT:{tenant}:surfaces:{id}` per
surface, so a group never includes another tenant's or an out-of-scope surface, and an id no
listed surface produces returns `404`.

A `tenant_id` in the body of a surface save never changes the surface's tenant, whoever sends
it. `PATCH /v1/surfaces/{id}` answers `400` when its body carries a `tenant_id` (`null`
included) other than the stored one, and saves nothing; `PUT /v1/surfaces/{id}` keeps the stored
tenant whatever the body says. Use the ownership route below to move a surface.

Ownership changes are administrator-only: `GET
/v1/tenant-ownership/{kind}/{id}/impact` reports incoming/outgoing references and
`PUT /v1/tenant-ownership/{kind}/{id}` changes `tenant_id`, returning `409` if any
reference would become incompatible, including a tenant surface or credential provider that
would end up sending an appliance-wide secret or credential provider upstream (an existing
one is only refused when `tenant_credential_isolation` is `enforce`). While a surface names an
API Key Provider key id, both the impact read and the reassignment answer `409` "API key store
is not configured" when no API key store is configured, and `409` "API key store is
unavailable" while a key folder cannot be loaded; see
[`SOURCE_AUTH.md`](SOURCE_AUTH.md#tenant-check-of-provider-keys). The self Gateway and built-in Surface
Templates are immovable, and so is a mediator provided by the mediator directory (`409`);
child API keys and Connection Points move with their parent. A credential provider that any
surface binds, of any tenant, cannot move to another tenant (`409`); remove the bindings first
([`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#deleting-a-provider)). A provider's
agent-keyed vault tokens and delegation audit records follow it: a move shows them to the new
tenant's PATs and hides them from the old tenant's
([Delegation vault tokens](#delegation-vault-tokens),
[Delegation audit records](#delegation-audit-records)). An appliance-wide provider's tokens and
records can belong to any tenant's callers, so revoke its tokens before moving it into a tenant,
and expect the tenant to read its history.

Deleting a provider likewise hides its remaining agent-keyed vault tokens and its delegation audit
records from every tenant PAT, its former tenant's included; sessions and appliance-wide PATs still
read them. Both follow from ownership being decided at read time, from the provider's current
tenant.

## Dashboard

Management tokens are managed from the **Access Tokens** tab of the Secrets page in
[`www/default`](../www/default/), gated on the `access_tokens.*` permissions in
[`RBAC.md`](RBAC.md).

The tab's behaviour is specified in
[`www/default/AGENTS.md`](../www/default/AGENTS.md#access-tokens-page), which is the
owning document: routes and layout, the scope pills, list-row behaviour, the expiry
control, saving and the one-time secret, and the advanced resource-scoping editor and its
tester.

Two points from that specification matter to the token contract itself rather than to the
interface:

- A created secret is delivered once, through **Copy**, and is not displayed. Only when
  copying fails (no clipboard access) does the field show it for copying by hand. The
  dashboard clears it on route exit or unmount, which is why there is no endpoint to
  retrieve it again.
- The resource-pattern editor enforces the same canonical grammar described under
  [Resource patterns and required headers](#resource-patterns-and-required-headers). A
  pattern the editor refuses is one the API would also refuse.

### CLI browser login

The `fabric` CLI does not use a management token. It signs in through the dashboard:
`/api/auth/cli/authorize` sends the browser through the normal passkey, SAML or OIDC sign-in to a
consent page, `/api/auth/cli/consent` issues a single-use code once the signed-in, approved
user allows it, and the CLI redeems that code with its PKCE verifier at
`/api/auth/cli/exchange`. What the CLI receives is the browser's own dashboard session. It
carries the user's full role and cannot be revoked on its own, and signing out on either side
ends both: the browser signing out, or the CLI calling `/api/auth/logout`. Pending codes live
in memory for two minutes, so CLI login works with one gateway instance. With more than one
replica, an exchange that reaches a different instance than the consent gets `invalid_grant`;
session stickiness does not help, because the exchange request carries no browser cookie.
Limits and the full flow are in [`CAPABILITIES.md`](CAPABILITIES.md#managing-the-gateway).

CLI browser login needs the dashboard over HTTPS or on `http://localhost`. The authorize page
is opened as a navigation, so it sees only the `Secure` `__Host-session_token` cookie, which a
browser drops over plain HTTP on any other host; there the browser moves between sign-in and
the authorize page until the authorize throttle answers `429`, and the CLI gets no code. See
[`DEPLOYMENT_REQUIREMENTS.md`](DEPLOYMENT_REQUIREMENTS.md).

The `fabric` CLI lives in its own repository, so this is the contract it must follow:

| Step | Request | Response |
| --- | --- | --- |
| Authorize (browser opened by the CLI) | `GET /api/auth/cli/authorize?port=&state=&challenge=`. `port` is 1024 to 65535, `state` is 1 to 256 bytes and returned unchanged, `challenge` is the 43 character base64url S256 hash of the verifier. Only S256 is supported, so there is no method parameter, and the names are not OAuth's `code_challenge`. | A redirect to sign-in, then to the consent page. |
| Callback (browser to the CLI) | `GET http://127.0.0.1:<port>/callback?code=&state=` after Allow, with a 36 character `code`. `GET http://127.0.0.1:<port>/callback?error=access_denied&error_description=&state=` after Cancel or for an account that is not approved. | Whatever page the CLI serves. |
| Exchange (CLI) | `POST /api/auth/cli/exchange` with `Content-Type: application/json` and `{"code", "verifier"}`, the verifier being 43 to 128 RFC 7636 characters. | `200` `{"session_token"}`, with no expiry field. On failure `{"error", "error_description"}`: `invalid_request` (`400`, or `415` for a body that is not JSON), `invalid_grant` (`400`), or `too_many_requests` (`429` with `Retry-After`). Every answer carries `Cache-Control: no-store`. |
