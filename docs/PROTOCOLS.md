# Protocol Implementation Notes

Use the hosted [protocol documentation](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/concepts/protocols/)
for A2A, MCP, AP2, DIDComm, x402, and MPP concepts and integration guidance. This page records
revision-specific behavior and limitations of the checked-out source.

## Support Matrix

| Protocol | Status in this revision | Implementation note |
| --- | --- | --- |
| A2A `1.0` | Active, advertised | JSON-RPC messaging, discovery, identity extensions, policy, and proxy targets; implemented against spec revision [`1.0.1`](https://a2a-protocol.org/v1.0.1/specification/) |
| A2A `0.3` | Accepted | Accepted on each A2A surface that selects it, which is the default except on a new A2A proxy surface. See [A2A Protocol Versions](#a2a-protocol-versions) |
| MCP `2024-11-05` | Active | Admitted and advertised on every MCP endpoint |
| MCP `2025-03-26`, `2025-06-18`, `2025-11-25` | Active | Admitted on every MCP endpoint and forwarded as session revisions, like `2024-11-05`. Advertised in discovery on every MCP endpoint except gateway-owned MCP Proxies, which answer `initialize` with `2024-11-05`. Tasks (`tasks/*`) and JSON-RPC batches are not supported (HTTP `422`). See [MCP Validation Boundary](#mcp-validation-boundary) |
| MCP `2026-07-28` | Active | Admitted and advertised on every MCP endpoint, alongside the session revisions that endpoint advertises |
| AP2 | Experimental | Disabled by default; production proof signing is not implemented |
| x402, MPP | Delegated | Payment is taken by agent-pay through an `agent_pay` policy; this Gateway does not verify or settle payments itself. See [Payment](#payment) |

The hosted documentation is rolling product documentation. Use this matrix and the repository
changelog when behavior must match this source revision exactly.

## A2A-Specific Behavior

Agent-card discovery is unauthenticated by design. Caller-leg Trust Check is bypassed for the public
agent-card and UCP well-known paths recognized by `src/proxy/paths.rs`, and for paths ending in
`/discovery`; unrelated `.well-known/*` paths do not receive that bypass. A surface-configured
caller identity (`inbound_identity`: `static`, `from_mtls`, `from_api_key`, `from_jwt_claim`) is not
resolved on those paths either, on the direct or fabric send leg, so a credential that cannot be
resolved does not fail discovery.

Forwarded requests on those public paths never carry the surface's `target.auth`: that
credential vouches that the gateway vetted the caller, and discovery vetted nobody. On the
receiving gateway of a Fabric route, only a `GET` of exactly `/.well-known/agent-card.json` or
the surface's configured card location, the path a sending gateway's own card fetch uses, is
treated as that fetch and carries `target.auth`. A `HEAD` of it, a query on it, `/discovery` or
any other discovery read is a caller's and carries none.

### Agent card fetch

The card the gateway serves at `/.well-known/agent-card.json` and
`/.well-known/agent.json` is different, because the gateway fetches it itself from its
`http(s)` target, on a path the operator configures and the caller cannot change
(`agent_card_location_path` or `override_agent_card_location`, defaulting to
`/.well-known/agent-card.json`).

That fetch presents `target.auth` as `CallerAssertion::GatewayOriginated`, so a target
that requires a credential still publishes its card. A Simple Proxy tunnel's ingress key
and an agent behind a bearer token both work, and so does an agent behind an expiring OAuth
token, such as a Foundry agent (Entra client credentials) or a Vertex AI Agent Engine agent
(`<a2a url>/v1/card`, Google JWT Bearer): `target.auth.method.credential_provider` presents
a credential provider's token, cached and renewed before it expires (see
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#target-authentication-from-a-credential-provider)).

```mermaid
sequenceDiagram
    participant C as Anonymous caller
    participant G as Agent Gateway
    participant T as Target
    C->>G: GET /.well-known/agent-card.json
    G->>T: GET the configured card path, presenting target.auth
    Note over G,T: Only Accept, Accept-Language, and User-Agent are forwarded.<br/>Pinned to the vetted address, with redirects disabled.
    T-->>G: Agent card
    G-->>C: Agent card, served as is
```

| Aspect | Behaviour |
| --- | --- |
| `target.auth.fallback: reject` | `500 target_auth_misconfigured` or `503 target_auth_unavailable`, with the generic detail "Target authentication failed", when the secret cannot be read, the provider's token request fails, or `target_https` in `enforce` withholds the credential from a Target that is not https (see [When a Target credential cannot be obtained](CREDENTIAL_DELEGATION.md#when-a-target-credential-cannot-be-obtained)). The cause is written to the VP Audit Log as a `target_auth_failed` record (see [`OBSERVABILITY.md`](OBSERVABILITY.md#governance-audit-forwarding)) and never reaches the caller. `target_source_auth` never withholds it here: the fetch is the gateway's own, with no caller to check (see [Target credential rules on the request path](CREDENTIAL_DELEGATION.md#target-credential-rules-on-the-request-path)). |
| `target.auth.fallback: passthrough` | Fetches without the credential. |
| Provider token | Requested once, then reused from the vault and renewed up to 5 minutes before it expires. While a renewal fails, the cached token is still used until 60 seconds before it expires. |
| Caller headers | Only `Accept`, `Accept-Language`, and `User-Agent` are forwarded while the credential is attached, so an anonymous caller can neither override the credential nor add identity or forwarding headers. |
| Redirects | The client is pinned to the vetted target address with redirects disabled, so the credential cannot follow a 3xx to another host. A 3xx answers 502 "Upstream redirected". |
| Blocked by egress policy | 403 |
| Without `target.auth` | The fetch forwards caller headers except `Cookie`, and follows redirects as before. |
| `fabric://` targets | The remote gateway applies its own target auth. Its Target authentication refusal reaches the caller with the same status, the detail "Target authentication failed" and the same `reason`; its `502` "Upstream redirected" with the same text; any other refusal answers its status with "Upstream error: <status>". See [`FABRIC.md`](FABRIC.md#agent-card-fetch-over-fabric). |
| Fabric receive | On a surface with `target.auth`, the receiving gateway applies these header, body and failure rules to a card fetch a peer sends: only a `GET` of exactly `/.well-known/agent-card.json` or the configured card location is credentialed, as a bodiless `GET` with the same three caller headers, and with the same failure text. Only the headers that describe the card reach the peer. Redirects are not followed: a 3xx answers 502 "Upstream redirected" without `Location`, and any other error reaches the peer as its status with the body "Upstream error: <status>". Without `target.auth` none of this applies: the request is forwarded as the peer sent it, body included, and a Target redirect is relayed, so the sending gateway's caller gets that 3xx status with the body "Upstream error: <status>" and no `Location`. Unlike the direct path, a `HEAD`, a legacy `agent.json` request or a card path with a query or dot segments is forwarded without the credential (to the configured card location when the surface has one). A card path in another case is not a public read: source authentication runs on it, and an authenticated caller's request carries the credential. A `GET` at a configured card location that is not a discovery path is the card fetch after source authentication, including for a caller who failed it on a public Access Point; every Access Point that refuses failed callers (closed, legacy, `from_jwt_claim` inbound identity or `caller_authentication.on_failure: reject`) answers it `401`, so the sending gateway's card fetch, which carries no caller credential, gets `401` there. See [`FABRIC.md`](FABRIC.md#agent-card-fetch-over-fabric). |

The card fetched with `target.auth` is served to unauthenticated callers as is, so a
target must not return credential-only content on its card path. A2A's authenticated
extended card lives on a separate endpoint that the gateway does not fetch. This may later
become a per-surface opt-in.

### Agent card preview

The management API shows an operator the card the base route serves beside the agent's own
card, and how the gateway's fetch went:

- `GET /api/v1/surfaces/{id}/agent-card` (`surfaces.view`) fetches and reports.
- `POST /api/v1/surfaces/{id}/agent-card/refresh` (`surfaces.edit`) fetches again. Its body is
  ignored.

The preview builds the card exactly as the card route does for an anonymous caller, with the
same Target Authentication, identity, endpoint rewrite and identity credential. It records no gateway fault,
rejected request, Trust Recorder write or connection metric. It fetches from an `http(s)` Target
over a client pinned to the vetted address, credential or not, without following redirects; a
`fabric://` Target is asked through the remote gateway as the card route asks it. The request to the agent carries only
`Accept: application/json` and the Target credential, never the management request's headers.
The preview is built from the surface as it runs on the replica that answers, within the A2A
timeout plus 5 seconds, at most 60 seconds.

Every fetch result is a `200` with these fields, each always present:

| Field | Meaning |
| --- | --- |
| `supported`, `unsupported_reason` | `false` with `not_a2a` (not an A2A or AP2 surface), `not_running` (not running here, or a Standby replica) or `operator_only` (a tenant token on an appliance-wide surface, whose fetch would use the appliance's credential); every field below is then `null`, `false` or `0`. |
| `generated` | The A2A proxy generated the card; `before` and `source_url` are then `null`. |
| `served_url` | The card URL callers use: the first external URL of the Access Point's listener, the route and `/.well-known/agent-card.json`. |
| `source_url`, `source_url_query_hidden` | The card URL fetched from the Target, without user info, query or fragment; the flag says a query or user info was removed. |
| `fetched_at`, `cached` | When the fetch started; `cached` is `true` when the answer is the last preview instead of a new fetch. |
| `fetch` | `status` (`ok`, `failed`, `not_served`, `served_without_identity`), `cause`, `http_status`, `duration_ms`, `identity_error`, `identity_slot`. |
| `auth` | `kind` (`none`, `static_secret`, `credential_provider`, `credential_lookup`, `remote_gateway`), `result` (`not_configured`, `sent`, `not_sent`, `failed`) and `failure`; `provider_name` and `token_expires_at` are `null`. |
| `before`, `before_bytes` | The agent's own card as fetched, and its size. |
| `after`, `after_bytes` | The card the gateway serves, and its size. |
| `display_limit_bytes` | 262144. A card larger than this is reported by size only, with the card `null`. |
| `variant`, `outcome`, `last_caller_fetch` | Always `null`. |

The causes are fixed strings, never upstream text: `needs_token` (401 without a credential),
`auth_failed` (401 with a credential, a remote gateway's 401 or 403, or a credential the gateway
could not obtain), `forbidden` (403), `not_found` (404 or 410), `redirected` (3xx),
`upstream_error`, `unreachable`, `timeout`, `too_large`, `invalid_card`, `compressed` (the agent
compressed its card although `identity` was asked for), `blocked_by_egress`,
`proxy_unavailable`, and, with status `not_served` and the agent's card in `before`,
`identity_failed` and `rewrite_failed`, and, with status `served_without_identity`,
`identity_missing`: the surface reads the managed identity from the card, the agent's card
carries none, and the gateway serves it without an identity credential (see
[Generated agent cards](#generated-agent-cards)); `after` is then the served card and counts as
the last good card. `identity_error` is `null` unless the cause is `identity_failed`, and then names
why: the code of the identity error the card route answers with (`identity_extension_missing`,
`identity_validation_failed`, `identity_invalid_response` or `identity_did_failed`), or
`credential_injection_failed` when the gateway could not sign or attach its own identity
credential. `identity_slot` is likewise `null` unless the cause is `identity_failed`, and then
names the slot that failed with the card route's `slot` spelling: `protected_identity` (the
managed agent's identity, and the gateway's own credential) or `external_identity`. An
`auth.failure` is `secret_unavailable`,
`provider_not_found` (a secret or provider of another tenant reports as missing too),
`token_unavailable`, `unsupported`, `forbidden` (a `[credential_policy]` rule in `enforce`
withholds the credential), or `invalid_header` (a stored Target authentication whose header
breaks a header rule, which is never sent); `outside_target_base` and `header_conflict` are
never sent and keep the spellings the dashboard accepts.

When a fetch fails, `after` is the last good card the preview built for the same running surface
on this replica, for up to 10 minutes after that fetch, and `null` once the surface changed.
The gateway does not serve that card to callers while the fetch fails.

Each user, and each surface, may start a burst of 10 fetches on a replica, then one every 6
seconds. Past either limit a `GET` answers with the last preview of the same running surface,
marked `cached`; a refresh, or a `GET` without one, is `429` with `Retry-After` set to the whole
seconds (1 to 6) until the next fetch is allowed and
`{"error": "Too many card fetches; try again in a few seconds", "code": "rate_limited"}`.

For payload-derived managed identity, the Gateway reads configured fields from the identity
extension metadata, sorts them by field path, joins them as `key=value` pairs with `|`, and hashes
the canonical string with SHA-256. This hash is deterministic and unkeyed. Credential-derived modes
(`from_mtls`, `from_api_key`, and `from_jwt_claim`) instead use HMAC-SHA256 keyed by the process
identity pepper. `AG_IDENTITY_HASH_PEPPER` supplies the stable pepper when valid; otherwise startup
generates an ephemeral pepper and derived DIDs change after restart. The `static` mode returns its
configured DID directly without hashing or issuance; see
[`src/identity/credential_identity.rs`](../src/identity/credential_identity.rs). `from_jwt_claim`
and an API Key Provider key on an inbound `from_api_key` slot are reported to policy as verified
(`source_auth`); payload-derived, `from_mtls`, `static`, stored-key `from_api_key` and plain API
Key inbound `from_api_key` identities are `unverified`. An identity presentation reports
`vp` / `vp_unanchored`, except on an inbound `from_api_key` or `from_jwt_claim` slot, where the
DID the presented key or token derives replaces it and the caller's own identity credential is
dropped from the request (see
[`docs/POLICY.md`](POLICY.md#caller-identity-verification-in-policy-input)).

Target `custom_metadata` is merged into outbound extension metadata. A secret reference must occupy
the whole string and use `$SECRET:<secret_id>`. On a tenant surface it resolves only a secret the
surface may send (see
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#tenant-isolation-on-a-surfaces-upstream-legs)).

Relevant implementation:

- [`src/a2a/`](../src/a2a/) handles A2A protocol behavior.
- [`src/identity/vc_issuer.rs`](../src/identity/vc_issuer.rs) issues or resolves managed identity.
- [`src/proxy/handler.rs`](../src/proxy/handler.rs) applies the direct inbound pipeline.

## A2A Protocol Versions

The Gateway serves A2A `1.0` and `0.3`. Each A2A surface chooses the versions it accepts, and
whether it validates messages, on its Access Point (see [A2A surface settings](#a2a-surface-settings)).
The Gateway does not translate between versions: the request is forwarded as sent, so a caller and
the Managed Agent it reaches must share a version.

### Version negotiation

On an A2A or AP2 surface the Gateway resolves the `A2A-Version` request header right after gateway
OPA and the AP2 gate, and then runs [JSON-RPC and request-shape validation](#error-mapping). All
three come before any payment, the forward-target egress check and forwarding. So a request refused with
any of the [errors below](#error-mapping) is never charged, and those errors take precedence over an egress
block; the [protocol-version metric](OBSERVABILITY.md#a2a-protocol-version-metric)
also counts requests that are refused later. A body over `max_body_size` is refused with HTTP
`413` as it is read, before gateway OPA, so no policy decision is recorded for it. A delegated
`agent_pay` payment is taken last, just before forwarding (see [Payment](#payment)), so a request
refused by Trust Check, surface policy, target authentication or credential delegation is not
charged, while one it paid for can still fail upstream.

Negotiation runs on every request that reaches that point, whatever the HTTP method, and applies
to Managed Agent, `a2a-proxy://` and `fabric://` targets alike, each against its surface's
accepted versions; for a `fabric://` target it runs on the sending gateway, before the request is
dispatched (see [Fabric coverage gap](#fabric-coverage-gap)). Requests that return earlier are not
negotiated: agent-card discovery (`/.well-known/agent-card.json` and `/.well-known/agent.json`), the
DID Auth `/authenticate` endpoints on a `did_auth` surface, and onboarding surfaces.

| `A2A-Version` header | Resolved as |
| --- | --- |
| Absent, empty, or not readable as visible ASCII | `0.3`, as the specification requires |
| `0.3` or `1.0` | As sent |
| A patch revision such as `1.0.1` | Its `Major.Minor` (`1.0`) |
| Anything else | Rejected with `-32009` |

The accepted set is the surface's `access_point.a2a.accepted_versions`: `0.3` and `1.0` by default,
and `1.0` only on a new surface whose Target is an A2A proxy. It changes only what is accepted,
never how the header is read: an absent header still resolves to `0.3`, and a surface that does not
accept `0.3` then refuses it.

### A2A surface settings

An A2A Access Point carries its A2A settings in `access_point.a2a`, set in the dashboard on the
Access Point of an A2A surface (**A2A Protocol**):

| Field | Default | Effect |
| --- | --- | --- |
| `accepted_versions` | `["0.3", "1.0"]` | The versions [negotiation](#version-negotiation) accepts. At least one; each must be `0.3` or `1.0`. |
| `validation` | `"envelope"` | How much of a request is checked before forwarding (see [Error mapping](#error-mapping)): `"off"` checks nothing; `"envelope"` checks the JSON-RPC envelope; `"full"` checks the envelope and the [request shape](#request-shape-validation). |

```json
"access_point": { "protocol": "a2a", "a2a": { "accepted_versions": ["1.0"], "validation": "full" } }
```

The dashboard shows `validation` as **Message validation**: **Off**, **JSON-RPC envelope** (the
default) or **Envelope + A2A fields**.

- `"off"` lets a JSON-RPC batch, a non-string `method` and a body that is not JSON reach surface
  policy and the agent with no method that rules keyed on `input.a2a.method` could match. Only an
  appliance-wide caller can set it: an access token with a tenant or a resource scope (a resource
  pattern or required headers) that sets
  `"off"` on a surface that was not already `"off"` is refused with `403`, on create, `PUT`, merge
  `PATCH` and the variant routes alike. On such a request, an `agent_pay` policy with
  `a2a_method_filters` charges it rather than skipping it, since the filters cannot be matched. A batch that
  contains an extended agent card request is still refused (see
  [Generated agent cards](#generated-agent-cards)).
- The surface API stores the block explicitly on every save of an A2A or AP2 surface, the defaults
  when none is sent. A `PUT` that omits it keeps the stored one, and a JSON merge `PATCH` with
  `null` resets it. A save that changes the protocol to anything other than A2A or AP2 drops the
  block.
- The accepted versions of a surface whose Target is an A2A proxy are fixed: `["1.0"]` on create
  and when a save moves the Target to an A2A proxy, and the stored ones on every later save. A
  save that carries the stored versions along unchanged (a Target moved to a proxy, a `PUT` echoing
  `GET`) takes the fixed ones; one that asks for other versions is refused with `400`.
- An `a2a-proxy://` Target accepts the block's versions and always checks the JSON-RPC envelope
  only, whatever `validation` says, and so does a variant that points the Target at an A2A proxy.
  The dashboard follows the base Target for the versions: with an A2A proxy base Target it shows
  the fixed versions, locked, in every view, and sends only `validation` (`"envelope"` when no
  variant points the Target at a URL). It locks **Message validation** at **JSON-RPC envelope**
  only while the Target in view is an A2A proxy.
- On a surface whose Target is an A2A proxy, `validation` configures only the variants that point
  the Target at a URL, enabled or not, so disabling one and enabling it again keeps the level. With
  no such variant it applies to no request and must be `"envelope"`. A
  save that only carries the stored level along (a Target moved to a proxy, a `PUT` echoing `GET`,
  the last URL variant changed or removed) resets it to `"envelope"` and keeps the versions; a save
  that changes it to another level is refused with `400`.
- The block is surface-level: variants cannot override it. It is valid on A2A and AP2 Access Points
  only: a create, a `PUT` or a merge `PATCH` that sends it on another protocol is refused with `400`
  ("access_point.a2a requires an A2A or AP2 Access Point"). A block left over from the stored
  surface, as when a merge `PATCH` changes only the protocol, is dropped instead.
- A surface stored before per-surface settings existed has no block. When surfaces are loaded, at
  startup or on a configuration reload, each such A2A or AP2 surface, A2A proxy Targets included, is
  given one, and the block is written to storage. A stored record that reaches the gateway as a
  storage event (another node's write, the cache refresh scan, or the disk refresh a reload starts
  with) is given one the same way before it is applied, in memory only, so the event cannot undo
  what a reload gave and applying it writes nothing back: `accepted_versions` is `["1.0"]` if the
  retired
  `a2a_legacy_compatibility` flag was off, and both versions otherwise, so an existing A2A proxy
  surface keeps serving callers that send no `A2A-Version` header; `validation` is `"envelope"` on a
  surface whose Targets are all A2A proxies, `"off"` elsewhere if the retired
  `[a2a] validate_messages` is `false`, and `"envelope"` otherwise. It is never carried
  over as `"full"`, although `validate_messages = true` (the old default) also checked the request
  shape: the shape check is the one that can refuse lenient callers, so it is now opt-in per surface,
  and a surface that relied on it must select `"full"`. A log line reports how many surfaces were
  given settings, counting separately the A2A-proxy surfaces given `"envelope"` while the others get
  `"off"`, with a warning when the retired flag was off. Further warnings name the surfaces whose
  behaviour the carried settings change, up to 20 each: those that had the request-shape check (a
  Target that is neither an A2A proxy nor `fabric://`, with `validate_messages` unset or `true`) and
  now check only the envelope, with how to restore the check; A2A-proxy surfaces given `"envelope"`
  while `validate_messages` is `false`, whose callers must now send a well-formed JSON-RPC request;
  and `fabric://` surfaces, which now apply their settings before sending over the fabric. Because
  those surfaces are then stored with settings, each warning is logged once, on the first load after
  the upgrade.
- The settings file is read for the retired flag only while some surface still needs a block, and
  never written. If it exists but cannot be read or parsed, no block is stored, a warning is logged,
  and the next load retries; those surfaces are served with the defaults meanwhile. A block that
  cannot be saved is stored on a later load or save; until then, a startup serves that surface with
  the defaults, while a configuration reload serves the carried settings straight away. Each surface
  is read again just before its block is stored, and the block is set on what is read: a block saved
  through the API before that read is kept, with the rest of that edit, and a surface deleted or
  moved to another protocol meanwhile is not stored again. There is no lock, so an API save that
  lands between that read and the store is overwritten.
- Only an Active node stores carried settings. A Standby node gives them in memory, so it cannot
  overwrite an edit the Active node saves meanwhile, and the configuration reload that promotes it to
  Active stores the blocks that are still missing.
- With `channel_config_source = "dynamodb"` the carry-over does not run: an A2A surface without a
  block is served with the defaults. A startup warning says when a retired switch is therefore not
  applied (`validate_messages` set, or the flag off); set `access_point.a2a` on each surface instead.
- Rolling back to a version from before per-surface settings needs `access_point.a2a` removed from
  every stored surface first. Those versions reject unknown Access Point fields, so they skip any
  surface that has the block, and almost every A2A or AP2 surface has it after the first start.
  With the gateway stopped, remove it from each surface file in the `agent_surfaces` storage
  directory, for example
  `for f in _storage/agent_surfaces/*.json; do jq 'del(.access_point.a2a)' "$f" > "$f.tmp" && mv "$f.tmp" "$f"; done`. For
  the same reason, nodes that share surface storage (Active and Standby) must run the same version:
  upgrade them together, and set `cache_refresh_interval_secs` to `0` on the older node until it is
  upgraded, or its refresh drops the surfaces the newer node has written.
- A stored version list that is invalid, which only editing storage by hand can produce, is not
  refused: a startup warning names the surface, and an empty or unrecognised `accepted_versions`
  serves both versions until the surface is saved with valid settings. On an A2A-proxy surface, the
  versions it is served with become its fixed versions, so it can still be saved. A stored block with an
  unknown field or an unknown `validation` level does not parse, like any other unknown Access
  Point field, so the surface is not loaded and the load logs why.
- Changes take effect when the surface is saved, without a restart.

### Error mapping

The checks run in this order, and each rejection returns before any payment and before the upstream
is contacted:

| Condition | HTTP / JSON-RPC result |
| --- | --- |
| Resolved version not accepted | HTTP `400`, `-32009` (`VersionNotSupportedError`); `data.supported` lists the accepted set |
| Body is not JSON | HTTP `400`, `-32700` |
| `jsonrpc` is not `"2.0"`, or `method` is not a string | HTTP `400`, `-32600` |
| Request shape invalid (see below) | HTTP `400`, `-32602` (`Invalid params`); `data.errors[]` holds `{field, message}` per problem, at most 20; `data.truncated: true` when more were found |

`data.requested` on `-32009` is the trimmed header when it names no known version (`2.0`), and the
resolved `Major.Minor` otherwise, so an absent header, `0.3` or `0.3.x` refused under v1.0-only
answers `"requested": "0.3"`, and `data.supported` lists the surface's accepted versions. The
envelope rows (`-32700`, `-32600`) apply to every non-empty body on an A2A or AP2 surface whose
`validation` is `"envelope"` (the default) or `"full"`, A2A proxy Targets included. The
request-shape row needs `"full"` and never applies to an A2A proxy Target.

### Method names

[`src/a2a/methods.rs`](../src/a2a/methods.rs) pairs every v0.3 slash-form method with its v1.0
PascalCase name (`message/send` and `SendMessage`, `tasks/get` and `GetTask`, and so on, including
`tasks/list` and `ListTasks`, which are v1.0 additions). Either spelling is accepted whatever
version was negotiated. The method is forwarded, and exposed to policy as `input.a2a.method`,
exactly as the caller sent it, so a policy that matches one spelling matches only that era. Policy
also receives `input.a2a.method_canonical`, the v0.3 slash form of a method in this table whichever
spelling was sent (`SendMessage` gives `message/send`); it is absent when the method is not in the
table or there is none. The Gateway's internal checks (payment gating, A2A-proxy dispatch and the
onboarding agent) resolve both spellings to one in the same way; request-shape validation also
uses the spelling to pick the version whose fields it checks (see
[Request-shape validation](#request-shape-validation)). The
pre-0.2 alias `tasks/send` is not in the table: validation, payment filters and A2A-proxy dispatch
do not recognise it, it has no `method_canonical`, and on a Managed Agent surface it is forwarded as
sent.

### Writing policy for both versions

Because `input.a2a.method` and `input.a2a.message` reach policy exactly as the caller sent
them, a rule written for one version matches only that version.

**Deny-lists must match `input.a2a.method_canonical`.** This matters from the day a gateway
accepts both spellings: a rule that denies `tasks/cancel` by `input.a2a.method` is bypassed by a
caller that sends `CancelTask`. Match the canonical method, and add a rule that fails closed on a
method outside the [method table](#method-names):

```rego
default allow := false

allow if not deny

# Blocks both `tasks/cancel` and `CancelTask`.
deny if input.a2a.method_canonical == "tasks/cancel"

# Blocks any method outside the method table, such as `tasks/send`.
deny if {
	input.a2a.method
	not input.a2a.method_canonical
}
```

The fail-closed rule also blocks custom or extension methods; add an exception for any a surface
serves.

**An allow-list** keeps matching existing traffic until callers start sending v1.0 names. To
accept both spellings, match either one:

```rego
# Option A: a set membership check.
allow if input.a2a.method in {"message/send", "SendMessage"}

# Option B: two rules, which OPA evaluates as a logical OR.
allow if input.a2a.method == "message/send"
allow if input.a2a.method == "SendMessage"
```

Matching `input.a2a.method_canonical == "message/send"` does the same in one rule.

**The message shape differs too**, and it is not canonicalised:

| Field | v0.3 | v1.0 |
| --- | --- | --- |
| `role` | `"user"`, `"agent"` | `"ROLE_USER"`, `"ROLE_AGENT"` |
| A text part | `{"kind": "text", "text": "..."}` | `{"text": "..."}`, with no `kind` |

So `input.a2a.message.role == "user"` and `input.a2a.message.parts[_].kind == "text"` match v0.3
callers only. To cover both, match either role spelling, and identify a text part by the presence
of `text`:

```rego
allow if input.a2a.message.role in {"user", "ROLE_USER"}

allow if input.a2a.message.parts[_].text
```

`metadata`, `extensions`, and `messageId` are the same in both versions, so rules that read them,
including the agent identity extension, need no change.

A JSON-RPC batch or a non-string `method` reaches policy with neither `input.a2a.method` nor
`input.a2a.method_canonical`, so no rule keyed on the method sees it. Global and gateway policy run
before the envelope check, so they see such a request at every validation level; the envelope check
then refuses it with `-32600` before payment, surface policy and forwarding. Only on a surface whose
`validation` is `"off"` does it reach surface policy and the agent. A request a sending gateway
forwards over the fabric is checked there, and is not checked again by the receiving gateway.

The allow-list and message-shape patterns are pinned against the policy engine by the tests in
[`src/surface_context/mod.rs`](../src/surface_context/mod.rs).

### Request-shape validation

On a surface whose `access_point.a2a.validation` is `"full"`, requests are checked against what A2A itself requires, and the problems found are reported together in one `-32602` response, up to 20
of them: validation stops walking `parts` at the cap and sets `data.truncated: true` (the key is
absent otherwise), and a caller-supplied `kind` echoed in a message is quoted and cut to 64
characters, so a large body cannot inflate the error:

The spelling of the method picks the rules: a v0.3 slash-form method (`message/send`) is checked
against what A2A 0.3 defines, and a v1.0 PascalCase method (`SendMessage`) against what A2A 1.0
defines. The negotiated `A2A-Version` plays no part: version negotiation and shape validation are
independent checks, so a valid 0.3 request sent with `A2A-Version: 1.0` passes, and a
`SendMessage` with `role: "user"` is refused whatever the header says.

| Method | A2A 0.3 (slash form) | A2A 1.0 (PascalCase) |
| --- | --- | --- |
| Any in the method table | `params`, when present, is an object or an array | The same |
| `message/send`, `message/stream` / `SendMessage`, `SendStreamingMessage` | `params.message` is an object; `messageId` a non-empty string; `role` is `user` or `agent`; `kind`, when present, is `"message"`; `parts` is a non-empty array | `params.message` is an object; `messageId` (or `message_id`) a non-empty string; `role` is `ROLE_USER` or `ROLE_AGENT`; `parts` is a non-empty array |
| Each part | Exactly one of `text` (a string), `file` (an object with a string `bytes` or `uri`, not both) or `data` (an object); `kind`, when present, names the member | Exactly one of `text`, `raw`, `url` (strings) or `data` (any JSON) |
| `tasks/get`, `tasks/cancel`, `tasks/resubscribe` / `GetTask`, `CancelTask`, `SubscribeToTask` | `params.id` is a non-empty string, in any format | The same |
| `tasks/list` / `ListTasks` | The optional `status` is a lowercase state (`working`, `completed`) | The optional `status` is a `TASK_STATE_*` name |

Fields a version does not define are ignored, as A2A 1.0 (§5.7) says implementations SHOULD: a
`kind` on a 1.0 request, or the other version's part members (`raw` and `url` in 0.3, `file` in
1.0), are not errors in themselves. A part whose only content is such a member still fails, since
it carries none of its own version's, and the error points at the right member. The official SDKs
are stricter and refuse unknown fields, so an SDK-based agent may still refuse such a request.
`kind` may be left out of a 0.3 message and its parts, although the 0.3 JSON schema lists it,
because the official 0.3 SDK accepts them without it. An empty `parts` list is refused in both
versions. Each error names the version and method, for example `params.message.role: must be
ROLE_USER or ROLE_AGENT in A2A 1.0 (SendMessage)`. A method outside the table, such as the pre-0.2
`tasks/send`, is checked only for a structured `params`. Unknown fields are ignored and responses
are never inspected. A surface whose target is `a2a-proxy://` never validates: the proxy is the
implementation rather than a pass-through, needs only `params.message` and text parts, and has no
downstream agent that would refuse a looser message.

### Generated agent cards

The cards the Gateway generates (the synthesized A2A-proxy card and the onboarding card) are valid
`1.0` documents. Each lists the versions its endpoint accepts: the A2A proxy card the surface's
`accepted_versions`, and the onboarding card, which belongs to no surface, both.

- `supportedInterfaces[]` lists one entry per accepted version, the preferred version first, all
  with the same URL and `protocolBinding: "JSONRPC"`. The preferred version is `[a2a]
  default_version` (default `1.0`; see [A2A settings](CONFIGURATION_RELOAD.md#a2a-settings)) when it
  is accepted, and otherwise the first version that is.
- `provider.organization` and `capabilities.extendedAgentCard` carry the provider and
  extended-card flag; `capabilities.stateTransitionHistory` is not emitted.
- When `0.3` is accepted (the onboarding card, and an A2A proxy card whose surface accepts it), the
  v0.3 fields `protocolVersion`, `url`, `preferredTransport`, `agentProvider` and
  `supportsAuthenticatedExtendedCard` are emitted as well, each derived from its `1.0` counterpart,
  so a v0.3 client can act on the card. An A2A proxy card whose surface accepts `1.0` only, as a
  new one does, has none of them.

Field mapping from v0.3 to v1.0 in generated cards:

| v0.3 field | v1.0 field | In the generated card |
| --- | --- | --- |
| `protocolVersion` (top level) | `supportedInterfaces[].protocolVersion` | v1.0 field always; the v0.3 field too while `0.3` is accepted |
| `url` and `preferredTransport` | `supportedInterfaces[]`, ordered | v1.0 field always; the v0.3 pair too while `0.3` is accepted |
| `additionalInterfaces[]` | Folded into `supportedInterfaces[]` | Not emitted |
| `transport` | `protocolBinding` | `protocolBinding`, value `"JSONRPC"` (previously the incorrect `"HTTP+JSON"`) |
| `agentProvider` | `provider.organization` | v1.0 field always; the v0.3 field too while `0.3` is accepted |
| `supportsAuthenticatedExtendedCard` | `capabilities.extendedAgentCard` | v1.0 field always; the v0.3 field too while `0.3` is accepted |
| `capabilities.stateTransitionHistory` | Removed in v1.0 | Not emitted |

The dual-emitted v0.3 fields are deprecated. Card consumers should read the v1.0 fields.

An explicit `[a2a] default_version = "0.3"`, as in a configuration copied from an older example,
takes effect on the onboarding card, and on an A2A proxy card whose surface accepts `0.3`, which
then list the `0.3` interface first. Remove the line or set `"1.0"` to prefer `1.0`.

A Managed Agent's own card is served at the agent's `protocolVersion` and never translated to
another version. On agent-card discovery requests the Gateway changes it in two ways: its endpoint
URLs are rewritten to the gateway, and, when agent identity is configured, its
`agent-identity/v1` extension is replaced by a signed `agent-identity-credential/v1` presentation
(with the `didwebvh` feature, `agentDid` and `agentDNA` are added too). The URL rewrite covers
`supportedInterfaces`, `supported_interfaces`, `additionalInterfaces` and `additional_interfaces`,
in their original order, since in `1.0` order
encodes preference.

An extended card gets the same treatment on A2A and AP2 surfaces (on the outbound path, A2A and
AP2 transit points), whether it is returned as a JSON-RPC result (`GetExtendedAgentCard` /
`agent/getAuthenticatedExtendedCard`) or fetched over the HTTP+JSON binding
(`{route}/extendedAgentCard` in `1.0`, `{route}/v1/card` in `0.3`). JSON-RPC method names match
exactly as the A2A specification spells them. The HTTP+JSON path is checked as the Target sees it:
appended to the base path of the target endpoint (or the transit point's destination), resolved
the way the forwarded URL is resolved (dot segments, including `%2e`, and percent-escapes), and
also the way lenient Target routers resolve it (dropping `;` path parameters and empty segments,
and treating `\` as a separator), ignoring ASCII case. `extendedAgentCard` matches as the last
segment at any depth, so a tenant-scoped `{route}/{tenant}/extendedAgentCard` is a card; `v1/card`
matches only directly under the base path, so a deeper path such as `{route}/payments/v1/card` is
not a card. A root-level `{route}/v1/card` is a card on every A2A and AP2 surface, including one
whose Target serves its own `/v1/card` resource. A path that climbs out of the base path, or that
the gateway cannot parse, is treated as a card. So is a path whose `..` segments climb above the
root, which covers a `fabric://` target, where the peer gateway's Target base path is not known. Every method except `HEAD` and `OPTIONS` is
checked, because a Target may honour a method override header. A Target whose HTTP+JSON base sits
below its target endpoint is not covered. Its endpoint URLs are rewritten on inbound,
fabric and outbound paths, and on inbound paths it gets the same identity treatment when agent
identity is configured, with one difference: an `agent-identity-credential/v1` extension already on
an extended card never stands in for the agent's identity, even over Fabric, because a peer gateway
does not issue one on an extended card, so it can only come from a Target. The Target must present
`agent-identity/v1`. When agent identity is configured, every credential extension on an extended
card is removed and only the one the gateway issues is added, so none survives for an anonymous
identity. When managed identity is on, an extended card with no
`capabilities.extensions` array is answered with `502`. No identity VP is signed for an agent card
response, public or extended. On inbound and fabric paths it skips response extension inspection, like
the public card, so response validation rules do not apply to it; outbound transit points still
validate response extensions on both kinds of card.

When managed identity reads the identity from the response and cannot resolve it, a card or a
message response (on MCP, a response whose `_meta` should carry `serverIdentity`) is refused with
`422`. The code is `identity_extension_missing` when no identity is present: no `agent-identity/v1`
extension on the card, and no identity payload in a message's metadata or an MCP response's
`_meta`. It is `identity_validation_failed` when one is present but invalid: an `agent-identity/v1`
declared without its payload, a payload with no identity fields, a payload the identity schema or
rules reject, or, on a public card, an `agent-identity-credential/v1` whose `did` is not both the
holder and the subject of its presentation, or whose presentation is missing or not JSON. On an
extended card such a credential is ignored, so a card that carries only it is
`identity_extension_missing`.

A public card of an A2A or AP2 surface is the exception for a missing identity on the protected
slot: when it is a JSON object with a string `name` that carries neither `agent-identity/v1` nor
`agent-identity-credential/v1`, it is served without an identity credential, with its other
changes (URL rewrite, `agentDid` and `agentDNA`) applied and no Trust Recorder write. Any other
body keeps the `422`: one that is not a JSON object or has no `name`, one whose `capabilities` or
`capabilities.extensions` has another shape, and one listing either identity extension URI in any
letter case, so an identity the gateway did not check is never passed on. `agentDid` and
`agentDNA` name the surface's own did:webvh identity, which the operator configures, not the
agent's; the managed identity signal is the `agent-identity-credential/v1` extension, which such
a card does not carry. The gateway logs a `WARN` naming the surface, the `protected_identity` slot
and `identity_extension_missing` the first time a surface's card is built without an identity,
and again only after that card carried one, after the surface is created, changed or deleted, or
after a configuration reload or restart. This
holds on the card route, the agent card preview, a well-known card answered through ordinary
forwarding, a public card this gateway reads over Fabric, and a public card it serves to a peer
over Fabric. An invalid identity on a public card is still refused on the first four of those
paths. A missing identity on an extended card, a message, a stream or the external slot is still
refused. A public card this gateway serves to a peer over Fabric is never refused for its
identity: any identity error on it, an invalid identity included, serves the card without an
identity credential, and the gateway logs the error.

For the JSON-RPC binding, error responses and empty bodies are forwarded unchanged; a JSON-RPC error
is an object `error` with no `result`, and a `null` member counts as absent, so `"error": null` next
to a card still has the card rewritten. A card `result` is rewritten whatever the HTTP status. The
URL rewrite fails closed for an extended card: a successful response that is neither a JSON-RPC
error (on the JSON-RPC binding) nor a card the gateway can rewrite is answered with `502` rather
than forwarded. That covers an SSE stream, an empty HTTP+JSON body, a card or `result` that is not
a JSON object, both `result` and `error`, and a card with no endpoint field (`url`, `endpoint`,
`endpoints`, `supportedInterfaces` or `additionalInterfaces`) to rewrite, such as a wrapped card.
On the JSON-RPC binding the refusal is a JSON-RPC `-32603` error that echoes the request `id`; on
the HTTP+JSON binding it is a problem response. A non-success response that carries no card
`result` is forwarded unchanged.
A public card that cannot be rewritten is answered with `502` on the direct inbound path and
forwarded as received on fabric and outbound paths, except a compressed one, which an outbound
Transit Point of any protocol also answers with `502`: forwarded unrewritten, it would point
callers past the Transit Point.

A JSON-RPC batch that contains an extended-card call is rejected with `-32600` before it is
forwarded, whatever the surface's A2A validation level, `"off"` included, because a card inside a
batch response cannot be rewritten. A compressed card cannot be rewritten either, so every card
fetch, public or extended, on an Access Point or a Transit Point, is forwarded with
`Accept-Encoding: identity` in place of the caller's value, and a card compressed all the same is
answered with `502`. A direct fetch names the reason (`Upstream response is compressed`); over
Fabric an Access Point's caller gets `Upstream error: 502 Bad Gateway`, the receiving gateway's
status. Other A2A requests on a direct path keep the caller's `Accept-Encoding`, and their
compressed answers pass through unchanged, except streaming methods, requests to a Target that
binds a grant, and requests on a surface whose response policy or extension inspection reads the
answer, which ask for `identity` too; on such a surface a buffered answer compressed all the same
is answered with `502` (`Upstream response is compressed`), and so is an event stream compressed
all the same on such a surface or for a streaming method; over Fabric the sending gateway asks for an
uncompressed answer on every buffered request and the receiving gateway on every request it
forwards, framed streams included (see [`FABRIC.md`](FABRIC.md#fabric-receive-pipeline)).

Extended cards are detected the same way as the public card: from the request's JSON-RPC method or
path. Some requests are not recognised, and are forwarded like any other request with their
response not rewritten. These are accepted limits:

- a body the gateway cannot parse but the Target can, such as JSON with a UTF-8 byte order mark,
  when the surface's A2A validation is `"off"` (checked on the sending gateway for a `fabric://`
  target) and on outbound transit points;
- a JSON-RPC body with duplicate `method` keys, sent to a Target that keeps the first key where the
  gateway keeps the last;
- a JSON-RPC method name in another letter case, sent to a Target that matches method names
  case-insensitively;
- an HTTP+JSON base path below the target endpoint.

A Fabric caller's extended card is rewritten by the caller-side gateway only once that gateway
runs a version that recognises extended cards.

An extended card is always fetched by a caller, so with `from_jwt_claim` managed identity it needs
the caller's validated JWT claims like any other response; without them the request fails with
`JwtClaimsUnavailable`. Only the public card, which has no caller, resolves as anonymous.

A surface's agent card (the synthesized A2A-proxy card or a Managed Agent's rewritten card) is
served as `application/a2a+json` only when the caller's `A2A-Version` resolves to `1.0` and the
surface accepts `1.0`, or the caller lists that type in `Accept`; every other caller receives `application/json`. The response carries
`Vary: A2A-Version, Accept`, so a shared cache stores each variant separately. The onboarding
card served by the identity API (`/onboard/{uuid}/.well-known/agent-card.json`) is always served as
`application/json`.

### Accepting A2A 0.3

Whether a surface accepts `0.3` is its `access_point.a2a.accepted_versions` (see
[A2A surface settings](#a2a-surface-settings)); both versions are accepted by default. A surface that
does not accept `0.3` answers a `0.3` request, including one with no `A2A-Version` header, with
`-32009` and `"supported": ["1.0"]`. That reaches every negotiated request (see
[Version negotiation](#version-negotiation)): a GET that carries no `A2A-Version` header gets HTTP
`400` `-32009` as well. Agent-card discovery is not negotiated, so a headerless client can still
fetch the card; a Managed Agent's card lists whatever the agent published.

An A2A proxy surface's versions are fixed. A new one accepts `1.0` only, so its callers must send
`A2A-Version: 1.0`; one stored before per-surface settings keeps accepting `0.3` and `1.0` (see
[A2A surface settings](#a2a-surface-settings)).

Before removing `0.3` from a surface, check `agent_gateway_a2a_protocol_version_total` (see
[Observability Internals](OBSERVABILITY.md#a2a-protocol-version-metric)) for remaining `0.3`
traffic. Fabric traffic is counted on the sending gateway only (see
[Fabric coverage gap](#fabric-coverage-gap)). Refused callers
are counted with `negotiated_version="rejected"`.

The retired `a2a_legacy_compatibility` dashboard flag is read only when surfaces are loaded, to give
a surface stored before per-surface settings existed its accepted versions: `1.0` only if the flag
was off (see [A2A surface settings](#a2a-surface-settings)).

### Guidance for callers

- Send `A2A-Version: 1.0` on every call. A request without the header counts as `0.3`, and is
  refused by a surface that does not accept `0.3`, which includes a new A2A proxy surface.
- Read the endpoint from `supportedInterfaces[0].url`, the preferred interface, and fall back to
  the top-level `url` only for v0.3 cards.
- Confirm the Managed Agent behind a surface speaks v1.0 before switching, because the Gateway
  does not translate between versions.

What stays the same:

1. Conformant v0.3 callers keep working on surfaces that accept `0.3`, the default.
2. Both method spellings are accepted whatever version was negotiated, so a partly migrated client
   is not refused.
3. A Managed Agent's card is served at its own version; only its endpoint URLs and identity
   extension change.
4. The legacy discovery path `/.well-known/agent.json` still resolves.
5. `application/json` remains the default card media type.
6. Existing policies keep matching existing traffic, since the method reaches policy as sent. A
   deny-list still has to match `method_canonical`; see
   [Writing policy for both versions](#writing-policy-for-both-versions).

### Backend identity in task artifacts

On the response leg, the protected agent's identity extension is read from the status message
first and then from `artifacts[]` in document order; the first match wins, and a location that
declares the extension without its payload is reported as malformed rather than skipped. `history[]`
is never read, because it holds the caller's own messages. This applies to a bare Task (a `GetTask`
or v0.3 `message/send` result) and to the Task a v1.0 `SendMessage` result wraps in
`{"task": …}`.

When the identity is on the status message, the signed `agent-identity-credential/v1`
presentation replaces the raw extension there. An identity resolved from an artifact is used for
issuance and the Trust Recorder, but the artifact keeps its raw extension and no credential is
added to the reply.

The same locations apply over Fabric. The gateway in front of the Managed Agent resolves the
identity from them and places the presentation on the status message. The calling gateway reads
the presentation, or a raw identity extension, only from the status message, and never from
artifacts: the peer gateway never places a presentation in an artifact, so one found there, or a
raw identity there, did not come from it and is ignored
([`src/proxy/fabric_identity.rs`](../src/proxy/fabric_identity.rs)). On a `2xx` answer a
presentation must verify, name in its `domain` the Connection Point DID the request was sent from,
be unused, be in a proof format that can be keyed, and come from one of the issuers of the
connection to the peer gateway, or the answer is refused with `502`, as it is when the record
cannot take the presentation (see [Identity presentation receiver and single
use](SOURCE_AUTH.md#identity-presentation-receiver-and-single-use), which lists the accepted
proof formats). It is the answering Managed Agent's identity only when the
calling surface takes that identity from the payload (see
[`FABRIC.md`](FABRIC.md#peer-issuer-dids)).

Neither remaining location proves authorship: A2A artifacts carry no author, and the Gateway does not
validate responses. A Managed Agent that reflects caller content into its status message or an
artifact (by echoing it, tracing it, or under prompt injection) can therefore let a caller plant an
identity extension that resolves as the agent's own, with the managed-identity issuance and Trust
Recorder writes that follow. This rests on the trust placed in the Managed Agent; see
[`response_identity_candidates`](../src/proxy/backend_identity.rs).

### Event streams

An A2A or AP2 surface with a direct Target forwards an event stream as it arrives. When the Target
answers with a successful `text/event-stream` response, normally to `SendStreamingMessage` /
`message/stream` or `SubscribeToTask` / `tasks/resubscribe`, the Gateway reads one event, checks
it, forwards it, and only then reads the next
([`src/a2a/streaming.rs`](../src/a2a/streaming.rs),
[`src/proxy/handler/a2a_stream.rs`](../src/proxy/handler/a2a_stream.rs)). A slow caller therefore
slows the Target rather than filling a buffer. An agent-card response, an error status, or a
response that is not an event stream takes the buffered path.

The caller receives `text/event-stream` with the Target's status and end-to-end headers (plus the
x402 and delegated settlement receipt headers a buffered reply gets), `Cache-Control: no-store`,
`X-Accel-Buffering: no`, and a keepalive comment every 15 seconds. Each event is forwarded once, in
the Target's order, under its `event:` name; `id:` and `retry:` fields are dropped. The caller's
stream ends when the Target's does, so a terminal state (`TASK_STATE_COMPLETED`,
`TASK_STATE_FAILED`, `TASK_STATE_CANCELED`, `TASK_STATE_REJECTED`) or an interrupted one
(`TASK_STATE_INPUT_REQUIRED`, `TASK_STATE_AUTH_REQUIRED`) reaches the caller as the Target sent it,
and a clean end adds nothing. For a streaming method the Gateway asks the Target for an uncompressed
body (`Accept-Encoding: identity`) and sends the call once, whatever the surface's `retry` policy.
An event stream compressed all the same is not parsed: the caller gets `502` (`Upstream response is
compressed`).
The Target must send its response headers within the request timeout, or the caller gets HTTP `504`,
and the call is bounded by `[a2a] stream_max_lifetime_secs` on top of the request timeout; the
stream's own limits are in [Upstream Response Bounds](#upstream-response-bounds).

Each event's data must be a JSON object, the JSON-RPC response that carries the event. Before the
checks run, a v1.0 `StreamResponse` member (`task`, `message`, `statusUpdate` or `artifactUpdate`)
is moved into `result`, so the event reads like a non-streaming reply, and it is put back
afterwards. The checks are those a non-streaming reply gets on the Access Point, in the same order:

| Check | On each event |
| --- | --- |
| Protected and external identity | Resolved when the event claims an identity: a message that declares `agent-identity/v1` or `agent-identity-credential/v1`, or an identity payload where [backend identity](#backend-identity-in-task-artifacts) is read (a status message, a message, or an artifact, including the single `artifact` of an artifact update). An event without a claim is not resolved and nothing is signed for it. A slot that derives identity from a credential (`from_mtls`, `from_api_key`, `static`, `from_jwt_claim`) is resolved once, on the first event. A claim that cannot be resolved falls back to the request-path identity when there is one, and ends the stream otherwise. The first managed DID resolved for the protected agent holds for the whole stream: a later event that resolves a different one ends it. A slot that reads identity from the response (`from_payload`) also needs the stream to claim it: see the end-of-stream check below. |
| Response custom metadata | Injected into the event's `result`, which for a v1.0 event is the member's payload |
| Agent identity credential | Replaces the raw extension where the event's message declares it, as on a non-streaming reply |
| Response extension rules | Run on the event |
| Response policy | Evaluated on the event as it will be sent: `input.response.body` is the event, `content_type` is `text/event-stream`, and `is_error` is true for a JSON-RPC error event. One allow decision is recorded per stream, plus the deny that ends it. |
| Trust Recorder | Once per resolved DID, for the first event that resolved it and passed every check above |

The serverIdentity presentation a non-streaming reply gets when the caller declares the credential
extension is not added to events, and payload capture and UCP operation inference do not run on
them. Metrics, bytes and the connection count are recorded once, when the stream ends or the caller
disconnects; a stream the Gateway ended early, or one the caller left before it ended, counts as an
error.

Once the first event is sent the status can no longer change, so a failure ends the stream with a
JSON-RPC error event that echoes the request `id`, the event that failed is not sent, and the Target
connection is dropped:

```text
data: {"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"Response blocked","data":{"code":"response_policy_denied"}}}
```

| `data.code` | Cause |
| --- | --- |
| `response_policy_denied` | The response policy denied the event |
| `response_extension_rejected` | The event failed the response extension rules |
| `identity_extension_missing`, `identity_invalid_response`, `identity_validation_failed`, `identity_did_failed` | The event's identity claim could not be resolved, and the request path resolved no identity; `identity_extension_missing` also follows the last event of a stream that never claimed one (see below) |
| `identity_changed` | The event resolved a different protected agent DID than an earlier event of the stream |
| `upstream_event_invalid` | The event's data is not a JSON object |
| `upstream_event_too_large` | The event is larger than `[a2a] max_body_size` |
| `upstream_stream_idle` | The Target sent nothing for the idle timeout |
| `upstream_stream_lifetime` | The stream reached `[a2a] stream_max_lifetime_secs` |
| `upstream_stream_failed` | Reading from the Target failed |
| `stream_event_rewrite_failed` | A check produced an event that is not JSON |

When the Target ends its stream cleanly, one check runs on the stream as a whole. A reply without
an identity claim is refused on a slot that reads identity from the response, so a stream that
delivered at least one result is refused too when none of its events resolved an identity for
that slot. The refusal is an `identity_extension_missing` error event sent after the last event;
the caller has already received the events, unsigned, but sees the stream fail rather than end
cleanly. The protected slot is exempt when the request path resolved an identity, as on a
non-streaming reply, and the external slot is checked only when it is configured. A stream that
carried only JSON-RPC error events delivered no result and is not refused.

A `fabric://` surface and a Transit Point do not stream; see [Current limitations](#current-limitations).

### Fabric coverage gap

Version negotiation, both validation layers and the protocol-version metric run on the inbound path
of every A2A surface, including one whose target is `fabric://`: the sending gateway applies the
surface's accepted versions and validation level before the request is paid for or dispatched over
the fabric. The [fabric receive pipeline](FABRIC.md#fabric-receive-pipeline) on the receiving
gateway does not run them again. So on a G2G hop:

- the sending surface's `access_point.a2a` decides what crosses the fabric; the receiving surface's
  `access_point.a2a` is not applied to fabric requests;
- a request from a sending gateway that does not run these checks (a version from before they
  applied to `fabric://` targets) reaches the receiving gateway's Target unchecked, and the agent
  decides;
- `agent_gateway_a2a_protocol_version_total` counts the request on the sending gateway, not on the
  receiving one;
- an `agent_pay` policy with `a2a_method_filters` on the receiving surface is checked on Fabric
  receive without the envelope check, so a body the filters cannot match is charged there whatever the validation level.

A malformed envelope, a batch, or an `A2A-Version` a `fabric://` surface does not accept is refused
on the sending gateway, as on any other A2A surface, rather than forwarded for a conformant agent to
refuse. On upgrade, a fabric surface without its own settings is given them like any other surface
(see [A2A surface settings](#a2a-surface-settings)), and a warning names it.

Source authentication, gateway and surface policy, and Trust Check run on each leg.

Relevant implementation:

- [`src/a2a/version.rs`](../src/a2a/version.rs) owns negotiation, the accepted set, and generated-card interfaces.
- [`src/a2a/validation.rs`](../src/a2a/validation.rs) owns request-shape validation.
- [`src/a2a/errors.rs`](../src/a2a/errors.rs) builds the JSON-RPC error responses.
- [`src/a2a/url_rewriter.rs`](../src/a2a/url_rewriter.rs) rewrites Managed Agent card URLs.


### Current limitations

- **Streaming over Fabric and on Transit Points:** only a direct Target's event stream is
  forwarded event by event (see [Event streams](#event-streams)). Across a `fabric://` hop the
  receiving gateway reads the Target's `text/event-stream` body in full and returns it as one
  response, and a Transit Point buffers an A2A event stream the same way, so the caller sees nothing
  until the Target closes. Event order and terminal task states are preserved, but the whole stream
  must finish within the request timeout (`[a2a] timeout_seconds`, default 30 s, or the target's
  `request_secs`) and the bounds in [Upstream Response Bounds](#upstream-response-bounds). The
  per-event checks do not run on it, and the response checks that read the body find no JSON in
  it. A Managed Agent card that declares `capabilities.streaming`
  is forwarded unchanged on these surfaces too. The cards the Gateway generates (A2A proxy and
  onboarding) declare `streaming: false`, and those endpoints do not stream.
- **Signed cards:** there is no signature handling. URL rewriting and identity-extension
  replacement invalidate any `signatures[]` on a Managed Agent's card, and the signatures are passed
  through unchanged, so downstream verification fails.
- **Bindings:** only the JSON-RPC binding is served. A2A mandates no particular binding, so this is
  conformant; gRPC and REST are not planned.
- **Per-interface routing:** the rewrite points every interface URL (`supportedInterfaces[]`,
  `additionalInterfaces[]`) at the surface's one gateway endpoint and keeps each entry's
  `protocolBinding` and `protocolVersion`. An upstream that routes by interface loses that routing:
  a client that picks a `GRPC` or `HTTP+JSON` entry reaches the Gateway's JSON-RPC endpoint and
  fails, and one that picks a per-version path is forwarded to the surface's target endpoint rather
  than that path.
- **Reply shape:** the onboarding agent answers in the v0.3 shape (`kind`, `role: "agent"`)
  whatever version the caller negotiated. The A2A proxy picks the shape from the send method's
  spelling, not the negotiated version: `SendMessage` gets the `1.0` shape (`result.message`,
  `ROLE_AGENT`, parts without `kind`), and `message/send` gets the v0.3 shape (the message itself as
  `result`, `kind: "message"`, `role: "agent"`, `kind: "text"` parts), whatever `A2A-Version` the
  caller sent.

### A2A conformance harness

A2A behaviour is measured with the A2A project's own conformance suite, the
[A2A TCK](https://github.com/a2aproject/a2a-tck), rather than a hand-written checklist.
`scripts/a2a-conformance/` runs it end to end: `make a2a-conformance` runs the A2A `1.0` suite
and `make a2a-conformance-legacy` the `0.3` suite, both on the JSON-RPC binding.
[Its README](../scripts/a2a-conformance/README.md) covers options, pins, outputs and baseline
maintenance. CI runs both suites on every push to `main`, and on a pull request that changes the
harness or the A2A code listed in the `a2a` path filter of `.github/workflows/ci.yml`.

The suite's own test agent is measured twice with the same suite: directly, and through the
gateway. A forwarding target is scored on the tests whose outcome differs from the direct run, and
on those with the same outcome, other than a pass, and another message from the suite, so a failure of
the test agent itself never counts against the gateway, and a failure of the gateway on such a test
is seen when the suite words it differently. The A2A proxy is an agent in its own right and is
scored on its own failures.

| Target | Endpoint | Scored |
| --- | --- | --- |
| `direct` | The suite's test agent, without the gateway | On its own failures |
| `access-point` | A2A Access Point forwarding to the test agent, `validation: envelope` | Against `direct` |
| `access-point-full` | The same with `validation: full` | Against `direct` |
| `transit` | A2A Transit Point on the outbound listener, same agent | Against `direct` |
| `a2a-proxy` | A2A Access Point whose Target is an A2A proxy over a Direct Line stand-in | On its own failures |

Each entry in `scripts/a2a-conformance/expected/<version>/` names a test, its outcome, the cause
and, unless the outcome is a pass, a text the suite's message for it holds. A run fails on a
difference that is not listed, on a listed test whose message no longer holds that text, and on a
listed entry that no longer applies, and an agent's baseline also records how many tests pass. The
baselines are the record; this table summarises their causes:

| Target | Suite | Difference | Cause |
| --- | --- | --- | --- |
| `access-point`, `access-point-full` | `1.0` | The agent card has no `ETag` | The Access Point builds the card response itself from the rewritten JSON and copies no header of the agent's response; it sets `Content-Type` and `Vary` only |
| `access-point`, `access-point-full`, `transit` | `1.0` | The card lists `HTTP+JSON` and `GRPC` interfaces that do not answer | The rewrite keeps each entry's `protocolBinding` and points it at the JSON-RPC endpoint (see [Current limitations](#current-limitations)) |
| `access-point`, `access-point-full`, `a2a-proxy` | `0.3` | A JSON-RPC request the gateway refuses itself is answered with HTTP `400` | See [Error mapping](#error-mapping); the `0.3` suite requires HTTP `200` for a JSON-RPC error, and the agent answers the same request with `200`. The envelope and request-shape checks run on the Access Point only, so the `transit` target forwards such a request and shows no difference |
| `transit` | both | A URL ending in `/` is answered `404` | A Transit Point serves its path and any path below it, but a bare trailing slash matches neither route. The Access Point matches on the channel prefix and picks the surface afterwards, so it accepts both spellings |
| `transit` | both | Subscribing to a running task delivers nothing in time | A Transit Point buffers an event stream until the agent closes it (see [Current limitations](#current-limitations)) |
| `a2a-proxy` | both | Methods other than the send method answer `-32601` | The A2A proxy serves the send method only; the suites expect the error of the operation, such as `TaskNotFoundError` (`-32001`) |
| `a2a-proxy` | `1.0` | The reply has no `contextId` when the caller sent none; a `taskId` that does not exist is ignored | The A2A proxy echoes the `contextId` of the caller's message and keeps no tasks |
| `a2a-proxy` | both | A non-text part answers `-32602` | The A2A proxy supports text parts only. The `1.0` suite expects `ContentTypeNotSupportedError` (`-32005`) for an unsupported part; the `0.3` suite expects a data part to be accepted |
| `a2a-proxy` | `0.3` | A request whose JSON-RPC `id` is an object answers `-32602`, not `-32600` | Neither the envelope check nor the A2A proxy checks the type of `id`, so the request fails later on its params |
| `a2a-proxy` | `1.0` | The generated agent card has no `Cache-Control` and no `ETag` | The Access Point sends neither with any card it serves, generated or rewritten |

The A2A proxy's backend in the harness only echoes text, so the checks that need a task, an
artifact or a stream cannot pass there; its baseline marks those entries as not being findings.
In the `0.3` run its surface is stored accepting `0.3` and `1.0`, a setting the gateway keeps for
an older A2A proxy surface (see [A2A surface settings](#a2a-surface-settings)).

Not covered: the gRPC and HTTP+JSON bindings, which the gateway does not serve; a `fabric://`
Target; push notification delivery, which the test agents do not declare; and callers the
gateway authenticates, since the suite sends no credentials.

## Transit Point protocol

A Transit Point's `protocol` (`a2a`, `ap2`, `mcp` or `http`) is the protocol of its destination,
whatever protocol its surface speaks, and one surface can hold Transit Points of different
protocols. Agent Identity and policy input read the managed agent's request body as that protocol
writes it: `params._meta` (or top-level `_meta`) for MCP, `message.metadata` and the identity
extension for A2A and AP2. Workload Binding reads the transit token and the caller's credential,
not the body. The Access Point and a Transit Point read an MCP identity through the same
functions; an A2A identity is read by the same extension rules on each. An MCP identity schema is
written under the identity's meta field (`properties.agentIdentity`), as the Access Point reads
it; a schema written at the top level fails with `422` and a message saying to move it under the
meta field.

A Transit Point whose destination fixes a protocol must speak it: a `proxy://` MCP Proxy
destination needs `mcp`. A save with another protocol is refused with `400`, naming the Transit
Point, its protocol and the destination. A Transit Point does not forward to an A2A proxy, so a
save with an `a2a-proxy://` destination is refused with `400` whatever its protocol. A `fabric://` or HTTP(S) destination does not reveal its
protocol, so the configured one is trusted there and a request whose body speaks another protocol
is refused with `422` at runtime. The check runs when a surface is saved, not when a stored one
is loaded, so a stored mismatch is refused at its next save.

Response policy input still carries the surface's protocol in `SurfaceContext.protocol`, whatever
a Transit Point speaks.

## Target Credential Scope

A Target credential (`target.auth`, or a Transit Point's `target_auth`), and any delegated
credential the gateway attaches (see
[Target base path](CREDENTIAL_DELEGATION.md#target-base-path)), is sent only to URLs under its
Target or Transit Point destination. Before the credential
is attached to a forwarded request, the gateway checks the outbound URL against the Target
endpoint: the scheme, host and port must match (a default port matches an explicit one), and the
path must equal the Target's path or continue below it after a `/`. Both paths are compared after
decoding percent-encoded unreserved characters (`A`-`Z`, `a`-`z`, `0`-`9`, `-`, `.`, `_`, `~`)
and removing `.` and `..` segments (RFC 3986 sections 2.3 and 5.2.4). `%2F` is never decoded, so
`/base/%2Fx` stays under `/base` and `/base%2Fx` does not. A `;` parameter is part of its segment:
`/base;v=1/x` is not under `/base`. Below a non-root base path, a segment that a server could
still resolve as `.` or `..` is refused too, since some servers strip `;` parameters, decode `%2F`,
treat `\` as a separator or decode more than once: a dot segment with `;` parameters (`..;`,
`.;x`), a `.` or `..` beside an encoded slash or backslash (`..%2F`, `..%5C`, `%2F..`), and the
same spelled with escapes that decode into them (`%252e`, `..%252F`, `..%255C`, `..%3B`, `%u002e`,
overlong, fullwidth or other look-alike dots such as `%C0%AE` and `%E2%80%A5`), and a segment
with `%00`, a `%u` escape, or a `%25` left after three rounds of decoding. `%2F` and
`%5C` elsewhere in a segment (`/base/a%2Fb`) and `;` parameters on other segments
(`/base/x;v=1`) stay allowed. The query is ignored, and a Target with an empty or `/` path allows
every path on its origin. A `GET` or `HEAD` of the configured agent card location
(`access_point.agent_card_path`, or the Transit Point's `agent_card_path`) on the destination's
origin is also allowed for the Target credential; any other method there is refused, and a
request that would carry a delegated credential there is refused whatever its method.

A path the caller sent is the caller's error, so it is refused with `400` and reason
`target_path_refused`. On an MCP proxy the tool URL is built from the caller's tool arguments,
so it is refused the same way. Every refusal carries the detail "Target authentication failed".

| Path | Checked URL | Refusal |
| --- | --- | --- |
| Direct forward | The Target endpoint joined with the request path | `400 target_path_refused` |
| Fabric send (an Access Point with a `fabric://` Target) | The path after the route, which must not climb above the peer gateway's base | `400 target_path_refused` |
| Fabric receive | The receiving surface's Target joined with the forwarded path | ForwardResponse `400 target_path_refused` |
| MCP proxy `tools/call` (direct or over Fabric) | The REST URL the OpenAPI tool resolves, against the proxy's `base_url` with a trailing `/` added when missing | `400 target_path_refused` |
| Transit Point to an `http(s)` destination | The destination endpoint joined with the path after the Transit Point's listen prefix | `400 target_path_refused` |
| Transit Point to a `fabric://` destination | The path after the listen prefix, which must not climb above the peer gateway's base | `400 target_path_refused` |

Each row applies when the leg attaches either a Target credential or a delegated credential.
Fabric send checks a delegated credential only on a `2026-07-28` MCP request, the only one that
carries it to the peer. A `2026-07-28` MCP proxy call, on the direct path and Fabric receive,
is checked against the REST URL its path arguments build before any credential is resolved or
consent started, and the REST client's own base-path check (`400`, JSON-RPC error `-32602`)
described below stays as a second guard. A Legacy SSE fallback's advertised session endpoint
is checked when it is advertised, and a request whose body carries a delegated credential is
refused with `400 target_path_refused` when that endpoint is outside the Target base path. A
request refused for a delegated credential alone is recorded as a `target_path_refused` refusal at
`forward`. A surface's traffic mirror is sent neither credential, in a header or in `_meta`
(see [Target base path](CREDENTIAL_DELEGATION.md#target-base-path)).

On the MCP proxy, a path parameter value containing another path parameter's `{name}`
placeholder is also refused while the credential is attached, because the OpenAPI client
substitutes parameters one at a time and the value would be rewritten into another parameter's
place. It is refused as leaving the base: a `400 target_path_refused` and a
`target_auth_failed` record in the VP Audit Log with outcome `rejected`, whatever the `fallback`.
Any other value containing `{` or `}` is refused as invalid arguments by the gateway's REST client,
which sends the tool call, encodes each path parameter as one segment, refuses a braced or `.`
segment, and checks the base path after substitution. A refused request reaches neither the Target
nor any other host. A leg that attaches neither a Target credential nor a delegated credential
forwards as before. The 2026-07-28 MCP proxy path encodes
each path parameter as one segment and refuses a parameter that makes a segment `.` or `..`, and,
below a non-root `base_url` path, one that makes an ambiguous segment above (for example
`../admin`, sent as `..%2Fadmin`), with or without the credential. The refusal is an HTTP `400` with JSON-RPC error `-32602` and the message "Invalid tool arguments", answered before any request is sent; it writes no VP Audit Log record.

The forward clients do not follow redirects: a Target's 3xx is returned to the caller with its
`Location`, so the credential never follows it to another URL. This holds for the pinned direct
forward client, the pooled client used for `proxy://` surfaces, and the Fabric receive client.
A legacy MCP proxy `tools/call` that carries the Target credential, direct or over Fabric, is
sent by the gateway's REST client (the one the 2026-07-28 path uses) instead of `rmcp-openapi`'s
client, which follows redirects. It resolves the tool against the proxy's `base_url` with a
trailing `/` added when missing, as `rmcp-openapi` does (`/api/v4` reaches `/api/v4/pets/1`), and
returns the same tool result (`content` and `isError`; a legacy tool result carries no
`structuredContent`) for a JSON response, a failure status included, except as listed here. A 3xx
fails the call with "Tool execution failed: REST tool redirects are not permitted", and the
redirect target receives nothing. That client also applies the `mcp_http` size limits, encodes
each path parameter as one segment, and refuses a `base_url` with user info. It checks a 2xx
response against the tool's output schema, so a response the schema does not admit is a tool
error, "REST response does not match the tool output schema", where `rmcp-openapi`'s client
returns it as a success. The result text of a response that is not JSON leaves out the response
headers and the request body, a nonempty body that is neither an image nor UTF-8 text, whatever its
`Content-Type`, is an embedded resource holding its bytes (see [`MCP_METADATA.md`](MCP_METADATA.md)),
where `rmcp-openapi`'s client answers audio and video as "[Binary content: N bytes, ...]" and
any other body that is not an image as text decoded by its declared charset (UTF-8 when it
names none) with invalid bytes replaced, a file an operation declares inside its JSON answer
with `x-gateway-file` is an embedded resource too, where `rmcp-openapi`'s client answers the
JSON, and a call the gateway refuses names its cause in the client's own words ("Invalid REST
tool arguments", "REST tool execution failed", "REST tool response exceeds its configured limit")
rather than `rmcp-openapi`'s (for example "1 invalid parameter(s)"). Like the 2026-07-28 path, it
vets each call's backend with the policy the proxy's `base_url` was saved under (loopback and cloud
metadata refused, private ranges allowed) and pins the connection to the vetted address, so a host
that later resolves to a refused address fails the call with "Tool execution failed: REST tool
target is not permitted" before any request, and the credential is not sent. A tool call without
the credential still runs on `rmcp-openapi`'s client and is unchanged.

## Upstream Response Bounds

Every upstream response the Gateway buffers is bounded by size and by idle time, whatever the
protocol (`proxy::upstream_body::read_bounded`). This covers every response on the direct path
(for MCP, any that is not `text/event-stream`, plus a `tools/list` answered as SSE, which is
buffered for tool gating; for A2A and AP2, any that is not a successful event stream), every HTTP
response on a Transit Point, and the legacy Fabric receive
forward to the local Target, JSON or SSE. A Fabric receive failure is returned to the sending
gateway as a `ForwardResponse` with the same status. The Fabric receive agent-card hop and MCP
tool discovery (JSON or SSE, capped at the default `max_body_size`) are bounded the same way; a
card that fails the bounds is treated as missing.

An SSE stream the Gateway parses event by event rather than buffering whole (an MCP
`text/event-stream` passthrough, and Legacy SSE sessions) holds at most `[a2a] max_body_size` of
one incomplete event (the default 10 MB for Legacy SSE sessions). An event that grows past that
ends the stream, and a Legacy SSE session ends with it. An MCP `text/event-stream` passthrough also
ends when the upstream sends nothing for the surface's `mcp_http.stream_idle_timeout_secs` (default
60 s) or is still streaming at `mcp_http.stream_max_lifetime_secs` (default 3600 s).

An A2A event stream from a direct Target (see [Event streams](#event-streams)) is read one event at
a time. One event, as received and after the checks, may hold up to `[a2a] max_body_size`, and the
stream ends with an error event when the Target sends nothing for the surface's
`networking.timeout.idle_secs` (default 60 s; `0` leaves only the lifetime) or is still streaming at
`[a2a] stream_max_lifetime_secs` (default 3600 s, at most 86400 s). Anything the Target sends counts
as activity, a comment or keep-alive line included, and the idle time is counted only while the
Gateway waits for the Target, so a caller that is slow to read an event does not end the stream.
The same holds for the MCP passthrough's idle timeout. The Target must send its
headers within the request timeout, and the call to it is bounded by that lifetime plus the request
timeout.

The gateway keeps the Legacy SSE sessions of surfaces (`GET /sse` on `proxy://` and `fabric://`)
and those of standalone MCP proxies apart, and holds at most 10,000 of each. A `GET /sse` beyond
that, after sessions whose client has disconnected are dropped, is answered with HTTP `429` "Too
many active SSE sessions".

A Legacy SSE session belongs to the surface variant or standalone MCP proxy it was opened on, and
to the caller that opened it when that caller authenticated. A caller is known by its identity
hash; a JWT that names no principal by its verification and whole claim set, so a refreshed token
is another caller; any other credential without a hash by its authentication method and
principal. A caller that gives none of these opens a session that takes no messages. A session
opened by a caller that did not authenticate belongs to its surface variant or proxy alone, and
takes messages from any caller there. A session belongs to the variant serving it when it opened:
the one its alias named, or on the base route the default. Once that alias is pointed at another
variant, or the surface's default changes, its messages are answered `404` and the client opens a
new stream.

The `endpoint` event names the URL to post to: on a variant (`/route$alias/sse`) that variant's
route, and on a standalone MCP proxy the path it is served at, route prefix included
(`/mcp/owned/mcp/messages/?session_id=…`). A standalone MCP proxy authenticates `GET …/sse`
against the proxy the session is opened on. A `POST …/mcp/messages/?session_id=…` through another
surface, variant or proxy, or from another caller, is answered as an unknown session would be
(`404`), whichever MCP revision it uses, and nothing reaches the Target or the session's stream.
On a surface whose Target is an MCP server, which holds its own Legacy SSE sessions, a message POST
is passed to that server unless its `session_id` names a session a surface opened, which is
answered `404` the same way.
The gateway logs a POST for a session held for another caller, surface or variant as a warning
with the start of the session id, and records it as a `request_rejected` with reason
`legacy_sse_session_not_owned`; a standalone MCP proxy logs a POST for another proxy's session the
same way, without the record. Surfaces and standalone MCP proxies do not look up each other's
sessions: a POST that crosses between them is answered `404` as an unknown session, neither logged
nor recorded, and a surface whose Target is an MCP server passes a standalone MCP proxy's session id
to that server. A POST for a session that does not exist or has ended is neither logged nor
recorded.
Sent as `Mcp-Session-Id` on a `POST` by another caller, a session's id is an unknown session, even
when it was also registered for a Streamable HTTP stream.

A response waits at most 5 seconds for room in its session's buffer of 64 events; a client that
has not read by then loses its session and its stream ends, and no other session waits on it. A
POST whose answer could not reach its session's stream is answered `410` "SSE session
disconnected", on surfaces and standalone MCP proxies alike. The request has reached the Target
by then, so a client must not retry it as if it had not run. On a `proxy://` or `fabric://` surface,
an answer that cannot be forwarded as it is (empty, a failure that is not JSON-RPC, over 10 MiB,
or broken off before it ends) reaches the stream as a JSON-RPC error `-32603` with the request's
`id`, whose message says "Answer too large to forward" for one over 10 MiB and "Answer could not
be read" for one that broke off; the gateway logs the error that broke it off.

- A body larger than `[a2a] max_body_size` (default 10 MB, which also caps requests) is answered
  with HTTP `502` "Upstream response too large".
- A pause between chunks longer than the target's `networking.timeout.idle_secs` (Transit Point
  first, then surface; default 60 s; `0` disables it) is answered with HTTP `504`.
- A body still arriving when the target's `request_secs` expires (default `[a2a] timeout_seconds`
  direct and on Fabric receive, 30 s on a Transit Point) is answered with HTTP `504`. On Fabric
  receive the forward client's `[a2a] timeout_seconds`, or the caller's deadline, also caps the
  whole exchange.

For an SSE-shaped direct MCP request (`GET`, or `POST` accepting `text/event-stream`) the upstream
may take up to 24 hours to send headers; `request_secs` for a non-SSE body then counts from the
headers. A `text/event-stream` passthrough keeps the 24-hour limit; a buffered SSE `tools/list`
does not, and must end within `request_secs`.

Not bounded here: `fabric://` legs.

## Target Failure Answers

When the Target cannot be reached, gives no answer in time, or the gateway cannot authenticate
to it, the shape of the answer follows the protocol of the Access Point or Transit Point. The
HTTP status is the same for every protocol.

| Protocol | Answer |
| --- | --- |
| MCP | A JSON-RPC error with code `-32603`, the request's `id`, the message "Target unavailable" or "Target authentication failed", and `error.data.reason` (`target_unreachable`, `target_auth_misconfigured`, `target_auth_unavailable`) |
| A2A, AP2, HTTP | The problem document typed `https://a2a-protocol.org/errors/proxy-error` |

The MCP answer names no Target URL, secret or transport detail; those stay in the gateway log.
It applies on an MCP Access Point and on an MCP Transit Point.
[`MCP_METADATA.md`](MCP_METADATA.md) lists each failure, its status and the cases that keep
their own answer.

## MCP Answer Format

On the session revisions, an MCP Access Point keeps the format the MCP server chose. A successful
JSON answer to a `POST` stays `application/json` for a caller whose `Accept` takes JSON: across
every `Accept` field, the most specific of `application/json`, `application/*` and `*/*` that the
caller lists has a quality above zero, or there is no `Accept` at all. It is sent as one SSE
`message` event only to a caller whose first `Accept` field lists `text/event-stream` and that
does not take JSON, and when the MCP server answered a `tools/list` as an event stream, which the
Gateway buffers for tool gating. The same holds for the answers of an MCP proxy on a `proxy://`
Target. An `initialize` answer to a caller whose first `Accept` field lists `text/event-stream`
gets an `Mcp-Session-Id` when the MCP server sent none, whatever its format.

A direct MCP Access Point reads every answer it buffers, so it asks the MCP server for an
uncompressed one: `Accept-Encoding: identity` in place of the caller's value. A buffered answer
whose `Content-Encoding` names anything but `identity` all the same is refused with `502`
"Upstream response is compressed", rather than passed on with a body and framing that do not match,
and so is such an event stream, before any of it reaches the caller.

An MCP server that serves only the Legacy SSE transport refuses a plain `POST` with `404` or `405`.
The Gateway then sends the message through a Legacy SSE session it opens itself (`GET /sse`), on
the direct path and on Fabric receive, but only a request (a `method` and an `id`) that carries
no `Mcp-Session-Id`. Every request tries the plain `POST` first, a kept session included, so the
rule holds for each one. The session stream is asked for `Accept-Encoding: identity`, and one
compressed all the same is refused with `502` (`Upstream response is compressed`). That session is shared by every caller of the surface and gives each request
its own id, so a notification or a client's answer refused that way is taken with `202` and not
posted on it, where a cancellation or an answer naming an id would reach another caller's
request. The session's answer, a `tools/list` included, follows the caller's `Accept` as a
plain `POST`'s JSON answer does: JSON for a caller that takes JSON, one SSE `message` event for
one whose first `Accept` field lists `text/event-stream` and that does not take JSON. A `404` to
a message in a session means the session ended and a `400` is a
Streamable HTTP server refusing the message, so each reaches the caller as the MCP server sent
it. A request the session accepted is not sent again when the session ends before its answer
comes, since it may already have run: the caller gets `502`.

## MCP Validation Boundary

The session revisions `2024-11-05`, `2025-03-26`, `2025-06-18` and `2025-11-25` are active on
every MCP endpoint. They all open a session with `initialize` and carry it in `Mcp-Session-Id`, so
the gateway forwards them to the upstream, except that gateway-owned MCP Proxies answer
`initialize` themselves with `2024-11-05`. The Gateway recognizes `2026-07-28` per-request
metadata and mirrored HTTP headers on direct Access Points, Transit Points, standalone MCP Proxies
and Fabric receive, and admits and advertises that revision on every MCP endpoint. A gateway-owned
MCP Proxy advertises it alongside `2024-11-05` only, or alone when it has no legacy catalog. Fabric carries it only as framed streams; the buffered Fabric forward carries
the session revisions only. Revisions the gateway does not model are rejected as unsupported.

`2026-07-28` support is measured against the published MCP conformance suite with
`make mcp-conformance`, which runs the ordinary gateway binary; see
[`scripts/mcp-conformance/README.md`](../scripts/mcp-conformance/README.md) and the Conformance
Harness section of [`MCP_METADATA.md`](MCP_METADATA.md).

| Condition | HTTP / JSON-RPC result |
| --- | --- |
| Valid modern request whose upstream answers with a legacy (non-modern) result | HTTP `502` |
| Modern request whose upstream answers HTTP `400` with `-32000` or `-32600` and an id that is `null` or another request's, as a session-only upstream does | HTTP `400`, `-32022`, listing only the session revisions |
| Modern request whose upstream answers with any other error whose id is `null` or another request's | HTTP `502` |
| Request using an unmodelled revision such as `2099-01-01` | HTTP `400`, `-32022`, listing the revisions the endpoint supports |
| Malformed modern metadata | HTTP `400`, `-32602` |
| Missing, malformed, or mismatched mirrored headers | HTTP `400`, `-32020` |
| Modern-signaled POST with an empty body | HTTP `400`, `-32700` |
| Modern metadata declaring a session revision such as `2024-11-05` | HTTP `400`, `-32602`, mixed-era diagnostic |
| Modern POST body with duplicate keys, keys differing only in case, or a case-variant field the gateway reads | HTTP `400`, `-32600` (legacy: HTTP `200`, `-32600`) |
| PUT, PATCH or an extension method on an Access Point, Transit Point or Fabric receive | HTTP `405`, `Allow: POST, GET, DELETE, HEAD, OPTIONS` |
| A body on any method but POST, on an Access Point, Transit Point or Fabric receive | HTTP `400`, `-32600` |
| Legacy notification, or a client's answer to a request from the MCP server, to an HTTP Target | Forwarded; the MCP server's status, normally `202`, reaches the caller, except a `404` or `405` outside a session from a Legacy SSE-only server, which the Gateway answers `202` without posting the message on its shared session. A method other than `notifications/…` sent without an `id` is no notification: the Gateway answers it `204` and does not forward it. An answer to the Gateway's own `elicitation/create` is taken with `202` and not forwarded. Over a `fabric://` Target the sending Gateway answers a notification `204` itself and does not send it to the peer; a `proxy://` MCP Proxy answers it itself |
| Legacy `initialize` asking for a session revision | Forwarded unchanged, so the upstream negotiates the revision |
| Legacy `initialize` asking for a revision the endpoint does not serve | Forwarded asking for `2024-11-05`, so the session settles on a revision the endpoint serves |

The `initialize` cap is `cap_legacy_initialize` in `src/mcp/request_validation.rs`, applied
after `normalize_bytes` on the direct, Transit Point and Fabric receive paths, so an upstream
cannot settle a session on a revision the gateway then rejects.

An `MCP-Protocol-Version` header naming a session revision remains legacy traffic when modern
metadata is absent, even with mirrored `Mcp-Method` or `Mcp-Name` headers, and the header reaches
the upstream unchanged. An `initialize` with no `MCP-Protocol-Version` header is a legacy session
opening on the same terms. Mirrored headers are still validated, and `Mcp-Method` must name the
request's method, and `Mcp-Name` must match `params.name` on `tools/call` and `prompts/get` or
`params.uri` on `resources/read`. Every supplied `Mcp-Name` is validated, including for
methods without a mirrored name source. Complete Base64 sentinel markers trigger decoding; partial
markers remain plain ASCII, and overlapping markers fail without panicking.

Wire validation runs before generic method-prefix protocol classification. Modern `tasks/*`
requests therefore receive MCP validation errors instead of being classified as A2A. Requests
without modern signals retain legacy protocol-family handling.

The full single-object rules (batches, non-JSON and non-object bodies, and which fields are
case-checked) are in the HTTP Endpoint Admission section of [`MCP_METADATA.md`](MCP_METADATA.md#http-endpoint-admission).

## MCP Metadata Compatibility

Canonical metadata is carried in `params._meta` for requests and notifications and in
`result._meta` for successful responses. Affinidi-owned keys use the `io.affinidi.fabric/*`
namespace.

The Gateway also recognizes an explicit top-level `_meta` compatibility envelope for legacy
traffic. Canonical aliases are normalized, conflicting Gateway-owned values are rejected, and
modern-signaled requests cannot use the top-level compatibility envelope.

`AgentSurface.mcp_legacy_metadata_output` controls output placement for legacy traffic:

- `compatibility` is the default and preserves historical top-level output and aliases;
- `canonical` writes metadata to `params._meta` or `result._meta` with canonical keys.

The setting is inherited by Surface Variants. It changes legacy output shape but does not activate
the recognized modern revision.

Relevant implementation:

- [`src/mcp/meta.rs`](../src/mcp/meta.rs) owns metadata placement, aliases, and normalization.
- [`src/mcp/request_validation.rs`](../src/mcp/request_validation.rs) owns request classification and wire validation.
- [`src/mcp/identity.rs`](../src/mcp/identity.rs) owns identity extraction and injection.
- [`src/mcp_proxies/`](../src/mcp_proxies/) contains the REST-to-MCP adapter.

### MCP proxy exposure

An MCP proxy turns a REST API described by an OpenAPI spec into an MCP server. It
can be reached two ways:

- **Through a surface** whose target is `proxy://<proxy-id>`. Caller
  authentication, surface OPA policies, MCP tool policies, MCP tool gating and
  target auth all apply.
- **Directly**, on the `{prefix}/{endpoint_path}` route registered for each
  `mcp_proxies` prefix in `network.json`. This route carries no caller
  authentication or policy of its own.

`McpProxy.direct_access` (default `true`) controls the second. A proxy created
with `"direct_access": false` answers only through a surface; on the direct route
it is treated exactly like a path with no proxy (POST and `GET …/sse` answer 404,
and the `GET` route-info response reports `configured: false`), so its existence is
not disclosed. Records and create requests without the field keep today's behaviour.

Direct-route matching is on a path-segment boundary, and the longest matching
`endpoint_path` wins, so a proxy at `/foo` does not answer `/foobar`.

`McpProxy.managed_by` (optional, at most 64 printable characters) names the
product that maintains the proxy through the API. It is a label only and grants
or restricts nothing; on update, absent keeps it and an empty string clears it.

In the dashboard, the Add MCP Proxy wizard and the proxy's Routing tab carry an
"Also serve on its own route (no sign-in)" switch (on by default, matching the
API). With it off, the route fields are disabled, the Overview and Routing tabs
show the surfaces that front the proxy instead of a copyable route, and the
Sandbox tab points to a fronting surface's sandbox, since the direct route
would answer 404. The Proxies list shows each proxy's reachability and any
`managed_by` label; a managed proxy's edit page and delete confirmation warn
that changes may be overwritten by, or break, the managing product. The surface
builder's "via MCP Proxy" target notes whether the chosen proxy can also be
reached around the surface.

## Payment

This Gateway takes payment only by delegating it to agent-pay. A surface's
`target.payment_policy` of type `agent_pay` names a payment surface on a connected agent-pay
gateway, which owns the price, the accepted x402 and MPP methods, verification and settlement.
This Gateway decides whether a request is chargeable, sends agent-pay a payment request carrying any
credential the caller presented, over the fabric after policy and just before forwarding, and relays agent-pay's answer: a `402`
challenge, a receipt on the forwarded response, or a refusal. The policy fields, the request sent
to agent-pay and the full answer mapping are in
[Surface payment policy](CONFIGURATION_REFERENCE.md#surface-payment-policy) and
[Taking the payment](CONFIGURATION_REFERENCE.md#taking-the-payment).

A request that reaches a charging surface through another gateway, over a `fabric://` Target, keeps
the credentials that travel in the request: the x402 credential header, and a credential in the
body (the MCP `payment_signature` and `payment_credential` arguments, `_meta` and A2A metadata).
The sending gateway's header filter drops `Authorization`, so an MPP `Authorization: Payment ...`
credential is not relayed and the receiving gateway answers the request as unpaid. A client that
pays through a gateway hop sends an MPP credential in the body. A surface that charges the request
itself reads `Authorization: Payment ...` as received.

When agent-pay holds a payment for human review (`202 held_for_oversight`), the request is not
forwarded. An HTTP caller receives
`202 {"status": "held_for_oversight", "case_id", "reason"}`; an MCP or A2A caller
receives HTTP `200` with JSON-RPC error `1003` (`PAYMENT_PENDING`) and
`data {httpStatus: 202, case_id, reason}`. This Gateway does not poll the case, so the client
retries the request once the case is decided.

A surface with an enabled local `x402` or `mpp` policy is refused with
`503 {"error": "payment_unavailable"}` over HTTP and over the fabric, and saving one is refused
with `400 local_payment_unsupported`; see
[Migrating older policies](CONFIGURATION_REFERENCE.md#migrating-older-policies). x402
transactions recorded earlier are kept as they are and do not settle; see
[`x402.json`](CONFIGURATION_REFERENCE.md#x402json).

## AP2 Limitation

AP2 is controlled by `feature_flags.ap2_experimental`, which defaults to off. When disabled, an AP2
POST with a body is rejected with HTTP `501` after Gateway OPA and before payment handling or
forwarding.

When enabled, transformation still returns `501` if the Gateway cannot produce the required
cryptographic proof. The current implementation does not fabricate a proof to make the request
appear successful.
