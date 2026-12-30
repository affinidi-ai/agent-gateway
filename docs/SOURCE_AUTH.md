# Source Authentication and Managed Identity

Revision-specific internals of how the gateway authenticates an inbound caller and how
it derives the managed agent's DID. These are separate concerns and the source keeps
them separate: source authentication proves who is calling, managed identity names the
agent the request is on behalf of.

Use the hosted [identity documentation](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/concepts/identity/)
for product concepts. See [`POLICY.md`](POLICY.md#caller-identity-verification-in-policy-input)
for how a derived DID is graded in policy input, and [`FABRIC.md`](FABRIC.md#peer-issuer-dids)
for attribution on the fabric path.

Implemented in [`src/source_auth/`](../src/source_auth/) and
[`src/didauth/`](../src/didauth/).

## Source authentication

Configured on the Access Point as `caller_authentication.methods`, and on a Transit Point as
`source_auth` (see [Transit Point callers](#transit-point-callers)). Each method is a
`SourceAuthConfig`
([`models.rs`](../src/source_auth/models.rs)), which has five variants.

| Method | Serialized tag | Validates |
| --- | --- | --- |
| JWT bearer | `jwt_bearer` | An inbound bearer token against a JWT verification strategy |
| API key | `api_key` | A key extracted from the request against the secrets store |
| API key provider | `api_key_provider` | A key extracted from the request against the API Key Provider |
| DID Auth | `did_auth` | A DID Auth session token |
| mTLS | `mtls` | A TLS client certificate |

### How an API key is read

An `api_key` or `api_key_provider` method reads the key from the header its `extraction.field`
names. The header may carry the key bare or as a `Bearer` token, so `Authorization: <key>` and
`Authorization: Bearer <key>` both authenticate. The scheme matches in any case. An API Key
Provider key is looked up once, by the token after the scheme, or by the value as sent when it
has no `Bearer` scheme. The keys in an `api_key` secret are compared with the token and with the
value as sent, so a stored key that itself starts with `Bearer ` still matches. Any other scheme,
such as `Basic`, is compared as sent.

### Which claim names a JWT caller

A JWT verification strategy names the claim that identifies a caller with `principal_claim`
(default `sub`; the API field may be left out). The claim's value is the caller's subject in the
[identity hash](CREDENTIAL_DELEGATION.md#the-callers-identity-hash), and a claim other than `sub`
adds its name to the hash, so it decides which
delegated credentials a caller uses, `input.source_auth.subject`, and the caller key of
per-caller limits. Every method that points at the strategy, on an Access Point or a Transit
Point, identifies callers by the same claim.

- Choose a claim that is unique to one person and that the identity provider never lets them
  change. Microsoft Entra's `sub` is different for each application, so a caller's `sub` in one
  application differs from their `sub` in another; use `oid`, which is the same across a
  tenant's applications. The issuer is part of the hash too, so set `expected_issuer` to the v2
  issuer, `https://login.microsoftonline.com/{tenant-id}/v2.0`, and have the agent's API issue
  v2 access tokens (`requestedAccessTokenVersion: 2` in its app registration manifest). A v1
  access token carries `https://sts.windows.net/{tenant-id}/` instead, so the same `oid` would
  be another caller, and the strategy refuses the token. The issuer names one Entra tenant, and
  a user's `oid` differs in each tenant too, so an agent API that serves several tenants needs
  one strategy per tenant, each its own method. A claim a person can edit, such as an email
  address they control, lets them take another person's name.
- The value must be a non-empty string. A token without the claim, or with a value that is
  empty or not a string, is valid but names no caller: an Access Point answers `403`
  `identity-required` to a request that needs one, and no delegated credential is given. A
  policy still sees the request as authenticated, with `input.source_auth.subject` set to the
  placeholder `<none>`, and every such caller shares the per-caller limit key `jwt:<none>`, as a
  token without `sub` does under the default.
- The claim name is printable ASCII with no spaces, up to 128 characters. It names a top-level
  claim, matched case-sensitively: `Sub` is not `sub`, and `a.b` is a claim named `a.b`, not a
  path into `a`. Claims that name the token, its issuer, audience, client, tenant, session or
  lifetime are refused, since none names a person: `iss`, `aud`, `exp`, `iat`, `nbf`, `jti`,
  `azp`, `client_id`, `tid`, `idp`, `scope`, `scp`, `nonce`, `sid`, `act`, `cnf`, `typ`, `ver`,
  `auth_time`, `amr` and `acr`. Naming `sub` is the default, and is not stored.
- A strategy whose stored `principal_claim` is one the API refuses, such as one written to
  `_storage/` by hand, names no caller: the gateway logs a warning for it at startup, a surface
  save that uses it answers with a `Warning` header, and JWT source authentication through it
  answers `500`.
- `principal_claim` is fixed when the strategy is created. Changing it would change every
  caller's identity hash and orphan the credentials stored under the old ones, so an update that
  names a different claim is refused with `400`, and an update that leaves it out keeps it. To
  use another claim:
  1. Create a new strategy for the issuer that names the claim.
  2. Point every surface method, every credential provider whose
     `consent_identity_strategy_id` names the old strategy, and every credential provider whose
     `consent_confirmation.jwt_verification_strategy_id` names it, at the new one.
  3. Delete the old strategy. The delete answers `409`, naming the providers, while a credential
     provider's `consent_identity_strategy_id` or `consent_confirmation.jwt_verification_strategy_id`
     still names it ([Consent confirmation](CREDENTIAL_DELEGATION.md#turning-it-on)). Nothing
     checks surface methods, so point them at the new strategy first.
  4. Have callers connect again, since their identity hashes have changed.

  From step 1 to step 3, token exchange and `jwt-bearer` redemption refuse the issuer's tokens
  with `invalid_grant`, and with them the MCP OAuth path and its consents, so run those steps
  back to back.
- A release older than `principal_claim` ignores the field from the moment it loads the
  strategy: while it runs, the strategy names callers by `sub`, so every caller has another
  identity hash and the grants stored under the claim's hashes are not found. It also removes
  the field from storage the next time it saves the strategy. The API cannot restore it, since
  an update naming the claim is refused as a change: after upgrading again, edit
  `principal_claim` back into the strategy's record under `_storage/jwt_verification_strategies/`
  and restart the gateway (or see [`CONFIGURATION_RELOAD.md`](CONFIGURATION_RELOAD.md) for when
  a reload picks the edit up). Downgrade only with strategies that leave the claim unset.
- Two strategies for the same issuer that name different claims never share a caller: the
  claim's name is part of the hash, so the same person through each is a different caller, with
  credentials of their own, and one person's value in one claim never stands for another
  person's value in the other. A surface save warns when its Access Point, on the surface or in
  a variant, or a Transit Point accepts the issuer through both.
- For token exchange an issuer names callers by one claim in a tenant scope: a tenant's own
  strategies, or the appliance-global ones for a tenant with none. While two strategies of the
  scope name the issuer's callers by different claims, STS refuses that issuer's tokens, for
  every surface in the scope, even one that uses only one of them. Creating or updating such a
  strategy answers with a `Warning` header.
- Token exchange and `jwt-bearer` redemption ([STS](STS.md)) name a subject or actor token's
  subject by the principal claim of the strategy that verified it too, so an exchanged token's
  `sub` and `act.sub` carry that claim's value; on the MCP issuer, a subject from another issuer
  is bound to the issuer and, when the claim is not `sub`, to the claim's name. A credential
  provider's `consent_identity_strategy_id` matches the person who signs in to consent by its
  strategy's claim in the same way. The gateway's own tokens, such as the MCP resource tokens and
  ID-JAGs it issues, name their subject by `sub`.

### Tenant check of STS tokens

A JWT verification strategy can trust the tokens this gateway's [STS](STS.md) issues, under the
gateway DID or the MCP issuer. Every access token and ID-JAG the STS issues names the managed
connection it was minted for by its record id in `connection_id`, which never changes, unlike the
`client_id` an administrator can rename or reuse after a delete. After a token of either issuer
passes the strategy's signature, issuer, lifetime and audience checks, JWT bearer authentication
looks that connection up and accepts the token only when:

- the connection has no tenant (appliance-global), or
- the connection's tenant owns the surface, or the surface is global.

A token minted for a connection of another tenant, or naming a connection that no longer exists
or no connection at all, is an invalid credential like a token for another audience: on an Access
Point its `on_failure`, `public` setting and policy decide the answer, and a Transit Point
refuses it with `401`. That includes a token the STS minted before it named the connection in
`connection_id`, and any other JWT signed under the gateway DID without one, such as an AP2
presentation. The caller is not told that another tenant owns the
surface. The gateway log records the token's `connection_id`, `client_id` and `jti` and the surface's tenant, and
for a cross-tenant token the connection's tenant too. The check applies on every JWT Bearer
method of an Access Point or Transit Point, on the surface and its variants, to direct and Fabric
callers, whatever the method's audiences. While the managed connections cannot be read, including
when their store failed to open at startup, a token of either issuer fails as an internal error.
Tokens of any other issuer are not checked.

The MCP Resource Server ([`mcp_http.authorization`](MCP_METADATA.md)) runs the same check on the
resource tokens it verifies, on a surface's Access Point and Transit Points, over Fabric, and on an
MCP Proxy against the proxy's tenant. A refused token gets the `invalid_token` challenge, and a token
whose connections cannot be read the `503` one.

### Several methods on one Access Point

`methods` is a list, so one surface can accept callers with different credentials, for
example a JWT for internal users and an API key for partner agents, and the managed agent
keeps one identity. The first entry is the primary method. The gateway selects one method
per request ([`select_source_auth_method`](../src/source_auth/models.rs)) and verifies only
that method:

1. The method is the one whose credential the request carries: its header is present and not
   empty (for JWT bearer, `token_header` holding a token in `token_scheme`, so an MPP
   `Authorization: Payment` credential is not a JWT; otherwise `extraction.field`), or, for
   mTLS, a client certificate reached the gateway. No credential is read from the body, so a
   method that extracts from `mcp_meta` or `a2a_extension` is allowed only as the sole method.
2. A request that carries no method's credential is checked against the primary method, so
   it fails as a missing credential of that method.
3. A request that carries credentials for more than one method fails source authentication
   as the primary method, audited as `ambiguous_credentials`, and neither credential is
   verified, so a caller can't choose the identity the gateway asserts. Like any failed
   credential, it is refused on every Access Point that is not public (closed or legacy), with
   `on_failure: reject`, on an inbound `from_jwt_claim` identity, or beside protected resource
   metadata, and otherwise passed to policy as
   `input.source_auth.method == "failed"`. This includes a JWT or API key sent over a
   connection that presents a client certificate, on a surface that also accepts mTLS, and an
   MCP client's own `Bearer` token sent beside an API key when a JWT bearer method reads
   `Authorization`: the gateway cannot tell whose token it is.
4. A rejected credential is never retried with another method.

The order of the other methods has no effect.

Policy sees the method that verified the caller as `input.source_auth.method`, so a rule can
treat callers differently by method:

```rego
package surface.policy

default allow := false

allow if input.source_auth.method == "jwt_bearer"

allow if {
    input.source_auth.method == "api_key"
    input.source_auth.key_name == "partner-keys"
}
```

For `api_key`, `key_name` is the method's `secret_id`. An `api_key_provider` caller also
reports `method: "api_key"`, with the provider's key id as `key_name`, so a policy tells the
two API key methods apart by `key_name`.

Creating or saving a surface, and each of its enabled variants as resolved, refuses:

- two methods that read the same credential location: the same header, compared without
  regard to case, both `mcp_meta`, both `a2a_extension`, or two mTLS methods;
- a method that reads `mcp_meta` or `a2a_extension` when there is more than one method, since
  it could never be selected;
- more than one `did_auth` method, because the `/authenticate` endpoints serve one;
- a `from_jwt_claim` identity on the protected or external slot unless `jwt_bearer` is the only
  method; a Transit Point's own `from_jwt_claim` is held to that Transit Point's `source_auth`
  instead (see [Transit Point identity from its caller](#transit-point-identity-from-its-caller));
- an inbound `from_jwt_claim` identity with no `jwt_bearer` method, and an inbound
  `from_api_key` identity with no `api_key` or `api_key_provider` method;
- on an Access Point that publishes protected resource metadata, a JWT bearer method other
  than the primary: the discovery audience and challenge belong to the primary method.

Both identity rules follow from the caller: `from_jwt_claim` needs a verified JWT and
`from_api_key` a verified key. On a surface that mixes JWT and API key callers, an inbound
`from_jwt_claim` identity identifies the callers of a `jwt_bearer` method and an inbound
`from_api_key` identity those of an API key method. A caller authenticated by any other method,
or whose credential failed on a public Access Point, is served with no inbound identity, on direct
requests and Fabric send: none is derived from its credential or taken from its request body,
`input.agent.did` and the trust-registry claims its body makes are absent from policy input,
the raw identity payload, identity proofs and trust-registry claims in the message `metadata`
(`input.a2a.message.metadata`) or MCP `_meta` (`input.mcp.params._meta`, which also loses
`agentIdentity` and `didwebvhIdentity`) are absent too, in any letter case of their keys, and
the raw identity payload, identity binding VP and identity credential it puts in its request (and, in an
MCP `_meta`, `agentIdentity` and `didwebvhIdentity`), or
that Header Metadata Mapping copies from its headers, are removed before the Target, in a single
request or each request of a batch, from every A2A message location (`params.message`, `message`,
the bare body, `result.status.message`, `result.message` and `result`). A body the gateway cannot
read to remove them (not JSON, or nested deeper than it parses) is refused with `400` and a
JSON-RPC parse error (`-32700`), even with A2A validation `off`. So is an A2A or AP2 body with
duplicate or case-variant keys at any depth, or with a lone case variant of `params`, `message`,
`metadata`, `status` or `result` (`Metadata`), or of an identity proof key inside `metadata`, with
`400` and an invalid request error (`-32600`): a parser that keeps the first of two `metadata`
members, or reads `Metadata` as `metadata`, would read a proof the gateway removed from the last or
never found. The same holds for a lone `Params`, `Result`, `_META` or proof key of an MCP body
(the proof keys, including `agentIdentity` and `didwebvhIdentity`, under `_meta`,
`params._meta` and `result._meta`). A caller whose own credential
the inbound identity reads is refused for the same bodies, as to the identity credential key it
has removed; only its unreadable bodies are forwarded as they came. Keys that merely differ in
case elsewhere, such as in tool arguments or a data part, are refused only when two of them
collide. Each refusal is recorded as a `request_rejected` audit event, with reason
`invalid_envelope` for the parse error and `invalid_request_shape` for the invalid request error.
What an MCP POST gets depends on where it is refused: a collision, a lone `Params` or
`params._META` is refused at admission first, as `invalid_envelope` (a legacy MCP POST gets HTTP
`200` with `-32600`, a modern one `400` with `-32600` or `-32602`), and only a top-level `_META`,
a `Result`, or a differently cased proof key inside `_meta` reaches this check. It records
`invalid_request_shape` and answers as admission does: a legacy POST HTTP `200` with `-32600` and
a null `id`, a modern one `400` with `-32600`, echoing the request `id`. A filter for these
refusals therefore needs both reasons. The recorded `rpc_error_code` tells this refusal from a malformed A2A message: `-32600` for ambiguous keys, `-32602` for malformed A2A fields. The extension URIs that name
them stay, since they also ask for the responding agent's credential, and other metadata the
caller sends, such as a trust-registry `agent_did`, is forwarded unsigned as it came. On a direct
request, a body that carries no proof is forwarded byte for byte; Fabric send carries every
caller's body as a JSON value, and removes every presentation the caller put in it, whatever the
caller's method (see [What a peer receives](#what-a-peer-receives-over-fabric)). Policy tells
these callers apart by
`input.source_auth.method` and `key_name`. Fabric receive does not read these identities; the
request body sets the caller there.

A stored surface whose inbound `from_jwt_claim` or `from_api_key` identity has no method of its
kind, which a save refuses, refuses its verified callers as earlier releases did (`500`) rather
than serving them without an identity. Earlier releases made one exception, a request whose body
carried an identity presentation or `x-identity` fields, which they served under that identity;
it is refused too now. A caller whose credential failed is handled as before:
refused with `401` beside `from_jwt_claim`, and passed to policy with no identity beside
`from_api_key` on a public Access Point.

**Accepted risk:** a caller of another method is admitted with no identity by any policy that
does not check it. To keep such callers out, deny the methods that get no identity, for example
`input.source_auth.method != "jwt_bearer"` beside `from_jwt_claim`. A `from_jwt_claim` DID is
derived from the claim's value and the values of `namespace_claims` only, so with several
`jwt_bearer` methods trusting different identity providers and no `iss` in `namespace_claims`,
a user of one provider gets the DID of a user of another whose claim has the same value; set
`namespace_claims` to `["iss"]` there.

On an Access Point that publishes protected resource metadata, every caller-attributable
failure is refused before policy: a failed JWT with the discovery challenge, and a failed
credential of any other method with a plain `401`, so a bad credential never gets further
than none. This holds directly and over Fabric.

**Upgrading and rolling back.** Upgrading turns on every method of a stored surface: earlier
releases enforced only the first and ignored the rest, so a caller presenting a later method's
credential, which failed before, is now authenticated. Audit `caller_authentication.methods`,
on each surface and each variant override, before upgrading. At startup the gateway logs, at
`WARN`, one line per surface and per variant with more than one method, naming the methods
after the first ([`additional_source_auth_method_notices`](../src/config/proxy.rs)); the line
repeats on every start.

Surfaces stored before these rules may break them, because the gateway then enforced only the
first method and ignored the rest. Wherever surfaces load, at startup (from local storage,
DynamoDB or its cache), on a configuration or single-surface reload, and when a storage event
applies a surface another process wrote, a stored surface whose methods break them keeps only
its first method, when that method is valid alone, and so does each enabled variant overriding
its caller authentication ([`fall_back_to_first_source_auth_method`](../src/config/proxy.rs)).
The gateway logs an error naming the surface, the rule and each dropped method by tag,
credential location and non-secret references (strategy, secret, provider agent,
certificates), so it can be rebuilt. An active node's load persists the correction to local
storage ([`fall_back_to_first_source_auth_methods`](../src/surfaces/store.rs)); a standby
node, a storage event and a DynamoDB-sourced surface are corrected in memory only. A stored
`from_jwt_claim` identity on the protected or external slot without `jwt_bearer` as its only
method, and an inbound `from_jwt_claim` or `from_api_key` identity with no method of its kind to
read, are logged as a warning at startup, which says their verified callers are refused until the
surface is fixed, and refused on the next save, and so is a Transit Point `from_jwt_claim` whose
`source_auth` is not `jwt_bearer`.

Before rolling back to a release that enforces only the first method, remove every method but
the first. That release strips only the first method's header, so it would forward a later
method's credential, such as a partner's `X-API-Key`, to the Target.

The credential headers of every method are stripped before a request is forwarded, on each
inbound, mirror, Fabric and agent-card path. A JWT bearer method with `forward_header`
forwards its header only when it was the method selected for that request and its token
verified, so a request carrying several credentials forwards none, and a token that failed
verification never reaches the Target, even when policy lets the request through. A public
discovery read verifies no caller, so it forwards no token either. A Target that checks tokens
itself therefore gets no token the method's strategy rejects, such as one from another issuer
or for another audience: make the strategy and `audiences` accept the tokens it needs, or give
it its credential through target authentication instead. A `forward_header` method whose
`token_header` is `Cookie` forwards nothing, since an Access Point never forwards `Cookie`.
The token header is matched without regard to case or to `_` against `-`: a token is read only
from the header spelled as `token_header`, every other spelling is stripped, and a second token
under any spelling fails the caller.

An Access Point never forwards its caller's `Cookie` to the managed agent, directly or over
Fabric, a gateway receiving a Fabric request drops a `Cookie` its peer sent, and an MCP Proxy
never forwards its caller's `Cookie` to its REST API; a REST API that takes a cookie gets it
from a tool argument its OpenAPI specification declares. The cookies
belong to the host the caller called, which serves the dashboard too, so its session cookie
would otherwise reach the agent. For the same reason an Access Point's answer carries no
`Set-Cookie` the agent sent, so the agent cannot set a cookie on the dashboard's host. An
agent that needs session affinity or its own session must take it from a header, such as one
the agent returns in its answer and the caller sends back, not from a cookie.

A JWT bearer token is accepted only when it is signed with an RS256, RS384, RS512, ES256,
ES384 or EdDSA key from the strategy's key set, its `iss` equals the strategy's expected
issuer, it has an `exp` that has not passed and, when it has an `nbf`, that time has come,
each with 60 seconds of leeway. `aud` must name one of the method's `audiences`, except on an MCP
Access Point that publishes protected resource metadata, where `aud` must name the resource of
the route called. A request whose token header
carries more than one value in the method's `token_scheme` fails, whatever the values, on an
Access Point, a Transit Point and over Fabric. A value in another scheme, such as an MPP
`Payment` credential beside the `Bearer` token, does not count.

A remote key set is cached per strategy for its `Cache-Control: max-age` (24 hours without
one), never for less than a minute, even with `max-age=0`, and never for more than 24 hours, so a
signing key the provider withdraws stops being trusted within a day however long a `max-age` it
sends. A token naming a `kid` the cached keys lack fetches the keys again, at most once a minute
for each strategy, counted from the last such fetch that completed: a rotated key is found by the
first token that names it, but tokens with made-up `kid` values cannot make every request fetch
from the key server, even when they arrive together or the fetch fails. A fetch runs apart from
the request that started it, so a caller that disconnects neither cuts it short nor escapes that
limit: the fetch completes, counts, and answers the tokens waiting for it. A token naming a key published within that minute is refused as an invalid
credential (`401`) until the minute has passed. This is an accepted risk: it happens only when a
provider signs with a key within a minute of publishing it, ends by itself, and does not affect a
provider that publishes keys ahead of use, as OpenID Connect key rollover recommends. The OIDC
dashboard sign-in answers `503` in the same case instead, since the browser retries. One fetch runs at a time for each strategy, so tokens
that arrive together while its keys are missing or expired share it. A fetch that fails is not
tried again for a minute:
meanwhile every token checked against that strategy gets the same failure at once, except that
cached keys that have expired, or expire within that minute, are still used until a minute past
the later of the failure and their expiry, once, so failed fetches around the time they expire do
not refuse every caller. These rules hold
for every check
against a remote key set: JWT bearer callers, token exchange, consent confirmation (where a key
the keys lack within the minute counts as keys unavailable), and the OIDC dashboard sign-in and
its back-channel logout, which fetch the provider's keys
([`oidc.json`](CONFIGURATION_REFERENCE.md#oidcjson)).

An Access Point `jwt_bearer` method must name at least one audience, unless the Access Point
publishes protected resource metadata; the admin API refuses a save without one with `400`, on
the surface or in a variant's overrides. For an identity provider whose access tokens carry no
`aud`, such as Amazon Cognito, set `audience_claim` to `client_id` or `azp` and list the clients
the method accepts in `audiences`: the named claim must then be a string that matches one of
them, and `aud` is not checked. That binds a token to the client it was issued to, not to the
gateway, so a token a listed client was issued for another service is accepted too. Callers it
verifies therefore get no per-user delegated credentials: the admin API refuses, with `400`,
such a method on a surface or variant with a credential binding, on its Target or a Transit
Point, whose `consent_mode` is `on_demand`, `pre_authorize` or `elicit`, and a binding with
external consent or delegated credentials for Fabric callers are withheld from its callers.
`audience_claim` is `aud` by default, must be `aud` beside protected resource metadata, and must
be `aud` on a Transit Point.

Neither `client_id` nor `azp` tells an access token from an ID token, and the gateway does not
check the token type in these modes. Amazon Cognito puts `client_id` only on access tokens, and
its ID tokens carry `aud` instead, so use `client_id` there. Some providers, such as Keycloak,
put `azp` on ID tokens as well, so in `azp` mode a listed client's ID token is accepted as an
access token; where the provider marks the token type, require it in surface policy from
`input.source_auth.claims`, for example `typ` or `token_use`.

A method stored without `audiences`, from before that rule, keeps loading and skips the audience
check, so it accepts a token its identity provider issued for any other service. The gateway
warns about each one at startup and in a `Warning` header on each save of its surface, and a
save that keeps the stored method unchanged is accepted, so an unrelated edit still saves; a
save that changes it must name an audience. A variant keeps such a method too when it is added,
copied or renamed, as long as the surface or one of its enabled stored variants has the same
method. A disabled variant is not validated on save, so a method only a disabled variant has
never counts: enabling that variant is refused until its method names an audience. Such methods
are deprecated and will be refused in the next major release, 2.0.0: list the audiences the
method accepts, or set `audience_claim`.

An MCP Access Point whose first method is JWT bearer can also publish RFC 9728 protected
resource metadata naming the authorization server that issues its tokens, with
`caller_authentication.protected_resource`. See
[`MCP_METADATA.md`](MCP_METADATA.md#authorization-server-discovery-for-caller-authentication),
and [Choosing How an MCP Access Point Checks Tokens](MCP_METADATA.md#choosing-how-an-mcp-access-point-checks-tokens)
for when to use it instead of the gateway STS Resource Server path.

The gateway builds one source authentication middleware at startup. If its JWT
verification strategy store (`jwt_verification_strategies/`, next to the secrets storage
directory) cannot be opened, the gateway refuses to start and names that path, rather
than serving surfaces whose caller authentication would be skipped. A request, direct or
over Fabric, that reaches a surface with caller authentication configured while no middleware
is installed is refused with `500` rather than forwarded unauthenticated.

### Closed and public Access Points

`access_point.public` and `caller_authentication.on_failure` decide whether an Access Point
admits callers without a valid credential
([`agent_surface.rs`](../src/config/agent_surface.rs)).

| `access_point.public` | Meaning |
| --- | --- |
| absent | A legacy surface: one the admin API did not create, such as a surface built from DynamoDB or restored or edited by hand without the field. A caller whose credential is missing or invalid is refused, as on a closed Access Point, whatever `on_failure` stores; the gateway decides this when it serves the request and writes nothing to the stored surface. Without `caller_authentication` it admits every caller and is always ready. |
| `false` | Closed. The admin API writes it on every surface it creates when the request does not set `public: true`. A failed caller is refused whatever `on_failure` stores, including on a surface edited by hand. |
| `true` | Public: callers without credentials are admitted. On every save the admin API sets `caller_authentication.on_failure` to `continue`, on the base and on every variant override that sets `caller_authentication`, so a caller whose credential fails goes on to policy. Every save answers with a `Warning` header. |

On a closed surface the admin API, on create and on every update:

- saves a surface, or an enabled variant, whose Access Point has no `caller_authentication`
  method, and answers with a `Warning` header saying it is not ready for external access. An MCP
  Access Point protected by `mcp_http.authorization` counts as authenticating its callers;
- sets `caller_authentication.on_failure` to `reject`, on the base and on every variant
  override that sets `caller_authentication`;
- keeps the stored `public` value when an update leaves it out, so a client that drops the
  field cannot reopen the surface.

#### Legacy Access Points after upgrading

v1.0.7 and earlier handed a caller whose credential was missing or invalid to policy on
a legacy surface (no `public`) that authenticates callers without `on_failure: reject`, an
inbound `from_jwt_claim` identity or protected resource metadata, so such a caller reached the
Target unless a policy denied `input.source_auth.method == "failed"`. Every surface created before
v1.0.4 (2026-11-02), built from DynamoDB, restored from an older backup or edited by hand
without `public` is legacy, unless it was later closed or made public. Such a surface now
refuses that caller with `401` before policy and the Target, on direct inbound, `proxy://` MCP
Targets, `a2a-proxy://` Targets and Fabric receive, as a closed Access Point does. Nothing is
written to the stored surface.

Callers that stop working after the upgrade:

- clients whose key or token is revoked, expired, wrong or for another audience, which reached
  the Target unnoticed;
- callers that send no credential at all, such as internal services, scripts and monitors;
- anonymous callers a policy admitted on purpose (an "anonymous tier");
- partners over Fabric when the sending surface checks the same credential header: the sending
  gateway strips that header, so every partner request arrives without it (see
  [`POLICY.md`](POLICY.md#failed-caller-authentication)).

Callers with a valid credential, public and closed surfaces, and legacy surfaces without
`caller_authentication` (which still admit every caller) are unaffected.

These refusals return before the surface rate limit, as on a closed Access Point (see
[Closed and public Access Points](#closed-and-public-access-points)), so repeated wrong
credentials no longer use up its budget, and are not throttled by it either. Use high-entropy
API keys, and limit requests per client upstream of the gateway if credential guessing is a
concern.

To find the affected surfaces and callers:

- from storage, with no traffic needed: a surface is affected when it stores no `public` and
  its Access Point, or an enabled variant, sets `caller_authentication` without
  `on_failure: reject`, an inbound `from_jwt_claim` identity or protected resource metadata;
- before upgrading, look in the audit log for `auth_failed` events with `blocking: false` on
  surfaces stored without `public`: each is a caller that is now refused. Public surfaces
  record the same event and are unaffected. The VP Audit Log keeps `auth_failed` only while
  it is in the `audit_events` selection (Settings › VP Audit; see
  [`OBSERVABILITY.md`](OBSERVABILITY.md)), so select it, ahead of the upgrade, to see these
  callers;
- after upgrading, the gateway logs a warning when it starts (not on a configuration reload,
  a storage refresh or a backup restore, so restart after one) for each active legacy surface
  whose base or enabled variant now refuses such a caller (one that authenticates callers without protected
  resource metadata, `on_failure: reject` or an inbound `from_jwt_claim` identity, which refused
  already), naming the surface:
  `This Access Point is configured for authenticated callers only. Any request without valid
  credentials is denied with a 401 Unauthorized response. To allow requests from those callers,
  switch the Access Point to Public access.`.

To keep handing failed callers to policy, mark the surface public (`access_point.public: true`,
the **Public access** switch). To make the refusal explicit in storage, close it
(`access_point.public: false`, set through the API or the JSON editor). Either writes `public`, which releases
before v1.0.4 cannot load (see [Upgrading and rolling back](#upgrading-and-rolling-back)). A
surface built from DynamoDB takes the same setting from an optional `public` attribute on its
item: a boolean, or the string `"true"` or `"false"`. Any other value is ignored, so the surface
keeps no Public access setting, and the gateway logs a warning naming the item and the type of value it held (never
the value), at start and on a later load.

#### Not ready Access Points

A closed Access Point (`public: false`) without source authentication (no
`caller_authentication` method and, on MCP, no `mcp_http.authorization`) is not ready for
external access. Only `public: false` closes an Access Point: a legacy surface with
`on_failure: reject` and no method stays ready and admits every caller. The state is derived
from the surface as served, base or variant, and never stored, so the Access Point serves as
soon as a save adds source authentication or sets `public: true`. Until then it refuses every
request, discovery reads included, with `503` before source authentication, policy and the
target, on direct inbound, `proxy://` MCP Targets, `a2a-proxy://` Targets and Fabric receive.
MCP callers get a JSON-RPC error carrying the request id; other callers get
`application/problem+json`. The body says only that the Access Point is not available; the
reason is logged, and each refusal is recorded in the Audit Log as `request_rejected` with the
reason `access_point_not_ready`. Legacy and public Access Points are always ready for this
reason, and so are onboarding surfaces, which capture a request and never forward it. A surface
that derives a DID from an API key it may not use is not ready too, whatever its Access Point;
see [Provider keys when a surface goes live](#provider-keys-when-a-surface-goes-live).

Surface responses carry a read-only top-level `access_point_status`, `ready` or
`not_ready`, for the surface the Access Point URL serves: the default variant when the surface
has one, otherwise the base. Variant responses carry it for that variant. `ready` does not mean
the surface serves: a surface refused for its API Key Provider keys stays `ready` and answers
`503`. Look for `rule="provider_key_tenant"` in the gateway log, or a `revoked` key in
`api_key_references` below; see
[Provider keys when a surface goes live](#provider-keys-when-a-surface-goes-live).

A surface read (`GET /v1/surfaces/{id}`) and the create, update and patch responses of a
surface that names an API Key Provider key id, in its base or any variant, also carry a
read-only `api_key_references`: one `{ "key_id", "status", "blocking" }` per distinct id, sorted by id,
with the ids the gate checks (a legacy Caller Context secret only when a key of that id
exists). `status` is `active` or `revoked` for a key of this surface, `missing` when no key
has the id, `unavailable` for a key of any other surface, whose status is never reported,
and `unknown`, as the gate's `store_unavailable`, for every id when the API key store cannot be
read, and for an id no loaded key folder holds while a key folder cannot be loaded. A
same-tenant key of another surface that still serves under `warn` is `unavailable` too: a
surface names only its own keys. The field is absent when the surface names no key id, and on
the surface list and variant responses. The surface's own key folder is read from disk for it,
so a key of the surface another node revoked, deleted or created is reported as stored; when
that folder cannot be read, its keys are `unknown`, as they are while the surfaces owning its
keys cannot be read. `blocking` is `true` exactly when the provider key gate refuses the surface
for that id, judged from the same rules: for a `revoked` or `missing` key, and for an
`unavailable` key when that key is revoked, as the gate refuses a revoked key in both modes, or
when `tenant_credential_isolation` is `enforce`, except for a legacy Caller Context secret whose
owning surface no longer exists, which the gate does not refuse. It is `false` for an `active`
or `unknown` one. Another surface's revoked key stays `unavailable`; the surface's
`serving_status` already shows that it does not serve.

Beside `api_key_references`, the same responses carry a read-only `serving_status`: `serving` or
`not_serving` as the verdict this node keeps on the surface's key ids stands, without saying
why, and `not_judged` while it keeps none. It is read only from that kept verdict, never from
the API key store, so it is per node and eventually consistent, and it is not part of
`access_point_status`.

A surface read (`GET /v1/surfaces/{id}`) and the create, update and patch responses of a
surface that names an API Key Provider key id, in its base or any variant, also carry a
read-only `api_key_references`: one `{ "key_id", "status", "blocking" }` per distinct id, sorted by id,
with the ids the gate checks (a legacy Caller Context secret only when a key of that id
exists). `status` is `active` or `revoked` for a key of this surface, `missing` when no key
has the id, `unavailable` for a key of any other surface, whose status is never reported,
and `unknown`, as the gate's `store_unavailable`, for every id when the API key store cannot be
read, and for an id no loaded key folder holds while a key folder cannot be loaded. A
same-tenant key of another surface that still serves under `warn` is `unavailable` too: a
surface names only its own keys. The field is absent when the surface names no key id, and on
the surface list and variant responses. The surface's own key folder is read from disk for it,
so a key of the surface another node revoked, deleted or created is reported as stored; when
that folder cannot be read, its keys are `unknown`, as they are while the surfaces owning its
keys cannot be read. `blocking` is `true` exactly when the provider key gate refuses the surface
for that id, judged from the same rules: for a `revoked` or `missing` key, and for an
`unavailable` key when that key is revoked, as the gate refuses a revoked key in both modes, or
when `tenant_credential_isolation` is `enforce`, except for a legacy Caller Context secret whose
owning surface no longer exists, which the gate does not refuse. It is `false` for an `active`
or `unknown` one. Another surface's revoked key stays `unavailable`; the surface's
`serving_status` already shows that it does not serve.

On every Access Point that is not public (closed or legacy), on a public one stored with
`on_failure: reject`, and with an inbound `from_jwt_claim` identity, a missing or invalid
credential is refused
with `401` before policy and the target, on direct inbound, `proxy://` MCP Targets,
`a2a-proxy://` Targets and Fabric receive. These refusals return before the surface rate limit,
so they don't use up its budget: an anonymous caller can't exhaust the budget of the callers it
protects, and repeated wrong credentials aren't throttled by it either. Use high-entropy API keys
and limit requests per client upstream of the gateway if credential guessing is a concern. MCP callers get a JSON-RPC error carrying the request id; other callers get
`application/problem+json`. A JWT bearer method adds a `WWW-Authenticate: Bearer` header. The refusal says only
`Caller credential missing or invalid`; the reason is logged. Public discovery reads, the DID Auth ceremony and
onboarding surfaces are unaffected.

On Fabric receive, when the gateway verified exactly one credential, read from a header the
request carries, and refuses it with `401` (plainly or with the protected resource discovery
challenge), its `ForwardResponse` also names that header in the envelope field `caller_refusal`
(`{"credential_header": "x-api-key"}`, lowercase), never in the body. A missing credential,
credentials for more than one method, a credential read from the body or a client certificate,
and a public Access Point get no `caller_refusal`. The sending gateway uses it to tell its own
Target credential being refused from any other `401` (see [Target credential refused by the
peer gateway](CREDENTIAL_DELEGATION.md#target-credential-refused-by-the-peer-gateway)).

Create and update responses are the saved surface plus `access_point_status` and, when it
names a key id, `api_key_references`. A save warns
in `Warning` headers (code 299), before the Transit Point warnings described below, when the
Access Point is public, when it or an enabled variant is not ready (a variant's warning is
prefixed `variant '<alias>': `), and when a legacy surface authenticates no caller and so
admits every caller. A write request that sends a response back unchanged has its top-level
`access_point_status`, `api_key_references` and `serving_status` dropped before parsing.

A gateway rolled back to a release without these fields cannot load the surfaces that store
them, which is every surface created after the upgrade; see
[Upgrading and rolling back](#upgrading-and-rolling-back).

### Failed credentials with `on_failure: continue`

On a public Access Point, whose saves store `on_failure: continue`, a missing or invalid
credential does not refuse the request. `on_failure: continue` stored on any other Access Point
has no effect: closed and legacy ones refuse the caller.
That includes an mTLS certificate that lacks the configured binding field. The request
continues with no caller identity, and policy sees `input.source_auth` as
`{"method": "failed", "attempted_method": ..., "reason": ...}`. Only server-side errors,
such as missing configuration or an internal failure, block the request with `500`
([`errors.rs`](../src/source_auth/errors.rs)). Such a request, including one that carries
credentials for more than one method (`ambiguous_credentials`), is forwarded without the
surface's stored target credential, or the A2A proxy's Direct Line secret, on each inbound
and Fabric forwarding path: direct inbound, `proxy://` MCP Targets, `a2a-proxy://` Targets,
Fabric send and Fabric receive. A Transit Point refuses such a caller itself (see
[Transit Point callers](#transit-point-callers)). A surface with no caller authentication at
all sends that credential for every caller, and is held to
[`target_source_auth`](CREDENTIAL_DELEGATION.md#target-credential-rules-on-the-request-path):
in `warn` a warning is logged once, in `enforce` the credential is withheld and a new or
changed Target authentication, or a new `a2a-proxy://` Target, on such a surface is refused on
save. To reject
unauthenticated callers at a public Access Point, close it (`public: false` with caller
authentication), or attach a policy that denies them:

```rego
package surface.policy

default allow := false

allow if not deny

deny if input.source_auth.method == "failed"
```

See [`POLICY.md`](POLICY.md#failed-caller-authentication).

A request to an Access Point whose inbound identity is `from_jwt_claim`, or to an MCP Access Point that
publishes protected resource metadata, direct or over Fabric, is the exception: a missing or
invalid credential is refused with a `401` before policy (the discovery challenge on a direct
MCP request), see
[`MCP_METADATA.md`](MCP_METADATA.md#authorization-server-discovery-for-caller-authentication).

### mTLS

Two trust modes, in [`MtlsTrust`](../src/source_auth/models.rs):

| Mode | Behaviour |
| --- | --- |
| `Pinned { certificate_ids }` | Accepts only those exact certificates, matched by SHA-256 fingerprint of the stored leaf DER. No chain verification. References certificates whose `kind == ClientLeaf`. |
| `Ca { ca_certificate_ids, … }` | Verifies that the presented leaf chains to one of the configured CAs. References certificates whose `kind == Ca`, and can require the TLS Client extended key usage. |

The identity taken from the certificate is chosen by `MtlsIdentityBinding`. Every mode
except `Fingerprint` fails at runtime when the certificate does not carry the field.

| Binding | Takes |
| --- | --- |
| `fingerprint` | Lowercase hex SHA-256 of the leaf DER. Always available. |
| `subject_cn` | Subject Common Name |
| `dns_san` | First DNS SubjectAltName |
| `uri_san` | First URI SubjectAltName. SPIFFE IDs arrive through this mode. |
| `ip_san` | First IP SubjectAltName, rendered canonically |
| `subject_rdn { oid }` | An arbitrary RDN by OID from the Subject DN, for example UID as `0.9.2342.19200300.100.1.1` |

The certificate reaches the gateway either from a directly terminated TLS handshake or
forwarded as an XFCC header from a proxy listed in `tls.client_auth.trusted_proxies`.
An XFCC header from any other source is not trusted.

### DID Auth

A two-step ceremony: `POST /authenticate/challenge` issues a challenge, and
`POST /authenticate` accepts a JWS over it. Either request body may hold at most 64 KiB; a
larger one is refused with HTTP `413` before it is parsed.

```mermaid
sequenceDiagram
    participant C as Caller
    participant G as Agent Gateway
    C->>G: POST /authenticate/challenge
    G-->>C: Challenge, valid 300 s by default
    Note over C: Signs the challenge as a JWS<br/>with its DID key, EdDSA by default
    C->>G: POST /authenticate with the JWS
    Note over G: Checks the DID against allowed_dids,<br/>and the iat against the permitted skew
    G-->>C: Session token, valid 86400 s by default
    C->>G: Later requests carry the session token
```

| Setting | Default | Notes |
| --- | --- | --- |
| `allowed_dids` | empty | Empty means any DID is accepted, so a surface with it takes no binding with external consent ([`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#external-consent-on-a-transit-point)), and the gateway names it in a `WARN` at startup, as it names each enabled variant whose own DID Auth accepts any DID |
| `challenge_ttl_seconds` | 300 | Capped at 3600. A longer challenge widens the replay window. |
| `session_ttl_seconds` | 86400 | Capped at 86400. A session is a bearer token. Only the first caller-authentication method mints sessions, so the cap applies to the surface's first method and to each variant's own. A save that sets a value above the cap is refused; a stored value above it still loads, is named in a `WARN` at startup, and its sessions last 86400 seconds, and a save that keeps it is accepted. |
| `allowed_algorithms` | `["EdDSA"]` | The verifier recognises `EdDSA`, `ES256` and `ML-DSA-87` (an ML-DSA-87 verification method, as a `publicKeyMultibase` Multikey or an `AKP` JWK); a value outside that set is rejected at validation time |

Each answer to `/authenticate` resolves the caller's DID. Surfaces whose DID Auth accepts any DID
share 8 resolution slots, and surfaces with `allowed_dids` share another 8. Within each pool, the
answers of one tenant's surfaces, or of one surface without a tenant, hold at most 2 slots at once,
so no single tenant or surface can hold every slot of its pool. A surface with `allowed_dids`
refuses an unlisted DID's answer with `401` `did_not_allowed` before it resolves anything, as its
challenge endpoint does, so answers for DIDs anyone chooses cannot hold up sign-ins on surfaces
that only listed DIDs reach. An answer is checked against its challenge token
before it waits for a slot, so an answer that names no challenge issued for its DID on this surface
gets `401` `challenge_mismatch` without resolving anything. Each pool admits at most 32 answers at
once, resolving or waiting, and at most 8 of one tenant or surface without a tenant; past that an
answer gets `503` `resolver_busy` at once. An answer that waits more than 2 seconds for a slot gets
`503` too. A refusal before the answer is verified, such as a `503`, leaves its challenge usable, so
the same signed answer can be sent again; only a verified answer uses its challenge up. A resolution that gives no DID Document within 10
seconds fails the answer. A DID whose document failed to resolve is
refused for 60 seconds without another fetch, and the refusal leaves the challenge in place too.
Each pool keeps its own memory of failures, so a failure caused through a surface that accepts any
DID does not refuse that DID on a surface with `allowed_dids`. Each memory holds up to 100,000
failed DIDs; past that, a new failure is not remembered until older ones expire. A refusal from the
memory answers like a resolver failure (`502`, `resolver_error`) and is counted under its own
`result` label, `resolver_recently_failed`. A failed answer's `details` name the DID but not the
resolver's error text, which goes to the log only. These limits apply to `/authenticate` answers;
the DID proof checked when a connection is set up resolves without them.

**Accepted risk:** the 8 slots for surfaces that accept any DID are shared by every such surface,
variant and tenant on the gateway. A challenge costs nothing, and a fresh DID is never in the
failure memory, so a client that keeps answers for DIDs on slow hosts in flight, through such
surfaces of at least 4 tenants or surfaces without a tenant, can keep sign-ins on every such
surface at `503` for as long as it does. Set `allowed_dids` on a surface whose sign-ins must stay
available. The slots for surfaces with `allowed_dids` can be held the same way only through
answers for slow listed DIDs of at least 4 tenants or surfaces without a tenant.

A challenge is a token the gateway signs with a random key that lives as long as the process, so
a restart invalidates every challenge in flight (a client asks again) and an answer captured
before one cannot be replayed after it. Sessions and challenges belong to one instance: DID Auth
does not support several active instances behind one address. It names the DID, the surface and variant, its expiry and a
nonce, so the gateway stores nothing when it issues one: any number of challenges for one DID are
valid at once, and a request for a challenge cannot push out another caller's. The answer's JWS
names the challenge it answers; the gateway checks that token, that it was issued for this DID on
this surface and variant and has not expired, verifies the signature, and only then records the
nonce as answered. A request with a bad signature uses nothing up, so a third party who knows a DID
cannot burn that DID's sign-in, and a second answer to the same challenge is refused. An answer
that names no challenge is refused before the gateway resolves the DID, which costs a network
fetch for some DID methods. A DID is at most 2048 bytes. The per-client-IP limit on challenge
requests and on answers (each counted on its own) is the optional
[`didauth_throttle`](CONFIGURATION_REFERENCE.md).

`IAT_SKEW_SECONDS` is 120 ([`verify.rs`](../src/didauth/verify.rs)). A JWS is rejected
when its `iat` is more than 120 seconds in the future. The backdating allowance is
wider, at 30 times that value.

A session authenticates only at the view it was minted on: the surface, and the variant
whose `/authenticate` minted it, or the base surface. Every request it carries is checked
again against that view's `allowed_dids` as they are then, so a DID removed from the list,
or left out of a list added since, is refused at once, not when its session expires. No
session authenticates more than 86400 seconds after it was minted.

Sessions are kept in the `didauth` subdirectory of `[storage_paths] sessions`, apart
from dashboard sessions. At startup the gateway moves any DID Auth session files it
finds in `sessions` itself into that subdirectory.

DID Auth sessions and dashboard sessions are each stored under the SHA-256 hash of the
session id or token, in hex. No file name or file holds a value that authenticates;
a presented session id or token is hashed to find its session. At startup the gateway
removes every session file not named by its hash, such as one an earlier version named
by the session id or token, and that caller authenticates or signs in again.

Workload Binding supports `caller_source: did`, which tags the Workload Binding
presentation with the caller's identity hash as `user_hash` (see
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#the-callers-identity-hash)).

### Authorization server metadata module (developer reference)

[`src/authz_metadata/`](../src/authz_metadata/) fetches and validates an authorization
server's metadata document and returns the issuer, the URL the document came from, the
`token_endpoint` and the `jwks_uri`. An issuer is acceptable only when it has no whitespace,
Unicode spaces such as a no-break space or a line separator included, and no control
character anywhere, leading, trailing or inside; the raw string is checked before it is
parsed, and a failure is `invalid_url` before any DNS lookup or request.
Let P be the issuer path with its trailing slashes removed. An origin issuer (empty P, with or
without a trailing slash) has two attempts, in this order: `{origin}/.well-known/oauth-authorization-server`
(RFC 8414), then `{origin}/.well-known/openid-configuration`. A path issuer has three: the
RFC 8414 URL with P inserted after the well-known name
(`{origin}/.well-known/oauth-authorization-server{P}`), the OpenID Connect URL with P inserted
(`{origin}/.well-known/openid-configuration{P}`), then the OpenID Connect URL with P appended
(`{origin}{P}/.well-known/openid-configuration`). The first acceptable document wins. The
`issuer` in the document must equal the requested issuer byte for byte. `token_endpoint` and
`jwks_uri` are both required, `jwks_uri` too although RFC 8414 makes it optional, because the
gateway validates JWT access tokens and needs the issuer's keys; a document without either is
`invalid_document`. Both must be absolute `http` or
`https` URLs of at most 2048 characters, with no whitespace, control characters,
credentials or fragment, not a cloud-metadata address, and not a weaker scheme than the
issuer: an `https` issuer with an `http` endpoint is an invalid document under every posture.
The schemes are compared as parsed, so their case does not matter.

The client profile (`discover_client`, `parse_client_metadata`) reads the same documents
for an OAuth client of the server, such as a credential provider checked against its
issuer (see [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#external-consent-providers)).
It requires `authorization_endpoint` and `token_endpoint`, and makes `jwks_uri` optional:
many authorization servers publish none, and a client that never validates the server's JWTs
does not need its keys. It also returns `revocation_endpoint`, `registration_endpoint`,
`code_challenge_methods_supported`, `token_endpoint_auth_methods_supported` and
`authorization_response_iss_parameter_supported` when the document has them. Every endpoint
it reads passes the endpoint rules above, the method lists must be arrays of strings and the
flag a boolean, and a member that is `null` counts as absent. The inbound profile
(`discover`, `parse_metadata`) is unchanged and still requires `jwks_uri`.

| Limit | Value |
| --- | --- |
| Body size | 64 KiB (`MAX_METADATA_BYTES`), set per call by `DiscoveryOptions::max_bytes` |
| Timeout | 10 s, set per call by `DiscoveryOptions::timeout`, applied once to resolving the host and again to the HTTP request from connecting to reading the last byte. One fetch can take up to twice the timeout, and `discover` can make three fetches for a path issuer and two for an origin issuer, so up to six or four times the timeout in all |
| Redirects | Refused |
| DNS | The egress guard can resolve the host more than once; the connection is pinned to the addresses of the last, vetted resolution. An IPv6 literal host cannot be pinned and fails as `blocked`. Pinning does not hold when a proxy is configured: inbound JWT and MCP discovery read `HTTPS_PROXY`, `HTTP_PROXY` and `ALL_PROXY` (also in lower case) and, on macOS and Windows, the system proxy settings, and the proxy resolves the host again and connects to an address nobody vetted. Only a fetch with `DiscoveryOptions::direct`, which an external consent provider's issuer metadata uses, ignores every proxy and always connects directly |
| Status | Only a 2xx response is read |

The caller chooses an `EgressPosture`. `Strict` accepts `https` only: `get_bounded` and
`discover` refuse an `http` URL or an `http` issuer as `invalid_url` before any DNS lookup or
request, and an `http` `token_endpoint` or `jwks_uri` makes the document invalid. `Strict` also
blocks loopback, unspecified, RFC 1918, link-local and unique-local addresses.
`CloudMetadataOnly` accepts `http` and `https`, for operator-trusted callers such as a local
authorization server, and blocks only cloud-metadata addresses, allowing loopback and private
ranges. An `http` issuer, possible only under `CloudMetadataOnly`, may have `http` or `https`
endpoints. The posture
applies to the metadata URL at fetch time. It also applies to the discovered
`token_endpoint` and `jwks_uri` at parse time, where under `Strict` a literal IP host or a
`localhost` name in a blocked range makes the document invalid. A name that only resolves to
a private address cannot be known without DNS, so it passes parsing. The caller must therefore
fetch these URLs with `get_bounded`, or another pinned client, under the same posture, which
blocks such a name at fetch time. The JWT Bearer JWKS client (`src/jwt_bearer/jwks.rs`)
always uses a pinned client that refuses only cloud metadata, loopback and unspecified
addresses, so a `jwks_uri` discovered under `Strict` must not be handed to it; fetch it with
`get_bounded` under `Strict`.

A failure is a `DiscoveryError`. `failure()` returns the `DiscoveryFailure`, `code()` a
stable string, `message()` fixed text that is safe in an API response (it never carries a
resolved address or a transport error) and `detail()` text for logs only. The error's
`Display` output includes the detail, so it is for logs only too. Both `code()` and
`message()` reveal the kind of failure, for example that a host is blocked or unreachable, so
a caller that serves untrusted parties should log them and return one generic message
instead.

| `code()` | Meaning |
| --- | --- |
| `invalid_url` | The URL or issuer is not an absolute `http` or `https` URL without credentials (`https` only under `Strict`), the issuer has a query or fragment, or the issuer contains whitespace or control characters |
| `blocked` | The egress posture refused the URL or its resolved address, the host name did not resolve, or the host is an IPv6 literal |
| `unreachable` | Resolving the host timed out, the connection failed or timed out, or the body could not be read in time |
| `http_status` | The server answered with a status outside 2xx, including a redirect |
| `too_large` | The body exceeded the size limit |
| `invalid_document` | The body is not a JSON object, or a required field is missing or unacceptable, including an endpoint with a weaker scheme than the issuer or, under `Strict`, a non-`https` endpoint |
| `issuer_mismatch` | The document's `issuer` differs from the requested issuer |

`discover` tries the URLs in order and stops at once on `invalid_url`, `blocked` or
`unreachable`. Otherwise, when every attempt fails, it returns the most specific failure among
all of them, from least to most specific: `http_status`,
`too_large`, `invalid_document`, `issuer_mismatch`.

| Function | Use |
| --- | --- |
| `discover(issuer, posture, options)` | Fetches and validates, trying the URLs in order |
| `discover_client(issuer, posture, options)` | As `discover`, under the client profile |
| `parse_client_metadata(body, issuer, metadata_url, posture)` | Pure: validates a document already in hand under the client profile |
| `metadata_urls(issuer)` | Pure: the candidate URLs for an issuer, in order: two for an origin issuer, three for a path issuer |
| `validate_issuer(issuer, posture)` | Pure: the issuer checks `discover` makes before any request; protected resource metadata uses it for the authorization servers it advertises |
| `parse_metadata(body, issuer, metadata_url, posture)` | Pure: validates a document already in hand |
| `get_bounded(url, posture, options)` | The pinned, bounded GET, reusable for a JWKS fetch |

```rust
use crate::authz_metadata::{discover, DiscoveryOptions, EgressPosture};

match discover(issuer, EgressPosture::Strict, DiscoveryOptions::default()).await {
    Ok(metadata) => use_endpoints(&metadata.token_endpoint, &metadata.jwks_uri),
    Err(error) => {
        tracing::warn!(code = error.code(), detail = error.detail(), "discovery failed");
        respond_with("The authorization server could not be reached");
    }
}
```

The module has no metrics, audit or storage coupling and no tenancy or strategy types in its
signatures, so callers record outcomes themselves from `code()`.

## Transit Point callers

Every Transit Point authenticates its callers in at least one of these ways, all set on the
Transit Point:

| Way | Set with | Use it when |
| --- | --- | --- |
| [Transit token](#transit-token) | `require_transit_token: true`, the default | The caller is the surface's managed agent, serving a request that came through the Access Point or, over Fabric, from a paired gateway. The token names that request's caller |
| Resource access token | `mcp_http.authorization`, MCP Transit Points only | The caller can obtain an access token for the Transit Point from the gateway's STS (see [`MCP_METADATA.md`](MCP_METADATA.md)) |
| [Source authentication](#transit-point-source-authentication) | `source_auth` | The caller holds a credential of its own: an API key, a JWT from an identity provider, or a client certificate. Agents that cannot carry a transit token, such as cloud-hosted ones like Copilot Studio, use this |

A Transit Point that sets none of them must say so with `allow_unauthenticated_callers: true`.
It then serves anyone who reaches it, through this gateway and with its target credentials,
such as a `target_auth` key. Set it only on a Transit Point that sends no credential, or one
only trusted callers can reach: its outbound listener bound to loopback, with no external URL
other hosts reach, and no inbound listener sharing a host name with it (see
[Reachable from other hosts](#reachable-from-other-hosts)).

The admin API refuses with `400`, on the surface or in a variant's overrides, a Transit Point
that:

- authenticates no caller and does not set `allow_unauthenticated_callers`;
- sets `allow_unauthenticated_callers` but authenticates its callers;
- sets both `source_auth` and `mcp_http.authorization`;
- sets a `source_auth` a Transit Point does not support, such as a `jwt_bearer` that names no
  audience or whose `audience_claim` is not `aud`, or one the Access Point's rules refuse, such
  as mTLS trust that names no certificate;
- sets `delegated_credentials_for_fabric_callers` but does not require a transit token, the
  only way a Fabric caller reaches it (see [Transit token](#transit-token)).

A Transit Point that sets `delegated_credentials_for_fabric_callers` on a surface, or in a
variant, whose Access Point caller authentication cannot tell a partner's users apart (anything
but a resource token, or a `jwt_bearer` method that names an audience, matched against `aud`,
through a JWT verification strategy that names an issuer) is saved with a `Warning` header saying so, and
releases nothing to Fabric callers. With `api_key`, for example, every key in the secret, the
partner's and direct callers' alike, would be one caller with one grant (see
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#the-caller-on-a-transit-point)).

A surface stored with such a Transit Point still loads, with a warning in the log naming the
Transit Point and, for one a variant defines, the variant, but the Transit Point refuses every
request with `503`, discovery reads included. Two kinds serve their callers instead: a Transit
Point that sets `allow_unauthenticated_callers` but authenticates its callers keeps
authenticating them, and one that sets `delegated_credentials_for_fabric_callers` without
requiring a transit token serves its callers as before and releases nothing to Fabric callers,
since it never reads the token that names them. The caller of a refused request is told only
that the Transit Point is unavailable, as a JSON-RPC error on an MCP Transit Point and a problem
JSON otherwise; the reason is logged.

`transit.source_auth`, on the surface's `transit` block rather than a Transit Point, is not
enforced. The admin API refuses a surface that sets it, on the surface or in a variant's
overrides, with `400`. A surface stored with it, on the surface or in a variant's overrides,
still loads, with a warning in the log, but its Transit Points refuse every request with `503`
in the same way; one set only in a variant refuses that variant's requests. A variant never
lifts the surface's refusal, a complete variant whose shared transit settings leave
`source_auth` out included.

The Surface Builder's Transit Point panel has a **Who can call this Transit Point** section
with the transit token switch, a **Caller authentication** choice (an API key from the secret
store or from the provider, or a JWT bearer with its strategy, audiences, token header and
scheme), and an **Open to any caller** switch that asks for confirmation. The switch shows
while the Transit Point has no transit token, `source_auth` or `mcp_http.authorization`, and
while it is already marked open; choosing the token or a method turns the marking off. An
empty token scheme is allowed: the gateway then reads the token as the raw header value. The
API key provider validates the surface's own keys, the same keys an Access Point using the
provider accepts, so the panel warns that the Access Point's callers can call the Transit Point
too; an API key from the secret store keeps a separate set of callers. A dashboard save writes
the provider's `agent_id` from the surface being saved, so a Transit Point copied from a
template accepts the new surface's keys, not the original's. A `source_auth` set through the API with
mTLS shows as such and is kept; the panel does not edit it, nor DID Auth, which a Transit
Point does not support. The panel applies the rules above before the save: a Transit Point that
authenticates no caller and is not open, one that is open beside the token or a method, and a
method that is missing its secret, header, strategy or audience cannot be saved, and the panel
says why. A refusal from the admin API shows in the same section in plain words. Turning
caller authentication off sends `"source_auth": null`. The panel does not show
`delegated_credentials_for_fabric_callers`; a dashboard save keeps it while the Transit Point
still requires the transit token and the surface's caller authentication still tells a
partner's users apart.

These rules hold for a `PUT` of the surface and for a `PUT`
of one variant (`PUT /v1/surfaces/{id}/variants/{variant_id}`), for the Transit Points its
overrides list. An omitted `source_auth` in a `PUT` keeps the stored
one; `"source_auth": null` removes it, and so does a merge `PATCH` of the surface or the
variant whose `transit.points` leave it out, since a merge patch replaces the whole list. The
save rules above then apply, so a Transit Point left with no caller authentication is refused
with `400` unless it requires a transit token or is marked `allow_unauthenticated_callers`. A
`PUT` that omits `allow_unauthenticated_callers` keeps it while the Transit Point still
authenticates no caller, and drops it once the Transit Point authenticates its callers. A
`PUT` that omits `delegated_credentials_for_fabric_callers` keeps it while the Transit Point
still requires a transit token, and drops it once it does not; a value the `PUT` sends is
saved. A `PUT` matches each Transit Point to the stored one by `id`, and a Transit Point sent without
an `id` gets a new one, so a `PUT` that omits both the `id` and `source_auth` drops the stored
`source_auth`: a Transit Point that still requires a transit token is saved, authenticated by
the token alone, and one that does not is refused with `400`. Send each Transit Point's `id`
back. A Transit Point with a `consent_mode: external` binding is the exception: sent without
its `id`, it keeps the stored id of the Transit Point with its alias in the same list, so it
keeps these stored settings too
([`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#when-a-binding-is-removed)). A write's
`transit_point_source_auth` is ignored (see below), so the dashboard never sends it.

### Upgrading and rolling back

A release that predates Transit Point `source_auth` ignores a Transit Point's `source_auth`
and `allow_unauthenticated_callers`. It would serve a Transit Point that relies on
`source_auth` to anyone who reaches it, with its `target_auth` credential, when the transit
token is off, and without the `source_auth` check when it is on. So a surface with a Transit
Point that uses `source_auth`, on the base or in a variant, is stored with
`transit_point_source_auth: true`. The gateway sets it on every save and when it loads a
stored surface, including one written outside the API, and drops it once no Transit Point
uses `source_auth`; a value a write sends is ignored. A release that predates it refuses that
whole surface at load (it skips and logs it) instead of serving its Transit Points without
`source_auth`: on such a release the surface is down, not open.

- Upgrade every node that serves the same storage, Active and Standby, before giving any
  Transit Point `source_auth`.
- Do not roll back to such a release while any Transit Point uses `source_auth`. To roll
  back, first remove `source_auth` from each one, base and variant, and turn its transit token
  back on, or delete the surface. Then check that no surface still carries
  `transit_point_source_auth`, which the older release skips: a `GET` of the surface shows it,
  and so do the stored records under `_storage/agent_surfaces/` unless storage encryption at
  rest is on, which stores them encrypted.
- A Surface Template's surface is marked the same way: the gateway sets
  `transit_point_source_auth: true` inside it while a Transit Point there, base or variant,
  uses `source_auth`, on every save and when it loads a stored template, and drops it
  otherwise. An older release still loads the template, but its admin API refuses a surface
  created from that surface as it is. The dashboard builds a new surface from a template's
  elements instead and does not carry the mark, nor a Transit Point's `source_auth`, so before
  rolling back, also remove `source_auth` from such templates, or back up
  `_storage/agent_surface_templates/` before upgrading and restore it on rollback. Templates
  are always stored as plain JSON.
- A release that predates closed Access Points rejects `access_point.public` and
  `caller_authentication.on_failure` (both reject unknown fields), so it skips, with a logged
  error, every surface that stores either one. That is every surface the admin API or the
  dashboard created after the upgrade, and every surface an operator closed or opened since.
  Their routes answer `404` and they leave the dashboard and Fabric discovery: they are down,
  not open. The records stay on disk and load again once the upgrade is reapplied. Removing
  the fields to load such a surface on the older release opens it: one without source
  authentication then admits every caller, and one with it hands a failed caller to policy.
  Back up `_storage/agent_surfaces/` before upgrading.
- A legacy surface (no `public`) with source authentication refuses a failed caller with
  `401`; v1.0.7 and earlier handed that caller to policy. Nothing is written to the stored
  surface, so a rollback to v1.0.7 or earlier loads it unchanged, and hands its failed callers
  to policy again. A surface closed with `public: false` before upgrading keeps refusing failed
  callers after a rollback to v1.0.4–v1.0.7; releases before v1.0.4 cannot load it. See
  [Legacy Access Points after upgrading](#legacy-access-points-after-upgrading) to find the
  callers that are refused and to keep admitting them.

### Transit Point source authentication

A Transit Point's `source_auth` takes the same configuration as an Access Point's
`caller_authentication` method, and the same source authentication middleware checks it,
before the gateway reads anything else from the request, checks a transit token, applies a
limit or resolves a credential:

```json
{
  "alias": "crm",
  "protocol": "mcp",
  "target_endpoint": "https://crm.example/mcp",
  "require_transit_token": false,
  "source_auth": {
    "type": "api_key",
    "extraction": { "source": "http_header", "field": "X-API-Key" },
    "secret_id": "copilot-crm-callers"
  }
}
```

| Method | On a Transit Point |
| --- | --- |
| `api_key`, `api_key_provider` | Read from an HTTP header only |
| `jwt_bearer` | `forward_header` must be `false`, `audiences` must name at least one audience, and `audience_claim` must be `aud`. Give the Transit Point an audience of its own: with the Access Point's strategy and an audience the Access Point also accepts, on the surface or an enabled variant, a token issued for the Access Point is accepted here too, so any caller of the Access Point can call the Transit Point directly, and a save answers with a `Warning` header saying so. An MCP Access Point that publishes protected resource metadata accepts the resource of each of its routes, so a Transit Point audience that names one of them counts too. Use one JWT verification strategy per issuer on a surface: the identity hash keys a JWT caller by its issuer, subject and principal claim, so a caller verified through another strategy that names the same `expected_issuer` and the same `principal_claim`, on the Access Point or another Transit Point, is the same caller, with the same delegated credentials, and through one that names another claim is another caller. Either way a save answers with a `Warning` header naming both strategies. An audience of `{{ surface.agent_did }}` means the surface's agent DID, as on an Access Point |
| `mtls` | The certificate from the outbound listener's own TLS handshake (`[tls.client_auth] direct`, on an `https` outbound listener), or from the forwarded-client-cert header of a proxy in `trusted_proxies` |
| `did_auth` | Not supported: a Transit Point serves no DID Auth challenge |

The secret, JWT verification strategy, API-key parent or certificates a Transit Point's
`source_auth` names are checked on save as an Access Point's are: a tenant access token can
name only its own tenant's or appliance-wide ones (see
[`ACCESS_TOKENS.md`](ACCESS_TOKENS.md)).

Unlike an Access Point, a Transit Point refuses a caller whose credential is missing or
refused, with `401` saying only `Caller credential missing or invalid`, as a JSON-RPC error
(`-32001`, id `null`) on an MCP Transit Point and a problem JSON on any other;
which check failed is logged, and the refusal is recorded as an `auth_failed` audit event (see
[`OBSERVABILITY.md`](OBSERVABILITY.md)). Failed attempts are not throttled: protect a Transit
Point reachable from untrusted networks with a strong key or certificate, and watch those
events. The admitted caller is named on the Transit Point's policy decision and delegation
audit records. A check the gateway cannot run, such as a secret, strategy,
JWKS or certificate it cannot load, is refused with `503` as unavailable. Nothing of a
refused request reaches the target. The credential's header is removed from an admitted
request, so the target never receives the caller's key or token. A Transit Point that also
requires a transit token needs both: `source_auth` first, then the token.

A discovery read through a Transit Point, such as an agent card fetch, needs the caller's
credential too. The gateway's own read of a `fabric://` target's agent card, for the Transit
Point's Trust Checks or a policy with `require_agent_context`, goes straight over Fabric and
not through the Transit Point, so `source_auth` and a Trust Check work together.

A request that reaches a Transit Point through an inbound listener's `/outbound` route (see
[Reachable from other hosts](#reachable-from-other-hosts)) carries no client
certificate: that route never passes on the forwarded-client-cert header, because the
outbound listener sees the gateway itself as the peer. A Transit Point with `mtls`
`source_auth` is called on its outbound listener directly, or through a trusted proxy.

The verified caller is in the Transit Point's policy input as `input.transit.client`, with
`verification: "source_auth"`, apart from `input.transit.caller`, the end user a transit token
names (see
[`POLICY.md`](POLICY.md#caller-in-transit-point-policy-input)), and `input.source_auth`
carries the identity with a JWT's claims. The caller's principal, and so its identity hash,
is:

| Method | Principal | So |
| --- | --- | --- |
| `jwt_bearer` | The value of the strategy's [`principal_claim`](#which-claim-names-a-jwt-caller) (`sub` by default) | One caller per issuer, subject and principal claim. A token without a non-empty string in that claim names no caller: it has no identity hash, so no delegated credentials |
| `api_key` | The `secret_id` | Every key in the secret is the same caller; give each caller a secret of its own to tell them apart |
| `api_key_provider` | The key's id | One caller per issued key |
| `mtls` | The principal the `identity_binding` derives | One caller per trusted CA (its subject and key, or the pinned certificate) and bound principal |

A Workload Binding on the Transit Point with `caller_source: authorization_bearer_jwt` binds the
claims of the JWT the Transit Point verified (its `source_auth` or `mcp_http.authorization`),
whichever header carried it. A caller verified another way (API key, mTLS) binds no claims. A
Transit Point that authenticated no caller reads the `Authorization` header as sent, which the
gateway has not verified, so give such a Transit Point `source_auth` before binding its claims.
The Target's Workload Binding on an Access Point (`target.workload_binding`) follows the same
rule, with `caller_source: authorization_bearer_jwt` or `transit_token` (the default, read the same
way since this leg carries no transit token): it binds the claims source authentication verified
for a JWT Bearer caller, no claims for a caller verified another way or one whose credential
failed, and reads the `Authorization` header as sent only on an Access Point that authenticates
no caller.

The identity hash covers the method, the issuer (the JWT `iss`, the API Key Provider agent,
a hash of the subject and public key of the CA an mTLS client certificate was verified against), the
surface's tenant and the principal (see
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#the-callers-identity-hash)). It is the
value an Access Point puts in the transit token for a caller it authenticated the same way, so
a Transit Point that trusts the Access Point's issuer for the same subjects reaches the grants
those users consented to, while a JWT from another issuer, or an API key secret named like a
JWT subject, is another caller with grants of its own.

#### Workload Binding caller claims

Each `caller_context_fields` entry names one claim to bind. A claim whose name is the whole
entry is taken first, so a namespaced claim such as `https://example.com/roles` is selected by its
name, and a literal top-level claim named `realm_access.roles` wins over the nested value at that
path; bind the parent claim (`realm_access`) where the two must be told apart. Otherwise a dot path
such as `realm_access.roles` walks into nested objects; arrays are not indexed, so a path may end
at an array, copied whole, but not pass through one. The value, of any JSON type, is carried under
the entry exactly as written (`fields["realm_access.roles"]`), and an entry that finds nothing is
left out rather than sent empty. The path is walked only in the caller's own claims: a Transit
Point reads the transit token's fields by the entry exactly, for its policy input and its
workload-binding VP alike. A save refuses a blank or duplicate entry, one longer than 128
characters (the refusal quotes its first 128), whitespace around the entry or one of its path
segments (`realm_access. roles`), and a path with an empty segment (`a..b`, `.a`, `a.`).
Earlier releases stored an over-long or space-padded entry as sent: a surface that holds one
keeps serving as before, but an API save of it, even of an unrelated setting and even while the
binding is disabled, is refused until the entry is corrected. A dashboard save trims whitespace
around the entry itself.
A release before claim paths reads each entry only as a whole top-level claim name: it leaves a
path into nested claims out of the transit token and Transit Point policy input, binds no caller
context at all into the workload-binding VP of a binding whose list holds a dotted entry, and
refuses any save of a surface whose list holds a dotted entry, in the API and the dashboard, until
the entry is removed.

### Reachable from other hosts

A Transit Point is reachable from other hosts when its outbound listener binds an address
other than loopback (`0.0.0.0` included), or has an external URL whose host is not
`localhost` or a loopback or unspecified address, or when an inbound listener that does either
shares a host name with the outbound listener, which makes that inbound listener pass
`/outbound/...` requests on to it. A private or link-local address counts: every workload on
that network reaches it. Any other host name counts too. The example configuration's
`http://localhost` URLs on both listeners are enough for an inbound listener to pass
`/outbound/...` on, and its `0.0.0.0` bind addresses make both reachable from other hosts.

For each Transit Point that sets `allow_unauthenticated_callers` and is reachable that way, on
the surface or in a variant, a create or update of its surface or of one of its variants is
answered with a `Warning` header naming those URLs and bind addresses:

```
Warning: 299 - "Transit Point 'crm' serves callers it does not authenticate and is reachable from other hosts: 0.0.0.0:8080, https://gateway.example.com"
```

This warning, and the shared-audience and shared-issuer warnings above, name a Transit Point
that a variant's overrides define as `Transit Point 'crm' in variant 'beta'`. A Transit Point a
variant inherits from the surface is named as the surface's own, once.

The dashboard shows each such header on the Transit Point it names, in its **Who can call
this Transit Point** section and in a toast, and keeps it there until that Transit Point's
token, caller authentication, open marking or listener changes. Before the save it shows the
same text when an open Transit Point's listener URL is one other hosts reach; that check sees
only external URLs, so the header, which also counts bind addresses and shared-domain inbound
listeners, is the complete answer. The same headers carry the shared audience and shared
issuer warnings, shown the same way.

When the outbound listener mounts the surface it logs the same text at `WARN`, and logs
every other Transit Point that serves callers it does not authenticate at `WARN` too.

### Transit token

When a surface has Transit Points, its Access Point adds an `X-Transit-Token` header to each
request it forwards to the managed agent, and the agent sends it back on its Transit Point
calls ([`transit_token.rs`](../src/proxy/transit_token.rs)). The token is an HS256 JWT:
signed, not encrypted, so the agent can read every claim. It names the surface, the
caller, how the caller's identity was established (`identity_source`), the caller's DNA UAI
when resolved (`caller_dna_uai`), a hash of the caller's authenticated identity, the
operator-configured caller context fields captured on the Access Point
(`caller_context_fields`), the Transit Points it opens and the trace, and expires its surface's [transit token lifetime](#transit-token-lifetime) after
it is issued, 300 seconds unless the surface sets another. The agent may send the same
token on any number of calls to that surface's Transit Points until then. The header is
never forwarded to a Transit Point's target.

Every token is embedded: `transit.transit_token_mode` has one working value, `embedded`, and the
admin API refuses `reference` (see
[`CONFIGURATION_REFERENCE.md`](CONFIGURATION_REFERENCE.md#surface-transit-settings-that-do-nothing)).
Do not put in the caller context claims you would not show the agent.

Which requests carry one:

| Pipeline | Issues a transit token |
| --- | --- |
| Access Point (direct HTTP: MCP, A2A, HTTP) | For every request it forwards to the managed agent of a surface with Transit Points, an anonymous caller's included, but not for an agent card fetch |
| Fabric receive, buffered and framed stream | For every request a paired gateway sends that it forwards to an HTTP or HTTPS Target of a surface with Transit Points, but not for a public discovery `GET` such as an agent card fetch, or the gateway's own agent card fetch at a configured card location. The token lists every Transit Point of the surface, as the Access Point's does; which partners reach a surface is set by peer exposure (see [`FABRIC.md`](FABRIC.md#which-transit-points-a-partner-can-drive)). When one should be issued and cannot be, the request is refused with `503` |
| `proxy://` and `a2a-proxy://` Targets, on either path | Never: the gateway runs the MCP Proxy and there is no agent, and an A2A Proxy's backend, such as Direct Line, must never see one |
| Fabric send, the STS, the management API | Never |

On either path, an MCP Target that answers a plain `POST` with `400`, `404` or `405` is reached
over the legacy HTTP+SSE transport instead, and a request sent that way carries no transit
token: the transport posts only the request body, on one session per Target URL that later
requests reuse (over Fabric, without trying the plain `POST` first). An agent that only speaks
that transport cannot call its Transit Points with a token.

Over Fabric, the receiving gateway issues the token itself, with the same key and the same
lifetime setting as its Access Point, and removes every `X-Transit-Token` the peer sent first,
so its agent gets exactly one. It differs from an Access Point token:

| Claim | Fabric receive |
| --- | --- |
| `sub` | Never present, so a release that predates the `fabric` claim never reads the peer's caller as one this gateway verified |
| `identity_source` | `fabric-presentation` when a presentation signed by one of the connection's issuers carried the caller DID, `fabric-asserted` otherwise |
| `allowed_transit_points` | Every Transit Point of the surface, as in the Access Point's token |
| `user_identity_hash`, `caller_dna_uai` | Never present. `user_identity_hash` names a caller an Access Point verified; a Fabric token's principal is `fabric.principal_hash` |
| `caller_context_fields` | The claims the surface's Transit Points allowlist (their enabled `workload_binding.caller_context_fields` with `caller_source: transit_token`), taken from the JWT the receiving surface's own `source_auth` or resource token verified on the request. Never anything the peer's presentation or payload says |
| `trace_id` | The trace this gateway sends on to its agent, so the agent's Transit Point calls continue it |
| `fabric` | `peer_gateway_id` (the sender's Remote gateway record), `peer_issuer_did` (its issuer DID, once pairing established it), `hops`, the Fabric crossings the request made (see [`FABRIC.md`](FABRIC.md#chains-across-gateways)), `caller_did`, only when a presentation from one of the connection's issuers carried it: never a DID the peer only named, one this gateway computed from fields the peer sent, or a payload pseudonym, and `principal_hash` (below) |
| `fabric.principal_hash` | The [identity hash](CREDENTIAL_DELEGATION.md#the-callers-identity-hash) of the caller the receiving surface's own `source_auth` or resource token verified on this request, the value an Access Point would put in `user_identity_hash` for the same credential. Absent when the surface verified no caller (it has no caller authentication, or a caller-attributable failure was left to policy), or when its caller authentication cannot tell a partner's users apart (see [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#the-caller-on-a-transit-point)), such as an API key that names every key in its secret as one caller. Never derived from the caller DID, presentation or payload the peer sent |

The peer gateway is always verified, by the Fabric handshake. Its caller is verified only when
the receiving surface checked a credential itself on the request, normally the one the peer's
`target_auth` presents, since the sending gateway never forwards its own caller's credential.

A Transit Point accepts such a token as it accepts an Access Point's, and its policy sees the
caller as `verification: fabric_peer`, verified only with a `fabric.principal_hash` (see
[`POLICY.md`](POLICY.md#caller-in-transit-point-policy-input)), and its DID never verified,
even when a presentation carried it, so policy sees it as the peer's (`fabric.caller_did`),
never as the caller's `did`. Static `target_auth`
credentials are added as for any caller. Delegated per-user credentials are released for it
only on a Transit Point that sets `delegated_credentials_for_fabric_callers: true` on a surface
whose caller authentication tells a partner's users apart (a save elsewhere answers with a
`Warning`, and the Transit Point releases nothing there), and only for the caller in
`fabric.principal_hash` (see
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#the-caller-on-a-transit-point)). The
receiving surface's own Target follows the same rule with its own switch,
`target.delegated_credentials_for_fabric_callers`: it is sent the grant of the caller the surface
verified on the request, kept under the surface, only on a view whose HTTP or HTTPS Target sets
it beside caller authentication that tells a partner's users apart (see
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#the-caller-on-fabric-receive)).
A Transit Point's audit records name a caller in `fabric.principal_hash` with
`auth_method: fabric_verified`, that hash as `user_identity_hash`, which is all that names a
caller verified by an API key, and the allowlisted `sub`, `email` and `name` the receiving
surface verified, with no `iss`: the peer issued none of them. Without one they name
`fabric.caller_did` as `sub` with `auth_method: fabric_asserted` and the peer as `iss`. Either
is named even when the Transit Point verified a client itself, and both name the peer (its
issuer DID, else its Remote gateway record id) as `peer_gateway`. Policy sees both as
`verification: fabric_peer`; in audit records, `fabric_verified` is a Fabric caller the
receiving surface verified as `fabric.principal_hash` and `fabric_asserted` one with no
principal, so a search for every request
from paired gateways matches both labels, or `peer_gateway`. The identity presentation a
Transit Point with a `workload_binding` signs for its agent never names that DID as the user it
acts for (`userIdentity`), as it does the DID of an Access Point token.
A release that predates the `fabric` claim reads such a token as one with no principal and no
caller DID, so during a rolling upgrade a Transit Point served by such a node treats its caller
as anonymous: it never names a DID as the user its agent acts for or keys a grant by one. One
that predates `fabric.principal_hash` reads it as a `fabric_peer` caller with no principal, so
it releases no delegated credential for it either. A release that predates the hop count
neither reads nor sends `X-Gateway-Fabric-Hops`, so a chain through such a gateway starts
counting again at 1 after it (see [`FABRIC.md`](FABRIC.md#chains-across-gateways)).

A Transit Point refuses the call with `401` unless the token:

- is signed with this gateway's key and names it in `kid`, with the gateway's domain as
  `iss`;
- was issued for this Transit Point's surface, and lists this Transit Point or lists none;
- has not expired, is not issued in the future, lives no longer than its surface's transit
  token lifetime when it is presented, and has a token ID. Expiry and issue time allow 5
  seconds of clock difference.

A `2026-07-28` MCP request must also carry exactly one token, and allows no clock difference.
The refusal says only that the transit token is missing or invalid; which check it failed is
logged.

#### Discovery reads on a Transit Point

A discovery read is a `GET` or `HEAD` whose path below the Transit Point, which is the path the
target receives below its endpoint, is exactly one of `.well-known/agent-card.json`,
`.well-known/agent.json`, `.well-known/agent-card`, `.well-known/ucp`, `agent-card.json`,
`agent.json` or `discovery`, with at most one trailing slash. A document below another segment,
such as `admin/discovery`, and a spelling with percent-escapes, `;` parameters, `\` or `.` and
`..` segments are not discovery reads, whatever the target resolves them to.

A discovery read needs a transit token like any other Transit Point request: without a valid one
it is refused with `401` on a Transit Point that requires one, and a Transit Point with
`require_transit_token: false` forwards it without one and still checks one the agent sends: a
valid token names the caller to policy, and an invalid one is ignored, leaving the caller
anonymous. It then runs the rest of the
outbound pipeline, Trust Check and the gateway, surface and Transit Point policies included,
except identity resolution, since it has no body to resolve an identity from. It is forwarded
without any caller credential, delegated or `target_auth`, and without caller identity headers
(see [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#when-a-credential-cannot-be-resolved)).

Transit Point policies see the caller the token carries in `input.transit.caller`, a discovery
read's included, and a client the Transit Point verified itself apart from it, in
`input.transit.client`; see [`POLICY.md`](POLICY.md#caller-in-transit-point-policy-input).

An Access Point's discovery documents stay public; only the Transit Point needs the token.

The signing key is 32 random bytes the gateway creates on its first start, in
`transit_token_key.json` under `[storage_paths] vc_keys`, readable by the owner only and
encrypted like the gateway's other keys when encryption at rest is on. A key file that is
not owner-only, such as one a restore wrote, is restricted to its owner when the gateway
loads it, and the file written when encryption at rest is turned on later is owner-only
too. A volume that applies its own mode, such as an SMB share mounted without
`file_mode=0600`, keeps the key readable beyond its owner; the gateway warns about it and
starts, so mount such a share with the options under
[Storage](DEPLOYMENT_REQUIREMENTS.md#storage). The file is created by linking a complete
copy into place. When that link fails for any reason other than the file already existing,
as every link does on a filesystem without hard links such as an Azure Files SMB share, the
gateway logs a warning and creates the file exclusively instead, filling it in place; one
instance still wins the creation, and an instance reading the file while another fills it
waits up to 5 seconds for it to be complete. Filling it takes milliseconds, so the wait
covers a storage backend that stalls; an instance that still cannot read a file with content
in it by then stops with an error and reads the complete file when it is restarted, so such
a stall costs one restart. A directory the file cannot be made in at all still stops the
start. A key file that cannot be read stops the gateway from starting and is never replaced,
with one exception: a key file that holds no content at all, which a first start killed
between creating the file and filling it leaves behind, is removed and a new key created in
its place, so an interrupted first start does not stop every later one. Only an instance
that read the file empty and found it unchanged 5 seconds later removes it, and an instance
creating the key removes nothing, so a file another instance is filling is left alone. A
file with any content in it, even damaged, is kept and named in the error instead. Instances
that recover the same empty file together still end on one key, and one that finds the key
gone while it is creating it reads it again rather than stopping. Every token names the key
in its `kid` header, and a token that names another key, or none, is refused.
Instances that share the storage directory share the key, so a Standby that takes over
accepts the tokens the Active instance issued; instances that do not share it refuse each
other's tokens, so every instance that serves a managed agent's Transit Point calls must share
`vc_keys` with the one that served its inbound request. Instances sharing the directory must
also agree on encryption at rest: when one creates the plaintext key and another the
encrypted one at the same time, the one that finds the other's file beside its own removes its
own and fails to start with an error saying so. The directory is synced after the key file is
created. A portable backup carries the key only when `vc_keys` is under `_storage`, so a
gateway restored from it accepts the tokens the original issued.

The gateway reads the key file again, without a restart, on `POST /v1/config/reload` (after
the surfaces are reloaded), when a Standby becomes Active (before it reports ready), and when a
Transit Point request carries a token whose `kid` names another key a key file could hold (1 to
64 letters, digits, `-` or `_`); a token naming any other `kid` starts no read. That read
replaces the current key only when the file holds the `kid` the token named; a file with any
other key, including the current `kid` with another secret, keeps the current key until a
configuration reload or a promotion, and the read logs that at `info`. On a Transit Point that
requires a transit token that request is still refused; on one that does not
(`require_transit_token: false`) the token is ignored and the request is served without its
caller context, as for any token that does not verify. The read runs in the background: one at
a time, given up after 10 seconds, and no sooner than 30 seconds after the last read that found
a key, 5 seconds after one that did not, or 5 seconds after one was given up. A token naming the
`kid` the last read found in the file starts a read without that wait, unless a read is still
running, so tokens naming other keys cannot keep an instance on its old key. A reload or a
promotion waits at most 10 seconds for the read and then goes on. A read that was given up keeps
running until the storage answers, and until then no other read starts: every reload in that
time keeps the current key. When the key could not be read, or the read was given up or is
still stuck, a `POST /v1/config/reload` that otherwise succeeds still answers `200` and its
`warning` says "The transit token signing key was not reloaded; the current key stays in use",
after any other warning. A read
never creates, removes, rewrites, encrypts or restricts the key file; that happens only at
startup, as above. A key read from a file readable beyond its owner, or from the plaintext file
while encryption at rest is on, is still used, and the read logs a warning naming the file. With
encryption at rest on it reads `transit_token_key.json.enc` when it exists and the plaintext
file otherwise; with it off it reads the plaintext file, and finding only the `.enc` file is a
failure. A file that is missing, empty, unreadable or damaged, or a read that is given up, keeps
the current key and logs a warning, and the gateway keeps
serving. A file whose `kid` or secret differs from the current key replaces it, logged as a
warning naming both `kid`s and whether the `kid` changed, never the secret, and every token
signed with the previous key is refused from then on, so a managed agent holding one is refused
until it is issued a new token. The gateway accepts one key at a time. A file with the current
`kid` and secret changes nothing. A file that keeps the current `kid` with another secret is
applied only by `POST /v1/config/reload` or a promotion: a token signed with it names the
current `kid`, so it starts no read and fails its signature check, and a read a token naming
another `kid` starts leaves it unapplied. With encryption at rest off,
replace the key by writing a complete new owner-only file in the `vc_keys` directory the
instances share under a name that starts with `transit_token_key.json`, such as
`transit_token_key.json.new` (the support export, `.atgx`, leaves out every file with that
prefix; a staged file left in `vc_keys` goes into a portable backup when `vc_keys` is under
`_storage`), a JSON object with only `kid` (1 to 64 letters, digits, `-` or `_`) and `key` (64
hexadecimal characters), renaming it to `transit_token_key.json`, then calling
`POST /v1/config/reload` on every instance that issues or accepts transit tokens. An instance
that is not called reads a key with a new `kid` when it is promoted or when a token naming that
`kid` reaches it, and until then keeps signing with the previous `kid`: the instances that
already hold the new key refuse those tokens, and their own read on that `kid` finds the new
key again and changes nothing. A replacement that keeps the `kid` reaches an instance that is
not called only when it is reloaded or promoted; until then it signs with the previous secret
under the same `kid`, and the other instances refuse those tokens on their signature. With
encryption at rest on, a read keeps reading
`transit_token_key.json.enc`, so replace the key by stopping every instance, deleting both
`transit_token_key.json` and `transit_token_key.json.enc`, and starting them again.

#### Transit token lifetime

A surface sets how long its transit tokens live in `transit.transit_token_lifetime_secs`,
from 30 seconds to the appliance's longest lifetime (300 seconds unless `gateway.json` sets
`transit_token_max_lifetime_secs`, up to 900). Unset means 300 seconds, or the longest
lifetime when that is below 300. Set a longer one when a managed agent's turn, such as a long
tool call, needs its Transit Points for longer than 300 seconds. For that whole time the
managed agent, or anyone who obtains the token, can call the surface's Transit Points as that
caller, with the credentials they inject, so keep it no longer than a turn needs.

```json
{ "transit": { "transit_token_lifetime_secs": 600, "points": [ … ] } }
```

The lifetime belongs to the surface: a variant takes its surface's, and cannot set its own.
A surface whose Transit Points exist only in a variant needs a base `transit` block, with
empty `points`, to carry the lifetime; without one its tokens live as an unset lifetime does.
The admin API refuses a new lifetime below 30 seconds or above the longest lifetime with
`400`, naming `transit_token_max_lifetime_secs`, and one in a variant's overrides with `422`.
A save that keeps the value already stored is accepted even when that value is outside the
bounds, so a dashboard save, or a `GET` followed by a `PUT`, of such a surface still works.

A stored lifetime outside the bounds never stops the gateway. At startup, for every stored
surface, disabled ones included, and on every reload, the Access Point issues tokens living 30
seconds for one below 30, and tokens living the longest lifetime for one above it, with one
`WARN` per surface naming the surface, the stored value and the lifetime its tokens get; the
surface keeps its stored value. A value above the longest arrives when the longest is
lowered, when surfaces are restored from a backup taken on an appliance with a higher one, or
when they are saved through another instance with a higher one. A value below 30 arrives from
a hand edit. The token issuer itself also refuses a lifetime outside 30 to 900 seconds.

The longest lifetime is a setting of the appliance, `transit_token_max_lifetime_secs` in
`gateway.json` (see [`CONFIGURATION_REFERENCE.md`](CONFIGURATION_REFERENCE.md)): 300 seconds
unless set, from 30 to 900. It caps how long the tokens this gateway issues live, whatever a
surface stores, so it is how an operator bounds the window in which a leaked token can be
used; surface writers cannot exceed it. The gateway reads it once, when it starts: anything
but a whole number from 30 to 900 stops it from starting, and a change takes a restart. A
reload, including the one a surface save triggers, keeps the value the gateway started with,
whatever `gateway.json` says by then, and logs a `WARN` while the file says otherwise. The
shortest, 30 seconds, and the highest the setting may take, 900 seconds, are fixed.

A Transit Point never reads the longest lifetime: it checks a token against its surface's
own lifetime, held to 30 to 900 seconds. Instances that share surfaces therefore accept each
other's tokens even when their longest lifetimes differ, and lowering the longest lifetime
does not refuse the longer tokens already issued; they stay valid until their own expiry.
Upgrade every instance that shares surface storage, a Standby included, to this release or
later before setting any surface's lifetime or raising the longest lifetime above 300. An
earlier release refuses any token living longer than 300 seconds, so a request it serves
gets an intermittent `401`, and it does not know the lifetime, so the next time it saves the
surface it drops the stored value, which sets the lifetime back to 300 seconds.

A Transit Point checks a token against the lifetime its surface sets when the token is
presented, so a change applies to tokens already issued:

- shortening the lifetime refuses every token issued to live longer, only while the shorter
  lifetime is in force, until the caller's next request through the Access Point brings the
  managed agent a new one;
- lengthening it keeps the tokens already issued, each until its own expiry, and accepts
  again a longer token a shorter lifetime refused if it has not expired; only tokens issued
  after the change live longer.

Shortening the lifetime is therefore not revocation. To revoke the tokens already issued,
rotate the transit token key as described above.

The Surface Builder does not show the lifetime. A `PUT` that omits
`transit.transit_token_lifetime_secs`, as a dashboard save does, keeps the stored value. A
`PUT` with no `transit` at all, as a dashboard save of a surface whose base has no Transit
Points sends, keeps a stored base block with empty `points` holding only its lifetime;
a merge `PATCH` with `"transit_token_lifetime_secs": null` removes it, which sets it back
to 300 seconds.

### Per-caller rate limit on a Transit Point

A Transit Point's `rate_limit` is one bucket for the point, shared by every caller. Give the point
a `per_caller_rate_limit` (`requests`, `window_secs` and an optional `burst`, as for `rate_limit`)
to give each caller a bucket of their own, so one caller cannot spend the allowance of the others:

```json
{
  "alias": "linear",
  "rate_limit": { "requests": 600, "window_secs": 60 },
  "per_caller_rate_limit": { "requests": 60, "window_secs": 60 }
}
```

- **Who a caller is.** A request is counted against the transit caller, or else the transit
  client: the identity hash of the caller its transit token names, or else of the client the
  point's own `source_auth` verified. A token that names a caller wins when both are present;
  one that names none counts the client. On a point with
  `require_transit_token: false`, a token the request carries and that verifies names the caller
  for this limit too, though it keys no delegated credentials. A request over Fabric counts as an
  identified caller only where it does for delegated credentials.
- **No identified caller.** Requests with no identified caller share one bucket of their own, so
  a request cannot avoid the limit by naming no caller, and an identified caller is not held up
  by them. Reads that carry no transit token, such as an agent card fetch, count against it too.
- **Both limits apply.** A request is checked against its caller's bucket first, then the
  surface's and the point's, so a caller who is over their limit does not use up the allowance of
  the others. The stricter limit decides. A request the surface's or the point's limit refuses has
  already spent one request of its caller's bucket.
- **Refusals.** A refused request answers `429` with `Retry-After` in whole seconds, rounded up:
  a JSON-RPC error with code `-32000` on an MCP Transit Point, and a plain `429` otherwise. The
  answer names no caller. It is recorded as a `rate_limited` audit event with scope
  `transit_point_caller`, the Transit Point's alias, the caller's identity hash and `retry_after_ms`.
  A refusal by the bucket callers share at the bound below is recorded with scope
  `transit_point_overflow` and no identity hash, since that caller spent no allowance of their own.
- **Bounded memory.** At most 10,000 callers have a bucket at once, and a bucket that has fully
  recovered is forgotten. While that many callers are all still limited, a caller who has a bucket
  keeps it, and callers without one share one bucket until some recover. While the bound is
  reached the gateway logs a warning naming the Transit Point, at most once a second.
- **Surface variants.** A variant's Transit Point is limited by the per-caller limit of the
  surface's Transit Point of the same alias, and shares its buckets. A variant point that sets
  another per-caller limit, or one where the surface's point has none, is refused when the surface
  is saved; a variant point may restate the surface's limit (an unset `burst` is the same as one
  equal to `requests`) or leave it out. A request through a stored variant that is refused for
  changing the limit spends nothing of its caller's allowance first.
- **Counting.** Counting is per gateway node. With several replicas and no load-balancer affinity,
  a caller can make about the replica count times `requests` per window, so divide the limit by
  the replica count. Every bucket of a surface's Transit Points starts again when the surface is
  saved, when a policy definition it references is saved, and when the node becomes Active.
- **Limits that cannot be enforced.** A `requests` or `window_secs` of `0`, a `burst` of `0`,
  more `requests` than the window can count (at most one per nanosecond), or a bucket that would
  take longer than about 290 years to refill, is refused when the surface is saved, on the surface
  and in a variant's own points. A stored limit like that, written to storage by hand for example,
  makes the Transit Point refuse every request with `503` until a valid limit is saved, and is
  logged as an error naming the Transit Point.

### Headers through a Transit Point

A Transit Point forwards its caller's request headers to its target, over HTTP or Fabric,
except hop-by-hop headers, `Host`, `Content-Length`, `X-Transit-Token`,
`X-Gateway-Fabric-Hops` (a Fabric send sets its own), the caller's
`Authorization` and its `Cookie`, its proxy forwarding headers, the caller-info and
`did:webvh` identity headers (`x-caller-did`, `x-caller-identity-source`, `x-caller-dna-uai`,
`x-gateway-did`, `x-did-identity`, `x-did-signed-identity`), the caller key headers
(`x-caller-key` and every name starting `x-caller-key-`, also spelled with `_` for `-`; see
[Caller keys](CREDENTIAL_DELEGATION.md#caller-keys)), the header its `source_auth`
reads, a header named like the Transit Point's `target_auth` header or like the
`custom_header` of a credential binding that can apply on it, and any header a Header
Metadata Mapping is set to strip. Other headers, such as an API key header the agent sends for
the target itself under another name, pass.

The proxy forwarding headers are every `X-Forwarded-*` header and `Forwarded`, `X-Real-IP`,
`True-Client-IP`, `Client-IP`, `X-Client-IP`, `X-Cluster-Client-IP`, `CF-Connecting-IP`,
`CF-Connecting-IPv6`, `Fastly-Client-IP`, `Fly-Client-IP`, `X-ARR-ClientIP`,
`X-Azure-ClientIP`, `X-ProxyUser-Ip`, `X-Original-Forwarded-For`, `Proxy-Client-IP`,
`WL-Proxy-Client-IP`, `X-Originating-IP`, `X-Remote-IP`, `X-Remote-Addr`,
`X-Envoy-External-Address`, `CloudFront-Viewer-Address`, `X-Original-Host`, `X-Host`,
`X-Original-URL`, `X-Original-URI`, `X-Rewrite-URL`, `X-Scheme`, `X-Url-Scheme`, `X-ARR-SSL`
and `Front-End-Https`, matched case-insensitively and also spelled with `_` for `-`
([`is_proxy_forwarding_header`](../src/proxy/outbound_handler.rs)). The gateway sets none of
them either, so a target that trusts it as its proxy never takes a caller's claim about its
address, host, path or scheme in one of these headers, though it does in a header of any other
name. The credentials the gateway adds are described in
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#credential-headers-on-a-transit-point).

The target's response headers go back to the agent except hop-by-hop headers, `Set-Cookie`,
`Set-Cookie2`, `WWW-Authenticate` and `Authentication-Info`, so a target cannot set cookies in the agent or send it to
authenticate with the target directly. The response status is unchanged.

## Response authentication

Source authentication checks the caller and Target authentication lets the managed agent check
the gateway. Response authentication (`target.response_auth`) lets the gateway check the
managed agent: a response from the surface's Target is accepted only when it proves it comes
from the registered managed agent. Without it the gateway trusts any server that answers at the
Target URL, resolves the managed agent's identity from that answer and records it. It is opt-in
and enforced only: a surface without the setting behaves as before, and there is no
report-only mode.

It covers the response leg only: the answers the Managed Agent sends back to the gateway. A
call the managed agent makes through one of the surface's Transit Points is authenticated by
that Transit Point's own `source_auth` (see
[Transit Point source authentication](#transit-point-source-authentication)), not by
`response_auth`. It covers the surface's Target only: responses from a Transit Point's
destination are not checked.

```json
"target": {
  "endpoint": "https://bravo.example/a2a",
  "response_auth": { "api_key": { "header_name": "X-Agent-Key", "secret_id": "bravo-response-key" } }
}
```

With `api_key`, the managed agent returns its key in `header_name` on every response. The
secret `secret_id` holds the accepted keys, comma-separated, so a key can be rotated by adding
the new one, moving the agent to it and then removing the old one. A response passes when the
header holds exactly one value equal to one of the keys, compared in constant time
([`src/proxy/response_auth.rs`](../src/proxy/response_auth.rs)). The header is removed whatever
the outcome, so the caller never receives the key. A variant may set its own `response_auth`,
or clear it as a complete variant, as with `target.auth`. A variant saved from the dashboard is
complete and carries its own `response_auth`, so each such variant needs its own setting.

An `api_key` check runs on the answer, so it runs after the request was sent: a server that
answers at the Target URL without being the managed agent has already received the request,
the transit token, the Target credential and the caller headers the gateway forwards, even
though its answer is refused. Only `mtls` stops such a server before anything is sent.

```json
"target": {
  "endpoint": "https://bravo.example/a2a",
  "response_auth": { "mtls": {
    "server_trust": { "type": "pinned", "certificate_ids": ["bravo-server-cert"] },
    "client_certificate_id": "gateway-client-cert"
  } }
}
```

With `mtls`, the gateway connects to the Target with TLS settings that trust only
`server_trust`, which takes the [`MtlsTrust`](#mtls) shape of caller mTLS; the system's and
public CAs are never consulted ([`src/proxy/response_auth/tls.rs`](../src/proxy/response_auth/tls.rs)):

- `pinned` accepts a server certificate whose SHA-256 leaf fingerprint is that of one of
  `certificate_ids`, stored `client_leaf` certificates. It matches the fingerprint only: no
  chain, host name or expiry is checked, so a pinned certificate stays trusted after it
  expires, and removing it from `certificate_ids` is the only way to stop trusting it. The
  handshake signature is still verified with that certificate's key.
- `ca` accepts a server certificate that chains to one of `ca_certificate_ids`, stored `ca`
  certificates, and is valid for the Target's host. `require_client_auth_eku` does not apply to
  a server certificate, and `check_crl` and `require_ocsp` must be `false`.

`client_certificate_id`, optional, is a stored `client_leaf` certificate with its private key,
which the gateway presents to the managed agent so that both ends of the link are proven by
keys. The TLS settings are built once per surface and setting, so each variant with a setting
of its own keeps its own, built again when a certificate the setting names changes, and dropped
when the surface is saved or deleted, on configuration reload and on the periodic disk refresh
(`cache_refresh_interval_secs`). The check is the TLS handshake itself: a server certificate that
fails the trust ends the connection before any response exists, and the request is refused as
below. Any other connection failure, such as a Target that cannot be reached, is answered as
before. The gateway tells the two apart by the TLS error it receives
(`handshake_failure` in the same file).

The check runs right after the Target answers, success or error, before the response is read
by anything else: before managed identity is resolved, a credential is issued for it, the Trust
Recorder writes, response policy runs or a held payment is captured. On a Target bound by
external consent it runs before a refusal of the token refreshes the grant, so an answer that
fails never refreshes or retries, and the retry's answer is checked again. An answer with a
status listed in `networking.retry.retryable_status_codes` that fails the check is refused with
`502` and never retried. A streamed answer is checked on its response headers before the first
event. Every hop to the Target runs it:

- the Access Point's direct forward, with its A2A event streams, MCP Streamable HTTP streams
  and the Legacy SSE stream passed through to the caller;
- the Legacy SSE fallback of an MCP Access Point, on the session's stream and on the answer to
  each message it posts, `notifications/initialized` included: an answer to any of them that
  fails refuses the session, which is never kept. A session is shared only by surfaces without
  the setting, so a surface with it never uses a session another surface opened. A session under
  mTLS is also keyed by the certificates of the TLS settings its connection was built with, so a
  renewed certificate opens a new session rather than reusing one that trusts the old
  certificate, and a session opened just before a renewal is kept under the old certificates. A
  new session of a surface on a Target URL closes that surface's sessions on the same URL under
  the same setting with an older certificate; its sessions under another setting, such as
  another variant's, are kept. Saving or deleting the surface, or reloading the configuration,
  closes its sessions on every Target URL;
- the gateway's own agent card fetch, for the card route and the operator's card preview;
- Fabric receive: a request a peer sends to this gateway's surface, buffered or framed, its
  Legacy SSE fallback, and the agent card read for the surface's policy input and Trust Check
  (`require_agent_context`), each against the receiving surface's own setting;
- MCP tool discovery of a saved surface (`POST /v1/mcp-proxies/discover-tools` with
  `surface_id`): the `initialize`, `notifications/initialized` and `tools/list` answers and their
  Legacy SSE fallback. A
  failed check answers the management caller `502` with `The Target's response was refused: it
  failed the surface's Response authentication`, the reason only logged. A discovery of an
  operator-typed `target_endpoint` has no surface and no check;
- the dashboard's display name of a managed agent, read from the Target's agent card
  ([`src/identity/target_card_names.rs`](../src/identity/target_card_names.rs)): a card whose
  answer fails, or whose setting cannot be checked, shows no name, the reason only logged (see
  [Agent Card names](#agent-card-names)).

Every hop picks its TLS settings and is refused without sending anything when the setting cannot
be checked on the URL it sends to: any `response_auth` on a URL that is not `http` or `https`
(a stored surface edited by hand to a `proxy://` or `a2a-proxy://` Target), `mtls` on one that
is not `https`, or mTLS settings that cannot be built (`hop_tls` in
[`src/proxy/response_auth.rs`](../src/proxy/response_auth.rs)). A save refuses `mtls` on a
Target bound by external consent, whose requests go out on the vendor's client; the direct
forward still refuses such a stored surface without sending it. A card that fails is never
served and no identity credential is issued for it: the card route refuses it as below, a
preview reports it as an upstream error without recording anything, and the policy card read
yields no card, as a card that cannot be read does.

A response that fails is refused with `502` and a body that names no reason: `Upstream response
refused`, as a JSON-RPC `-32603` error echoing the request `id` when the request was a JSON-RPC
request, as one such error with `id` `null` for a JSON-RPC batch, otherwise as a problem response. The reason (`key_missing`, `key_mismatch`,
`server_untrusted` when the server certificate failed the mTLS trust, or `unverifiable` when a
secret or certificate cannot be read or used: missing, inactive, outside the surface's tenant,
of the wrong kind or holding no key) is logged, never a key, and the VP Audit Log records a
`request_rejected` with reason
`target_response_auth_failed` (see [`OBSERVABILITY.md`](OBSERVABILITY.md)), with `via_fabric`
set when a peer sent the request; the peer relays the `502` to its caller. Nothing from the
refused response is used: no identity is resolved, no credential issued and no Trust Recorder
record written, and no payment held for the request is captured.

A save is refused with `400` when a `response_auth`, on the surface or on a variant as it
resolves:

- is set on a Target that is not an `http` or `https` URL: a `proxy://`, `a2a-proxy://` or
  `fabric://` Target has no managed agent whose responses the gateway receives;
- names a `header_name` that is not an HTTP field name, is reserved, or is already sent to the
  Target by Target authentication, a credential binding, a forwarded caller token, header
  metadata mapping or `caller_key` (the
  [Target authentication header rules](CREDENTIAL_DELEGATION.md#target-authentication-rules));
- names as `api_key.header_name` a header the gateway reads or sets on the Target's response,
  compared ignoring case and `_` against `-`: `Content-Type`, `Content-Encoding`,
  `Content-Range`, `Content-Disposition`, `Location`, `Set-Cookie`, `WWW-Authenticate`,
  `Cache-Control`, `ETag`, `Last-Modified`, `Vary`, `Retry-After`, or a payment header
  (`Payment-Required`, `Payment-Response`, `Payment-Receipt`, `Payment-Receipt-VC-Fingerprint`,
  `Payment-Authorization`, `Payment-Capture-Deadline`, `X-Payment-Required`,
  `X-Payment-Response`, `X-Payment-Receipt`), since the key header is removed from every
  response ([`src/identity/handlers/surface_response_auth.rs`](../src/identity/handlers/surface_response_auth.rs));
- names as `api_key.secret_id` a secret the gateway sends to the Target or a Transit Point or
  accepts from callers: the `secret_id` of a `static_secret` Target authentication, of a Transit Point's
  `static_secret` `target_auth`, of `caller_key`, of an Access Point `api_key` caller
  authentication method, or of an enabled `$SECRET:<id>` value in the Target's or the shared
  transit custom metadata (disabled custom metadata does not count), or a secret a credential
  provider the surface sends reads for its service token (its API key, client ID and secret,
  signing key or certificate), whether the provider is the Target's or a Transit Point's
  `credential_provider` Target authentication, an `outbound_credentials` binding or a Transit
  Point's `transit_credentials`, so neither the managed agent, another agent nor a caller
  already holds the key its responses are checked against;
- names a secret or certificate that does not exist or belongs to another tenant (an
  appliance-wide one is accepted, as for a Transit Point's `source_auth`; see
  [`ACCESS_TOKENS.md`](ACCESS_TOKENS.md)), an inactive certificate, or a secret that holds no
  non-blank key;
- names, while `[credential_policy] tenant_credential_isolation` is `enforce`, an mTLS
  `client_certificate_id` that is not the surface's own tenant's;
- sets `mtls` on a Target bound by external consent (`consent_mode: external`), whatever the
  stored surface held; use `api_key` there;
- sets `mtls` on a Target that is not `https`, names no `server_trust` certificate, asks a `ca`
  trust for a CRL or OCSP check, or names a certificate of the wrong kind (`client_leaf` for
  `pinned` and for the client certificate, `ca` for `ca`) or a client certificate stored
  without its private key;
- reads its key from an `http://` Target while `[credential_policy] target_https` is `enforce`,
  unless the stored surface already had the same setting on the same Target. In `warn`, the
  default, the save goes through with a `Warning: 299` header and a logged warning. On an
  `http://` Target the key is sent unencrypted and gives no protection on the network path, so
  use an `https://` Target, or `mtls`.

The rule against a shared secret also holds from the provider's side: an update of a credential
provider is refused with `400` when its service token would read a secret that is the
`api_key.secret_id` of a surface, or of a variant as it resolves, that sends the provider on any
of the paths above: `Secret '<id>' is the Response authentication key of surface '<name>'
(<surface_id>), which sends this provider to its Target or a Transit Point`, naming the surface
only to a caller that may view it (`a surface` otherwise). Only the surfaces that may reference
the provider are read ([`src/credential_providers/handlers.rs`](../src/credential_providers/handlers.rs)).

An omitted `response_auth` in a `PUT` of the surface keeps the stored one; `"response_auth":
null` removes it. The same holds for a variant's `overrides.target`, in the surface `PUT` and in
`PUT /v1/surfaces/{id}/variants/{variant_id}`, for a variant already stored under that id; a
variant whose overrides send no `target` keeps nothing.

Switching `api_key` on or off without the caller ever seeing the key: set `response_auth` before
the managed agent starts sending the key header, and when removing it, stop the agent sending
the header first, since without the setting the header passes through to the caller. In a
deployment where several nodes share `_storage/`, set `response_auth` only once every node runs
a release with Response authentication: an older node does not load a surface that sets it.

Rolling back to a release without Response authentication: the Target refuses unknown fields,
so that release does not load a surface that sets `response_auth`. The surface stops serving
rather than serving unchecked responses; remove the setting before rolling back to keep it
serving.

## Managed identity

A rule that derives the managed agent's DID. `ManagedIdentityConfig`
([`models.rs`](../src/source_auth/models.rs)) has five modes. It is set per identity
slot on the surface, and a Transit Point may override it for its own outbound leg.

Surfaces issue identities for their agents and callers through these rules. No management endpoint
issues an agent identity without the `identity.issue` permission, which only administrators hold
by default; `POST /v1/identity/issue` and `POST /agents-api/v1/onboard` both need it, from a
session or a management token. Neither limits how many identities it issues, and on a gateway
with no sign-in backend neither route is served, so both answer `404`.

| Mode | Derives the DID from | Counts in policy as |
| --- | --- | --- |
| `payload_extraction` | A field in the request payload metadata. Also accepted on the wire as `from_payload`. | `unverified` |
| `from_api_key` | On the other slots, a stored API key named by `api_key_id`. On the inbound slot, the API key the caller presents; see [below](#from_api_key-on-the-inbound-slot). On a Transit Point without `api_key_id`, the API key the Transit Point's caller presents; see [Transit Point identity from its caller](#transit-point-identity-from-its-caller). | `unverified`, except an API Key Provider key the caller presents, on the inbound slot or a Transit Point: `source_auth` |
| `from_mtls` | A stored certificate named by `certificate_id`. On a Transit Point without `certificate_id`, the client certificate the Transit Point's caller presented; see [Transit Point identity from its caller](#transit-point-identity-from-its-caller). | `unverified`, except a Transit Point caller's client certificate: `source_auth` |
| `static` | A fixed `did`, for test fixtures and stub agents | `unverified` |
| `from_jwt_claim` | A claim on a JWT already verified by source auth: the Access Point's, or on a Transit Point's own identity, the Transit Point's; see [Transit Point identity from its caller](#transit-point-identity-from-its-caller) | `source_auth` |

`from_jwt_claim`, inbound `from_api_key`, and a Transit Point's `from_api_key` without
`api_key_id` or `from_mtls` without `certificate_id` are request-bound. The other modes read a stored
credential or the request body and are independent of the credential authenticated on this
request, which is why they do not count as verified. A plain API Key on the inbound slot is
request-bound but still `unverified`, because every holder of the secret shares its DID. An
identity presentation reports `vp` or `vp_unanchored` regardless of the configured mode, except
on a direct request to an inbound `from_api_key` surface, where the key's DID replaces it; see
[`POLICY.md`](POLICY.md#caller-identity-verification-in-policy-input).

### Who an identity presentation is for

An identity presentation the gateway signs for a known recipient names it in the proof's
`domain`, so a copy taken from a peer or the audit log cannot be presented over Fabric to another
gateway:

| Presentation | `domain` |
| ------------ | -------- |
| Sent over Fabric to a paired gateway, by an Access Point or a `fabric://` Transit Point | The peer's DID, as its Remote gateway record holds it |
| On an answer sent back over Fabric | The calling gateway's Connection Point DID the request came from |
| Sent to an `http` or `https` Target, by an Access Point or a Transit Point | The Target's origin (`scheme://host[:port]`) |
| Minted only for the audit log (`consent_required`, `consent_granted`, and a direct request's presentation the surface does not inject) | `urn:affinidi:audit-only`, which no gateway accepts |
| In a direct answer to a caller | The reserved label `urn:agent-gateway:label:answer` |
| Sent to a `proxy://` Transit Point destination or Target (one of the gateway's own MCP Proxies) | The reserved label `urn:agent-gateway:label:proxy` |
| On a public agent card | None |

A label names no receiver: a verifier that expects a receiver refuses a presentation naming one.
A Target that none of these rows names gets no presentation, and a Transit Point that would sign
one for such a destination answers `500`.

Every verifier refuses a presentation whose `domain` is `urn:affinidi:audit-only`. Over Fabric,
every presentation, from any issuer, must name the Connection Point DID the request was received
on (for an answer, the one the request was sent from). A presentation with no `domain`, one that
names a label and one that names another receiver are all refused. At an Access Point and at the
STS token endpoint the receivers a presentation must name are built from configuration (see
[Identity presentation receiver and single use](#identity-presentation-receiver-and-single-use));
on a fetched agent card the gateway has no recipient DID to compare, so it accepts any other
`domain`.

Over Fabric, a refused presentation is logged with the number of domains its proof names and the
recipient DID, never the domain values, and:

- A request is refused with `422` before the Target is called and before the presentation's
  issuer is looked at, so an issuer the connection trusts gets no exception. The refusal is a
  `request_rejected` record and counts as `domain_missing`, `domain_wrong` or `domain_label` on
  `fabric_request`. The sending gateway passes the `422` back to its caller.
- An answer from an issuer the connection trusts is refused with `502` and recorded as an
  `invalid` identity binding, counted as `domain_*` on `fabric_answer`. Answers to a Transit Point
  over Fabric are checked too, on a surface with a managed identity, and answers on a surface
  without one are not. A refused
  answer to a modern MCP request sent as `text/event-stream` has already sent its `200`, so its
  stream ends early instead and only the VP Audit Log records the refusal.

A gateway answering over Fabric signs the answer's presentation only when the request names its
sender's DID, and otherwise sends the answer without one.

At an Access Point a presentation whose `domain` names no receiver it expects refuses the request
with `422` `Invalid identity presentation` (`Invalid MCP identity presentation` on an MCP
surface), and at the token exchange with `invalid_grant` `VP subject_token does not name this
gateway as its receiver`. The receiver is read from the proofs before any signature is checked, so
a presentation addressed elsewhere is refused without being verified, whether or not its
signatures hold. A Fabric answer's receiver is still checked after verification.

A presentation's proof may expire at most 5 minutes after it is verified, plus 2 minutes of
clock skew. A proof with both `created` and `expires` may span at most 5 minutes plus 2 minutes
of clock skew between them. No proof may be created more than 2 minutes ahead of the gateway's
clock. A proof with `expires` but no `created` is bounded only by its `expires`, so it is accepted
in the last 7 minutes before it expires. The gateway mints its own presentations with `created`
and a 5 minute lifetime. A credential's proof may live as long as its issuer chose, but a
presentation is refused when a credential proof's `expires` has passed or its `created` is more
than 2 minutes ahead of the gateway's clock, before any signature is checked. On any proof the
gateway reads `expiration`, the name an older security context gives the expiry, as it reads
`expires`. A `created` or expiry on any proof that is not a date written as text is refused the same
way. The proof of a presentation or credential signed in an RDF-canonicalised format may hold plain
terms only: one with a member written as an IRI, a compact IRI or a JSON-LD keyword is refused,
other than an `@context` at the top of a presentation's proof.

A presentation may take at most 256 KiB written as JSON, and carry at most 16 credentials, each
with at most 4 proofs and 8 `credentialStatus` entries. One that is larger or carries more is
refused before any of its credentials is resolved or verified, like a bad signature. The gateway's
own presentations take 1 to 13 KB.

The gateway verifies at most two of the presentations sent with one request, its identity credential
and its identity binding, and refuses a further one unread, so the limits in this section also bound
what a whole request can cost. An extension a message lists more than once in `extensions` is read once.

No text in a proof of a presentation or credential, nor in a DID document the gateway fetches to
verify one, may be longer than 8 KiB, whatever member holds it. Every signature and key decoded to verify a
presentation is in one of the two, and decoding base58 takes time in proportion to the square of its
length. A presentation with a longer one is refused before anything in it is decoded. An ML-DSA-87
signature takes about 6,320 characters and its public key about 3,550.

A proof whose `verificationMethod` has a query, such as `did:web:agent.example?versionId=1#key-1`, is
refused before the DID is resolved: the query would set options of that resolution, which are not the
sender's to choose. A presentation that a library verifying it fails on is refused like a bad
signature. One such value is a number written with an exponent and no decimal point (`1e3`) in a
document signed in an RDF-canonicalised format; one in a JCS format may hold it.

Before it canonicalises a presentation or credential signed in an RDF-canonicalised format
(`eddsa-rdfc-2022` and the other `ssi` formats; not the JCS ones), the gateway runs the same
canonicalisation on each graph `ssi` builds for it, counting its steps: the document without its
proofs, which for a presentation holds its credentials, once for each proof `ssi` checks, and each
proof's configuration on its own. Every graph of the presentation and its credentials is counted
before any DID is resolved or signature checked. A document `ssi` canonicalises must name each
JSON-LD context it uses by its URL; one that defines a context of its own, at any depth, is refused
before it is expanded, and so is one that names a context the gateway does not carry or more than 128
contexts in all. The gateway carries its own credential contexts and the W3C credentials, security,
data integrity, multikey, Ed25519 2020, JWS 2020, status list 2021 and DID contexts, and never fetches one. A value
under a term the gateway's own contexts declare a JSON literal
(`"@type": "@json"`, such as `identityFields` or a workload binding's caller `fields`) is data that
is signed as written, so an `@context` key inside it is not a context and is accepted. That holds
only for a term every one of the gateway's contexts that defines it declares a JSON literal, and
not below a context the gateway does not carry, whose terms it cannot know.

Only proof formats verified by this canonicalisation are left to `ssi`, on a presentation and on
each credential in it: `eddsa-rdfc-2022`, `eddsa-2022`, `ecdsa-rdfc-2019`, `Ed25519Signature2018`,
`Ed25519Signature2020`, `EcdsaSecp256k1Signature2019`, `EcdsaSecp256r1Signature2019`,
`JsonWebSignature2020` and `RsaSignature2018`. A document with a proof in any other format that is
not one of the JCS ones the gateway verifies itself, such as `ecdsa-sd-2023` or EIP-712, fails
verification before it is parsed or expanded. The formats a presentation is admitted in are fewer
(see below).

Canonicalisation tells apart blank nodes that look alike by trying the orderings of their relations,
so its work grows with the factorial of how many there are, and its work also grows with the size
of what it hashes. A step is one statement or 64 bytes hashed. One presentation,
its credentials included, may take 10,000 steps; one that would take more is refused before `ssi`
canonicalises it, like a bad signature. A presentation the gateway signs takes about 100, and one
with 16 delegation credentials for different providers about 3,000. Credentials that share a nested object of
many properties cost more: 2 delegation credentials for one provider with the same 3 scopes, or 8
with the same 2, exceed the budget. Canonicalisation may go at most 32 levels deep. A document
that names a blank node with the `_:c14n` prefix is refused too.

The statements of each graph are measured before `ssi` builds them, as the length of their N-Quads
lines, so a small document whose statements repeat a long IRI or literal is refused without taking
the memory they would. One presentation's statements, its credentials included, may take 1 MiB, and
the statements of one proof's configuration 16 KiB, counted once for each time `ssi` reads them as
the steps are. A presentation the gateway signs takes about 6 KB, and one with 16 delegation
credentials about 95 KB. Statements may nest at most 256 levels deep, each nested node, graph or
entry of a JSON-LD list being one level. A document with a key longer than 1,024 bytes, or whose
objects and arrays nest more than 16 levels deep, outside a JSON literal, is refused before it is
expanded, since expansion copies a value once for each level it is nested under. Real
presentations and credentials nest about 3 to 7 levels. One presentation, its credentials
included, may hold at most 2,048 values (objects, arrays, texts, numbers, booleans and nulls) outside a
JSON literal, since expansion may process a context for each. In a presentation signed in a JCS format,
which is not expanded itself, the credentials signed in an RDF-canonicalised format share that limit
and the one on contexts. A presentation of one credential holds
about 30, and one of 16 credentials under 1,000.

The gateway passes on the credentials of a verified identity binding after its own credential, in the
presentation it signs for the peer gateway it forwards to or for the answer. It signs in
`eddsa-rdfc-2022`, so it canonicalises every credential it passes on, including ones signed in a JCS
format that it did not canonicalise to verify them. Before signing, it checks that presentation
against every limit above, whatever format each credential is signed in. When it is over one, holds a
context the gateway does not carry, or cannot be signed, the gateway logs why and signs a
presentation of its own credential alone. The binding still counts here: policy sees it, and its
presentation is used. The next gateway sees only this gateway's credential, which is the same with or
without the others. Each gateway a request passes through adds its own credential, so a binding of 15
credentials is passed on by the first gateway and not by the next.

The receiver check has no exception for an issuer. A presentation from the peer's own issuer and
one from an issuer the operator trusts for the connection (`trusted_issuer_dids`, see
[`FABRIC.md`](FABRIC.md#peer-issuer-dids)) must both name the receiving Connection Point DID, and
a presentation another gateway issued that names that other gateway is refused.

Accepted risk: the audit log keeps the copy of a presentation injected into a request to an `http`
or `https` Target, which is bound to that Target and accepted by no Access Point of this gateway
unless the Target shares its origin. The audit log keeps that Target-bound copy even when a
surface that injects finds no place for it in the request, such as an A2A `tasks/get` with no
message. A public agent card's presentation carries no `domain`, and no gateway accepts one over
Fabric. A presentation is accepted once, from a record kept in the single-use store (see [Identity presentation receiver and single
use](#identity-presentation-receiver-and-single-use)).

### What a peer receives over Fabric

A request sent over Fabric (a `fabric://` Target or Transit Point destination) never carries a
presentation its caller put in it. The gateway removes the caller's identity binding and identity
credential from an A2A or AP2 message and from MCP `_meta`, whatever protocol the surface speaks
and whatever the letter case of their keys, and a body that is not JSON passes unchanged. The peer receives only the presentation this gateway
signs for it, addressed to the peer's Connection Point DID. The gateway signs one when `inject_vp`
is on (or the Target has a Workload Binding) and an identity resolved for the request, or a Transit
Point has its own `managed_identity`; otherwise the request carries none. A pass-through
deployment that relied on the caller's presentation reaching the peer needs `inject_vp`.

Because a presentation must name its receiver, paired gateways must run this behaviour together:
a gateway that still forwards a caller's presentation, or sends one with no `domain`, has its
requests refused with `422` by an upgraded peer, and a trusted answer from it that names no
receiver is refused with `502`. Upgrade every paired gateway in one window.

### A missing identity on the public agent card

On the protected slot, `payload_extraction` refuses a response that carries no identity with
`422 identity_extension_missing`, and one whose identity is present but invalid with `422
identity_validation_failed`, except on a public card this gateway serves to a peer over Fabric,
which is served without an identity credential on any identity error, and on a `2xx` answer from
a `fabric://` Target that carries a verified identity presentation from one of the connection's
issuers, which is the identity instead (see [`FABRIC.md`](FABRIC.md#peer-issuer-dids)).
Accepted risk: the surface's identity schema and rules do not run on such an answer; the paired
gateway applied its own to the raw extension it replaced, and the issuer check stands in for
them. The public agent card of
an A2A or AP2 surface is the exception for a missing identity: a named card with neither
`agent-identity/v1` nor `agent-identity-credential/v1` is served as anonymous, with no identity
credential and no Trust Recorder write. The gateway logs a `WARN` once per surface, and again
only after that card carried an identity, after the surface changes, or after a configuration
reload or restart. An agent that publishes no identity, such as a Microsoft Foundry agent, stays
discoverable. Its messages are still refused while the slot reads the identity from the response.
See [`PROTOCOLS.md`](PROTOCOLS.md#generated-agent-cards) for which cards qualify and the codes.

### Identity presentation receiver and single use

An Access Point and the STS token endpoint accept a presentation only when its proof's `domain`, a
string or an array, names a receiver they expect, built from configuration and never from the
`Host` header or the envelope's `to`. Over Fabric the check in [Who an identity presentation is
for](#who-an-identity-presentation-is-for) applies. A Transit Point is not the receiver of its
managed agent's request presentation and checks none, on A2A and MCP alike (the presentation in
an answer from a `fabric://` destination is checked, on a surface with a managed identity, see
[What a peer receives over Fabric](#what-a-peer-receives-over-fabric)): it passes the presentation on
unchanged to an `http` or `https` destination and removes it before a `fabric://` hop (see [What a
peer receives over Fabric](#what-a-peer-receives-over-fabric)).

| Where | Expected receivers | Refused with |
| --- | --- | --- |
| Access Point | The origins of the inbound listeners' `external_urls`. None configured refuses every presentation, and the gateway logs a warning at startup. | `422` |
| Token exchange ([`STS.md`](STS.md)) | The gateway DID, the `id` of its stored DID document and the DIDs and http(s) origins that document also names it by (`alsoKnownAs`) | `invalid_grant` |

A missing `domain`, a reserved label and another receiver are all refused there, and so is a
`domain` array with any value that is neither a DID nor an http(s) origin. The receivers checked
are the first proof's: every other proof on the presentation must name the same ones, in any
order, or the presentation fails verification and is refused, wherever it is verified, as a
missing, label or wrong `domain`, by what that proof names. The audit-only value
`urn:affinidi:audit-only` is refused as a reserved label at every site, Fabric included, so an
audit-log copy refuses the request at an A2A or AP2 Access Point too. At an Access Point the
refusals that refuse the request are a `domain` that names no expected receiver, a presentation
already used, a caller over its limit, a record that cannot take it and a proof format that cannot
be keyed (below). A presentation that fails verification for another reason (signature, issuer,
lifetime) leaves an A2A or AP2 request without a caller identity; an MCP Access Point refuses any
failed verification of the presentation in its metadata with `422` ("Invalid MCP identity
presentation") and a `request_rejected` record. Origins are
compared after normalisation (lowercase scheme and host, no default port, one trailing dot dropped
from the host; the `domain` the gateway signs for an http(s) destination is normalised the same
way), so a gateway behind a proxy whose `external_urls` name another host or port than
the URL its senders use refuses every presentation sent to that URL: keep `external_urls`
complete. Surfaces that share one origin cannot be told apart by `domain`.

Each presentation is used once. At admission, before the payment charge and before the request is
forwarded, free requests included, the gateway claims the proofs of the request's presentations.
A presentation with more than four proofs fails verification before any is claimed. The key is the
SHA-256 of the signature bytes the proof's multibase `proofValue` encodes (for a JWS proof, of its
`jws` signature segment), so a signature encoded again has the same key. An ECDSA signature is
keyed in its low-S form, since its high-S twin verifies too.

Only a proof format whose signature has one encoding can be keyed, so a presentation is admitted
only when every proof on it is in one of these formats:

- `eddsa-rdfc-2022`, `eddsa-jcs-2022` and `mldsa87-jcs-2024` (`DataIntegrityProof`),
  `Ed25519Signature2020`;
- `Ed25519Signature2018` with an `EdDSA` or `ES256` JWS, and `JsonWebSignature2020` with `EdDSA`,
  `ES256` or `ES256K`;
- `ecdsa-rdfc-2019` and `ecdsa-jcs-2019` (P-256);
- `EcdsaSecp256r1Signature2019` and `EcdsaSecp256k1Signature2019`, as a `proofValue` or a detached
  JWS (`ES256` and `ES256K`).

A format outside the list is refused or fails verification: `ecdsa-sd-2023`, P-384, RSA, EIP-712,
an unknown type or algorithm, and a proof that carries both `proofValue` and `jws`. A refusal for
the format is counted as `suite`. It is a
`422` at an Access Point and on a Fabric request, a `502` on a Fabric answer and `invalid_grant`
at the token exchange. The presentations this gateway signs are in an accepted format. A fetched
agent card's presentation is not claimed, so it may be in any format verification accepts.

A record lives 5 minutes plus 2 x 120 seconds. A request that verifies the same presentation twice
makes one claim. A request that stops for consent ends before the claim.

| Refusal | Access Point and Fabric request | Fabric answer | Token exchange |
| --- | --- | --- | --- |
| The presentation was already used | `422` | `502` | `invalid_grant`, "VP subject_token was already used" |
| The proof format cannot be keyed | `422` | `502` | `invalid_grant` |
| The caller is over its limit (below) | `429` | `502` | `temporarily_unavailable` (`429`) |
| The record has no room for the flow (below), or cannot be written | `503` | `502` | `temporarily_unavailable` (`503`) |

A `429` and a `503` carry `Retry-After`: 420 seconds for a caller over its limit, 540 when the
record has no room for the flow, and 5 when the record cannot be written.

Accepted risk: a Fabric answer comes after the Target has acted, so refusing one the record
cannot take has a cost: the Target already did what the request asked, and the caller, seeing `502`, may retry an
action that happened. The gateway fails closed anyway, because it will not serve an answer whose
presentation it cannot record. The agent is not stored, the `identity_binding_verified` and
`vp_injected` records are not written, an `identity_binding_failed` record (`invalid`) names the
reason, and a payment held for the request is voided. An answer's presentation counts against the
paired gateway that answered, so a paired gateway whose answers carry more than the per-caller
limit (25,000 presentation proofs within 420 seconds by default) reaches it and gets `502` after the Target acted. A presentation already
used refuses the answer with `502`, recorded as `request_rejected` only.

A grant retry needs no new presentation. Neither path that sends a consent-bound Target a grant
presents the agent to it, so no grant retry carries a gateway presentation. A retry of the
network request signs a new presentation for each attempt, and so does the fall back to a legacy
MCP SSE session after a Target refuses the direct POST. A retry or fall back whose presentation
cannot be signed is not sent, and the caller is answered what the Target answered before. The
fall back is recorded as `vp_injected` only once its message was posted and answered, so a fall
back whose message was posted but never answered leaves no record. A `tools/list` or
`initialize` that an owned MCP proxy answers itself sends no presentation and records none.

At an Access Point whose Target is reached over HTTP (an `http`, `https` or `proxy://` Target),
the claim is made before anything is signed for the Target, so a presentation already used is
refused without signing one; a `fabric://` Target makes the claim just before the charge and signs
the peer's presentation only after the charge, so a refused or replayed request costs no signature.
A presentation is single use. The claim is released, so a resend with the same presentation is
accepted, only when nothing in the caller's request caused the refusal and nothing was sent to
the Target:

- a payment answer that took no money: a `402`, `429` or `503`, or a `403` that refuses the
  payment itself (a reviewer's or a delegated mandate's);
- an open circuit breaker, including the owned MCP proxy's on every MCP revision, directly or
  over Fabric, whether it was open before the charge or opened during it;
- a direct HTTP Target that refused the connection (over Fabric, the receiving gateway's direct
  Target, unless a legacy MCP SSE session was tried first);
- a request over Fabric that never left: its stream request was invalid (such as a path longer
  than the stream frame allows), the remote gateway was not connected, its stream peer did not
  match, the stream to it could not be opened (this gateway's stream cap was full, among others),
  the remote gateway refused the stream before serving it (it held no live capability offer, or
  the surface serves legacy MCP only), or the message could not be handed to the mediator;
- a payment continuation that could not be recorded, which the operator's continuation TTL
  configuration decides, and a request whose credential delegation could not continue, answered
  `503` before forwarding, paid or not;
- a Fabric message admitted but never answered (a dispatch aborted on a reconnect), which is
  accepted again on redelivery, unless its request was already being dispatched toward the
  Target: from that point, where its payment claim is kept as well, the claim stays and the
  redelivery is refused as a repeat. A framed Fabric stream is not redelivered, so this does not
  apply to it;
- at the token exchange, a token the gateway could not sign.

Any verdict about the request keeps the presentation used. A payment already taken for it is
given back: its claim is revoked and funds held for it are voided. These refusals keep it used:

- the owned MCP proxy (`proxy://`), on every MCP revision, directly or as the receiving gateway's
  Target over Fabric, refused a tool call before calling its REST API: arguments the tool's
  schema refuses, arguments that set a caller key header, a deadline that fired before the send,
  and on a `2026-07-28` request an unknown tool (a legacy request naming an unknown tool is
  refused before anything is claimed);
- the request could not be prepared, directly or over Fabric;
- the identity binding presentation could not be added to an MCP request;
- the receiving gateway's kept legacy MCP SSE session advertised an endpoint outside the Target
  base path.

The payment idempotency key ignores presentation proofs, so a retry with the same payment
credential and a newly signed presentation carries the same key and is charged once.

A call that went out keeps both claims, including a call the REST API answered with an error and
a legacy owned MCP proxy call cut off by the surface's deadline while an attempt may have been on
its way to the REST API. A legacy call cut off before any attempt was sent (a credentialed call
before its request went out, or a call waiting to retry after its arguments were refused) keeps
the presentation used and its payment is given back. A proxy Target (`proxy://`, `a2a-proxy://`) keeps the claim when its backend refuses the
connection. `a2a-proxy://` never releases it: a request that times out or finds the Target
unavailable after it was dispatched keeps the presentation and the payment claim. A request
cancelled before it is sent, such as a caller that goes away while the Target presentation is
being signed, keeps its claim too.

A retry must carry a newly signed presentation. The same presentation is refused as already used
(the first row of the table above). Refusals at an Access Point and on a Fabric request
or answer are `request_rejected` audit records (reason `extension_rejected`), except a Fabric
answer's refusals other than a repeat, which are `identity_binding_failed` records; the token
exchange logs and counts them only.

Each proof is recorded in the [single-use store](CONFIGURATION_REFERENCE.md#single-use-store)
(the `agent-presentation` namespace) until its record expires, and the node keeps the records it
has seen in memory for its limits, which are per node. With the `disk` backend a restart, and a
Standby node that becomes Active on the same volume, keep the records, but a node with its own
`_storage` does not see another node's. With `dynamodb` every node shares them, so a copy of a
presentation is refused at whichever node receives it. A claim whose proof the store cannot
record is refused with `503`; the proofs of the claim recorded before the failure are forgotten, but the
proof that failed may stay recorded until its record expires. A release forgets its proofs as a background
task. On the node that released them, a later claim of the same proof waits for that forget, so a
resend there is accepted. With `dynamodb`, another node that receives the resend before the delete
lands can refuse it as a replay with `422`. A forget that fails is logged ("Failed to forget a
single-use record") and leaves the proof recorded in the store until its record expires, at most
540 seconds, so another node, or this one after a restart, refuses a resend of it. Sign a new
presentation for a resend to avoid both. A disk store that does not hold its
journals, on a Standby node or on an Active node still waiting for them, refuses every claim with
`503`. `presentation_replay_store` set to `{"backend":"dynamodb","table":"..."}` records the
proofs in a table of their own instead, whatever `single_use_store` says, as `sts.mcp_replay` does.

By default the limits are 250,000 records in total (`503`) and 25,000 per caller within 420
seconds (`429`); `presentation_replay` in `gateway.json` sets both, read at startup (see
[`CONFIGURATION_REFERENCE.md`](CONFIGURATION_REFERENCE.md#single-use-store)). Part of the total is
reserved for each flow: a fifth for Access Points (50,000 by default), and a tenth each for Fabric
requests, Fabric answers and the token exchange (25,000 each). The other half is shared. A claim is admitted while its flow is within its own reservation, or while the total has
room left after the unused part of every other flow's reservation; otherwise it is refused with
`503` until records expire. So a flow can use the shared part while the others are idle, and a
flood on one flow cannot refuse another that is within its reservation: presentations flooding
the Access Points cannot refuse the token exchange or Fabric. The caller is one this gateway
authenticated, never the presentation's holder DID, which a caller can make for itself: at an
Access Point, the caller its source authentication identified (an API key, a JWT subject of its
issuer, an mTLS principal, a DID Auth DID the surface's `allowed_dids` names; for a token of this
gateway's own Resource Server, the token exchange client its `client_id` names), with a count of
its own on each surface; on a Fabric request or answer, the paired gateway that sent it, by its
Remote gateway record, so a peer's requests and its answers each have a count of their own; at the token exchange, the client that
authenticated. Every other caller at an Access Point (a surface without source authentication, a
public Access Point's failed caller, a Resource Server token with no `client_id`, and a DID Auth
caller whose DID no `allowed_dids` names, which it can make for itself) counts against one count
per surface, shared by all such callers of that surface, with the limits below.

Each authenticated caller's count allows 25,000 presentation proofs within 420 seconds by default,
about 60 a second: one per API key, JWT subject, listed DID Auth DID, token exchange client and
paired gateway. On the Fabric and token exchange flows, callers without an authenticated identity
share one such count per flow across the node. An authenticated count holds at most twice its
limit at once (a record lives 540 seconds), which startup keeps within the Access Point
reservation (50,000 by default).

Callers without an authenticated identity at an Access Point have two limits:

- **Per surface.** They share one count per surface of the smaller of `max_per_caller` and a
  hundredth of `max_records`: 2,500 proofs within 420 seconds by default. A request over it is
  refused with `429` and `Retry-After` 420 until its claims leave the window.
- **Node-wide.** Their records on all surfaces together are capped at half the Access Point
  reservation, a tenth of `max_records`: 25,000 by default. They never take room from the shared
  part of the total. Past the cap a claim is refused with `503` (`limit_total`, `Retry-After`
  540), even on a surface under its own count, until records expire.

Callers this gateway authenticated keep their own counts and the rest of the Access Point
reservation, so anonymous claims cannot refuse them. Fabric and the token exchange keep their
own reservations.

Accepted risk: callers without an authenticated identity can refuse each other. On one surface,
filling its count refuses every other such caller of that surface with `429`. Across surfaces,
flooding about five at once, each at its limit, fills the node-wide
cap and refuses such callers on every surface with `503`. To protect a surface's callers:

- require caller authentication on the surface, so each caller has a count of its own;
- with DID Auth, list the callers' DIDs in `allowed_dids`, for the same reason;
- refuse untrusted holders in a surface or gateway policy, which runs before the claim;
- set a surface rate limit.

The refusals are counted in
[`agent_gateway_vp_presentation_refused_total`](OBSERVABILITY.md#presentation-refusal-metrics).

The gateway issues no presentation challenge and ignores `is_vp_challenge_required`; at startup it
logs a warning when a leftover value in `issuer_config.json` is `true`. It accepts presentations
(VP identities and STS VP subject tokens) that pass the receiver, lifetime, proof format and
replay checks.

### `from_api_key` on the inbound slot

The inbound slot stores no key. Each request's caller DID comes from the API key that request
presents to the surface's caller authentication:

| Caller authentication | Caller DID | Counts in policy as |
| --- | --- | --- |
| API Key Provider | One DID per key, derived from its key id | `source_auth` |
| API Key | One DID per secret, shared by every caller holding a value of that secret | `unverified` |

Per-key caller identity therefore needs an API Key Provider.

- A caller authenticated by another method beside the API key method, such as JWT Bearer, gets
  no caller identity and is served: no DID, `input.agent.did` absent, and no identity binding VP
  to the Target; see [Several methods on one Access Point](#several-methods-on-one-access-point)
  for telling such callers apart in policy.
- A missing, invalid or revoked key resolves no caller identity. On an Access Point that is
  not public (closed or legacy), or with `on_failure: reject`, the request is refused with `401`
  before policy; on a public one policy sees `input.source_auth.method == "failed"` and decides; see
  [`POLICY.md`](POLICY.md#failed-caller-authentication).
- A key is checked against this node's cached copy of its record; validation reads and writes
  no key record. A key another node revoked, rotated or deleted stops authenticating here at
  this node's next cache refresh (`cache_refresh_interval_secs`, see
  [Configuration reload](CONFIGURATION_RELOAD.md)), or when this node becomes Active. With the
  default `cache_refresh_interval_secs` of 0 there is no periodic refresh: a key revoked on
  another node keeps authenticating here until restart or promotion to Active. A record the
  refresh cannot read is dropped from the cache, and its key resolves no caller identity.
- A key's last use is kept apart from its record, in `.<key id>.last_used` beside it in the
  surface's key folder, holding an RFC 3339 time in plain text even with encryption at rest:
  the time is not secret, and a plain file costs no key service call. A node writes it at most
  once every 60 seconds per key; a write that fails is logged and the caller is still accepted.
  A usage write never touches the key record, so it cannot undo a revocation on any node. The
  API key list and detail show the time in that file, or the record's own `last_used_at` for a
  key last used before usage files existed. Rotating or deleting a key removes its usage file,
  and a usage write that finds the key deleted or rotated in this node's cache once written
  removes it again; a node whose cache has not yet seen a delete or rotation made on another
  node can leave a usage file behind, which holds only a time and is ignored. A key
  whose id is not a valid storage id gets no usage file.
- On one node, revoking, rotating and deleting a key are serialized. A rotation re-reads only
  that key's record from disk and refuses a key another node revoked before the rotation
  started.
- The identity credential the caller puts in its request is dropped before anything reads it,
  so it reaches neither policy, the Target nor a peer gateway, and on a direct request the key's
  DID replaces any DID the request body asserts. An identity binding presentation an upstream
  gateway injected stays, as `input.identity_binding`. A body the gateway cannot read is
  forwarded unchanged. [`POLICY.md`](POLICY.md#caller-identity-verification-in-policy-input)
  describes what that does to `input.agent`. On a `fabric://` target only
  `access_point.inbound_policy` sees the key's DID; `target.policy` keeps the target agent's
  card and the request body without those proofs, so a per-caller rule there matches
  `input.source_auth.key_name`.
- The Transit token `sub`, the Workload Binding `userIdentity.id`, and the Transit Point OAuth
  grants looked up by that `sub` are therefore per presented key.
- A write drops a stored inbound `api_key_id` from the surface and every variant, and the
  request path ignores one still on disk. A gateway binary that requires `api_key_id` on every
  slot skips a surface saved without it, so a re-saved surface does not load on an older binary.
- A key's DID the gateway cannot issue refuses the request before policy and before anything is
  forwarded, with the body `Caller identity could not be resolved`: `503` when the trust agent
  that issues it cannot be used (unreachable, a grant without the signing capabilities, a
  connection that is revoked, disabled or gone, or a used-up signing quota), which is worth
  retrying, and `502` for any other issuer failure. The VP Audit Log records a
  `request_rejected` at the `admission` stage with reason `caller_identity_unresolved`. The same
  holds for the inbound `from_mtls` and `from_jwt_claim` identities.
- Fabric receive does not use this mode; the request body sets the caller there (see
  [`FABRIC.md`](FABRIC.md)).

A save (`POST`, `PUT`, `PATCH`, and each enabled variant) refuses an inbound `from_api_key`
with `400` when:

- no Caller Context method is API Key or API Key Provider, so no caller presents a key to
  identify it. A caller verified by another method beside one is served with no identity (see
  above). At startup a stored surface breaking this rule loads with a warning;
- `mcp_http.authorization` is set, because resource tokens identify those callers;
- the target is an MCP `proxy://` MCP Proxy.

An API Key Provider key and a plain API Key secret hash the same fields, `credential_type` and
the key id or `secret_id`. A secret named after a provider key id would get that key's identity
record and DID, so the `atgk_` prefix is reserved for API key ids: `POST /v1/secrets/new`
refuses a `secret_id` that starts with it with `400`. An update cannot change a secret's id, and
a secret stored with such an id before the prefix was reserved keeps loading, and serves unless
a key of that id is revoked (see
[Provider keys when a surface goes live](#provider-keys-when-a-surface-goes-live)).

#### Tenant check of provider keys

The request path derives a DID from an `atgk_` key id without looking the key up. Each key id a
surface derives a DID from is therefore a reference to the surface that owns the key, held to
the [reference rules](ACCESS_TOKENS.md#references-between-records). These ids are collected, on
the base and in every variant:

- an `atgk_` `api_key_id` of a `from_api_key` identity on the protected or external slot, or on
  a Transit Point's `managed_identity`;
- an `atgk_` `target.identity_injection.api_key_id` when its `type` is `from_api_key`.

A Transit Point's own `identity_injection.api_key_id` is not collected: the request path reads
only its `inject_vp`.

A surface names only its own keys: the keys of its own surface id
(`POST /v1/api-keys/{surface_id}`). A new surface owns no keys (see the create rule under
[Provider keys when a surface goes live](#provider-keys-when-a-surface-goes-live)), so a create
can name no `atgk_` id; create the surface, add its key, then save the surface naming it.

A save (`POST`, `PUT`, `PATCH`) refuses with `400`:

- another tenant's key, or a tenant's key named by a surface with no tenant: "API-key parent
  Surface reference is not accessible", whatever `tenant_credential_isolation` says;
- a tenant surface naming the key of a surface with no tenant, as an appliance-wide secret sent
  upstream is: a new reference is refused, and one the stored surface already named is kept under
  `warn` and refused under `enforce`;
- a key id that names no key: "API key reference is not accessible", and a key whose owning
  surface was deleted: "API-key parent Surface reference is not accessible". Either is kept when
  the stored surface already named it, so a GET→PUT of that surface saves;
- the key of another surface that passes the rules above, of the same tenant or, between
  surfaces with no tenant, appliance-wide: "API key '<key id>' belongs to another surface; a
  surface names only its own API keys". A new reference is refused; one the stored surface
  already named is kept under `warn` and refused under `enforce`. The other tenant cases above
  answer with their own message, which names no surface;
- a key id outside a resource-scoped token's pattern (`api-keys:<key id>`), also when the stored
  surface already named it;
- a new Caller Context API Key `secret_id` that starts with `atgk_`, on a view whose inbound
  Identity is From API Key, when a key of that id belongs to another surface. Such a secret takes
  that key's DID, so it is held to the same rule as naming the key. One the stored surface
  already named is kept under `warn` and refused under `enforce`. An id no key has is a plain
  secret. A key whose owning surface was deleted has no owner to check, but deleting a surface
  revokes its keys, so the next rule refuses such a new secret;
- a new reference, in an Identity slot, a Transit Point or such a Caller Context secret, to a
  revoked key of the surface's own: "API key '<key id>' is revoked; name an active API key of this
  surface", in either mode. The rules above run first, so a revoked key the surface may not name
  for another reason answers with that rule's message, and a revoked key whose owning surface was
  deleted with "API-key parent Surface reference is not accessible"; neither tells the key's
  status. One the stored surface already named is kept, so a GET→PUT of that surface saves; the
  surface stays [not ready](#provider-keys-when-a-surface-goes-live) until it names an active key.
  A save that names a key id the stored surface did not already name reads the surface's own
  key folder from disk, so a key of this surface another node revoked, deleted or created is
  judged as stored; when that folder cannot be read, the save answers `503` "API key store is
  unavailable". A save that only keeps the key ids the stored surface named reads no folder.

Without an API key store, a save naming an `atgk_` id answers `500` "API key store is not
configured"; a Caller Context API Key `secret_id` that starts with `atgk_` on a view whose
inbound Identity is From API Key counts. A tenant reassignment is a conflict (`409`), whichever of the two surfaces moves,
when it would leave a surface naming a key whose owning surface it may not reference, or would
make a tenant surface name the key of a surface with no tenant. Under `warn`, a tenant surface
that already names such a key may still move. A surface that names only its own keys moves with them, so
its own keys never block its reassignment. A reassignment whose surface then fails any
reference check is a `409` too, never a `500`. While a surface names an `atgk_` id, such a
secret included, and no API key store is configured, every reassignment and every ownership
impact read (`GET /v1/tenant-ownership/{kind}/{id}/impact`) answers `409` "API key store is
not configured". A key a surface names as such a secret counts as named, so moving its owning
surface is checked like moving the owner of any named key.

Deleting an API key (`DELETE /v1/api-keys/{agent_id}/{key_id}`), also the cleanup of a key whose
owning surface is gone, removes its record whether or not a stored surface names it; a key that
is not there answers `404` "API key not found: <key id>". On this node every surface naming the
key is checked again on its next request and refused as `missing_key` (`503`) in either mode;
other nodes see it at their next check (see below). Such a surface's Identity reads as
Unconfigured until it names another key, which gives the surface a new DID. The dashboard asks the operator to confirm a delete
first; the API itself takes no confirmation.

#### Provider keys when a surface goes live

A surface goes live without a save at boot, on a configuration reload, when the cache refresh
scan or another node's write changes it, and on the first request to a version no check has seen.
Each time, the gateway checks its key ids against their owning surfaces and the keys' status,
and logs one `WARN` line per surface that names a key it may not use, a revoked key, or a key
whose key or owning surface is gone. The line names the `surface`, its `tenant`,
`rule="provider_key_tenant"`, each key id with its issue (`revoked_key`, `other_tenant`,
`appliance_key`, `other_surface`, `missing_key` or `missing_owner`) and `not_ready`. A revoked
key is reported as `revoked_key` only, whoever owns it. A key of another tenant is reported as
`other_tenant` only; `other_surface` is a key of another surface the surface may otherwise
reference. It carries no secret. When a surface that
owns keys changes the same ways, or by a save, or is deleted, every surface naming one of its
keys is checked again on its next request.

- In either mode, a surface naming a key id no key has (`missing_key`), such as a deleted key,
  is not ready: a deleted key's DID must not stay in use. A key the
  surface's own key folder holds is never mistaken for a missing one, since each check reads that
  folder from disk. A Caller Context API Key secret with no key of its id stays a plain secret
  and is not reported.
- In either mode, a surface naming a revoked key (`revoked_key`), its own or any other, is not
  ready: its DID is derived from the key id with no key lookup, so a revoked key would otherwise
  keep it. On the node that revokes the key, through `POST
  /v1/api-keys/{agent_id}/{key_id}/revoke` or by deleting the key's surface, every surface naming
  the key is checked again on its next request, so the next request is refused. Every other node
  reads the key's status from disk when the surface goes live and again on the first request
  after `cache_refresh_interval_secs` (30 seconds when it is `0`), so a revocation another node
  wrote is seen within that interval even when `cache_refresh_interval_secs` is `0`. That
  recheck reads only the key folders of the surface and of the surfaces found owning its keys,
  not the whole store; one request per surface makes it while requests arriving together wait
  for its verdict, and requests between rechecks are answered from the kept verdict. Rotating a
  key keeps it active, so the surface keeps serving; a revoked key cannot be rotated.
- Otherwise, under `tenant_credential_isolation: warn` the surface keeps serving.
- Under `enforce`, a surface naming another tenant's key, a tenant's key on a surface with no
  tenant, the key of a surface with no tenant, the key of any other surface (`other_surface`), or
  a key whose owning surface cannot be found (`missing_owner`) is not ready. A stored surface
  naming another surface's key of its own tenant is therefore not ready under `enforce` and
  serves, logged, under `warn`.
- In either mode, deleting a surface revokes its API keys (actor `surface-delete`) and keeps
  them, so a surface naming the key of a deleted surface stops serving. The delete reads the
  surface's key folder from disk, so keys another node created are revoked too. A folder that
  cannot be read, or a key that cannot be revoked, is logged as an error naming the surface, and
  those keys stay active: the delete still answers `200` with `success: true`, and its body carries
  a `warnings` entry with code `api_keys_left_active` saying none was revoked or naming the keys
  left active. The next sweep below revokes them. A key record
  in the folder that names another surface as its owner is not revoked by the delete, and keeps
  the id taken.
- In either mode, when the gateway boots Active or a Standby node becomes Active, it revokes
  the keys of surfaces deleted before deletes revoked them: every active key whose owning
  surface no longer exists, under the actor `surface-delete`, keeping the keys. Before it revokes
  any, it logs one `WARN` line per owner it will revoke, `About to revoke the API keys of a
  surface that no longer exists` with that `surface` and its active `key_ids`. It then logs one
  `INFO` line per key, `Revoked API key` with its `key_id` and `actor=surface-delete`, and one
  with the count. Its revocations are permanent: no API restores a revoked key, and rolling back
  the gateway does not either. A surface it leaves not ready gets a new DID when it is brought
  back (see below). It never
  revokes a key whose owner any of these holds: a file in the agent surface folder, by name,
  whether or not it can be read; the agent surface store, at any status; the static gateway
  configuration; the DynamoDB configuration source, read again for this; or an API Key
  Provider `agent_id` any of those surfaces names, in its base, variants or Transit Points; a
  surface delete revokes the deleted surface's keys even when a provider names its id. It
  also keeps the keys of an owner whose newest key was created within
  `cache_refresh_interval_secs` (30 seconds when it is `0`), since its surface may exist on
  another node sharing the storage and not be visible here yet; those keys wait for the next
  activation. It revokes nothing, with a `WARN`, when the keys cannot all be read, the agent
  surface folder cannot be read, the DynamoDB source cannot be read, a surface's variants
  cannot be resolved, the configuration source is neither `local` nor `dynamodb`, or no
  surface is found at all (the folder, the store, the static configuration and the DynamoDB
  source hold none), which the `WARN` reports naming the agent surface folder, as when
  `storage_paths.agent_surfaces` points at the wrong or an unmounted folder. It reads the keys
  before the surfaces, so a surface created meanwhile, whose keys can only follow it, is seen.
  A Standby node revokes nothing, a node that steps down while the sweep runs stops before the
  next owner, and a configuration reload does not run it. A key a concurrent delete revoked
  first is left as it is, without an error. A second run revokes nothing more.
- In either mode, a new surface cannot take an id whose key folder holds any key record,
  readable or not, such as the kept keys of a deleted surface: the create answers `400` "Surface
  ID '…' is not available". The create reads only the key folder of that id, from disk; when
  that folder cannot be read it answers `503` "API key store is unavailable". To free the id
  of a deleted surface, delete each of its kept keys (`DELETE /v1/api-keys/{surface id}/{key
  id}`) as a caller that may [clean up orphaned keys](ACCESS_TOKENS.md#orphaned-api-keys); a
  tenant-, resource- or header-gated PAT cannot. A create with that id then answers `201`, and
  the new surface derives new DIDs from its own new keys. A record the gateway cannot read is
  not listed and cannot be deleted through the API, so it keeps the id taken. `POST
  /v1/surfaces` is the only way to create a surface that checks the id: a surface template is
  applied in the dashboard and saved through it, and `PUT` and `PATCH` answer `404` for an id
  with no surface. A surface that reaches the gateway another way is not checked: a file written
  to the agent surface folder by hand or by a seeding tool, picked up at boot, by a
  configuration reload, the cache refresh scan or as another node's write; a surface loaded from
  the DynamoDB configuration source; and a backup restore, which replaces the whole `_storage`
  directory with the surfaces and key folders of one backup when both folders sit in it, as by
  default. Such a surface counts as the owner of the keys in its id's key folder. The checks
  above and below still hold it to the rules for keys of other surfaces, such as
  `other_surface` and `missing_owner` under `enforce`.
- A key or owning surface that cannot be found is checked again later. A key that cannot be
  found (`missing_key`) makes the surface not ready in either mode; an owning surface that cannot
  be found (`missing_owner`) is only reported under `warn` and makes the surface not ready under
  `enforce`. The key or its owning surface may exist on another node that shares the storage and
  not be visible here yet, so the request after
  `cache_refresh_interval_secs` (30 seconds when it is `0`) checks it again; a key that has
  appeared by then is held to the rules above. Until then the verdict is kept, so a surface
  naming a key that does not exist does not read the API key store on every request. Each check
  picks up the keys of a surface whose first key another node created, and reads from disk the
  key folder of the surface checked and of the surfaces owning the keys it names, so a key
  another node added to or revoked in those folders is seen. A key another node adds to any
  other folder whose keys this node already holds shows up only with
  `cache_refresh_interval_secs` greater than `0`, or when this node becomes Active (see
  [Server mode](CONFIGURATION_RELOAD.md#server-mode)).
- While the API key store cannot be read, a surface naming an `atgk_` id is not ready in either
  mode unless it was checked before the outage and has not gone live again since; a surface that
  goes live during the outage loses its earlier verdict. A surface checked before the outage
  whose keys were all found keeps serving through its rechecks as long as the key folders those
  rechecks read can be read; when one of them cannot, it is not ready like a surface checked
  during the outage. A surface naming a key that was missing is checked again against the whole
  store, so an outage then makes it not ready. The outage is logged once. The outage verdict is
  kept like a missing key's, so the request after `cache_refresh_interval_secs` (30 seconds when
  it is `0`) checks again and the surface serves once a read succeeds; requests before then are
  refused without reading the store.
- While the keys of a surface's key folder cannot be loaded, for example when the folder cannot
  be read, a key id that no loaded folder holds is judged `store_unavailable`, never as a missing
  key, since that folder may hold it: a surface naming it is not ready in either mode, and a key
  id found in a loaded folder is judged as usual. Surfaces whose key ids are all found keep
  serving. A single key record that cannot be parsed or decrypted is dropped instead, so its key
  reads as missing (`api_key_missing`). A save that adds a reference to such an id
  answers `503` "API key store is unavailable"; one the stored surface already named is kept.
  While any stored surface names a key id, a tenant reassignment of any resource, and its
  impact preview, are refused with the same message until the folder can be loaded. The gateway logs the folders once, by name.
- Boot and a configuration reload read the API key store once for all the surfaces they bring
  live, and their credential policy report judges from that same listing. While that listing
  fails, the report logs one warning and lists every surface naming a key id as
  `store_unavailable`, never as `missing_key`; while it leaves key folders out, the report names
  them and lists a key id no loaded folder holds as `store_unavailable`.
- If the API key store fails to start, the gateway runs without it until it restarts: every
  surface naming an `atgk_` id stays not ready in either mode. Fix the store and restart.

The check also covers a Caller Context API Key `secret_id` that starts with `atgk_` on a view
whose inbound Identity is From API Key: a secret stored before the prefix was reserved. It is
reported like a key id when a key of that id is revoked, or belongs to a surface the surface
may not reference, or to a surface with no tenant; otherwise it is a plain secret and is not
reported. A key whose owning surface was deleted is not reported as `missing_owner` for such a
secret; deleting the surface revokes the key, so it is reported as `revoked_key` and the surface
is not ready in either mode; only a key the delete could not revoke, because its folder could
not be read, stays usable as such a secret. Only a secret stored before the
prefix was reserved can reach this, since new secret ids may not start with `atgk_`.

A not-ready surface refuses every request with `503` before source authentication, policy and
the target, on direct inbound, Fabric receive and its Transit Points, as a [not ready Access
Point](#not-ready-access-points) does. The refusal is logged with the reason `api_key_revoked`
for a revoked key, `api_key_missing` for a key id no key has, `provider_key_tenant` for a key
the surface may not use, or
`reason=api_key_store_unavailable` during a store outage, which is named first, and recorded in
the Audit Log as
`request_rejected` with the reason `access_point_not_ready` (a Transit Point refusal is logged
only). The agent card preview of such a surface reports `unsupported_reason: not_running` and
fetches nothing. The surface response's `access_point_status` stays `ready`, and the Audit Log
reason is the one a closed surface without source authentication gets, so neither says why. The
`WARN` line with `rule="provider_key_tenant"` always does; the credential policy report lists the
surface too, but only at boot and on reload. Per surface, a `blocking` entry in
[`api_key_references`](#closed-and-public-access-points) names the key that keeps it from
serving, `serving_status` is `not_serving` while this node refuses it, and the Surface Builder
rings the Identity that names a blocking key.

A surface refused during a key folder or store outage serves again once the read succeeds, with
the same DID. A surface refused for a revoked, missing or other surface's key, or under
`enforce` for `missing_owner`, serves again once it names an active key of its own: select one
in place of the refused key, or add a key to the surface and name it. Either
gives the surface a new DID, since the DID is derived from the key id and every new key gets a
new id. A revoked key cannot be rotated or restored, and a deleted one cannot come back. A
recreated surface gets new DIDs too. Update whatever is bound to the old DID, such as Trust
Registry and Trust Recorder entries, Trust Check lists, policies that match it, and partners
that allow it.

`from_api_key` on the protected and external slots needs a non-empty `api_key_id`; a stored
one without it is refused at request time (see the table below). On a Transit Point, one
without it takes the key its caller presents (see
[Transit Point identity from its caller](#transit-point-identity-from-its-caller)). A surface with no inbound identity whose protected slot is `from_api_key`,
`from_mtls` or `static` identifies its callers with the Managed Agent's DID, but only when the
request body carries no identity, and never on public discovery paths.

One API key has one identity record and one DID, whatever role uses it. The first request that
uses an API key creates the record, in the role it is used in, only if no record exists for the
key yet, so concurrent first requests with one key share one DID. The record keeps the role it
was created in. A key used as both a Managed Agent (protected slot or Transit Point
`managed_identity`) and a caller (presented key or external slot), on one surface or across
surfaces, resolves to that same DID in both roles, and a save that uses one key in both roles
is accepted. A record with no role takes the role of the next request that uses it. When only
the role cannot be recorded, the request still resolves the record's DID. A store that cannot
write the record fails a Managed Agent's request, and a caller's request too: it is refused with
`502` (see [`from_api_key` on the inbound slot](#from_api_key-on-the-inbound-slot)).

#### One key in both roles

A caller presenting a key that also identifies a Managed Agent is identified as that Managed
Agent. It gets the same DID, `source_auth` verification for an API Key Provider key, and the
trust tied to that DID: policy rules, Trust Check entries, Transit Point grants, the transit
token `sub` and the Workload Binding `userIdentity.id`. A plain API Key secret that is also the
Managed Agent's key gives every caller the Managed Agent's DID.

When one key serves surface A's Managed Agent and surface B's caller-bound Transit Point (its own
`from_api_key` without `api_key_id`), the order of first use decides. If A's Managed Agent uses
the key first, B's Transit Point records a caller use and the DID keeps A's agent's name. If B's
Transit Point uses it first, the DID is recorded as B's caller-bound managed agent: it is managed
on both surfaces and is not named after A's agent.

To refuse such callers, deny the key in the surface policy and keep the condition in every
`allow` rule:

```rego
package surface.policy

default allow := false

managed_agent_key if {
    input.source_auth.key_name == "<Managed Agent api_key_id>"
}

allow if {
    not managed_agent_key
}

deny_reason := "The Managed Agent's API key cannot be used by a caller" if managed_agent_key
```

`input.source_auth.key_name` is the key id for an API Key Provider key and the `secret_id` for
a plain API Key. Denying a plain API Key refuses every holder of that secret, so give the
Managed Agent a separate secret. The rule refuses only the caller's request: policy input has
nothing for the Managed Agent's own leg.

A Managed Agent whose key a caller used first keeps the External Caller role. Its VC carries
no name, and Agent Identities lists it as an External Caller with no surface and no Trust
Recorder chip. Trust Recorder writes are unaffected. Issue the Managed Agent a new API key to
give it a Managed Agent record.

A caller using a Managed Agent's key on another surface that accepts it is recorded as a caller
use of that surface. It does not make that surface one of the Managed Agent's managed surfaces,
so the Managed Agent keeps its name (see [Managed agents](#managed-agents)). The same holds for
a Transit Point that takes its managed agent's DID from its caller's key (see
[Transit Point identity from its caller](#transit-point-identity-from-its-caller)): presented
the key of another surface's Managed Agent, it uses that agent's DID and is recorded as a
caller use of its own surface. A DID that is new, or already that Transit Point's own, is
recorded as its managed agent.

Request-time refusals return a fixed body and log the cause server-side. Each counts in
`agent_gateway_managed_identity_resolve_total` with `mode="from_api_key"`, whose `channel_id`
label is the surface name on the caller path, the Managed Agent's response and a Transit
Point's outbound request:

| Condition | Status | `result` |
| --- | --- | --- |
| No caller was authenticated, such as on a stored surface without caller authentication | `500` | `api_key_unavailable` |
| A plain API Key's secret is not in the secrets store | `500` | `secret_not_found` |
| The secrets store cannot be read | `503` | `secrets_store_unavailable` or `store_lookup_failed` |
| A stored `from_api_key` Managed Agent identity has no `api_key_id` | `500` | `api_key_id_missing` |

When no VC issuer is configured (`vc_issuer_missing`) or DID issuance fails
(`vc_issuer_error`), the request is not refused: it resolves no caller identity and policy
decides, as for a failed key.

### Transit Point identity from its caller

A Transit Point's own `managed_identity` can take the managed agent's DID from the credential
its caller presented to the Transit Point's own caller authentication (`source_auth`, see
[Transit Point source authentication](#transit-point-source-authentication)), instead of from
the request body or a stored credential:

| Setting | Transit Point `source_auth` | Managed agent DID | Counts as |
| --- | --- | --- | --- |
| `from_api_key` without `api_key_id` | API Key Provider | One DID per key, derived from its key id | `source_auth` |
| | API Key | One DID per secret, shared by every caller holding a value of that secret | `unverified` |
| `from_jwt_claim` (`claim`, `namespace_claims`) | JWT Bearer | One DID per value of `claim`, namespaced by the values of `namespace_claims`, in the token the Transit Point verified | `source_auth` |
| `from_mtls` without `certificate_id` | mTLS | One DID per trusted CA, identity binding and principal: the hash of the subject and public key of the CA the client certificate was verified against, or under pinned trust the SHA-256 fingerprint of the pinned certificate, the Transit Point's `identity_binding` (its `type`, and its `oid` for `subject_rdn`), and the principal that binding derives. A renewed certificate with the same principal under the same CA and binding keeps the DID; the same principal under another CA, or one value read through another binding (a CN equal to a DNS SAN or to a leaf fingerprint), gets another. Under pinned trust the anchor is the pinned certificate, which is the presented one, so a renewed certificate that is pinned again gets a new DID | `source_auth` |

The identity fields and hash are the ones the inbound slot derives from a presented key, or
the Access Point's `from_jwt_claim` from a verified token, and the DID is looked up by that hash,
so one key or claim value gives the same DID on the Access Point and on a Transit Point. One agent
using two credentials gets two DIDs. A DID the Transit Point issues first is recorded as its
managed agent (`origin` `managed`, `slot`
`{"kind": "transit_point", "alias": …, "caller_bound": true}`), and its credential carries the
managed agent's display name. The Identities page lists each such DID as its own row, not as a
version of the Managed Agent (see [Identity versions](#identity-versions)). A record's origin is set once, by its first
use: a DID first issued to an Access Point caller stays an external caller record, and the
Transit Point still uses that DID. A DID that is another surface's Managed Agent, from a stored
key or certificate, is recorded as a caller use of this surface, so that agent keeps its name
(see [One key in both roles](#one-key-in-both-roles)). A slot that is not caller-bound, such as
the Managed Agent's own stored key, later replaces `caller_bound`; a caller-bound use never
replaces another slot. A client certificate's identity fields are
`credential_type` `mtls_caller`, `trust_anchor_fingerprint`, `identity_binding` (the binding's
`type`), `identity_binding_oid` (for `subject_rdn` only) and `principal`; its hash never equals
that of a stored certificate (`credential_type` `mtls`). Changing the Transit Point's
`identity_binding` gives its callers new DIDs.

A JWT claim's DID is hashed from the values of `claim` and `namespace_claims` only, not from
the token's issuer, and is shared across the gateway: every Access Point and Transit Point, on
any surface, that reads the same claim values gives them the same DID, including two surfaces
that trust different identity providers. A Transit Point that verifies tokens from another
identity provider than the Access Point, or two identity providers that issue the same claim
value, give both callers one DID. List `iss` in `namespace_claims` whenever more than one
identity provider issues tokens the gateway reads a claim identity from; this applies on the
Access Point too. A save (and each enabled variant as resolved) answers with a `Warning` header
for each Transit Point whose own `from_jwt_claim` leaves `iss` out of `namespace_claims` while
its `source_auth` verifies tokens through a JWT verification strategy the Access Point does not
accept: "Transit Point '<alias>' takes its managed agent's DID from a JWT claim verified through
strategy '<strategy>', which the Access Point does not use: a token from another identity
provider with the same claim value gets the same DID; add 'iss' to namespace_claims". For a
variant that sets its own Access Point caller authentication, the warning names "the Access
Point of variant '<variant>'" instead.

Every Transit Point policy reads the managed agent's DID and its **Counts as** value in
`input.extension_identity`, as the Access Point reports its caller; see
[Caller in Transit Point policy input](POLICY.md#caller-in-transit-point-policy-input).

- The credential's DID replaces any identity the request body asserts, such as a copied
  `agent-identity/v1` extension or identity presentation, for the Transit Point's policies
  (`input.gateway.source_id`, see [`POLICY.md`](POLICY.md#request-surface-and-direction-inputhttp-inputchannel-inputgateway)),
  its Trust Check, the identity presentation sent to the destination and the VP Audit Log. The
  body is otherwise forwarded as for any other identity. To a `fabric://` destination, every
  presentation the caller put in the body is removed (see [What a peer receives over
  Fabric](#what-a-peer-receives-over-fabric)).
- A caller whose key, token or client certificate is missing, invalid or revoked is refused with
  `401` before any identity is derived (see [Transit Point source authentication](#transit-point-source-authentication)).
- A DID the gateway cannot derive refuses the request before anything is forwarded, with the
  body `Identity resolution failed: Caller identity could not be resolved`: `422` when the
  verified token lacks `claim` or a namespace claim, or has a value that is not a non-empty string
  (`jwt_claim_missing`), as on the Access Point; `500` when the Transit Point verified no API key
  (`api_key_unavailable`), no JWT (`jwt_claims_unavailable`) or no client certificate
  (`mtls_unavailable`), or a plain API Key's secret is gone (`secret_not_found`); and `503` when
  the secrets store cannot be read.
- Once the identity is derived, every identity the request body asserts is removed before the
  request is forwarded: in an A2A body, the `agent-identity/v1`,
  `agent-identity-credential/v1` and `agent-identity-binding/v1` entries of `extensions` and
  `metadata` at every message location (`params.message`, `message`, the bare body,
  `result.status.message`, `result.message` and `result`), and the body is forwarded as the
  gateway re-serialized it, so a duplicate key it read once is not forwarded; in an MCP message, the same three in `_meta`, under either key spelling, and the
  gateway-reserved `agentIdentity` and `didwebvhIdentity`. On a `2026-07-28` MCP request they
  are removed from the request policy reads too (`input.mcp.params._meta`), so policy, MCP tool
  gating and Trust Check never see the asserted identity. The destination receives only the
  gateway's own identity presentation, or none when no DID is issued. An `http` Transit Point
  reads its requests in its surface's protocol, so the same entries are removed there. A request
  read in a protocol with no identity carrier (DIDComm) is refused with `500`, as identity
  injection refuses it. An A2A body that is not exactly one JSON object, such as a JSON-RPC
  batch or a body that starts with a byte order mark, is refused with `400` and JSON-RPC error
  `-32600`, since its identities cannot all be removed.
- On any Transit Point that injects an identity, an A2A body that is JSON but not one object,
  such as a JSON-RPC batch, is refused with `400` and JSON-RPC error `-32600`, so it is never
  forwarded without the gateway's presentation. An object without a message, such as
  `tasks/get`, `tasks/cancel` or `tasks/resubscribe`, is forwarded unchanged, with no identity
  presentation, through a Transit Point whose identity is taken from its caller's credential,
  stored (a key or certificate it names) or static. A From Payload Transit Point still answers
  `422` for it, since such a request carries no message to read the identity from.
- Without a VC issuer (`vc_issuer_missing`), or when issuance fails (`vc_issuer_error`), an API
  key or client certificate caller is not refused: it resolves no managed agent identity and
  policy decides. A JWT caller is refused as
  on the Access Point's `from_jwt_claim`: `500`
  `Identity resolution failed: from_jwt_claim requires a configured VC issuer` without a VC
  issuer, and `502` `Identity resolution failed: VCIssuer failure during from_jwt_claim
  resolution` when issuance fails. Each outcome counts in
  `agent_gateway_managed_identity_resolve_total` with `mode="from_api_key"`,
  `mode="from_jwt_claim"` or `mode="from_mtls"`.
- A From Payload Transit Point still takes the DID from the body (`unverified`).
- A stored `from_api_key` with `api_key_id`, or `from_mtls` with `certificate_id`, keeps the
  stored credential's DID.
- A `from_jwt_claim` the Transit Point inherits from the surface's protected slot, rather than
  sets itself, reads the Access Point caller's token, which the Transit Point's request does not
  carry, so it resolves no identity there.

A save (`POST`, `PUT`, `PATCH`, and each enabled variant as resolved) refuses with `400` a
Transit Point `from_api_key` without `api_key_id` whose `source_auth` is not API Key or API Key
Provider: "Transit Point '<alias>': Identity 'From API Key' without an api_key_id needs the
Transit Point's caller authentication (source_auth) to be API Key or API Key Provider". A
Transit Point with no `source_auth`, such as one that relies on its transit token alone, is
refused too. It likewise refuses a Transit Point `from_jwt_claim` whose `source_auth` is not
JWT Bearer: "Transit Point '<alias>': Identity 'From JWT Claims' needs the Transit Point's caller
authentication (source_auth) to be JWT Bearer", and a Transit Point `from_mtls` without
`certificate_id` whose `source_auth` is not mTLS: "Transit Point '<alias>': Identity 'From mTLS
certificate' without a certificate_id needs the Transit Point's caller authentication
(source_auth) to be mTLS". A Transit Point's own `from_jwt_claim` is not held to the Access
Point's methods. Every other slot (inbound, protected, external) still needs a stored
certificate: a `from_mtls` there without a non-empty `certificate_id` is refused with
"identity_slots.<slot>: Identity 'From mTLS certificate' needs a non-empty certificate_id", and
one that reaches the request path anyway, such as one written to storage by hand, is refused with
`500` and the body `Caller identity could not be resolved`, counted with `mode="from_mtls"` and
`certificate_id_missing`. A Transit Point that inherits such a stored identity (with
`identity_injection.inject_vp`) refuses with the body `Identity resolution failed: Caller
identity could not be resolved`, as it does for any stored key or certificate it cannot derive
the DID from: `500` when misconfigured, `502` when the VC issuer cannot issue the DID, and `503`
when a store is unavailable. At startup the gateway logs "Channel '<name>': identity from_mtls
without a certificate_id; requests other than discovery reads are refused until the surface is
fixed" for such a surface, and the same warning beginning "Channel '<name>' variant '<variant>'"
for an enabled variant whose own inbound, protected or external slot is such a `from_mtls`.

Upgrading: earlier releases skipped a Transit Point's own `from_jwt_claim` and forwarded the
request with no managed agent identity. It now resolves one, so a stored Transit Point
`from_jwt_claim` whose `source_auth` is not JWT Bearer refuses every request with `500` until it
is given JWT Bearer caller authentication or another identity mode. At startup the gateway logs a
warning naming the surface, the variant when it is an enabled variant's, and the Transit Point,
for every such Transit Point and for any other whose own identity takes its DID from a caller
credential its `source_auth` does not verify (`from_api_key` without `api_key_id`, `from_mtls`
without `certificate_id`), for example "Channel '<name>': Transit Point '<alias>' takes its
managed identity from_jwt_claim but its source_auth is not jwt_bearer; requests other than
discovery reads are refused until the surface is fixed". Their requests other than discovery
reads are refused with `500` until they are fixed.

Rollback: a release without this setting refuses a Transit Point `from_api_key` without
`api_key_id`, at save and on every request through that Transit Point (`500`
`api_key_id_missing`). It cannot read a `from_mtls` without `certificate_id` at all, so it skips
the whole surface at load: neither its Access Point nor its Transit Points are served. Name a
stored key or certificate, or choose another mode, on every such Transit Point before rolling
back. An earlier release also skips a Transit Point's own `from_jwt_claim` and does not remove
the identity the request body asserts, so after a rollback such a Transit Point forwards the
identity the body asserts. It ignores `caller_bound` too, so the DIDs a Transit Point took from
its callers' credentials read back as versions of the Managed Agent. Before rolling back, switch
every Transit Point with its own `from_jwt_claim` to another identity mode, or turn its identity
injection off.

### Transit Point identity from its transit token

A Transit Point's own `managed_identity` can present a fixed identity, written in the
configuration, instead of reading one from the request:

```json
{ "type": "from_transit_token", "fields": { "name": "Agent MCP Client", "version": "1.0.0" } }
```

Every caller holding the Transit Point's transit token is presented to the destination with these
fields. The gateway derives the managed agent's DID from the fields, so the same fields always give
the same DID while the identity hash pepper is unchanged (see
[Identity hash pepper](#identity-hash-pepper)), as for the other credential-derived modes. The request payload is never read, so a request with
no identity metadata is served. The identity counts as `unverified` in policy input: it is fixed by
configuration, not proven by the request.

One identity applies to every holder of any valid transit token of the Transit Point; callers
are not told apart. The identity hash also covers the surface's tenant, so the same fields on
Transit Points of different tenants give different DIDs, while Transit Points of one tenant (and a
surface with no tenant) that set the same fields share one.

The fixed identity rides in an A2A message, so it is presented on requests that carry one. An A2A
request with no message, such as `tasks/get` or `tasks/cancel`, is forwarded without it, as for
every managed identity mode.

A save is refused unless the Transit Point sets `require_transit_token` and `fields` has at
least one entry, each with a plain name (not empty, not padded with whitespace, not
`credential_type`) and no NUL character in a name or a value; the same checks run on each variant's Transit Points. The mode is for a Transit Point's own `managed_identity`; a save that sets it on the
inbound, protected or external slot is refused. The identity schema and rules are not applied to
the fixed fields. A stored Transit Point that sets the mode without `require_transit_token` (a
file edited by hand) refuses every request with `500` instead of presenting the identity to
callers that hold no token; the response is the generic `Caller identity could not be resolved`
and the gateway log names the Transit Point and the missing setting.

Before rolling back to a release without `from_transit_token`, change or remove this identity on
every base and variant Transit Point. The earlier release cannot deserialize this mode and skips
the entire surface, so neither its Access Point nor its Transit Points are served.

### `from_jwt_claim`

Requires a `jwt_bearer` source auth method on the same surface, so the token is cryptographically
verified before the DID is derived. On a direct or fabric-routed Access Point, a caller whose
credential is missing or invalid, for any method, is refused with `401` before the target is
called; a caller verified by another method, such as an API key, is served with no identity (see
[Several methods on one Access Point](#several-methods-on-one-access-point)). A token caller's
DID is the one its token's claim derives, never one the request body asserts: as on
`from_api_key`, the identity credential the caller puts in its request is dropped before anything
reads it, so it reaches neither policy, the Target nor a peer gateway. An identity binding
presentation an upstream gateway injected stays: it never names the caller, and policy reads it
as `input.identity_binding`. A body the gateway cannot read is forwarded unchanged, credential
included, since nothing on the gateway reads an identity from it. On a Transit
Point's own identity it requires the Transit Point's `source_auth` to be `jwt_bearer` instead,
and reads the token the Transit Point verified; see
[Transit Point identity from its caller](#transit-point-identity-from-its-caller).

| Field | Default | Effect |
| --- | --- | --- |
| `claim` | `oid` | The claim whose value identifies the agent. The default is the stable Microsoft Entra Agent ID object identifier. |
| `namespace_claims` | empty | Additional claims folded into the identity hash to namespace the agent across tenants or issuers, for example `["iss", "tid"]`. Every listed claim must be present on the token, or resolution fails. |

One stable `did:webvh` is minted per distinct claim value. Token rotation keeps the DID
stable, and a shared identity-hash pepper keeps it identical across every gateway in the
fabric.

### The caller DID a Target is told

On a request an Access Point forwards to a URL Target, the gateway sets `x-caller-did` and
`x-caller-identity-source`, and drops any copy the caller sent. `x-caller-did` is the first of:

1. The DID the inbound identity resolved for this caller (`from_jwt_claim`, `from_api_key`,
   `x-identity` fields or an identity presentation), with or without a policy on the surface.
   A surface with no inbound identity that resolves a `static`, `from_mtls` or `from_api_key`
   Managed Agent identity for the request never puts that DID in `x-caller-did`; the transit
   token, the audit record and policy input still carry it, as they did before.
2. A DID the request asserts, such as a trust-registry agent DID, read only when the surface
   has a request policy or a caller-leg Trust Check. A caller that gets no inbound identity
   asserts none.
3. `anonymous`.

| `x-caller-identity-source` | When |
| --- | --- |
| `verified-presentation` | The inbound identity came from an identity presentation that verified and whose issuer is a trust anchor (`vp`). Only Fabric receive verifies such a presentation, and it sets no caller-info headers, so a Target does not receive this value today. |
| `gateway-computed` | The gateway derived the DID from the caller's credential or fields (`source_auth` or `unverified`), or the caller is `anonymous`. It does not mean the caller authenticated as that DID: `from_jwt_claim` and an API Key Provider key bind it to a credential the gateway verified (`source_auth`), while `x-identity` fields, a plain API Key shared by every holder of the secret and an identity configured on the surface itself, such as `static`, do not (`unverified`). |
| `self-presented` | The DID is one the request asserts, or comes from a presentation no trust anchor vouches for (`vp_unanchored`). Such a presentation is not bound to the request, so it may be a copy of another caller's (see [Who an identity presentation is for](#who-an-identity-presentation-is-for)). A direct request's presentation is always `vp_unanchored`. |

`x-caller-dna-uai` is the UAI of the Agent DNA in `input.agent`, sent only beside the DID that
DNA came with (`input.agent.did`), never beside another; a gateway built without the `didwebvh`
feature never sends it. A Target
bound by a target grant gets none of these headers. The `identity_source` in the transit token and in
response policy input is computed apart from them: `self-presented` whenever the inbound
identity resolved a DID or the caller brought Agent DNA, otherwise `gateway-computed`; a gateway
built without the `didwebvh` feature always labels them `gateway-computed`.

No caller-info headers are set on an MCP Proxy (`proxy://`) Target, on a request Fabric receive
forwards to its Target, or on an MCP request that protocol-native DID injection rebuilds; a
Target behind one of those gets no `x-caller-did`.

Earlier releases set these headers differently; a Target that branched on them should be
checked against this table (the before column is for the default build with the `didwebvh`
feature; without it every earlier label was `gateway-computed`):

| Caller | `x-caller-did`, `x-caller-identity-source` before | Now |
| --- | --- | --- |
| Inbound identity resolved, surface without a request policy or caller-leg Trust Check | `anonymous`, `self-presented` | The resolved DID, labelled as above |
| Managed Agent identity resolved on a surface with no inbound identity, without a policy | `anonymous`, `self-presented` | `anonymous`, `gateway-computed` |
| Managed Agent identity resolved on a surface with no inbound identity, with a policy | A DID the body asserted or `anonymous`, `self-presented` | A DID the body asserted, `self-presented`, else `anonymous`, `gateway-computed` |
| `from_api_key` caller, surface with a policy | The key's DID, `self-presented` | The key's DID, `gateway-computed` |
| `from_jwt_claim` or `x-identity` caller, surface with a policy | A DID the body asserted or `anonymous`, `self-presented` | The resolved DID, `gateway-computed` |
| Caller presenting its own presentation, surface with a policy | The body's DID, `self-presented` | The presentation's DID, `self-presented` |
| DID only asserted, surface with a policy | The asserted DID, `gateway-computed` | The asserted DID, `self-presented` |
| No identity | `anonymous`, `gateway-computed` | Unchanged |

### Identity hash pepper

The two derivation paths hash differently.

| Mode | Hash |
| --- | --- |
| `payload_extraction` | Plain SHA-256 over the selected fields, sorted by path and joined as `field=value\|field=value` ([`identity_hash.rs`](../src/identity/identity_hash.rs)). No pepper. |
| `from_mtls`, `from_api_key`, `from_jwt_claim` | `HMAC-SHA256(pepper, canonical(fields))` ([`credential_identity.rs`](../src/identity/credential_identity.rs)). A stored certificate's fields are `credential_type` `mtls` and its `certificate_id`; a Transit Point caller's client certificate's are `credential_type` `mtls_caller`, the trusted CA's `trust_anchor_fingerprint`, the Transit Point's `identity_binding` type (with `identity_binding_oid` for `subject_rdn`) and the bound `principal` |
| `static` | None. The configured DID is used as given. |

A payload identity is only a claim, so it must not resolve to another tenant's agent. On a surface
owned by a tenant, every payload identity (the Managed Agent's, an external caller's and an
identity read from an upstream response) is stored under
`SHA-256("tenant-caller|" + tenant + "|" + payload hash)`. The same fields sent to another tenant's
surface, or to an appliance-global one, are a different identity, and never take that agent's DID
or its gateway-signed presentation. Surfaces of one tenant share the identity, and a surface with no
tenant keeps the bare payload hash, which is what lets an Entra header-metadata caller and an A2A
Proxy resolve to one DID. This covers every place a payload names an identity: a caller's, an
upstream response's, the identity extension a Transit Point sends outbound, and the Entra identity
of an A2A Proxy. A record a surface already holds under the bare payload hash keeps being used by a
tenant surface only when it was created in the same role (or before roles were recorded), the
surface already uses it in that role, and every other surface that uses it belongs to the same
tenant; a record also used by a surface of another tenant or of the appliance, or one the gateway
cannot check, is not kept, so the surface gets a new identity scoped to its tenant. An upstream
answering a tenant surface over Fabric can name a DID of its own in the identity extension only
when that surface already uses the DID as its managed agent, whichever role created its record, and no
surface of another tenant or of the appliance does; any other DID is ignored and the response carries no agent presentation. A tenant surface that keeps a record under
the bare payload hash is recorded as its owner (`tenant_id` on the identity record), and the tenant
stays the owner after the surface is deleted. An appliance-global surface does not take a record a
tenant owns, or one a tenant's surface would keep, unless it already uses the record in that role:
it gets a record under `SHA-256("appliance-caller|" + payload hash)` instead, and keeps it. Within one tenant, or among
appliance-global surfaces, a caller can still claim another caller's fields: a payload identity
proves nothing about who sent it, which is why it is marked `Unverified`.

![Payload identity derivation: request payload, extract the x-identity fields, sort and canonicalise, SHA-256 hash, look up in the identity store, then return the existing DID or mint a new one](assets/diagrams/payload-identity-derivation.png)

The pepper keeps a credential-derived hash non-invertible, so emitting it through policy
input or the audit log does not expose the certificate, key, or claim it came from. It is
read from `AG_IDENTITY_HASH_PEPPER`, as hex or as a loader reference such as `env://`,
`file://`, `aws_secrets://`, or `aws_parameter_store://`, and must decode to at least 32
bytes. A2A proxy identities other than Entra agents are hashed with it too.

Without it, or with a value that is too short or cannot be resolved, the gateway falls back
to an ephemeral pepper, and every **credential-derived** DID changes on restart. Payload-derived DIDs are unaffected. Two gateways that should mint
the same credential-derived DID for the same agent must share the pepper. See
[`CONFIGURATION_REFERENCE.md`](CONFIGURATION_REFERENCE.md#environment-variables).

Credential-derived modes skip body parsing entirely.

### Identity versions

A managed agent's DID changes when what it is derived from changes: a payload-extraction
`x-identity` value, the set of `x-identity` fields, or the stored certificate or API key the
surface points at. The old DID's record stays, and nothing links it to the new one. Rotating
the value of the same stored certificate or API key keeps the DID.

Each managed identity record ([`filesystem.rs`](../src/identity/filesystem.rs)) also stores:

| Field | Holds |
| --- | --- |
| `slot` | The slot whose setting created it: `{"kind": "protected"}` (the protected slot, the surface `managed_identity`, an A2A proxy target, or a Transit Point that inherits the surface setting), or `{"kind": "transit_point", "alias": …}` for a Transit Point's own `managed_identity`, with `"caller_bound": true` (omitted otherwise) when it takes the DID from its caller's credential and the Transit Point issued that DID first. Set on creation, and on the first use of a record written before slot tracking; a slot that is not caller-bound replaces a `caller_bound` one, never the reverse. |
| `credential_updated_at` | The `updated_at` of the stored certificate or secret the identity was last derived from. |
| `rotation_count` | How many rotations of that credential its rotation history holds. Omitted while there are none. |

Each rotation in the history has `rotated_at` (the credential's new `updated_at`) and
`previous`, the identity fields the rotation replaced with their earlier values. Every rotation
is kept, so the fields before the first one are the ones the identity was created with. The
history is stored apart from the record, one file per identity hash under the identity store's
`@rotations/` directory, written through the same storage layer (encrypted at rest when storage
encryption is on). It is written when a rotation is recorded, and when a record that still
holds rotations inline is next written, so the usage update every request makes does not
otherwise rewrite it. Each write replaces the whole file through a temporary file, so an
interrupted write leaves the earlier history in place. A record written before the history
existed keeps its rotations inline in `rotations`; the next write of that record moves them
to the history.

A record that counts no rotations beside an existing history file, as after the record was
saved by a release that does not track `rotation_count`, lists only the rotations it holds
inline, if any, until the history is next written: on its next rotation, or on its next write
of any kind while it holds rotations inline. That write keeps the history on file and adds to
it, or replaces it when the file does not decrypt or parse. Rotations it already saved at the
end of the history before a failed record save are not added again; when the credential
rotated again before that write, the saved rotation stays and shows as one extra version. Any
other failure to read the file,
such as a disk or key service outage, fails the write and leaves the file in place. A history
file that cannot be read, such as one torn by an interrupted write before writes went through
a temporary file, fails every rotation of a record that counts rotations, and its rotations
request answers `500`, until the file is restored or removed.

Identities rows and WebSocket identity updates carry `rotation_count`, not the rotations.
`GET /api/v1/identities/by-hash/{identity_hash}/rotations` lists them, oldest first, under the
same session authentication as the other dashboard routes:

| Query | Meaning |
| --- | --- |
| `limit` | Rotations per page. Default 1000; a value from 0 up is clamped to 1 to 1000, and a negative or non-numeric value is refused with `400`. |
| `before` | History index the page ends before. Default: the end of the history, so the first page is the newest. |

The answer is `{ "rotations": [...], "total": n, "start": i }`: the history's entries
`start` to `start + rotations.length - 1` of `total`. Ask again with `before=start` for the
page before it until `start` is `0`. An unknown identity hash answers `404`. Paging bounds the
size of each answer only: every page reads and decrypts the whole history file, so a client
that loads every page reads it once per page.

On each use of a credential-derived managed identity, the gateway compares the credential
with the record. A certificate counts as rotated when its fingerprint, subject or issuer
changed; editing only its name or tags does not. A secret-store API key counts as rotated
whenever its `updated_at` changes, because its value is never stored; its rotations have
no `previous` fields. The secret store also bumps `updated_at` when only the key's name,
description, tags, type or tenant change, or when the same value is saved again, so the
Identities page lists these entries as "Credential updated"
rather than as a changed value. `atgk_` API keys are never rotated in place: a new key is a new id, so
it mints a new DID. The record's `identity_fields` then hold the current certificate's
values.

The identity the gateway presents to Fabric peers follows the same record. After an mTLS
rotation it keeps its DID but carries the current certificate's fingerprint, subject and
issuer, matching the certificate its request credentials already use. A peer whose policy
pins the old fingerprint denies requests from that identity until it updates the policy.

Within one gateway process, usage, origin and rotation updates to one record are serialised
per identity hash, so concurrent requests don't overwrite each other's writes.

Rotations before this tracking began were not recorded. The first use afterwards stores the
credential's `updated_at` as a baseline; if a certificate's fields differ from the stored
ones at that point, that is recorded as one rotation with `rotated_at: null`.

A surface has one Managed Agent, so the Identities page groups every managed DID of a
surface under one entry, with the most recently used DID as primary: the DIDs from the
Managed Agent's responses (including its agent card) and from its outbound requests through
any Transit Point, whatever their source (payload, mTLS, API key or static) and slot. A
change of the agent's ID is therefore always a new version, whichever side sees it first,
and managed records without a slot are grouped straight away (records without an origin
still show one row per DID until their next use). Several DIDs in use at once share one
entry, whose primary is the one used last. A DID's surface is the one it was last used on.
External callers, including the external agent on a Transit Point response, keep one row per
DID, and so do `from_jwt_claim` DIDs, one per claim value and all current at once, and a
Transit Point's DIDs taken from its callers' credentials (`slot` `caller_bound: true`, and
every `credential_type` `mtls_caller`), one per credential and all current at once, each still
shown as a managed agent of its surface. A Transit Point with a stored API key or certificate
records no `caller_bound`, so its DIDs stay versions of the Managed Agent. An agent's
`identities` on `GET /v1/agents` follow the same rule: each surface's most recently used
managed DID, plus every `from_jwt_claim`, `mtls_caller` and caller-bound Transit Point DID.
Without `AG_IDENTITY_HASH_PEPPER`, every
restart mints new credential-derived DIDs, which show as versions with no field changes.

## Trust Recorder

The only writer of agent-in-trust-registry records
([`trust_recorder.rs`](../src/trust_registry_verification/trust_recorder.rs)). It fires
on the response leg and on discovery, and is idempotent. The surface's Trust Recorder
(`access_point.trust_recorder`) records only the Managed Agent's response DID.

The recorder writes a record only when its trust registry does not hold it. The gateway
remembers in memory, for five minutes, each record a registry was seen to hold, by the SHA-256
of the registry and every field of the record, and sends nothing for it in that time. After
that the next response asks the registry with a TRQP query: a record held as the recorder would
write it is remembered again, one under the same key with another flag, type or context is
updated, and a missing one is created. A failed write is tried again on the next response.

### Transit Point Trust Recorder

A Transit Point's own `trust_recorder` has the same entries, cap and save rules as the
surface's. It fires on every request through the Transit Point except a discovery read, in
the background (the surface's recorder fires on discovery reads too): it writes its entries' records
for the DID the Transit Point calls out under (its own managed identity, or the surface's it
injects), never waits for them and never refuses the request. Writes are idempotent. A request
with no managed agent DID writes nothing. Because the request does not wait, the Transit
Point's Trust Check can ask about the agent before its first records exist, so a policy that
requires recognition can refuse the agent's first call. It writes before the Trust Check and
policy, so a call policy refuses is recorded too. A record the operator removes is written
again, and one made inactive is updated, by a call through any Transit Point that records the
same agent in that registry, within five minutes of the gateway last seeing the record. To turn
recognition off, remove that recorder entry as well. The recorder writes whatever the trust registry lets this gateway write, so the
registry, not the gateway, decides which records an operator's recorder can create; see
[_Self recognition check_](POLICY.md#self-recognition-check) for what recognition does and does
not prove. In the Surface Builder it is the Trust Recorder on the Managed Agent → Transit Point
arrow.

The outcome is stored as that DID's [recorder status](#recorder-status) on the surface, which
the surface's recorder and other Transit Points' recorders writing for the same DID also
update. It shows on the DID's version in the Identities page's Version History and in
`GET /v1/surfaces/{id}/trust-recorder-status`. On a surface whose only recorders are its
Transit Points', the Identities page shows a status only for DIDs one was stored for.
Changing the entries of the surface's or of any Transit Point's recorder, on the surface or in
a variant, clears the surface's statuses. A Transit Point recorder entry that names an
Authority is listed with its Transit Point when the Authority's delete is refused.

After writing its records, the Trust Recorder publishes a name for each authority it
wrote. The name comes from the Authority register entry with that DID, or, failing that,
from the Issuer with that DID, which covers the `{{ surface.issuer_did }}` template. An
Issuer DID used as a record's entity is named after the Issuer too. A DID with no
matching Authority or Issuer stays unnamed.

When the managed agent has a display name (see [Display names](#display-names)), the
Trust Recorder also publishes the agent DID's entity reference field and attaches
`{"displayName": "<name>", "origin": "managed"}` as `context` on the records it creates
for the agent DID. Context is a snapshot taken at creation and is never rewritten; the
reference field carries the current name. A naming failure never skips record creation.

`authority_did` accepts the template `{{ surface.issuer_did }}`, resolved at write time
to the surface's configured Issuer DID. When the surface has no issuer configured, or its
issuer was deleted (deleting an Issuer does not check whether a surface still uses it), the
template does not resolve and the entry is skipped with a warning rather than written
with a placeholder.

An entry's `authority_source` records whether a literal `authority_did` is linked to an
Authority (`authority`) or found among the Issuers (`issuer`); see
[_The authority of a Trust Check_](POLICY.md#the-authority-of-a-trust-check) for how it is set
and checked on save. An entry linked to an Authority that no longer exists writes nothing and is
skipped with `authority_not_found`, so no new record is written under a DID nothing vouches for.
Deleting an Authority is refused while an entry names it. Records already written stay in the
trust registry.

An entry's `issuer_did` is not a signer and does not set the authority. It is written as
the `entity_id` of custom records whose `entity_target` is `issuer`, and nothing else. The
dashboard warns on the Trust Recorder panel and on the entry while the surface has no Issuer
selected, or its Issuer no longer exists, and an entry's authority is the template, because
that entry writes nothing. The
warning does not block saving, and it does not appear for entries with an explicit authority.

### Recorder status

The gateway keeps the Trust Recorder's last known outcome for each managed agent DID on each
surface ([`recorder_status.rs`](../src/trust_registry_verification/recorder_status.rs)). It is the
recorder's last outcome, not a live check of the trust registry.

Each entry has one state:

| State | Meaning |
| --- | --- |
| Recorded (`recorded`) | At least one record was written or already existed, and none failed. |
| Partly recorded (`partial`) | Some records were written or already existed and some failed. |
| Failed (`failed`) | No record was written. The reason is `no_response` (no reply within 10 seconds), `rejected` (the registry refused, as a problem report or as the `trust-task-error` document a mediator from v0.52 sends) or `error`. |
| Skipped (`skipped`) | The entry was not written. The reason is `registry_not_found`, `registry_not_connected`, `no_surface_issuer` (the `{{ surface.issuer_did }}` template did not resolve), `authority_not_found` (the Authority the entry was picked from no longer exists) or `error` (the trust registry lookup failed). |
| Not attempted yet (`not_attempted`) | The surface has a Trust Recorder and no outcome is stored yet, for example right after it was added. |

An entry that declares no records is not reported. The identity's overall state combines its
entries: when all entries share a state it is that state, when a written entry is mixed with an
unwritten one it is Partly recorded, and otherwise Failed ranks above Skipped. Only these
codes, counts and timestamps are kept; registry error text never reaches the status.

Statuses are stored in `_storage/trust_recorder_status/`, beside the identities directory and
without a `[storage_paths]` key, so a backup of `_storage` includes them. The recorder runs on
every response, so a status is written only when the outcome changes. The attempt time is
held in memory and, after a restart, shows the time of the last change until the next
attempt. Deleting a surface, or adding, removing or changing the entries of its Trust Recorder,
clears its statuses, so they show Not attempted yet until the next response. The outcome of a
run that began before the clear is dropped, so a run still waiting on a trust registry cannot
bring a cleared status back. A storage failure is logged as a warning and the status reads as
missing.

Managed identities whose surface has a Trust Recorder carry `trust_recorder` in the identity
list (`/v1/dashboard/stats` and its live updates), which also pushes an identity whose outcome
changed. Adding or removing a Trust Recorder, or a change another node wrote to shared storage,
shows on the next update or reload. `GET /v1/surfaces/{id}/trust-recorder-status` returns
`{"status": ...}` for a surface: the most recently attempted of its managed agents, or `null`
before the first attempt and while the surface has no Trust Recorder. It needs the same surface
access as `GET /v1/surfaces/{id}`.

## Display names

A display name is an unverified, human-readable label for a DID
([`display_name.rs`](../src/identity/display_name.rs)). Valid names are trimmed, keep
their case, contain no control characters or invisible Unicode format (`Cf`) characters
such as zero-width spaces and bidirectional overrides, and fit in 128 characters and
256 UTF-8 bytes. Descriptions are dropped when they contain either kind of character. An invalid or empty name is skipped with a warning, and the DID is shown
instead. Falling back to the DID is display-only: no reference field, context or VC
name is ever published with the DID as the name.

### Managed agents

The managed agent's display name is its surface name. On A2A and AP2 surfaces with an
`http` or `https` target, the dashboard shows the `name` in the target's Agent Card
instead (see [Agent Card names](#agent-card-names)). Each identity record carries an
origin (`managed` or `external_caller`), stamped when the gateway issues the DID. The
origin follows the identity slot the DID came from, not the request leg: on a surface
with no inbound slot, an inbound request that derives the DID from the protected slot
(or legacy `target.identity_injection`) issues it as `managed`, the same as the
outbound leg and the response path. A
record written before origins existed has none until the gateway next issues its
credential. Until then it is never published, and the dashboard shows it unnamed, in its
own row, with the LOCAL or REMOTE badge instead of an origin badge. A record is not
classified from the surface it links to: before origins existed, caller DIDs were also
stored as local records linked to the surface, so a link does not prove a managed agent.
Credential principals (the name of the backing certificate or secret) appear only in
the dashboard and are never published.

Each surface a DID is used on is recorded with the role the request gave it there: the
managed agent, or a caller. A DID's managed surfaces are the live surfaces where it is the
managed agent and that still issue a managed identity: an `a2a-proxy://` target, or a managed
identity configured on its target or a Transit Point. Surfaces where it was only a caller,
deleted surfaces, and surfaces whose managed identity was moved away or removed are left
out. An entry recorded before roles follows the same rule. The
dashboard, the VC name and trust-registry reference fields all read managed surfaces from
one function, `managed_surfaces_by_did`
([`display_name.rs`](../src/identity/display_name.rs)), so the three agree.

A DID with one managed surface is named after that surface, not after the surface it was
last used on. A DID with more than one is a shared managed DID: no name is signed or
published for it. The dashboard identity list (`GET /v1/dashboard/stats`, its delta and the
dashboard WebSocket) lists it once, with its surfaces in `managed_surfaces`
(`{ surface_id, surface_name }`, sorted by name) and no `display_name`, `surface_id` or
`surface_name`; those two are set only for a DID with exactly one managed surface. Its
`trust_recorder` is the worst outcome across its managed surfaces that have a Trust
Recorder, ranked Failed, Partial, Skipped, Not attempted, then Recorded, and
`trust_recorder_surface` (`{ surface_id, surface_name }`) names the surface that outcome
came from. A surface whose recorder has not run yet therefore outranks one that recorded the
DID. The Identities page shows it as "Unnamed Agent" with "N surfaces" beneath, and lists its
surfaces in the Agent Surface column.

A surface that switches its managed identity to another credential still issues a managed
identity, so the DID it used before stays one of its managed surfaces and stays shared if it
is managed elsewhere too. It gets its name back when that surface is deleted or stops
issuing a managed identity. A DID first issued
to a caller keeps its External Caller origin when the same key later becomes a Managed
Agent's key, so it is never named; issue that Managed Agent a new key.

#### Revoked identities

The dashboard identity list marks an identity `revoked` when the API key its DID comes from is
revoked or deleted, or when every surface it is linked to was deleted, whatever its DID comes
from. Both are computed on every list and never stored.

- The API key is the identity's `api_key_id` credential principal; an identity with a
  `certificate_id` has none. A key is deleted when its id has the `atgk_` prefix and no key
  record has it, so a plain secret id never reads as deleted. The keys are read from one
  complete listing of the API key store; when it is not set or a key folder cannot be read, no
  identity is marked revoked for its key.
- An identity is linked to a surface through the surface it was created or last used on and
  every surface in its usage. It is marked `surface_deleted` when it has at least one such link
  and none of those surfaces exists; an identity with no surface link never is, and when the
  surface store cannot be listed none is. When the surface it was created or last used on is
  deleted but another surface in its usage is live, the list shows the most recently used live
  surface (ties broken by surface id) as the identity's surface, so a deleted surface is never
  linked. The identity record keeps no surface name, so the Identities page shows the surface id
  of a deleted surface as plain text marked Deleted.

The Identities page shows a red Revoked badge on a revoked identity. A dashboard update re-sends
the identities whose API key this node revoked or deleted, and those whose last surface this
node deleted; a change made on another node shows on the next full load.

#### Agent Card names

The Agent Card name ([`target_card_names.rs`](../src/identity/target_card_names.rs))
is dashboard-only. It applies to every managed-identity mode, and the Identities page
shows it in place of the surface name. The card is read from
`<target endpoint>/.well-known/agent-card.json`, then `/.well-known/agent.json`, or from
the target origin plus the access point's `agent_card_path` when that is set. Surfaces of
other protocols, such as MCP, and targets with another scheme, such as `fabric://`, are
never looked up here. The Agents API names an agent behind an `a2a-proxy://` or `fabric://`
target from the card the gateway serves for the surface instead (the A2A proxy's generated
card, or the remote gateway's card), cached the same way per surface and running
configuration, and also updated when the agent's card is read through the Agents API.

Lookups are cached per surface for 300 seconds and are re-read when the target endpoint,
card path or `target.response_auth` changes, with a 5-second timeout for each card URL tried.
On a surface with [Response authentication](#response-authentication) every card URL is
dialled with its TLS settings and every answer checked by it: an answer that fails, or a
setting that cannot be checked, shows no name, not even an earlier one, and no further card
URL is tried. The dashboard
never waits: until its first lookup finishes, and whenever the card has no valid `name`,
a row shows the surface name. When the card cannot be read (unreachable, blocked by
egress policy, a non-success status, an oversized body, or a non-JSON body), the row keeps
the last name read from the same target and card path, and the next lookup is retried
after the cache period; with no earlier name, it shows the surface name.

The card name is self-asserted by the target and never verified. The target is trusted
to serve traffic, not to choose what the gateway's Issuer signs, so the card name never
reaches the VC, Trust Recorder context, or trust-registry reference fields, and card
lookups never sit on the request path. A shared managed DID shows no name, whatever the
card says.

The agent identity VC carries the surface name as `credentialSubject.name` on both the
legacy and SSI paths. VCs are signed on each issuance, so the next VC after a surface
rename carries the new name under the same DID.

### Trust registry reference fields

The gateway publishes names as trust-registry reference fields
([`reference_fields.rs`](../src/trust_registries/reference_fields.rs)), never by
rewriting trust records:

| Trigger | Fields published |
| --- | --- |
| Issuer create, retry, or edit | Entity field for the Issuer DID, authority field for its Authority |
| Authority edit | Authority field, to every registry an Issuer of that Authority uses |
| Surface rename | Entity field for each managed DID of the surface, to each Trust Recorder registry |
| Trust Recorder | Entity field for the agent DID; authority field for each record's authority (an Authority, else an Issuer with that DID); entity field for an Issuer DID used as a record's entity |

An Authority or Issuer is either global or owned by one tenant, and an owned one is named
only within its tenant.
An Issuer publishes its Authority's name only when that Authority is global or in the
Issuer's tenant. The Trust Recorder names an Authority or Issuer only when it is global
or in the surface's tenant; a surface without a tenant names only global ones. A DID
that fails this check gets no reference field, but its records are still written, so
external DIDs keep working.

Each publish sends `create-reference-field`. On the problem-report code
`e.p.msg.conflict` (or `registry/record/put:alreadyExists`) it sends
`update-reference-field`, and on a second conflict it
resends the update once. Any other error is logged and retried on the next trigger.
A reference field is shared by every writer for its type and id, so gateways that
publish different names for the same Authority overwrite each other, and the last write
wins. Fields are not create-only, so renaming an Authority or Issuer updates the name
in every registry that already holds it.
Each field goes to the registry its DID names for the tenant of the Issuer (for an Authority's
field, of each Issuer using it) or of the surface: that tenant's registry, else an
appliance-wide one, else a temporary connection, never another tenant's registry.
A registry reached by admin DID has no reference fields: the publish is skipped there
without sending anything, and the skip is not cached, so a registry added again under the
same DID through its connection point gets its fields.
Successful publishes are cached per registry, field type, and id, so an unchanged name
is not re-sent. Publishing runs in the background and never delays or fails an HTTP
response, record creation, forwarding, or a TRQP query.

### External callers

Caller names appear only in the dashboard
([`caller_names.rs`](../src/observability/caller_names.rs)) and never override a
managed agent's name. They are resolved in the background, cached for 300 seconds, in
this order:

1. A verified agent name: a `host/@local` entry in the caller's `alsoKnownAs` that the
   DID resolver verifies back to the same DID. At most four entries are tried. Their
   egress controls are in [`POLICY.md`](POLICY.md#agent-name-resolution).
2. The `name` of the caller's Agent Card, which is not verified. The card is found through a
   DID-document service of type `AgentCard` or `A2AAgentCard`, or whose id ends in
   `#agent-card`. It is fetched under the strict egress policy with a 5-second timeout
   and a 64 KiB limit.
3. The DID.

Until the first lookup for a DID finishes, the dashboard row carries
`display_name_pending` and shows "resolving…". A finished lookup that found no name, or
that failed, shows the DID alone and is retried after the cache period.

## Related

- [`POLICY.md`](POLICY.md): how a derived DID is graded and exposed to OPA.
- [`FABRIC.md`](FABRIC.md): attribution rules on the fabric receive path.
- [`ACCESS_TOKENS.md`](ACCESS_TOKENS.md): management-plane tokens, which are a separate concern.
- [`../ARCHITECTURE.md`](../ARCHITECTURE.md): where these stages sit in the request path.
