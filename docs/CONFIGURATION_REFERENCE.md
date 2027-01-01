# Configuration Files

What each configuration file controls, when the gateway reads it, and what changes when
you set a field.

Use the hosted [Agent Gateway reference](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/reference/)
for the supported operator-facing fields of the deployed product. This page describes
the files as the checked-out source reads them, including fields that exist in the
source but are not part of the product surface.

For the reload machinery, see [`CONFIGURATION_RELOAD.md`](CONFIGURATION_RELOAD.md). For
worked examples of every file, see [`config/examples/`](../config/examples/).

## Configuration files

The bootstrap TOML is the entry point. Everything else is named from it.

| File | Controls | Read |
| --- | --- | --- |
| `config.toml` | Bootstrap: storage paths, TLS, encryption, protocol defaults, server mode | Startup only |
| `gateway.json` | Listeners, routes, WebAuthn, DID domain, STS runtime | Startup only |
| `metrics.json` | OpenTelemetry, CloudWatch, and metrics export | Startup |
| `rbac.json` | Which management role each permission requires | Startup |
| `limits.json` | Resource count ceilings per record kind | Startup |
| `saml.json` | SAML identity provider, when `auth_mode = "saml"` | Startup |
| `oidc.json` | OpenID provider, client and role mapping, when `auth_mode = "oidc"` | Startup |
| `x402.json` | x402 payment networks, assets, and facilitator settings | Startup |
| `x402-proxy.json` | Networks and wallets for the x402 proxy, which is gone | Not read |
| `test-endpoints.json` | Payment requirements for the x402 test endpoints, which are not served | Not read |
| `agent_surface_templates/` | Surface templates seeded into the template store | Startup |

**No configuration file is re-read after startup.** `POST /v1/config/reload` rebuilds the
running surface set from `_storage/agent_surfaces/` and reuses the bootstrap and gateway
configuration already in memory
([`load_base_gateway_config`](../src/identity/handlers/config.rs)). Editing any file in
this table takes effect only on restart. See
[`CONFIGURATION_RELOAD.md`](CONFIGURATION_RELOAD.md).

## Locating the files

`config.toml` names the others in its `[config_files]` table. A relative path resolves
against the directory holding `config.toml`, not the working directory. An absolute path
is used as given.

```toml
[config_files]
gateway = "../gateway.json"
metrics = "metrics.json"
rbac = "rbac.json"
limits = "limits.json"
saml = "saml.json"
oidc = "oidc.json"
x402 = "x402.json"
agent_surface_templates_dir = "agent_surface_templates"
```

```mermaid
flowchart LR
    T[config.toml] -->|"[config_files]"| G[gateway.json]
    T --> M[metrics.json]
    T --> R[rbac.json]
    T --> L[limits.json]
    T --> S[saml.json]
    T --> O[oidc.json]
    T --> X[x402.json]
    T --> TP["agent_surface_templates/"]
    T -->|"[storage_paths]"| ST["_storage/"]
```

Path resolution is in
[`BootstrapConfig::from_file`](../src/config/bootstrap.rs). Most `[storage_paths]` keys
resolve the same way. `policy_definitions`, `global_policies`, `issuers`, `authorities`,
`credential_providers`, `delegation_vault` and `[encryption] key_file` resolve a relative
value against the working directory, and `backup_restore` resolves against
`--base-folder` when it is set. Use absolute paths in a deployment; see
[Storage](DEPLOYMENT_REQUIREMENTS.md#storage).

## Settings with non-obvious effects

Each of these behaves differently from the obvious reading of the field.
`config.example.toml` also notes each one in a comment.

| Field | Behaviour |
| --- | --- |
| `server_mode` | Must be a top-level key, before any `[table]` header. Placed after one, TOML nests it under that table and the setting is silently ignored. |
| `a2a.message_expires_seconds` | Should be strictly greater than `a2a.fabric_gateway_timeout_ms / 1000`. Nothing validates this. When it is not, a fabric message expires at the mediator while the sending gateway is still waiting, and the failure looks like a timeout with no cause. |
| `backup_encryption_key` | Required. The service does not start without a resolvable value. |
| Unknown top-level keys | Ignored, not rejected. A misspelled key takes no effect and produces no error; in `saml.json` it logs a warning at startup ([`saml.json`](#samljson)). `oidc.json` is the exception: a key it does not define stops startup ([`oidc.json`](#oidcjson)). |
| `encryption.key_source = "local"` | Does not encrypt. It writes plaintext `ENC[0::…]` envelopes and is for development only. It does not count as encryption at rest for delegated grants by binding, so with it, as with `[encryption]` off, a binding with `consent_mode: external`, a Transit Point's or the Access Point Target's, is refused. See [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#grants-by-binding). |
| `encryption.enabled` | `--generate-bootstrap` writes `[encryption]` with `enabled = false`, and a `config.toml` without the table runs unencrypted. Deployment tooling that builds `config.toml` from `--generate-bootstrap` replaces that table, so its output keeps encryption off and the table's shape stable. The development setup turns encryption on for an environment it creates: a local one reads the master key from `envs/master_encryption_key` (`key_source = "file"`), a Docker one from `AG_MASTER_KEY`. When it regenerates an existing `config.toml`, it keeps that file's `[encryption]` table. An existing environment that runs unencrypted stays unencrypted. To opt in, set `[encryption]` by hand (`enabled = true`, `key_source = "file"`, `key_file` = the absolute path of `envs/master_encryption_key` or of another file holding a 64-hex or base64 32-byte key) and restart; plaintext records are rewritten as `.json.enc` when they are loaded. |
| `encryption.field_encryption_enabled` | Reserved and not wired to any field. Leave it false. |

## Surface status

A surface's `status` is `active` (the default), `disabled` or `deleted`. Only an `active`
surface serves traffic or claims its listener route; a `disabled` or `deleted` one does
neither, at startup and after a reload, so it never blocks an active surface on the same
route. The admin API refuses to save a surface with `status: "deleted"` with a `400`: delete the
surface instead.

## Surface transit settings that do nothing

Two settings in a surface's `transit` block ship in generated configs but the gateway acts
on neither. The same names set in a variant's `overrides.transit.shared` behave the same.

| Field | Behaviour |
| --- | --- |
| `transit.transit_token_mode` | `embedded`, or absent, is the only supported value and the only thing the gateway does: the transit token always carries the caller context itself, readable by the managed agent, so a surface exposes its `caller_context_fields` (an email, for example) to its agent. The admin API refuses `reference` with a 400, on the surface, in a variant and in a surface template's surface (create, update and import), so a template never stores a surface every create from it would refuse. A surface stored with `reference` is rewritten to `embedded` when it loads, on the surface and in each variant's overrides, and the gateway logs a warning naming the surface and variant once; later writes through the API, the CLI or the dashboard are accepted. |
| `transit.sign_requests` | No effect, whatever the value; deprecated and to be removed. Whether a Transit Point sends a signed VP follows its `managed_identity` and `identity_injection.inject_vp`. The admin API accepts either value, and a surface written back, by a save or a `GET`, carries it only when it is `false`, so the Surface Builder and generated surfaces no longer set it. A stored `false` logs a warning naming the surface at load, since an operator may expect requests without a VP. Remove it. (`sign_requests` in `saml.json` is a different setting and is read.) |

See [`SOURCE_AUTH.md`](SOURCE_AUTH.md#transit-token) for which requests carry a transit token.

A Transit Point's rate limits are surface fields, not configuration files: `rate_limit` is one
bucket for the point, and `per_caller_rate_limit` gives each caller the point identifies a bucket
of their own. Both are counted on each gateway node. See
[`SOURCE_AUTH.md`](SOURCE_AUTH.md#per-caller-rate-limit-on-a-transit-point).

An element of a Transit Point's `trust_check_list` with `"subject": "managed_agent"` asks a
trust registry about the managed agent calling out through it, not the destination; its
results reach policy at `input.trust_check_results.managed_agent`. Elements without `subject`
check the destination. See [`POLICY.md`](POLICY.md#self-recognition-check).

A Transit Point's `trust_recorder` (absent by default) has the shape of
`access_point.trust_recorder` and writes, in the background on every request except a discovery read, the records of
the managed agent calling out through it. See
[`SOURCE_AUTH.md`](SOURCE_AUTH.md#transit-point-trust-recorder).

## Transit Point listen paths

A Transit Point answers at the route the gateway derives,
`/outbound/<surface route>/<alias>`, or `/outbound/<surface route>$<variant>/<alias>` for one a
variant defines. That route is registered whatever the point's `listen_path` and is served at
every address in `available_outbound_listen_addresses`, so a point that sets no `listen_path`
needs nothing from this section.

A `listen_path` adds a second route beside the derived one. It is set under one of the surface
prefixes `gateway.json` configures in `channels`, with or without `/outbound` in front, and needs
a segment of its own after that prefix: `/<channel>/<name>` or `/outbound/<channel>/<name>`.
Those are the prefixes the Surface Builder's **Listen Path** picker offers: both forms on an
outbound address with a hostname of its own, the `/outbound` ones alone on an address shared with
an inbound listener. These are the paths the gateway cannot serve as the Transit Point means it,
on the base surface and in every variant. A path is told the first row it matches, except that a
variant path no route serves is told the variant row first:

| Path | What happens | On save |
| --- | --- | --- |
| One the outbound router cannot register as written: no leading `/`, `/` or `//` alone, a `..` segment, `{` or `}` (axum reads a balanced pair as a path parameter, so the Transit Point silently answers every value in that position, and the listener build panics on a conflict there), or a segment starting with `:` or `*` (axum's pre-0.8 parameter syntax, which it refuses outright) | The outbound listener build panics, taking the gateway down, once the surface is stored; a variant path no route serves is never registered, so it is told the variant row below instead | Refused, `400` with the code `listen_path_invalid` |
| `/outbound` itself, bare or with a trailing slash | The point answers every `/outbound` request no more specific route matches, the derived routes of other Transit Points still winning | Refused, `400` with the code `listen_path_is_outbound_prefix` |
| Under no configured surface prefix, or a bare prefix with no segment of its own: `/partner-a-webhook`, `/outbound/not-a-channel/x`, `/<channel>`, `/<channel>/`, `/<channel>//` (the listener trims every trailing slash, so slashes are no segment) | The dashboard cannot compose it, and it claims a route outside the space the gateway serves Transit Points on, or the whole prefix and its wildcard | Refused, `400` with the code `listen_path_not_a_channel_prefix`, naming the prefixes this gateway does offer |
| A path a variant sets that no route serves, wherever it sits: on an alias only that variant defines, or where the base point holds a different path or none | The outbound listener registers routes from the base surface's Transit Points alone, and builds each variant's from a base point's alias and path, so nothing answers the variant's own path | Refused when the save introduces the path, `400` with the code `listen_path_variant_unserved`, asking for the alias, or the path, on the base surface rather than naming a path to set. This is told before any other problem with the path, since the listener never registers it. A variant path equal to the base point's path, stored and kept in that save, is exempt, trailing slashes aside, since the listener trims them. Where the same save moves the base point's path, a variant path equal to the old one is refused unless that variant already held it, in which case it is stored with a `Warning` header |
| A path outside `/outbound`, under a configured prefix: `/<channel>/<name>` | The point answers it on its outbound listener's own address. An inbound listener that shares a hostname with that listener forwards `/outbound` and nothing else, so the path is not reachable through the inbound address | Refused where **the point's own outbound listener** shares a hostname with an inbound listener, `400` with the code `listen_path_not_served`, which is also where the Surface Builder offers the `/outbound` prefixes alone. The listener is the point's `listen_address`, or the surface's `outbound_listen_address`, so one point may be held to the outbound prefix while another on a listener of its own is not. A variant point whose alias the base surface defines is judged on the base point's listener, where the router registers its routes, whatever listener the variant's copy names. Where that listener has a hostname of its own the path is reachable, the picker offers it, and the save stores it; a path already stored gets a `Warning` header naming the point, its variant and the route it would otherwise answer on |

Each refusal names the Transit Point, its variant and what to do instead, and applies only to a
path the save introduces or changes; a path a surface already holds is answered with a `Warning`
header of the same text instead. The same Transit Point, in the same variant, keeping the same
path is exempt, so a surface stored with such a path before this release stays editable, as is a
variant path equal to the base point's path where the base point held it before the save and
still holds it, which adds no route of its own. A save that moves the base point's path and sets
a variant's path to the old one introduces that variant path, which nothing serves, and is
refused with `listen_path_variant_unserved`; a variant that already held the old path keeps it,
and the save is answered with a `Warning` header naming it. Set the variant's path to the base
point's, as the Surface Builder does when the base path changes. Moving the path to another
Transit Point, renaming the point, or renaming the variant (which re-introduces every path that
variant holds) is a new claim. A disabled surface reserves no route, so saving one is never
refused and, claiming nothing while disabled, enabling it introduces every path it names: a
surface disabled with a refused path cannot be enabled until the path changes.

A `listen_path` is also refused when it is a route another Transit Point already answers on,
whether that point belongs to this surface or another on the same outbound listener. Those are
the derived `/outbound/<surface route>/<alias>`, each variant's
`/outbound/<surface route>$<variant>/<alias>`, and, for a point that sets a `listen_path` of its
own, `<listen_path>$<variant>`; the listener registers the `$` forms with `%24` beside them, and
both are refused. A variant route is a path the other checks accept wherever the surface route
sits below its channel prefix, since the `$` then falls in a later segment: with the prefix
`/agents` and the route `/agents/orders`, `/outbound/agents/orders$beta/alpha` claims a segment
of its own under `/outbound/agents`. The two register the same route, and the listener build
keeps whichever came first and skips the other with an error log, so one point's callers would
reach the other's Target. A route a save introduces landing on another surface's `listen_path`
is the same clash and refused the same way.

A point whose `listen_path` is its **own derived route** clashes with nothing on its own surface, since that route reaches the Target it names either way. Another surface whose
point derives the same route still clashes with it, which happens where two surfaces have the
same Access Point route on different inbound listeners and share an outbound listener and a
Transit Point alias. A point's own variant routes are not exempt, because the `listen_path`
registration wins over the variant one and the request is then read as the custom route, so a
caller that named the variant is served by the default variant's Target.

As with the other refusals, only a clash a save introduces is refused, with the code
`listen_path_route_clash`. A clash between two routes the stored surface already held, or
between one it held and another surface's, is kept: it is answered with a `Warning` header of
the same text on every save of either surface, the one holding the `listen_path` and the one
whose route it takes, until one of the two paths moves. The refusal and the warning open with the
Transit Point on the saved surface whose route clashes, and name another surface and its Transit
Point only where the caller holds `surfaces.view` and may read that surface; for a caller whose
role or token cannot, they say the route or path is another surface's.

`shared_hostname_outbound_addresses` of `GET /v1/config/surface-routing` names every outbound
address whose listener the inbound `/outbound` proxy forwards to, which is where the
`listen_path_not_served` refusal applies. An inbound listener forwards to the first outbound listener whose hostname it
shares, so a second outbound listener carrying that same hostname is not reached through the
inbound address at all and is treated as having a hostname of its own. The gateway answers that question with the same function on both sides, so a
client offering the `/outbound` prefixes for exactly these addresses offers what a save accepts.
The two address lists cannot be compared for it: a listener answers on every one of its
`external_urls`, so an alias URL in no inbound list is still its listener's, and the same
hostname on another port is the same hostname.

`outbound_channel_path_prefix` of `GET /v1/config/surface-routing` names each surface prefix
under `/outbound`: prefixes to build a `listen_path` under, never values to set, since a surface
prefix of `/` leaves the bare `/outbound` there. A path built under any of them is accepted,
that root prefix included, so `/outbound/<name>` saves on a gateway whose only channel is `/`;
the bare `/outbound` itself is still refused. A root channel has no usable plain form, since
that would be the whole listener, so only its `/outbound` form is a prefix anything may be set
under.

A Transit Point that sets no `listen_path` is unaffected, except for one case: the outbound
listener registers routes for the base surface's Transit Points, and builds each variant's `$`
route from a base point's alias and path, so **an alias only a variant defines has no route of
its own, and a `listen_path` on it installs none either**. Nothing reaches such a point until the
base surface defines the alias too, after which the variant answers at that point's routes with
`$<variant>` in them. A refusal or warning about it says that, rather than naming a route, or a
path to set, that would not reach it.

Known limitation: a `listen_path` already on disk is served as stored. One the router cannot
register still panics the outbound listener build, and a stored `/outbound` still answers every
outbound request no more specific route matches. Both are logged when the listener is built.
Move any stored path the admin API would now refuse.

## Browser origins of a surface

A browser page can call a surface only from an allowed origin. `network.cors` in `gateway.json` lists
origins allowed for every path the gateway serves and is read once, at startup. A surface owner who hosts
a static page on their own domain, such as a chat page for an A2A agent, lists that origin on the surface
instead, in `browser_origins`, with no `gateway.json` edit and no restart. On an MCP surface the same
list also passes the MCP Origin check, so nothing else needs setting there either.

| Field | Behaviour |
| --- | --- |
| `browser_origins` | A list of at most 20 exact origins, each at most 256 bytes: `https`, a host, an optional port, and nothing else. A wildcard, a path (a trailing `/` included), a query, a fragment, userinfo, any other scheme and a longer entry are refused with a `400` naming `browser_origins` and quoting the entry escaped. Each is stored in the form the URL parser normalises it to (the host in lower case, the default port `443` dropped), and a duplicate is dropped. Absent or empty, the surface behaves as before. A `PUT` that leaves it out keeps the stored list, so a Surface Builder save keeps it; `[]` clears it, with `PUT` or `PATCH`. Set it on the surface itself; a variant has no list of its own and uses its surface's. |

The same rules hold for a surface stored on disk, such as one edited by hand under `_storage/`: on load
each entry is normalised, and an invalid entry, a duplicate or one past the 20th is dropped and logged as
a warning naming the surface, as is the whole field when it is not a list; the surface itself still loads, and its stored file is rewritten without the
dropped entries. The drop is logged, not audited: no `browser_origins_changed` event is recorded for it.

A cross-origin request, a preflight included, to a path that belongs to a surface is allowed when its
`Origin` is in `network.cors` or in that surface's `browser_origins`. A path belongs to the surface whose
route is the longest prefix of it, as when the gateway serves the request, under a `network.channels`
prefix or a `network.routes` entry of type `proxy`. A path that belongs to no surface uses `network.cors`
only, and the public discovery documents keep their any-origin rule for `GET` and `HEAD`. An origin on one
surface's list gets nothing on another surface, and a disabled or deleted surface allows none, from the
moment the gateway stops serving it. Protected resource metadata
(`/.well-known/oauth-protected-resource`) is not a surface path: where a channel prefix of `/` or
`/.well-known` also serves it, only `network.cors` applies to it, and elsewhere any origin may read it.

On an MCP surface a request's `Origin`, when present, must also pass the MCP Origin check (see
[`MCP_METADATA.md`](MCP_METADATA.md)): it admits the gateway's own external URLs,
`mcp_http.allowed_origins` and the surface's `browser_origins`, and refuses any other with `403`. Over a
framed Fabric stream the receiving surface's lists decide.

Each save that changes the list records a `browser_origins_changed` audit event with the list before and
after it, when the VP Audit Log or an integration selects that event (see
[`OBSERVABILITY.md`](OBSERVABILITY.md)). A tenant-scoped PAT that may update the surface
may set the list: whoever owns a surface decides which pages may call it, as they decide its other
settings, and the list opens the surface to those pages only, never to another surface. An origin whose
domain later changes hands keeps its access until it is removed from the list.

`Access-Control-Allow-Credentials` is never sent, so a page's cookies and HTTP credentials do not go with
the request; it authenticates the way any other caller does, with the credential the surface's Access Point
checks. A saved change applies from the next request: the gateway reads the surface list on every request,
and a reload or restart is not needed. A browser may reuse a preflight answer it already holds for a few
seconds.

A release that predates `browser_origins` refuses to load a surface that carries it (surfaces are read with
unknown fields refused): before rolling back, clear it from every surface (`PATCH` `{"browser_origins": []}`).

## Secret references

Any field documented as accepting a loader reference resolves through
[`src/config/loaders/`](../src/config/loaders/).

| Scheme | Resolves to |
| --- | --- |
| `env://NAME` | The value of environment variable `NAME` |
| `file://PATH` | The contents of `PATH` |
| `aws_secrets://NAME` | An AWS Secrets Manager secret |
| `aws_parameter_store://NAME` | An AWS Systems Manager parameter |
| `string://VALUE` | The literal value |
| anything else | Treated as a literal value |

A bare literal is accepted so that a value without a scheme still works. Prefer an
explicit scheme, because a literal key in a shared repository is a leaked key.

## Environment variables

| Variable | Used for | Required |
| --- | --- | --- |
| `AG_BACKUP_ENCRYPTION_KEY` | Encrypts the whole `.agbak` archive, AES-256-GCM. Referenced from `backup_encryption_key`. | Yes, unless that field resolves another way |
| `AG_MASTER_KEY` | Master key for encryption at rest when `encryption.key_source = "environment"`. Named by `encryption.key_env_var`. | When encryption at rest is enabled |
| `AG_IDENTITY_HASH_PEPPER` | HMAC pepper for agent DIDs derived from a credential: the `from_mtls`, `from_api_key`, and `from_jwt_claim` managed identity modes, and A2A proxy identities other than Entra agents. Payload extraction does not use it. When encryption at rest is off, it also keys the seal on the OAuth delegation `state`; the states of a [consent confirmation](CREDENTIAL_DELEGATION.md#consent-confirmation) are always sealed with a key derived from it. Hex, or a loader reference, decoding to at least 32 bytes. It also derives the ids of delegated grants by binding. Set the same value on every node of a multi-node gateway (see [`CAPABILITIES.md`](CAPABILITIES.md#high-availability)). | No, except for grants by binding and consent confirmation. A credential provider with `consent_confirmation` cannot be saved without it, and while it is missing such a provider gives JWT callers no consent link (see [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#who-is-confirmed)). Without it, or with a value that is too short or cannot be resolved, an ephemeral pepper is used: those DIDs change on every restart, with encryption at rest off an OAuth consent started before a restart or on another replica fails at the callback, and the vault keeps no grant by binding, so a binding with `consent_mode: external`, a Transit Point's or the Access Point Target's, is refused (see [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#grants-by-binding)). |
| `AG_LEGACY_BACKUP_KEYS` | Up to four comma-separated previous backup keys, tried after the current one. Only read when `legacy_backup_encryption_keys` names it. | No, migration only |
| `AFFINIDI_TERMS_REFRESH_INTERVAL_SECONDS` | How often the Affinidi Terms metadata is refreshed. Clamped to 60 to 3600 seconds in release builds. See [`TERMS_AND_CONSENT.md`](TERMS_AND_CONSENT.md#refresh-and-outage-behaviour). | No. Defaults to a random point between 55 and 60 minutes. |
| `AG_EVENT_HOOK_URL` | Turns on the [event hook](INTEGRATIONS.md#event-hook) and sets the receiver endpoint it posts Connection Point events to. `http` is accepted only for a loopback host; any other host needs `https` and `AG_EVENT_HOOK_SECRET`, otherwise the hook is disabled. | No. Unset means no events. |
| `AG_EVENT_HOOK_SECRET` | HMAC key that signs event hook calls when set, at least 32 characters. A plain value or a loader reference. | Only for a loopback receiver, where unset sends unsigned calls. Any other host requires it. A value that is too short or cannot be resolved disables the hook. |
| `AG_EVENT_HOOK_TIMEOUT_MS` | HTTP timeout of one event hook delivery attempt. | No. Defaults to `5000`. |
| `AG_MEDIATOR_DIRECTORY_FIRST_CALL_RETRY_ATTEMPTS` | Only for a mediator the [mediator directory](INTEGRATIONS.md#mediator-directory) lists, which may admit a DID only after the directory's operator has registered it in response to the `creation_started` notification: how many times a new Connection Point's first call to it is repeated, with the same DID, while it refuses the DID. Any other mediator's refusal is final and fails at once ([details](INTEGRATIONS.md#event-hook)). `0` to `20`. | No. Defaults to `5`; `0` never repeats. |
| `AG_MEDIATOR_DIRECTORY_FIRST_CALL_RETRY_DELAY_MS` | Wait before each repeat of that call (directory-listed mediators only, as above), `1` to `30000`. The whole retry sequence is capped at 45 s. Read from the environment the first time a Connection Point is created on a directory mediator after the gateway starts. | No. Defaults to `2000`. |
| `AG_MEDIATOR_DIRECTORY_URL` | Turns on the [mediator directory](INTEGRATIONS.md#mediator-directory): the endpoint the gateway reads extra mediators from. Same target rules and `AG_EVENT_HOOK_SECRET` as the event hook. | No. Unset means only stored mediators are listed. |
| `AG_ALLOW_LOCAL_OOB` | Permits out-of-band invitations pointing at local addresses. Development only; must not be set in production. | No |
| `AG_ALLOW_LOCAL_A2A_PROXY` | Permits an A2A proxy to reach a local or private `base_url`. Development only; must not be set in production. | No |

Variables prefixed `AG_TEST_` and `AG_BDD_` exist for the test suites and have no role in
a deployment.

## `config.toml`

The bootstrap file. Startup only; changes need a restart.

| Section | Controls |
| --- | --- |
| top level | `channel_config_source` (`local` or `dynamodb`), AWS region and profile, `secrets_backend`, `backup_encryption_key`, `auth_mode`, dashboard session timeout and lifetime, WebSocket auth and buffer, metrics retention and cache, `server_mode` |
| `[tenancy.trusted_tenant_header]` | Declares that an authenticated edge writes the tenant header. Enables broad header-derived PAT selectors. |
| `[credential_policy]` | How strictly credential providers and Target credentials are held to four rules. `token_endpoint_https`, `tenant_credential_isolation`, `target_https` and `target_source_auth` are each `"warn"` (default) or `"enforce"`; any other value fails startup. In `"enforce"`, `target_https` and `target_source_auth` also refuse a new or changed Target authentication that breaks them on save (for `target_source_auth`, also a new `a2a-proxy://` Target whose A2A proxy would send its Direct Line credential for unchecked callers); in `"warn"` such a save succeeds with a warning. `insecure_token_endpoints` lists exact token endpoint URLs that may use http deliberately (default empty), relaxing only the https rule, never the refusal of a token endpoint that resolves to loopback or cloud metadata; an entry that is not a valid http URL without a user name or password fails startup. `token_request_timeout_secs` is how long a token request to a credential provider may take, from 1 to 120 seconds (default 30); `0` or a larger value fails startup. `default_max_consent_age_secs` and `max_consent_age_ceiling_secs` limit how long a person's consent may be used, each from 60 to 31,536,000 seconds and unset by default: the default applies to a credential provider that sets no `max_consent_age_secs`, the ceiling applies to such a provider while no default is set, and no provider's or binding's limit reaches past the ceiling. Both reach the consents already stored: setting either ends the stored consents it limits that are older than it, at the latest at the next hourly pass (the first runs ten minutes after startup), and revokes the grants by binding among them at the vendor; a node logs at `WARN`, when it starts active or becomes active, how many consents the two keys end. A value out of range, or a default above the ceiling, fails startup (see [Consent time limit](CREDENTIAL_DELEGATION.md#consent-time-limit)). Absent section means every rule is `warn` and no consent is limited. The report also names a stored JWT Bearer provider without a subject under `jwt_subject`, which only warns and has no setting. It also lists a stored Target authentication that breaks a header rule under `target_auth_header`, which has no setting and is always reported as enforced (see [Target authentication rules](CREDENTIAL_DELEGATION.md#target-authentication-rules)). See [Credential policy](CONFIGURATION_RELOAD.md#credential-policy). |
| `[encryption]` | Encryption at rest: on or off, key source, KMS settings |
| `[config_files]` | Where the other configuration files are |
| `[storage_paths]` | Where each record kind is persisted under `_storage/`. The Trust Recorder status store has no key: it sits beside the identities directory as `trust_recorder_status/`. |
| `[did_cache]` | DID document cache TTL, size, staleness, and path; whether DID resolution may contact private hosts |
| `[tls]` | Certificate and key paths, upstream verification |
| `[mcp]` | Default MCP revision, validation, timeouts, SSE and stdio transports. Gateway-originated `2026-07-28` consent needs `[mcp.continuations]`; see [`MCP_METADATA.md`](MCP_METADATA.md#protected-continuations). |
| `[reconnect_policy]` | Backoff for DIDComm connection points and for the background retry of a trust registry connection |
| `[oob_connection]` | `pending_expiry_hours` (default 1): how long a pending acceptance whose temporary Connection Point recorded no expiry stays valid. An acceptance records its invitation's expiry (`expires_time`, capped at seven days, or seven days without one), so this applies only to acceptances stored before that |
| `[a2a]` | Default A2A revision, body size (`max_body_size`, at least 1 byte; `0` fails startup), timeouts, fabric timeouts and envelope lifetime, inbound cache sizing. See [`CONFIGURATION_RELOAD.md`](CONFIGURATION_RELOAD.md). |
| `[logging]` | Level, JSON output, log directory, and `delegation_events` (default `true`): `false` writes none of the per-call credential delegation events to the log (see [Governance audit forwarding](OBSERVABILITY.md#governance-audit-forwarding)). Log redaction is not read here; see [Log redaction](#log-redaction). |
| `[audit]` | How the VP Audit Log file is rotated: `vp_audit_log_max_bytes` (default 8388608) and `vp_audit_log_keep` (default 0, keep every rotated file), and the advisory `vp_audit_log_soft_cap_bytes` the Audit page shows the history against (default 1073741824). See [Governance audit forwarding](OBSERVABILITY.md#governance-audit-forwarding). |
| `[extension_inspection]` | Whether to parse A2A extensions, and which URIs to watch |
| `[vta]` | Connects the gateway to a trust agent you run, so it signs through it; read at startup. Off by default (`enabled = false`: the gateway signs with its own issuer key, and only the `context_did_*` keys below apply). When enabled, `base_url`, `vta_did`, `context_id` and `signing_key_id` are required, or startup fails; `base_url` must be `https`, or `http` to a loopback address. `signing_key_public` (the key's multibase public key; required for a non-exportable key, and lets the key set be published with no trust agent call) and `[[vta.retiring_keys]]` (`key_id`, `public_key`: keys still published so what they signed keeps verifying, never the active key) set the published keys; `purposes` (default `["jwt"]`) the signing purposes asked of it. `control_did_method = "did_key"` or `"did_webvh"` chooses the DID the gateway authenticates as (absent: `auth_did` if set, then the older `publish_auth_did`, then `did_webvh`); `auth_key_source` (`file://<path>` or `env://<var>`; absent, an ephemeral key) holds its key, and `auth_did` with `auth_verification_method` names a `did:webvh` you host yourself. `control_key_algorithm = "ed25519"` or `"mldsa87"` is the algorithm of a control key the gateway mints (absent: `ed25519`; `mldsa87` with `control_did_method = "did_key"` stops startup); a stored key keeps the algorithm it was stored with. Set `mldsa87` only against a trust agent that verifies `mldsa87-jcs-2024` sign-ins and serves `keys/sign-document/0.3`: no released trust agent does yet, and a refused ML-DSA-87 sign-in has no fallback, which is why the default is `ed25519`. A key held in a file can be rotated on demand and, when `control_key_rotation_days` is above `0` (default `0`, off; at most `3650`), on a schedule: a `did_key` (no `auth_did`) with `acl/swap-key`, and the key of the `did:webvh` the gateway publishes by a new key inside the same DID; a scheduled rotation keeps the current key's algorithm, and an on-demand one (`POST /v1/vta/control-key/rotate`, optionally `{"algorithm": "mldsa87"}`) takes the requested algorithm, else `control_key_algorithm` when it is set, else the current key's. Each rotation of a published `did:webvh` grows its log, about 13.5 KB between ML-DSA-87 keys, and a resolver fetches at most 200 KiB, so a log allows about 14 rotations (about 3.5 years at `90` days, a year at `30`); a rotation that would pass that is refused ("log nearly full; move the connection to a fresh DID"); add the connection again to publish a fresh DID and grant it on the trust agent. `connection_key_switch_timeout_secs` (default `330`, `10` to `3600`) is how long a control-key rotation of a connection you added keeps trying a new key the trust agent refuses before it rolls back. `timeout_ms` (default `5000`) bounds each call and `max_concurrent` (default `16`) the calls in flight; `sign_quota_max` (default `600`, `0` off) signatures per `sign_quota_window_secs` (default `60`) fail closed once used up. `auto_provision_contexts` (default `false`) creates a context per surface and variant on first use, at most `max_contexts` (default `256`). `audit_enabled` (default `false`) logs a minimal record of each signature through a bounded queue of `audit_queue_capacity` (default `256`) records. `context_did_method = "did_key"` (default) or `"did_webvh"` chooses the DID the trust agent contexts the gateway creates sign as, on every connection, including dashboard ones and whether or not the block is enabled; it applies to contexts created after it is set. `context_key_algorithm` (`ed25519` or `mldsa87`, default `ed25519`) is the issuer key of a new `did_webvh` context, independent of the control key: `mldsa87` signs `mldsa87-jcs-2024` and needs a trust agent serving `keys/sign-document/0.3`, which no released trust agent does yet (otherwise signing fails with `UnsupportedTaskType`); a context that already has a DID keeps its key, and a `did_key` context is always Ed25519. With `did_webvh`, `context_did_hosting = "gateway"` (default; the gateway serves the log at `/vta-issuer/{token}/did.jsonl` and needs its own DID domain) or `"vta_server"` (a webvh server registered on the trust agent, named by `context_did_server_id`, which is then required). `expect_pcr0` is refused at startup: the gateway does not check a trust agent's enclave attestation. Nothing checks that the agent at `base_url` holds `vta_did`, so its identity rests on TLS to `base_url`; a connection added in the dashboard is instead checked against the DID that signs its answers when it is verified. `default_backend` (`auto` or `legacy_local`) signs with the gateway's own key either way. See [`TRUST_AGENT_SIGNING.md`](TRUST_AGENT_SIGNING.md). |

Fields and defaults are defined in [`src/config/bootstrap.rs`](../src/config/bootstrap.rs).
`config.example.toml` documents each field inline and is the most complete field-level
description that exists today.

### Fields worth understanding before a deployment

| Field | Effect |
| --- | --- |
| `server_mode` | `active` serves traffic. `standby` drops listeners and returns 503 on `/api/v1/health` while `/api/v1/alive` stays 200. `SIGUSR1` promotes, `SIGUSR2` steps down. |
| `cache_refresh_interval_secs` | Above 0, DashMap-backed stores reconcile with disk on that interval, so manual `_storage/` edits are picked up without a reload. Policy definitions and global policies do not participate. |
| `auth_mode` | `passkey` uses WebAuthn. `saml` requires `saml.json` and a configured identity provider; it reads `saml.json` and fails startup if it cannot be read or any of its settings is refused ([`saml.json`](#samljson)). `oidc` signs human users in at one OpenID provider; it reads `oidc.json` and fails startup if it cannot be read or any of its settings is refused ([`oidc.json`](#oidcjson)). |
| `secrets_backend` | `filesystem` keeps secrets under `_storage/`. `aws` uses AWS. |
| `session_timeout_minutes` | How long a dashboard session lasts after its last use, for passkey, SAML and OIDC sign-in alike (default `20`). Each request the session makes pushes its end out again, up to `session_max_lifetime_minutes`, so a larger value than that has no further effect. |
| `session_max_lifetime_minutes` | The longest a dashboard session lasts after sign-in, however active it stays, for passkey, SAML and OIDC sign-in alike (default `720`, twelve hours). The session cookie's `Max-Age` never runs past it: the sign-in cookie lasts the smaller of the timeout and this lifetime, and a refreshed cookie the time left on the session. Must be 1 to 1440; `0` or a larger value fails startup. Sessions already stored are held to it from their sign-in time, so at the first start those older than it are removed and their users sign in again. A dashboard WebSocket opened with a session that reaches it is closed at its next keep-alive, within 30 seconds. |
| `encryption.enabled` | Writes whole storage files as `.json.enc`. Losing the master key loses the data. |
| `metrics_retention_minutes` | Parsed but not used. Retention is the value in `_storage/settings/settings.json`, set from the dashboard, which defaults to 360 minutes whatever this field says. |
| `websocket_require_auth` | Off means an unauthenticated client can open the dashboard event stream. |
| `audit.vp_audit_log_max_bytes` | Bytes the live VP Audit Log may reach before it is rotated (default 8388608). `0` switches rotation off and lets the live file grow without limit; any other value below 65536 fails startup, because a smaller cap rotates on nearly every record — holding the audit dispatcher up behind each rotation — while keeping almost no evidence. A read of `/v1/audit`, `/v1/delegation-audit` or `/v1/payments/audit` examines `vp_audit_log_max_bytes × (vp_audit_log_keep + 2)` bytes of the history, capped at 256 MiB; past that the response is marked `truncated` and its counts describe only the newest records. |
| `audit.vp_audit_log_keep` | Rotated VP Audit Log files kept beside the live one, oldest deleted first. The default, `0`, keeps every rotated file: no audit record is deleted — the retention the gateway had before its log was rotated — and the history grows with the appliance's request rate until the disk fills, so give it disk and watch the space. On that default a read examines the newest 256 MiB and marks anything beyond it `truncated`, which the Audit page shows by rendering its counts as lower bounds (`1243+`); a separate `dropped_records` counts records in the history the read could not return at all, and makes the counts lower bounds the same way. A positive value bounds the history: records older than the newest `vp_audit_log_keep` rotated files are deleted outright and counted nowhere, so forward anything that must outlive them to a Governance Audit integration first. Lowering it from `0` deletes everything past the new bound in the next rotation, in one go under the writer's lock. Rotation itself is one rename plus one listing of the log directory, whatever the value is. |
| `audit.vp_audit_log_soft_cap_bytes` | The size of the audit history the Audit page shows it growing against (default 1073741824, 1 GiB). **Advisory only: it changes no behaviour.** Nothing is deleted, no write is refused, no rotation happens and no startup fails because of it; the page marks the usage line once the history is past it and says what an operator can do. It exists because the default `vp_audit_log_keep = 0` never deletes anything, so the history otherwise grows unwatched. `0` shows the size with no mark. |
| `did_cache.allow_private_hosts` | Off (the default) refuses `did:web` and `did:webvh` on loopback, private-network and link-local hosts. On is needed for a local stack whose mediator lives on `localhost`, and reopens SSRF through attacker-supplied DIDs, cloud metadata included, so keep it off wherever an instance metadata service is reachable. See [`POLICY.md`](POLICY.md#did-resolution-host-policy). |

## `gateway.json`

Network topology and the surfaces served. The largest configuration file; the example is
1,343 lines.

| Key | Controls |
| --- | --- |
| `listeners` | Named bind addresses and ports. Access Points and Transit Points reference a listener by one of its `external_urls`, never by its `port` (see [Listener ports and external URLs](#listener-ports-and-external-urls)). A `protocol` must be `http` or `https`, in any case. A `listener_type` must be `inbound` or `outbound`, in lower case, and is `inbound` when left out. A `bind_address` must be an IPv4 or IPv6 address such as `0.0.0.0`, `127.0.0.1`, `::` or `::1`, and an IPv6 address may be written in brackets, such as `[::1]`, which names the same socket as `::1`; a host name such as `localhost` is not accepted. Any other `listener_type` or `bind_address` stops the gateway from loading its network configuration. The gateway binds only configured addresses, never an address no listener names. Each port is served by one listener task, and the first listener configured on the port decides whether it is inbound or outbound, whether it uses TLS and, for an outbound port, the one address it binds; the other listeners on the port do not change these, so an inbound listener on an outbound port is not served. An inbound port binds the distinct `bind_address` of every inbound listener on it, each on its own address; one of them that an unspecified address on the same port already covers, such as `127.0.0.1` beside `0.0.0.0`, is served through that one, and a bind the operating system reports in use is skipped only when a listener already bound on the port accepts its connections: an IPv6 wildcard covers an IPv4 address only when its socket is dual-stack. An IPv4 caller accepted on an IPv6 address, such as `::` on a dual-stack host, is reported in IPv4 form (`a.b.c.d`, not `::ffff:a.b.c.d`) as the resolved client IP, which the login limits and request records use, and matches the IPv4 entries of `client_ip.trusted_proxies` and `tls.client_auth.trusted_proxies`; an IPv4-mapped address in `X-Forwarded-For` is read the same way. |
| `channels` | Route prefixes. The legacy wire name for surface routes. The dashboard offers them as an Access Point's **Surface Prefix**, in this order, and preselects the first for a new surface. A prefix, an `mcp_proxies` prefix, a `proxy` route, or a `redirect` route with a `target`, whose first segment is a page of the dashboard is not served, since it would answer a reload of that page instead of the dashboard. The gateway still starts and serves everything else; it logs an error naming each prefix it skips and the page that prefix would hide, a configuration reload reports the same in its `warning`, and the dashboard does not offer a skipped prefix as a **Surface Prefix**. The whole first segment counts, so a prefix below a page, such as `/settings/old`, is skipped too, even where the dashboard has no route under it today. Rename such a prefix (for example to `/svc/<name>`) and the clients that call it, then reload. The dashboard pages are `/access-tokens`, `/agent-registry`, `/api-keys`, `/apikeys`, `/audit`, `/authorities`, `/certificates`, `/cli-consent`, `/connections`, `/connection-points`, `/credential-providers`, `/credentials`, `/dashboard`, `/delegation-vault`, `/departments`, `/gateways`, `/identities`, `/integrations`, `/issuers`, `/jwt-verification-strategies`, `/logs`, `/mediators`, `/metrics`, `/notifications`, `/oidc-providers`, `/onboard`, `/payment-gateways`, `/policies`, `/policy-definitions`, `/profile`, `/proxies`, `/secrets`, `/settings`, `/sts-clients`, `/surfaces`, `/system-metrics`, `/tasks`, `/trust-registries`, `/users`, `/x402payments` (`SPA_RESERVED_TOP_LEVEL` in [`src/proxy/paths.rs`](../src/proxy/paths.rs)). `/payments` is not one of them. A channel prefix serves surfaces at and below it, and a `proxy` route below its prefix (an empty prefix, below `/`): these are the surface prefixes, except one the gateway does not serve because it hides a dashboard page. The admin API stores a new or changed Access Point route without a trailing `/`, and refuses one that is not a plain path (letters, digits and `-._~!&'()*+,;=:@` in segments that are not empty, `.` or `..`; no `$` or `%`, so a route cannot spell another surface's variant URL), that no surface prefix serves, or that a more specific entry here serves (an MCP proxy prefix serves the paths below it, a `redirect` only its own path), naming the entry or listing the surface prefixes. It reads this file as it is on disk, as the dashboard does for its **Surface Prefix** choices, which are the `channels` prefixes. The rule holds for a surface reached only over Fabric, or used only for its Transit Points, too, though Fabric finds a surface by id (see [`FABRIC.md`](FABRIC.md#fabric-receive-pipeline)). A disabled surface is not checked, and neither is the route an active surface already had, so a surface stored before these checks can still be edited. At startup the gateway logs a `WARN` for each stored active surface no surface prefix serves, or whose route is not a plain path once a trailing `/` is dropped; it keeps serving such a route as before, so move it or disable the surface. |
| `routes` | Route categories and their types, prefixes, and fallbacks. A `proxy` route, or a `redirect` route with a `target`, whose first segment is a dashboard page is not served, as for `channels`. Every prefix but a `redirect`'s is read without a trailing `/`, so a channel at `/agents/` serves `/agents/foo`; a root prefix (`""` or `/`) is kept as written. No two entries of `channels`, `mcp_proxies` and `routes` may serve the same path: two entries on one prefix clash unless one is a `redirect`, which serves only its prefix, and the other a `proxy` route or an `mcp_proxies` prefix, which serve only the paths below theirs. An `identity_api`, `onboarding`, `static` or `connection_point` route at `/`, the static fallback, and an entry the gateway does not serve (one that hides a dashboard page, a `redirect` without a `target`, a `static` route without a `path`) are exempt. A `gateway.json` with a clashing pair stops the gateway from starting, and a reload refuses it, naming each pair; before upgrading, check for prefixes that become equal once a trailing `/` is dropped. The static fallback serves the dashboard for every path no route matched, except a path at or below a non-root `identity_api` prefix, which is answered `404` with `{"error":"Not found"}` on every inbound listener, whether or not that listener serves the identity API. |
| `mcp_proxies` | Route prefixes for MCP proxy endpoints. A prefix whose first segment is a dashboard page is not served, as for `channels`. |
| `did` | `domain`: the domain used when generating `did:web` and `did:webvh` identifiers. `signing_key_algorithm` (`ed25519` or `mldsa87`; read at startup): the key the gateway signs with when no trust agent signs for it. Only `mldsa87` makes a gateway creating its identity mint an ML-DSA-87 key and publish it in its DID document as the only key under `assertionMethod`; absent or `ed25519`, it mints none. On a gateway whose identity signs with ML-DSA-87, each new `did:web` or `did:webvh` connection point also gets an ML-DSA-87 key that signs its DIDComm messages and its mediator login; see [`TRUST_AGENT_SIGNING.md`](TRUST_AGENT_SIGNING.md#local-signing). The algorithm is fixed when the identity is created: an existing gateway set to the other one refuses to start, since switching takes a new gateway identity; see [`TRUST_AGENT_SIGNING.md`](TRUST_AGENT_SIGNING.md#local-signing). `key_agreement_algorithm` (`x25519` or `mlkem1024`; read at startup): with `mlkem1024`, every new connection point and trust registry identity on `did:web` or `did:webvh` also publishes an ML-KEM-1024 and an ML-KEM-768 key under `keyAgreement`, and its DIDComm service accepts the `pq-hybrid` profile first; absent or `x25519`, new identities publish X25519 only. Existing identities and `did:peer` are unchanged. `refuse_didcomm_downgrade` (default `false`; read at startup): a known peer of an identity that publishes ML-KEM keys (the peer of a paired connection point, or the trust registry), that has sent it a post-quantum DIDComm envelope and then sends it a classical one, in a request or in a reply, is always logged and counted, and notified to every approved administrator at most once an hour per pair, and again when this setting has changed since, except that none of this applies, and nothing is refused, for a classical message from any peer, including one that already sent post-quantum messages, to an identity during the grace after it starts publishing ML-KEM keys, while peers may still use its cached classical document (see [Moving a connection to ML-KEM key agreement](FABRIC.md#moving-a-connection-to-ml-kem-key-agreement)); with `true`, that message is also dropped, even when its record cannot be saved. Connection points that admit any sender are not checked. Classical messages to an identity without ML-KEM keys are never a downgrade, and at most 10,000 peer and identity pairs are recorded, a new pair beyond that not being checked. A store that fails to open stops startup when this is `true` and turns detection off with a `WARN` when it is `false`. To reset a pair, delete its file under `<gateways storage path>/peer_envelopes/` and restart, or, with `cache_refresh_interval_secs` above `0`, wait for it. See [Downgrade detection](FABRIC.md#downgrade-detection) |
| `webauthn` | Relying-party ID and external origin for passkey registration |
| `integration` | Notification and webhook integration settings |
| `sts` | Security Token Service runtime settings. `id_jag_max_lifetime_secs` (default `900`, 1 to 3600) is the longest remaining lifetime an ID-JAG presented for redemption may have; a value outside that range stops the gateway at startup. `replay_protection.backend` is accepted but no longer used, and any value other than `in_process` logs a startup warning: redeemed ID-JAGs are recorded in the [single-use store](#single-use-store). See [`STS.md`](STS.md). |
| `cli_login_throttle` | Optional per-client-IP limit on each `fabric` CLI login endpoint: `enabled` (default `false`) and `per_ip` `{requests, window_secs}` (default 20 per 60 seconds). Behind a load balancer, set `client_ip.trusted_proxies` first. |
| `didauth_throttle` | Optional per-client-IP limit on a DID Auth surface's challenge requests (`POST /authenticate/challenge`) and, counted separately, on its answers (`POST /authenticate`, each of which can cost a DID resolution), counted across every surface: `enabled` (default `false`) and `per_ip` `{requests, window_secs}` (default 20 per 60 seconds). A client over it gets `429` with `Retry-After`. The gateway stores nothing when it issues a challenge, so the limit only bounds request volume. Behind a load balancer, set `client_ip.trusted_proxies` first: until then every caller shares the balancer's budget, and one client can use it up for all; the gateway logs a warning at startup when the throttle is on and no proxy is trusted. It is read once at startup: a reload keeps that value and logs a `WARN` while the file holds another, so a change takes a restart. |
| `passkey_login_throttle` | Optional per-client-IP limit on starting a passkey sign-in or registration (`POST /api/auth/login/start` and `/api/auth/register/start`, one budget for both): `enabled` (default `false`) and `per_ip` `{requests, window_secs}` (default 20 per 60 seconds). A client over it gets `429` with `Retry-After`. Behind a load balancer, set `client_ip.trusted_proxies` first: until then every caller shares the balancer's budget, and one client can use it up for all. |
| `transit_token_max_lifetime_secs` | The longest lifetime, in seconds, a surface may set for its transit tokens in `transit.transit_token_lifetime_secs`, and the longest the Access Point issues, from 30 to 900; 300 when unset. Read once, when the gateway starts: anything but a whole number from 30 to 900 stops it from starting, and a change takes a restart, as a reload keeps the startup value and logs a warning while the file differs from it. A stored surface lifetime above it gets tokens living this long, with a warning; it never stops the gateway. A Transit Point does not read it, so instances with different values accept each other's tokens. The shortest lifetime, 30, is fixed. Upgrade every instance that shares surface storage before raising it above 300 or setting any surface lifetime: an earlier release refuses tokens living longer than 300 seconds and drops a stored surface lifetime when it saves the surface. See [`SOURCE_AUTH.md`](SOURCE_AUTH.md#transit-token-lifetime). |
| `payment_gate` | `breaker_failures` (default `5`, 1 to 1000) consecutive failed calls to one agent-pay gateway open its circuit breaker for `breaker_open_secs` (default `30`, 1 to 3600); the gate then answers `503` at once. Read at startup. Opening and closing are logged and counted (see [`OBSERVABILITY.md`](OBSERVABILITY.md#settlement-breaker-and-ledger-metrics)). |
| `payment_ledger` | `retention_days` (default `7`, 1 to 400): how long the payments ledger keeps its hourly segments. `max_size_mb` (default `2048`, 16 to 1,048,576): the oldest segments are deleted early while the ledger is larger. Neither deletes a segment holding a payment still awaiting capture or void. Read at startup; a value out of range is clamped and logged as a warning. See [Taking the payment](#taking-the-payment). |
| `single_use_store` | Where single-use records are kept: `{"backend":"disk"}` (the default) or `{"backend":"dynamodb","table":"<name>"}`. Read at startup. See [Single-use store](#single-use-store). |
| `presentation_replay` | The agent presentation replay record's limits on this node: `max_records` (default `250000`, 10,000 to 5,000,000) and `max_per_caller` (default `25000`, 1 to a tenth of `max_records`) within 420 seconds. Read at startup; a value out of range or an unknown key stops the gateway from starting. See [Single-use store](#single-use-store). |
| `presentation_replay_store` | Where the proofs of admitted agent presentations are recorded: `{"backend":"single_use"}` (the default) follows `single_use_store`: on disk unless that names DynamoDB, `{"backend":"dynamodb","table":"<name>"}` a DynamoDB table of their own, as `sts.mcp_replay` does. Read at startup; a table name that is not 3 to 255 letters, digits, `_`, `-` or `.` stops the gateway from starting. See [Single-use store](#single-use-store). |
| `client_ip` | `trusted_proxies`: proxy CIDRs whose `X-Forwarded-For` gives the client IP for the SAML, OIDC and CLI login limits, the STS token endpoint throttle, an MCP tool policy's `input.request.source_ip`, the source address of connection metrics and of an agent card fetch, and the `subscriptions/listen` limit of a caller without an identity, and whose `X-Forwarded-Host` and `X-Forwarded-Proto` (or `Forwarded` `host` and `proto`) STS discovery may use when no inbound `external_urls` is set (default empty, so the TCP peer is the client and forwarded headers are ignored). Behind a load balancer, list it here: until then every caller it forwards counts as one client for these limits. A listed proxy that passes a caller's own `X-Forwarded-Host`, `X-Forwarded-Proto` or `Forwarded` through unchanged lets that caller choose the URLs STS discovery advertises, so have it set or strip them, or set inbound `external_urls`. Each listed proxy must append the address it saw to `X-Forwarded-For` or overwrite it; `Forwarded` is read only when `X-Forwarded-For` is absent. Separate from `tls.client_auth.trusted_proxies`. |
| `facilitator_mode` | x402 facilitator behaviour. `facilitator_via_fabric`, `facilitator_via_http` and `enable_test_endpoints` are ignored, and a warning is logged when any is set: a peer's fabric x402 verify and settle requests are refused with `facilitator_disabled`, and `/api/x402/*` and the x402 test endpoints are not served. x402 transactions already in the transaction store are kept as they are and do not settle. |
| `cors` | Exact origins whose pages may call the gateway from a browser: the dashboard, and any surface. Read once, at startup. A surface can allow more origins for itself alone with `browser_origins` (see [Browser origins of a surface](#browser-origins-of-a-surface)). |
| `terms`, `affinidi_terms_url` | Whether Terms acceptance is enforced, and where metadata is fetched |
| `logging` | Log redaction, for every configuration source. Only `redaction` is read here; level, JSON output, and directory come from `config.toml`. See [Log redaction](#log-redaction). |
| `oauth_callback_route` | Where OAuth redirects land (`{route}/{segment}`), the consent start page under it (`{route}/{segment}/start`), and the identity provider's redirect for consent confirmation (`{route}/{segment}/confirm`). `{segment}` is the credential provider's id for a provider created now, and its `provider_id` for one created before callback paths ended in the id. A reverse proxy in front of the gateway must forward all three. See [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#consent-flow). |
| `external_consent_resource_origins` | Resource origins permitted for the credential providers of external consent of each issuer, beyond the issuer's own host and its subdomains: an issuer origin maps to a list of resource origins, all `https`, for example `{"https://accounts.google.com": ["https://www.googleapis.com"]}`. Entries are exact origins, with no wildcard (`https://*.googleapis.com` is not one), path or userinfo; an entry that is not one permits nothing and is named in an `ERROR` at startup. Read once, at startup: a configuration reload keeps the value the gateway started with and warns when the file differs, so a change takes a restart; no API changes it. See [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#external-consent-providers). |
| `external_consent_issuers` | When set, the only issuers the credential providers of external consent may name: an issuer identifier, compared exactly, maps to the origins its authorization, token and revocation endpoints and its metadata's `jwks_uri` may use beyond the issuer's own host, for example `{"https://mcp.linear.app": [], "https://accounts.google.com": ["https://oauth2.googleapis.com"]}`. An empty object permits no issuer other than those `external_consent_issuer_patterns` matches. Unset (the default) while `external_consent_issuer_patterns` is unset too, an operator's token may create a provider for any issuer whose metadata it matches, and a tenant's token cannot create a provider with an issuer at all (`400`, `external_consent_issuers_required`). Set it on any gateway whose providers another system or a tenant creates, such as a pool gateway. An entry that is not a plain `https` issuer or origin permits nothing and is named in an `ERROR` at startup. Read once, at startup: a configuration reload keeps the value the gateway started with and warns when the file differs, so a change takes a restart; no API changes it. See [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#permitted-issuers). |
| `external_consent_issuer_patterns` | Issuers the credential providers of external consent may name besides those `external_consent_issuers` lists, for a vendor whose issuer carries the customer's tenant: a list of `{"issuer", "tenant", "endpoint_origins", "resource_origins"}`, for example `[{"issuer": "https://login.microsoftonline.com/{tenant}/v2.0", "tenant": "uuid", "resource_origins": ["https://graph.microsoft.com"]}]`. `issuer` is an `https` issuer as the URL parser writes it, with no credentials, query, fragment or `%`, and exactly one `{tenant}`, either a whole path segment after a fixed host or the whole leftmost label of a fixed host of at least two labels (`https://{tenant}.my.salesforce.com`); no wildcard. A host label pattern's fixed host must be one under which only the vendor creates labels, never a public suffix such as `co.uk` or a shared hosting suffix such as `github.io` or `herokuapp.com`: the gateway carries no public suffix list to tell them apart. `tenant` is `uuid` (the canonical 8-4-4-4-12 form, either case) or `label` (1 to 63 lower-case letters, digits and `-`, not at either end): what may stand for `{tenant}`, never a `/`, `.`, `:`, `@`, `?`, `#` or `%`. `endpoint_origins` and `resource_origins` (both empty by default) are exact origins, as in `external_consent_issuers` and `external_consent_resource_origins`, that count for an issuer the pattern matches. Set, even empty, it limits issuers as `external_consent_issuers` does, and a tenant's token may create a provider whose issuer matches a pattern. An entry that is not valid permits nothing and is named in an `ERROR` at startup, and while it is set each stored external consent provider neither key permits is named in a `WARN` by the credential policy report, at startup and on every reload. Read once, at startup: a configuration reload keeps the value the gateway started with and warns when the file differs, so a change takes a restart; no API changes it. See [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#permitted-issuers). |
| `external_consent_refresh_refusals` | How many times the authorization server may refuse a grant by binding's refresh, by an answer other than `invalid_grant` (`invalid_client`, or another `4xx`), since the refresh last succeeded, before a call that cannot use the grant answers `connect_required` rather than `connector_unavailable`, so the person is asked to connect again. The grant is kept until the daily sweep removes it. From 1 to 20, a value outside taken as the nearer bound; `3` when unset. Read at startup; no API changes it. See [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#refreshing-a-grant). |

The example file also carries `oob_connection` and `secrets` blocks, which `NetworkConfig`
does not read. Out-of-band invitation expiry is set by `[oob_connection]` in `config.toml`.
`NetworkConfig` also parses an `encryption` block but never uses it: encryption at rest is
set only by `[encryption]` in `config.toml`, so an `encryption` block in `gateway.json` leaves
storage unencrypted.

One listener can serve several Access Points, and one transit listener several Transit
Points. A request is matched to its surface by route.

### Listener ports and external URLs

A listener's `port` is only the port it binds. Nothing else follows it: the `external_urls`,
and the ports in them, are the addresses callers use, and no surface names a port. A surface's
Access Point `listen_address` (and a Transit Point's) is one of those URLs, and the surface is
served on the listener whose `external_urls` list it, compared with the scheme left out;
one whose address no listener lists is not served, and startup logs a `WARN` naming it. So
changing a port takes up to three edits: the `port`, every `external_urls` entry that
names it directly (such as `http://localhost:8080`), and then, if an entry changed, each surface
whose address was the old URL, which the Surface Builder offers again from the new list. An entry
behind a proxy or load balancer (such as `https://gateway.example.com`) keeps its own port.
Startup logs a `WARN` for each `localhost`, `*.localhost` or loopback entry whose port or scheme
differs from its listener's `port` and `protocol`, naming it by listener `id` and zero-based
`external_url_index`: such a URL reaches the listener only through a forward on that machine,
such as a container port mapping.

`protocol` is `http` or `https`, in any case; any other value stops the gateway from loading
its network configuration, rather than serving plain HTTP. `https` serves TLS with the
certificate of `[tls]` in `config.toml`. The management API the dashboard calls, onboarding,
DID documents and the delegation vault are served on the port of the first inbound `http`
listener and the port of the first inbound `https` listener, in `listeners` order, and on no
other port, before and after a reload alike; an inbound listener of the same protocol on a
port of its own does not serve them.

An inbound listener's `external_urls` are also the receivers of the agent presentations sent to its
Access Points: a presentation's proof `domain` must name the origin of one of them. Keep them
complete, with every URL senders use, including one a proxy or load balancer in front of the gateway
changes. With none listed, every presentation is refused (see [Identity presentation receiver and
single use](SOURCE_AUTH.md#identity-presentation-receiver-and-single-use)).

An outbound listener's `bind_address` and `external_urls` also decide whether its Transit
Points are reachable from other hosts: a bind address other than loopback, or an external URL
whose host is not `localhost` or a loopback or unspecified address (private addresses
included), makes them so, and so does the same on an inbound listener that shares a host name
with it, because that inbound listener passes `/outbound/...` requests on to it. Two external
URLs share a host name when their hosts match, ignoring case and port; an IPv6 address matches
only the same address, however it is written (`[2001:db8::1]` and `[2001:DB8:0::1]` match,
`[2001:db8::1]` and `[2001:db8::2]` do not). An external URL that does not parse, or has no
host, shares a host name with none, and startup names it once in a `WARN` by its listener's
`id` and its zero-based `external_url_index`. The inbound listener streams
the request and the response, so the outbound listener authenticates the caller before the
body is read and an event stream arrives as it is sent. It sets no overall timeout, leaving
the stream deadlines to the outbound listener, and keeps the request method. A Transit Point
body through it is bounded by `[a2a] max_body_size`, even an MCP Transit Point's with a larger
`mcp_http.max_request_bytes`, which holds in full only on the outbound listener's own port:
exactly for a body that declares its `Content-Length`, and to within 512 KiB and one chunk for a
chunked body, which such an MCP Transit Point still accepts. A
body that declares a larger `Content-Length` is refused with `413` without being read. A
longer body is streamed on, and the Transit Point refuses it with its own `413` and records
the refusal; the hop stops it after the chunk that takes it 512 KiB past the limit, which only
an MCP Transit Point with a larger limit reaches. Those two hop refusals, the declared length
and the MCP limit above `max_body_size`, are not recorded as `request_rejected`; the hop logs
them with the caller's address. A body the caller fails to send is refused with `400`. The
hop's own `413` and `400` are a JSON-RPC error with no `id` and code `-32600` when the
request carries an `MCP-Protocol-Version` header, as an MCP endpoint answers, and an A2A
problem (`application/problem+json`) otherwise. A refusal the outbound listener answers
before it reads the whole body (a transit token `401` or `403`, a rate limit `429`, or an
MCP Transit Point's own `413` for a body over its `mcp_http.max_request_bytes` but within
`max_body_size`) can reach the caller as `502` when the body is large, because the reset of
the unread body can overtake the answer, or as the hop's `413` when the body is also over
`max_body_size`. A Transit
Point that serves callers it does not authenticate and is reachable that way is reported in
the admin API's answer and the log. A Transit Point that authenticates callers by
client certificate takes the certificate from the outbound listener's own TLS handshake or
from a proxy in `tls.client_auth.trusted_proxies`, never through an inbound listener. See
[`SOURCE_AUTH.md`](SOURCE_AUTH.md#transit-point-callers).

![An inbound listener route-matching to two Access Points, and an outbound listener route-matching to two Transit Points](assets/diagrams/listeners-route-matching.png)

The type is [`NetworkConfig`](../src/config/network.rs). Surfaces themselves are stored
records rather than file content; see [`src/config/agent_surface.rs`](../src/config/agent_surface.rs).

`webauthn.external_origin` is the value a browser must be visiting for passkey
registration to succeed. A mismatch is the most common local-setup failure, and
[`development/GETTING_STARTED.md`](development/GETTING_STARTED.md) treats the generated
value as the source of truth.

A passkey sign-in challenge (`POST /auth/login/start` under the `identity_api` prefix,
`/api` by default) names the passkeys of an approved account. For any other username
(unknown, not approved, or without passkeys) it names decoy credentials instead, with no
transports: usually one 20-byte ID, sometimes one of 16, 32 or 64 bytes, sometimes two or
three. They are derived from the username with the key in `login_decoy_credential_key.json`
under `[storage_paths] vc_keys`, which the gateway creates on its first start in passkey sign-in
mode the way it creates the transit token key, so a username gets the same decoys on every challenge and the answer
does not tell whether it has an account. No authenticator holds a decoy, so the browser finds
no passkey for it and offers another device or a security key instead, and the sign-in goes no
further. An approved account whose passkeys differ in count or length from what decoys take can
still be told apart. A key file that cannot be read stops the gateway from starting in passkey
mode. To replace the key, stop every instance, delete both `login_decoy_credential_key.json`
and `login_decoy_credential_key.json.enc`, and start them again; every username then gets new
decoys. The `.atgx` export leaves the key file out. `POST /auth/login/finish` answers `401` when
the account was deleted, disabled or set back to awaiting approval after its challenge was
issued, and opens no session; it records the sign-in only on an account that is still approved,
so a delete that lands during the sign-in is not undone. A failure to store the sign-in answers
`500`.

Registering a passkey (`POST /auth/register/finish`) for a username that already has an
account, approved or awaiting approval, checks the passkey and the accepted Terms as for a new
account and is answered `200` like one, but stores nothing: the existing account and its
passkeys are unchanged, and the new passkey cannot sign in. Both answers are sent 25 ms after the
username is checked, so the time saved by storing nothing does not tell the username is taken;
administrators are notified of a new account after it is answered.

A sign-in or registration challenge can be finished for 6 minutes, the 5 minutes the browser
gives the user and a minute for the answer to arrive; after that the finish is refused with `400`
and the passkey ceremony starts again. At most 10,000 unfinished challenges are kept; when full,
the expired ones are dropped, and then the oldest. Sign-in and registration refuse a username
longer than 256 bytes with `400`, so no challenge holds a larger one.

### Single-use store

Some things the gateway accepts must be accepted once only: a redeemed ID-JAG (by its issuer
and `jti`, until its `exp`), an ID-JAG redeemed through `sts.mcp_issuer` when
`sts.mcp_replay` is `embedded`, a processed Fabric envelope (by sender and message id, until
the envelope expires), the proof of an admitted agent presentation (until its record expires, unless
`presentation_replay_store` names a table of its own), and the receipt of a voided payment authorization, so continuation
evidence recorded from it pays for no later round (for the longest an MCP continuation
lives). The gateway records each in the single-use store, which `single_use_store` selects:

| Backend | Behaviour |
| --- | --- |
| `disk` (default) | One append-only journal per kind of record, `<kind>.jsonl` in `single_use/` inside the `_storage` folder that holds `[storage_paths].agent_surfaces` (`_storage/single_use/` by default; beside the `agent_surfaces` folder when no `_storage` folder contains it), readable by the owner only. Every record is synced to the disk before it is accepted. When the gateway takes the journals over, they are read back and rewritten with only the records still live; a journal that grows past twice its live records plus 4096 lines is rewritten the same way while the gateway runs. A journal that cannot be read at startup stops the gateway from starting. |
| `dynamodb` | A conditional put to `table`, keyed by `PK`/`SK` with the expiry in `expires_at` (enable the table's TTL on `expires_at` to remove expired records). Uses `aws_region` and `aws_profile` from `config.toml`. Each call times out after 10 seconds. |

The disk backend is per node: records survive a restart, but a node with its own `_storage`
never sees another node's. Instances that share one `_storage` volume, such as an Active node
and its Standby nodes, take turns: the instance holding the journals keeps an exclusive lock on
`single_use/single-use.lock`, an Active node takes the journals over once the lock is free
(trying again every 5 seconds) and reads back what the previous holder recorded, and a node
stepping down to Standby releases them. Until a node holds the journals every single-use check
on it fails closed, as below. The lock must hold across hosts (see
[Shared storage for several instances](DEPLOYMENT_REQUIREMENTS.md#shared-storage-for-several-instances)).
Several nodes serving at once, each with its own `_storage`, need the `dynamodb` backend, and
the gateway refuses to start when `[mcp.continuations]` keeps continuations in DynamoDB while
this store is on disk, since a payment voided on one node would still pay on another. A `table`
that is not 3 to 255 letters, digits, `_`, `-` or `.` stops the gateway from starting.

Every node also keeps the records it has seen in memory, so a duplicate is refused without a
backend call. A record the store cannot write fails closed: the ID-JAG is not redeemed
(`server_error`), and the Fabric envelope is refused (a `forward-request` is answered `503`).
Voided payment evidence the store cannot read is treated as voided.

The proofs of admitted agent presentations are recorded in this store too (the `agent-presentation`
namespace, kept until the record expires), so a restart, and with `dynamodb` every node, refuses a
copy (see [Identity presentation receiver and single
use](SOURCE_AUTH.md#identity-presentation-receiver-and-single-use)). A proof the store cannot
record is refused with `503`, and while a disk store does not hold its journals every claim is
refused with `503`. Every admitted presentation costs one write (a journal append and sync on
disk, a conditional put on DynamoDB under the `SingleUseAgentPresentation` item type, so the
table needs `PutItem` and `DeleteItem` and `expires_at` as its TTL attribute), and a release
forgets the proof in the background: the releasing node waits for it before accepting a resend,
another node on `dynamodb` can still refuse a resend sent at once as a replay, and if the forget
fails (logged) the proof stays recorded until its record expires, at most 540 seconds. `presentation_replay_store` gives the proofs a table of their own,
for a separate capacity or IAM boundary. Their limits are counted per node and set by `presentation_replay`, read at startup:
`max_records` (default 250,000, 10,000 to 5,000,000) records in total, of which a fifth is
reserved for Access Points and a tenth each for Fabric requests, Fabric answers and the token
exchange, the rest shared, and `max_per_caller` (default 25,000, 1 to a tenth of `max_records`)
per authenticated caller (on each surface at an Access Point; the paired gateway on Fabric, its
requests and its answers each counted apart; one shared count per flow for callers without one,
node-wide on Fabric and the token exchange) within 420 seconds. At an Access Point, callers
without an authenticated identity share one count per surface of the smaller of
`max_per_caller` and `max_records / 100` (2,500 by default, `429` past it), and their records on
all surfaces together are capped at `max_records / 10` (25,000 by default, half the Access Point
reservation, `503` `limit_total` past it), which never takes room from the shared part. A value
out of range, or an unknown key, stops the gateway from starting. Raise `max_per_caller` for a
paired gateway whose requests or answers carry more than about 60 presentation proofs a second,
and raise `max_records` with it (at least 10 × `max_per_caller`): an answer over it is refused
with `502` after the Target acted. A
flow past its reservation is admitted while the total has room beside the other flows' unused
reservations (see [Identity presentation receiver and single
use](SOURCE_AUTH.md#identity-presentation-receiver-and-single-use)). A restart keeps the proofs,
and with the `dynamodb` backend, in `single_use_store` or in `presentation_replay_store`, so does
every active node.

### Log redaction

`logging.redaction` masks values before they leave the gateway: in stderr, in the log
file, in exported OTLP spans (span names, string attributes and events) and in exported
OTLP log records (body and string attributes). It is read from `gateway.json` with every
configuration source, `local` and `dynamodb`. A `[logging.redaction]` table in
`config.toml` is ignored, and startup logs a warning about it. To keep rules set there, move
them to `rules` in `gateway.json` `logging.redaction`; they replace the built-in rules, so
also copy any built-in rules you still want from
[`config/examples/gateway.example.json`](../config/examples/gateway.example.json).

| Setting | Effect |
| --- | --- |
| No `logging.redaction` block, or no `enabled` | Redaction is on. |
| `"enabled": false` | Redaction is off for every destination. |
| No `rules` | The built-in rules below apply. |
| `rules` | Your rules replace the built-in rules and run in order. An empty list applies no pattern. |

A rule's match that lies inside a UUID without covering all of it is left as it is, so a
broad pattern such as the example phone number rule does not mangle surface ids and the
`[CHANNEL:<id>]` prefix a surface's Monitoring log filters on. A rule that matches a whole
UUID still masks it.

A rule whose pattern does not compile is skipped with a warning on stderr. At startup
stderr reports the number of rules in use, or a warning when redaction is off, and the
`Startup configuration` log line shows `log_redaction=on` or `off`.

The built-in rules, applied in this order:

| Rule | Masks |
| --- | --- |
| JWT tokens | Three-part `eyJ…` tokens |
| Authorization header values | The credential after `Authorization:` or `Proxy-Authorization:` and a `Bearer`, `Basic`, `Digest`, `Token` or `ApiKey` scheme |
| Password fields | The value of a `password`, `passwd` or `pwd` assignment |
| Access and refresh tokens | The value of an `access_token`, `refresh_token` or `token` assignment |
| Session identifiers | The value of a `session_id`, `sessionid`, `sid`, `jsessionid` or `connect.sid` assignment |
| API key and secret assignments | The value after `api_key`, `api-key`, `apikey` or `secret` and an `=` or `:` |
| Quoted credential fields | The JSON-quoted value of a key naming a credential, such as `"authorization": "Bearer …"`, `"x-api-key": "…"`, `"x-caller-key": "…"` or `"cookie": "…"`, also with escaped quotes |
| Personal access tokens | `agpat_…` tokens |
| Private key material (PEM) | PEM private key blocks |
| Email addresses | Email addresses |

The patterns are `BUILT_IN_RULES` in
[`src/observability/log_redact.rs`](../src/observability/log_redact.rs).
`config/examples/gateway.example.json` lists a broader set that adds IP addresses, phone
numbers, DIDs, wallet addresses, card and national ID numbers. The built-in set leaves
those out because they also match ordinary log text, such as listen addresses,
timestamps and module paths, and the access log keeps client IP addresses by design.

In OTLP exports, an attribute whose name is a credential name is replaced with
`<redacted>` whatever its value, because a rule pattern cannot match a structured
attribute by its name. The names, ignoring case, are `authorization`, `cookie`, `token`,
`session_id`, `sessionid`, `jsessionid`, `password`, `passwd`, `secret`, `secret_key`,
`api_key`, `apikey`, `caller_key`, `private_key`, `credential` and `credentials`, alone or after
a `.`, `_`, `-` or space, or after a camelCase word break (a lowercase letter or digit followed
by an uppercase letter), and `key`, `auth` and `pat` as the whole name only:
`http.request.header.authorization`, `x-api-key`, `x-caller-key`, `mcp_session_id`,
`accessToken`, `clientSecret`, `API Key` and `key` match,
`token_count`, `secret_id`, `maxTokens`, `apiKeyId`, `primary_key` and `oauth` do not. The same
names mark credential-named keys in captured [policy input](POLICY.md#policy-input-capture), and
these rules apply to captures too. Fields named like a credential lose the
8-character prefix the gateway logs for correlation, in local logs as well as in OTLP
exports.

## `rbac.json`

Maps each management permission to the minimum role that holds it. Roles are
`administrator`, `poweruser`, and `user`, spelled exactly so in lower case, as in `saml.json`.

```json
{
  "permissions": {
    "gateways.view": "user",
    "gateways.edit": "poweruser",
    "secrets.view": "administrator"
  }
}
```

The file is merged over the built-in defaults in `RbacConfig::default()`, so it only needs
the permissions you change; the example above lowers `gateways.edit`, which defaults to
`administrator`. The file is read at startup, so a change needs a restart.

A missing file does not stop startup: the gateway logs a warning and runs with the built-in
defaults. A file that exists but cannot be read or parsed stops the gateway at startup, naming
the file and the reason, so a mistake never replaces your permissions with the defaults. A role
value other than the three names, `Administrator` included, is such an error and names the
permission. A file the gateway cannot check, such as one in a directory it cannot search, or a
dangling symlink, is such an error too, not a missing file. Only `rbac.json` is held to the role
names: the `[rbac]` section of the bootstrap `config.toml` is not read for permissions and is not
checked. A misspelled permission key is accepted without an error and matches nothing, so
the permission it meant to change keeps its default. Check the startup log before relying on
tightened permissions.

Lowering a permission to a weaker role grants it to everyone at that role and above,
appliance-wide. Enforcement and the permissions response contract are in
[`RBAC.md`](RBAC.md). Management tokens narrow this further; see
[`ACCESS_TOKENS.md`](ACCESS_TOKENS.md).

## `limits.json`

Ceilings on how many records of each kind may exist. Each entry carries an operator-facing
`name` and `description` alongside the `limit`.

```json
{
  "limits": {
    "secrets": { "name": "Secrets (total)", "description": "…", "limit": 20 },
    "secrets.apikeys": { "name": "API Keys", "description": "…", "limit": 5 },
    "surfaces": { "name": "Surfaces (total)", "description": "…", "limit": 10 }
  }
}
```

Keys are hierarchical, and the two levels constrain different counts rather than the
same one. Adding a record checks the leaf dimension against its own count, and then, when
the key is dotted, checks the umbrella parent against the rollup total. With
`secrets.apikeys` at 5 and `secrets` at 20, you may hold 5 API keys and still add secrets
and certificates until the three together reach 20.

The umbrella total is a directly registered counter when one exists, otherwise the sum of
every registered `parent.*` child
([`enforce_add`](../src/config/limits_config.rs)).

| Situation | Result |
| --- | --- |
| Dimension listed in the file | Its `limit` applies |
| Dimension not listed | `DEFAULT_LIMIT` of 1,000,000 applies, which is effectively unconstrained |
| Dimension with no registered counter | Skipped, and the check passes |
| Limit reached | Creation fails. Existing records are unaffected. |

Counters are registered at startup in
[`src/server/orchestrator.rs`](../src/server/orchestrator.rs).

## `saml.json`

Read when `auth_mode = "saml"`. Ignored otherwise.

| Group | Fields |
| --- | --- |
| Identity provider | `idp_entity_id`, `idp_sso_url`, `idp_cert_path` |
| Service provider | `sp_entity_id`, `sp_acs_url`, `sp_key_path`, `sp_cert_path` |
| Security | `sign_requests` |
| Sign-in throttle | `login_throttle`: `enabled` (default `false`) and `per_ip` `{requests, window_secs}` (default 20 per 60 seconds) per client IP for `/saml/login`. Behind a load balancer, set `client_ip.trusted_proxies` in `gateway.json` first. `/saml/login` answers only a page the person opens: a request whose `Sec-Fetch-Dest` header is present and not `document`, such as an image or frame another site embeds, and a speculative load whose `Sec-Purpose` or `Purpose` header names `prefetch` or `prerender`, get a readable `400` page, logged at debug level with the reason `not_navigation`, before they count against this limit, so another site cannot spend a visitor's budget. A browser that sends none of these headers is served. |
| Claims | `attribute_mapping` from SAML claim URI to user field |
| Roles | `role_mapping` from identity-provider role to gateway role (`administrator`, `poweruser` or `user`), and an optional `default_role` for a role with no mapping |
| Directory | `graph_api` for Microsoft Entra ID group and profile lookup. With `fetch_avatar`, a sign-in fetches the user's profile photo after it has saved the user, raised its user events and opened the session, and before it answers the browser; each Microsoft Graph call gives up after 30 seconds, and a failure is logged and never refuses the sign-in. |

`idp_cert_path` names a PEM file holding the identity provider's signing certificate. A
response is accepted only when it is signed with the key of the first certificate in that file.
A file holding more than one certificate is named in a startup warning, so during a signing
certificate rotation put the certificate the identity provider signs with first. A key or
certificate the response carries in `KeyInfo` is never used, and a response without one is
accepted.

That signature must be the first in the response, sit directly in the `Response` or in its one
`Assertion`, and have one `Reference` naming that element's `ID`, with only enveloped-signature
and canonicalization transforms. A response carrying another `Response`, an `Assertion` below
the top level, or the same `ID` twice is refused, so an element the identity provider signed
for another purpose, such as an error response, can't be wrapped around a forged assertion.

`role_mapping` decides what an authenticated user may do. A mapping that sends an
unexpected identity-provider role to `administrator` grants full management access, so
treat it as a security-relevant setting rather than a convenience.

A role comes only from an explicit `role_mapping` entry. The identity provider may send several
role values, in one attribute, in repeated attributes or in several attribute statements; the highest
role any of them maps to wins, whatever their order, and values with no entry are ignored. When no value has an entry, or the sign-in has no role value, the sign-in gets
`default_role` when it is set and is otherwise refused: the browser gets a `403` page, no user is
created or updated and a stored role is left as it was, so an existing session or token keeps its
rights until it is revoked by hand. A value that merely looks like a gateway role, such as `admin`,
is not mapped. A refusal is logged with the SAML subject and the role values received (an absent
claim is shown as none) and raises a `user.login_failed` event with failure reason
`role_not_mapped` ([`docs/INTEGRATIONS.md`](INTEGRATIONS.md#sign-in-events)).

A `role_mapping` key must equal the identity provider's role value exactly, including its case.

The user ID, username and profile attributes are read from the first attribute statement of the
assertion only; role values are read from every statement. The user ID and username attributes must
not carry more than one distinct value there, including across repeated attributes; a value repeated
unchanged is accepted. Such an assertion is refused before any user is created or updated: the
browser gets the same generic `403` page, the log names the attribute (never its value) and a
`user.login_failed` event is raised with failure reason `ambiguous_attribute`. The user ID attribute
identifies the user when it is present and the `NameID` otherwise. Changing `attribute_mapping.user_id`
to another attribute gives every user a new identifier, so each user who signs in afterwards is
created as a new user; the old records stay, and a user whose username an old record holds gets
their new SAML user ID as username.

A user who is not approved (an administrator disabled or deleted them, or set them back to
awaiting approval) is refused at the ACS with a `403` page that does not say why, no session
opens and the record is left as it was; the refusal raises `user.login_failed` with failure
reason `not_approved`. Deleting a SAML user keeps a disabled record under their SAML user ID,
as [Deleting an OIDC or SAML user](#deleting-an-oidc-or-saml-user) describes. When the username
the identity provider asserts is held by another user, or is a user's id, the user's own
included, the user gets their SAML user ID as username instead, and only when that is held too
is the sign-in refused with the same page, with nothing created or changed. A user whose stored
username already is the asserted one, and not their user id, signs in as before, so users who
already share a username keep signing in. To clear such a refusal,
change the asserted attribute at the identity provider, or delete the other user if they are not
an administrator. Users created by SAML are approved at once and count toward the `users` limit;
the kept record of a deleted user does not.

The email, first name, last name, department and job title attributes may carry several values: the
user keeps the stored value while the identity provider still sends it, and otherwise takes the first
one sent, and the log warns naming the attribute. When no username attribute is sent, or the username
is mapped to the email claim, the username is the email the user keeps.

The first user to sign in to an appliance with no users is still the primary administrator, and
the primary administrator signs in and is updated as usual, keeping that role, even when the role
is unmapped. A `role_mapping` value or `default_role` that is not `administrator`, `poweruser` or
`user` (spelled exactly so, in lower case) stops the gateway at startup, naming the entry. `saml.json` is read only at startup, so a change to `role_mapping` or `default_role` takes effect after a restart. At
startup the gateway warns when `default_role` is `administrator`, since every unmapped sign-in
then becomes an administrator, and when `role_mapping` is empty and `default_role` is unset, since
every sign-in but the first user's is then refused, or when every `role_mapping` key is an unedited
`<...>` placeholder from the example file, since no identity-provider role is then mapped.

Each SAML sign-in sets the user's role from `role_mapping` or `default_role`, with one exception: the
first user to sign in becomes the primary administrator and keeps that role whatever the
identity provider sends later, so a missing or changed role claim cannot remove the only
guaranteed administrator. A sign-in that would have changed it logs a warning instead
([`saml/user_provisioning.rs`](../src/auth/saml/user_provisioning.rs)).

Encrypted assertions and SAML single logout are not supported. `"require_encrypted_assertions": true`
refuses startup; set it to `false` or remove it, and configure the identity provider to send
unencrypted signed assertions. A SAML response that carries an encrypted assertion is refused at
sign-in, and the log says "encrypted SAML assertions are not supported". A non-null
`"idp_slo_url"` refuses startup; remove it. `false` or absent `require_encrypted_assertions`, and
`null` or absent `idp_slo_url`, are accepted. Signing out ends the dashboard session only; see the
accepted risk below.

Accepted risk: SAML single logout is not supported. Signing out ends the dashboard session only
and does not sign out of the identity provider, so the next SAML sign-in in that browser can
complete without asking for credentials. Sign out of the identity provider as well, or have it
require re-authentication.

Startup logs one warning that names up to 20 of the `saml.json` keys that are not read, and how
many there are, at the top level and inside `attribute_mapping`, `graph_api` and `login_throttle`;
keys set to `null` are not reported. Only key names are logged, each cut to 64 characters, and
startup continues.
`idp_metadata_url` and `graph_api.note` are ignored and not reported.

The SAML endpoints are reached before any signature is checked, so they bound what they read: a
request body over 784 KiB is refused with `413`, and a `SAMLResponse` over 256 KiB is refused as
a failed sign-in before any of it is parsed.

The page the ACS (`/saml/acs`) returns after a successful sign-in hands the session token to the
dashboard from one inline script. It writes the token and the return target as JSON string
literals with `<`, `>`, `&`, U+2028 and U+2029 escaped, and is served with a per-response
nonce `Content-Security-Policy: default-src 'none'; script-src 'nonce-…'; base-uri 'none';
form-action 'none'; frame-ancestors 'none'`.

## `oidc.json`

Read only when `auth_mode = "oidc"` ([`OidcConfig`](../src/auth/oidc/config.rs)); see
[`oidc.example.json`](../config/examples/oidc.example.json) for an example. Human users then sign
in to the dashboard at one OpenID provider, with no passkeys and no registration. A field the file
does not define, at the top level or inside `claims`, `role_mapping`, `logout` or `login_throttle`,
stops startup, so a misspelt `required_claims` cannot pass unnoticed.

| Field | Default | Meaning |
| --- | --- | --- |
| `label` | `"SSO"` | The provider name on the sign-in button: "Sign in with {label}". `GET /v1/auth/mode` returns it as `label` (`null` in the other modes). |
| `issuer` | Required | The provider's issuer, exactly as its discovery document gives it, a trailing `/` included. `https`, with no query, fragment or user information. A debug build also accepts plain `http` to a loopback host (`localhost`, `127.0.0.0/8` or `::1`), for a provider on the same machine during development; a release build never does. This rule holds for every address below that must be `https`: `redirect_uri`, `logout.post_logout_redirect_uri` and the endpoints of the discovery document. |
| `client_id` | Required | The client registered at the provider. It is not secret, so it may be written as is, or given as a secret reference (`env://`, `file://`, `aws_secrets://`, `aws_parameter_store://`) to keep it beside the client secret; a reference is resolved and trimmed, never sent as written. |
| `client_secret` | Required | A [secret reference](#secret-references): `env://`, `file://`, `aws_secrets://` or `aws_parameter_store://`. A `string://` or unprefixed value stops startup, so the file never holds the secret. The resolved value is trimmed (a secret file's trailing newline is dropped) and must not be empty. |
| `token_endpoint_auth_method` | `"client_secret_basic"` | `client_secret_basic` or `client_secret_post`. |
| `redirect_uri` | Required | The callback URL registered at the provider, verbatim: the dashboard's public origin and the API prefix, for example `https://gateway.example.com/api/oidc/callback`. `https` (plain `http` only as the `issuer` row allows), and never derived from a request. Its origin is the dashboard's, which a sign-in link's `target_link_uri` and `logout.post_logout_redirect_uri` must share. |
| `scopes` | `["openid", "profile", "email"]` | Must include `openid`. Add any scope the provider needs before it puts the role and tenant claims in the ID token. |
| `id_token_signing_algs` | `["ES256"]` | The algorithms an ID token may be signed with: any of `ES256`, `ES384`, `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512` and `EdDSA`. `none` and `HS*` are refused. |
| `claims` | `preferred_username`, `email`, `given_name`, `family_name` | Which claim fills `username`, `email`, `first_name` and `last_name`. Display data only. A sign-in whose ID token leaves out the email, first or last name claim, or sends it blank, keeps the stored value, such as one the user set through `PUT /v1/profile`. |
| `required_claims` | Required, at least one, unless `allow_any_account` is `true` | Claim name to the values allowed, each a string, a boolean, or a `regex:` pattern: the token passes when each named claim is present and matches one of its values (the claim itself, or any element when it is an array). Types must match, so `true` does not match the string `"true"`; list both for a provider that sends the string. For example `{"org_id": ["org_123"], "email_verified": [true]}`. Any other value type, or a blank value, stops startup, and so does a file with no entry. `iss`, `aud` and `azp` never count as an entry: they are tied to the issuer and `client_id`, so they cannot name a tenant. List the exact tenant identifier the provider puts in the token, such as `org_id`, `tid` or `hd`. A string `true`, `false`, `1`, `0`, `yes`, `no`, `on` or `off` (in any case, ignoring surrounding spaces) counts as a boolean, not as a tenant value. Startup logs the names of the entries that list only exact values, a notice when every entry mixes exact values with patterns or booleans, and a warning when every entry is a boolean or a pattern, since either matches accounts of every tenant. |
| `allow_any_account` | `false` | Set to `true` to start with no `required_claims`, so every account at the provider that `role_mapping` maps can sign in. Startup logs a warning with `event = "oidc_tenant_binding_disabled"` and the issuer, and refuses the file unless `role_mapping.unmapped` is `deny` and `role_mapping` passes the check for a file without an exact tenant value (see `role_mapping.values`). Only for a provider that serves a single tenant. It changes nothing when `required_claims` is set. |
| `role_mapping.claim` | Required | The top-level claim carrying the role values (a string or an array of strings), matched by its exact name. Nested claims are not read. |
| `role_mapping.values` | Required, at least one | Claim value, or `regex:` pattern, to `administrator`, `poweruser` or `user`; any other role name, `Administrator` included, stops startup. A value matches exactly, case included; one named like a gateway role, such as `admin`, is not mapped by its name. An exact entry for a value wins over every pattern it matches, so it can raise or lower one person; otherwise the highest role among the matching patterns applies. While no `required_claims` entry lists only exact tenant values (with `allow_any_account`, or with only booleans and patterns), startup also refuses a `role_mapping.claim` of `iss`, `aud` or `azp`, a boolean-like value (`true`, `false`, `1`, `0`, `yes`, `no`, `on` or `off`, in any case and ignoring surrounding spaces), and a pattern that matches a value an account of another tenant could carry: each pattern is tried against a fixed set of such values (an id, numbers including `1` and `0`, an opaque token, email addresses at unrelated domains such as `alice@gmail.com`, plain names such as `john.smith` and `jdoe`, a display name with spaces and non-ASCII letters, `true` and `false` in lower, title and upper case, and `yes`, `no`, `on` and `off` in lower case, as a provider may send a boolean such as `email_verified` as a string), so `"regex:.+"`, `"regex:\\S+"`, `"regex:.+@.+"`, `"regex:[a-z]+\\.[a-z]+"`, `"regex:[01]"` or `"regex:(?i)true"` stops startup while `"regex:[^@]+@example\\.com"` and exact values load. An email pattern names your accounts only while the address is verified: at a provider whose `email` claim may be unverified, add `"email_verified": [true]` to `required_claims`. |
| `role_mapping.unmapped` | `"deny"` | What an account with no mapped value gets: `deny`, or a role name. Startup stops if a role is set while no `required_claims` entry (other than `iss`, `aud` and `azp`) lists only exact values, because a boolean or a pattern matches accounts of every tenant; at sign-in a string is compared exactly, so `"True"` never matches a boolean `true`. |
| `logout.backchannel` | `true` | Serve `POST /oidc/backchannel-logout`, where the provider ends dashboard sessions when someone signs out there (back-channel logout). With `false` the route answers `404`. |
| `logout.rp_initiated` | `true` | Signing out of the dashboard also signs the person out at the provider (RP-initiated logout), when its discovery document publishes an `end_session_endpoint`. With `false` the sign-out ends the dashboard session only. |
| `logout.post_logout_redirect_uri` | None | Where the provider sends the browser after that sign-out: an absolute URL on the origin of `redirect_uri`, registered at the provider and sent as written, for example `https://gateway.example.com/?signed_out=1`, where the login page says "You have signed out.". `https` (plain `http` only as the `issuer` row allows), with no fragment or user information; another origin stops startup. Without it the provider shows its own signed-out page. |
| `login_throttle.per_ip.requests` | `10` | The sign-in requests one client may send per window, to `/oidc/login`, `/oidc/initiate` and `/oidc/callback` together; at least `1`. See _Throttling_ below. |
| `login_throttle.per_ip.window_secs` | `60` | How long that budget lasts, in seconds: `1` to `3600`. |
| `login_throttle.max_failed_sign_ins` | `10` | Callbacks whose code the provider refused, within `lockout_secs`, that lock the client out of sign-in; at least `2`, so one stale code never does. |
| `login_throttle.lockout_secs` | `900` | How long a lockout lasts, and how long a refused code is counted, in seconds: `1` to `86400`. |

Each OIDC sign-in sets the user's role again from the ID token, in both directions, and there is
no primary administrator: a mapping that sends an unexpected value to `administrator` grants full
management access to every account the provider gives that value, so treat `role_mapping` and
`required_claims` as security-relevant settings. `oidc.json` is read only at startup, so a change
takes effect after a restart.

A value written as `regex:<pattern>` in `required_claims` or `role_mapping.values` is a regular
expression ([Rust `regex` syntax](https://docs.rs/regex/latest/regex/#syntax)) that must match
the whole claim value: `"regex:.*@example\\.com"` matches every address at that domain and not
`x@example.com.attacker.example`. Any other value is matched exactly, so the dots and `+` in an
email address are literal. In JSON a regex backslash is written twice (`\\.`). Matching is
case-sensitive; start the pattern with `(?i)` to ignore case. A pattern that does not compile
stops startup. Match on an email address only when the provider is authoritative for that domain
(it hosts the domain's accounts): a provider that merely verified an address once still vouches
for it after the person has left the organisation.

### How an OIDC sign-in works

| Route | Purpose |
| --- | --- |
| `GET /oidc/login?next=` | Public. Sends the browser to the provider to sign in. `next` is kept only when it is a return target a sign-in may send the browser to (the dashboard root, the CLI authorize path or the new access token form; see [`CAPABILITIES.md`](CAPABILITIES.md#managing-the-gateway)); otherwise the browser lands on `/` |
| `GET`, `POST /oidc/initiate` | Public. The provider's sign-in link (third-party-initiated login): starts a sign-in as `/oidc/login` does |
| `GET /oidc/callback` | Public. The `redirect_uri`: verifies the sign-in and opens a session |
| `POST /oidc/backchannel-logout` | Public, carrying a logout token the provider signed. Ends the sessions of a sign-out at the provider. Served unless `logout.backchannel` is `false` |
| `POST /oidc/logout`, `POST /auth/logout` | Ends the dashboard session, clears its cookie, and answers with the provider's sign-out address when there is one |
| `GET /auth/check` | As in SAML mode |

- **Discovery.** The provider's discovery document, `{issuer}/.well-known/openid-configuration`
  (one trailing `/` of the issuer dropped), is fetched when sign-in first needs it and kept for
  24 hours. Startup tries once in the background and logs the result, so a provider that cannot
  be reached neither stops nor delays startup: only sign-in waits, and `/oidc/login` answers
  `503` with a readable page. Until a document has been fetched, one sign-in fetches it while
  the others wait, and a failed fetch is not tried again for a minute. Once a document has been
  fetched, a refresh that fails keeps the cached one and is retried after a minute. A token
  endpoint or key set that cannot be reached, or a token endpoint that answers `404` or fails
  with a `5xx`, has the document fetched again at the next sign-in, and a key set that a
  back-channel logout cannot fetch has it fetched again at the next sign-in or logout. The
  document must name the configured
  `issuer` exactly and every endpoint in it, `end_session_endpoint` included, must be `https`; when
  it lists `code_challenge_methods_supported` the list must include `S256`, and when it lists
  `token_endpoint_auth_methods_supported` the list must include `token_endpoint_auth_method`.
  While `logout.backchannel` is on and the document does not set `backchannel_logout_supported`
  to `true`, the gateway logs a warning: a sign-out at the provider may not reach it.
- **Egress.** The discovery document, the token endpoint and the JWKS are fetched under the
  Configured egress policy: cloud metadata, loopback and unspecified addresses are refused and
  private networks allowed, on a client pinned to the addresses the host resolved to, with
  redirects refused. Discovery is capped at 64 KiB, the token response at 256 KiB.
- **The flow.** `/oidc/login` sends a fresh `state`, `nonce` and PKCE `S256` challenge, and sets
  a `__Host-oidc_state` cookie (`Secure`, `HttpOnly`, `SameSite=Lax`, 10 minutes) holding the
  `state`. The callback is refused unless the browser presents that cookie for the same
  `state`, compared in constant time, so a callback URL cannot be completed in another browser;
  the refused callback leaves the sign-in waiting for the browser that started it. A browser
  has one such cookie, so of several sign-ins started in it only the most recent can finish.
  Each `state` works once, within 10 minutes; at most 10,000 sign-ins wait at once, and past
  that the one closest to expiry is dropped.
- **The ID token.** The callback exchanges the code at the token endpoint and verifies the ID
  token's signature against the provider's JWKS with an algorithm in `id_token_signing_algs`
  (a key the token names by `kid` and the cached keys lack makes one fresh fetch, at most once a
  minute, so key rotation works; keys are cached for at least a minute and at most 24 hours,
  whatever `max-age` the provider sends, and a failed fetch is not tried again for a minute, as
  for JWT bearer callers in
  [`SOURCE_AUTH.md`](SOURCE_AUTH.md); a token without `kid` matches only a key published without
  one), then `iss` equals the issuer, `aud` includes `client_id` (`azp` must equal it when there
  are several audiences), `exp` has not passed, `nbf`, when present, has been reached, and
  `iat` is not more than 60 seconds ahead (60 seconds of leeway each), `nonce` is this
  sign-in's, `sub` is 1 to 255 bytes (OpenID Connect allows at most 255 ASCII characters), and
  `sid`, when present, is 1 to 255 bytes. The
  gateway does not check `acr`, `amr` or `max_age`, so requiring multi-factor sign-in is the
  provider's job. The session remembers the provider sign-in it came from: the issuer, `sub`,
  `sid` and the ID token, which is used only as the hint of a sign-out at the provider and never
  appears in the log. The ID token, which carries the person's email address and name, is stored
  encrypted under a key derived from the session token, which the gateway never stores (see
  _Signing out of OIDC_).
- **Users.** A user is identified by the provider account, the issuer and `sub` together,
  never by email or username. The first sign-in creates the user, approved at once and never
  the primary administrator, within the appliance user limit. The username is the first of the
  `claims.username` claim, the email and `sub` that no other user has and that is no user's id,
  the user's own included (a claim over 255 bytes is skipped); when every one of them is
  held, the sign-in is refused with `403` (`username_taken`) and no user is created. Every sign-in sets
  the username and role again from the ID token, and the email, first and last name from the
  claims it carries: a claim the token leaves out, or sends blank, keeps the stored value, such
  as one the user set through `PUT /v1/profile`. A user who is not approved is refused even with a valid ID token.
  Deleting an OIDC user keeps a disabled record under their provider account, so their next
  sign-in is refused rather than creating a new user; see
  [Deleting an OIDC or SAML user](#deleting-an-oidc-or-saml-user).
- **Sessions.** When a sign-in changes the user's role, their other sessions end, so other tabs
  and devices sign in again with the new role. When `required_claims` or `role_mapping`
  refuses an existing user, or the user is not approved, all their sessions end, the CLI's
  among them (the `fabric` CLI holds a browser session), and the record is kept as it was.
  Personal access tokens are not touched: a user the provider no longer admits keeps their
  tokens, with the role last stored, until an administrator disables or deletes the user;
  deleting the user ends their sessions and revokes their tokens. The role is set again only at
  a sign-in, so a role change at the provider reaches the gateway at the user's next sign-in, and
  so within `session_max_lifetime_minutes` (twelve hours by default) at most, since no session
  outlasts it; a sign-out at the provider ends their sessions at once through back-channel logout,
  and closes their open dashboard WebSocket at its next keep-alive, within 30 seconds.
- **Sign-in links.** `/oidc/initiate` takes `iss`, `login_hint` and `target_link_uri` from the
  query (`GET`) or a form (`POST`, which the provider's page may submit from another site, so it
  passes no same-origin check and never reads or changes a session), as OpenID Connect Core 1.0
  section 4 describes. `iss` must equal `issuer` exactly, or the link gets a readable `400` page
  (`issuer_mismatch`); it is never used to choose or fetch anything. `login_hint` is passed on to
  the provider when it has at most 256 characters and no control character, and dropped
  otherwise. `target_link_uri` opens a page only when it is an absolute URL on the origin of
  `redirect_uri` with no user information, no backslash or control character, and whose path and
  query, as parsed, start with a single `/`, hold no encoded slash or backslash in the path, fit in
  1,024 characters and are a return target a sign-in may send the browser to (as for `next`); a
  relative `target_link_uri` or any other value opens `/`. Every link starts a fresh sign-in, even
  in a browser with a session.
- **Pages only.** `/oidc/login`, `/oidc/initiate` and `/oidc/callback` answer only a page the
  person opens. A request whose `Sec-Fetch-Dest` header is present and not `document`, such as
  an image or frame another site embeds, and a speculative load the browser marks with a
  `Sec-Purpose` or `Purpose` header naming `prefetch` or `prerender` (which says `document`), get
  a readable `400` page (`not_navigation`, logged at debug level) before they count against the
  sign-in budget, and leave the binding cookie and a sign-in under way as they are, so another
  site cannot spend a visitor's budget or end their sign-in, and a prefetch cannot use up a
  callback. A browser that sends none of these headers is served, and a form the provider's page
  posts to `/oidc/initiate` is a `document`. SAML's `/saml/login` applies the same check (see
  [`saml.json`](#samljson)).
- **Throttling.** Always on, per client (an IPv4 address or an IPv6 /64, taken from
  `X-Forwarded-For` only from `client_ip.trusted_proxies`): `/oidc/login`, `/oidc/initiate` and
  `/oidc/callback` share a budget of 10 requests per minute, and 10 callbacks whose code the
  provider refused (`401`) within 15 minutes lock the client out of all three for 15 minutes; a
  completed sign-in clears the count. `login_throttle` in `oidc.json` changes these numbers, never
  turns the limits off. An unknown `state`, a missing binding cookie or a refused account does
  not count against the lockout, and a request refused as `not_navigation` counts against
  neither limit. A client over either limit gets a `429` page with `Retry-After`. Back-channel
  logout and sign-out are not throttled. Every user behind one address shares that address's
  budget and lockout, and each sign-in spends two requests (the login page or sign-in link, then
  the callback), so raise `login_throttle.per_ip.requests` for a large office that reaches the
  gateway through one NAT address. Behind a load balancer, set `client_ip.trusted_proxies` in
  `gateway.json`, or every caller shares the balancer's budget; startup warns while it is empty.
- **The answer.** On success the callback sets the session cookie and returns the same hand-off
  page as SAML sign-in, with `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. A
  refused sign-in shows a page that does not say why, and the log records a reason code:
  `not_navigation` (at debug level), `issuer_mismatch`, `state_unknown`, `binding_mismatch`, `code_missing`, `access_denied`, `exchange_failed`,
  `id_token_invalid`, `claim_not_allowed`, `role_unmapped`, `user_disabled`, `username_taken`,
  `user_limit`, `op_unavailable`, `server_error` or `throttled`. No token, code, secret or claim value is
  logged, and the provider's `error_description` is never shown.

| Callback outcome | Status |
| --- | --- |
| Unknown or expired `state`, no binding cookie for it, or neither a code nor an error | `400` |
| The provider refused the code (`invalid_grant`) | `401` |
| The provider declined the sign-in, `required_claims` or `role_mapping` refused the account, the user is not approved, other users hold every username the account could have, or the user limit is reached | `403` |
| The ID token did not verify | `502` |
| The provider, its token endpoint or its keys could not be reached | `503` |
| Any other token endpoint error, such as `invalid_client` | `500` |

A sign-in raises the same `user.created`, `user.updated` and `user.login` events as a SAML
sign-in, with `LOGIN_METHOD` `oidc`, and a refused one raises `user.login_failed`
([`docs/INTEGRATIONS.md`](INTEGRATIONS.md#sign-in-events)).

### Signing out of OIDC

- **Signing out of the dashboard (RP-initiated logout).** `POST /auth/logout` and
  `POST /oidc/logout` read the session without extending it, end it and clear its cookie, and
  answer `200` with `Cache-Control: no-store`. A session record keeps the ID token of its
  sign-in, used only as this `id_token_hint`, until the session ends, encrypted under a key
  derived from the session token, which the gateway never stores (the record holds only its
  hash): AES-256-GCM with a random nonce, under a key HKDF-SHA256 derives from the token, bound
  to the record and the provider account so it opens nowhere else. Whoever holds the session
  token (the browser, or the `fabric` CLI it was handed to) and a copy of the record can open it;
  the record alone cannot. A sign-out opens it with the session token the request carries (the
  bearer token or the session cookie). One that does not open, such as an altered record, is
  logged as a warning without either token, and the sign-out still ends the session and goes to
  the provider with `client_id` but no `id_token_hint`. A session stored by an earlier version,
  which kept the ID token in clear, loads without it and signs out without the hint; startup
  writes every such session back without it, so it stays signed in. A backup of the session
  storage taken before the upgrade still holds those ID tokens in clear.
  When the session came from
  a sign-in at the configured `issuer`, `logout.rp_initiated` is on and the discovery document
  publishes an `end_session_endpoint`, the answer is
  `{"end_session_url": "..."}`: that endpoint with `id_token_hint` (the session's ID token,
  which providers accept even after it has expired), `client_id`, `post_logout_redirect_uri`
  when it is set, and a random `state` that is not checked. The dashboard sends the browser
  there when the person signs out, and never when a session times out, so a timed-out tab does
  not sign the person out of the provider. Otherwise, and for a session that is missing or has
  expired, or when the provider cannot be reached, the answer is `{}` and the sign-out is local.
- **Signing out at the provider (back-channel logout).** The provider posts a form with a
  `logout_token` (OpenID Connect Back-Channel Logout 1.0), server to server and without
  cookies, to `/oidc/backchannel-logout`. The body is capped at 16 KiB. The token is checked
  like an ID token (an algorithm in `id_token_signing_algs`, its `kid`, the signature, `iss`,
  `aud`, `azp`, `exp`, which must be present, and `nbf` when present), then: a `typ` header,
  when present, is `logout+jwt` with or without `application/` in any case; `iat` is present and not more than 60
  seconds ahead; `events` holds the member
  `http://schemas.openid.net/event/backchannel-logout` as an object; there is no `nonce`, so an
  ID token is never accepted as a logout token; `sub` or `sid` is present (each 1 to 255
  bytes); and the `jti`, 1 to 255 bytes, has not been used before. The `jti` is recorded only once every
  other check has passed, until the token would no longer be accepted, at most 10,000 at once,
  and the sessions the token names are then ended even if the provider drops the connection.
  A token with `sid` ends the sessions of that provider session (with `sub` too, only that
  account's, including its sessions whose ID token had no `sid`); a token with only `sub` ends
  every session of the account. The answer is `200` with `{}`, also when no session matched,
  since a logout may be sent again; `400` with `{"error":"invalid_request"}` for a request that
  does not verify, with the failed check in the log; `400` with `{"error":"logout_failed"}`
  when a session could not be deleted, which leaves the token usable again; and `503` with
  `{"error":"temporarily_unavailable"}` when the discovery document or the keys cannot be
  fetched, when the token names a key published since the keys were last fetched for an unknown
  `kid` (within a minute), or on an instance that is not the ready Active one. Every answer is
  `Cache-Control: no-store`. It ends dashboard sessions, the CLI's included (a dashboard WebSocket
  opened with an ended session is closed within 30 seconds, at its next keep-alive), and no personal
  access token. Sessions live in one gateway instance, so the provider must reach the Active
  one.

### Switching a gateway to OIDC

- Passkey and SAML users stay stored when `auth_mode` becomes `oidc`, the primary administrator
  included. They cannot sign in to the dashboard, and an account at the provider is never linked
  to them, even with the same username or email: its first sign-in creates a new user. Their
  personal access tokens keep working, so disable the users who should no longer have access.
- A gateway in OIDC mode accepts only dashboard sessions from a sign-in at the configured
  `issuer`. A passkey or SAML session from before the switch, or one from an earlier provider, is
  refused, since this provider's role mapping never set its role, and its user signs in again.
- OIDC mode has no primary administrator. When no account at the provider maps to
  `administrator`, nobody can administer the dashboard until the mapping or the provider's
  claims change.
- An exact email in `required_claims` admits those accounts only; it names no tenant unless the
  provider is authoritative for the domain. Add `"email_verified": [true]` beside any entry or
  mapping on `email` at a provider where people can set their own address.
- The kept record of a deleted user is matched by its exact issuer and `sub`, or by its SAML
  user ID. After the `issuer`, the SAML `user_id` mapping or `auth_mode` changes, a deleted
  person's next sign-in finds no record and creates a new approved user, so disable deleted
  users by hand before the change. A user deleted before kept records existed has no record
  left either: disable such a user if they signed in again.

### Deleting an OIDC or SAML user

`DELETE /v1/users/{user_id}` removes a user who signs in with a passkey. A user who signs in
with an OIDC or SAML account is not removed: with no record, the next sign-in would create a new
approved user with the mapped role. The record is kept `Disabled` and marked deleted, so that
sign-in is refused like any disabled user's (`403`, no reason shown; `user_disabled` in the OIDC
log, and `user.login_failed` with failure reason `not_approved`).

The endpoint answers `200` with `{"outcome": "removed"}` for a user whose record is gone and
`{"outcome": "disabled"}` for a kept record, a repeat delete of one included. It answers `404`
for an unknown user, and `403` for the primary administrator and for administrators, who are
demoted before they can be deleted.

- **Cleared:** first and last name, email, department, job title, avatar link and passkeys.
  The username becomes the user id, releasing the old one, and the role goes back to `user`.
- **Kept:** the user id, the created and last sign-in times, the user's notifications and
  personal settings (both are stored by user id, so a restored user gets them back), and
  the provider account the sign-in matches on: the OIDC issuer and `sub`, or the SAML user ID.
  The user API returns that account as `oidc` or `saml_id` on a kept record only, and keeps
  returning it after a restore until the user's next sign-in gives the record a username again,
  so an administrator knows whose sign-in restoring it allows. It also returns
  `sign_in_method` for every user, before and after delete: `oidc` for a user with an OIDC
  account, `saml` for one with a SAML user ID and no OIDC account, and `passkey` otherwise; it
  names the kind of account and nothing more. `deleted` is `true` on a kept record until it is
  restored and `false` for every other user, a user who is only disabled included.
- **Every delete:** the user's sessions end, their personal access tokens are revoked (see
  [`ACCESS_TOKENS.md`](ACCESS_TOKENS.md#token-contract)), and their uploaded avatar files are
  removed; the shared default avatar never is, and only files directly in the avatars directory
  that the record names or that carry the user id are. A file that cannot be removed is logged
  and does not stop the delete. The delete is logged on the `audit` target as `user.deleted`
  with the caller, the outcome and the number of tokens revoked. The `user.deleted` integration
  event fires for the call that changed the record, decided while the user lock is held, so two
  concurrent deletes fire it once and a repeat delete of a kept record fires nothing.
- **User limit:** a kept record does not count toward the `users` limit. Restoring it gives it
  a seat back, so a restore answers `403` when the limit is reached.
- **Signing in again:** an administrator restores the record: `PUT /v1/users/{user_id}` with
  `"status": "approved"` and `"restore": true`. An approval without `restore` is refused with
  `409` and `{"error": "user_deleted", "message": "This user was deleted. Reload the page to
  restore them."}`, and changes nothing, so an administrator working from a page loaded before
  the delete cannot bring the user back unseen; the refusal is logged on the `audit` target as
  `user.update_refused` with reason `user_deleted`. The check is made under the user lock, so a
  delete that lands while the approval runs refuses it too. `restore` changes nothing on a
  record that is not deleted, and any other status leaves a kept record deleted. A restore
  revokes any access token still bound to the user and ends their earlier sessions, and raises
  `user.approved` once (without the welcome notification, also for a kept record set to `new`
  first) beside `user.updated`. The next sign-in is
  the same user, with the role set from the claim or attribute mapping again; a role set in the
  kept record lasts only until then.
- Updates, deletes and sign-ins of users take one lock, so an administrator's change and a
  sign-in cannot write over each other, and a sign-in that a delete overtakes does not bring
  the record back.
- **Profile:** a kept record takes no profile data. The user's own profile update
  (`PUT /v1/profile`) that a delete overtakes answers `404` and writes nothing, and an
  administrator's update of a kept record sets its role and status but not its profile fields,
  unless the same update restores it.
- No action removes a kept record, because removing it lets the account sign in again as a new
  user. A deleted SAML user's kept record holds their SAML user ID, often an email address, with
  no end date, which an erasure request must account for. To answer an erasure request, disable
  the account at the provider first, then delete the record's file from `_storage/` and restart
  the gateway or reload its configuration.
- **Upgrading:** before this release, deleting a SAML user removed the record, so the user was
  created again, approved, at their next sign-in, and the personal access tokens they created
  were not revoked. Delete such users again and review their access tokens.

The dashboard shows the provider account on a kept record in the Users list, its detail view and
the Edit User page. For a user whose `sign_in_method` is `oidc` or `saml` the delete confirm step
shows a notice, naming that method, that the record is kept, and the success message follows the
outcome the delete returns. The Edit User page says a record is deleted only while `deleted` is
`true`, and saving it with Approved sends `restore` only for a record that was deleted when the
page loaded it; the Users list's Approve and the Notifications page never send it, and show the
`409` message when the user was deleted meanwhile.

### Registering the gateway at the provider

| Provider setting | Value |
| --- | --- |
| Client type | Confidential (a web application with a client secret) |
| Redirect URI | The `redirect_uri` in `oidc.json`, for example `https://gateway.example.com/api/oidc/callback` |
| Grant | Authorization code, with PKCE `S256` |
| Client authentication | `client_secret_basic` (the default) or `client_secret_post`, as `token_endpoint_auth_method` says |
| ID token signing | An algorithm in `id_token_signing_algs` (`ES256` by default) |
| Claims in the ID token | The role claim, every claim in `required_claims`, and the profile claims, with `sid` for a sign-out at the provider to end only that provider session. The gateway reads the ID token only, never userinfo |
| Initiate login URI (`initiate_login_uri`) | `https://<gateway>/api/oidc/initiate`, for a provider portal that links people into the dashboard |
| Back-channel logout URI (`backchannel_logout_uri`) | `https://<gateway>/api/oidc/backchannel-logout`, reachable from the provider's servers through any firewall in front of the gateway. Leave it out when `logout.backchannel` is `false` |
| Back-channel logout session required (`backchannel_logout_session_required`) | `true` when the provider puts `sid` in its ID tokens and logout tokens; without `sid`, a sign-out at the provider ends every session of the account |
| Post-logout redirect URIs (`post_logout_redirect_uris`) | `logout.post_logout_redirect_uri`, exactly as written, when it is set |

A debug build also accepts plain `http` for `issuer`, `redirect_uri` and the provider's endpoints
when the host is `localhost` or a loopback address, for a provider running on the same machine. A
release build refuses it. Outbound requests to loopback are still refused, so the debug build
also needs `AG_TEST_MODE=true` and the provider's origin in `AG_BDD_EGRESS_ALLOWLIST`.

## `x402.json`

`x402.json` configures payment networks, assets, and facilitator behaviour for the x402
protocol.

`transaction_storage` controls where the x402 transactions recorded earlier are kept. When
present, they are read from `filesystem_path` (default `_storage/x402-transactions`) instead of
`[storage_paths].x402_transactions`, and `retention_days` (default 7) sets how long the daily
cleanup keeps them. The cleanup deletes only a final record last updated before that window: one
whose settlement is completed, failed or refunded, or, with no settlement, whose verification
failed. A record whose settlement is pending, processing or awaiting a remote or external
facilitator is never deleted. If `x402.json` fails to parse, the gateway logs a warning and loads
no transactions. Other `transaction_storage` keys, and `settlement_storage`, are ignored.

x402 transactions recorded before the upgrade are kept as they are and stay readable through the
admin API. Nothing writes a new one or settles, retries or recovers them, and only a
settlement-complete from a transaction's own facilitator gateway completes one whose settlement is
still in progress (see [FABRIC.md](FABRIC.md)). The daily cleanup deletes only final records, so an
unsettled record stays on disk until an operator deletes it with `DELETE /api/admin/x402/transactions/{id}`,
which deletes a record at any stage. `facilitator_private_keys` is ignored
and dropped when `x402.json` loads, with a warning: remove it from the file. A surface cannot charge through
local x402; see [Surface payment policy](#surface-payment-policy).

`test-endpoints.json` (`[config_files].test_endpoints`) fed the unauthenticated x402 test
endpoints. Those endpoints are not served, whatever `facilitator_mode.enable_test_endpoints`
says, so the file is not read. Nor is `x402-proxy.json` (`[config_files].x402_proxy`), which
held the networks and wallets of the removed MPP auto-pay; a wallet's `private_key` in an old
copy of the file is never loaded, and the file can be deleted.

A network entry pointing at mainnet moves real value. Protocol behaviour is in
[`PROTOCOLS.md`](PROTOCOLS.md).

## `metrics.json`

Telemetry export. Three independent sinks, each with its own `enabled` flag.

| Sink | Controls |
| --- | --- |
| `opentelemetry` | Endpoint, service name, environment, and separate `traces`, `metrics`, and `logs` blocks |
| `cloudwatch` | Region, namespace, and dimensions |
| Remaining keys | Local metric collection and retention |

`opentelemetry.traces.sample_rate` is a fraction, so `0.1` records one span in ten.
`opentelemetry.logs.targets` lists the log targets exported over OTLP: an exact target,
such as `policy_audit`, or a module path, such as `agent_gateway`, which also covers
`agent_gateway::proxy::handler`. `"*"`, the default, exports every target. Exported log
records carry the level set by `[logging] level` in `config.toml` and the same
[redaction](#log-redaction) as local logs. The list is applied at startup and again
whenever the OpenTelemetry settings are saved from the dashboard.
`opentelemetry.traces.record_caller_identity` adds `caller.auth_method`,
`caller.principal`, and `caller.did` to the root HTTP span. It is off by default because
those values identify the caller; turning it on puts caller identity into your tracing
backend. See [`OBSERVABILITY.md`](OBSERVABILITY.md).

## `agent_surface_templates/`

Every `*.json` file in the directory is seeded into the template store at boot and marked
`builtin: true`, which stops the API deleting or overwriting it. Files with any other
extension are ignored. The storage filename comes from the template's `id` field, not
from the source filename, so two files sharing an `id` collide and only the last one
seeded survives.

Full loading rules are in
[`config/examples/agent_surface_templates/README.md`](../config/examples/agent_surface_templates/README.md).

## Surface payment policy

A surface charges for requests through `target.payment_policy` (or a variant's
`overrides.target.payment_policy`). The only supported policy delegates payment to a
payment surface on a connected agent-pay gateway, which owns the price, the payment methods,
verification and settlement. This gateway decides whether a request is chargeable, and
agent-pay takes the payment; see [Taking the payment](#taking-the-payment).

```json
"payment_policy": {
  "type": "agent_pay",
  "payment_gateway_id": "<payment gateway id>",
  "payment_surface_id": "<payment surface id>[$<alias>]",
  "mcp_payment_triggers": { "mode": "match", "patterns": ["^premium_"] },
  "a2a_method_filters": [{ "method": "message/send", "message_patterns": [] }],
  "require_all": false,
  "timeout_ms": 15000,
  "share_payer_email": false
}
```

| Field | Default | Behaviour |
| --- | --- | --- |
| `payment_gateway_id` | required | A payment gateway (a Remote gateway with `role: "payment"`, see [Payment gateways](#payment-gateways)), whichever side opened the connection, the caller's tenant and token scope may reference |
| `payment_surface_id` | required | The payment surface on that gateway. `payment_channel_id` is read as an alias. A `$alias` suffix names one of its variants. |
| `mcp_payment_triggers` | none, which charges every `tools/call` | Which MCP `tools/call` requests are chargeable: `all`, `match` or `exclude` with regex `patterns`. The patterns are checked on save. Blank patterns are ignored. A policy with no triggers, and a stored `match` with no non-blank pattern, charge every `tools/call`; saving a `match` with no non-blank pattern is refused with `400`, code `invalid_payment_policy`. |
| `a2a_method_filters` | none, which charges `message/send` and `message/stream` | Which A2A methods, and optionally which messages, are chargeable. Each entry has a `method` and optional `message_patterns`: plain text, matched case-sensitively and exactly against the text parts of the message joined by single spaces, never as a regular expression, so any text is accepted. Blank patterns are ignored, and an entry with no non-blank `message_patterns` charges every message of its method. A policy with no filter, an empty list or only entries without a method charges `message/send` and `message/stream` (in either spelling). |
| `require_all` | `false` | Charge every request, whatever the triggers say. An MCP notification (a `notifications/…` method without an `id`) or a client's answer to a request from the MCP server is not a request and is never charged; any other method sent without an `id`, such as a `tools/call`, is not exempt |
| `timeout_ms` | `15000` | How long to wait for agent-pay; 1000 to 120000. A card or wallet charge goes over the fabric and then to the provider and often takes several seconds: below 5000 the gateway can stop waiting after the payment was taken and answer `payment_unconfirmed` (the caller then repeats the same request with the same credential within agent-pay's 120-second replay window). The dashboard warns below 5000. |
| `share_payer_email` | `false` | Send the caller's email to agent-pay, which pseudonymises it |
| `manifest_snapshot` | server-written | The payment surface's Payment Manifest as last fetched |

Every save (create, update, merge `PATCH`, and every variant operation) checks each
`agent_pay` policy and fetches the payment surface's manifest over the fabric:

- A manifest that is missing or offers no payment point refuses the save with `400`, code
  `payment_manifest_invalid`. A malformed policy or an unusable gateway, including a peer that
  is not a payment gateway, is `400`, code `invalid_payment_policy`.
- A Managed Agent or Transit Point route (base or variant) to `fabric://<payment gateway>/…` is
  `400`, code `fabric_route_to_payment_gateway`: a payment gateway takes payments only.
- The manifest is fetched afresh on every save, never taken from the one-minute cache, and
  replaces `manifest_snapshot`; a value sent by the client is discarded.
- When the payment gateway cannot be reached, the save goes ahead and the response carries
  `"warnings": [{"code": "payment_unverified", "message": "..."}]` beside the saved record. A
  policy that names the same payment gateway and payment surface as the stored one keeps the
  snapshot already verified, so an edit made while agent-pay is down loses neither the price in
  `input.payment` and the payment request nor the check below; a policy with no verified snapshot
  is saved without one.
- A surface that uses A2A, `jwt_bearer` source authentication on `Authorization` and an
  agent-pay payment surface that takes only MPP is refused with `400`, since MPP's
  `Authorization: Payment` credential cannot be sent beside a Bearer token.

A minute after startup, once its fabric listeners have connected, and every 15 minutes after
that, on an Active node, the gateway re-fetches each referenced manifest and
stores a change in what it offers (the price, the payment points and the variants; the signed
`credential` agent-pay attaches to every answer and a label do not count) or in its points'
labels or logos, so a snapshot taken before agent-pay renamed a point or gave it a logo shows the
change, logging how the price or payment points drifted. A manifest unchanged in both stores nothing and reloads nothing. A manifest
that cannot be fetched leaves the snapshot as it was. A snapshot that would make the surface fail
the check above, such as a payment surface that has become MPP-only, is not stored, and a warning
says so. Only the snapshots are written, and only while the stored surface is the one that was
read: an edit made through the API in the meantime is never overwritten, and the refresh waits for
a save in progress. A save and a delete wait for each other and for a refresh in the same way.
`GET /v1/payment-gateways/{id}/surfaces/{surface_id}/payment-manifest` (permission
`payment_gateways.view`, same tenant scoping as the gateway routes) returns `{gateway_id, surface_id, manifest}`
for a payment surface; a payable manifest is reused for a minute, and `?force_refresh=true` skips
that cache, but one manifest is forced at most once every 10 seconds: inside that time the cached
manifest is served with `"refresh_throttled": true`. A missing payment surface or a manifest with
no payment point is never reused, so fixing the payment surface takes effect on the next request.
At most 4 requests wait on payment gateways at once; the others are answered `429`
`payment_manifest_busy`. It answers `404` `gateway_not_found` or `payment_manifest_not_found`,
`502` `payment_manifest_rejected`, or `503` `payment_gateway_unavailable`.

Each payment point may name its logo, `logo: {id, media_type, sha256}`, and agent-pay sends the
logo's bytes beside the manifest. Every fetch keeps the logos that the manifest references, that
hash to their `sha256`, and that are SVG of at most 32 KiB with no script, event handler, embedded
document or image, entity, doctype, stylesheet import or reference outside the document; anything
else is dropped with a warning and never fails the fetch. Kept logos are stored by hash under
`<storage>/payment_logos/`, at most 1,024 of them (a new logo past that is not stored and is shown
as a generic icon); the 15-minute refresh deletes a logo that no stored manifest snapshot
references and that was written over an hour ago. They are served by
`GET /v1/gateways/payment-logos/{sha256}` (permission `payment_gateways.view`, like the manifest) as `image/svg+xml` with `X-Content-Type-Options: nosniff` and
`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox`; a name that is
not a lowercase hex SHA-256, or a stored file that no longer hashes to it, is `404`.

### Payment gateways

A remote gateway record carries `role`: `peer` (the default) or `payment`. Only a payment gateway
takes payments: an `agent_pay` policy must name one, the payment gate refuses a request with `503`
when the gateway it names is no longer one, and `GET /v1/gateways/payment-providers` lists only
active payment gateways that expose a payment surface. A payment gateway is never a `fabric://`
route. Payment gateways have their own routes and permissions (`/v1/payment-gateways/*`,
`payment_gateways.*`, see [RBAC](RBAC.md#gateways-and-payment-gateways)); `/v1/gateways/*`
neither lists them nor acts on them.

- Adding a payment gateway needs the `agent_pay_delegation` feature flag (Settings › System ›
  Feature Flags, default off, read from the system settings,
  [`agent_pay_flag.rs`](../src/gateways/agent_pay_flag.rs)). While it is off,
  `POST /v1/payment-gateways/connect-via-oob` and `POST /v1/gateways/{id}/payment-role` answer
  `403`; payment gateways already connected keep taking payments and every read route still
  works. The dashboard hides its agent-pay UI while it is off, except the Payments page, which
  needs only `payments.view`. A user's own settings cannot
  override this flag, `policy_input_capture` or `published_credential_contexts` (see
  [Credential contexts](TRUST_AGENT_SIGNING.md#credential-contexts))
  ([`SYSTEM_ONLY_FLAGS`](../src/storage/settings_store.rs)). At startup the gateway turns it on
  when a payment gateway already exists and the flag has not been set either way, so an upgrade
  never hides a payment gateway that is taking payments.
- `POST /v1/payment-gateways/connect-via-oob` connects to an agent-pay connection point with the
  same body as `POST /v1/gateways/connect-via-oob`, except `await_mediator_access`, which it refuses with `400`, and creates a payment gateway whose exposure is
  `none`. agent-pay's administrator approves every connection, so the gateway stays
  `awaiting-approval` until then. A link already connected as a peer is `409`.
- `GET /v1/payment-gateways/{id}/info` asks agent-pay for its `gateway-info` summary
  (`{info_version, role, protocols, payment_methods, payable_count, units}`, built from the payment
  surfaces exposed to this gateway only). It answers `503` while agent-pay cannot be reached and
  `502` when the peer answers but does not say it is a payment gateway.
- `POST /v1/gateways/{id}/payment-role` turns a connected peer into a payment gateway and sets its
  exposure to `none`; `409` while a surface routes to it over `fabric://`.
- Disabling (`PUT` with `status: "disabled"`) or deleting any remote gateway is `409` while a
  surface's `agent_pay` policy names it or it holds payments that are not settled yet, and `503`
  for a payment gateway while the payments ledger is not available to tell
  ([`usage.rs`](../src/gateways/usage.rs)).
- Payment gateways count toward their own appliance limit, `connections.paymentgateways` in
  `limits.json`, and peers toward `connections.gateways`; both count toward the `connections`
  total. Connecting and turning a peer into a payment gateway are refused with `403` at the limit.
- At startup every peer that an `agent_pay` policy of a surface it may serve names (a surface of
  the peer's tenant, or any surface for an appliance-wide peer) becomes a payment gateway with
  exposure `none`, as `payment-role` makes one, so surfaces that already charge keep charging and
  agent-pay no longer reaches local surfaces. A migrated gateway answers `404` on
  `/v1/gateways/*`, and there is no way back to a peer.
- The migration leaves a peer that a surface routes to over `fabric://` a peer, since
  `payment-role` refuses it too, and logs a warning naming it. The surfaces charging through it
  answer every chargeable request with `503 payment_unavailable` until it is a payment gateway.
  Startup turns `agent_pay_delegation` on (unless an operator set it) so that it can be: point
  those `fabric://` routes at another gateway, then use it as a payment gateway (Connections ›
  Gateways › **Use as payment gateway**, or `POST /v1/gateways/{id}/payment-role`).

### Taking the payment

A request is chargeable when `require_all` is set, or when it matches the triggers: an MCP
`tools/call` whose tool matches `mcp_payment_triggers`, an A2A request whose method (and message)
matches `a2a_method_filters` (a body the filters cannot be read from is charged), and every
request on a surface of any other protocol. A policy that names no trigger for its protocol
charges that protocol's default operations (every `tools/call`; `message/send` and
`message/stream`), so no trigger configuration never means free. A `GET` or `HEAD` for a
discovery path, one that ends in `/discovery`, `/agent.json`, `/agent-card.json`,
`/.well-known/agent.json`, `/.well-known/agent-card.json`, `/.well-known/agent-card` or
`/.well-known/ucp`, is never charged. A request that is not chargeable makes no call to
agent-pay.

A JSON-RPC batch is charged once when any of its messages is, and its payment credential is
read from, and removed from, every message. A batch is refused with `400`, error `-32600`,
before any call to agent-pay on an MCP, A2A or AP2 surface that would charge it; MCP admission
refuses a batch earlier still, so only an A2A surface with validation `off` reaches the gate.

A chargeable request is charged last, immediately before it is forwarded: after gateway and
surface policy, MCP tool policies and gating, consent preparation, target authentication and
credential delegation, after the Target's circuit breaker is found closed, and, on an MCP proxy or
A2A proxy Target, after the proxy is found and the request has been checked against it: an A2A
proxy serves only `message/send` with a message that has text, and an MCP proxy needs a readable
spec and base URL, a known method and, for `tools/call`, a tool its spec defines. That holds on the
direct Access Point, on a `fabric://` Target, on an MCP proxy or A2A proxy Target, and on Fabric
receive, so a request refused for any of those reasons is never charged. A request that fails
after it was charged, such as an upstream error, a response refused by response policy or a tool
the proxy does not have, still carries its receipt.

The gateway sends the payment surface a `forward-request` whose body is only
`{"kind":"payment_request","protocol":"mcp|a2a|http","resource":"<tool, method or path>","caller_surface_id":"..."}`,
never the caller's payload. `resource` and the forwarded `path` are the request path without its
query string. The only headers sent are the payment credential (the x402 credential as
`PAYMENT-SIGNATURE`, an MPP credential as `authorization: Payment ...`), `content-type`, a
`traceparent` for the egress trace, and the caller's `x-request-id`.

The credential is read from the `PAYMENT-SIGNATURE` header (or the configured x402 header),
`Authorization: Payment ...` (the scheme in any case), or the request body: on an MCP `tools/call`
the `payment_signature` (x402) or `payment_credential` (MPP) argument, and on any JSON-RPC
request `_meta["org.paymentauth/credential"]` at the message root or in `params._meta`, or A2A
`params.metadata` or `params.message.metadata`. Whichever way it arrives, it is removed from the
request before the request is forwarded, whether or not the request is chargeable. A top-level
`payment_context` carries the following, and its `principal_chain` and `payer_identity` are the
only facts about the caller that agent-pay receives:

- `principal_chain`, only when the client supplied one in MCP
  `_meta["org.paymentauth/payment_context"]` or A2A `metadata["org.paymentauth/payment_context"]`
  and this gateway verified the caller's agent DID and the chain ends at it; a chain from a caller
  that is not a verified agent, however it authenticated, is dropped. The gateway never builds one.
- `payer_identity`: `did` when the caller's identity binding was verified and no chain is sent,
  since agent-pay takes the payer from the chain's root; `jwt_claims` with `iss`, `tid` and
  `oid` (or `sub`) from the source-auth token; `email` only with `share_payer_email`.
- `intent`: `merchant` (this surface id), `resource_id`, and `amount` / `currency` from the
  manifest snapshot.
- `correlation`: `idempotency_key`, only when a credential is presented: the hex SHA-256 of the
  surface id, the payment surface id, a digest of the request and the credential, each followed by
  a newline except the credential. The digest covers the HTTP method, the path and query as
  received, the surface variant and the body without any credential. A JSON-RPC body counts only
  through its `method` and `params`, with object keys in sorted order and without the caller's
  identity binding and identity credential (in MCP `_meta` or A2A message `metadata`), so a retry
  under a new JSON-RPC `id`, or with a newly signed agent presentation, is the same request while
  another tool, other arguments or another path is not;
  any other body counts as its bytes. `thid` (the egress trace id) and `trace_context` (the
  `traceparent`) complete it. The audit trail, the ledger and the credentials this gateway issues
  carry its own trace id, never the egress one.

A payment buys one forwarded request. This gateway claims the idempotency key of a paid answer
and holds the claim until the request is dispatched to the Target, the proxy or the fabric peer;
a request that fails or is cancelled before that gives the claim up, so the client can retry the
same request with the same credential and agent-pay, which replays its paid answer for 120
seconds, answers it again without charging twice. When agent-pay answers a credential and request
as paid and a request was already dispatched for the same key in the last 10 minutes (100,000 keys
per process, the oldest forgotten first), it does not forward again: it asks agent-pay for a
fresh challenge and answers as for an unpaid request, `402` with reason `payment_already_used`
(HTTP `error`, JSON-RPC `data.failure.reason`), recorded as rejected. That holds when agent-pay
replays a stored paid answer for a retry, and after a dispatch that failed, so a client whose
dispatch failed pays again. When another request holds the claim, the answer is `409`
`payment_in_progress`, to be retried (see below). The claims are kept per gateway process, so
"exactly one forward" holds per process: a second gateway replica, or this one restarted, inside
agent-pay's 120-second replay window has no memory of a key and forwards a second request for
it. Continuation evidence carried by a modern MCP consent round is not a payment and is
unaffected.

The wait is `timeout_ms`, capped by the caller's deadline on Fabric receive; a deadline with less
than a second left is refused with `504` without a call. Nothing is retried automatically. After 5
consecutive transport failures to one payment gateway, requests on every surface using it are
answered at once with `503 payment_unavailable` and `Retry-After` for 30 seconds. After that
time exactly one request at a time is let through to find out whether agent-pay is back, and the
others stay refused with `Retry-After: 1`; the probe's success closes the breaker, its failure
opens it again, and a probe cut short by the caller's deadline hands the probe to the next
request. A wait cut short by a caller's own deadline, that is a peer deadline shorter than the
wait, says nothing about agent-pay and neither counts as a failure nor resets the count. An
answer over 64 KiB of body or 16 KiB of headers is refused with `502`.

An answer that does not say whether the payment was taken, because agent-pay did not answer
in time, answered with something unusable (too large, no usable receipt, an unexpected message
or an unrecognised `202`), or failed with a `503` or other `5xx` after the request carried a
credential, is `payment_unconfirmed`. It carries `Retry-After: 2` and tells the client to
retry the same request with the same credential within the replay window of 120 seconds: HTTP
`{"error":"payment_unconfirmed","detail","retry_same_request":true,"retry_after":2,"replay_window_secs":120}`
with status `504`, `502` or `503`, and for JSON-RPC callers error `-32603` with `data
{httpStatus, error: "payment_unconfirmed", detail, retryAfter, replayWindowSecs}`. After the
window the credential is gone and the money, if it was taken, has to be reconciled with the
payment gateway. It is recorded with the ledger outcome `unconfirmed`, the audit stage
`unconfirmed`, the integration event `payment.unconfirmed` and the metric outcome
`unconfirmed`. Nothing is `unconfirmed` when no credential was presented, when no request
reached agent-pay (the breaker is open, the caller's deadline is too short, the policy is
misconfigured, the gateway is not connected) or when agent-pay answered a `503
idempotency_store_full`: those are `unavailable`. A call that made no request to agent-pay adds
to the outcome counter but records no latency sample.

| agent-pay answers | HTTP caller | MCP or A2A (JSON-RPC) caller |
| --- | --- | --- |
| `200` with `Payment-Receipt` | Forwarded; the receipt is returned as `PAYMENT-RESPONSE` for an x402 credential or `Payment-Receipt` for MPP, with agent-pay's `cache-control` | Forwarded; also `result._meta["org.paymentauth/receipt"]` (MCP) or `metadata["org.paymentauth/receipt"]` of the message or task that is the A2A result (A2A 0.3) or sits inside the `message`, `task`, `statusUpdate` or `artifactUpdate` wrapper of a 1.0 result, never on the wrapper. Only a buffered JSON or event-stream body of known size carries it; a streamed body carries the headers only. |
| `402` challenge, or problem `payment-expired` | `402` with the `payment-required`, `www-authenticate`, `retry-after` and `content-type` headers and the body | `402`, error `1001` (`-32042` on the legacy MCP revision) with `data {httpStatus, challenges[], x402?}` |
| `400 invalid_payment`, or `402` problem `verification-failed`, `malformed-credential`, `invalid-challenge`, `invalid-payload`, `payment-action-required` or `session/*` | `402` with any fresh challenge headers | `402`, error `1002` (`-32043` on the legacy MCP revision) with `data.failure {reason, detail}` and the fresh challenge |
| `202 held_for_oversight` | `202 {"status","case_id","reason"}` | `200`, error `1003` with `data {httpStatus: 202, case_id, reason}` |
| `403` `rejected_by_oversight` or `delegated_mandate_denied`, `409` `idempotency_key_conflict`, `410` | The same status, `{"error": "<reason>"}`; `410` is `payment_session_gone` | Same status, error `1002` (`-32043` on the legacy MCP revision) with `data.failure.reason` |
| `409` `idempotency_key_in_use` (also when another request holds this gateway's claim) | `409 {"error":"payment_in_progress","retry_same_request":true}` with `Retry-After` (1 unless agent-pay sent one) | `409`, error `-32603` with `data {httpStatus: 409, error: "payment_in_progress", retryAfter}`; recorded as `unconfirmed` |
| any other `403` (exposure, gateway authorization, source authentication, policy) | `502 {"error":"payment_unavailable","detail"}`, as a configuration problem, not a refused payment | Same status, error `-32603` with `data.error = "payment_unavailable"` |
| `429` | `429 {"error":"rate_limited"}` with `retry-after` | `429`, error `-32603` with `data.retryAfter` |
| `404`, an answer that was refused before it took anything, open breaker | `502` / `503 {"error":"payment_unavailable","detail"}` | Same status, error `-32603` with `data.error = "payment_unavailable"` |
| no answer in time, an unusable answer, `503` or other `5xx` after a credential was presented | `504` / `502` / `503 {"error":"payment_unconfirmed",...}` with `Retry-After: 2` | Same status, error `-32603` with `data.error = "payment_unconfirmed"` |

Legacy MCP callers (requests with no MCP protocol version) are answered with the
`-32042` and `-32043` codes of the MPP MCP transport; modern MCP and A2A callers are answered
with `1001`, `1002` and `1003`. On the legacy MCP SSE transport the answer is delivered to the
client on its event stream, like any other response.

Every refusal carries `cache-control: no-store`. A modern MCP request whose consent continuation
already holds a payment is not charged again on a later round. Each call is audited, counted and
recorded in the payments ledger (`GET /api/admin/payments`, see [`RBAC.md`](RBAC.md)); an
access-grant credential is issued only for a paid request. An audit event or credential names
the rail of the credential the caller presented, else the only rail the manifest offers, else
`x402`; the ledger and the integration events leave it empty when it is not known. The audit
payer is the verified agent DID, or a peppered hash of the authenticated principal, which changes
at every restart unless `AG_IDENTITY_HASH_PEPPER` is set.

The ledger outcome is `paid`, `challenge`, `held`, `rejected`, `unconfirmed` or `unavailable`.
The ledger keeps its newest 50,000 rows in memory, which is what `GET /api/admin/payments` lists
(`total` counts the matching rows among them), and writes every row to an append-only segment file
per UTC hour, `ledger-YYYY-MM-DDTHH.jsonl` under `_storage/payments_ledger/`, owner-only. Recording
a row only appends it in memory; a background worker writes the rows recorded since its last pass
every second, in one write and one sync per segment, and the gateway writes what is left if the
server returns. On `SIGTERM` or `SIGINT` the gateway's shutdown writes what is left (waiting at
most 10 seconds) before it exports the last metrics and exits; a process stopped by `SIGKILL`, or that crashes, loses the rows
recorded in the last second. `GET /api/admin/payments/{id}` reads a row that
has left the window from the one segment its time-ordered id names. A segment is deleted when its
whole hour is older than `payment_ledger.retention_days` (seven days unless set in
`gateway.json`), and the oldest segments are deleted early while the ledger holds more than
`payment_ledger.max_size_mb` (2 GiB unless set), but never one that holds a payment still awaiting
capture or void, which stays in memory and on disk until it is settled; the list still serves only the in-memory window,
so a longer retention keeps older rows readable by id and on disk, not in the list; a segment stops taking rows at 256 MiB, and rows past that, or recorded
while more than 20,000 rows wait for the disk, are served from memory only until restart.

For a held payment, `GET /api/admin/payments/{id}` adds `case_status: {status, checked_at}` to the
row, taken from agent-pay's `https://affinidi.com/atm/client-actions/payment-case-status` answer
for the case. `status` is `held`, `approved`, `captured`, `rejected`, `voided` or `capture_failed`
(the capture failed or its outcome is unknown: reconcile it before asking the payer to pay
again), and `checked_at` is when agent-pay was asked. The query waits at most 3 seconds, an answer
is reused for 15 seconds, and at most 8 queries wait on agent-pay at once. `case_status` is left
out, never an error, when the payment gateway is down, does not answer, does not know the case,
answers something unusable or is already being asked too much. The list does not carry it, and a
payment that is not held, or has no case, is never asked about.

### Capture on delivery

A payment surface on agent-pay with `capture_mode: "on_delivery"` holds the funds instead of
taking them. Its answer then carries `payment-authorization: <id>` and
`payment-capture-deadline: <RFC 3339>` (15 minutes when absent or unreadable, and held to between
1 minute and 7 days from now); an answer without `payment-authorization` was captured already and
is handled as before. Neither header is relayed to the caller. With held funds:

1. The ledger row is `authorized`, written to disk before the request is forwarded.
2. When the Target delivered (see below), the gateway sends a fabric `payment-settle` request
   (`https://affinidi.com/atm/client-actions/payment-settle`, body
   `{"authorization_id","action":"capture"}`) and waits up to `timeout_ms`. A `captured` answer
   makes the row `paid` and its `receipt` replaces the receipt on the response. `failed` makes it
   `capture_failed`: the caller still gets the delivered response, and the audit event, the
   `payment.capture_failed` integration event and the settlement metric record it. No answer, or
   `unconfirmed`, makes it `unconfirmed`. An `authorized` answer (agent-pay could not record the
   action, `reason: "store_unavailable"`, and did not call the rail) leaves the row `authorized`
   with its intent, and the reconciler sends the same action again.
3. Any other answer, a response policy refusal, a timeout, a refused connection or an open breaker
   sends `{"action":"void","reason":"not_delivered"}`; the row becomes `voided` and the error
   response carries no receipt. A request whose receipt is dropped without either (a cancelled
   request) is voided too.
4. The decision is taken once: the first of capture or void wins, and the capture or void runs as
   its own task, so a caller that disconnects mid-capture cannot cancel it or turn it into a void.
   The action is written to the row (`settle_intent`) before it is sent; when that write fails
   nothing is sent and the reconciler finishes the row. A void never replaces a recorded capture
   intent, and nothing is sent for a row that is already closed.
5. A gate step cancelled after agent-pay was asked and before its answer was recorded leaves an
   `unconfirmed` row under the request's idempotency key, which the reconciler asks agent-pay about
   and voids when funds are held. At most 1,000 such rows without a held payment await the
   reconciler at once; past that a cancelled request is not recorded, since its credential was
   never committed and the caller can retry it, and funds held for it lapse at their capture
   deadline. A shutdown loses only unsent decisions, which the reconciler finishes from the rows
   after the restart.

**What counts as delivered.** The response status must be `2xx`. On MCP, A2A and AP2 the body is
then read for JSON-RPC errors: a message with a non-null `error` is not delivered, even beside a
`result`, and one error in a JSON-RPC batch makes the whole batch undelivered (a surface that
charges refuses batches anyway). A buffered `application/json` or `text/event-stream` body up to
8 MiB is read before the response is returned. A larger buffered body, or any other content type,
is judged by its status alone. Other protocols are judged by status alone.

**Streamed responses.** A successful response whose body streams (no known length: SSE from an
MCP or A2A Target, chunked JSON) is returned at once, with the authorization receipt in its
`PAYMENT-RESPONSE` / `Payment-Receipt` header and in each JSON-RPC result's `_meta` / `metadata`
(`org.paymentauth/receipt`), since the headers and earlier events are sent before the capture.
The gateway watches the stream: it captures as soon as it passes on an event carrying a JSON-RPC
result (for a protocol without JSON-RPC, any body bytes), or when the stream completes without a
JSON-RPC error event, so a client that reads a result and disconnects still pays. It voids when an
event carries an error before any result, or when the upstream stream fails or the client
disconnects before a result was passed on. An event stream then ends with one more event, after
the capture answered:

```
event: payment-receipt
data: {"rail":"x402","receipt":"<capture receipt>","authorization_id":"<id>"}
```

Clients that read only `message` events skip it. A streamed body that is not an event stream has
no place for the capture receipt; the caller reads it from the poll endpoint below
(`receipt`) or the operator from the ledger row.

The answer (`payment-settle-response`) is `{"authorization_id","status","receipt"?,"reason"?}`,
`status` one of `captured`, `voided`, `failed`, `unconfirmed`, `expired` or `unknown`.

Every 30 seconds the Active node reconciles open rows, four at a time, rows holding funds first by
capture deadline: an `authorized` row with
an intent is sent it again; one without an intent is left alone while this node still has its
request in flight (a long Target call or stream) up to its capture deadline, and is otherwise
voided once untouched for twice `timeout_ms` (a request lost to a restart);
an `unconfirmed` row is asked about with `payment-settlement-status`
(`{"authorization_id"}`, or `{"idempotency_key"}` for a payment the gate could not confirm) and
settled to `paid`, `voided`, `capture_failed` or `rejected`; an idempotency key agent-pay answers
`unknown` without a reason, once agent-pay's replay window has passed, paid for nothing, and its
row becomes `rejected` with reason `no_payment_taken`. An unconfirmed row whose request was
retried and settled by a later row is marked `superseded_by` that row. After the capture deadline
(24 hours for a row without one) a row that still cannot be settled is marked
`reconcile_failed`, and the `payment.reconcile_failed` integration event is raised.

`GET /api/admin/payments` and `/api/admin/payments/{id}` return the outcome and these fields:
`reason` (why a `rejected`, `unavailable`, `unconfirmed`, `voided` or `capture_failed` payment was
refused, failed or released: agent-pay's reason or the gate's own, at most 200 characters, with
control characters removed and any word shaped like a credential, a JWT or a run of 32 or more
base64 or hex characters, replaced by `[redacted]`; a row whose reconciliation gave up keeps
`reconcile_failed: …`), `caller_principal` (a peppered hash of the authenticated caller, never the
caller), `idempotency_key`, `settle_timeout_ms`,
`authorization_id`, `capture_deadline`, `settle_intent`, `settle_attempts`, `updated_at`,
`superseded_by`, `reconcile_failed`, and `price_mismatch` when agent-pay's receipt names a
different price than the manifest snapshot (the row then records the receipt's `amount` and
`currency`, and the snapshot's as `quoted_amount` / `quoted_currency`). Prices are compared as
numbers (`0.5` is `0.50`) with the same currency, ignoring case. A receipt amount is read in base
units when the receipt names its `decimals`, or when it is a whole number that matches only as base
units of its currency: 2 decimals for a three-letter fiat code, 0 for JPY, KRW and other
zero-decimal currencies, 3 for BHD, KWD and the like, 6 for USDC, USDT, PYUSD and EURC, 18 for
ETH. So a receipt of `50` USD matches a manifest price of `0.50` USD, and `75` USD does not.
A held row in the list carries `case_status` when a detail request asked agent-pay for it in the
last 15 seconds; the list itself never asks. Poll `GET /api/admin/payments/{id}` for a held
payment's live review state; it is scoped like the list to the caller's tenant and token.

`GET /api/admin/payments/summary?surface_id=&hours=` counts the rows in the in-memory window
created in the last `hours` (default 24, 1 to 9,600) by outcome: `{since, total, counts}`, with
only the outcomes that occurred. `GET /api/admin/payments/breakers/{payment_gateway_id}` returns
that gateway's circuit breaker: `state` (`closed`, `open`, or `half_open` once the open time has
passed and the next call decides), `consecutive_failures`, `retry_after_secs` while open,
`failures_to_open` and `open_secs`; a gateway never called reads `closed`. Both are scoped like
the list: a tenant caller or a resource-scoped token counts only its visible rows and reads only
the breaker of a gateway a visible row names (`404` otherwise).

`GET /api/admin/payments/audit` lists the `payment` records the VP Audit Log keeps, newest first,
filtered by `surface_id`, `stage` (`challenge_issued`, `verify_attempt`, `verified`, `failed`,
`held`, `unconfirmed`, `authorized`, `voided`, `settled`, `settlement_failed`), `trace_id`,
`since` and `until` (RFC 3339), and paged with `page` and `page_size` (default 50, at most 500):
`{events, total, page, page_size, total_pages, truncated, dropped_records}`. An unknown stage or an
unreadable time is `400`.
Each record's time is `occurred_at`, also for a row stored under `timestamp` before the field had
that name ([`OBSERVABILITY.md`](OBSERVABILITY.md#governance-audit-forwarding)); `since` and
`until` compare it. A record leaves with its `vp_fingerprint` only, never `vp_jwt`. It reads only what the log keeps,
so it is empty unless the VP Audit Log selects the `payment` event. The read walks the live log and
the rotated files behind it, filters and pages inside that walk, and stops at the same scan limit
as `/v1/audit`: `truncated: true` says the read stopped before the end of the history, and
`dropped_records` counts the records in it the read could not return. Either makes `total` and
`total_pages` lower bounds, and under `truncated` the oldest payment records may not be in them. There is no dashboard view of this endpoint;
a consumer that shows these counts must read the flag and present them as lower bounds, the way the
Audit page renders `1243+`. A tenant caller sees the
records of surfaces whose ledger rows it may see; a record of a surface with no row in the ledger
window, or with no surface, is shown to operator callers only.

The ledger writes and syncs a money row (`paid`, `authorized`, `voided`, `capture_failed`,
`unconfirmed`) and every change to a row before the request goes on; other rows are written once a
second. Changes to a row are applied one at a time, and a change is written to the row's segment
even when that segment is full. Each change checks the row as it is then: once a row is closed as
`paid`, `voided`, `capture_failed` or `rejected`, or superseded by a later row, a late answer or a
settle attempt leaves it as it is. A row the reconciler gave up on can still be closed by a late
answer. The in-memory window never drops a row that is still `authorized`
or `unconfirmed`, and a restart loads such rows from the last eight days of segments even when
they are older than the window, so the reconciler always sees them. A row the disk did not take stays queued in memory and is counted by
`agent_gateway_payment_ledger_unwritten_rows_total`; the queue holds only its newest version, so the
disk never ends on an older one.

The idempotency keys of payments this node dispatched a request for are written to
`_storage/payment_claims/dispatched.jsonl` and read back at startup, so a restart does not forward
a paid request again within ten minutes. The file is per node. Each dispatch line is synced to
the disk before the request is dispatched, so it survives a power loss. One writer thread
writes and syncs the file, so a dispatch waits for the disk without holding a runtime worker, and
dispatches that arrive together share one flush. A revocation line is not synced: losing one only refuses a retry of a
request that never reached its Target.

### Polling a held payment (caller)

A caller whose paid request was held for review (`202`, `case_id`) can poll it on the same surface
listener, with the same source authentication:

```
GET <surface route>/.well-known/payment-cases/{case_id}
200 {"status":"held","case_status":"approved","receipt":"pi_123"}
```

`status` is the ledger outcome, `case_status` agent-pay's live review state (as in the admin
detail; `null` when not held or not known) and `receipt` the receipt reference of the payment, or
`null`. Nothing else of the row is returned. The row records a peppered hash of the authenticated
caller (`caller_principal`) when the paid request is made; the poll answers only a caller with the
same source-auth principal on the same surface, and `404` for any other case, caller, surface, or
an unauthenticated caller. It is served on the HTTP listener only; a fabric caller asks its own
gateway.

Two settings are required for callers to poll:

- **Source authentication on the surface** (`access_point.caller_authentication`). Without it
  every poll is `404`; the gateway logs a startup warning for each active surface with an
  `agent_pay` policy and no source authentication.
- **`AG_IDENTITY_HASH_PEPPER`**. Without it the pepper is per process, so a case recorded before a
  restart no longer matches its caller and is `404`.

The poll finds a case in the in-memory window and, after the row has left it, through the case
index `case-index.jsonl` in the ledger directory: an append-only `case_id` to row id file, synced
with each row that carries a case id. The row is then read from the one segment its id names. A
missing index is rebuilt at startup from the segments of the last 8 days; entries whose segment
was deleted are dropped at startup, and their cases are `404`.

### Migrating older policies

- `{"type": "x402", "provider": "agent_pay", ...}` loads as `agent_pay`, keeping
  `payment_gateway_id`, `payment_surface_id`, `mcp_payment_triggers` and
  `a2a_method_filters`; `delegated_rail` is dropped. Loading a stored surface rewrites it in the
  new shape. The legacy policy relayed every request to agent-pay, which charged by its own
  triggers, so a trigger the record leaves out is written out as the default of the surface's
  protocol, the one any policy with no trigger gets: MCP `mcp_payment_triggers` `{"mode": "all"}`, A2A
  and AP2 `a2a_method_filters` for `message/send` and `message/stream` with no patterns (a legacy
  `a2a_methods` list becomes the filters, and an empty list counts as unset), and every other
  protocol is always charged. One warning per surface names what was applied. A node that runs
  an older release cannot read a surface record rewritten this way, so every node that shares a
  storage directory must be upgraded before any of them loads its surfaces: a rolling upgrade, with
  old and new nodes on one storage, is not supported.
- An enabled local `x402` or `mpp` policy still loads, but the surface answers every request,
  over HTTP and over the fabric, with `503 {"error": "payment_unavailable"}`, and the
  dashboard reports `payment_status: "unsupported_legacy"`. Saving it, on the surface or
  on a variant, is refused with `400`, code `local_payment_unsupported`, until the policy
  is replaced with `agent_pay`. A disabled one charges nothing and is left alone. An
  `agent_pay` policy names a payment gateway, and connecting one needs the
  `agent_pay_delegation` feature flag (Settings › System › Feature Flags, see
  [Payment gateways](#payment-gateways)), which the startup warning for such a surface
  names. The dashboard's Payments page needs only `payments.view`, so the legacy x402/MPP
  payment history stays readable with the flag off.
- `target.mpp_auto_pay`, `target.mpp_auto_pay_max_amount` and
  `transit.points[*].payment_policy` are refused on save with the same code. A stored
  `mpp_auto_pay` is ignored: a `402` from a `fabric://` Target is passed back to the caller.

## Surface caller keys

A surface's optional `caller_key` gives its Target a stable key for each caller whose JWT the
gateway verified on that request, so the Target can encrypt that caller's data with a key its
own operator cannot derive. It is a surface field, not a configuration file, set through the
admin API; a variant cannot override it.

```json
"caller_key": {
  "secret_id": "agent-memory-keys",
  "header": "x-caller-key",
  "identity_claims": ["sub"]
}
```

| Field | Default | Behaviour |
| --- | --- | --- |
| `secret_id` | Required | The `secret_id` of a secret in the secrets store, as `target.auth` `static_secret` names one. The value never appears in the surface, its API responses or the logs. A save refuses a secret that does not exist, one the surface's tenant may not use, and one of fewer than 32 bytes. The secret is the only thing that keeps anyone from deriving every caller's key, so make it at least 32 random bytes, such as the output of `openssl rand -base64 32`, never a typed passphrase. |
| `header` | `x-caller-key` | The header the Target receives the key in: `x-caller-key`, or `x-caller-key-` followed by words of lower-case letters and digits joined by single hyphens, such as `x-caller-key-memory`, at most 64 characters. A save refuses any other name, and a header the surface or one of its variants already reads or sends: a source authentication credential header, a Target or delegated credential header, or a header metadata mapping header, compared ignoring case and `_` against `-`. |
| `identity_claims` | `["sub"]` | The JWT claims that name the caller, in order: the first the token carries as a non-empty string is used. Each is 1 to 128 printable ASCII characters without spaces, named once, and not a claim that names the token, issuer, audience, client, tenant, session or lifetime (`iss`, `aud`, `tid`, `azp` and the others `principal_claim` refuses). |

The key is HKDF-SHA256 with the secret's bytes as the input key, `agent-gateway-caller-key-v2`
as the salt, 32 bytes, base64url without padding. Its info is seven fields, each preceded by
its length in bytes as a 4-byte big-endian integer, so no field can be read as part of
another: the surface id; the key source, `jwks_uri:` and the JWT verification strategy's JWKS
URI as configured, or `inline_jwks:sha256:` and the lowercase hex SHA-256 of the RFC 8785
canonical JSON of a key set configured inline (the gateway's own signing keys for an MCP
Resource Server token); the audience claim (`aud`, `azp` or `client_id`; `aud` for a Resource
Server token); the audiences the token was accepted against (the method's `audiences`, or the
resource for a Resource Server token), sorted, without duplicates, each preceded by its own
4-byte length; the token's `iss`; the claim's name; and its value. Binding the key to the key
source and the audiences means whoever edits the strategy to trust another key set, or adds an
audience to accept another application's tokens, cannot obtain an existing caller's key with
a token claiming that caller's `iss` and subject. By design, changing the secret, the claims,
the surface, the strategy's JWKS URI or inline keys (an inline key rotation included), the
audience claim or the audiences changes every caller's key; the issuer rotating the keys
behind a JWKS URI does not. Only a caller whose JWT was verified on
that request gets a key: no caller with an API key, DID Auth or mTLS, no caller without a
credential or whose credential failed on a public Access Point, and no token without a string
`iss` or any of the claims. No header of the caller key family, `x-caller-key` or a name
starting `x-caller-key-` once lower-cased with `_` read as `-`, that a caller, an agent or a peer
gateway sends is forwarded, on any surface, whether or not it sets `caller_key`; a caller that
used such a header for its own purposes can no longer send it through. The key follows
`credential_policy.target_https` as a Target credential does: under `enforce` it goes only to an
`https://` URL with a host, and under `warn` an `http` Target gets it with a logged warning. A save answers with a `Warning` when
the surface's Target, or a variant's, is `http`, or is one that never receives a key
(`fabric://`, `proxy://`, `a2a-proxy://`, or bound by external consent). Unlike a Target
credential, which an enforced rule refuses at save, a `caller_key` on an `http` Target under
`enforce` saves with that `Warning`, and its requests are forwarded without the key. A PUT that leaves
`caller_key` out keeps the stored one, so a Surface Builder save keeps it; `null` removes it. See
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#caller-keys).

## Surface response authentication

A surface's optional `target.response_auth` makes the gateway accept a response from an http or
https Target only when it proves it comes from the registered managed agent, by a key it returns
(`api_key`) or by its server certificate (`mtls`, https only); any other response is refused
with `502` before anything uses it, and one with a status in
`networking.retry.retryable_status_codes` that fails is never retried. It is a Target field, set
through the admin API; a variant may set its own, as with `target.auth`, and a variant saved
from the dashboard is complete and carries its own, so each such variant needs its own setting.
A `PUT` that leaves it out keeps the stored one, and
`null` removes it, for the surface's `target` and for a stored variant's `overrides.target`.

It covers the response leg only, the Managed Agent's answers to the gateway; a call the managed
agent makes through a Transit Point is authenticated by that Transit Point's own `source_auth`
(see [`SOURCE_AUTH.md`](SOURCE_AUTH.md#transit-point-source-authentication)), and responses from
a Transit Point's destination are not checked. An `api_key` check
runs after the request was sent, so a server answering at the Target URL has already received
the request, the transit token, the Target credential and the forwarded caller headers when its
answer is refused; only `mtls` stops such a server before anything is sent.

```json
"target": {
  "endpoint": "https://bravo.example/a2a",
  "response_auth": { "api_key": { "header_name": "X-Agent-Key", "secret_id": "bravo-response-key" } }
}
```

| Field | Default | Behaviour |
| --- | --- | --- |
| `api_key.header_name` | Required | The response header the managed agent returns its key in, compared ignoring case. Removed from every response, so the caller never receives it. A save refuses a name that is not an HTTP field name, a reserved header, or one Target authentication, a credential binding, a forwarded caller token, header metadata mapping or `caller_key` already sends to the Target. It also refuses a header the gateway reads or sets on the Target's response, such as `Content-Type`, `Location`, `Set-Cookie`, `Cache-Control` or a payment header (`Payment-Response`, `Payment-Receipt`, `X-Payment-Response`…); [`SOURCE_AUTH.md`](SOURCE_AUTH.md#response-authentication) lists them. |
| `api_key.secret_id` | Required | The `secret_id` of a secret holding the accepted keys, comma-separated, so a key can be rotated. A save refuses a secret that does not exist, belongs to another tenant (an appliance-wide one is accepted) or holds no non-blank key, and one the gateway sends out or accepts from callers: the `secret_id` of a `static_secret` Target authentication, of a Transit Point's `static_secret` `target_auth`, of `caller_key`, of an Access Point `api_key` caller authentication method, or of an enabled `$SECRET:<id>` value in the Target's or the shared transit custom metadata, or a secret read for the service token of a credential provider the surface sends to its Target or a Transit Point (`credential_provider` Target authentication, `outbound_credentials` or `transit_credentials`). A credential provider update that would read such a secret is refused too. On an `http://` Target the key is sent unencrypted and gives no protection on the network path, so use an `https://` Target, or `mtls`. |
| `mtls.server_trust` | Required | The trust the Target's server certificate must pass in the TLS handshake, the caller mTLS `MtlsTrust` shape: `{"type": "pinned", "certificate_ids": [...]}`, stored `client_leaf` certificates matched by SHA-256 leaf fingerprint only, with neither expiry nor host name checked, so removing a certificate from the list is the only way to stop trusting it, or `{"type": "ca", "ca_certificate_ids": [...]}`, stored `ca` certificates the chain must end at, with the Target's host checked against the certificate. Only these certificates are trusted, never the system's or public CAs. A save refuses an empty list, a certificate of the wrong kind, one that does not exist, is inactive or belongs to another tenant, and `check_crl` or `require_ocsp` set to `true`. |
| `mtls.client_certificate_id` | None | A stored `client_leaf` certificate, with its private key, the gateway presents to the managed agent. A save refuses another kind, an inactive one, one stored without its key, and, while `credential_policy.tenant_credential_isolation` is `enforce`, one that is not the surface's own tenant's. |

```json
"response_auth": { "mtls": {
  "server_trust": { "type": "pinned", "certificate_ids": ["bravo-server-cert"] },
  "client_certificate_id": "gateway-client-cert"
} }
```

A save refuses `response_auth` on a `proxy://`, `a2a-proxy://` or `fabric://` Target, `mtls` on
an `http://` Target or on a Target bound by external consent, and `api_key` on an `http://` Target while `credential_policy.target_https`
is `enforce` (in `warn` it saves with a `Warning` header). The mTLS settings are built once per
surface and setting, again when a certificate the setting names changes, and dropped when the
surface is saved or deleted, on configuration reload and on the periodic disk refresh; a
handshake whose server
certificate fails the trust is refused like any other failed response. No other key is read: the
object takes no other field, and the Target refuses
unknown fields, so a release without Response authentication does not load a surface that sets
it; where several nodes share `_storage/`, set it only once every node runs a release with it.
So that callers never see the key, set `api_key` before the managed agent starts sending the
header, and stop the agent sending it before removing the setting, since without it the header
passes through. See [`SOURCE_AUTH.md`](SOURCE_AUTH.md#response-authentication).

## Remote gateway records

Gateway records live in `_storage/gateways/`, not in a configuration file, and are managed
through `/v1/gateways`. Two fields of a Remote record decide which local surfaces that peer
reaches over Fabric:

| Field | Values | Behaviour |
| --- | --- | --- |
| `exposure_mode` | `all`, `none`, `list` | `none` for every newly paired peer. A record without the field is migrated on boot: an empty list becomes `all`, a non-empty list `list`. |
| `exposed_channels` | Surface ids | Used only in `list` mode. An empty list in `list` mode reaches nothing. |

A manual edit is picked up as described in
[`CONFIGURATION_RELOAD.md`](CONFIGURATION_RELOAD.md). See
[`FABRIC.md`](FABRIC.md#peer-exposure).

## JWT verification strategy records

JWT verification strategies live in `_storage/jwt_verification_strategies/`, not in a
configuration file, and are managed through `/v1/jwt-verification-strategies`. Besides the
issuer and the keys, one field decides who a caller is:

| Field | Values | Behaviour |
| --- | --- | --- |
| `principal_claim` | A top-level claim name, case-sensitive, printable ASCII without spaces, up to 128 characters | The claim whose value names a JWT caller, in the identity hash, STS subjects and consent. Absent means `sub`, and naming `sub` is stored as absent. Fixed when the strategy is created: an update naming another claim gets `400`. A claim that names a token, client, tenant, session or lifetime, such as `iss`, `aud` or `tid`, is refused, and a record edited by hand to name one names no caller. A release older than the field names callers by `sub` while it runs and removes the field when it saves the strategy; restore it by editing the record. |

See [`SOURCE_AUTH.md`](SOURCE_AUTH.md#which-claim-names-a-jwt-caller).

## Credential provider records

Credential providers live in `_storage/credential_providers/`, not in a configuration file, and
are managed through `/v1/credential-providers`. Three fields decide how a provider's client
authenticates at its token endpoint:

| Field | Values | Behaviour |
| --- | --- | --- |
| `client_authentication` | `client_secret_basic`, `client_secret_post`, and on `oauth2_jwt_bearer` also `none` | On `oauth2_client_credentials` and on `oauth2_authorization_code` without an `issuer`: absent sends the client ID and secret in the form body, as `client_secret_post` does, and `client_secret_basic` sends them by HTTP Basic, on the grant, the code exchange and every refresh. On `oauth2_jwt_bearer`: absent sends no client identity. Refused on the other types. A record without the field keeps today's behaviour. |
| `jwt_signing_algorithm` | `RS256`, `PS256`, `ES256` | `oauth2_jwt_bearer` takes `RS256` (default) or `ES256`; `oauth2_client_credentials_jwt_auth` takes `PS256` (default), `RS256` or `ES256`. |
| `jwt_audience` | An https URL | The `aud` of the signed JWT; absent means the token endpoint. Servers that follow RFC 7523bis want their issuer identifier here. |

See [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#client-secret-authentication).

## Related

- [`CONFIGURATION_RELOAD.md`](CONFIGURATION_RELOAD.md): what a reload does and does not re-read.
- [`config/examples/README.md`](../config/examples/README.md): the example files and their roles.
- [`../ARCHITECTURE.md`](../ARCHITECTURE.md): where configuration is parsed and applied.
