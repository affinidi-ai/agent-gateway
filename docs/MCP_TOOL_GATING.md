# MCP Tool Gating

Revision-specific internals of MCP metadata handling and the MCP tool-gating
firewall. This documents the behavior of the checked-out source. See [`PROTOCOLS.md`](PROTOCOLS.md) for the MCP wire
protocol and validation boundaries.

## MCP metadata

`AgentSurface.mcp_legacy_metadata_output` is optional (`compatibility` by
default, `canonical` opt-in), inherited by every variant and applied to MCP
Transit Points. Canonical request/notification metadata lives in `params._meta`,
results in `result._meta`, with `io.affinidi.fabric/*` aliases; A2A URL keys and
existing legacy writer locations remain unchanged in compatibility mode.
`src/mcp/meta.rs` owns canonical-first reads, explicit top-level compatibility,
conflict/malformed-container checks, and protected operator keys. Presented MCP
proofs are verified once at admission on direct and Fabric receive paths; an MCP
Transit Point checks none, passing them on to an `http(s)` destination and
removing them before a `fabric://` hop; on Fabric receive the issuer must be one of the sending
connection's issuers (see Peer issuer DIDs). Invalid proofs fail closed; policy
extraction alone never establishes verification. PUT omission retains the stored
preference; PATCH null removes it. No preference enables modern processing. See
[`MCP_METADATA.md`](MCP_METADATA.md) for the alias table, output/error contract,
and downgrade procedure.

## MCP request-boundary invariant

Validate every MCP POST on direct Access Point, MCP Transit Point, standalone MCP
Proxy and Fabric receive paths, including empty bodies. Wire validation runs before generic method-prefix
protocol classification, so modern `tasks/*` requests receive MCP errors instead
of being classified as A2A. The generic family guard still applies to
legacy/no-signal traffic. A single `MCP-Protocol-Version` header naming a
session revision (`2024-11-05`, `2025-03-26`, `2025-06-18` or `2025-11-25`)
stays legacy when modern body metadata is absent, even with mirrored
`Mcp-Method` or `Mcp-Name` headers; those headers are still validated. Without
a session-revision header, modern body metadata or mirrored method/name headers
select validation, and duplicate version headers are rejected. Decode `Mcp-Name`
only when both Base64 sentinel markers are present, using checked extraction so
overlapping markers return `HeaderMismatch` rather than panicking.

Admit only one JSON-RPC object per POST, before tool gating or tool-scoped
credentials read it (`single_object_refusal`). Refuse a batch, a body that is not
JSON or not an object, any object with two keys that are equal or differ only in
case at any depth, and a lone case variant of a field the gateway reads
(`method`, `params.name` of a `tools/call`, and the rest listed in
[`MCP_METADATA.md`](MCP_METADATA.md#http-endpoint-admission)). Otherwise an upstream
parser that keeps the first duplicate, folds case, or strips a UTF-8 BOM could run
a different method or tool from the one the gates checked. Only POST may carry a
body: PUT, PATCH and extension methods return `405`, and a body on any other
method returns `400`.

Validate every supplied `Mcp-Name` before version rejection, including methods
without a mirrored name source. Well-formed extra headers are tolerated;
malformed values return HTTP `400` / `HeaderMismatch` (`-32020`). Modern
per-request metadata declaring any session revision, such as `2024-11-05` or
`2025-06-18`, returns HTTP `400` / `Invalid params` (`-32602`) with a mixed-era
diagnostic, not an unsupported-version response listing that same version as
supported. Actual
header/body version mismatches still return `HeaderMismatch`.

## Firewall

`target.mcp_tool_gating` (MCP surfaces only, `Option<McpToolGatingConfig>` on
`Target`) is a firewall over a surface's MCP tool surface: an ordered list of
**gates**, each pairing an optional OPA **condition** with an allow/deny
**action**. The same firewall can also be scoped **per Transit Point** via
`TransitPoint.mcp_tool_gating` (`Option<McpToolGatingConfig>`, MCP transit points
only) — an independent gate over that TP's own outbound MCP tool surface, not
inherited from the surface-wide target gate.

- **Condition** — a surface policy (`condition_policy_definition_id`, `package
  surface.policy`). An `allow` result activates the gate; a deny leaves it
  inactive (its action is skipped). **No condition = always active**
  (unconditional filter). A condition that cannot be resolved/compiled/evaluated
  **fails closed toward denial** — effect-aware: a `Deny` gate stays **active**
  (keep hiding), an `Allow` gate is forced **inactive** (never grant on an
  unknowable condition), so a broken/missing condition can never silently widen
  an allow-list. Evaluated against a `PolicyInput` built from the request's
  caller context. On each path the tools/list filter and the tools/call gate
  share that input, so a gate that hides a tool from the list decides
  identically on a call. The fields a condition can read differ by path; see
  [Enforcement points](#enforcement-points).
- **Action** — `effect: allow | deny` plus a regex `patterns` list over tool
  names (empty/whitespace patterns ignored; RegexSet-compiled once).
- **Default** — `default_effect: allow | deny` (top-level on
  `McpToolGatingConfig`, default `allow`, omitted from JSON when `allow`) is the
  baseline for a tool matching **no active gate**. `allow` = allow-by-default
  (gates are deny carve-outs); `deny` = deny-by-default (gates are the
  allow-list). A `deny` default with **no gates** denies every tool and is **not**
  treated as empty (the stage still runs). This keeps "deny unless allowed"
  robust even when every allow gate is conditional and currently inactive (no
  active allow ⇒ fall back to `deny`), rather than relying on a `*`-allow gate
  that would leak when its condition is off.
- **Composition (firewall)** — a tool is denied if any active `Deny` gate matches
  it; else if any active `Allow` gate matches it the tool survives (active Allow
  gates union into an allow-list); else the tool falls back to `default_effect`.
  `Deny` overrides `Allow`.
- **Refusal** — a blocked `tools/call` is answered "Tool is not available" in the
  tool policy error, the same answer whatever the gate's condition read. It never
  names a Trust Check result, such as a trust registry that could not be reached,
  since that would tell the caller the tool exists and is gated; the reason is in
  the audit record (`blocked by MCP tool gating`).

```mermaid
flowchart TD
    T[Tool name] --> D{"Matches an active<br/>Deny gate?"}
    D -- yes --> DN[Denied]
    D -- no --> A{"Matches an active<br/>Allow gate?"}
    A -- yes --> AL[Allowed]
    A -- no --> DF{default_effect}
    DF -- allow --> AL
    DF -- deny --> DN
```

## Enforcement points

Enforced on the inbound **direct-MCP** path (parity with the existing OPA
tools/list filter) on **both** the `tools/list` response (hiding tools) and
`tools/call` requests (blocking invocation), so a hidden tool is uncallable.
Gates evaluate their condition **once per request**, then apply the precompiled
regex per tool.

Every gate fails closed on a `tools/call` whose tool name it cannot read (no
`params.name`, or one that is not a string): the direct Access Point, the
`fabric://` send leg, the `proxy://` MCP proxy path, Fabric receive and each
Transit Point deny it and record a deny decision, rather than checking an empty
name that a deny-pattern gate would pass. A surface or Transit Point without
gating is unaffected. A Transit Point whose configuration sets gating that is not
in force, because it was evicted, as when its surface is deleted while the
request is in flight, or never compiled, refuses every `tools/call` and answers
`tools/list` with the fail-closed empty list below.

An MCP Access Point forwards with `Accept-Encoding: identity` in place of the caller's value,
and an MCP Transit Point in place of the managed agent's, so the MCP server answers
uncompressed: the gateway does not decompress, and a `tools/list` filter or a response check
reads the body as it is sent. A buffered answer whose `Content-Encoding` names anything but
`identity` all the same is refused with `502`, since none of it could be checked.

Per-Transit-Point gating is compiled from the surface's own Transit Points only,
so a variant's Transit Point is gated by the surface's Transit Point of the same
alias, and a variant cannot change it. The admin API refuses with `400` a variant
Transit Point that sets `mcp_tool_gating` other than that of the surface's Transit
Point of the same alias, or that sets any where the surface has no Transit Point of
that alias. Its `policy` and `response_policy` follow the same rule (see
[`POLICY.md`](POLICY.md#policy-change-audit)). At request time, a stored variant whose
Transit Point sets a non-empty `mcp_tool_gating`, or a `policy` or `response_policy`,
other than that of the surface's Transit Point of the same alias has every request
through that Transit Point refused with `403` before the target is called: a JSON-RPC
error (`-32603`) carrying the request's id on an MCP Transit Point, an
`application/problem+json` body otherwise. A variant Transit Point that leaves these
out, or restates the surface's, is enforced with the surface Transit Point's gating
and policies. Set new gating on the surface's Transit Point.

- **SSE / Streamable-HTTP note**: when the upstream MCP server answers
  `tools/list` with `text/event-stream` (SSE), `src/proxy/handler.rs` buffers
  that SSE response into its JSON-RPC payload (via
  `mcp::sse_transport::consume_sse_response`, gated on
  `mcp::is_tools_list_request`) so the tool filter and gating run, then re-wraps
  the filtered result as SSE for Streamable-HTTP clients — otherwise the SSE
  pass-through would bypass the response-leg filter/gating entirely (other SSE
  responses still stream through untouched). The buffered stream gets the
  upstream response bounds (`docs/PROTOCOLS.md`): `502` over
  `a2a.max_body_size`, `504` on an idle gap or past `request_secs`. When the
  Target refuses the plain POST and the gateway answers through a Legacy SSE
  session instead, the per-tool policies and gating filter that `tools/list`
  answer too (`filter_direct_tools_list` in `src/proxy/handler/response_policy.rs`).
- **Fail-closed shape**: the Transit Point, `fabric://` send and Fabric receive
  gating sites build their un-inspectable `tools/list` reply with
  `crate::mcp::fail_closed_tools_list` (the direct Access Point passes an
  unparsable response through, except one from a Legacy SSE session, which it
  also fails closed), which echoes the request id rather than
  answering `id: null` and adds `resultType` plus private cache hints when the
  request was admitted as modern. **Cache scope**: a caller-scoped gate makes
  the list authorization-dependent even when it removes nothing, so a modern
  gated result is marked privately cached on the direct, Transit Point and both
  `fabric://` legs. The direct Access Point does the same for a surface or
  variant OPA policy or a response policy (`caller_scoped_mcp_result` in
  `src/proxy/handler.rs`); without any of them, and without result enrichment,
  the upstream's `ttlMs`/`cacheScope` pass through. Gateway-level OPA alone
  leaves them unchanged, matching Transit Points.
- **Per-Transit-Point** — enforced symmetrically on the **outbound transit path**
  (`src/proxy/outbound_handler.rs`): `step_transit_mcp_tool_gating` blocks a
  `tools/call` toward the TP (→ `TransitMcpToolGated`, 403) and
  `filter_transit_mcp_tools_list` hides denied tools from the TP's `tools/list`
  response — both guarded on `virtual_channel.protocol == Mcp`, so a tool the
  managed agent can't see through a TP it also can't call. Their condition
  input is the TP's own policy input (`build_outbound_policy_input`), so a
  condition can read `input.transit.caller` (the end user the transit token
  names) and `input.transit.client` (the principal the TP authenticated); see
  [Caller in Transit Point policy input](POLICY.md#caller-in-transit-point-policy-input).
  It also gets the managed agent in `input.extension_identity`, absent while the
  managed agent has no identity; see the same section.
  Without a transit token the caller is `anonymous`, so gate on
  `input.transit.caller.verified` rather than its negation, as in a gate that
  hides `admin_*` unless the caller is verified (condition `default allow :=
  true`, `allow := false if input.transit.caller.verified`). A surface-wide
  `target.mcp_tool_gating` condition has no `input.transit`. The per-TP
  `tools/list` filter handles the same SSE framing: when a TP answers
  `tools/list` as `text/event-stream`, `filter_transit_mcp_tools_list` extracts
  the last JSON-RPC frame (`mcp::sse_transport::extract_last_json_rpc_from_sse_bytes`),
  applies the gating, and re-wraps the filtered result as SSE
  (`mcp::sse_server::wrap_json_as_sse_event`).
- **G2G (`fabric://`) receive leg** — a surface reached from another gateway is
  served by the connection-point (DIDComm) pipeline, **not**
  `src/proxy/handler.rs`, so the same firewall is enforced in
  `src/gateways/connection_points/message_processor.rs::process_forward_request`:
  `evaluate_mcp_tool_gating_call_for_fabric` blocks a denied `tools/call` (after
  the surface OPA gate, JSON-RPC `-32001`) and `filter_mcp_tools_list_for_fabric`
  strips denied tools from the `tools/list` response before it is packaged into
  the `ForwardResponse` (the response is already de-SSE'd on this leg, so SSE
  targets are covered). Both build their input via the shared
  `build_fabric_gating_input` (mirrors the direct-path `PolicyInput`) and reuse
  `CompiledMcpToolGating::filter_tools_list_value`. The same filter runs, through
  `FabricToolsListGate` in `message_processor/response_policy.rs`, on the
  `tools/list` answer an MCP Target gives through a Legacy SSE session (both
  return paths) and on an MCP proxy (`proxy://`) Target's answer, each before the
  surface's response policy sees it. Without this a deny-by-default
  surface would still expose and execute every tool for a cross-gateway caller.
- **G2G (`fabric://`) send leg** — a surface whose *own* target is `fabric://` is
  forwarded to the remote gateway from
  `src/proxy/handler.rs::handle_fabric_request` **before** the direct-path gate in
  `proxy_handler_with_mcp_runtime` would run, so that function enforces the sending
  surface's firewall too: a `tools/call` gate (after the fabric surface OPA gate)
  blocks a denied tool before forwarding
  (`build_tools_call_policy_denied_response`), and a `tools/list` filter on the
  fabric response (already plain JSON — the remote gateway de-SSE'd it) strips
  denied tools via `CompiledMcpToolGating::filter_tools_list_value`. Both build
  their condition input with `fabric_mcp_gate_input`, carrying the caller's
  `source_auth`, `extension_identity` (promoted to `agent.did`), `payment`, the
  `mcp` context and the `identity_binding`, so a tool the list shows is one the
  call gate admits. The input has no trust-registry `agent` fields and no
  `trust_check_results`; a condition that reads them is undefined, which leaves
  a `Deny` gate inactive, so write such conditions so an absent field fails
  toward denial. Both gateways in a G2G chain filter independently and compose.
- **MCP proxy (`proxy://`) targets** — a surface whose target is a stored MCP
  proxy is answered by `src/proxy/handler.rs::handle_mcp_proxy_request` (the
  gateway *is* the MCP server), which returns before the direct-path gate in
  `proxy_handler_with_mcp_runtime` would run. That function therefore enforces the
  surface's firewall itself, for all three transports (plain JSON-RPC, Legacy
  SSE, Streamable HTTP): a denied `tools/call` is refused with JSON-RPC `-32001`
  before any REST call is made, and the `tools/list` result is filtered with
  `CompiledMcpToolGating::filter_tools_list_value`. The gate condition is
  evaluated against the same `PolicyInput` as the path's inbound and surface OPA
  gates (`evaluate_mcp_proxy_opa_policies`): `source_auth`, `mcp`, `payment`,
  `agent` (from the caller's `_meta` trust-registry extension) and the
  caller-leg `trust_check_results`. The managed-identity resolver does not run
  on this path, so `extension_identity` and `identity_binding` are always
  absent; a condition that reads them is undefined, which leaves a `Deny` gate
  inactive. Write such conditions so an absent field fails toward denial, or
  keep them on `http://` targets.

## Configuration, compilation, and cost

Config types and `validate()` in `src/config/agent_surface.rs`
(`McpToolGatingConfig` / `McpToolGate` / `McpToolGateAction` / `McpToolGateEffect`;
`validate()` caps gate/pattern counts and pattern length —
`MCP_TOOL_GATES_MAX` / `MCP_TOOL_GATE_PATTERNS_MAX` /
`MCP_TOOL_GATE_PATTERN_LEN_MAX` — so a surface write can't install an unbounded
regex set); variant override on `TargetOverrides`
(`src/config/agent_surface_variants.rs`). Compiled and cached in
`SurfacePolicyManager` (regex sets + condition OPA engines precompiled at
surface-load, keyed `{config_id}` / `variant:{config_id}:{alias}` for the
surface-wide gate and `transit:{config_id}:{alias}` per Transit Point; fetched
once per request as a cloned `Arc<CompiledMcpToolGating>` via
`compiled_mcp_tool_gating` / `compiled_mcp_tool_gating_for_transit`, then queried
directly — one lock per request; on hot-reload the new entries are compiled
off-lock and swapped in under a **single** write lock so a concurrent request
never sees a clear-then-repopulate gap that would fail open); engine and firewall
logic in `src/policies/mcp_tool_gating.rs` (`CompiledMcpToolGating`).

**Per-request cost is minimal**: gates that share a condition policy id share one
compiled `OpaEngine` (build-time dedup) and are evaluated once, keyed by engine
identity; the request input is serialized **once** (lazily) and reused across
engines; when no gate carries an OPA condition (`has_policy_conditions()` is
`false`) the runtime skips building/serializing the `PolicyInput` entirely and
passes `Value::Null`.

Runtime hooks in `src/proxy/handler.rs` (inbound tools/list filter + tools/call
gate, plus the `fabric://` send-leg tools/list filter + tools/call gate in
`handle_fabric_request`), `src/proxy/outbound_handler.rs` (per-TP tools/list
filter + tools/call gate), and
`src/gateways/connection_points/message_processor.rs` (G2G `fabric://`
receive-leg tools/list filter + tools/call gate); surface-API validation in
`src/identity/handlers/surfaces.rs` (regex per gate + per-TP MCP-only protocol
check).

## Dashboard

![The MCP Tool Gating panel of the Surface Builder, with an allow-by-default policy and a dry run showing two admin tools denied by a gate and one tool falling back to the default allow](assets/diagrams/screenshot-mcp-tool-gating.jpg)


Dashboard element `mcp-tool-gating` under
`www/default/src/components/surface-builder/elements/mcp-tool-gating/` — a small
circle (like the Policy/OPA node) droppable on the **response edge from the
external target** (writes the surface-wide `target.mcp_tool_gating`, `ownedBy:
'source'`) or a **Transit Point** (writes the per-TP
`transit.points[{owner}].mcp_tool_gating`, `ownedBy: 'target'`, folded by the
Transit Point factory), with a summary sidebar and a fullscreen gate editor
(mirrors the Payment element). The fullscreen editor leads with a **"By default,
all tools are Allowed/Denied"** dropdown (writes `default_effect`) and, on an MCP
surface with no gates, shows one empty gate so the operator has a row ready to fill.
That gate is written into the surface only once it is edited, so opening the editor
is not an unsaved change; removing it, edited or not, does not bring it back.
