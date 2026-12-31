# Architecture

How Agent Gateway is put together, and where in `src/` each part lives.

This page is for contributors changing the code. For what the product does and how to
operate it, use the hosted [architecture concepts](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/concepts/architecture/).
For the meaning of a term, use [`CONTEXT.md`](CONTEXT.md). For the rules a change must
follow, use [`AGENTS.md`](AGENTS.md) and [`CONTRIBUTING.md`](CONTRIBUTING.md).

## System shape

Agent Gateway is one Rust binary, `agent-gateway`, built from [`src/`](src/). It has no
database and no sidecar. A React dashboard is served from the same process, built from
[`www/default/`](www/default/).

The process runs two planes.

| Plane | What it serves | Where it binds |
| --- | --- | --- |
| Management plane | REST API and the dashboard. Configuration, secrets, policies, connections, observability. | The bootstrap TLS port, under `/api/v1/…` |
| Data plane | Agent traffic. One or more Agent Surfaces, each with an inbound Access Point and optional outbound Transit Points. | Listeners declared in `gateway.json` |

The customer-facing documentation describes the same system in four layers. The entry,
control, and routing layers are the data plane; the operations layer is the management
plane.

![Four architecture layers: the entry layer exposes network endpoints, the control layer authenticates callers and enforces identity, policy, rate limits, trust checks, and payment rules, the routing layer forwards approved requests, and the operations layer centralises configuration, credential rotation, and observation](docs/assets/diagrams/architecture-layers.png)

An **Agent Surface** is the unit both planes are organised around. It is defined in
[`src/config/agent_surface.rs`](src/config/agent_surface.rs) and carries one Access
Point, one Target, and zero or more Transit Points. Read the surface before changing
anything in the pipeline; almost all proxy behaviour hangs off it.

![Inbound and outbound flows: inbound runs from caller to Access Point to managed agent; outbound runs from managed agent to Transit Point to an external destination](docs/assets/diagrams/inbound-outbound-flows.png)

## State and storage

There is no external datastore.

| Layer | Behaviour |
| --- | --- |
| Runtime | A DashMap cache is authoritative. [`src/state/`](src/state/) holds the per-surface runtime state. |
| Disk | JSON files under `_storage/`, written immediately on change. [`src/storage/`](src/storage/) holds the store traits and the filesystem implementation. |
| Reload | Surfaces are hot-reloadable. A reload swaps the router each port listener serves and keeps the listener bound, so it refuses no connection. Editing `_storage/` by hand needs a restart or `POST /v1/config/reload`, unless `cache_refresh_interval_secs` is set. |

Encryption at rest is optional and lives in [`src/encryption/`](src/encryption/). See
[`docs/CONFIGURATION_RELOAD.md`](docs/CONFIGURATION_RELOAD.md) for reload mechanics and
[`docs/DESIGN_PATTERNS.md`](docs/DESIGN_PATTERNS.md) for the storage-trait and
composite-store patterns.

## Startup

[`src/main.rs`](src/main.rs) parses arguments, loads configuration, and hands over to
[`server::run_axum_proxy`](src/server/orchestrator.rs). `main.rs` initialises
encryption at rest and loads the surfaces before the handover; the orchestrator wires
the stores, listeners, and middleware.

1. Read the bootstrap TOML. `BootstrapConfig` resolves every other path relative to it.
2. Load `gateway.json` and the other files named in `[config_files]`.
3. Open the storage layer and, if enabled, the encryption layer.
4. Create the surface task manager.
5. Seed built-in surface templates from the configured templates directory.
6. Start trust registry listeners.
7. Create the connection point manager for fabric peers, and pre-warm the DID cache.
8. Build the source authentication middleware, then the management and dashboard routers,
   and hand them to the surface task manager. Startup aborts if the JWT verification
   strategy store cannot be opened.
9. Bind listeners and start each surface.
10. Mark the process ready, at which point `/api/v1/health` returns 200.

Connection points come up before the management router and before any surface listener,
so a fabric peer can be reachable while the dashboard is still being assembled.

`server_mode` selects `active` or `standby` at startup. Standby drops listeners and
reports 503 on health. `SIGUSR1` promotes, `SIGUSR2` steps down. See
[`src/server/mode.rs`](src/server/mode.rs). A node booting Active, or promoted, revokes the
API keys of surfaces that no longer exist before its surfaces go live; see
[`SOURCE_AUTH.md`](docs/SOURCE_AUTH.md#provider-keys-when-a-surface-goes-live). Only an Active
node repairs the gateway DID document and brings the `/v1/resolve` index up to the gateway DID
log, at startup or, once promoted, in the background; see
[`CONFIGURATION_RELOAD.md`](docs/CONFIGURATION_RELOAD.md#server-mode).

`SIGTERM` or Ctrl-C stops the process: `main.rs` writes the system metrics history to disk,
shuts down OpenTelemetry, and exits, allowing each step 10 seconds. In-flight requests are not
drained.

## Inbound path

External caller → Access Point → Target. Implemented in
[`src/proxy/handler.rs`](src/proxy/handler.rs). The diagram groups the stages; the
[full order](#full-order) below lists each one.

```mermaid
flowchart TB
    subgraph E["Edge"]
        direction LR
        A1["Source auth, or Resource<br/>Server token"] --> A2[Rate limit] --> A3["Body extraction<br/>(413 over the limit)"] --> A4[MCP wire validation]
    end
    subgraph G["Gateway plane"]
        direction LR
        B0[Agent context] --> B1["Appliance-wide<br/>gateway policy"] --> B2[Gateway OPA] --> B3[AP2 gate] --> B4["A2A version and<br/>request validation"]
    end
    subgraph P["Before forwarding"]
        direction LR
        P1[Egress check] --> P2[Body-size re-check] --> P4[MCP tool policies]
    end
    subgraph C["Caller context"]
        direction LR
        C1[Extension inspection] --> C2[Caller identity] --> C2a["Gateway caller rule"] --> C3[Custom metadata] --> C4["Trust Check, caller leg"]
    end
    subgraph S["Surface plane"]
        direction LR
        D1[Access Point OPA] --> D2["Appliance-wide<br/>surface policy"] --> D3[Surface OPA] --> D4["MCP tool gating, tools/call"]
    end
    subgraph Y["Consent"]
        direction LR
        Y1["Consent preparation<br/>(modern MCP)"]
    end
    subgraph O["Request preparation"]
        direction LR
        O1[Headers] --> O2[Transit token] --> O3[MCP custom metadata] --> O4["Target authentication,<br/>credential delegation"] --> O5[VP injection]
    end
    subgraph Z["Payment"]
        direction LR
        Z1["Circuit breaker<br/>check"] --> Z2["Delegated<br/>agent_pay payment"]
    end
    subgraph F["Forward and respond"]
        direction LR
        F1[Forward] --> F2["Resolve protected<br/>identity"] --> F3["Response processing,<br/>tools/list filter"] --> F4[Metrics]
    end
    E --> G --> P --> C --> S --> Y --> O --> Z --> F
    B4 -. fabric:// Target .-> FP["Surface OPA, MCP tool<br/>gating, target auth,<br/>agent_pay payment"] --> FB([Fabric dispatch]) --> FR["Peer answer: tools/list<br/>filter, response policy"]
```

A `fabric://` Target leaves after request validation. It then runs its own surface policy
and, for MCP, the MCP tool policies and gating, target authentication and credential delegation,
and only then the delegated payment, just before fabric dispatch. It runs its own response
policy on every body of a buffered answer the peer sends back that it relays: a `402`, an
`error`-marked JSON-RPC body, or the error it writes with the peer's `error` text, as it arrives,
and the answer after MCP tool gating on a `tools/list`, before the answer is captured as
delivered; on a modern MCP response it checks the complete result only. Payment is the last step on every
path, so a request is never charged and then refused for a reason that does not depend on payment.
Version negotiation and request validation run on the sending gateway, before
that; the fabric receive pipeline does not run them again.

Each stage is driven from `handler.rs`; the column below names the module holding the
logic.

| Stage | Owns | Lives in |
| --- | --- | --- |
| Source authentication | Establishing the caller's identity with the one method the request's credential selects. A missing or invalid credential is refused with `401`, the body saying only that the credential is missing or invalid and the reason logged, on every Access Point that is not public: a closed one (`access_point.public: false`, set on every surface the admin API creates unless it is public) and a legacy one stored without `public`; also on a public one whose `caller_authentication.on_failure` is `reject` or whose inbound identity is `from_jwt_claim` (a failed caller of every method), and on an MCP Access Point that publishes protected resource metadata (with the discovery challenge for its JWT Bearer method, a plain `401` for any other). Only on a public Access Point is it otherwise passed to policy | [`src/source_auth/`](src/source_auth/), [`src/protocols/protected_resource.rs`](src/protocols/protected_resource.rs) |
| Resource Server token | Replaces source authentication on an MCP surface that sets `mcp_http.authorization`: a bearer token for this resource and its scopes is required, and a missing, invalid or insufficient one is refused at once with a `WWW-Authenticate` challenge, not passed to policy | [`src/mcp/resource_server.rs`](src/mcp/resource_server.rs) |
| Rate limiting | Per-surface request limits; a Transit Point's shared and per-caller limits are checked on the outbound path | [`src/policies/rate_limiter.rs`](src/policies/rate_limiter.rs) |
| Body extraction | Reading the request body once | [`src/proxy/handler.rs`](src/proxy/handler.rs) |
| MCP wire validation | Rejecting malformed or non-active MCP revisions | [`src/mcp/`](src/mcp/) |
| Agent context | Trust-registry context from the original body, as `input.agent` for every policy and Trust Check template | [`src/surface_context/`](src/surface_context/) |
| Appliance-wide gateway policy | The global gateway-plane set, deny-overrides, ahead of the gateway's own policy | [`src/policies/global_policy.rs`](src/policies/global_policy.rs) |
| Gateway OPA | The appliance-level policy gate | [`src/policies/gateway_manager.rs`](src/policies/gateway_manager.rs) |
| AP2 gate | Refusing AP2 while `ap2_experimental` is off | [`src/proxy/handler.rs`](src/proxy/handler.rs), [`src/ap2/`](src/ap2/) |
| A2A version and request validation | Resolving `A2A-Version` against the surface's accepted versions, and checking the JSON-RPC envelope and the request shape as the surface's validation level asks; A2A and AP2 only | [`src/a2a/version.rs`](src/a2a/version.rs), [`src/a2a/methods.rs`](src/a2a/methods.rs) |
| Egress check | Vetting the forward target before the request is charged or forwarded | [`src/egress.rs`](src/egress.rs) |
| Body-size limit | Refusing a body over `[a2a] max_body_size` with `413`, as it is read and again before forwarding; an MCP Access Point reads up to its `mcp_http.max_request_bytes` | [`src/proxy/handler.rs`](src/proxy/handler.rs) |
| MCP tool policies | Per-tool authorization, configured as `target.mcp_tool_policies` | [`src/policies/opa.rs`](src/policies/opa.rs) |
| Extension inspection | Parsing and validating declared extensions (`inspect_message_extensions`) | [`src/protocols/extensions.rs`](src/protocols/extensions.rs) |
| Caller identity | The configured caller identity (`from_mtls`, `from_api_key`, `static`, `from_jwt_claim`) and any inbound identity presentation, which Trust Check depends on. On a direct request, an inbound `from_api_key` or `from_jwt_claim` identifies each caller by the API key or token it presents and replaces any body identity, removing the identity credential the caller sent (an identity binding an upstream gateway injected stays); a caller verified by a method the inbound identity does not read (any method but an API key for `from_api_key`, any but JWT Bearer for `from_jwt_claim`) is served with no inbound identity and its identity proofs are removed; Fabric receive does not read it ([`docs/FABRIC.md`](docs/FABRIC.md)). A Transit Point's own `from_api_key` without `api_key_id`, `from_jwt_claim`, or `from_mtls` without `certificate_id` takes the managed agent's DID from the API key, JWT claim or client certificate its own `source_auth` verified, through the same derivation, and replaces any body identity ([`docs/SOURCE_AUTH.md`](docs/SOURCE_AUTH.md#transit-point-identity-from-its-caller)) | [`src/proxy/caller_identity.rs`](src/proxy/caller_identity.rs), [`src/proxy/outbound_handler/caller_bound_identity.rs`](src/proxy/outbound_handler/caller_bound_identity.rs), [`src/identity/`](src/identity/) |
| Gateway caller rule | The optional `caller_deny` of the appliance-wide and the gateway's own gateway policy, evaluated on the resolved caller; any reason refuses the request as a gateway deny does. Also evaluated on the sending gateway of a `fabric://` Target before its Access Point policy, and on Fabric receive before MCP tool policies and surface policy. Skipped on public discovery reads, and not reached by direct MCP session-revision requests to `proxy://` MCP Targets, MCP Streamable HTTP `GET` and `DELETE`, the Legacy SSE session open on a `fabric://` MCP Target, or Transit Points, nor run on the requests the gateway answers itself (accepted risk) ([`docs/POLICY.md`](docs/POLICY.md#gateway-caller-rule)) | [`src/policies/caller_rule.rs`](src/policies/caller_rule.rs), [`src/policies/gateway_manager.rs`](src/policies/gateway_manager.rs), [`src/policies/global_policy.rs`](src/policies/global_policy.rs) |
| Metadata injection | Operator-defined request metadata (`resolve_metadata_references`) | [`src/protocols/extensions.rs`](src/protocols/extensions.rs) |
| Trust Check, caller leg | TRQP queries feeding policy input. Never denies; OPA decides. On the inbound (Access Point) path, discovery `GET` and `HEAD` requests skip it; any other method on a discovery-like path, such as a `POST` to `{route}/agent.json`, runs it. On the outbound (Transit Point) path, all requests including discovery reads run it. | [`src/trust_registry_verification/`](src/trust_registry_verification/) |
| Access Point OPA | `access_point.inbound_policy`, its own deny gate, independent of the surface policy | [`src/policies/surface_manager.rs`](src/policies/surface_manager.rs) |
| Appliance-wide surface policy | The global surface-plane set, deny-overrides, ahead of the surface's own policy | [`src/policies/global_policy.rs`](src/policies/global_policy.rs) |
| Surface OPA | The per-surface policy gate | [`src/policies/surface_manager.rs`](src/policies/surface_manager.rs) |
| Policy refusal | The answer to a request a gateway-level, Access Point or surface policy refused: an MCP error under the request id on an MCP surface, except for a message on a Legacy SSE session the gateway holds, which keeps its earlier answer; otherwise a plain `403` ([`docs/POLICY.md`](docs/POLICY.md#opa-packages)) | [`src/proxy/handler/policy_refusal.rs`](src/proxy/handler/policy_refusal.rs) |
| Policy input capture | Sends each request and response policy evaluation's masked input and decision to dashboard connections listening to the surface | [`src/policies/input_capture.rs`](src/policies/input_capture.rs), [`POLICY.md`](docs/POLICY.md#policy-input-capture) |
| MCP tool gating | The allow/deny firewall over tool names | [`src/policies/mcp_tool_gating.rs`](src/policies/mcp_tool_gating.rs) |
| Presentation claim | Claiming the proofs of the request's identity presentations once, free requests included: before anything is signed for an `http(s)` or `proxy://` Target, and just before the charge on a `fabric://` Target, which signs the peer's presentation only after the charge; a presentation used before gets `422`, a caller over its limit `429`, a full or unavailable record `503`; the claim is released on every refusal up to the charge, and when the request never left this gateway (an open circuit breaker, a refused connection, a failed Fabric send) ([`SOURCE_AUTH.md`](docs/SOURCE_AUTH.md#identity-presentation-receiver-and-single-use)) | [`src/identity/ssi/vp_replay.rs`](src/identity/ssi/vp_replay.rs), [`src/proxy/handler.rs`](src/proxy/handler.rs) |
| Delegated payment | Deciding whether an `agent_pay` request is chargeable and asking agent-pay to take the payment, last, just before the request is forwarded; receipts, audit, metrics and the payments ledger. Manifest discovery in [`src/gateways/payment_manifest.rs`](src/gateways/payment_manifest.rs) and the held-payment status query in [`src/gateways/payment_case.rs`](src/gateways/payment_case.rs) | [`src/proxy/handler/agent_pay_gate.rs`](src/proxy/handler/agent_pay_gate.rs), [`src/x402/delegate.rs`](src/x402/delegate.rs) |
| Headers | Trace ID, `did:webvh` identity headers (`x-did-identity`, `x-did-signed-identity`), caller-info headers (`x-caller-did`, `x-caller-identity-source`, `x-caller-dna-uai`, `x-gateway-did`), and, after target authentication, the caller key of a surface with `caller_key` for a caller whose JWT was verified on the request; the caller's own copies of these headers are dropped | [`src/proxy/handler.rs`](src/proxy/handler.rs), [`src/proxy/caller_identity.rs`](src/proxy/caller_identity.rs), [`src/proxy/caller_key.rs`](src/proxy/caller_key.rs) |
| Transit token | The token a managed agent echoes back on its Transit Point calls. Fabric receive issues one too, for an HTTP(S) Target | [`src/proxy/transit_token.rs`](src/proxy/transit_token.rs) |
| Credential delegation | Injecting delegated OAuth tokens, or signalling consent. A Target bound by external consent is instead sent its grant by binding, in place of the caller's credentials and caller-info headers, only at its endpoint path on the provider's resource through Strict egress, its route chosen before any payment; the Target's refusal of the token gets one refresh and one retry after the response | [`src/proxy/credential_delegation.rs`](src/proxy/credential_delegation.rs), [`src/proxy/target_grant.rs`](src/proxy/target_grant.rs) |
| VP injection | The deferred identity presentation added to the upstream request | [`src/identity/`](src/identity/) |
| Forward | Vetting the target and sending the request | [`src/egress.rs`](src/egress.rs) |
| Response authentication | On a surface with `target.response_auth`, accepting the Target's response only when it carries a key of the registered managed agent, removing that key header, or, with mTLS, only from a server whose certificate passed the configured trust in the forward's TLS handshake; any other response is refused with `502` before the stages below read it | [`src/proxy/response_auth.rs`](src/proxy/response_auth.rs), [`src/proxy/response_auth/tls.rs`](src/proxy/response_auth/tls.rs) |
| Upstream response bounds | Buffering the upstream response within `[a2a] max_body_size`, the target's `networking.timeout.idle_secs` and its request timeout; `502` over the size or for a compressed body where none was accepted, `504` on a stall. An MCP event-stream passthrough is not buffered. | [`src/proxy/upstream_body.rs`](src/proxy/upstream_body.rs) |
| A2A event streams | Forwarding a direct Target's `text/event-stream` one event at a time, each event given the response checks below; a refused event ends the stream with a JSON-RPC error event | [`src/a2a/streaming.rs`](src/a2a/streaming.rs), [`src/proxy/handler/a2a_stream.rs`](src/proxy/handler/a2a_stream.rs) |
| Protected identity resolution | Deriving the managed agent's DID from its response | [`src/proxy/backend_identity.rs`](src/proxy/backend_identity.rs) |
| Response processing | Rewrites, tool-list filtering, agent cards; the surface response policy on direct answers and on answers sent back over Fabric | [`src/proxy/response_policy.rs`](src/proxy/response_policy.rs), [`src/proxy/handler/response_policy.rs`](src/proxy/handler/response_policy.rs), [`src/gateways/connection_points/message_processor/response_policy.rs`](src/gateways/connection_points/message_processor/response_policy.rs) |
| Metrics | Recording the outcome | [`src/metrics/`](src/metrics/) |

## Outbound path

Managed agent → Transit Point listener → external service. Implemented in
[`src/proxy/outbound_handler.rs`](src/proxy/outbound_handler.rs).

```mermaid
flowchart TB
    subgraph E["Edge"]
        direction LR
        AR["Caller authentication:<br/>source_auth or Resource Server token,<br/>refused when it cannot be enforced"] --> A0[Transit token validation] --> A2[Rate limit] --> A3[Protocol context] --> A4[Header mapping] --> A5[Extension inspection]
    end
    subgraph I["Identity and context"]
        direction LR
        B1[Identity resolution] --> B2[Trusted identity] --> B3[Custom metadata]
    end
    subgraph P["Trust and policy"]
        direction LR
        C0[Trust context] --> C0a["Transit Point<br/>Trust Recorder"] --> C1["Trust Check, target and<br/>managed-agent elements"] --> C2[Gateway OPA] --> C3[Surface OPA] --> C4[Transit Point OPA] --> C5["MCP tool gating, tools/call"]
    end
    subgraph F["Forward and respond"]
        direction LR
        D0[Credential injection] --> D1[Forward] --> D2["Response and<br/>agent-card rewrite"] --> D3[Metrics]
    end
    E --> I --> P --> F
```

Every Transit Point authenticates its caller in the first stage, with its `source_auth` or
Resource Server token, or in the second, with the transit token (when required), unless it is marked
`allow_unauthenticated_callers`; one that cannot be enforced refuses every request there,
before anything is forwarded or any credential resolved (see
[`docs/SOURCE_AUTH.md`](docs/SOURCE_AUTH.md#transit-point-callers)). All Transit Point
requests, including discovery reads (a `GET` or `HEAD` of a discovery document such as an agent
card directly below the Transit Point), require transit token validation when configured to require it and must pass through all
trust and policy checks. However, the caller is reported to the target as unauthenticated
(`CallerAssertion::Unauthenticated`) because discovery is metadata-only and should not identify
the requester to the upstream. The request still meets a Transit Point's `source_auth` or
Resource Server token requirements, but on a Transit Point that authenticates its callers with
the transit token alone, a discovery read is forwarded with no caller identity to the target,
though the transit token must be present and valid. The outbound path evaluates all three
OPA scopes (gateway, surface, and Transit Point) for every request, including discovery reads.

## Full order

Inbound:

source auth (or, on an MCP surface with `mcp_http.authorization`, the Resource Server
token, which refuses rather than passing to policy) → rate limit → body extraction (`413`
over `[a2a] max_body_size`, or over `mcp_http.max_request_bytes` on MCP) → MCP
wire validation and context → agent
context → appliance-wide gateway policy → gateway OPA → AP2 gate → A2A version negotiation
and request validation (A2A and AP2) (a `fabric://` Target leaves here: MCP tool policies for
MCP, caller identity, the gateway caller rule, its own policy, MCP tool gating, target
authentication and credential delegation, delegated payment, fabric dispatch, then on the peer's
answer the `tools/list` filter and its own response policy) →
forward-target egress check → body-size re-check (a body the gateway grew, and an
MCP Access Point's body over `max_body_size`) → MCP tool
policies → extension inspection → caller identity → gateway caller rule (appliance-wide,
then the gateway's own) → custom metadata → Trust Check (caller leg) → Access Point OPA → appliance-wide surface policy → surface OPA → MCP tool gating
(`tools/call`) → consent preparation (modern MCP) → identity and caller-info headers → transit
token generation → MCP custom metadata → target authentication → credential delegation and
consent → presentation claim (on a `fabric://` Target the peer's presentation is signed after it,
once the payment is taken) → deferred VP injection → Target circuit breaker check → delegated `agent_pay` payment (an
A2A proxy or MCP proxy Target is charged here too, once the proxy is found and its own checks have
passed) → mirroring → forward → resolve protected identity → response processing, including the
`tools/list` filter → metrics.

Outbound:

caller authentication (a Transit Point whose caller authentication cannot be enforced, or
whose surface sets `transit.source_auth`, is refused here; otherwise its `source_auth`, or on
a Transit Point with `mcp_http.authorization` the Resource Server token) →
transit token validation → rate limit → protocol context → variant check (a variant whose
Transit Point sets other gating or policies than the base surface's is refused with `403`) →
Fabric hop check (a `fabric://` Transit Point refuses a call past the hop limit with `508`) →
Transit Point header mapping
(A2A and AP2) → outbound extension inspection (A2A) → identity resolution → trusted
identity → custom metadata → trust context → Transit Point Trust Recorder (writes the calling
agent's records in the background on every request except a discovery read, never waits or refuses; see
[`docs/SOURCE_AUTH.md`](docs/SOURCE_AUTH.md#transit-point-trust-recorder)) → Trust Check (the Transit Point's own list; its
managed-agent elements ask about the managed agent calling out, see
[`docs/POLICY.md`](docs/POLICY.md#self-recognition-check)) → gateway OPA →
surface OPA → Transit Point OPA → MCP tool gating (`tools/call`) → delegated credential base path check → credential injection →
forward (the identity presentation sent names the destination's origin as its receiver, or the
peer's Connection Point DID for a `fabric://` Transit Point, whose caller's own presentations are
removed first; a `proxy://` Transit Point is answered by its MCP Proxy, whose backend gets only a
`consent_mode: external` grant) → answer identity check (a `fabric://` destination on a surface
with a managed identity, as on the Target path; see
[`docs/FABRIC.md`](docs/FABRIC.md)) → response and agent-card rewrite → metrics. A discovery read (a `GET` or `HEAD` of a discovery document on the Transit Point) runs
the same stages, transit token validation included, except identity resolution and the self
recognition check: it has no body to resolve an identity from, so it reaches Trust Check and
policy without a resolved identity.

This page is the authority on pipeline ordering. When it disagrees with a summary
elsewhere, the source is the arbiter and this page is corrected.

## Fabric path

A `fabric://{gateway_id}/{surface_id}` Target routes to a surface on another gateway
over DIDComm rather than HTTP.

```mermaid
sequenceDiagram
    participant A as Agent
    participant G1 as Gateway 1
    participant M as DIDComm mediator
    participant G2 as Gateway 2
    participant T as Target
    A->>G1: Request to a surface with a fabric:// Target
    G1->>M: Encrypted forward-request, lifetime capped at 3480 s
    M->>G2: Deliver
    Note over G2: Sender authorization: the Connection Point DID<br/>must belong to a paired Remote gateway
    Note over G2: Envelope admission: expiry at most one hour ahead,<br/>and not already seen for this sender and message id
    Note over G2: Hop count: at most 8 Fabric crossings,<br/>peer's hop count and transit tokens removed
    Note over G2: Surface lookup, source auth, then the inbound path
    G2->>T: Forward
    T-->>G2: Response
    G2-->>M: Reply
    M-->>G1: Deliver
    G1-->>A: Response
```

This is the buffered forward: one `forward-request` and one `forward-response`, used for
legacy MCP, A2A and HTTP. Modern (`2026-07-28`) MCP crosses Fabric as a
framed stream instead, so responses and subscriptions can stream:

```mermaid
sequenceDiagram
    participant G1 as Gateway 1
    participant M as DIDComm mediator
    participant G2 as Gateway 2
    participant T as Target
    G1->>M: capabilities-query (nonce)
    M->>G2: Deliver
    Note over G2: Only an active paired peer gets an answer,<br/>the offer is kept for 5 minutes
    G2-->>G1: capabilities-disclose (via mediator)
    G1->>G2: frame: Open (offer nonce, surface, deadline)
    Note over G2: Admission: offer, exposure, limits, replay,<br/>then the receive pipeline
    G1->>G2: frame: RequestData ... RequestEnd
    G2-->>G1: frame: Credit (request bytes)
    G2->>T: Forward
    T-->>G2: Response, JSON or SSE
    G2-->>G1: frame: Start, Data ..., End
    G1->>G2: frame: Credit (response bytes), EndAck
```

Every frame is its own encrypted DIDComm message through the mediator; the diagram
draws frames directly between the gateways for brevity. The negotiated capabilities are
cached per peer for 5 minutes, so later streams skip the query. Each
direction has its own byte credit, and a refused Open is answered with an `Error` frame
saying why rather than left to time out: a stale offer makes the sender negotiate again,
and an older peer whose surface does not admit modern MCP reaches the caller as `-32022`,
as from a legacy-only endpoint.

| Direction | Entry point |
| --- | --- |
| Send | [`src/proxy/fabric_forward.rs`](src/proxy/fabric_forward.rs) |
| Receive | [`src/gateways/connection_points/message_processor.rs`](src/gateways/connection_points/message_processor.rs) |
| Framed streams | [`src/proxy/fabric_stream/`](src/proxy/fabric_stream/) |

On receive, sender authorization, envelope admission, meaning expiry and replay checks,
and the hop count check run **before** surface lookup and source auth; a framed stream resolves
its surface and variant when it opens, so it reads the hop count after them. A request forwarded to
an HTTP(S) Target of a surface with Transit Points carries a transit token the receiving
gateway issued, naming the peer, the hop count and any caller the receiving surface verified,
and opening the surface's Transit Points as an Access Point's token does (see
[`docs/FABRIC.md`](docs/FABRIC.md#chains-across-gateways)). Each gateway keeps its own trust
boundary: an identity presentation is attributed to the caller only when its issuer is
one of that connection's issuers. A presentation from any issuer must also name the receiving
Connection Point DID in its `domain`, or the request is refused with `422` before issuer
attribution, and is claimed once, just before the request is charged; a message admitted but
never answered releases its claim, so its redelivery is accepted, unless its request was already
dispatched toward the Target ([`docs/FABRIC.md`](docs/FABRIC.md#peer-issuer-dids)). A gateway never forwards a caller's own
presentation to a peer: it removes it, and sends its own when `inject_vp` is on.

See [`docs/FABRIC.md`](docs/FABRIC.md) for the attestation format, the connection-issuer
set, the receive-path attribution rule, and envelope replay protection.

## Invariants

Breaking one of these is a correctness bug, not a style question.

| Invariant | Consequence if broken |
| --- | --- |
| Gateway OPA runs before surface OPA, and a gateway deny is final. | A surface could override an appliance-wide decision. |
| Both policy planes fail closed. A missing, broken, or wrong-package policy denies. | A malformed policy would silently allow traffic. |
| The wrong OPA package denies. Gateway policy is `gateway.policy`, surface policy is `surface.policy`. | Policy that looks loaded would never be consulted. |
| DNS is resolved once per forward, and the request is pinned to that address with redirects disabled. | A host could rebind to an internal or metadata address between vetting and connect. |
| DashMap is authoritative at runtime; disk is written immediately. | Reads and writes would disagree after a reload. |
| Identity attribution fails closed. A presentation that does not verify never becomes the caller identity. | An unverified DID would reach policy as if it were proven. |
| An agent presentation is accepted only when its proof `domain` names this gateway, built from configuration and never from the request's `Host`, and only once, in a format whose signature has one encoding: the claim is made before the request is charged or forwarded, and fails closed when the record is full or unavailable. The proofs are kept in the single-use store, so a restart, and with `dynamodb` every node, refuses a copy; only the limits and the `agent_gateway_vp_proof_records` gauge are per node. Over Fabric the receiver is the Connection Point DID, whatever issuer signed the presentation. A presentation the gateway sends to a Fabric peer or an http(s) destination names that receiver; one on a direct answer or to an MCP Proxy carries a reserved label, which names no receiver; the agent card's carries no domain, and a Target with no receiver gets none. A Transit Point checks no caller presentation: it is not its receiver and passes it on ([`SOURCE_AUTH.md`](docs/SOURCE_AUTH.md#identity-presentation-receiver-and-single-use)). | A receiver would accept a presentation meant for another, or one it already accepted. |
| Every event of a forwarded A2A event stream gets the response checks a non-streaming reply gets before it is sent, and one that fails them ends the stream. | Streaming would bypass the response policy and the agent identity credential. |
| A caller whose source authentication failed is never forwarded with the surface's stored target credential, or the A2A proxy's Direct Line secret, on the inbound and Fabric forwarding paths (direct, `proxy://` MCP, `a2a-proxy://`, Fabric send, Fabric receive). The gateway's own agent card fetch is not a forward: on Fabric receive a `GET` of the card path is answered by a new bodiless `GET` the gateway builds, which carries the target credential and none of the caller's headers, body or credentials. | An unauthenticated caller would reach the Target with the operator's credential. |
| A Transit Point authenticates its caller with a transit token, a Resource Server token, or its `source_auth`, before anything is forwarded or any credential resolved, unless it is marked `allow_unauthenticated_callers`; one whose caller authentication cannot be enforced refuses every request. Discovery reads (`GET`/`HEAD` of discovery documents) on a Transit Point configured with `require_transit_token: true` must carry a valid transit token and undergo the same trust context collection, Trust Check evaluation, and all three levels of OPA policy evaluation as other requests. A Transit Point with `require_transit_token: false` allows discovery reads without a token, but still checks one the agent sends: a valid one names the caller to policy, an invalid one is ignored. | Anyone who reaches a Transit Point would call its target as this gateway, with its target credentials, and discovery reads would leak the target's metadata to unauthenticated callers. |
| A managed agent receives the caller-info and `did:webvh` identity headers (`CallerHeaders::NAMES`) only as this gateway sets them: the inbound path and Fabric receive drop every copy a caller or a peer gateway sent, and a Transit Point sends its target none of them. | The agent, or a Transit Point's target, could not rely on these headers. |
| A transit token issued for a request that arrived over Fabric names the peer gateway, never carries a `sub`, and its only principal (`fabric.principal_hash`) is the caller the receiving surface's own source authentication verified, set only when that authentication tells a partner's users apart; nothing the peer says about its caller becomes one. It opens the Transit Points of the surface that served the request, as an Access Point's token does, keys a delegated credential only on one that sets `delegated_credentials_for_fabric_callers`, and the agent gets only the token this gateway issued. | A partner gateway's word about a user could unlock that user's grants, or a token a peer sent could reach the agent. |
| Fabric receive releases its Target's per-user delegated credentials only on a view whose HTTP or HTTPS Target sets `delegated_credentials_for_fabric_callers` beside caller authentication that tells a partner's users apart, checked on every request, and then only the grant kept under the receiving surface for the caller that surface verified, never one a partner names; it never starts consent for a legacy Fabric request. The check treats any `jwt_bearer` method with a verification strategy and an audience as telling users apart, so a static `target_auth` JWT the partner presents for every user keys one grant for all of them. A Transit Point's `delegated_credentials_for_fabric_callers` releases a grant only beside caller authentication that tells a partner's users apart, checked when the token is issued and again on the call, and a Transit Point never starts consent, legacy or `2026-07-28`, for a caller a Fabric-issued token names: it releases only a grant that already exists. | One partner credential would key one grant for all of the partner's users, a partner could pick whose grant it is sent, or an authorization URL relayed through a partner would let it bind its own account. |
| The Target credential, and any delegated credential, is attached only to a request for the Target's origin and under its base path; any other URL is refused with `400 target_path_refused` and the credential never follows a redirect or reaches a traffic mirror ([Target base path](docs/CREDENTIAL_DELEGATION.md#target-base-path), [Target Credential Scope](docs/PROTOCOLS.md#target-credential-scope)). It is withheld under `target_https` and `target_source_auth` `enforce` where the Target is not https or the leg does not check its callers ([Target credential rules on the request path](docs/CREDENTIAL_DELEGATION.md#target-credential-rules-on-the-request-path)). A caller header spelled like a credential header (compared without regard to case or to `_` against `-`) is dropped on every leg ([Credential headers on a Transit Point](docs/CREDENTIAL_DELEGATION.md#credential-headers-on-a-transit-point)). | The operator's credential or a delegated grant would reach another host or path, or a caller could supply or replace it. |
| On a surface with `target.response_auth`, every hop to the Target (the direct forward and its streams, the Legacy SSE fallback, the gateway's own agent card fetch, Fabric receive with its policy card read, MCP tool discovery of a saved surface, and the dashboard's display-name card read) checks the Target's response right after the Target answers, before identity resolution, response policy, payment capture or anything else reads it, and a response that fails is refused with `502` (the display-name read shows no name) and never used; a hop that cannot check the setting on the URL it sends to sends nothing ([Response authentication](docs/SOURCE_AUTH.md#response-authentication)). | A server answering in the managed agent's place would get its responses, and the managed agent's identity, trusted. |
| Every Fabric send sets its own hop count, never a copy a caller, agent or peer sent, and a request past 8 Fabric crossings is refused. | Agents that call each other through their gateways could pass a request back and forth without end. |
| The Agent Surface is the only routing unit. | Routing behaviour would drift away from what an operator configured. |
| Signing through a trust agent fails closed. There is no fallback to the gateway's own key once a surface maps a trust agent key, or once the gateway-wide default names one; a surface or issuer mapping that cannot be read counts as a mapping; and a rotation of the control key never makes the gateway sign locally. | Tokens would be signed by a different issuer key than callers were told, or a tenant's tokens by the operator's key. |
| Only an `active` Agent Surface serves traffic or claims a route; a `disabled` or `deleted` one is skipped by every listener, and the admin API refuses to save a surface with status `deleted` (`400`). | A surface its operator deleted or switched off would keep answering, or hold a route another surface needs. |
| A surface charges only through agent-pay. An enabled local x402 or MPP policy fails closed with `503 payment_unavailable` over HTTP and over the fabric, and cannot be saved. | A surface its operator meant to charge would forward requests unpaid. |

## Module map

Every top-level entry in [`src/`](src/), what it owns, and where to read about it. Where
no document exists, the Document column says **Source only** and names the file to start
from.

### Request handling

| Module | Owns | Document |
| --- | --- | --- |
| [`proxy/`](src/proxy/) | Both pipelines, surface manager, listener lifecycle, response policy, bounded upstream response reads, the traffic mirror send path shared by the direct, `fabric://` and owned MCP Proxy forwards (`mirror.rs`, through the egress guard), the per-caller key a surface's Target receives (`caller_key.rs`), the Response authentication check (`response_auth.rs`), and the agent card preview of the management API (`card_preview.rs`) | [Inbound path](#inbound-path), [Outbound path](#outbound-path), [Caller keys](docs/CREDENTIAL_DELEGATION.md#caller-keys), [Response authentication](docs/SOURCE_AUTH.md#response-authentication), [Agent card preview](docs/PROTOCOLS.md#agent-card-preview) |
| [`server/`](src/server/) | Startup orchestration, TLS, WebSocket, active/standby mode | [`CONFIGURATION_RELOAD.md`](docs/CONFIGURATION_RELOAD.md) |
| [`state/`](src/state/) | Per-surface runtime state shared across handlers | [`DESIGN_PATTERNS.md`](docs/DESIGN_PATTERNS.md) |
| [`protocols/`](src/protocols/) | Protocol-agnostic extension inspection, metadata injection, header rules, and RFC 9728 protected resource metadata and challenges shared by A2A, MCP, and others (the resource side; the authorization server side is `authz_metadata/`) | [`PROTOCOLS.md`](docs/PROTOCOLS.md) |
| [`surface_context/`](src/surface_context/) | The types that become OPA policy input | [`POLICY.md`](docs/POLICY.md) |
| [`egress.rs`](src/egress.rs) | The DNS-pinning SSRF guard used by every outbound sink except DID resolution, which relies on the resolver's host policy | [`POLICY.md`](docs/POLICY.md), [DID resolution host policy](docs/POLICY.md#did-resolution-host-policy) |
| [`http_client.rs`](src/http_client.rs) | Shared reqwest client defaults | Source only: [`src/http_client.rs`](src/http_client.rs) |
| [`url_validation.rs`](src/url_validation.rs) | SSRF checks on operator-supplied URLs | [`POLICY.md`](docs/POLICY.md) |

### Protocols

| Module | Owns | Document |
| --- | --- | --- |
| [`a2a/`](src/a2a/) | A2A-specific schema, auth, errors, agent-card URL rewriting, event-stream forwarding | [`PROTOCOLS.md`](docs/PROTOCOLS.md) |
| [`a2a_proxies/`](src/a2a_proxies/) | Exposing a non-A2A agent as an A2A endpoint | [`PROTOCOLS.md`](docs/PROTOCOLS.md) |
| [`mcp/`](src/mcp/) | MCP wire handling, metadata, transports | [`MCP_TOOL_GATING.md`](docs/MCP_TOOL_GATING.md), [`PROTOCOLS.md`](docs/PROTOCOLS.md) |
| [`mcp_proxies/`](src/mcp_proxies/) | Exposing REST APIs as MCP tool servers | [`PROTOCOLS.md`](docs/PROTOCOLS.md) |
| [`ap2/`](src/ap2/) | AP2, experimental and disabled by default | [`PROTOCOLS.md`](docs/PROTOCOLS.md) |
| [`comm/`](src/comm/) | DIDComm message construction and handling | [`FABRIC.md`](docs/FABRIC.md) |
| [`messages/`](src/messages/) | Stored DIDComm message records | [`FABRIC.md`](docs/FABRIC.md) |

### Identity and trust

| Module | Owns | Document |
| --- | --- | --- |
| [`identity/`](src/identity/) | Agent DIDs, `did:webvh` logs, credential issuance, VP verification, display names (including dashboard-only managed-agent Agent Card names); `handlers/surface_target_auth.rs` checks a surface save against the Target authentication rules, refusing or warning by rule mode, and `handlers/surface_caller_key.rs` against the caller key rules | [`SOURCE_AUTH.md`](docs/SOURCE_AUTH.md#managed-identity), [`POLICY.md`](docs/POLICY.md) |
| [`source_auth/`](src/source_auth/) | JWT bearer, API key, DID Auth, mTLS on the inbound edge, and a Transit Point's `source_auth` | [`SOURCE_AUTH.md`](docs/SOURCE_AUTH.md) |
| [`event_hook/`](src/event_hook/) | Operator-configured notifications of Connection Point lifecycle events to a receiver: signed, sequenced, delivered from background tasks with retries, nothing persisted. `directory.rs` is the cached client of the operator-configured mediator directory, whose entries `mediators/` lists next to stored records | [`INTEGRATIONS.md`](docs/INTEGRATIONS.md#event-hook), [`INTEGRATIONS.md`](docs/INTEGRATIONS.md#mediator-directory) |
| [`didauth/`](src/didauth/) | The DID Auth challenge and JWS ceremony | [`SOURCE_AUTH.md`](docs/SOURCE_AUTH.md#did-auth) |
| [`jwt_bearer/`](src/jwt_bearer/) | JWT verification strategies and JWKS fetching | [`SOURCE_AUTH.md`](docs/SOURCE_AUTH.md) |
| [`authz_metadata/`](src/authz_metadata/) | Fetching and validating an authorization server's metadata document (RFC 8414, then OpenID Connect discovery) through a pinned, bounded GET, for callers that need an issuer's token endpoint and JWKS URI, the client profile credential providers are checked against (JWKS URI optional), and the issuer rules protected resource metadata (`protocols/protected_resource.rs`) applies to the authorization servers it advertises | [`SOURCE_AUTH.md`](docs/SOURCE_AUTH.md#authorization-server-metadata-module-developer-reference) |
| [`api_keys/`](src/api_keys/) | Data-plane API keys | [`SOURCE_AUTH.md`](docs/SOURCE_AUTH.md) |
| [`certificates/`](src/certificates/) | TLS and mTLS certificate records | [`SOURCE_AUTH.md`](docs/SOURCE_AUTH.md#mtls) |
| [`vault_identity/`](src/vault_identity/) | Identity material for API keys and certificates | Source only: [`src/vault_identity/mod.rs`](src/vault_identity/mod.rs) |
| [`issuers/`](src/issuers/) | Issuer records with generated `did:web` / `did:webvh` DIDs | Source only: [`src/issuers/mod.rs`](src/issuers/mod.rs) |
| [`authorities/`](src/authorities/) | Local record of external authority DIDs used as trust anchors; a delete is refused while a Trust Check or Trust Recorder entry uses one | [`POLICY.md`](docs/POLICY.md#the-authority-of-a-trust-check) |
| [`trust_registries/`](src/trust_registries/) | Trust registry connection records, their connection-point and admin-DID transports ([`transport.rs`](src/trust_registries/transport.rs)), display-name reference fields. A stored registry is addressed by its id (`RegistryAddress::Stored`), so a request goes over that registry's own connection; one addressed by DID (`RegistryAddress::Did`) is the requesting tenant's registry, else an appliance-wide one, else a temporary connection | [`POLICY.md`](docs/POLICY.md#trust-check) for Trust Check. Records: [`src/trust_registries/mod.rs`](src/trust_registries/mod.rs) |
| [`trust_registry_verification/`](src/trust_registry_verification/) | TRQP queries, Trust Check, the Trust Recorder and its last-outcome status | [`POLICY.md`](docs/POLICY.md), [`SOURCE_AUTH.md`](docs/SOURCE_AUTH.md#recorder-status) |
| [`sts/`](src/sts/) | RFC 8693 token exchange, ID-JAG issuance and redemption, and Workload Authorization Grant redemption at the MCP issuer for registered workload issuers | [`STS.md`](docs/STS.md) |
| [`vta/`](src/vta/) | Signing with the gateway's own keys through the VTA signing library, `vta-signing` (`local/`), and delegating private-key operations to a Verifiable Trust Agent: the signing backends (`CredentialAuthority`, DI issuers), the Trust Task client, stored connections, per-surface and per-issuer key selection (`key_directory.rs`), the DID method of the contexts it creates and the logs it hosts for them (`context_did.rs`), control-key rotation (`control_rotation.rs`) and network isolation (`isolation.rs`) | [`TRUST_AGENT_SIGNING.md`](docs/TRUST_AGENT_SIGNING.md) |

### Policy

| Module | Owns | Document |
| --- | --- | --- |
| [`policies/`](src/policies/) | Regorus OPA evaluation, both planes, tool gating, rate limits, circuit breaker, policy input capture | [`POLICY.md`](docs/POLICY.md), [`MCP_TOOL_GATING.md`](docs/MCP_TOOL_GATING.md) |

### Payments

| Module | Owns | Document |
| --- | --- | --- |
| [`x402/`](src/x402/) | Mapping agent-pay's answers (`delegate.rs`); the chargeable-request matching (`middleware.rs`) and payment-header parsing the agent-pay gate shares; the store and admin API for x402 transactions recorded before local x402 payment was withdrawn, kept as they are and readable: nothing writes a new one or settles, retries or recovers them, only a settlement-complete from a transaction's own facilitator gateway completes one whose settlement is still in progress, and the daily retention cleanup deletes only final records, so an unsettled one stays until an operator deletes it through the admin API, which deletes a record at any stage. It verifies no payment and is not an x402 facilitator | [`CONFIGURATION_REFERENCE.md`](docs/CONFIGURATION_REFERENCE.md#surface-payment-policy) |
| [`mpp/`](src/mpp/) | The local MPP policy configuration a stored surface still loads, the MPP challenge and credential wire formats the agent-pay gate relays, and the admin API for MPP transactions recorded before local MPP payment was withdrawn. It verifies no payment | [`CONFIGURATION_REFERENCE.md`](docs/CONFIGURATION_REFERENCE.md#migrating-older-policies) |
| [`payments_ledger/`](src/payments_ledger/) | One record per delegated payment call: a bounded in-memory window served at `/api/admin/payments`, and append-only hourly segment files kept 7 days | [`CONFIGURATION_REFERENCE.md`](docs/CONFIGURATION_REFERENCE.md#taking-the-payment), [`RBAC.md`](docs/RBAC.md) |
| [`payment_credentials.rs`](src/payment_credentials.rs) | Dispute-evidence credentials | Source only: [`src/payment_credentials.rs`](src/payment_credentials.rs) |

### Federation

| Module | Owns | Document |
| --- | --- | --- |
| [`gateways/`](src/gateways/) | Remote gateway records (peers and payment gateways, kept apart by `role_scope.rs`; `usage.rs` says what still depends on one), pairing, connection points (`connection_points/first_call_retry.rs` repeats a new one's first mediator call while a mediator the directory lists refuses its DID; other mediators fail at once; `mediator_access.rs` holds the pause of a pairing until its mediator admits the new DIDs), issuer attestation, envelope replay | [`FABRIC.md`](docs/FABRIC.md), [`INTEGRATIONS.md`](docs/INTEGRATIONS.md#event-hook) |
| [`mediators/`](src/mediators/) | DIDComm mediator connections | [`FABRIC.md`](docs/FABRIC.md), [`PER_GATEWAY_MEDIATOR_FEDERATION.md`](docs/PER_GATEWAY_MEDIATOR_FEDERATION.md) |

### Management plane

| Module | Owns | Document |
| --- | --- | --- |
| [`auth/`](src/auth/), [`auth_manager/`](src/auth_manager/) | Dashboard login: passkey, SAML and OpenID Connect, sessions, and `fabric` CLI browser login (in-memory single-use codes, so one gateway instance) | [`CONFIGURATION_REFERENCE.md`](docs/CONFIGURATION_REFERENCE.md#samljson), [`oidc.json`](docs/CONFIGURATION_REFERENCE.md#oidcjson), [`ACCESS_TOKENS.md`](docs/ACCESS_TOKENS.md#cli-browser-login), [`TERMS_AND_CONSENT.md`](docs/TERMS_AND_CONSENT.md#gating-the-session) |
| [`rbac/`](src/rbac/) | Management API role enforcement | [`RBAC.md`](docs/RBAC.md) |
| [`access_tokens/`](src/access_tokens/) | Management PATs, delegation, resource patterns; the permissions that cover each management route for a PAT with feature scopes live in [`auth_manager/route_scopes.rs`](src/auth_manager/route_scopes.rs) | [`ACCESS_TOKENS.md`](docs/ACCESS_TOKENS.md#feature-scopes) |
| [`tenancy/`](src/tenancy/) | Tenant context and record ownership | [`ACCESS_TOKENS.md`](docs/ACCESS_TOKENS.md) |
| [`surfaces/`](src/surfaces/) | Agent Surface CRUD | Source only: [`src/surfaces/mod.rs`](src/surfaces/mod.rs) |
| [`surface_templates/`](src/surface_templates/) | Built-in and user surface templates | [`templates README`](config/examples/agent_surface_templates/README.md) |
| [`agents_api/`](src/agents_api/) | `/agents-api/v1/onboard` (needs `identity.issue`, as `/v1/identity/issue` does) issues an agent identity from identity fields and returns its DID; `/agents-api/v1/sign-jwt` (needs `settings.edit`) signs a JWT with the key of an agent DID the gateway holds; `/agents-api/v1/verify-jwt` (public) verifies one | Source only: [`src/agents_api/handlers/`](src/agents_api/handlers/). The onboarding capture endpoint is in `identity/`; see [`AGENT_ONBOARDING_CAPTURE.md`](docs/AGENT_ONBOARDING_CAPTURE.md). |
| [`terms/`](src/terms/) | Terms versions, acceptance records, consent gating | [`TERMS_AND_CONSENT.md`](docs/TERMS_AND_CONSENT.md) |
| [`credential_providers/`](src/credential_providers/) | OAuth credential provider records; `references.rs` lists what still uses a provider or a secret, so deleting or retyping one can be refused | [`CREDENTIAL_DELEGATION.md`](docs/CREDENTIAL_DELEGATION.md) |
| [`delegation_vault/`](src/delegation_vault/) | Per-caller OAuth tokens, the consent flow, and the shape of governance audit records. `consent_confirmation.rs` decides whether a legacy consent link confirms its caller at their identity provider, and checks that sign-in at `{callback_path}/confirm` before the vendor. `consent_cookie.rs` is a layer on every inbound and outbound listener that takes the consent binding cookie off each request before any handler or relay reads it, and strips a consent `Set-Cookie` the gateway did not write from each response. `service_token.rs` obtains and caches the gateway's own provider tokens for delegation bindings and target authentication; `jwt_assertion.rs` signs the RFC 7523 assertions. Tokens are encrypted only when encryption at rest is enabled; grants by binding (external consent) are kept only then and only with `AG_IDENTITY_HASH_PEPPER` set, sent only to their provider's `resource` origin, and revoked at the vendor when their provider or binding is removed (`identity/handlers/surface_grants.rs`). The connect API (`connect_api.rs`, pending connects in `connects.rs`) starts and completes external consent, holding the PKCE verifier and redeeming the code (`token_endpoint.rs`); `release.rs` refreshes a grant single-flight, on a task of its own, before it is sent and refuses with fixed reasons; `revocation.rs` revokes removed grants, leaving to the sweep those whose vendor account's authorization it cannot tell is unused; `sweep.rs` removes daily what can never be released, and decides those revocations, and removes hourly the consents past their time limit. `consent_age.rs` holds the consent time limit: the limits a binding, its provider and `[credential_policy]` set, and whether a stored consent is still within them, checked wherever a credential is read to be injected or refreshed. | [`CREDENTIAL_DELEGATION.md`](docs/CREDENTIAL_DELEGATION.md) |
| [`audit/`](src/audit/) | Governance audit pipeline: event catalog, per-sink selection, producer, durable journal, and per-sink delivery to the VP Audit Log and Governance Audit integrations. `log_files.rs` owns the VP Audit Log on disk — rotation of the live file, the rotated files behind it, their retention, and the bounded backwards reader every audit read walks the history with; `audit_log_sink.rs` appends and rotates; `security_chain.rs` keeps the hash-chained security records of trust agent changes and refusals (`trust_agent_changes.rs`) | [`OBSERVABILITY.md`](docs/OBSERVABILITY.md#governance-audit-forwarding) |
| [`integrations/`](src/integrations/) | Webhooks, notifications, and outbound integrations | [`INTEGRATIONS.md`](docs/INTEGRATIONS.md) |
| [`secrets/`](src/secrets/) | Secret records and the loader schemes | [`CONFIGURATION_REFERENCE.md`](docs/CONFIGURATION_REFERENCE.md#secret-references) |

### Platform

| Module | Owns | Document |
| --- | --- | --- |
| [`config/`](src/config/) | Bootstrap parsing, `AgentSurface`, variants, limits, loaders; `target_auth_rules.rs` holds the rules Target authentication must meet (header, value format, https Target, a leg that checks its callers); `caller_key.rs` the surface's `caller_key` setting and its rules; `route_claims.rs` the prefixes `gateway.json` serves, no two of which may serve the same path, and whether a surface prefix serves a surface route | [`CONFIGURATION_RELOAD.md`](docs/CONFIGURATION_RELOAD.md) |
| [`storage/`](src/storage/) | Store traits, filesystem JSON, config cache, DID artifacts, advisory file locks shared across nodes | [`DESIGN_PATTERNS.md`](docs/DESIGN_PATTERNS.md) |
| [`encryption/`](src/encryption/) | Encryption at rest and key sources | [`CONFIGURATION_REFERENCE.md`](docs/CONFIGURATION_REFERENCE.md#configtoml) |
| [`backup_restore/`](src/backup_restore/) | `.agbak` backup and restore | [`DEVELOPMENT.md`](docs/development/DEVELOPMENT.md) |
| [`export/`](src/export/) | Redacted `.atgx` storage export | [`DEVELOPMENT.md`](docs/development/DEVELOPMENT.md) |
| [`observability/`](src/observability/) | Tracing, policy audit events, dashboard event stream, identity view and caller names | [`OBSERVABILITY.md`](docs/OBSERVABILITY.md) |
| [`metrics/`](src/metrics/) | Metric collection, retention, aggregation | [`OBSERVABILITY.md`](docs/OBSERVABILITY.md) |
| [`component_tests/`](src/component_tests/) | Frozen legacy cross-module tests; takes no additions | [`TESTING.md`](docs/development/TESTING.md#legacy-component-tests) |
| [`component_test_freeze.rs`](src/component_test_freeze.rs) | Failure message of the component test freeze guard | [`TESTING.md`](docs/development/TESTING.md#legacy-component-tests) |

## Where to look

| Question | Start here |
| --- | --- |
| How does a request get routed? | [`src/config/agent_surface.rs`](src/config/agent_surface.rs), then [`src/proxy/handler.rs`](src/proxy/handler.rs) |
| Why was my request denied? | [`src/policies/`](src/policies/) and [`docs/POLICY.md`](docs/POLICY.md) |
| What does a policy see in `input`? | [`src/surface_context/`](src/surface_context/) |
| How is a surface reloaded? | [`src/proxy/surface_manager.rs`](src/proxy/surface_manager.rs) and [`docs/CONFIGURATION_RELOAD.md`](docs/CONFIGURATION_RELOAD.md) |
| Where is a record persisted? | [`src/storage/filesystem.rs`](src/storage/filesystem.rs) and `[storage_paths]` in the bootstrap TOML |
| How does the dashboard talk to the backend? | The management routes in [`src/identity/router.rs`](src/identity/router.rs), mounted by [`src/server/orchestrator.rs`](src/server/orchestrator.rs) |
| How does a call reach another gateway? | [`src/proxy/fabric_forward.rs`](src/proxy/fabric_forward.rs) and [`docs/FABRIC.md`](docs/FABRIC.md) |
| What starts at boot, and in what order? | [`src/server/orchestrator.rs`](src/server/orchestrator.rs) |

## Related

- [`docs/README.md`](docs/README.md): index of the implementation references.
- [`CONTEXT.md`](CONTEXT.md): the project glossary.
