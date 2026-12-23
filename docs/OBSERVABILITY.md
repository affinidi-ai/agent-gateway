# Observability Internals

Use the hosted [observability documentation](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/concepts/observability/)
and [reference](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/reference/observability/)
for monitoring and operator guidance. This page documents internal event and correlation contracts
for the checked-out source revision.

## Dashboard WebSocket

[`WsState`](../src/server/websocket.rs) wraps a Tokio broadcast sender. Each connected dashboard
WebSocket subscribes independently after any configured authentication check; a slow receiver that
lags skips the updates it missed and keeps reading rather than blocking producers. At its next
keep-alive it is sent one `{"type": "refresh_dashboard"}`, however often it lagged since the last
one, so the page reloads its dashboard stats; missed log lines and payload captures are not
recovered. A connection
whose client has not read a message within 10 seconds is closed, so a client that stops reading
cannot hold back the keep-alive access checks.
`websocket_broadcast_buffer` controls the channel capacity and defaults to `500`.

`WsUpdate` currently defines these event shapes:

| Variant | Current behavior |
| --- | --- |
| `IdentityCreated` | Emitted after an identity is created. |
| `IdentityUpdated` | Emitted after persisted identity usage data changes. |
| `MetricsUpdated` | Emitted by metrics update paths. |
| `LogEntry` | Emitted by the tracing WebSocket layer for a new log event. |
| `PayloadCaptured` | Emitted by direct-path payload capture when `extension_inspection.enabled` is set, by every MCP Proxy (`proxy://`) request whether it succeeds or fails, by every forwarded fabric-received request, and by onboarding capture. |
| `ChannelExpired` | Emitted when an in-memory onboarding session expires. `channel_name` is a legacy event field. |
| `OnboardingAttempt` | Defined for wire compatibility but not emitted; onboarding uses `PayloadCaptured`. |
| `RefreshDashboard` | Requests a complete dashboard refetch after settings updates, policy-definition create/update/delete, or Trust Registry connection-state changes. |
| `DashboardDelta` | Carries a pre-serialized periodic dashboard delta in `Arc<String>`. |
| `PolicyInputCaptured` | Emitted after each request and response policy evaluation on a surface that a dashboard connection listens to; MCP tool policies are not captured. It never goes through the broadcast: it is serialized once and queued only for the listening connections. Carries the input with credentials masked, the policies the slot ran and the decision (see [`POLICY.md`](POLICY.md#policy-input-capture)). |

Configuration reload does **not** emit `RefreshDashboard`. A dashboard observes reloaded state
through periodic `DashboardDelta` broadcasts or an explicit refetch.

## Payload capture

Normal surface capture can represent four pipeline observations in one `PayloadCaptured` event:

1. `payload`: inbound request;
2. `outbound_request`: request after gateway transformations;
3. `inbound_response`: response received from the Target; and
4. `response_payload`: response after gateway transformations.

```mermaid
flowchart LR
    C([Caller]) -->|"1 payload"| G[Agent Gateway]
    G -->|"2 outbound_request"| T([Target])
    T -->|"3 inbound_response"| G
    G -->|"4 response_payload"| C
```

The event also carries validation status, an optional validation error, derived schema, and
`surface_variant`: the variant of the surface request the payload belongs to, as its audit
records name it (see _Surface variant_ below), absent outside a surface request. Earlier releases
named it `variant_alias` and left it empty for the default variant and for a surface with no
variants. Some producers do not have all four observations. Onboarding, for
example, sets both intermediate fields to `None` because it does not forward the request.

## WebSocket flow

For each dashboard connection, the handler subscribes to the broadcast channel and multiplexes
outbound updates with periodic ping frames. An incoming JSON `subscribe` command replaces the set
of dashboard sections included in subsequent `DashboardDelta` events. A connection opened with a
session checks it on connect and on each keep-alive ping (every 30 seconds), in every sign-in
mode: once the session has ended (signed out, timed out, past `session_max_lifetime_minutes`,
ended by back-channel logout, or ended because an administrator changed or deleted the user), the
next check closes the connection with close code `1008` and the reason `your dashboard session
has ended; sign in again`, after telling it which policy input listens stopped, and the dashboard
returns to sign-in rather than reconnecting. Until then it may still receive updates for up to 30
seconds. A connection whose user lacks `logs.view` or is not Approved loses the `logs` section and
every `LogEntry` update, checked on connect and on each keep-alive ping, and an unauthenticated
connection never gets log lines. The two dashboard
routes that return log lines give them only to an appliance-wide caller (see [`RBAC.md`](RBAC.md#dashboard-log-lines)).

A connection listens to a surface's policy input with a `capture_policy_input` command and stops
with `stop_capturing_policy_input`, each naming the `surface_id`; the gateway answers each with a
`policy_input_capture` message saying whether the connection now listens, and why not when it
refuses. Listening needs the `policy_input_capture` feature flag on and a session whose user holds
`surfaces.edit` and `policies.edit`. The flag and the permissions are checked again on each
keep-alive ping, and a connection that loses either stops listening to every surface and is told
so, and the captures still queued for it are dropped. Each
listening connection has its own queue of at most 64 `PolicyInputCaptured` updates; a capture that
finds it full is dropped for that connection only, so a busy listened surface never reaches the
broadcast or another connection. The connection is told how many it missed with a
`{"type": "policy_input_skipped", "config_id", "skipped"}` message queued before its next capture. At most 32 answers wait to be sent before the connection stops
reading the client's commands, and closing the connection ends its listening (see
[`POLICY.md`](POLICY.md#policy-input-capture)). A connection that falls more than
`websocket_broadcast_buffer` broadcast updates behind skips the ones it missed, keeps reading and
is sent `refresh_dashboard` at its next keep-alive; only a closed broadcast channel or socket ends it.

`DashboardDelta` is already serialized before broadcast and held in `Arc<String>`, reducing clone
cost across subscribers. Other variants are serialized per connection.

## Payment gate metrics

`agent_gateway_payment_gate_requests_total{surface_id,outcome}` counts each call a surface's
`agent_pay` payment gate makes to agent-pay, by outcome: `paid`, `challenge`, `held`,
`rejected` (a refused credential or payment, or a credential already used for a request this
gateway forwarded), `unconfirmed` (whether the payment was taken is not known, or agent-pay is
still working on it, and the caller was told to retry the same request with the same credential)
or `unavailable` (agent-pay unreachable, rate limiting, failing before it was given a credential,
an open circuit breaker, or a misconfigured policy). A surface refused because it still carries a local
x402 or MPP policy is counted as `unavailable` too, on every request, while its audit event and its
`payment.unavailable` integration event are raised at most once a minute per surface.
`agent_gateway_payment_gate_latency_ms{surface_id}` is the histogram of the round trip; a decision
that made no request to agent-pay (an open breaker, a caller deadline too short, a misconfigured
policy, a gateway that is not connected, a refused legacy policy) is counted but has no latency
sample. A free request makes no call and is not counted. A request
refused by payment is recorded in the connection metrics as failed, or as a gateway fault for a
`5xx`.

Both are also exported where the other backends have a place for them:

| Backend | Series |
| --- | --- |
| Prometheus | The two metrics above |
| OpenTelemetry | The counter `gateway.payment_gate.requests.total` (attributes `surface.id`, `outcome`) and the histogram `gateway.payment_gate.latency` (attribute `surface.id`), recorded as each call is made |
| CloudWatch | Totals across surfaces: `PaymentGateRequestCount` with an `Outcome` dimension beside the configured ones, and `PaymentGateAverageLatency` with `PaymentGateLatencySampleCount`. Pushed with the other metrics, and also when only they changed. There is no per-surface series, since each surface and outcome would be a billable CloudWatch metric |
| File | Totals across surfaces in `payment_gate_metrics.json` beside the metrics file: `requests_by_outcome`, `latency_sum_ms` and `latency_count`, rewritten with each persist (the metrics file keeps the dashboard's format, which has no place for gate calls). Per-surface rows are in the payments ledger |

### Settlement, breaker and ledger metrics

The gate's request counter also counts `authorized` for an answer that holds the funds until
the Target delivers (`payment-authorization`). Further Prometheus counters:

| Metric | Labels | Counts |
| --- | --- | --- |
| `agent_gateway_payment_settlements_total` | `action` (`capture`, `void`, `status`, `reconcile`), `status` (agent-pay's answer: `captured`, `voided`, `failed`, `unconfirmed`, `expired`, `authorized`, `paid`, `unknown`; `unavailable` or `rejected` when there was no usable answer; `failed` for `reconcile` when the reconciler gave up) | Each `payment-settle` and `payment-settlement-status` request |
| `agent_gateway_payment_gate_breaker_transitions_total` | `payment_gateway_id`, `state` (`open`, `closed`) | Each time a payment gateway's circuit breaker opens or closes; each is also logged (`warn` on open, `info` on close) |
| `agent_gateway_payment_ledger_unwritten_rows_total` | none | Ledger rows held in memory only, because the write queue was full or a synchronous write failed |

The integration events `payment.authorized`, `payment.voided`, `payment.capture_failed` and
`payment.reconcile_failed`, and audit `payment` events with the stages `authorized`, `voided`,
`settled` and `settlement_failed`, record the same transitions. A delegated `payment` audit event
whose receipt names another price than the manifest snapshot carries `price_mismatch: true` with
`quoted_amount` and `quoted_currency`, and its `amount`/`currency` are the receipt's.

### Payment outcome in the access log and span

A request on a surface that charges through agent-pay names the gate's decision on the
`agent_gateway::access` line that closes it, ` payment_outcome="<outcome>" payment_ledger_id="<row id>"`,
and on its root `http.request` span as `payment.outcome` and `payment.ledger_id`. The outcome is
the ledger's (`paid`, `challenge`, `held`, `rejected`, `unconfirmed`, `unavailable`,
`authorized`), so a refused request reads as a payment refusal rather than a failed connection;
look the row up with `GET /api/admin/payments/{id}`. A request refused for a leftover local
x402/MPP policy logs `payment_outcome="unavailable"` with an empty ledger id. The fabric path,
which has no HTTP access log line, is unchanged.

### Payment credentials in the audit trail

When `payment_receipt_vc` is on, a payment audit record carries the gateway-signed credential for
its outcome (`PaymentReceiptCredential`, `PaymentRejectionCredential`, or for a delegated payment
`PaymentAccessGrantCredential`) in `vp_jwt` and its `sha256:` fingerprint in `vp_fingerprint`.
No code path accepts any of these as proof of access: they are dispute evidence only, never
returned to the caller and never verified by a gateway to admit a request. They are still signed
statements naming the trace, the payment and, for a rejection, the payer reference, so the full
JWT stays in the local VP Audit Log (`delegation-audit.jsonl`), where the Audit page shows it as
evidence, and goes nowhere else: governance audit integrations get `AUDIT_VP_JWT` empty and an
`AUDIT_RECORD` without `vp_jwt` for a `payment` record, `GET /api/admin/payments/audit` strips it,
and the ledger and payment integration events carry only fingerprints.

## Caller key secret metric

`agent_gateway_caller_key_secret_unreadable_total{surface_id,reason}` is a Prometheus counter
incremented once for each request on a surface with `caller_key` that would have carried a caller
key but is forwarded without one because the surface's secret could not be read. Each such request
also logs a warning naming the surface and the reason. Alert on any increase: the Target then gets
requests with no key it can encrypt with. A request withheld its key by
`credential_policy.target_https` is not counted, nor is one to a Target that never receives a key
(`fabric://`, `proxy://` or `a2a-proxy://`): its secret is not read. See
[Caller keys](CREDENTIAL_DELEGATION.md#caller-keys).

| Label | Value |
| --- | --- |
| `surface_id` | The surface ID |
| `reason` | `no_store` (no secrets store), `store_failed` (the store returned an error), `missing` (no such secret), `outside_tenant` (the secret is outside the surface's tenant) or `too_short` (fewer than 32 bytes) |

## A2A protocol version metric

`agent_gateway_a2a_protocol_version_total{channel_id,negotiated_version,method_era}` is a Prometheus
counter incremented once for each A2A or AP2 request that reaches
[version negotiation](PROTOCOLS.md#version-negotiation), whether its `A2A-Version` negotiates or is
refused. A request answered before that step is not counted: for example agent-card discovery, and
refusals by source authentication, rate limiting, gateway or appliance-wide policy, or the AP2 gate.
A request body over `[a2a] max_body_size` is refused with HTTP `413` as it is read, before version
negotiation, and is not counted. A request later refused by delegated payment or the egress guard
is counted, and so is one whose body grows past the size limit only once the gateway changes it
(an AP2 transformation or injected metadata) and is then refused with `413`. A request to a
`fabric://` target is negotiated and counted on the sending gateway; the receiving gateway does not
count it again.

| Label | Value |
| --- | --- |
| `channel_id` | The surface **name** (a legacy label name; it is not the surface ID) |
| `negotiated_version` | `0.3` or `1.0`, as resolved from `A2A-Version` (an absent or empty header counts as `0.3`), or `rejected` when the request is refused with `-32009` |
| `method_era` | The era of the JSON-RPC method name: `0.3` (slash-form), `1.0` (PascalCase), `unknown` (not an A2A method), or `none` (no method) |

The two version labels can differ, because either method era is accepted whatever version was
negotiated; a `negotiated_version="0.3"` series shows callers that would be refused if the surface
stopped accepting `0.3`. Callers a surface refuses appear as `negotiated_version="rejected"`,
with `method_era` showing which method names they send. Requests later refused by JSON-RPC or
request-shape validation are counted under their negotiated version. Fabric traffic is counted on
the sending gateway only (see [Fabric coverage gap](PROTOCOLS.md#fabric-coverage-gap)).

## Credential provider token request metric

`agent_gateway_credential_provider_token_requests_total{provider_type,outcome}` is a Prometheus
counter incremented once for each service token request the gateway sends to a credential
provider's token endpoint: a client credentials, JWT Bearer or Client Credentials JWT grant for
[target authentication](CREDENTIAL_DELEGATION.md) or for a delegated credential binding. A cached token served without a request, a
request held back by the retry backoff, and a request refused before it is sent (a missing
secret, an endpoint the egress policy or the https rule refuses, or whose host does not resolve in time) are not counted. Refreshes and
code exchanges of delegated user tokens are not counted either.

| Label | Value |
| --- | --- |
| `provider_type` | `oauth2_client_credentials`, `oauth2_jwt_bearer` or `oauth2_client_credentials_jwt_auth` |
| `outcome` | `success`; `refused` (the endpoint answered with a non-2xx status, or the connection failed before any answer; a connection that times out is `timeout`); `timeout` (no complete answer within `token_request_timeout_secs`); `invalid_response` (an answer over 64 KiB, or a 2xx answer that is not valid JSON, lacks a Bearer token or a bounded `expires_in`, or grants scopes other than requested) |

No label carries a URL, provider id, secret or tenant.

## Trust agent metrics

Calls the gateway makes to a [trust agent](TRUST_AGENT_SIGNING.md) are counted per client. No
label carries a DID, key id, connection id or tenant.

| Metric | Labels | Counts |
| --- | --- | --- |
| `agent_gateway_vta_call_total` | `operation` (the Trust Task slug, such as `auth` or `sign-jws`), `result` (`ok`, `error`, `circuit_open`, `busy`) | Each Trust Task call; `busy` when the client was at its concurrency limit and `circuit_open` while its circuit breaker was open, neither sent |
| `agent_gateway_vta_call_duration_seconds` | `operation` | Histogram of the round trip of each sent call, including its one retry |
| `agent_gateway_vta_circuit_open_total` | none | Each time five consecutive failed calls opened a client's circuit breaker for 30 s |
| `agent_gateway_vta_quota_exceeded_total` | none | Each signature refused because `[vta] sign_quota_max` was used up for the current window |

A rising `circuit_open` or `error` rate means signing through the trust agent is failing, and
the surfaces that sign through it fail closed. A non-zero quota rate means a looping caller or a
quota set too low.

## Trust registry mediator limit metric

`agent_gateway_trust_registry_mediator_limited_total{trust_registry_id,reason}` is a Prometheus
counter incremented each time the mediator between the gateway and a trust registry limits that
connection. Only refusals the mediator sends are counted: a limit or retryable refusal the trust
registry sends itself is logged as the registry limiting the gateway's traffic, not counted, and
the registry stays Connected through it too. A temporary connection to a public trust registry is counted under the fixed
`trust_registry_id` label `temporary`, not under its throwaway id, so each one adds no series. The
registry stays Connected through these, so this counter, and the warning logged
with each one ("the mediator could not deliver traffic to trust registry …"), is where it shows
that trust checks fail because of the mediator rather than the registry's answers.

| `reason` | Counted when |
| --- | --- |
| `queue_full` | The mediator refuses a message because the recipient's queue or its forwarding queue is full (a code containing `.limits.queue`, or `me.res.forwarding.queue.limit`) |
| `rate_limited` | The mediator refuses a message for another limit (any other code containing `.limits.`) |
| `forward_abandoned` | The mediator dropped a message after its forwarding retries (`me.res.forwarding.abandoned`) |
| `storage_full` | The mediator refuses a message because its storage is full (`me.res.storage.full`); its operator must free storage |
| `did_resolve` | The mediator could not resolve a DID, such as a forward's next hop (`did.resolve`) |
| `retryable` | A Trust Tasks refusal marked `retryable` |
| `forward_timeout` | A query could not be handed to the mediator before its deadline or its Trust Check's own timeout, as when the mediator slows a websocket that sends over its rate. A query abandoned earlier, as when its caller hangs up or the gateway shuts down, is not counted |

A Connected registry also stays Connected through `storage_full` and `did_resolve`, since
reconnecting changes neither, and so do a registry approved before and one being retried after a
temporary failure; before a never-approved setup is approved they mark it Failed. A non-zero rate
of the limit reasons means the mediator's rate or queue limits are too low for the trust check
traffic: raise them, move to a larger mediator, or reduce the Trust Checks per request.

## Consent confirmation link metric

`agent_gateway_consent_confirmation_links_total{provider_id,surface_id,outcome,reason}` is a
Prometheus counter incremented once for each consent link a provider with
[consent confirmation](CREDENTIAL_DELEGATION.md#consent-confirmation) is asked for once its redirect URI, client ID and authorization endpoint pass, whether it is
then minted or refused. Unlike the log line, which is written once per provider, surface and
reason, it counts every link. A provider without the setting is not counted.

| Label | Value |
| --- | --- |
| `provider_id` | The credential provider's `provider_id` |
| `surface_id` | The surface the link is for |
| `outcome` | `confirmed` (the link signs the caller in at their identity provider first); `unconfirmed` (the link goes straight to the vendor); `refused` (no link: the setting confirms no caller, or it sets `require`) |
| `reason` | `none` for `confirmed`; otherwise why the caller is not confirmed: `path_not_covered`, `not_jwt_caller`, `not_legacy_consent`, `pepper_unset`, `strategy_unavailable`, `gateway_issuer`, `entra_caller_named_by_sub`, `id_token_claim_invalid`, `editable_claim`, `other_issuer`, `other_principal_claim` or `other_identity_hash` |

`reason` is the first that holds, in the order of the [reason
table](CREDENTIAL_DELEGATION.md#who-is-confirmed) and with the exception it notes: a caller that is not a JWT caller is counted as
`not_jwt_caller` even while the pepper is unset, so `pepper_unset` and the other reasons that
confirm no caller are counted only once a JWT caller asks for a link.

No label carries a caller identity. A link refused because the strategy cannot be read is not
counted.

## Transit Point call outcomes

A Transit Point call that reaches the forward step is recorded in the dashboard's traffic as
successful only when the target answers with a 2xx and, on a streamed MCP response, the stream
completes. It is recorded as failed when the target answers with another status, the stream
fails, the target cannot be reached or does not answer in time, or the gateway cannot read or
process its response, as when a `2026-07-28` MCP response is not valid MCP. A streamed response that the managed agent stops reading before
it ends is not recorded.

## Logging initialization

Logging is initialized after the encryption service so secret-backed OTLP headers can be resolved.
The tracing subscriber combines:

- the logging level from `config.logging.level`;
- a stderr formatting layer;
- an optional file layer;
- the WebSocket log layer that emits `LogEntry` events; and
- optional OpenTelemetry export according to the observability configuration.

Structured call sites attach searchable fields such as surface identifiers, request method, path,
latency, and trace context. Some older field names still contain `channel`; treat those as legacy
telemetry schema names rather than current domain terminology.

Log redaction is on by default for every configuration source. Its rules live in `gateway.json`
under `logging.redaction`, and `"enabled": false` turns it off. It masks stderr and file output,
exported OTLP spans and exported OTLP log records. In OTLP exports, a span or log attribute whose
name marks a credential, such as `authorization`, `cookie`, `token`, `session_id`, `password`,
`secret` or `api_key`, becomes `<redacted>` whatever its value. `opentelemetry.logs.targets` in
`metrics.json` limits which log targets are exported over OTLP and defaults to `["*"]`, every
target. [Log redaction](CONFIGURATION_REFERENCE.md#log-redaction) lists the built-in rules and the
exact credential names.

### Token endpoint errors

Log lines about a credential provider's token request (target `credential_delegation`, and the
SAML Graph API token request) may carry the provider id, the surface id, the HTTP status and the
OAuth `error` code, or `unrecognized_error` when the code is missing or not a valid RFC 6749 code
of at most 64 bytes. They never carry a secret, a client assertion, a token, the response body or
`error_description`. See
[Logging token endpoint errors](CREDENTIAL_DELEGATION.md#logging-token-endpoint-errors).

## Request correlation

HTTP tracing and policy auditing attach correlation data to request spans and structured events.
When configured, the root HTTP span can also record `caller.auth_method`, `caller.principal`, and
`caller.did`. Policy decisions are emitted through the policy-audit target with policy scope,
decision, policy identity, deny reason, surface identity, and caller context; denials are WARN and
allows are DEBUG.

The request spans (`http.request` on the Access Point and Transit Point, `fabric.forward_request`
on Fabric receive) record `surface.variant` once routing resolves the request's variant, so
exported spans carry it. The `policy_audit`, `identity_binding_audit`, `trust_check_audit` and
`credential_delegation` log lines carry `surface_variant` when the request has one, and leave it
out otherwise. Both hold the value audit records do (see _Surface variant_ below).

### Surface variant

Every record and log line written while serving a surface request names the variant that served
it, in one field: `surface_variant` on audit records, metrics, `PayloadCaptured` and log lines,
`surface.variant` on spans, `AUDIT_SURFACE_VARIANT` for integrations. It holds a configured alias
or one of two values the gateway writes itself, which start and end with `_` so they never clash
with an alias:

- the variant's alias: the alias in the URL, else the default variant's alias;
- `_base_`: the base surface served the request (no alias, and no default variant);
- `_unknown_`: the URL named a variant the surface doesn't have (`unknown_variant` refusals); the
  alias asked for is only in the refusal's `requested_variant`.

A `variant_disabled` refusal names the disabled alias, and a `misconfigured_default` refusal names
none. `surface_variant` is a variant of the surface the record's `surface_id` names: across a
Fabric hop each gateway records its own surface's variant, so the two hops of one request can name
different ones, joined by `trace_id`. The sending gateway records the variant its URL selected; the
receiving gateway records the variant the sending route's `fabric://` Target pins
(`fabric://<gateway>/<surface>$<alias>`), else its own default variant's alias, else `_base_`. The
caller's URL alias never selects the receiving gateway's variant (see
[Which variant serves a request over Fabric](FABRIC.md#which-variant-serves-a-request-over-fabric)). Records outside surface requests carry none: management API
records, `consent_granted` and `delegation_failed` (the OAuth consent start page and callback), settlement-worker `payment` records, config
reloads and traffic refused before a surface matched. A `policy_decision` of gateway scope on a
surface request carries the variant it applied to; the policy itself is the same for every
surface and variant. Records written before this field existed have none.

A gateway-scope `policy_decision` made by the [gateway caller rule](POLICY.md#gateway-caller-rule)
carries `stage: "caller"`, and its `policy_audit` event `policy_stage = "caller"`, so it can be
told apart from the decision of the gateway policy's `allow` on the same request. Every other
`policy_decision` has no `stage`.

Connection metrics (`ConnectionMetric` and its stored data points) and the `PayloadCaptured`
WebSocket update read the same value from the request, so a metric never names a variant its audit
records don't. Earlier releases named the field `variant_alias` and left it empty for the default
variant and for a surface with no variants; it now holds the default variant's alias or `_base_`
there. A metrics snapshot stored with `variant_alias` still loads into `surface_variant`, but
points recorded before the upgrade keep their old values, so a per-variant series steps at the
upgrade for one metrics retention window (6 hours by default).

The gateway propagates `X-Gateway-Trace-Id` to a Target where the request path creates that trace
identifier, allowing gateway and managed-agent logs to be correlated. A trace id an Access Point
starts, and the fresh one a surface with `terminate_trace_id` sends downstream, is 32 lowercase
hexadecimal digits with no hyphens, the W3C Trace Context form.

An Access Point reads the caller's `traceparent` and `X-Gateway-Trace-Id` and continues the trace
they name:

| The caller sends | Trace id | `parent_span_id` | `trace_source` |
| --- | --- | --- | --- |
| A valid `traceparent` alone, or with an `X-Gateway-Trace-Id` of the same trace | The `traceparent`'s | The `traceparent`'s span | `header` |
| A valid `X-Gateway-Trace-Id` alone | Its own, written as 32 lowercase hex | None | `header` |
| Both, valid, naming different traces | The `X-Gateway-Trace-Id`'s, and a warning names both trace ids | None | `header` |
| Neither | A new one | None | `minted` |

`X-Gateway-Trace-Id` is valid as 32 hexadecimal digits or the hyphenated 8-4-4-4-12 form, in any
case and not all zero; `traceparent` as W3C Trace Context defines it, with lowercase digits. A
header that is not valid, or that arrived more than once, is ignored, and no part of it is
recorded or logged.

The Access Point sends its Managed Agent the trace it continues or starts, never the caller's own
trace headers: exactly one `traceparent`, naming the trace and the Access Point's span (the
record's `span_id`), and exactly one `X-Gateway-Trace-Id` with the trace id. The `traceparent`
keeps the sampled flag of the caller's `traceparent` it continues, and is sampled (flags `01`)
when the gateway started the trace: no trace header, one that is not valid or arrived more than
once, a trace continued from `X-Gateway-Trace-Id` alone, which carries no flag, and the fresh
trace of a surface with `terminate_trace_id`. The gateway exports no span of its own, so an
agent whose OpenTelemetry sampler is ParentBased samples every request that arrived without a
caller `traceparent`, and follows the caller's decision otherwise. The agent-pay payment call
carries the same `traceparent`. The caller's `tracestate` goes on unchanged only when its `traceparent` is continued.
A surface with `terminate_trace_id` sends the fresh trace in both headers, with no `tracestate`.
A Target bound by external consent is sent the trace id in `X-Gateway-Trace-Id` alone. A
`traceparent` in an MCP request's `params._meta` is replaced by the one the Managed Agent is sent
in the header, and none is added; every other `_meta` key stays as the caller sent it. A Target
bound by external consent receives `params._meta` as the caller sent it. A traffic mirror is sent
the body the Target is sent. A request to a `fabric://` Target carries none of the caller's trace
headers: the Fabric message names the trace id, from which the receiving gateway writes
`X-Gateway-Trace-Id` for its Managed Agent. Its MCP body goes as the caller sent it.

A traffic mirror's copy is the one place where `X-Gateway-Trace-Id` is not the 32 hex form: it
carries the request's trace id followed by `-mirror`, so a receiver that follows the trace context
rules treats it as absent and starts its own trace. `X-Mirrored-Request: true` marks the copy. A request sent
over a Fabric stream carries its trace id as a hyphenated UUID.

A Fabric receive continues the trace id the Fabric message names, read as `X-Gateway-Trace-Id` is:
32 hexadecimal digits or the hyphenated 8-4-4-4-12 form, in any case and not all zero, written as
32 lowercase hex on every record, in the Managed Agent's transit token and in its
`X-Gateway-Trace-Id`. A message that names no trace id, or one that is not valid, starts a new
trace, and its records, transit token and header carry that one id; no part of the invalid id is
recorded or sent on. The records carry the message's trace id, never the trace of the span the
sending gateway exports, which the message carries beside it. That holds for an MCP Proxy Target
(`proxy://`) too: its audit records carry the receive's trace id, the message's or the new one. A surface with `terminate_trace_id`
sends its Managed Agent a fresh 32 hex trace id while its own records keep the one it continued.
The Managed Agent receives exactly one `X-Gateway-Trace-Id`, the receive's own, and none of the
`traceparent`, `tracestate` or `X-Gateway-Trace-Id` headers the Fabric message carries, in any
spelling, so neither the caller nor the sending gateway chooses a trace id it receives in a
header. An MCP body's `params._meta` reaches it as the message carries it, `traceparent` included.

A Transit Point continues the trace of the transit token it verified, whether or not it requires
one, with `trace_source` `transit_token`. The managed agent's `traceparent` gives the parent span
only when it names that trace; a trace header naming another trace is ignored, with no warning.
Without a verified token it reads `traceparent` and `X-Gateway-Trace-Id` as an Access Point does,
and starts a new 32 hex trace when neither is valid. A token it refuses gives nothing: its trace id
reaches no record, header or log line. The trace is resolved once the token was checked for the
last time, so the records a Transit Point writes before that (a refused caller, a rate limit, a
refused body) carry the request's `span_id` and no `trace_id`.

What a Transit Point sends its target follows the target's class, never the managed agent's own
trace headers. A `fabric://` target is a Fabric target: its gateway receives exactly one
`traceparent`, naming the trace and the Transit Point's span, sampled by the same rule as an
Access Point's (the agent's flag when its `traceparent` is continued, else sampled), and the
agent's `tracestate` only
when the agent's `traceparent` was continued, and the trace id in the Fabric message itself, from
which it writes `X-Gateway-Trace-Id` for its Managed Agent (the message carries no
`X-Gateway-Trace-Id` header, so that agent receives one); a `traceparent` in an MCP
request's `params._meta` is replaced by the one sent in the header, and none is added. Every other
target, an `http`, `https` or `proxy://` one, is a third party: it is sent no `traceparent`,
`tracestate` or `X-Gateway-Trace-Id`, and `traceparent` and `tracestate` are removed from an MCP
request's `params._meta`, the rest of it kept. The Transit Point's own records carry the trace
whatever the class.

## Access log

[`access_log`](../src/observability/http_trace.rs) logs every inbound HTTP request to the
`agent_gateway::access` target as two plain-text lines:

| Line | Fields |
| --- | --- |
| `➡️  HTTP <method> <path>[?<query>]` | `host`, `accept`, `ua` (`User-Agent`), `origin`, `mcp_sid` (`mcp-session-id`), `xff` (`x-forwarded-for`), `xfp` (`x-forwarded-proto`) |
| `⬅️  HTTP <method> <path> → <status> (<ms>ms)` | `content-type` of the response |

Both lines are `INFO`, or `DEBUG` for static dashboard assets, `/api/` paths, `did.json` documents
and dashboard page loads (a `GET` that accepts `text/html`). A field is empty when the request did
not carry that header.

Query strings keep their parameter names only: each value is logged as `<redacted>`, and a
parameter sent without `=` is replaced by `<redacted>` whole, so an OAuth `code` or a token passed
as a query parameter never reaches the log. The same redaction applies to `http.uri` on the
`http.request` trace span and to `http.url` on the `http.client.send` span, which also drops any
user name and password in the Target URL. Target and mirror endpoint URLs in other log lines are
redacted the same way, and a failure to reach a Target or mirror is logged without its URL.

MCP session ids appear only as a prefix: their first 8 characters followed by `...`, or
`<redacted>` when the id is shorter than 16 characters. This covers `mcp_sid` here and the Legacy
SSE and Streamable HTTP session ids in the proxy and MCP transport logs. Onboarding session ids in
a path, the UUID after `/onboard/` or `/delete-temp-channel/`, are shortened the same way in both
lines and in `http.uri` and `http.path`. With the default
redaction rules, `mcp_sid` is masked entirely in console and file output, because a built-in
session rule matches `sid=`.

The `xff` field keeps the client address that the reverse proxy reported. It is personal data in
many jurisdictions, so ship and retain the access log accordingly. [Log
redaction](CONFIGURATION_REFERENCE.md#log-redaction) applies to these lines as well.

## Access token rotation events

`POST /api/v1/access-tokens/{id}/rotate` emits structured tracing events on the `audit` target.
They are log events only: they are not written to `delegation-audit.jsonl` and are not forwarded
to Governance Audit integrations, so ship the `audit` target off the appliance to keep them. See
[`ACCESS_TOKENS.md`](ACCESS_TOKENS.md#token-contract) for the rotation contract.

| Event | Level | Fields |
| --- | --- | --- |
| `access_token.rotated` | INFO, or WARN when `rotated_for_other_user` is true | `token_id`, `owner_user_id`, `caller_user_id`, `caller_auth_method`, `caller_token_id`, `rotated_for_other_user`, `rotation_generation` |
| `access_token.rotate_denied` | WARN | `token_id`, `caller_user_id`, `caller_auth_method`, `caller_token_id`, `status`, `reason` |

`caller_auth_method` is `access_token` for a PAT caller and `session` otherwise; `caller_token_id`
is the calling PAT's id and empty for a session caller. `access_token.rotate_denied` carries no
owner and covers only refusals made by the handler: `401` for a request with no authenticated
caller, `403` for a non-administrator rotating another user's token, a PAT caller naming a token
id outside its lineage (including an unknown id) or a PAT scoped by `required_headers` alone,
`404` for a session caller naming an unknown token id, and `409` for a revoked, expired,
inactive-lineage or concurrently rotated token. It is also emitted with status `500` when
loading the caller or saving the rotated token fails; the error detail is logged only on the
default target. Requests refused before the handler runs emit neither event: the
`access_tokens.edit` route check and any refusal by the authentication middleware, for example a
missing or invalid credential, the `403` it returns to a PAT with a `resource_pattern` because the
access-token routes are not a resource-scoped path family, a required header that does not
match, or Terms the token owner has not accepted.

## Agent card preview events

Every card fetch an [agent card preview](PROTOCOLS.md#agent-card-preview) starts emits one
`INFO` event on the `audit` target, a log event only like the rotation events above. An answer
from the last preview, or a refused request, emits none.

| Event | Fields |
| --- | --- |
| `agent_card.preview_fetch` | `request` (`read` or `refresh`), `caller_user_id`, `tenant_id` (the tenant token's tenant, empty otherwise), `surface_id`, `auth_kind`, `auth_result`, `auth_failure`, `fetch_status`, `cause` |

The values are the preview's wire spellings, empty when absent. The event never carries a URL,
a credential, a secret or provider id, or card content. A preview records no connection, gateway
fault, rejected request or Trust Recorder write, so it leaves the dashboard metrics as they were.

## Dashboard Content-Security-Policy reports

The dashboard's static files are served with a Content-Security-Policy whose `report-uri` is
`/api/v1/csp-reports`, so a browser that blocks something on a dashboard page reports it there
(see [Managing the gateway](CAPABILITIES.md#managing-the-gateway)). The endpoint needs no session
and answers `204` whatever it is sent. It reads a body only when it is sent as
`application/csp-report`, the type a browser gives these reports and one a page on another site
cannot send without the gateway's consent, and only up to 16 KiB. It logs the violation in a report
it can read as one `WARN` event. At most 30 violations a minute are logged across all callers. The
first one over that limit logs one notice for the minute, so dropped reports show in the log; the
rest of that minute's reports are answered without being read. Accepted risk: a report carries no
credential, so any caller that reaches the endpoint can send a false one, or use up the minute's
30; the policy still blocks what it blocks.

| Event | Fields |
| --- | --- |
| `Dashboard Content-Security-Policy violation` | `directive` (the effective directive, or the violated one when a report gives none), `blocked` (the blocked URL, or `inline` or `eval`), `document` (the page) |
| `Dashboard Content-Security-Policy reports over the limit are not logged until the next minute` | `limit` (30). Logged once a minute, for the first report over the limit |

Search the log for the event's message. Both events are on the `csp_report` target, which
`RUST_LOG` can filter by; the log file does not show it. Each field loses its query and fragment,
so a token in a URL is not logged, and is logged as one quoted token with its quotes, backslashes,
control characters and Unicode line and paragraph separators escaped, so a value cannot read as
another field or start a line. A field longer than 256 characters is cut there and ends with `...`.

## Proof purpose metric

`agent_gateway_proof_purpose_mismatch_total{role,reason}` is a Prometheus counter incremented
once for each presentation rejected because a proof fails the proof purpose check. `reason` says why:
`purpose_not_allowed` (a credential declares anything but `assertionMethod`, a presentation
anything but `assertionMethod` or `authentication`), `not_listed` (the signer's DID document does
not list the key under the declared purpose) or `unresolvable` (the signer's DID document could not
be read to check; the reason is logged as a `WARN`). `role` is `vp` for the presentation proof and
`vc` for a credential proof. Each rejection is also logged as a `WARN` naming the proof key and the
signer DID. A proof whose signature does not verify is refused before this check and is not
counted, except when the gateway dropped the signer's cached document to fetch it again (see
[Peer issuer DIDs](FABRIC.md#peer-issuer-dids)) and could not: that refusal is counted as
`unresolvable`. A
`not_listed` increase usually means a peer or agent DID that lists its signing key under the wrong
relationship; an `unresolvable` one, a DID host the gateway cannot reach. See
[Peer issuer DIDs](FABRIC.md#peer-issuer-dids).

## Presentation refusal metrics

`agent_gateway_vp_presentation_refused_total{flow,reason}` is a Prometheus counter incremented once
for each agent presentation refused. `flow` is where: `access_point`, `fabric_request`,
`fabric_answer` or `sts` (the token exchange). `reason` is why: `replay` (already used),
`domain_missing`, `domain_wrong` (another receiver, or a `domain` that is not a DID or an http(s)
origin), `domain_label` (a reserved `urn:agent-gateway:label:` value or `urn:affinidi:audit-only`), `lifetime`,
`store_unavailable`, `limit_total`, `limit_caller` (the authenticated caller, or the count callers
without one share, is over its limit) or `suite` (a proof format
whose signature can be encoded another way). `fabric_request` counts `replay`, `domain_*`, `store_unavailable`,
`limit_total`, `limit_caller` and `suite`, and `lifetime` for an identity binding or identity
credential presentation, once per presentation; on a request gateway policy refuses, only the
presentation the caller identity stage checked (the identity credential presentation when the
message's `extensions` names it, otherwise the identity binding presentation it names). At an Access Point a `lifetime` count is a presentation that
failed verification. An MCP Access Point refuses it with `422` and a `request_rejected` record; an
A2A or AP2 request goes on without a caller identity. On `fabric_answer` every
count is an answer refused with `502`, a trusted answer for `domain_*`. Every count on
`access_point` or `fabric_request` other than `lifetime`, a `lifetime` count on an MCP Access Point,
and a `replay` on `fabric_answer`, is also
a `request_rejected` record (reason `extension_rejected`) in the audit log; the other `fabric_answer`
counts are `identity_binding_failed` records (`invalid`); the token exchange logs them only. See
[Identity presentation receiver and single use](SOURCE_AUTH.md#identity-presentation-receiver-and-single-use).

`agent_gateway_vp_proof_records` is a gauge of the presentation proof records this node holds,
updated on every claim and release and every 60 seconds as expired records are dropped. It counts
every flow together. The total limit is `presentation_replay.max_records` (250,000 by default),
with a part reserved for each flow (a fifth for `access_point`, a tenth each for `fabric_request`,
`fabric_answer` and `sts`) and the rest shared.
A flow past its reservation is refused as `limit_total` once the total has no room beside the
other flows' unused reservations. The limits and this gauge are per node: another active node
counts only the proofs it recorded itself, though the proofs themselves are in the single-use store.

## Credential policy report

At startup and on every configuration reload (including the reload that follows a surface
change) the gateway logs one `WARN` line per credential provider or surface whose stored
configuration breaks a [`credential_policy`](CONFIGURATION_REFERENCE.md) rule, so operators can
find what to fix before the rules are enforced. The `jwt_subject` rule, which names a stored JWT Bearer provider without a subject, is report-only: it always warns and has no setting. A clean appliance logs one `INFO` line instead. A surface whose references cannot be collected
(for example a variant that cannot be resolved) is not checked: it logs one `WARN` line naming
its `id`, `tenant` and the `error`, and the `INFO` line then says the rest are clean and how many
surfaces could not be inspected.
Nothing else changes: the report writes no audit record and carries no secret value or token
endpoint URL.

| Field | Value |
| --- | --- |
| `subject` | `credential_provider` or `surface` |
| `id` | The provider's `id` or the surface's `surface_id` |
| `tenant` | The owning tenant, or `appliance` for an appliance-wide resource |
| `rule` | `token_endpoint_https`, `tenant_credential_isolation`, `jwt_subject`, `target_https` or `target_source_auth` |
| `enforced` | `true` when that rule's mode is `enforce`, so the configuration is also refused at runtime |

A surface that derives a DID from an API Key Provider key it may not use, a revoked key, or a
key whose key or owning surface is gone, is reported under its own rule, one `WARN` line per key
id, with `subject`, `id`, `tenant`, `rule="provider_key_tenant"`, `api_key_id`, `issue`
(`revoked_key`, `other_tenant`, `appliance_key`, `other_surface`, `missing_key`,
`missing_owner` or `store_unavailable`) and `not_ready`, which is `true` when the surface is
refused at runtime (always for `revoked_key` and `missing_key`); see
[Provider keys when a surface goes live](SOURCE_AUTH.md#provider-keys-when-a-surface-goes-live).
The report judges from the API key listing the provider key check of the same boot or reload
read. When that listing fails, the report logs one `WARN` line with
`reason=api_key_store_unavailable` and lists every surface naming a key id as
`store_unavailable`. When a key folder cannot be loaded, it logs one `WARN` line with
`reason=api_key_store_unavailable` and the `skipped` folders, and lists as `store_unavailable`
only the key ids no loaded folder holds.

An OAuth provider breaks `token_endpoint_https` when its token endpoint fails the check its token
requests are held to: not an `https` URL and not listed in `insecure_token_endpoints`. An `api_key`
provider sends no token request and is never reported for it. It breaks `tenant_credential_isolation` when it names a
secret outside its own tenant: a tenant provider holding an appliance-wide or another tenant's secret, or an
appliance-wide provider holding a tenant's secret. A surface breaks `tenant_credential_isolation` when it
belongs to a tenant but sends an appliance-wide secret or credential provider upstream. A secret
or provider that no longer exists is not reported.

An `oauth2_jwt_bearer` provider breaks `jwt_subject` when it has no `jwt_subject`. It keeps
signing assertions without `sub`, but its next update must set one; `enforced` is always `false`
for this rule.
A surface breaks `target_https` when its Target, or one of its Transit Points, sends a static secret
or credential provider token to an endpoint that is not `https` (`http://`, `fabric://` and
`a2a-proxy://` count as not https; a `proxy://` Target counts as its MCP proxy's `base_url`). It breaks `target_source_auth` when its Target sends a
credential, or is an `a2a-proxy://` Target of an A2A or AP2 surface (its A2A proxy sends its
Direct Line credential), and its Access Point has neither a source authentication method nor
`mcp_http.authorization`, or a Transit Point sends one and requires no transit token and sets
neither `mcp_http.authorization` nor its own `source_auth`. Both checks cover every surface
variant as it resolves, and use the same predicates as the request path.

## Governance audit forwarding

Governance audit records go to **sinks**: the VP Audit Log (`delegation-audit.jsonl`, read by
`/v1/audit`) and each Governance Audit integration: an integration whose event set holds audit
events (see [`INTEGRATIONS.md`](INTEGRATIONS.md)). Every sink selects the audit events it wants,
and the selections are independent: an integration can receive an event the VP Audit Log does
not keep, and the reverse. Nothing is selected on a fresh install, and a record nobody selects
is never built. `/v1/audit` shows a tenant's access token only the records of its own tenant's
credential providers, so no policy decision or other record without a provider; see
[`ACCESS_TOKENS.md`](ACCESS_TOKENS.md#delegation-audit-records). While the credential provider
store cannot be read, `/v1/audit` answers a tenant's access token an empty page (`200`) marked
`truncated`, and `/api/v1/delegation-audit` answers it `500`; sessions and appliance-wide access
tokens never read that store and read the log as usual.

**Selection.** The VP Audit Log keeps the events in the settings field `audit_events` while
`audit_enabled` is on (Settings › VP Audit); turning it off pauses the log without losing the
selection. An integration receives the audit events its event set holds, as `audit.<event>`
next to any other events. Both take event names from the audit event catalog
(`src/audit/catalog.rs`), for example `policy_decision`, `auth_failed`, `consent_granted`; an
unknown name is rejected (400), except the name of an event the gateway now only logs (below),
which is dropped: when a stored selection is loaded and when one is saved, a `WARN` line names
the events dropped and the `credential_delegation` log target that carries them now.
`GET /v1/settings/audit-events` lists the catalog in order, each
entry with its `event` name, `label`, `description`, `group` and `group_label`, and
`GET /v1/integrations/catalog` lists the same events as `audit.<event>` with their group.

**Delegation events: audited or logged.** What a person or an operator decided about delegated
access is audited: `consent_granted`, `consent_expired`, `consent_limited`, `token_revoked`,
`user_tokens_revoked`, `delegation_failed`, `connector_call` and `mcp_proxy_pin_changed`. What
the gateway does with a
stored credential on each call is written to the gateway log and is no audit event, so neither
the VP Audit Log nor an integration is offered it: `token_injected`, `token_refreshed`,
`refresh_failed`, `consent_required`, `token_not_found`, `elicitation_sent`,
`elicitation_accepted`, `elicitation_declined`, `elicitation_cancelled` and
`elicitation_timed_out` (`LOGGED_EVENTS` in `src/audit/catalog.rs`). Each is one `INFO` line of
the `credential_delegation` target:

```text
Delegation event event=token_injected agent_did="<agent>" user_hash=<identity hash> provider_id=<provider record id> surface_id=<surface> surface_variant=<variant> token_id=<token or grant id> scopes="<comma-separated>" mcp_tool_name="<tool>" via_fabric=<true|false> target_endpoint=<target> protocol=<protocol> request_id=<request> caller_method=<method> peer_gateway="<gateway>" agent_identity_did="<agent DID>" detail="<detail>"
```

A field the event does not have is `-`. The line says who caused the event without naming a
person: the caller by identity hash only (`user_hash`), how that caller authenticated
(`caller_method`, the source authentication method, such as `jwt_bearer` or `api_key`) and, for
a request a paired gateway sent over Fabric, that gateway (`peer_gateway`: its issuer DID, else
its Remote gateway record id). `agent_identity_did` is the agent's own DID where the gateway
resolved one. The line carries no credential: `target_endpoint` is the Target URL without its
user name, password and fragment and with every query value logged as `<redacted>`, as in the
gateway's other log lines. What a caller, a paired gateway or a vendor chooses is each one
quoted token (`agent_did`, `scopes`, `mcp_tool_name`, `peer_gateway`, `agent_identity_did`, and
`detail`, which can quote what a vendor answered): quotes, backslashes, line breaks and other control
characters are escaped and anything after the first 256 characters is cut, so none of them can
start a log line or a field of its own.

The line is written at `INFO`, the default of `[logging] level`; a gateway set to log less
writes none of these events anywhere. It goes where the rest of the gateway's log goes: stderr,
and `agent-gateway.log` in the log directory when one is set, a file the gateway neither rotates
nor removes by age. So how long these events are kept is the deployment's log retention, not the
gateway's: ship the log, or export the `credential_delegation` target over OTLP
([`opentelemetry.logs.targets`](CONFIGURATION_REFERENCE.md#metricsjson)), where they are
needed for longer.

One line is written for every delegated call, so on a busy gateway these events are most of
what the log grows by. A deployment that does not want them sets
`[logging] delegation_events = false` in `config.toml`, which is read at startup: the gateway
then writes none of the ten events anywhere, not to stderr, the log file or OTLP. The audited
delegation events are unaffected, and so are the other lines of the `credential_delegation`
target, its warnings among them. A gateway started this way says so: its startup configuration
line reads `delegation_events=off`, and a `WARN` follows it.

A selection made before may still name one of these events, and the name selects nothing: the gateway drops it from the stored `audit_events` when it loads its settings
and from any `audit_events` or event set it is asked to save, where any other unknown name is
refused. An event set left with no other event is refused as empty, and reported by the startup
check of stored definitions until it is changed or deleted. Records of these events written to
the VP Audit Log before stay there and stay readable.

Delegated credential events name the agent half of the credential's vault key as `agent_did`.
For a delegated credential released on Fabric receive (`via_fabric: true`) it is the receiving
surface's id (see
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#the-caller-on-fabric-receive)), and the
event names the Target (`target_endpoint`), `protocol` and `mcp_tool_name`. A
`vp_injected` record of a Fabric request also carries `via_fabric: true`, with the DID of the
agent its presentation is for as `agent_did`. `vp_injected` also records a presentation a gateway
received over Fabric and verified: on the request, detail `request_path_fabric_received`, written
only once the request is admitted (a replayed copy, a policy deny or another refusal before
admission leaves none, though its `identity_binding_verified` record is still written), and on
the answer to a `fabric://` Target or Transit Point destination, detail
`response_path_fabric_received`, naming as `target_endpoint` and `protocol` the `fabric://`
route that answered and the protocol it answered in (see
[`FABRIC.md`](FABRIC.md#peer-issuer-dids)). A presentation signed for the Target is recorded as
`vp_injected` only once a request carrying it may have reached the Target: for an HTTP Target,
once an attempt got past the connection (a refused connection records nothing); for the owned MCP
proxy, when the call runs, even if its backend then refuses the connection; and for a `fabric://`
Target, once the message was handed to the mediator or the stream was dispatched. A
request to the Target that is retried carries a newly signed presentation on each attempt and
records one `vp_injected`, with the same detail as the first, for each attempt that may have
reached the Target. A retry whose presentation cannot be signed is not sent. A request refused
before it is sent (its own presentation not admitted, its payment refused, the circuit breaker
already open, or on a Fabric send its Target authentication refused) writes no `vp_injected`
record for the presentation signed for it, and its per-binding records are written without one.
A Transit Point records `vp_injected` once its destination has answered the forwarded request, so a
request its Trust Check, policy or tool gating refused, or that never went out, has no record; a
request sent but never answered has none either, as on the Access Point's SSE fallback.

**File size.** The VP Audit Log is rotated: once the live file reaches
`[audit] vp_audit_log_max_bytes` (8 MiB by default) it is renamed to the next free position,
`delegation-audit.jsonl.<n>`, counting up from `.1`, and a fresh live file is started. The
highest position is the most recently rotated. The files already rotated are never touched again:
however long the history has grown, a rotation is one rename of the live file plus one listing of
the log directory to find the next free position, and an interrupted rotation leaves no gap
behind. The position is read from the directory rather than counted in memory so that a rename
can never land on a file that is already there and destroy the records in it.

**Retention.** By default `[audit] vp_audit_log_keep` is `0`: every rotated file is kept, so no
audit record is ever deleted. Rotation changes how the history is laid out on disk, not how much
of it the appliance keeps. The history therefore grows with the appliance's request rate — give
it the disk, because an audit log that fills the disk stops being written — and a read reports
`truncated` once it is larger than the 256 MiB one read examines (see _Reads_ below).

Because nothing is deleted by default, an audit response carries the size of the history on disk
(`history_bytes`, the live log plus every rotated file) and the advisory
`[audit] vp_audit_log_soft_cap_bytes` (`soft_cap_bytes`, 1 GiB by default, `0` for none). The
Audit page shows the one against the other. Both describe every tenant's records, so only a session
or an appliance-wide access token is told them; every other caller reads `0` for both. The soft cap
enforces nothing: no record is deleted, no write is refused and no rotation happens at it, and the
history keeps growing past it. It is there so an operator sees the growth and decides what to do —
forward to a Governance Audit integration, or bound the history below.

The size is measured once, by listing the directory, when the gateway opens the log; from then on
the writer keeps it as it appends and as retention deletes, so reporting it costs a page load
nothing. Deleting a rotated file beside the gateway makes the figure read high until the next
start-up; it is what the appliance is using, and nothing is enforced on it.

Set `vp_audit_log_keep` to a positive number to bound the history instead: only the newest that
many rotated files are kept, and the records in the files that fall out are **deleted outright**,
with the loss counted nowhere. Lowering it from `0` deletes everything past the new bound in the
next rotation, in one go under the writer's lock. The gateway's own copy of the audit history then reaches back only
as far as those files do at the appliance's request rate, and a flood of request events shortens
it further. Forward the records you must keep for longer to a Governance Audit integration, which
keeps them wherever it delivers them, before bounding the history here.

A `vp_audit_log_max_bytes` of `0` switches rotation off and lets the live file grow without limit;
any other value must be at least 64 KiB, or the gateway refuses to start, because a smaller one
rotates on nearly every record while keeping almost no evidence. Both settings are startup-only;
see [`CONFIGURATION_REFERENCE.md`](CONFIGURATION_REFERENCE.md#configtoml).

A rotation that fails — a full disk, a permission change on the log directory, something squatting
on the next position — is logged when the failure starts, once an hour while it continues, and
once more when rotation succeeds again. While it lasts the live log grows past its cap, and the
rotation is tried again once a minute rather than on every record, so a broken disk does not make
each appended record pay a sync, a reopen and a directory scan. A failed sync before a rotation
holds the rotation back and is reported to the dispatcher as a failed commit, so the records it
covers are written again rather than counted as durable.

**Reads.** `/v1/audit`, `/v1/delegation-audit` and the payment records behind
`/v1/payments/audit` read on a blocking thread, one read at a time.
A read walks the history backwards — the live file, then each rotated file from the highest
position down — one line at a time, filters and counts each record as it meets it, and keeps only
the page it returns. Its
memory therefore follows the page size, not the size of the history: a page of 25 records holds
25 records whether the history is 1 MiB or 1 GiB. Concurrent readers, a second dashboard tab or a
filter changed while a page is still loading, wait for each other instead of each running a walk.
The permit belongs to the read rather than to the request that asked for it, so a request
cancelled mid-read still bars the next read until the walk it started has finished.

A page load costs time in proportion to the history retained, not to the page: every line up to
the scan limit is examined, and the lines a filter cannot rule out by substring are parsed. A
category or text filter still walks every line up to that limit — a category filter cannot skip
the records it hides, because `category_counts` describes every category of the records the other
filters kept — while a view restricted to policy decisions (`flow`, `scope` or `decision`) parses
only the lines that name one. Keeping the whole
history (`vp_audit_log_keep = 0`) therefore makes the Audit page slower as the appliance ages,
up to the fixed cost of the 256 MiB scan limit. A page holding policy decisions written before
the policy version and content hash fields existed costs a second walk under the same limit, to
find the signed presentations those rows take the two values from; it stops as soon as it has
found them, which on recent rows is within a few records.

Because every filter is applied inside the walk, a search or a category filter reaches every
record the walk examines and is not cut short by a flood of records it discards. `total`,
`total_pages` and `category_counts` are counted in the same walk: `category_counts` spans every
category of the records the other filters kept, and `total` follows the selected category. The
record shown for a policy decision written before the policy version and content hash fields
existed takes them from its trace's signed VP, which is decoded only for the rows the page
returns; a text search matches the record as it is stored, so searching for a value only that
decoding fills in — a policy version or content hash on one of those older rows — does not find
it. The signed VP is taken only from a record the reader may read, by the rule the page itself
is read under (a tenant's token reads only its own credential providers' records, never one
naming no provider), and only from one whose `trace_id` is the row's, so another tenant's record
of the same trace id fills in nothing.

That second walk is bounded twice over: by the same scan limit as the first, and by 1024 embedded
policy decisions collected across the whole page, so one trace whose presentation carries an
unexpected number of them cannot grow a read. Both bounds mean **such a row can come back with no
policy version and no content hash**, and which rows are filled in depends on the order the
history is in rather than on the row: the walk stops at whichever presentations it reaches first,
and stops early once it has found every trace the page asked for. A row shows the two fields
itself, with no walk involved, whenever they were recorded with it, which is every policy decision
written since those fields existed. An absent version or hash on an older row therefore means the
read did not reach that row's presentation, never that the decision was made without a policy.
Filtering the read to that row's `trace_id` gives the walk one trace to look for and no other
page to share its 1024 with, so it is the way to see such a row enriched — unless its presentation
lies beyond the scan limit, which no filter moves.

One limit bounds the walk: a read examines `vp_audit_log_max_bytes` × (`vp_audit_log_keep` + 2)
bytes of the history, capped at 256 MiB, counted in the history's own bytes — the lines it drops
or passes over cost it too. With the default rotation — 8 MiB files and every one of them kept —
the cap is what applies, so a read examines the newest 256 MiB.

`truncated: true` means the read **stopped before the end of the history**: its scan limit ran
out, or it met a rotated file that is missing or unreadable. `total`, `total_pages` and
`category_counts` then describe what it reached and no more.

`dropped_records` counts, separately, the records **in** the history that the read could not
return: a line too long for the walk's line buffer, and a line that is not a record — the
half-written fragment an append interrupted by a crash or a power loss leaves behind. Such a
fragment stays in the history: with the default retention nothing is ever deleted, so it marks
every read until enough newer records push it out of the scanned window. It says the history
holds something the gateway cannot read, which is a historical event rather than an ongoing
fault, and it is counted apart from `truncated` so the two cannot be confused. Each read logs the
count once.

**Either one makes the counts lower bounds**, and the dashboard shows them as such.

`truncated: true` is a normal condition on a long-running appliance, not an exotic one. A read
reaches its limit when:

- the history is larger than 256 MiB and `vp_audit_log_keep` is `0` (the default), which any
  appliance reaches eventually;
- `vp_audit_log_max_bytes` × (`vp_audit_log_keep` + 2) is above 256 MiB — about 25.6 MiB of
  `vp_audit_log_max_bytes` with a `vp_audit_log_keep` of 8 is already there;
- `vp_audit_log_max_bytes` is `0`, so the live file is never rotated and grows past the cap;
- the log was already larger than the cap when rotation was first switched on, because the whole
  of it becomes the first rotated file;
- a run of failed rotations let the live file grow past the cap.

It is also set, whatever the size of the history, when a rotated file is missing from the middle
of it (a crash during a rotation) or cannot be read (a permission change, a backup tool): the
walk reads past such a file to the records behind it, logs it once, and says the history it
returned is incomplete, rather than failing the read and hiding a live log that reads perfectly
well.

Only the live log fails a read, and it does so in two cases: when it cannot be opened (a
permission change), and when it is not a regular file at all — a directory, a FIFO or a socket at
its path. Both mean the gateway cannot read its own audit log, so the read is answered with `500`
rather than with the rotated history alone presented as the whole of it. Neither is reported as a
gap: `truncated` also means the scan limit ran out, a normal successful partial read, so a
misconfigured appliance would be indistinguishable from a busy one.

A single line that does not fit the walk's 1 MiB line buffer — which the gateway never
writes — is skipped, and only that line: the records read beside it are still returned, including
the one whose newline closes the chunk the oversized line starts in. No file can cost a read more
than that buffer and the two 64 KiB chunks it is measured across, however it was damaged or
edited, and a rotated name that is not a regular file is passed over rather than opened — only
the rotated names, the live log's own being the case above. A line
the walk skipped, and a line that does not parse as a record, are counted in `dropped_records`:
a page never counts a record it could not read as absent. A line that does not parse names no
credential provider, so only a page an appliance-wide caller reads counts it; a tenant's token is
not told of it (see [`ACCESS_TOKENS.md`](ACCESS_TOKENS.md#delegation-audit-records)).

A read that fails is answered with `500` by both audit endpoints, with the JSON body
`{"error": "Failed to read the audit log"}`; what failed stays in the gateway's own log. Neither
answers an unreadable log with an empty page, which would assert that the administrator is looking
at all of the evidence.

A page read with `truncated: true` or a non-zero `dropped_records` shows every number that came
from the walk as a lower bound: the Audit page renders the record
total, the pager's page count and each category chip's count with a trailing `+` (`1243+`,
`Page 5 of 687+`), and nothing else about them changes. A partial count is therefore never
presented as a complete one, and an empty page of such a read says that the records searched held
none rather than that the log is empty. `/api/admin/payments/audit` carries both fields for its
own counts; it has no dashboard view, so a consumer that shows those counts must present them as
lower bounds the same way.

**A record's time.** Every audit record carries `occurred_at`, the RFC 3339 time the event
happened, set when the gateway records it: in the VP Audit Log, in every record that
`/api/v1/audit`, `/api/v1/delegation-audit` and `/api/admin/payments/audit` answer, and in the
record delivered to integrations. No record is answered or delivered with `timestamp`. A row
written before records named it `occurred_at` holds its time under `timestamp` on disk: it is
read as `occurred_at` and is not rewritten. A line that names its time under both is no record
the gateway wrote: it is not read and is counted in `dropped_records`. On a `consent_expired`
record, `occurred_at` is when the gateway removed the consent and `expired_at` when the consent
ended (see `consent_expired` below). The integrations' drop policy
(`audit_drop_after_secs`) measures a record's age from `occurred_at`, so an expiry noticed late
is still delivered.

**Known limit: rolling back.** A gateway build from before `occurred_at` cannot read a record
written with it:

- Its `/api/v1/audit`, `/api/v1/delegation-audit` and `/api/admin/payments/audit` do not return
  such rows and count them in `dropped_records`. The rows stay in the VP Audit Log, and the
  audit APIs return them again once the gateway is upgraded again.
- Its audit dispatcher cannot read the records the newer build journalled but had not delivered
  when it stopped. Every sink moves its cursor past them, as past any unreadable journal line
  (the warning "Audit journal lines could not be read; the sink moved past them" and
  `agent_gateway_audit_sink_skipped_total{reason="corrupt"}`), so the older build delivers them
  neither to the VP Audit Log nor to any integration. Upgrading again does not send them: every
  cursor is saved past them, and the journal segment that holds them is deleted once every
  cursor has passed it.

**Request events.** Raised at the Access Point on the direct, MCP-proxy and fabric paths, and
at a Transit Point where an event below says so.
Reasons are fixed codes; no record carries a credential, token or validator message.

- `auth_failed`: the caller failed authentication. `scheme` is `jwt`, `api_key`, `did_auth`,
  `mtls` or `mcp_resource_token`. `reason` is `missing_credential`, `invalid_credential`,
  `insufficient_scope`, `config_not_found`, `internal`, `setup_failed` or `unavailable` (no MCP
  resource authorization context). `blocking` is false when the failure was handed to policy
  (`input.source_auth.method == "failed"`) instead of refusing the request. `client_ip` is the
  resolved client address (forwarded headers only from `client_ip.trusted_proxies`); absent on
  the fabric path, where the caller connected to the sending gateway. A Transit Point's own
  `source_auth` records it too, with `blocking: true` (it refuses the caller), the surface and
  the request's trace id, and the TCP peer as `client_ip`, since the outbound listener does not
  resolve forwarded headers.
- `rate_limited`: the request was refused with 429. `scope` is `surface` (the Access Point's
  rate limit), `sse_sessions` (the legacy SSE session cap), `fabric_capacity` (a full Fabric
  stream cap on the way to a fabric target), `transit_point_caller` (a Transit Point's
  [per-caller limit](SOURCE_AUTH.md#per-caller-rate-limit-on-a-transit-point)) or
  `transit_point_overflow` (the bucket that per-caller limit's callers share while it holds as
  many buckets as it may). `retry_after_ms`
  is the wait the caller is given, when there is one; the surface and per-caller limits also send
  it as `Retry-After` in whole seconds. A `transit_point_caller` record also names the Transit Point
  (`transit_point`) and the caller's identity hash (`user_identity_hash`), and omits the hash for
  a request with no identified caller. A `transit_point_overflow` record names the Transit Point
  and no caller.
- `request_forwarded`: an Access Point handed a request to an `http`, `https`, gateway-owned
  MCP Proxy, `a2a-proxy://` or `fabric://` Target, after every check and any payment, just before the send. One per request,
  written whether or not a policy ran. A session revision request to an MCP Proxy (`proxy://`)
  Target is recorded once the MCP Proxy accepted it (a known method and tool), over plain HTTP,
  Streamable HTTP and Legacy SSE alike; one it refuses writes none. `event.request_forwarded.flow` is `access_point`. The
  record carries the request's `trace_id`, `request_id` and `span_id`, `parent_span_id` when the
  caller named one, `trace_source`, the surface (`surface_id`, `channel_name`,
  `surface_variant`, `tenant_id`, `protocol`), `target_endpoint` without user name, password,
  fragment or query values, the agent DID derived for the request (`agent_identity_did`) and
  `via_fabric`. Only for a caller source authentication verified, it carries `caller` and
  `event.request_forwarded.caller_did`, built as on `policy_decision`. It never carries an
  identity hash, the request body, a header value or a token. A refused request, a Transit
  Point request and a Fabric receive write none.
- `transit_request_forwarded`: a Transit Point handed a request to its target, over HTTP, to its
  `proxy://` MCP Proxy or over the Fabric, after every check, just before the send. A tool call
  to an MCP Proxy is recorded once it went out to the REST API, after the MCP Proxy's own checks
  (a known tool, a grant it could prepare, a body that asks for no other HTTP method, Strict
  egress); `initialize` and `tools/list`, which the MCP Proxy answers itself, once they are
  answered. One per request, also when a refused grant's refresh sends it again. The record carries the request's
  `trace_id`, `parent_span_id` and `trace_source` as the Transit Point resolved them (the verified
  transit token first), `request_id` and `span_id` (the Transit Point's span),
  `event.transit_request_forwarded.transit_point` (its alias), the surface (`surface_id`,
  `channel_name`, `surface_variant`, `tenant_id`), the Transit Point's `protocol`,
  `target_endpoint` without user name, password, fragment or query values, the protected agent's
  DID (`agent_identity_did`) when the Transit Point resolved one, and `via_fabric` (`true` for a
  `fabric://` target). It names no caller (no `caller`, no `caller_did`): the original caller is on
  the Access Point's `request_forwarded` of the same trace. It never carries an identity hash, the
  request body, a header value or a token. A refused Transit Point request, an Access Point request
  and a Fabric receive write none.
- `request_rejected`: the gateway refused the request before or while forwarding it.
  `http_status` is the HTTP status the caller received, on HTTP paths only (the Access Point and
  the Transit Point); it is absent on every Fabric refusal (`via_fabric: true`), where no HTTP
  response is involved. `rpc_error_code` is the JSON-RPC error code, when the refusal was one;
  legacy MCP refuses a malformed request with HTTP 200 and a JSON-RPC error, so read the two
  together. `stage` and `reason`:
  - `routing`: `no_route` (no surface matches; recorded against surface `unknown`, with no trace
    id on the direct path), and the three variant refusals, refused for the same reasons on the
    Access Point, the Transit Point and Fabric receive, with these statuses on the HTTP paths:
    - `no_route` (404): the caller gets `application/problem+json` with the same body whatever the
      protocol, for a surface that is disabled, deleted or never existed:
      `{"type":"about:blank","title":"Not Found","status":404,"code":"no_route","detail":"No surface is served at <path>. Check the entry point URL, and that the surface is saved and enabled."}`.
      `<path>` is the request path without its query. The body applies to a path under a channel
      or proxy prefix; any other path gets the listener's own `404` without it.
      A Transit Point path that no enabled Transit Point serves, whether Outbound is off, the alias
      is missing or the alias is unknown, and an entry point whose MCP Proxy is missing, get the
      same `application/problem+json` shape and `code` with their own `detail`.
    - `unknown_variant` (404): the URL names a variant the surface doesn't have, including on a
      surface with no variants. `requested_variant` holds the alias the URL named, cut to 32
      characters; it is caller-chosen text and appears on no other record.
    - `variant_disabled` (404): the named variant, or the default variant of an alias-less
      request, is disabled.
    - `misconfigured_default` (500): the request names no variant and the surface's
      `default_variant_id` names no variant. On a surface with no variants the gateway drops
      such a default at startup, with a warning, so its base surface serves those requests.

    A request whose variant can't be resolved is refused, never served by the base surface or
    another variant. A modern MCP request of any method on the Access Point or the Transit Point
    is answered with a JSON-RPC error with code `-32603` carrying the request's `id` (the body is
    read only to recover it, within the smaller of `mcp_http.max_request_bytes` and 16 KiB and
    within 2 seconds, as the read runs before authentication and rate limiting; a body that can't
    be read within those, or carries no `id`, gets the same error without one), and its record
    carries `rpc_error_code` `-32603` on both HTTP paths. The record is written once, at routing,
    whatever happens to the body.

    On Fabric, the receiving gateway records the refusal (with its reason, and no `http_status`),
    and the reason stays in that record: it does not cross the wire. What the sending gateway's
    HTTP caller receives depends on the Fabric path:
    - a stream: the receiver refuses the `Open` with the stream error `Unavailable`, which carries
      no status or reason, and the sending gateway answers its caller `502 Bad Gateway`, as it
      does any stream that could not be opened;
    - a legacy `ForwardRequest`: the receiver answers with the refusal's status, and the sending
      gateway passes the peer's `404` or `500` on to its caller.

    On Fabric receive, `fabric_hops_invalid` (an `X-Gateway-Fabric-Hops` that is not one integer
    from 1 to 255; the peer is answered `400`) and `fabric_chain_too_long` (a request past 8
    Fabric crossings; `508`) are recorded against the surface id the peer addressed, before it is
    looked up and before a variant is resolved, so with no `surface_variant`. A framed stream
    resolves its surface and variant when it opens, so one to a surface or variant that is not
    available is refused for that first; see [`FABRIC.md`](FABRIC.md#chains-across-gateways).
  - `admission`: `body_too_large` (an Access Point or Transit Point request body over its limit,
    MCP or not; the shared-host `/outbound` hop's own refusals, of a declared `Content-Length`
    over `[a2a] max_body_size` and of a body above it for an MCP Transit Point with a larger
    limit, are logged with the caller's address and not recorded, and a DID Auth challenge or
    authenticate body over its 64 KiB limit is refused before any record is built),
    `protocol_mismatch` (an MCP body on an A2A Access Point or the
    reverse), `invalid_envelope` (not JSON, or not a JSON-RPC request, on every protocol and MCP
    revision), `invalid_request_shape` (A2A fields and ambiguous identity metadata paths; MCP collisions and some path variants are recorded instead as `invalid_envelope`, see [source authentication](SOURCE_AUTH.md#several-methods-on-one-access-point)), `version_unsupported` (A2A or MCP),
    `mcp_admission` (MCP transport rules: Origin, header size, mirrored method or protocol
    headers, HTTP method, per-request capabilities, `_meta`), `extension_rejected` (request
    extension rules, and an inbound identity that is missing or invalid),
    `caller_identity_unresolved` (the caller's configured identity, or on a surface with no
    inbound identity the managed agent's own, could not be resolved: a DID from an API key, a
    client certificate or a JWT claim that could not be issued, `503` when its trust agent cannot
    be used and `502` for another issuer failure; a token without the claim a `from_jwt_claim`
    identity reads, `422`; or a misconfigured surface, `500`; on the direct path and on Fabric
    send),
    `consent_identity_required` (credential delegation for an anonymous caller, and on Fabric
    receive for a request whose caller the receiving surface did not verify),
    `access_point_not_ready` (a closed Access Point without source authentication, logged with
    `reason=no source authentication`, or a surface that derives a DID from an API key it may
    not use, logged with `reason=provider_key_tenant`, from a revoked API key, logged with
    `reason=api_key_revoked`, from an API key id no key has, logged with
    `reason=api_key_missing`, or, while the API key store cannot be read,
    `reason=api_key_store_unavailable`, answers every request with `503`, on the direct path and
    over Fabric; see [Provider keys when a surface goes live](SOURCE_AUTH.md#provider-keys-when-a-surface-goes-live)), for a request to a Target bound by
    external consent refused before anything is sent `target_path_refused` (`400`, a path the
    grant is not sent to), `target_method_refused` (`405`) and `connector_unavailable` (`503`, a
    rule the surface breaks), and `version_unsupported` for a `2026-07-28` MCP request
    ([`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#external-consent-on-the-access-point-target)),
    and on Fabric receive `delegation_not_enabled_for_partners` (a per-user delegated credential
    binding applies and the view that serves the request does not release its Target's grants
    to partners) and `consent_not_available_for_partners` (the caller has no grant for a
    per-user binding that applies); the peer is answered `403` with that reason (see
    [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#the-caller-on-fabric-receive)). A
    Transit Point records `consent_not_available_for_partners` too, against its surface with the
    call's trace id, for a call whose Fabric-issued transit token names a caller with no grant,
    and answers the agent `403` with that reason (see
    [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#the-caller-on-a-transit-point)).
  - `forward`: `ssrf_blocked` (egress policy refuses the target address),
    `identity_presentation_unavailable` (the identity presentation the Target or the peer
    gateway should get could not be signed by its trust agent, `503`, or could not be signed for
    another reason or put in the request body, `500`, so the request was not sent; on the direct
    path and on Fabric send, before any payment is taken),
    `fabric_chain_too_long` (`508`) from a Transit Point to a `fabric://` target whose call would
    pass 8 Fabric crossings, recorded against its surface with the call's trace id, and on Fabric
    receive `transit_token_unavailable` (the peer is answered `503`): the managed agent should
    get a transit token for the request and it could not be issued.
    `target_path_refused` (`400` on HTTP, no status over Fabric): a request that would carry a
    delegated credential, and no Target credential, outside the Target base path, on the direct
    path, Fabric send, Fabric receive or a Transit Point (see
    [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#target-base-path)); the record carries
    no `transit_point` alias, so the trace id ties a Transit Point refusal to its call.
    `target_response_auth_failed` (`502`, with `rpc_error_code` `-32603` for a JSON-RPC
    request): the Target's response failed the surface's Response authentication
    (`target.response_auth`), or the request could not be checked and was not sent, so it was
    refused before anything used it. Recorded on the Access Point's direct forward and its
    Legacy SSE fallback, on Fabric receive (`via_fabric` set) and on the served agent card
    route; the card preview, the policy card read and MCP tool discovery record nothing.
    The record names no key, and the cause (`key_missing`, `key_mismatch`, `server_untrusted`
    when the server certificate failed the mTLS trust, or `unverifiable`) is only logged; see
    [`SOURCE_AUTH.md`](SOURCE_AUTH.md#response-authentication).
    `target_auth_failed`: the Target credential (`target.auth`, or a Transit Point's
    `target_auth`) was not sent, because it could not be obtained (a secret or provider that
    cannot be read, a token request that failed), a `[credential_policy]` rule in `enforce`
    withheld it, its stored `header_name` or `header_format` breaks a header rule (an invalid
    or reserved header name, or a format without exactly one `{value}` or with CR, LF or NUL;
    `outcome` follows the `fallback`), the request would have carried it outside the Target
    base path, or a Transit
    Point's resolved credential cannot be sent as a header (the last two always `rejected`,
    whatever the `fallback`). A request that leaves the Target base path while the leg has a
    Target credential is recorded once as `target_auth_failed`, whatever delegated credential it
    would also have carried. One record per request, on the direct path, a `proxy://` MCP Target, the
    Fabric send leg, Fabric receive (forward and MCP Proxy), a Transit Point, and the agent card
    fetch and its preview. The record carries the request's trace id, except on the gateway's
    own card fetch with no triggering request (the preview), where `trace_id` is absent; a card
    fetch that serves a caller's `/.well-known/agent-card.json` request carries that request's
    trace id. The record carries `provider_id` for a credential provider and a
    `target_auth` object: `outcome` is `rejected` (the request was refused, `http_status` on
    HTTP is the status answered: `500` or `503` for a credential that could not be obtained or
    sent, `400` for a caller's path or MCP proxy tool URL outside the Target base path),
    `passthrough` (forwarded without the credential, no `http_status`) or
    `refused_by_target` (the credential was sent and the peer gateway refused it as its caller
    credential; `upstream_status` is the peer's status, `401`, and `http_status` `500`; see
    [Target credential refused by the peer
    gateway](CREDENTIAL_DELEGATION.md#target-credential-refused-by-the-peer-gateway)),
    `transit_point` names the Transit Point by alias when the credential was a Transit Point's
    `target_auth` (absent for the Target), and
    `oauth_error` is present when the token endpoint answered with an OAuth `error` code: the
    code itself when RFC 6749 section 5.2 or RFC 6750 section 3.1 registers it
    (`invalid_request`, `invalid_client`, `invalid_grant`, `unauthorized_client`,
    `unsupported_grant_type`, `invalid_scope`, `invalid_token`, `insufficient_scope`), otherwise
    `other`, so a token endpoint cannot write its own text into the record. A token, an
    assertion, a secret, the token endpoint's body and its `error_description` are never
    recorded. A caller whose source authentication failed never gets the Target credential; its
    `auth_failed` record (`blocking` false when the request went on to policy) covers it, and it
    writes no `target_auth_failed` record for its credential. On a public Access Point it may
    still write one if its path leaves the Target base path, since that check runs before the
    credential is resolved (`target_path_refused` when the leg has only a delegated binding).

  Requests answered before any gateway handler runs (a path under no configured route) and
  gateway faults (a failed egress check task) are not recorded.
- `identity_binding_verified` and `identity_binding_failed`: the outcome of checking the identity
  presentation (identity binding VP) a request carries, recorded wherever the gateway checks one:
  A2A requests on the direct path, MCP requests at admission, every A2A or AP2 request on the
  fabric receive path that reaches the surface policy step, whether or not a surface policy runs
  (a `GET` or `HEAD` without a body, such as an agent-card fetch at any card location, and a
  DIDComm request record none), and the answer to a `fabric://` Target. A Transit Point checks no caller
  presentation and records neither. These record that a received presentation was checked; `vp_injected` records
  the gateway creating one, or the presentation itself once a received one verified.
  - `identity_binding_verified`: the presentation verified and a trust anchor vouches for its
    issuer. Carries `agent_did`, `issuer_gateway` and the caller-context `assurance`; the record
    for a presentation on an answer to a `fabric://` Target carries no `assurance`, and its
    `agent_did` names the agent that presented, which is the surface's identity only when the
    surface takes that identity from the payload.
  - `identity_binding_failed`: `outcome` is `absent` (no presentation was sent), `invalid` (it
    failed verification, or, on a request, its issuer is not one the receiving connection
    trusts) or `untrusted` (it verified, but no trust anchor was available to vouch for its
    issuer, or, on an answer to a `fabric://` Target, its issuer is not one of the connection's
    issuers, including when they cannot be established). `error_detail` is a short diagnostic
    (at most 256 characters, each control character replaced by a space, as is the warning log
    line that reports it) and never carries the
    presentation itself; on an
    `untrusted` answer it is set only when the connection's issuers could not be established,
    and says why.

**Policy change events.** Raised by management API requests that change a policy definition or
where a policy applies (group Policies). Each record carries its body in the `event` variant, e.g.
`"event": {"policy_attached": {...}}`, and every record one request writes shares that request's
`request_id`. See [`POLICY.md`](POLICY.md#policy-change-audit) for what each covers.

- `policy_created`, `policy_updated`, `policy_deleted`: a policy definition was created, changed
  or deleted. `policy_updated` names the parts that changed in `changed` (`rego`, `name`,
  `description`, `enabled`, `sample_input`, `owner`) with `previous_policy_version` and
  `previous_policy_content_hash`; an update that changes nothing is not recorded.
- `policy_attached`, `policy_detached`: a policy now applies, or no longer applies, at a slot of a
  surface, a gateway or an appliance-wide plane. `target` is `{kind, id, name}` (`surface`,
  `gateway` or `appliance`); `scope` is the decision scope the slot produces; `slot` is `target`,
  `inbound`, `response`, `transit`, `transit_point`, `mcp_tool`, `mcp_tool_gate` or `plane`, with
  `transit_point`, `mcp_tool_name`, `gate` or `plane` naming the place. On a surface target,
  `surface_variant` is the slot written: the variant's alias, or `_base_` for a base slot, which
  also applies to every variant that inherits it; gateway and appliance targets have none. Earlier
  releases named it `variant`; stored records with that key still read, as `surface_variant`.
  A replaced
  policy is detached, then its successor attached. A surface target also sets the top-level
  `surface_id` and `channel_name`.
  A gateway's legacy inline Rego has no definition: its records carry `policy_name`
  `Gateway policy` and the Rego's `policy_content_hash`, and a change to its text is a
  `policy_updated` with `changed: ["rego"]` against the gateway.
- `policy_attachment_changed`: an appliance-wide assignment switched between `enforced` and
  `monitor_only` (`mode`, `previous_mode`), or a gateway's policy was enabled or disabled
  (`enabled`, `previous_enabled`).
- `policy_change_refused`: one of the changes above was refused with 400, 403, 404, 409 or 422,
  on a route that only changes policies: the definition, assignment, gateway policy and
  definition ownership routes. A refused surface or variant write, or a refused gateway delete,
  is not recorded (see [`POLICY.md`](POLICY.md#policy-change-audit)).
  `action` is the change attempted, `status` the HTTP status and `reason` one of `invalid`,
  `forbidden`, `not_found` or `conflict`. The attempt is read from the route only: ids come from
  the path, bounded to 128 id characters, and replacing the appliance-wide assignments or a
  gateway's policy is recorded as an attempted `policy_attached` with no policy id.

Every record names its `actor`: `{kind: "user", id}` for a signed-in user, `{kind: "pat", id,
user_id}` for an access token (its id, never its value, and its owner's user id) or
`{kind: "system", id: "gateway"}`. `source` is `api`, `ownership` (a definition's tenant was
reassigned) or `definition_deleted` (deleting a definition pruned its appliance-wide
assignments). Policy ids, versions and content hashes are those `policy_decision` records carry,
so a change joins to the decisions it causes. No record carries the Rego text, the sample input
or a request body. Writes made outside a management request (startup migrations, replication)
record nothing, and neither do writes a configuration reload makes, though the reload is asked
for through the management API: it is the gateway's own work, not the user's change.

**Target authentication change events.** Raised by management API writes to a surface (group
Auth); see [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#auditing-target-authentication-changes)
for which writes.

- `target_auth_changed`: the Target authentication of one leg was added, changed or removed, one
  record per leg. `leg` is `target` or `transit_point`, with `transit_point_id` and
  `transit_point` (its alias) for a Transit Point; `surface_variant` is the variant's alias, with
  `variant_id`, or `_base_`. `previous_method` and `method` are `static_secret`,
  `credential_provider`, `credential_lookup` or `none`; `previous_provider_id` and `provider_id`
  name the credential provider on either side. `changed` lists the parts a change to an existing
  setting replaced (`method`, `secret_id`, `provider_id`, `header_name`, `header_format`,
  `scopes`, `fallback`, `target_identifier`), by name only. `actor` names the management caller
  as on policy change events, and the top level carries `surface_id` and `channel_name`. No
  record carries a secret id, header name, header format or value.

**Secret force-delete events.** Raised by `DELETE /secrets/{id}?force=true` (group Auth); see
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#auditing-a-forced-secret-delete).

- `secret_force_deleted`: a secret was deleted with force, with or without records still using
  it. `secret_id` is the secret's id, `force` is `true`, and `referrers` lists each record that
  used it as `{kind, id}` (`surface`, `credential_provider`, `a2a_proxy` or `sts_client`). `actor`
  names the management caller as on policy change events. The record carries no secret value and
  no record name, and sets no `surface_id`.

**Authority force-delete events.** Raised by `DELETE /authorities/{id}?force=true` (group
Trust); see [`POLICY.md`](POLICY.md#the-authority-of-a-trust-check).

- `authority_force_deleted`: an Authority was deleted with force, with or without Trust Checks
  or Trust Recorder entries still using it. `authority_id` and `did` name the Authority, `force`
  is `true`, and `referrers` lists each record that used it as `{kind, id}` (`surface` or
  `sts_client`). `actor` names the management caller as on policy change events. The record
  carries no record name and sets no `surface_id`.

**Consent expiry and limit events.** Raised when a consent reaches its time limit, or an
operator limits one (group Delegation); see
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#consent-time-limit).

- `consent_expired`: the stored credential of an ended consent was removed, and the person is
  asked to consent again. It is never a `token_revoked` or `user_tokens_revoked`, which record
  a revocation. The record names the agent (`agent_did`, absent for a grant by binding), the
  caller's identity hash or `owner` (`user_identity_hash`), the provider, the surface, the
  scopes and the token or grant id (`token_id`). Its `detail` is
  `consent_granted_at:<time>,consent_expired_at:<time>,source:<source>`, the times in RFC 3339
  UTC and `source` what found the consent ended: `release` is a request that needed the
  credential, and `sweep` the hourly removal of ended consents, whose record names no surface
  for an agent-keyed token. One removal writes one record, whichever finds the consent ended
  first. The record's `occurred_at` is when the gateway removed the credential, which can be
  long after the consent ended (the hourly pass, a restart, a standby node), and `expired_at`,
  RFC 3339, is when the consent ended: the same end the `detail` names, omitted when it is not
  known. No other record carries `expired_at`, and one stored before it existed has none. It
  is recorded wherever `consent_granted` is selected, whether or not it is selected
  itself (`RECEIVED_WITH` in `src/audit/catalog.rs`): a selection made before this event
  existed names only `consent_granted`, and a gateway that records the consents given must not
  miss their end. This holds for `audit_events` and for an integration's event set alike.

- `consent_limited`: an operator made one stored consent end sooner through
  `PUT /api/v1/delegation-vault/{id}/consent-limit`. The credential stays until that end, so it
  is no revocation, and the later removal is a `consent_expired` of its own. The record names
  who set the limit (`caller`), the agent, the user identity hash, the provider, the scopes and
  the token id. Its `detail` is `consent_granted_at:<time>,consent_expires_at:<time>`, the new
  end, followed by `,previous_end:<time>` when the consent had an end before. It is recorded
  wherever `token_revoked` is selected, whether or not it is selected itself (`RECEIVED_WITH` in
  `src/audit/catalog.rs`): a selection made before this event existed names only
  `token_revoked`, and a gateway that records revocations must not miss an operator cutting a
  consent short. This holds for `audit_events` and for an integration's event set alike.

A consent given under a time limit also names its end when it is given: the `detail` of its
`consent_granted` record holds `consent_expires_at:<time>` in RFC 3339 UTC, after
`grant_by_binding:external_consent,` for a grant by binding.

**MCP Proxy pin change events.** Raised by management API writes to a surface (group
Delegation); see [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#through-an-mcp-proxy)
for when a save changes a pin.

- `mcp_proxy_pin_changed`: a save pinned the `consent_mode: external` binding of a `proxy://`
  Transit Point to its MCP Proxy as the proxy is now, one record per binding: a new binding
  pinned (no `previous_pin`), or the proxy's current pin sent in place of the stored one.
  `transit_point_id` and `transit_point` (its alias) name the Transit Point, `surface_variant`
  the variant's alias, with `variant_id`, or `_base_`, `mcp_proxy_id` the proxy, and
  `previous_pin` and `pin` the pins (`sha256:<hex>`, the proxy's `grant_pin`). `actor` names the
  management caller as on policy change events, and the top level carries `surface_id` and
  `channel_name`. No record carries the proxy's spec, `base_url` or name. Each is also logged at
  info under `credential_delegation`.

**Browser origin change events.** Raised by management API writes to a surface (group Auth); see
[Browser origins of a surface](CONFIGURATION_REFERENCE.md#browser-origins-of-a-surface).

- `browser_origins_changed`: a create, `PUT` or `PATCH` changed the surface's `browser_origins`.
  It is recorded only when the VP Audit Log or an integration selects the event.
  `previous_origins` is the list before the save (empty for a new surface) and `origins` the list
  after it. `actor` names the management caller as on policy change events, and the top level
  carries `surface_id` and `channel_name`. A save that leaves the list as it was, a new surface
  without origins, and the load-time normalisation of a stored surface record none. Each is also
  logged at info.

**Trust agent security records.** Raised by the trust agent connection routes
(`/v1/vta/connections/*`, `POST /v1/vta/control-key/rotate`) and by a refused signing change
(group Key management); see [`TRUST_AGENT_SIGNING.md`](TRUST_AGENT_SIGNING.md#security-records).
Each is recorded for the outcome the gateway reached, after the write it describes and before the
response is sent.

- `trust_agent_connection_created`, `trust_agent_connection_updated` (`previous_enabled`,
  `enabled`), `trust_agent_connection_deleted`: a connection was added, edited (enabled or
  disabled) or deleted.
- `trust_agent_pairing_started`: pairing began and the grant request was issued
  (`previous_state`, `state`).
- `trust_agent_connection_verified`: the gateway checked the grant on the trust agent and stored
  the pairing state it found (`previous_state`, `state`, such as `connected` or `degraded`),
  whether the answer was `200`, `409` or `502`.
- `trust_agent_connection_revoked`: the gateway stopped signing through a connection
  (`previous_state`, `state`).
- A delete, a revoke and an update that disables a connection carry
  `acknowledge_signing_users` and `acknowledge_stranded_agents`: whether the caller acknowledged
  that what signs through the connection, and the agents whose keys it holds, stop signing.
- `trust_agent_signing_key_provisioned`, `trust_agent_signing_key_rotated`: a connection's active
  signing key changed (`previous_key_id`, `key_id`).
- `trust_agent_control_key_rotated`: a control key rotation of a connection (`connection_id`) or of
  the `[vta]` block (no `connection_id`) came to an `outcome`: `rotated`, `rolled_back`,
  `cancelled`, or `started` when it was still under way as the request was answered (its end is
  recorded when it comes). `previous_control_did` and `control_did` are the DIDs it moved between,
  where the route knows them, and `previous_control_key_algorithm` and `control_key_algorithm`
  (`ed25519` or `mldsa87`) the key algorithms, so a move from ML-DSA-87 back to Ed25519 shows.
- `trust_agent_change_refused`: a write on those routes was refused. `action` is the change
  attempted (`create_connection`, `update_connection`, `delete_connection`, `pair_connection`,
  `verify_connection`, `revoke_connection`, `rotate_signing_key`, `provision_signing_key`,
  `rotate_control_key`, `cancel_control_key_rotation`), `status` the HTTP status and `reason`
  `unauthenticated` (401), `forbidden` (403: a role, an access token's scopes, a tenant token
  acting on an appliance-wide connection or on the `[vta]` block's control key), `conflict` (409:
  the bootstrap connection, a rotation under way, or a disconnect not acknowledged) or
  `not_visible` (404 for a connection outside what the caller may see; a `404` for a connection
  that does not exist is not recorded). A refusal by authentication before the route is recorded
  too. The connection id comes from the path, bounded to 128 id characters.
- `signing_change_refused`: a surface, issuer or settings save that changed a signing choice was
  refused with `403` for lack of `key_management.edit`. `owner` is `surface`, `issuer` or
  `gateway_default`, with `owner_id` for a stored surface or issuer.

Every record names its `actor` as policy change events do, its `recorded_at` time (RFC 3339)
and, when the connection belongs to a tenant, `tenant_id` (also on the top level). None carries
key material, a grant, a request body or an error text; DIDs and key ids are public identifiers.

Each of these records is also a link of the **security record chain**, appended whether or not a
sink selects its event: `seq` (from 1), `prev_hash` (the previous record's `record_hash`, or
`genesis`) and `record_hash`, the SHA-256 hex of `seq`, `prev_hash`, the event name and the RFC
8785 canonical JSON of the record without those three fields, joined by `0x1e`. The chain is kept
in `{audit directory}/security/records.jsonl`, one record per line, with its head in `head.json`
next to it, both owner-only (`0600`); the audit directory is the log directory, or
`_storage/audit`. A restart continues the chain from the head, and verifies the stored records at
startup, logging `The security record chain does not verify` at error level, naming the first
record that does not follow, after an edit, a removal or a reorder. Each record is also one
line of the `security_audit` log target (`warn` for the two refusal events, `info` otherwise)
with its `seq`, `record_hash` and content, and goes to the VP Audit Log and integrations that
select it: a copy that leaves the host, so a local edit cannot be hidden by also rewriting the
chain. A record that cannot be appended is logged at error level on `security_audit` and still
sent to the sinks without a link; the request is not failed, since a refusal stays a refusal and
a change that was stored is not undone.

**Policy input capture events.** Raised by the dashboard WebSocket when a user starts or stops
listening to a surface's policy input (group Policies); see
[`POLICY.md`](POLICY.md#policy-input-capture).

- `policy_input_capture_started`: a user started listening to a surface's policy input. `actor`
  names the user, and the top level carries `surface_id`. A refused listen records nothing.
- `policy_input_capture_stopped`: a listen ended. `reason` is `stopped` (the user stopped it),
  `connection_closed` (the dashboard connection closed), `session_ended` (the session is no
  longer live: it expired or was signed out, or the user's role or status changed, which ends
  their sessions), `permission_missing` (an RBAC configuration change removed
  `surfaces.edit` or `policies.edit` from the user's role) or `turned_off` (the
  `policy_input_capture` feature flag was turned off), the last three found at a keep-alive check.
  `actor` and `surface_id` are as on the start.

Each is recorded wherever the other is selected, whether or not it is selected itself
(`RECEIVED_WITH` in `src/audit/catalog.rs`), so a sink that selects either holds both for every
listen that ends while the gateway runs. A gateway restart or crash can end a listen without a
stop record. Each is also logged at info.

A `2026-07-28` MCP proxy tool call whose path parameter makes a URL segment `.` or `..` (or an ambiguous one above a non-root `base_url` path) is answered `400` with `-32602` "Invalid tool arguments" before anything is sent, and writes no request event.

**Connector calls.** A call through a Transit Point whose `transit_credentials` take a connector
grant (`consent_mode: external`) is recorded as `connector_call` (group Delegation), once for each
call that reaches the grant step. It answers who used whose account: `user_identity_hash` is the
caller's identity hash whichever account the grant is, and `subject` says whether the grant was
the `owner`'s, one account for every caller, or the caller's own.

- `transit_point`: the Transit Point's id; `provider_id` the credential provider; `surface_id`,
  `channel_name` and `tenant_id` the surface and its tenant (absent for an appliance-wide
  surface). `mcp_tool_name` names the tool an MCP `tools/call` asks for, never its arguments;
  the caller chooses it, so it is kept without control characters and cut to 128 characters.
- `outcome` `forwarded`: the call was sent with the grant and the vendor answered with this
  status; `status_class` is its class, `2xx` to `5xx`. The record is written when the vendor's
  status arrives, so it stands even if the gateway then refuses the answer (an answer
  compressed although none was accepted, on an MCP Transit Point or one with a response policy, or a body that times out, is too large or cannot be
  read) and the caller is answered with an error: the vendor has acted on the call. A call the
  vendor rejected for its token and the gateway retried with a refreshed one is one record,
  carrying the retry's answer. Each send is also logged as `token_injected`. A call that got no answer from the vendor at all records no `connector_call`.
- `outcome` `refused`: the call was refused, before it was forwarded or because the vendor
  rejected the grant; `reason` is the fixed reason the caller was told (`connect_required`,
  `scope_insufficient`, `connector_unavailable`) or `caller_not_identified`, and `cause` the
  fixed cause inside it, as the gateway's log names it (for example `provider_of_another_tenant`,
  `grant_beyond_the_bindings_scopes`, `invalid_credential_header`).
- The record names the caller by the hash alone: no `caller` context, argument, token or text
  from the vendor. The Access Point's Target grant is recorded on its own: logged as
  `token_injected`, audited as `request_rejected`.
- A call refused before the grant step records no `connector_call`: for example by its transit
  token, the hop limit, the trust check, a policy, the Transit Point's rate limit (recorded as
  `rate_limited`) or its tool gate (recorded as `policy_decision`). A `2026-07-28` MCP request is
  refused at the start of the grant step, before any grant is looked up, with `-32022`
  "Unsupported protocol version", and records none either.

**Volume.** Request events are unbounded by design: each is recorded once per request, with no
aggregation or sampling. `auth_failed` and the routing `request_rejected` are recorded before
the surface rate limit is checked, and `rate_limited` once for every request the limit refuses,
so an unauthenticated or unroutable client produces one record per request it sends
(unroutable ones against surface `unknown`). `request_forwarded` is one record for every
request an Access Point forwards, and `transit_request_forwarded` one for every request a Transit
Point forwards, so a sink that selects them receives as many records as the appliance serves
requests. Selecting these events for an Email or Slack
integration sends one message per record. They also count towards the journal size and its
1 GiB backlog cap (see _Backlog_ below), so a flood can make a slow sink skip records.

**Recipients.** Every active integration with an active endpoint whose event set holds the
record's event, whatever the endpoint's type. Every record is one delivery, so Email and Slack send one message per record;
Stream (Kafka, Kinesis, Pulsar or Redis Streams) and Webhook suit busy appliances. The records
hold administrator-only evidence: the caller's email and name, request details and the signed VP
leave the appliance with each record, so point audit integrations only at destinations cleared
for that data.

**Access.** Integrations are managed through `/v1/integrations` with the `integrations.*`
permissions alone, audit ones included; `audit.view` is not checked there. It guards reading the
audit records, not where they are forwarded. So every holder of `integrations.view` (the `user`
role by default) sees where Governance Audit records go, and every holder of `integrations.edit`
can change it. The previous release hid audit integrations without `audit.view` and needed it to
change them (see [`RBAC.md`](RBAC.md#governance-audit-integrations)). Changing integrations is
administrator-only by default (see [`INTEGRATIONS.md`](INTEGRATIONS.md#management-api)).

- Integrations belong to the whole appliance. `PUT /v1/tenant-ownership/integrations/{id}`
  returns 400, and a tenant or resource-scoped PAT is refused on every integration route.
- Audit events reach integrations only through the journal. The event dispatcher refuses
  `audit.*` events, so no other code path can deliver an audit event, and an integration whose
  event set mixes audit and other events gets each event as its own message, never values of
  one inside the other.

**Delivery.** No record is lost on its way to a sink except in the counted cases below. What a
sink does with a record afterwards is the sink's own: the VP Audit Log deletes its oldest
records as it rotates, and that is not counted here (see _File size_ above).

- *Producing.* The producer (`src/audit/producer.rs`) is the only place a record is finalised.
  It checks the selections first (one atomic read), gives the record an `event_id` (UUID v4),
  addresses it to the sinks that select its event at that moment, and hands it to the journal
  without waiting. A record produced while the gateway serves a request also gets that
  request's `request_id`: 16 lowercase hex characters (the W3C span-id format), minted afresh
  when an Access Point request, a Transit Point request or a fabric-received request starts,
  never read from a header or token. Every record of one request shares it, and an Access
  Point request and the Transit Point requests its agent makes each have their own, linked by
  `trace_id`; a sink counts requests by distinct `request_id`. The record carries the same value
  as `span_id`, the request's span in W3C Trace Context. A record of a request whose entry point
  read trace headers also gets `trace_source`, where its trace id came from (`transit_token`,
  `header` or `minted`), and `parent_span_id`, the span the request's `traceparent` named in the
  same trace, absent when it named none. A record of a surface request also
  gets the request's `surface_variant` (see _Surface variant_ above). That includes the records a
  streamed response writes per event while it is read (SSE on every path) and the payment
  records an x402 or MPP request writes from background tasks. Records a proxied request produces while credential delegation runs are held
  until the request's identity VP is minted, then stamped with it; any still held when the
  request ends, on any path, are submitted without a VP. A selected record produced while the
  pipeline is not running is dropped and counted in
  `agent_gateway_audit_records_lost_total{reason="pipeline_not_running"}`, and one handed to a
  journal writer that has stopped in `reason="journal_closed"`.
- *Journal.* Every record is appended to the journal (`{log_directory}/journal/`, segment
  files named by their first sequence number) by a dedicated thread that writes in batches of up
  to 256 records or 5 ms and syncs each batch to disk before any sink may read it. A crash can
  lose at most the last unsynced batch. If the journal cannot be written the writer retries with
  backoff while holding up to 10,000 records in memory; beyond that the oldest are discarded and
  counted in `agent_gateway_audit_records_lost_total{reason="journal_write"}`. A failed batch
  is cut off again; if that fails too, the segment is re-read before the next batch, as on start.
  When the pipeline stops before the writer has written records it was handed, the writer stops
  between batches or during its backoff and discards them, counted in
  `agent_gateway_audit_records_lost_total{reason="aborted"}`.
  The journal directory is owner-only (`0700`) and its files `0600`.
- *One writer.* Only an Active node runs the pipeline (see
  [Server mode](CONFIGURATION_RELOAD.md#server-mode)); a Standby node keeps no audit records.
  On stepping down a node stops taking records, gives the writer up to 5 s to journal what it
  was handed, then cancels the writer, the dispatcher and every reader: a delivery in flight is
  dropped, no cursor is saved after that, and records still unwritten are counted with
  `reason="aborted"`. The journal lock is released last, once all of them have stopped. On
  becoming Active it re-opens the journal and cursors from disk and continues after
  the last record the previous Active node wrote. Before the pipeline starts, on start-up or on
  becoming Active, the sinks are built from the current settings and integrations, so delivery
  never starts from sinks that were never built or are stale; while the integrations cannot be
  listed the pipeline does not start and is tried again every 5 s. A node becoming Active
  first re-reads the dashboard settings (`settings.json`, which hold the VP Audit Log
  selection) from disk and empties its integration cache, so the sinks it builds and every
  delivery follow the settings and integrations the previous Active node left, not those this
  node loaded before (see [Server mode](CONFIGURATION_RELOAD.md#server-mode)). The node admits
  traffic after one start attempt; a refused start keeps being retried in the background. The
  writer holds an exclusive lock on `journal/journal.lock`, so a second process sharing the
  directory cannot write to it; a node that becomes Active while another still holds the lock
  tries again every 5 s. Stepping down ends these retries, and the sink rebuild retries below,
  along with the pipeline.
- *Dispatch.* Each sink has its own reader and cursor (`journal/cursors.json`). A reader
  delivers the records addressed to its sink in journal order and saves its cursor after each
  batch, so it resumes there after a restart; a slow or unreachable destination only delays
  itself. A failed delivery is retried with backoff (1 s up to 5 min) and holds back the records
  after it, until the integration's drop policy or attempt limit (below) skips it; the
  integration retry policy still applies inside each attempt. Delivery is
  at-least-once: a record may be delivered again after a restart, so receivers should
  deduplicate on `event_id`. The VP Audit Log does this itself for the records at the end of
  its history, walking back into the rotated files — past one missing from the middle, or one it
  cannot read — so a log rotated just before a restart still recognises them.
- *Sinks coming and going.* A new sink reads from the start of the journal; no record is
  addressed to a sink before it exists, so it misses nothing. An integration that is disabled,
  whose endpoint is disabled, or whose event set no longer holds audit events is paused: it
  keeps its configuration but receives no records, and records addressed to it while it is paused are not
  kept. Pausing moves its cursor to the end of the journal, letting go of the records it had not
  received; each one addressed to it is counted in
  `agent_gateway_audit_sink_skipped_total{sink, reason="paused"}` (unreadable lines with
  `reason="corrupt"`) and one warning per integration gives the count. An integration paused
  while the gateway was stopped is paused the same way when the pipeline starts. Resuming
  continues from where the pause left it, so it receives only records produced after the pause;
  that position never holds back journal pruning, and once pruning has deleted everything up to
  it the integration resumes from the oldest remaining record, all of them produced after the
  pause. Deleting an integration lets go of its records in the same way and drops its cursor.
  The VP Audit Log is never paused. Until its reader is stopped a paused integration refuses
  records, counted with `result="not_receiving"`, so none is reported as delivered; those
  records are counted as paused. Records produced at the moment of pausing, before the change
  takes effect, may still be delivered after the integration resumes, or be counted as paused.
  The sinks are rebuilt from the settings and integrations one rebuild at a time, so an older
  rebuild never replaces newer sinks. When the integrations cannot be listed, including before
  integration storage is set up, the previous sinks are kept, the failure is counted in
  `agent_gateway_audit_sink_rebuild_failed_total`, and the rebuild is retried every 5 s until it
  succeeds or the node steps down.
- *Backlog.* Journal segments every active cursor has passed are deleted. The journal size is
  reported in `agent_gateway_audit_journal_bytes` and logged as a warning above 256 MiB. Above
  1 GiB, every sink still in the oldest segment is moved past it so the segment can be deleted;
  the records each one skips are counted in
  `agent_gateway_audit_sink_skipped_total{sink, reason="backlog_cap"}`.
- *Drop policy.* A Governance Audit integration may set `audit_drop_after_secs`: records older
  than that are skipped for it, including one still being retried, and counted with
  `reason="expired"`. Without it nothing is skipped.
- *Attempt limit.* A Governance Audit integration may set `audit_max_attempts`: a record that
  fails that many delivery attempts is skipped for it, so a record the destination never
  accepts does not hold back the records after it. Every failed attempt counts, whatever the
  error; one attempt is one hand-over to the integration, including the integration retry
  policy inside it. The skipped record is counted with `reason="rejected"` and one warning gives
  its seq, the attempt count and the last error. Attempts are counted while the reader stays on
  the record, so a restart starts the count again. A changed limit applies to the record being
  retried. Without it a record is retried until it is delivered. The limit does not tell a
  rejected record from an outage: while the destination is down, each record is skipped once it
  reaches the limit. With the retry backoff (1 s, doubling, up to 5 min), 10 attempts span
  about 8.5 minutes and 20 about an hour, plus the time the attempts themselves take.
- *Damage.* A damaged journal or cursors file never stops the pipeline. On start, everything
  after the last readable line of the newest segment is cut off and logged with the number of
  bytes discarded; a segment with no readable line is emptied. Files in `journal/` that are not
  segments are logged and ignored. An unreadable `cursors.json` is renamed to
  `cursors.json.corrupt-<unix seconds>` and every sink starts without a cursor. A reader moves
  past a journal line that does not parse as it would past a delivered record, counts it with
  `reason="corrupt"` and logs one warning per batch naming the segment.

Records produced are counted in `agent_gateway_audit_records_produced_total{event}`;
integration deliveries in
`agent_gateway_audit_forward_total{result="delivered"|"failed"|"not_receiving", integration_id}`;
records a sink skipped in
`agent_gateway_audit_sink_skipped_total{sink, reason="backlog_cap"|"expired"|"corrupt"|"paused"|"rejected"}`.

`agent_gateway_audit_pipeline_started` is 1 while the pipeline runs and 0 when it could not start
(the journal directory cannot be created or written, for example) or the node is in Standby.
While it is 0 on an Active node the gateway keeps serving requests but keeps and forwards no
audit records; alert on that.

*A writer stuck in I/O.* A journal writer blocked inside a write or sync (a failing disk, for
example) cannot see that the pipeline was stopped. It keeps the journal lock, deliberately, so no
other writer interleaves with it; ten seconds after the stop the node logs an error saying the
writer is stuck in I/O and keeps the journal lock. The node taking over then cannot open the
journal and keeps retrying every 5 s. Alert when `agent_gateway_audit_pipeline_started` is 0 on
the Active node, or `agent_gateway_audit_records_lost_total{reason="pipeline_not_running"}`
increases; if the stuck-writer error was logged on the node that stepped down, reboot that node to
release the lock.

**Payload.** Audit templates may use `EVENT_TYPE` (`audit.<event>`), `EVENT_NAME`,
`EVENT_SUMMARY` (the event's name, then whichever of the surface, decision, policy, reason and
caller the record holds), `EVENT_DATA` (the same as `AUDIT_RECORD`), `APPLIANCE_ID`,
`EVENT_ID` (the record's `event_id`; empty for a record stored before records had one),
`OCCURRED_AT` (the record's own `occurred_at`), `TIMESTAMP` (deprecated, the same value as
`OCCURRED_AT`), `AUDIT_RECORD`, `AUDIT_CATEGORY`, `AUDIT_TRACE_ID`,
`AUDIT_SPAN_ID` (the record's `span_id`), `AUDIT_PARENT_SPAN_ID` (its `parent_span_id`, empty
when the request named none), `AUDIT_TRACE_SOURCE` (its `trace_source`, empty outside a traced
request), `AUDIT_SURFACE_ID`, `AUDIT_SURFACE_NAME`,
`AUDIT_SURFACE_VARIANT` (the record's `surface_variant`: the variant's alias, `_base_`,
`_unknown_` or a refused disabled alias; empty outside surface requests and on a misconfigured
default), `AUDIT_PROTOCOL`, `AUDIT_AGENT_DID`, `AUDIT_VIA_FABRIC`, `AUDIT_PRINCIPAL`,
`AUDIT_PRINCIPAL_EMAIL`, `AUDIT_PRINCIPAL_NAME`, `AUDIT_AUTH_METHOD`, `AUDIT_DECISION`,
`AUDIT_DENY_REASON`, `AUDIT_POLICY_NAME`, `AUDIT_POLICY_VERSION`, `AUDIT_POLICY_CONTENT_HASH`,
`AUDIT_VP_JWT` and `AUDIT_VP_FINGERPRINT`. `AUDIT_VIA_FABRIC` is `true` on a record of a
request received over Fabric, every `policy_decision` record among them, including the
`tools/list` filtering record, which then says flow `fabric`. `AUDIT_RECORD` is the full record in the
`/v1/audit` row shape. No variable carries a `policy_decision` record's `stage`; an integration
tells a [gateway caller rule](POLICY.md#gateway-caller-rule) decision (`stage: "caller"`) from the
same policy's `allow` decision by reading `stage` in `AUDIT_RECORD`. A `payment` record never carries its signed credential out of the appliance:
`AUDIT_VP_JWT` is empty and `AUDIT_RECORD` has no `vp_jwt` for it, so integrations get only
`AUDIT_VP_FINGERPRINT`; the full credential stays in the local VP Audit Log as dispute evidence
(see [Payment credentials](#payment-credentials-in-the-audit-trail)). The principal variables come from the record's `caller` context:
`AUDIT_PRINCIPAL` is the caller's email, else display name, else authenticated subject (for a
JWT the value of its verification strategy's `principal_claim`, `sub` by default; the API key
name, DID, mTLS principal, or on a Transit Point the caller the transit token carries), and all
four are empty when the request had no caller context (no source auth, or a
Transit Point whose token carries no caller). For a JWT caller that the Access Point's own
source authentication verified through a strategy naming a claim other than `sub`, the `caller`
context keeps the token's own `sub` in `sub`, so it matches the identity provider's logs, and
adds the claim's value as `principal`. A Transit Point record takes its caller from the transit
token, which carries no `principal`. The policy variables describe the policy that made
a `policy_decision` (`AUDIT_POLICY_NAME` is the definition's name, else its id, else a label
for the layer when the policy has no stored definition, such as "Gateway policy" or "Surface
policy") and are empty for other records; see
[`POLICY.md`](POLICY.md#versioned-policy-definitions) for which decisions carry a revision. A
string value that is exactly `${AUDIT_RECORD}` or `${EVENT_DATA}` is embedded as a JSON object
for Webhook and Stream integrations; for Slack and Email, and inside other text, it is inserted
as JSON text. A Stream or Webhook integration with an empty
template sends the default event envelope, whose `data` is the record:

```json
{
  "event_type": "${EVENT_TYPE}",
  "event_name": "${EVENT_NAME}",
  "event_id": "${EVENT_ID}",
  "occurred_at": "${OCCURRED_AT}",
  "appliance_id": "${APPLIANCE_ID}",
  "summary": "${EVENT_SUMMARY}",
  "data": "${EVENT_DATA}"
}
```

Whatever its template, a Stream or Webhook delivery of a record carries the record's `event_id`
and its time as `occurred_at` at its top level, and no top-level `timestamp` (see
[`INTEGRATIONS.md`](INTEGRATIONS.md#templates)). The record inside (`data`, `record`) carries the
same `event_id` and `occurred_at` and no `timestamp`, as the audit APIs answer it.

Kafka producers belong to the endpoint: every integration and test send on one endpoint shares
it. It is rebuilt when the brokers, security protocol or SASL settings change and dropped
when the endpoint is
changed or deleted; the Kinesis, Pulsar and Redis Streams publishers still open a client per
record.

**Configuration.** Settings saved with the older `audit_categories` booleans are read as the
events `policy_decision`, `trust_check` and `vp_injected`; nothing else is selected on upgrade.
See `src/audit/` and `src/integrations/audit_integration_triggers.rs`.
