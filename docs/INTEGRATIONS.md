# Integrations

How the gateway tells other systems that something happened: an email when a user
registers, a Slack message when a gateway goes offline, an event on a Kafka topic for every
failed payment. Implemented in [`src/integrations/`](../src/integrations/).

In-dashboard notifications, the bell in the top bar, are a separate feature and are
covered at the end.

## Endpoints, event sets and integrations

An integration is one **endpoint**, one **event set** and a **template**. Each is its own
definition, kept as one JSON file
([`src/integrations/definitions/`](../src/integrations/definitions/)), so one endpoint or event
set can serve several integrations.

| Definition | Holds | Stored in |
| --- | --- | --- |
| Endpoint | `type` (`email`, `slack`, `webhook`, `stream`), `configuration`: the transport, destination and credentials, and `status` | `storage_paths.integration_endpoints` |
| Event set | `events`: event ids from the catalog, such as `gateway.created` or `audit.policy_decision`, audit and other events mixed freely | `storage_paths.integration_event_sets` |
| Integration | `endpoint_id`, `event_set_id`, `content` (the template), `status`, and for audit events `audit_drop_after_secs` and `audit_max_attempts` | `storage_paths.integration_definitions` |

Integrations belong to the whole appliance: none has a tenant owner, and a tenant or
resource-scoped PAT is refused with `403` on every route under `/v1/integrations`.

**Endpoints.** `smtp_password` (email), `webhook_url` (Slack), `signing_secret` and `headers`
(webhook), and `sasl_password`, `redis_url` and `auth_token` (stream) are written but never
read back:
responses leave them out of `configuration` and name the ones set in `secrets`. An update that
leaves a secret out keeps it, and one that sends it as `null` clears it. A secret field may
instead hold `$SECRET:<secret_id>`, a reference to an appliance-wide secret in the secrets
store, resolved at each delivery and shown in responses as written; a reference that does not
resolve fails the delivery. Only a value that is the reference as a whole counts. Deleting a
secret that an endpoint references is refused with `409` naming the endpoints, even with
`?force=true`, which overrides only references from surfaces, credential providers, A2A proxies
and STS clients; change or delete those endpoints first. Changing the secret's value is allowed, and the next delivery
uses it. Only appliance-wide secrets resolve; a tenant-owned one never does. No `secrets.*`
permission is checked when a reference is saved or resolved, so `integrations.edit` can use, and
therefore read, every appliance-wide secret: pointing an endpoint that holds a reference at a
host of the caller's choosing and sending a test delivers the value there. Grant
`integrations.edit` only to roles that may read secrets; by default it and `secrets.*` are
administrator-only (see [`RBAC.md`](RBAC.md#secrets-in-endpoints)). The dashboard's stored
secret picker lists secrets only for callers with `secrets.view`, but a typed reference resolves
regardless. A save checks the configuration with its references resolved; when a referenced
value fails the checks, the `400` names the field and the secret id, for example "The value of
webhook_url from secret slack-hook fails the endpoint checks", and never the value. No error
of a save, a test, the startup check or the migration repeats a secret value or a URL (a
blocked host is named). Webhook `headers` must be an object of header names to strings, and
each header value may be such a reference; the field as a whole cannot be one. It cannot set
`Content-Type`, `X-Webhook-Timestamp` or `X-Webhook-Signature-256`, which the gateway sets on
every delivery; an endpoint stored with one of them still sends each exactly once, the
gateway's value. An endpoint's `type` cannot change. Its configuration is checked by
its publisher when saved, so a webhook or Slack URL that fails the checks under _Outbound
requests_ is refused with `400`.

**Event sets** need at least one event, every one from the catalog; repeats are dropped. A
request listing more events than the catalog holds is refused with `400`. An audit event the
gateway now only writes to its log, such as `audit.token_injected` (see
[Delegation events: audited or logged](OBSERVABILITY.md#governance-audit-forwarding)), is the exception:
a set stored before may still name it, so a save drops it instead of refusing it, with a `WARN`
line that names it, and a set left with no other event is refused as empty.

**Integrations** need an existing endpoint and event set. Their template must be a JSON object
whose variables some event of the event set fills, and the audit delivery limits are accepted
only when the event set holds audit events, and must be at least 1. Changing an event set is
refused with `409` while one of its integrations would no longer fit it, and an endpoint or
event set is not deleted (`409`) while an integration uses it.

## How an event becomes a message

```mermaid
flowchart LR
    E["Event, such as<br/>gateway.status_changed"] --> S["Active integrations whose event set<br/>holds it, with an active endpoint"]
    S --> T["Render the template,<br/>replacing ${VARIABLE}"]
    T --> P{Publisher}
    P --> EM[Email]
    P --> SL[Slack]
    P --> WH[Webhook]
    P --> ST["Stream: Kafka, Kinesis,<br/>Pulsar, Redis"]
```

An enabled event is delivered for every resource that raises it; there is no filter by
gateway, user or surface. Delivery reads a snapshot of the definitions
([`delivery/dispatch.rs`](../src/integrations/delivery/dispatch.rs)), taken again after any
change through the API and at most 5 seconds old otherwise, so definitions written by another
node are picked up too.

Delivery runs in spawned tasks and never blocks or fails the operation that raised the event.
Each integration of an event is delivered in a task of its own, so a slow or unreachable
endpoint does not hold up the others. At most 100 such tasks run at once; a delivery due while
all are busy is not made, and a warning is logged.

A transient failure (a connection error, timeout, or request error, or an HTTP 429 or 5xx
response) is retried up to five times, after 1, 2, 4, 8, and 16 seconds plus jitter
([`delivery/retry.rs`](../src/integrations/delivery/retry.rs)). Any other failure, such as an
HTTP 4xx, is logged and dropped. A retried delivery can arrive more than once, so a receiver
that is not idempotent should expect duplicates.

Audit events (`audit.*`) take another path: they are journaled and forwarded by the audit
pipeline, with its own retries and drop policy. See
[`OBSERVABILITY.md`](OBSERVABILITY.md#governance-audit-forwarding).

## Events

`GET /v1/integrations/catalog` lists every event the gateway delivers, with its name,
description, family, its audit group for audit events, and the template variables its delivery
fills; every template variable with its description; each endpoint type with its secret
fields; and `variable_pattern`, the placeholder syntax in use (see _Templates_)
([`events.rs`](../src/integrations/events.rs)).

| Family | Events |
| --- | --- |
| Gateway | `gateway.created`, `updated`, `deleted`, `status_changed`, `accessed` |
| User | `user.created`, `approved`, `updated`, `deleted`, `login`, `login_failed`, `accessed` |
| Connection point | `connection_point.created`, `updated`, `deleted`, `connected` |
| x402 | `x402.verification.failed`, `x402.settlement.failed`, `x402.transaction.completed`, `x402.cleanup.completed` |
| MPP | `mpp.verification.failed`, `mpp.payment.verified`, `mpp.challenge.issued` |
| Payment | `payment.challenge_issued`, `paid`, `held`, `rejected`, `unconfirmed`, `unavailable`, `authorized`, `voided`, `capture_failed`, `reconcile_failed`: the outcomes of payments delegated to a connected agent-pay gateway |
| Workload Authorization Grants | `workload.grant_redeemed`, `grant_refused`, `agent_recorded`, `issuer_created`, `issuer_updated`, `issuer_deleted` |
| Audit | `audit.<event>` for every event of the audit catalog ([`src/audit/catalog.rs`](../src/audit/catalog.rs)) |

The Workload Authorization Grant events carry `WORKLOAD_*` variables and never a grant, a token
or a key ([`workload_integration_triggers.rs`](../src/integrations/workload_integration_triggers.rs)).
`workload.grant_redeemed` is raised when the MCP issuer exchanges a grant for a token, with the
platform, the agent, the grant's `jti`, the resource, and the token's `jti` and scopes.
`workload.grant_refused` (`SEVERITY` `warning`) is raised only for a grant whose platform
signature verified and that was then refused with `invalid_grant`, `invalid_target`,
`invalid_scope` or `access_denied`, such as a replay, a resource the platform may not reach or a
policy deny, with the OAuth error in `WORKLOAD_REASON`; a grant that does not verify raises
nothing, since the token endpoint takes grants without client authentication and anyone could
otherwise fill integrations with forged ones, and a failure of the gateway itself is no refusal.
`workload.agent_recorded` is raised once a workload agent recorder has written a new agent to its
trust registries, with the agent's DID, the registries and `WORKLOAD_OUTCOME` (`recorded`,
`partial`, `failed` or `skipped`, `SEVERITY` `info`, `warning` or `error`).
`workload.issuer_created`, `issuer_updated` and `issuer_deleted` are raised when a workload issuer
registration changes through the API, naming the platform's issuer URL and `WORKLOAD_ACTOR`, the
user or the access token of the user who changed it. See [`STS.md`](STS.md#workload-authorization-grants).

This gateway verifies and settles no x402 or MPP payment itself, so `x402.verification.failed`,
`x402.settlement.failed`, `x402.transaction.completed` and the three `mpp.*` events stay in the
catalog, where existing integrations name them, but are never raised. Only
`x402.cleanup.completed` still fires, when the daily cleanup prunes x402 payments recorded before.

A passkey registration that creates an account raises `user.created` (registering a username that
already has an account creates nothing and raises nothing), and an administrator's approval `user.approved`. A
SAML or OIDC sign-in that creates the user raises `user.created`; such users are approved on
creation, so no `user.approved` follows. A later sign-in that changes the user's role, status, or
primary flag raises `user.updated`. Both are raised as soon as the sign-in has saved the user, so
a sign-in whose session then cannot be opened, for example because the Terms status cannot be
read, still raises them, and the retry, which finds nothing more to change, does not raise them
again. Every SAML or OIDC sign-in that completes, opening its session, then raises `user.login`,
in that order ([`sign_in_events.rs`](../src/auth/sign_in_events.rs)).

`user.deleted` is raised once a delete has succeeded, and only by the call that changed the
record: a user who signs in with a passkey is removed, and one who signs in through OIDC or SAML is
kept as a disabled record (see
[Deleting an OIDC or SAML user](CONFIGURATION_REFERENCE.md#deleting-an-oidc-or-saml-user)), so
deleting a kept record again raises nothing. `OLD_STATE` and the `USER_*` variables describe the
user as they were before the delete. `user.approved` is also raised, once, without the welcome
notification and beside `user.updated`, when an administrator restores a deleted user's kept
record, also one they had set to awaiting approval first, so an integration that offboarded the
person on `user.deleted` sees them return; `USERNAME` is then the user id and `USER_EMAIL` is
empty until the user's next sign-in.

### Sign-in events

A console sign-in raises `user.login`, with `LOGIN_METHOD` set to `passkey`, `saml` or `oidc`. A
failed one raises `user.login_failed` ([`user_integration_triggers.rs`](../src/integrations/user_integration_triggers.rs)):
a passkey sign-in whose credential does not verify, and a SAML response the gateway rejects at the
Assertion Consumer Service (bad or missing signature, untrusted certificate, wrong destination or
audience, an unknown, used or expired AuthnRequest, expired conditions), and a verified SAML
sign-in refused because its identity-provider role maps to no gateway role, its user ID or username
attribute carries conflicting values, or its user is not approved. An OIDC sign-in raises it when the provider refuses the code
or the ID token does not verify, and when a verified sign-in is refused by `required_claims`, by
`role_mapping` or because the user is not approved. A passkey sign-in whose
challenge is unknown or expired has nothing to verify and raises nothing, and neither does an OIDC
callback with an unknown `state` or without its binding cookie, one the provider declined, or any
other failure after verification, such as reaching the user limit, other users holding every
username the account could have, a provisioning error or opening the session.

`user.login_failed` carries the user variables of `user.login`, `LOGIN_METHOD`, and
`FAILURE_REASON`:

| `FAILURE_REASON` | Meaning |
| --- | --- |
| `invalid_credential` | The account exists and is approved, but the passkey presented is not one of its passkeys |
| `not_approved` | The account exists but is not approved. A browser rarely sends this sign-in: the challenge for such an account names decoy credentials, not its passkeys, so the browser finds no passkey to use |
| `unknown_user` | No account has the username the sign-in named, or the account was deleted before the sign-in finished |
| `saml_rejected` | The SAML response was rejected |
| `role_not_mapped` | The SAML response was valid, but none of the identity-provider role values has a `role_mapping` entry and `saml.json` sets no `default_role`; or the OIDC ID token was valid, but no value of its role claim is mapped and `oidc.json` `role_mapping.unmapped` is `deny` |
| `ambiguous_attribute` | The SAML response was valid, but its user ID or username attribute carried more than one distinct value, so it named no single user |
| `oidc_rejected` | The OpenID provider refused the authorization code (`invalid_grant`), or the ID token it issued did not verify |
| `claim_not_allowed` | The OIDC ID token was valid, but it did not meet a `required_claims` entry of `oidc.json`: the account is not in the tenant the gateway is bound to |

`USER_ID`, `USERNAME`, `USER_EMAIL`, `USER_ROLE`, `USER_STATUS` and `NEW_STATE` are set only when the
account exists, from the account as stored, and an OIDC or SAML `not_approved` names the account
the provider's subject belongs to, a deleted user's kept record included. For `unknown_user`, `saml_rejected`, `role_not_mapped`,
`ambiguous_attribute`, `oidc_rejected` and `claim_not_allowed` they are absent:
a template placeholder for them is empty and `EVENT_DATA` leaves them out, so neither the username a
caller typed nor anything in a rejected SAML response leaves the appliance. With the default
`webhook` or `stream` template, `data` holds `login_method`, `failure_reason` and, for an existing
account, `user_id` and the other user fields. Each shape, `user.login` and `user.login_failed`
with and without an account, is kept as a reference payload in the default envelope, with run-
specific values as placeholders, under
[`tests/fixtures/integration_events/`](../tests/fixtures/integration_events/); the behaviour
tests compare an event of each shape with it. The caller's answer to a failed sign-in does not
depend on the event: it is the same `401` whether the account exists or not.

Anyone can fail a sign-in, so the background tasks of `user.login_failed`, routing it and each of
its deliveries, are held to 10 of the 100 described under _How an event becomes a message_. Beyond
that a failed sign-in event is not delivered and a warning is logged, and the other 90 stay free for
every other event.

The connection point management API raises `connection_point.created`, `updated` and `deleted`,
as the gateway API raises the gateway events. `updated` is raised when a save changes the name,
description, enabled state or exposed surfaces; a save that changes none of them raises nothing,
and so does a reconnect. Connection points the gateway creates or removes itself, such as those
of a pairing or an expired invitation, raise none of them. `connection_point.connected` is
raised when another gateway pairs through a connection point's invitation with its secret; a
failed attempt raises nothing ([`connection_point_integration_triggers.rs`](../src/integrations/connection_point_integration_triggers.rs),
[`webhook.rs`](../src/gateways/connection_points/webhook.rs)).

These integration events are separate from the [event hook](#event-hook) calls of the same
names. The event hook's `created` and `deleted` also report the connection points the gateway
creates and removes itself, and its `connected` reports a listener's first mediator connection,
not a pairing.
### Delegated payment events

The payment gate raises one `payment.*` event per call to a connected agent-pay gateway
([`payment_gate_integration_triggers.rs`](../src/integrations/payment_gate_integration_triggers.rs)).
They go to every active integration whose event set holds the event.

| Event | Meaning |
| --- | --- |
| `payment.challenge_issued` | The payment gateway answered with a payment challenge |
| `payment.paid` | The payment gateway accepted the payment |
| `payment.held` | The payment gateway held the payment for review |
| `payment.rejected` | The payment gateway rejected the payment, or the credential had already been used for a request this gateway forwarded |
| `payment.unconfirmed` | The payment gateway did not say whether the payment was taken, or is still working on it; the caller was told to retry the same request with the same credential within 120 seconds |
| `payment.authorized` | The payment gateway held the funds until the Target delivers |
| `payment.voided` | Held funds were released because the Target did not deliver |
| `payment.capture_failed` | The Target delivered but capturing the held funds failed |
| `payment.reconcile_failed` | A held or unconfirmed payment could not be settled before its deadline |
| `payment.unavailable` | The payment gateway could not be reached or gave no usable answer, or the surface still carries an unsupported local x402 or MPP policy |

Each carries `SURFACE_ID`, `VARIANT`, `PAYMENT_GATEWAY_ID`, `PAYMENT_SURFACE_ID`, `RESOURCE`,
`RAIL` (`x402` or `mpp`, empty when the request carried no credential and the payment surface offers both), `AMOUNT`, `CURRENCY`, `CASE_ID` (a held payment's review case),
`REMOTE_STATUS` (the payment gateway's HTTP status), `TRACE_ID`, `AUTHORIZATION_ID` (agent-pay's
authorization of funds held until delivery), `RECEIPT_REFERENCE` (the MPP receipt reference or x402
settlement transaction hash), `QUOTED_AMOUNT` and `QUOTED_CURRENCY` (the manifest price, set only
when the receipt charged another), `PRICE_MISMATCH` (`true` or `false`), `REASON` (why the payment
was refused, failed or released, as the ledger row keeps it: clipped to 200 characters with
credential-shaped words redacted), and `SEVERITY` (`info` for
`paid`, `challenge_issued`, `held`, `authorized` and `voided`, `warning` for `rejected` and `unconfirmed`, `error` for `unavailable`, `capture_failed` and `reconcile_failed`),
alongside the variables every event fills. A value that is absent is an empty string. No payer
identity or credential is included. The governance audit forwarding of a `payment` record carries
only the fingerprint of its signed credential (`AUDIT_VP_FINGERPRINT`); `AUDIT_VP_JWT` is empty
for it (see [`OBSERVABILITY.md`](OBSERVABILITY.md#payment-credentials-in-the-audit-trail)).

A surface that still carries a local x402 or MPP policy raises
`payment.unavailable` at most once a minute, whatever the request rate.

## Templates

An integration's `content` is a JSON object whose string values may hold `${VARIABLE}`
placeholders. Fields the template leaves out take the endpoint type's default, so an empty
template sends a complete message:

| Type | Default |
| --- | --- |
| `email` | `subject` `${EVENT_NAME}`, `body` `${EVENT_SUMMARY}`, `format` `plain` (or `html` when the body is HTML) |
| `slack` | `text` `*${EVENT_NAME}*` and `${EVENT_SUMMARY}` on the next line |
| `webhook`, `stream` | `event_type`, `event_name`, `event_id`, `occurred_at`, `appliance_id`, `summary` and `data` (`${EVENT_DATA}`) |

Every event fills these variables, plus its own:

| Variable | Value |
| --- | --- |
| `EVENT_TYPE` | The event's type, such as `gateway.created` |
| `EVENT_NAME` | Its name, such as `Gateway Created` |
| `EVENT_SUMMARY` | One line on what happened, such as `Gateway edge was created` |
| `EVENT_DATA` | The event's own variables as a JSON object with lower-case keys; for an audit event, the audit record |
| `EVENT_ID` | The event id: the UUID the gateway gives the event when it creates it, the same on every delivery and retry of it. For an audit event, the record's `event_id`; empty for an audit record stored before records had one |
| `OCCURRED_AT` | When the event happened, RFC 3339, the same on every delivery and retry of it. For an audit event, the record's own `occurred_at`; for `connection_point.connected`, when the connection-setup message was received |
| `TIMESTAMP` | Deprecated: the same value as `OCCURRED_AT`. Use `OCCURRED_AT` |
| `APPLIANCE_ID` | The **Appliance ID** set in Settings › System Settings (`appliance_id` in `settings.json`), such as the appliance's id in Agent Watch. It never comes from event values, is never the appliance DID, and is unrelated to any Kafka topic name. Empty while unset. |

These variables are always set by the gateway, never by the code that raised the event. Each
event's own variables, such as `GATEWAY_ID`, `GATEWAY_NAME`, `GATEWAY_DID`,
`GATEWAY_ROLE` (`Peer` or `Payment`) and `GATEWAY_STATUS` for a gateway event, are listed in the catalog. Gateway and user events, and
the connection point `created`, `updated` and `deleted` events, also carry `OLD_STATE` and
`NEW_STATE`: the resource before and after the change as JSON, empty for a create or a delete
respectively. A connection point's state leaves out its invitation (`oob_id`, `oob_url`,
`oob_message`) and its secret, since whoever holds them can connect.

Audit events carry the `AUDIT_*` variables listed in
[`OBSERVABILITY.md`](OBSERVABILITY.md#governance-audit-forwarding). Among them,
`AUDIT_SURFACE_VARIANT` (**Surface Variant**) is the variant the request resolved to: the
variant's alias, `_base_` when the base surface served it, `_unknown_` on an unknown-variant
refusal, or the disabled alias on a disabled-variant refusal. It is empty outside surface requests
and when the surface's default variant is misconfigured. A template can send it as, for example,
`"audit_surface_variant": "${AUDIT_SURFACE_VARIANT}"`. `AUDIT_SPAN_ID`, `AUDIT_PARENT_SPAN_ID` and
`AUDIT_TRACE_SOURCE` carry the record's span, parent span and trace source, so a receiver can
follow a request across appliances by W3C Trace Context; each is empty when the record has none.
`audit.request_forwarded` is one record per request an Access Point forwards, and
`audit.transit_request_forwarded` one per request a Transit Point forwards, over the Fabric too,
naming no caller.

A user's `OLD_STATE` and `NEW_STATE` carry only `user_id`, `role`, `status`, `is_primary`,
`created_at`, and `updated_at`
([`user_integration_triggers.rs`](../src/integrations/user_integration_triggers.rs)). Passkeys,
the SAML subject, and profile details (names, department, job title, avatar) never leave the
appliance through an integration. `USERNAME` and `USER_EMAIL` remain available as separate
variables for a template that needs them.

Placeholders are filled in one pass
([`delivery/render.rs`](../src/integrations/delivery/render.rs)): a placeholder with no value
becomes empty, and a substituted value is never scanned for placeholders again, so a username
of `${SECRET}` stays literal. For `webhook` and `stream`, a string that is exactly
`${EVENT_DATA}` or `${AUDIT_RECORD}` is embedded as a JSON value. Everywhere else, including
`slack` and `email`, and inside other text, these JSON-valued variables are inserted as JSON
text and escaped like any other value.

A `webhook` or `stream` delivery carries the event's `event_id` and `occurred_at` at its top
level, set by the gateway after the template is filled
([`delivery/values.rs`](../src/integrations/delivery/values.rs)): whatever the template wrote
under those keys is replaced, an event without an id gets no `event_id` key, and a top-level
`timestamp` key is removed. Keys inside the message, such as a `timestamp` an operator nests in
their own object, are sent as rendered. An embedded audit record (`record`, `audit_record` or
`data`) carries the same `event_id` and `occurred_at` and no `timestamp`. A `consent_expired`
record's `occurred_at` is when the gateway removed the consent; it also carries `expired_at`,
when the consent ended ([`OBSERVABILITY.md`](OBSERVABILITY.md#governance-audit-forwarding)). A
webhook's
signature covers the body as sent. `slack` and `email` messages are sent as rendered. A Kafka
record carries the message as its payload, keyed by the integration id, and no record header.

`${TIMESTAMP}` is deprecated: it renders the occurrence time, the same value as
`${OCCURRED_AT}`, so a saved template that uses it keeps working. At startup the gateway logs a
`warn` (`integrations.template.timestamp_deprecated`) once for each integration whose template
uses `${TIMESTAMP}` or writes a top-level `timestamp` key, naming the integration id; write
`${OCCURRED_AT}` instead, or leave the key out.

Values, never the template, are escaped for the transport. Slack messages are sent as mrkdwn,
with `&`, `<`, and `>` escaped, so caller-supplied text such as a JWT `name` claim cannot
produce mentions (`<!channel>`) or links. HTML email bodies have `&`, `<`, `>`, `"`, and `'`
escaped.

The placeholder syntax is `integration.variable_pattern` in `gateway.json`, fixed at startup
([`runtime_variables.rs`](../src/integrations/runtime_variables.rs)); a pattern that is not a
valid regular expression stops the gateway from starting.

### Example: policy decisions to Agent Watch

Agent Watch's Enforcement insights read the gateway's policy decisions, and the policy changes
behind them, from Kafka:

- an endpoint of type `stream`, platform Kafka, on the topic Agent Watch consumes;
- an event set holding `audit.policy_decision` and the policy change events
  `audit.policy_created`, `audit.policy_updated`, `audit.policy_deleted`,
  `audit.policy_attached`, `audit.policy_detached`, `audit.policy_attachment_changed` and
  `audit.policy_change_refused`;
- an integration joining the two with this template, so `record` is the full audit record:

  ```json
  {"event_type":"${EVENT_TYPE}","appliance_id":"${APPLIANCE_ID}","record":"${EVENT_DATA}"}
  ```

  The gateway adds the record's `event_id` and its time as `occurred_at` at the top level, so
  each message is:

  ```json
  {"event_type":"audit.policy_decision","appliance_id":"<appliance id>","record":{"event_id":"…","occurred_at":"…","event":{"policy_decision":{…}},…},"event_id":"…","occurred_at":"…"}
  ```

  A template saved earlier with `"timestamp":"${TIMESTAMP}"` keeps working: the delivered message
  is the same, without `timestamp`, and the gateway warns about it at startup.

Set the **Appliance ID** to the gateway's appliance id in Agent Watch, and bind the topic in
Agent Watch with the `integration_json` format for that appliance. Agent Watch counts a record
delivered again once by its `event_id`, and counts requests by `request_id`.

## Publishers

| Type | Sends to | Configuration |
| --- | --- | --- |
| `email` | An SMTP server | `smtp_host`, `smtp_port`, `smtp_username`, `smtp_password`, `from`, `to`, optional `cc` and `bcc`, `use_tls`, `use_starttls` |
| `slack` | A Slack incoming webhook | `webhook_url` |
| `webhook` | Any HTTPS endpoint | `url`, optional `method` (`POST`, `PUT`, `PATCH`), `signing_secret`, `headers` |
| `stream` | Kafka, Amazon Kinesis, Apache Pulsar, or Redis Streams | `platform`, `topic`, and the platform's connection settings |

All four stream platforms are compiled into the binary; which one is used is a matter of
configuration.

A Kafka endpoint's connection settings are `brokers`, `security_protocol` (`plaintext`, `ssl`,
`sasl_plaintext` or `sasl_ssl`) and, for a SASL protocol, `sasl_mechanism` (`PLAIN`,
`SCRAM-SHA-256` or `SCRAM-SHA-512`), `sasl_username` and `sasl_password`
([`stream_publishers/kafka.rs`](../src/integrations/stream_publishers/kafka.rs)). Both new
fields are optional. Without `security_protocol` the older `auth_type` decides: `sasl` with a
`sasl_username` is `sasl_plaintext`, with `PLAIN` unless `sasl_mechanism` names another, and
anything else is `plaintext`. A SASL protocol needs a mechanism, a username and a password.
A save that names an unknown protocol or mechanism, or a SASL protocol without one of the
three, is refused with `400`, for example "security_protocol must be one of plaintext, ssl,
sasl_plaintext or sasl_ssl"; an endpoint stored that way fails its deliveries and the startup
check. `ssl` and `sasl_ssl` verify the brokers' certificates and host names against the gateway
host's system CA store; there is no setting for a private CA. Amazon MSK with SASL/SCRAM is
`sasl_ssl` with `SCRAM-SHA-512` on its SASL/SCRAM bootstrap brokers.

A webhook request carries `X-Webhook-Timestamp`, the Unix time in seconds. With a
`signing_secret` it also carries `X-Webhook-Signature-256`: `sha256=` and the hex
HMAC-SHA256 of `<timestamp>.<body>` keyed with the secret, so a receiver can check the sender
and reject replays.

## Outbound requests

Webhook and Slack URLs are checked with `validate_resolved_webhook_url`
([`src/url_validation.rs`](../src/url_validation.rs)), which resolves the host and rejects
cloud metadata addresses, loopback and unspecified addresses, the RFC 1918 private ranges, IPv4
and IPv6 link-local, IPv6 unique-local, the shared (`100.64.0.0/10`, used by carrier-grade NAT
and overlay networks such as Tailscale), benchmarking (`198.18.0.0/15`) and reserved
(`240.0.0.0/4`) IPv4 ranges, and the IPv4-mapped, 6to4 and NAT64 forms of all of these. This is stricter than the forward legs, which allow loopback and RFC 1918 for same-host
and same-network targets. A DNS failure is an error. The request is then sent through the
shared external client ([`src/http_client.rs`](../src/http_client.rs)), which has a 30-second
timeout and redirects disabled, so a redirect cannot lead to an internal address.

These sinks do not use the pin-once primitive in [`src/egress.rs`](../src/egress.rs) that
the forward legs use. The client resolves the host again when it connects, so the checked
address and the connected address are not bound together. The [event hook](#event-hook) does
use it. See [`POLICY.md`](POLICY.md#egress-and-ssrf-controls) for the sinks that are pinned.

## Event hook

The event hook is a notification the gateway sends to one external receiver whenever a
Connection Point is created, connects or is deleted. The receiver is chosen by whoever deploys the
gateway (the Deployment operator) and is typically a service running next to it. For example, it can
register a Connection Point's DID on a mediator that only admits known DIDs, before the gateway
first connects to that mediator. The hook is not a webhook integration: nothing is stored or
editable through the dashboard or the management API. It is configured only through environment
variables, calls are signed with the operator's key whenever `AG_EVENT_HOOK_SECRET` is set (the secret is optional only for a loopback receiver), every event carries a process-wide
`sequence`, and it only ever sends the events below. With `AG_EVENT_HOOK_URL` unset the gateway
behaves as if the feature did not exist: no calls and no background tasks.

[`src/event_hook/`](../src/event_hook/mod.rs) is the implementation. The request goes through
`egress::pinned_forward_client`: loopback and private addresses are allowed, cloud-metadata
addresses are blocked, the resolved address is pinned and redirects are not followed.

| Variable | Default | Meaning |
| --- | --- | --- |
| `AG_EVENT_HOOK_URL` | unset | Receiver endpoint, for example `http://127.0.0.1:8085/events`. Setting it turns the hook on. It must be an `https` URL with a host and needs `AG_EVENT_HOOK_SECRET`. `http` is accepted only for a loopback host (`localhost`, any `127.0.0.0/8` address, `::1`), and only there is the secret optional. The host name is checked as written, with no DNS lookup, so any name other than `localhost` counts as non-loopback. Anything else (an unparsable URL, `http` to another host, `https` to another host without a secret) disables the hook with one error log that names the failed rule and never the URL. |
| `AG_EVENT_HOOK_SECRET` | unset | HMAC key that signs every call when set, at least 32 characters after trimming whitespace. Read once at startup through the configuration loaders, like `AG_IDENTITY_HASH_PEPPER`: a plain value or an `env://`, `file://`, `aws_secrets://` or `aws_parameter_store://` reference ([`CONFIGURATION_REFERENCE.md`](CONFIGURATION_REFERENCE.md#secret-references)). A value that is too short, or a reference that cannot be resolved, disables the hook with one error log that says which of the two it was. Never logged. With no secret the hook stays on and sends unsigned requests, with one startup `warn`, but only for a loopback receiver; any other host without a secret disables the hook. A receiver that verifies signatures answers `401` to every unsigned attempt, so set the same secret on both sides. |
| `AG_EVENT_HOOK_TIMEOUT_MS` | `5000` | HTTP timeout of one delivery attempt. No request waits on it. |

**Events.** Every call is a `POST` with `Content-Type: application/json`. The events are named for Connection Points, and every DID the gateway generates to log in to a mediator is announced with them, so a receiver that registers DIDs on a mediator that only admits known DIDs covers each flow:

- a Connection Point created through the management API;
- the temporary DID an acceptor uses for the pairing handshake, which is the `id` of its temporary Connection Point, and the permanent Connection Point it stores when the pairing completes;
- the permanent Connection Point the inviter stores when it approves a pairing;
- with a [pause for mediator access](FABRIC.md#pausing-for-mediator-access), every DID at the pause: the Connection Point and the permanent DID it reserves, or an acceptor's temporary and permanent DIDs. The reserved permanent DID gets `creation_started` at the pause and its `created` when the pairing stores it; when the record that reserved it is deleted before the pairing, it gets `creation_failed` (never after its `created`). The dashboard always asks for the pause, so every Connection Point it creates reserves and announces its permanent DID at creation, whatever the mediator's mode;
- the DID the gateway generates for a stored Trust Registry, with `id` the Trust Registry id and empty `gateway_id` and `mediator_id`. It is announced when the registry is added and `deleted` when the registry is deleted.

Each is announced before the gateway first contacts the mediator and followed by `created` or `creation_failed`; a Trust Registry deleted before its record naming the DID is saved reports `creation_failed`. Reconnecting a Trust Registry rebuilds its connection from its stored keys and keeps its DID, so it sends nothing; only a registry that never got a DID is set up again, accepting its OOB invitation or, for an admin DID registry, creating a new DID, and its new DID is announced as on creation. An admin DID registry whose mediator refused its new DID keeps that DID, which is reported `created` when the Failed record naming it is saved, and later reconnects reuse it. The first-call repeat for these DIDs needs the directory to list the mediator already: while it has not answered yet, a refused first call fails at once, unlike a Connection Point on a provided mediator. The deletion of a Connection Point record, whether the pairing is deleted, the temporary Connection Point is cleaned up or it expires, sends `deleted`. Not announced are Connection Points stored before `mediator_did` was recorded (there is no backfill, so deleting one sends nothing), the ephemeral DID the gateway makes to query a public Trust Registry it has no stored entry for, and any DID after a restart that interrupts its creation or deletion.

| `event` | Fires |
| --- | --- |
| `connection_point.creation_started` | When a Connection Point's DID has been minted, before the gateway first contacts the mediator. |
| `connection_point.created` | Right after the Connection Point record is saved, before its listener starts. |
| `connection_point.creation_failed` | When creation ends without a saved record after `creation_started`: an error, a panic, or the request being cancelled (for example the client disconnecting). Every `creation_started` is followed by exactly one of `created` or `creation_failed`. Both exist only once the DID is minted: a request that fails validation earlier emits nothing, and `creation_failed` carries no reason. |
| `connection_point.connected` | After the Connection Point's listener makes its first successful mediator connection, each time the listener starts (boot, promotion to Active). The payload is read from the stored record at that moment, so a rename made while the listener connected is reflected, and nothing is sent when the record was deleted meanwhile. Reconnects after a dropped socket do not repeat it, and every restart re-announces all live Connection Points. |
| `connection_point.deleted` | After a Connection Point record has actually been deleted through the Connection Point store: the API delete, expiry cleanup, and the cleanup of a pairing's temporary Connection Point. Deleting a Trust Registry sends it too, once the registry is deleted. Deleting a gateway does not delete its User Connection Points, so it emits nothing for them. A record removed by hand from storage is not reported, and neither is a deletion whose record could not be read just before it: the event cannot be built without the record, so the gateway logs a `warn` naming the Connection Point id and the delete still succeeds. |

```json
{
  "event": "connection_point.created",
  "event_id": "b4a782b8-f640-41cf-81ef-951898ca0a6f",
  "sequence": 1781000000000001,
  "occurred_at": "2026-10-20T09:54:18.904121+00:00",
  "timestamp": "2026-10-20T09:54:18.904121+00:00",
  "connection_point": {
    "id": "c0ffee00-1111-4222-8333-444455556666",
    "name": "Support line",
    "description": "Inbound support",
    "gateway_id": "5b0e8f2a-1c3d-4e5f-8a9b-0c1d2e3f4a5b",
    "mediator_id": "7d1c2b3a-4f5e-6a7b-8c9d-0e1f2a3b4c5d",
    "mediator_did": "did:web:mediator.example.com",
    "did": "did:peer:2.Vz6MkExample.Ez6LSExample.SeyJ0IjoiZG0ifQ",
    "did_method": "peer",
    "created_at": "2026-10-20T09:54:18.901857+00:00"
  }
}
```

`occurred_at` is when the event happened, set once when the gateway raises it, and the field to
use. `timestamp` holds the same value and is kept for receivers that read it. Both, like
`event_id`, are the same on every retry of the event. `description` is omitted when empty.
`created_at` is present on events built from a stored record
(`created`, `connected`, `deleted`) and absent on `creation_started` and `creation_failed`, which
happen before the record exists. `mediator_did` is stored on the Connection Point when it is
created, so `deleted` still carries it after the mediator record is removed; a record created
before that field existed has no `mediator_did` on `deleted`. `sequence` is a process-local
counter seeded from the clock in microseconds, so it normally increases across restarts, but a clock stepped backwards across a restart can give the new process lower values than the previous one, so treat ordering across restarts as best-effort. `sequence` is for ordering only: an event dropped because its pool is full or because no runtime is available takes no number, but the clock reseed after a restart can skip numbers, so receivers must not treat gaps as errors or as lost events; `event_id` is
unique per event and the same for its retries.

**Signing.** With the secret set, every attempt carries a timestamp taken at send time:

```
X-Webhook-Timestamp: <unix seconds, decimal>
X-Webhook-Signature-256: sha256=<lowercase hex HMAC-SHA256(secret, "{timestamp}.{raw request body}")>
```

These are the headers and scheme of the webhook publisher, built by the same function
([`webhook_signing.rs`](../src/integrations/webhook_signing.rs)), so a receiver can share one
verifier. Without a secret (allowed only for a loopback receiver) neither header is sent.

Because the hook and the webhook integrations sign requests the same way, a message signed
for one would verify at the other if they shared a key. They must use separate keys.

A receiver should:

- reject a request with a missing or malformed signature header whenever a key is configured;
- compare signatures in constant time;
- reject a timestamp older or newer than a window it chooses (60 seconds is a reasonable
  default), because the timestamp is signed;
- treat events as at-least-once and handle them idempotently;
- use a separate key per receiver.

**Delivery.** The hook is a notification. The gateway hands each event to its own background
task and never waits for the receiver: a slow, down or rejecting receiver has no effect on
Connection Point creation or deletion, their latency or their result. Delivery uses the schedule
of integration publishes: the first attempt, then five retries after about 1, 2, 4, 8 and 16
seconds with jitter. `2xx` accepts. A connection error, timeout, `408`, `425`, `429`, `5xx`, and
also `401` and `403`, is retried, so a signing-key mismatch stays visible; the `warn` says which
variable to check. Any other `4xx` is a permanent refusal: it is logged and dropped. A `3xx` is also a permanent refusal, because redirects are never followed; the `warn` tells the operator to set `AG_EVENT_HOOK_URL` to the final URL. An event
that is still failing after the last retry is dropped with a `warn`. Deliveries are bounded by two
pools so an unresponsive receiver cannot starve other background work: at most 64 `creation_started`,
`created`, `creation_failed` and `deleted` deliveries in flight, and a separate 16 for `connected`.
Beyond its pool an event is dropped with a `warn`. Because a restart announces one `connected` per
Connection Point, a burst of them during a receiver outage cannot take permits from lifecycle events.

Guarantees, stated plainly:

- Nothing is persisted. An event not yet delivered when the gateway stops or restarts is lost
  (at-most-once across restarts). The gateway announces `connection_point.connected` for every
  Connection Point at listener start, which re-reports live Connection Points after a restart,
  but a deletion lost that way is never reported, so a receiver needs its own reconcile for
  orphans. The same holds for a `deleted` whose record could not be read, and for a `connected`
  dropped because its pool was full.
- Within a process an event is delivered at least once while retries last; a retried delivery may
  arrive more than once.
- Events are retried independently, so their delivery order across events is not guaranteed.
  Receivers must order by `sequence` (or `occurred_at`), be idempotent, and tolerate `created` or `connected`
  arriving before `creation_started`.
- `creation_started` is emitted before the first mediator contact but delivered in the
  background, so it can still reach the receiver after the gateway's first call. A mediator listed
  by the [mediator directory](#mediator-directory) that only admits known DIDs answers that call
  with `403` until the receiver has processed the event, so the gateway repeats the first call with
  the same DID, as described below; for any other mediator a refusal is final. If the mediator
  still refuses after the last repeat, creation fails with a `500`, `creation_failed` is sent, and
  creating it again mints a new DID.

**First mediator call retry.** This applies only to a mediator the gateway's directory lists, that
is a stored record with `provided: true` that the last successful directory answer the gateway holds
still lists (a stale answer counts, and the gateway never fetches the list for this). While the
directory has not answered successfully yet (after a restart, or because every fetch failed) nothing
says a provided record is gone, so it is retried too. The gateway never repeats the first call for
any other mediator, an operator-added one included: for those a refusal is real and fails at once,
as does a provided record that a successful directory answer no longer lists (the error then says
the mediator is no longer offered by the directory). For these mediators each attempt is also
bounded by the time left of the 45 second cap below; the first call to any other mediator has no
added time bound.

A mediator the directory lists may admit a DID only on demand, after the directory's operator has
registered it in response to the gateway's `creation_started` notification, so it can refuse the
very first call until that registration lands. That is why the gateway repeats the first call, and
only for directory mediators.

When a new Connection Point's first call to such a mediator (opening the live connection that
precedes the OOB invitation) is refused because the mediator does not know the DID yet, the gateway
repeats that call, with the same DID, after a fixed delay. Only that refusal is repeated. Exactly these failures count as one: an HTTP `403` status, an ACL denial, and a
transport error whose text contains `WebSocket is not active` or `WebSocket isActive? command timed
out` (the live connection failing to become active, which is how the SDK reports a refused
authentication on that path). The last two also match a mediator that is simply unreachable, so it
is retried too, until the attempts or the 45 second cap below run out. Nothing else is matched, so
every other failure, including a `401`, ends creation at once. The wait respects request cancellation, which sends
`connection_point.creation_failed` like any other failure. The retry applies with or without an
event hook, because it is about the mediator, not the receiver, and its settings apply to
directory-listed mediators only.

| Variable | Default | Meaning |
| --- | --- | --- |
| `AG_MEDIATOR_DIRECTORY_FIRST_CALL_RETRY_ATTEMPTS` | `5` | For directory-listed mediators only: how many times the first call is repeated after the first refusal, from `0` (never repeat) to `20`. Any other value is ignored with a `warn` and the default is used. |
| `AG_MEDIATOR_DIRECTORY_FIRST_CALL_RETRY_DELAY_MS` | `2000` | For directory-listed mediators only: wait before each repeat, from `1` to `30000` milliseconds. Any other value is ignored with a `warn` and the default is used. |

Each repeat logs one `warn` (`Directory mediator has not admitted the connection point DID yet;
retrying the first call retry=1 of=5 delay_ms=2000`). The live connection's own readiness wait can add up to
10 seconds to an attempt, so the whole sequence is capped at 45 seconds, and a repeat starts only if,
after its wait, at least 10 seconds of the cap remain for it. Otherwise the last refusal is returned
and creation fails with `creation_failed`, whatever the attempts and delay are set to, so a longer
delay or slower attempts mean fewer repeats than configured (with the largest delay, 30 seconds, at
most one). The settings are read from the environment the first time a Connection Point is created on a directory mediator after the gateway starts, and kept until it restarts.

The request is not answered until the sequence ends, and the gateway sets no request timeout of its own. Keep the idle timeout of any proxy or load balancer in front of the management API above the cap plus the rest of the handler (the 60 second default of an AWS ALB is enough), or a client sees a gateway timeout while the Connection Point is still created and a retry creates a second one.

**Log lines.** All logs are plain text at the target `agent_gateway::event_hook`; the
`did` field is logged in full, like any DID, and is masked only when an operator configures a
[`logging.redaction`](CONFIGURATION_REFERENCE.md#log-redaction) rule that matches DIDs. The URL, the
secret and the signature are never logged.

| Level | Line |
| --- | --- |
| `info` | `Event hook configured signed=false timeout_ms=5000` |
| `warn` | `Event hook is enabled without a signing secret; requests are sent unsigned. Set AG_EVENT_HOOK_SECRET to sign them` |
| `info` | `Event hook event delivered event="connection_point.creation_failed" sequence=1792490172201530 connection_point_id=4c747a16-5378-46f4-a73d-c3bf55d7fdd2 did=did:peer:2.<...> attempt=1` (`debug` for `connection_point.connected`) |
| `warn` | `Event hook delivery failed event="connection_point.creation_started" sequence=1792490173523043 connection_point_id=9dd6556a-3b12-408d-82cf-87dba9cf34c4 did=did:peer:2.<...> attempt=1 error=hook answered 503 Service Unavailable` |
| `warn` | `Event hook event dropped after the last retry event=... attempts=6 error=...` |
| `warn` | `Event hook rejected an event; dropping it event="connection_point.creation_started" ... status=422 reason="not_eligible"` |
| `warn` | `Event hook delivery pool is full; dropping the event` |
| `warn` | `Connection point deleted, but its record could not be read first, so no connection_point.deleted event is sent connection_point_id=...` |

## Mediator directory

The same operator can also offer extra mediators next to the ones stored on the gateway: when
`AG_MEDIATOR_DIRECTORY_URL` is set, the gateway asks that endpoint for a list of mediators and adds
them to `GET /v1/mediators` and `GET /v1/mediators/compatible`, so they appear in the Create
Connection Point wizard and on the Mediators page. With the variable unset the responses are
unchanged.

The URL follows the event hook's target rules (`https`, or `http` only for a loopback host; any
non-loopback host needs `AG_EVENT_HOOK_SECRET`) and goes through the same pinned egress client, so
redirects are not followed. The secret is shared with the event hook: a request is signed exactly
like an event, with `X-Webhook-Timestamp` and `X-Webhook-Signature-256: sha256=<hex>` over
`"{timestamp}.{body}"` where the body of the `GET` is empty. An invalid URL or secret disables the
directory with one error log, and an invalid event hook URL does not disable a valid directory.

The endpoint answers `200` with at most 1 MiB of JSON:

```json
{"items": [{"did": "did:web:mediator.example", "name": "Shared mediator"}]}
```

Only `did` and `name` are read; any other field is ignored.

Anything else (another status, a redirect, a body that does not parse, a slow answer beyond 3 seconds)
counts as unavailable, and the gateway lists only its stored mediators. Entries are cleaned before
use: at most 50, a well-formed `did:` DID of at most 1024 bytes, a non-empty `name` of at most 200
characters with control characters replaced by spaces and whitespace collapsed, duplicates by DID
dropped. The list is cached for 5
minutes after a non-empty answer and 30 seconds after an empty or failed one. An expired list, or
the empty list of a directory that has not answered yet, is returned at once while one background
task refreshes it, so no list request ever waits for the directory, and a failed refresh keeps
serving the last good list.

**Startup.** A directory may need time to answer its first request, or answer `503` until it can.
Right after start the gateway therefore asks every 2 seconds, in the background, for up to 30
seconds, until the directory answers `200`, and allows each of those requests up to 10 seconds
(later requests allow 3). No request
waits for that: until the first answer, the lists contain the stored mediators only and the wizard
pre-selects no directory entry (it still pre-selects the only stored mediator, other than a provided record), and an empty wizard list offers a Refresh button. If the window ends without an answer, the background refresh keeps trying, not
more often than every 30 seconds, and the lists stay as they are until it succeeds.

Creating a Connection Point with a `directory:` id before the directory has answered successfully
(right after start, while the startup requests still run, or because every fetch failed) answers
`503` with `The mediator directory is not available yet; try again shortly` and a `Retry-After: 5`
header, because the gateway cannot tell yet whether the id was ever offered. Once the directory has
answered, an id it does not list is `404 Mediator not found`.

A directory entry is always listed with the id `directory:<16 hex characters>` (stable per DID), its
`name`, `provided: true`, no description and no identity on the mediator. The wizard pre-selects the
first `directory:` entry when no other choice was made (a stored record created from an entry is
never pre-selected); nothing else marks it. The entry is
read-only: it cannot be fetched, edited, deleted or pinged by that id. Creating a Connection Point
with that `mediator_id` turns it into a stored record the first time: the gateway resolves the
mediator's DID document, mints its own identity on it like `POST /v1/mediators` does, and stores it
with `provided: true`. That path needs no `mediators.edit` permission and the record does not count
toward the `connections.mediators` limit. The caller's resource scope is checked against the
`directory:` id, and that grant also covers reusing the record created for it, so a token scoped to
`directory:` ids can create on the same entry again and again. The record's id is fixed by the DID
(and the token's tenant), and the record is stored, under a lock per DID, before the Connection
Point's first event, after every authorization and scope check of the request (the scope for the
new Connection Point id included), so a refused request stores no record and sends no created
notification, and every event of the Connection Point, `creation_started` included, carries
the id it is saved with. The record stays if the creation then fails (a mediator that refuses the
DID, say): it is read-only and reused by the next attempt. The mediator created notification fires
when it is stored; an unresolvable DID document answers `502` and stores nothing. A record is
reused only when the gateway of the new Connection Point may reference it and the caller may use
it, so each tenant gets its own, and a mediator an operator added for the same DID is never used for
a `directory:` id: it is listed as its own row next to the entry.

The list returns every directory entry first, then every stored record the caller may use,
operator-added and provided alike, one row per record id: a Connection Point keeps the id of the
record it was created on, so that record stays listed while the directory still offers its DID. The
dashboard shows each mediator once: the Create Connection Point dropdown offers a directory mediator
only as its `directory:` entry, and the Mediators page shows the stored provided record when one
exists for the DID and the entry otherwise. A mediator an operator added for the same DID is a row
of its own and never hides the entry. A stored provided record cannot be changed through the API: `PUT
/v1/mediators/<id>` answers `409`. `DELETE` answers `409` too, with a message saying it is still
offered by the directory or used by a connection point or a pending pairing, until the directory
has answered successfully without its DID (or no directory is configured) and nothing uses it: no stored Connection Point names it
(a pending pairing's temporary Connection Point, until its recorded expiry, names its acceptor mediator in
`oob_message.secure_mediator_id`), and no unexpired pending pairing names it as its acceptor mediator record (a pairing expires with its invitation: its `expires_time`, capped at seven days, or seven days without one, and one that has expired can no longer be finalized). Then `DELETE` removes it, and
the list marks such a record `"deletable": true` (a directory answer that omits its DID sets it, and so does having no directory
configured, since nothing then offers the record; a directory that has not answered yet, or still
lists the DID, does not. The dashboard offers Delete only for such records, and the in-use check still
happens at `DELETE`). The next Connection Point created on the entry, if the directory offers it again, stores it fresh.
That is how a stale provided mediator is cleaned up or refreshed. The check and the removal hold
the same per-DID lock as the creation, and the record is read again under it, so a creation cannot
start using the record meanwhile. A creation on a provided record takes the same lock for its final
check that the record still exists and for the save, and the lock is released only when the save
ends, even if the request is cancelled meanwhile, so a delete cannot slip in between: it then finds
the record used. Calling `GET`, `PUT` or `DELETE` on a stored provided record follows the caller's
mediator resource scope by its own id, like any mediator. A record already stored under the id a
`directory:` entry would get, which the caller may not use, fails the creation with `404` before
anything is sent or created.

**Pairing behaviour that applies to every gateway, and limits of pairing with a provided acceptor
mediator.** These are current behaviour, not guarantees:

- Finalizing a pairing needs the pending gateway of that acceptance, for every mediator, not only a
  provided one. A missing one refuses the finalization and writes nothing, where earlier versions
  recreated it with no tenant, which could attach a gateway with no tenant to a tenant's mediator
  or pick up another acceptance's gateway by the shared DID.
- A pending acceptance survives a restart while its temporary Connection Point is unexpired (the
  invitation's `expires_time`, capped at seven days): its listener is started again and it keeps
  waiting for approval. At start the gateway removes the pending gateways, and their pairings, that
  an earlier run left behind with no unexpired temporary Connection Point; one created since the
  process started belongs to a pairing in flight and is kept. Such an invitation has to be accepted
  again.
- A `connection-rejected` from the inviter removes the acceptance's pairing, temporary Connection
  Point and listener at once, which releases the provided mediator; the gateway stays `failed` until
  it is deleted.
- An acceptance whose finalization fails leaves its pairing, temporary Connection Point, listener and
  pending gateway until the pairing expires or the gateway restarts. They hold the provided mediator
  (`409` on `DELETE`) until then. A failure while the invitation is being accepted removes all of
  them at once.
- A request cancelled by the client while the invitation is being accepted is cleaned up the same way
  as a failed one, on a task of its own: the pairing, the temporary Connection Point, the pending
  gateway and the generated keys are removed and the DIDComm client is shut down. A cancellation
  before the pairing is stored leaves nothing but the generated keys, which the same cleanup removes.
- For `did:webvh` Connection Points, cleaning up a failed acceptance removes the generated key
  directories only. The DID log and the identity record stay, as they do when such a Connection
  Point is deleted.

**Log lines.** The directory's lines are plain text at the targets `agent_gateway::event_hook` (the
directory client), `agent_gateway::mediators::handlers` and
`agent_gateway::gateways::connection_points`. The URL, the secret and the host are never logged: a
failed request is reported by category only.

| Level | Line |
| --- | --- |
| `error` | `AG_MEDIATOR_DIRECTORY_URL must be an http or https URL with a host; the mediator directory is disabled` (and the other rule failures, which name the rule and never the URL) |
| `warn` | `Mediator directory unavailable: the target address is blocked by the egress policy` (the reason is one of the categories `directory answered <status>`, `the response was not a valid directory`, `request failed`, `the request could not be prepared`, `the host name could not be resolved`, `the target address is blocked by the egress policy`, `too many redirects`, `the URL could not be parsed`) |
| `warn` | `Mediator directory did not answer within 3s` (10 s for a startup request) |
| `warn` | `Could not resolve the DID document of a directory mediator: ...` (creating a Connection Point on an entry answers `502`) |
| `warn` | `Directory mediator has not admitted the connection point DID yet; retrying the first call retry=1 of=5 delay_ms=2000` |
| `warn` | `The mediator is no longer offered by the mediator directory; its first call was not retried` |
| `warn` | `AG_MEDIATOR_DIRECTORY_FIRST_CALL_RETRY_ATTEMPTS="..." is not an integer from 0 to 20; using 5 (it applies to mediators listed by the directory only)` (and the same for `..._DELAY_MS`) |

## Dashboard

Settings live on the **Integrations** page, in three tabs: Integrations, Endpoints and Event Sets
([`www/default/src/pages/IntegrationsPage/`](../www/default/src/pages/IntegrationsPage/)). The
sidebar item and the pages need `integrations.view`, the editors and test sends
`integrations.edit`, and deleting `integrations.delete`.

- **Endpoints** show the fields of their type. Secret fields are never shown once stored: they
  can be kept, replaced or cleared, or point to an appliance-wide secret with
  `$SECRET:<secret_id>`. A saved endpoint can send a test message. A Kafka endpoint picks its
  security protocol, all four of them, and for a SASL protocol its mechanism, username and
  password. An endpoint stored without `security_protocol` opens with the protocol the gateway
  uses for it, and saving writes `security_protocol` in place of `auth_type`.
- **Event sets** pick events from the catalog, grouped by family and audit events by their
  audit group, with search. Audit events are picked and saved like any other.
- **Integrations** join an endpoint and an event set and hold the template for the endpoint's
  type. The editor lists the variables the event set fills, refuses a template that uses
  others, sets the audit delivery limits when the event set holds audit events, and tests the
  integration as it stands on screen.
- An endpoint or event set in use cannot be deleted; the list names the integrations using it.
- On the Audit page, **Forward records** opens a new event set of every audit event when no
  integration receives audit records yet.

## Management API

| Route | Purpose |
| --- | --- |
| `GET`, `POST /v1/integrations` | List and create integrations |
| `GET`, `PUT`, `DELETE /v1/integrations/{id}` | Read, change, and remove one |
| `POST /v1/integrations/{id}/test` | Send a saved integration's message once |
| `POST /v1/integrations/test` | Send an unsaved integration's message once |
| `GET`, `POST /v1/integrations/endpoints` | List and create endpoints |
| `GET`, `PUT`, `DELETE /v1/integrations/endpoints/{id}` | Read, change, and remove one |
| `POST /v1/integrations/endpoints/{id}/test` | Send the endpoint's default message once |
| `GET`, `POST /v1/integrations/event-sets` | List and create event sets |
| `GET`, `PUT`, `DELETE /v1/integrations/event-sets/{id}` | Read, change, and remove one |
| `GET /v1/integrations/catalog` | Events, template variables and endpoint types |

A test sends one message without retries
([`api/send_test.rs`](../src/integrations/api/send_test.rs)). An integration test renders its
template for one event of its event set (the smallest event id, so repeated tests match),
filled with sample values; an unsaved one is
checked as a save would be first. An endpoint test sends the endpoint type's default message
for the event `integration.test`. A test that reaches the destination returns
`{"delivered": true, "event_type": ...}`; one that fails returns `502` with the reason.

Each route needs `integrations.view`, `integrations.edit` (including the tests), or
`integrations.delete`, checked by the RBAC guard ([`api/mod.rs`](../src/integrations/api/mod.rs)).
Mounted without a guard, every route above refuses the request with `403`. No route checks any
other permission: an event set holding audit events, an integration delivering them and its
endpoint are managed and tested like any other, and every `integrations.view` holder sees every
endpoint's destination, including where Governance Audit records go. `audit.view` guards reading
the audit records, not where they are forwarded; the previous release hid audit integrations
from callers without it and needed it to change them (see
[`RBAC.md`](RBAC.md#governance-audit-integrations)). Each create, change
and delete is logged as `integrations.<endpoint|event_set|integration>.<created|updated|deleted>`
with its id and the caller, and each test as `integrations.test_sent`; secret values are never
logged.

## In-dashboard notifications

Separate from integrations, the gateway keeps notifications for dashboard users, shown in
the top bar.

| Route | Purpose | Permission |
| --- | --- | --- |
| `GET`, `POST /v1/notifications` | List and create | Session |
| `GET`, `PUT`, `DELETE /v1/notifications/{id}` | Read, update, or delete one | Session |
| `GET /v1/notifications/unread/count` | The badge count | Session |
| `POST /v1/notifications/send-welcome` | Send the welcome message | `users.approve` |
| `GET`, `PUT /v1/notifications/user-welcome-template` | Read or change the welcome template | `users.approve` |

The session routes act on the caller's own notifications. The welcome routes need
`users.approve`, which the built-in defaults grant to `administrator` only, and refuse every
request with `403` when no auth backend is configured; `send-welcome` sends to the user named in
the request. See [`RBAC.md`](RBAC.md#maintenance-and-welcome-routes).

Welcome messages for administrators and users start from the templates
[`admin_welcome.json`](../src/integrations/admin_welcome.json) and
[`user_welcome.json`](../src/integrations/user_welcome.json).

## Upgrading from the previous version

The version before endpoints and event sets kept each integration as one record (transport,
credentials, category and template) and attached it to gateways, users and connection points.
On the first start of the Active node, a one-time migration
([`src/integrations/migration/`](../src/integrations/migration/)) turns each one into an
endpoint, an event set and an integration, all three with the old integration's id.

**What it becomes.**
- **Endpoint:** its type and configuration, with credentials kept as written (they become
  write-only).
- **Event set:** the events it actually received. That means:
  - the event types of its gateway and user attachments (an empty list meant all of them);
  - every x402 or MPP event for those categories;
  - every `payment.*` event for an appliance-wide `payment` integration;
  - `connection_point.connected` when a connection point named it;
  - for an appliance-wide `audit` integration, the audit records the previous version
    forwarded, including the three the VP Audit Log settings gated.
- **Integration:** its name, template and status. An audit integration gets the delivery
  limits of 7 days and 20 attempts, since unset means retried forever.
- **Endpoint only:** an integration that received nothing keeps only its endpoint, so its
  destination is not lost. This covers `surface`, `identity` and unattached
  `general`/`connection_point` integrations, and tenant-owned `audit` and `payment` ones.

**What changes, for each integration the report names:**
- **Scope:** an integration attached to some gateways or connection points now receives the
  event from all of them, every tenant's included. A tenant-owned integration becomes
  appliance-wide, and its tenant's tokens can no longer reach it.
- **Templates:**
  - `${CHANNEL_*}` becomes `${SURFACE_*}`.
  - Custom `_` variables and variables that no event of its set fills are removed. Attachment
    values for custom variables are not migrated.
  - Placeholders in webhook header values are removed, since header values are sent as
    written.
  - An empty webhook or stream template sends the event envelope.
- **Slack:** `bot_name` and `icon_emoji` move from the template to the endpoint, and
  `channel` is dropped.
- **Dropped:**
  - Kinesis `access_key` and `secret_key`, which nothing read;
  - webhook headers the gateway sets itself, or whose value is not text;
  - `pre_authorize_blocked`, which no longer exists, and the delegation events the gateway now
    only writes to its log (`token_injected`, `consent_required` and the others listed under
    [Delegation events: audited or logged](OBSERVABILITY.md#governance-audit-forwarding)).
- **Disabled:**
  - an endpoint that fails the current checks, such as a URL now refused, is written disabled
    with the reason;
  - a tenant-owned integration is written disabled whatever its status, since enabled it would
    receive every tenant's events instead of only those of the gateways and connection points
    linked to it. The report gives the reason and the node logs
    `integrations.migration.integration_disabled`. Review its destination before enabling it.
    Its endpoint keeps its status, since no integration delivers to it while it is disabled.
- **Audit:** audit records are now journaled and retried. Audit events added since the
  previous version are not selected.

**Where it reads and what it leaves.**
- It reads `_storage/integrations/definitions` and `_storage/integrations/triggers`, or the
  deprecated `storage_paths.integrations` and `storage_paths.integration_triggers` when set.
  Like every other storage path, a relative path, the defaults included, is relative to the
  config file's directory, not the working directory. Those keys are read for this only and
  log a deprecation warning.
- When `storage_paths.integrations` is set, each of `integration_endpoints`,
  `integration_event_sets` and `integration_definitions` that the config leaves unset goes
  beside it: with the old example config, `../_storage/integrations/endpoints`,
  `…/event_sets` and `…/integrations`. So a config written for the previous version keeps the
  definitions with the rest of its storage, which matters in Docker, where the config
  directory is mounted read-only. A key whose folder there would be one of the old directories
  takes the key's name as its folder instead: with `integrations = "/data/integrations"`, the
  definitions go to `/data/integration_definitions`. Before removing the deprecated keys, set
  those three keys to the directories they use now; otherwise they fall back to
  `_storage/integrations/…` under the config directory.
- The node refuses to start when `integration_endpoints`, `integration_event_sets` or
  `integration_definitions` is one of the old directories, or sits inside one. The new store
  would read the old records, which it cannot parse, and the migration renames the old
  directories with whatever they hold. The error names both keys.
- When the old definitions directory is not there, the node logs
  `integrations.migration.not_found` with the path it looked in: INFO, as on a fresh install
  or once migrated, or WARN when `storage_paths.integrations` names it.
- Each integration logs `integrations.migration.integration`. A disabled endpoint logs
  `integrations.migration.endpoint_disabled`, a tenant's integration written disabled logs
  `integrations.migration.integration_disabled`, an integration that cannot be migrated logs
  `integrations.migration.skipped`, and the end logs `integrations.migration.done`.
- The report is `migration-report-<unix seconds>.json` in the directory holding
  `storage_paths.integration_definitions` (by default `_storage/integrations/` beside the
  config file, or the directory holding the old definitions when only
  `storage_paths.integrations` is set), with no secret, header or attachment value in it.
- The two old directories are renamed to `<dir>.migrated-<unix seconds>`, which also keeps
  the migration from running again. They may hold credentials in plain text, so the Active
  node deletes them 30 days later, without a restart.
- Connection point records keep their old integration fields until they are next saved.

**When something goes wrong.**
- If any old record cannot be read or decrypted, nothing is written or renamed. The node logs
  `integrations.migration.failed` and starts normally, and the next start tries again.
- Restoring a backup that holds the old directories runs the migration again. Definitions
  whose id already exists, migrated or edited since, are left as they are.

**High availability.** Upgrade both nodes before the Active node first starts on the new
version: the rename removes the directories an old-version node still reads. A node started
as Standby migrates when it is promoted, then refreshes delivery and the audit sinks.

After the upgrade, check the startup summary `integrations.definitions.checked` (below) for
migrated definitions that do not pass their checks.

## Troubleshooting

**Definitions checked at startup.** Each node checks the stored definitions when it starts
([`definitions/check.rs`](../src/integrations/definitions/check.rs)), the way saving them
would:

- each endpoint's configuration, with its `$SECRET:` references resolved;
- each event set's events, against the catalog (an audit event the gateway now only logs
  passes, since a save drops it, unless the set holds nothing else; a `WARN` line names the
  ones a set still holds, which are no longer delivered);
- each integration's endpoint and event set, which must exist, and its template, which must
  fit the event set.

Each definition that fails logs a warning, `integrations.definition.invalid`, with its kind,
id, name and the reason, never a secret value. One summary line,
`integrations.definitions.checked`, gives the counts: a warning when anything failed,
otherwise info. Nothing is changed or disabled. A failing definition's deliveries fail and log
`Integration delivery failed` until it is fixed through the API or the dashboard. The usual
cause after a restore or an upgrade is a referenced secret that is missing from the secrets
store, or an endpoint URL that the current _Outbound requests_ checks refuse.

## Related

- [`CAPABILITIES.md`](CAPABILITIES.md#managing-the-gateway): integrations from a user's point of view.
- [`POLICY.md`](POLICY.md#egress-and-ssrf-controls): how outbound requests are controlled.
- [`OBSERVABILITY.md`](OBSERVABILITY.md): metrics and traces, and Governance Audit forwarding.
