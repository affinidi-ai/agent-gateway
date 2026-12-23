# Capabilities

What Agent Gateway can do, described from the point of view of someone deciding whether
it fits their problem.

This page is here so you can understand the product without leaving the repository. The
hosted [documentation](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/)
covers the same capabilities as procedures for a deployed appliance. For how each one is
built, see [`ARCHITECTURE.md`](../ARCHITECTURE.md).

![Agent Gateway runtime architecture: a caller's inbound request passes through the gateway's identity, policy, trust, and payment controls for A2A, MCP, and x402 to a managed agent; two topology patterns, agent to gateway to MCP proxy to REST API, and agent to gateway to gateway to agent; and a control plane of Agent Surfaces, authentication by mTLS, API keys, JWT, and DID Auth, OpenTelemetry, event notifications, and SAML single sign-on](assets/diagrams/runtime-architecture.png)

## What it solves

Agents are moving from isolated experiments to systems that retrieve data, execute
workflows, coordinate with other agents, and make decisions on behalf of people. A pilot
that was easy to run becomes hard to govern once it touches production systems: access to
those systems is unmanaged, what the agents do is hard to see, each team rebuilds its own
controls, and compliance risk grows.

Ordinary infrastructure was built for people and services, not for autonomous agents
acting across many systems, and leaves these questions open:

- How does an agent reach an internal or external service without holding the
  credential for it, or having its own route to the internet?
- How do you know which agent made a call, and on whose behalf?
- How do you apply the same access rules whichever protocol or provider an agent uses?
- How does an agent's identity keep its meaning when a call crosses into another
  organisation?

Agent Gateway answers them in one place, in front of the agents, without changing the
agents themselves.

## Protocol awareness

The gateway understands the protocols agents speak, so it enforces identity, policy, and
payment rules at the protocol level rather than as a generic HTTP proxy.

| Protocol | Role |
| --- | --- |
| A2A | Agent-to-agent calls, including agent cards and extensions |
| MCP | Agent-to-tool calls, including tool discovery and invocation |
| AP2 | Agent payments over A2A. Experimental and off by default. |
| DIDComm v2.1 | Encrypted transport between gateways |
| x402, MPP | Payment for metered services, taken by a connected agent-pay gateway |

It can also expose a non-A2A agent, such as a Microsoft Copilot Studio agent reached over
Direct Line, as an A2A endpoint, and expose a REST API as a set of MCP tools.

Exact supported revisions and their limits are in [`PROTOCOLS.md`](PROTOCOLS.md).

## Agent identity

Identity systems built for people are usually tied to one organisation's directory, so
an identity stops meaning anything once a call leaves that organisation. A decentralised
identifier can be resolved and checked by anyone, without a shared directory and without
a connection to the system that issued it, so an agent's identity can be verified on the
far side of an organisational boundary.

Every agent passing through the gateway can be given a W3C Decentralised Identifier. The
gateway resolves it, verifies it, and forwards proof of it to backend services, without
any change to the agent's code.

### Identity from what the agent already sends

With payload extraction, the gateway reads an identity descriptor the agent already
carries, derives a stable identifier from it, and issues or reuses a DID for that exact
agent configuration. The same agent gets the same identity every time, with no manual
enrolment.

| Protocol | Where the descriptor travels |
| --- | --- |
| A2A | As a protocol extension. The agent names `https://fabric.affinidi.io/extensions/agent-identity/v1` in its extensions array and puts the descriptor under that key in `metadata`. |
| MCP | In the JSON-RPC `_meta` field, under `_meta.agentIdentity`, keeping identity separate from tool parameters. |

The descriptor holds whatever fields you choose, such as the model, provisioning, or
application. You pick which fields are significant, for example the model provider and
model. The gateway hashes those, looks up or mints a `did:webvh` identity with its own key
pair, and attaches a signed identity credential to the response, replacing the raw
descriptor with a verifiable one.

![Payload identity derivation: request payload, extract the x-identity fields, sort and canonicalise, SHA-256 hash, look up in the identity store, then return the existing DID or mint a new one](assets/diagrams/payload-identity-derivation.png)

Other binding methods need no special payload at all: the identity can come from an mTLS
client certificate, an API key, or a claim on a validated JWT. See
[`SOURCE_AUTH.md`](SOURCE_AUTH.md#managed-identity) for all five modes and how each is
treated by policy.

### Managed or owned

You choose how much of the identity the gateway manages, from fully managed to fully owned.

| Model | Who holds the key | How it works |
| --- | --- | --- |
| Fully managed | The gateway | The gateway stores the agent's private key with its identity record, signs on its behalf, and issues verifiable credentials attesting facts about the agent. |
| Owned by the developer | The agent | Affinidi's Trust Developer Kit, a developer SDK, lets the developer take full ownership of DID and key generation and management if they choose. The gateway can then be configured to send the DID and any attestations signed by the agent code itself, and not manage the identity. |

### Resolvable identities

The gateway hosts the `did:webvh` logs for the identities it manages, so they resolve with
standard DID tooling such as the Universal Resolver. Its own DID is served at
`/.well-known/did.jsonl`, each managed agent's under `/surface/{id}/did.jsonl`, and surfaces,
issuers, trust registries, and Connection Points each at their own path. Each document
carries the verification methods and service endpoints another system needs to check a
signature. The gateway's DID and managed agent DIDs list the Multikey that signs their
credentials and presentations (`#key-2`) under `assertionMethod` and `authentication`, so strict
Data Integrity verifiers accept them. A gateway whose identity was created with ML-DSA-87 lists
only its ML-DSA-87 key (`#key-3`) under `assertionMethod`, and `#key-2` under `authentication`
(see [Local signing](TRUST_AGENT_SIGNING.md#local-signing)). An agent's presentations claim `authentication`, the proof
purpose presentations conventionally claim, once its `did:webvh` DID log lists the key there, and
`assertionMethod` before; a legacy `did:web` agent keeps claiming `assertionMethod`. An agent DID
that got the key listed by a repair claims `authentication` only 65 minutes after that version: the
hour a peer's DID resolver may keep the earlier document, which accepts `assertionMethod` only,
plus a margin for clock differences; a
DID that listed it from its first version claims it at once. A gateway whose published DID document leaves the Multikey out of
either adds it when it starts Active, or when a Standby node is promoted (see
[Server mode](CONFIGURATION_RELOAD.md#server-mode)): a `did:webvh` DID gets a new log
version signed with the update key its log committed to (see
[Update keys and pre-rotation](TRUST_AGENT_SIGNING.md#update-keys-and-pre-rotation)), so the DID and its earlier versions stay as they are, and a
`did:web` DID gets its document rewritten. Each managed agent DID is repaired the same way at
those times, with a new log version signed by the agent's own key; an agent DID document that
does not publish the Multikey gets it published too, as the agent key it already holds, and an
agent document that lacks either relationship gets it. No key is created or replaced: the new
version and the stored `did.json` differ from what they held only by the Multikey added to
`assertionMethod` and `authentication`, or to `authentication` alone for a gateway whose identity
was created with ML-DSA-87. A gateway document that lacks either relationship, and
any document that publishes another key as its own `#key-2` or publishes `#key-2` more than once,
is left as it is; a stored `did.json` that is missing or does not parse is written again from the
latest log version. A log that does not verify, or whose latest version
is dated more than a second ahead of the node's clock, is left as it is and the gateway
logs a warning; the repair runs again on the next start.

## Federation across organisations

Two or more gateways can be connected, so a call crosses an organisational or network
boundary and the calling agent's identity still means something on the other side.
Deployments range from a single gateway, with every agent inside one trust boundary, to
chains of gateways across several organisations.

![Two organisations, each with its own Agent Gateway: AI Agent A in organisation A calls AI Agent B in organisation B, with the two gateways connected across the boundary](assets/diagrams/cross-organisation-gateways.jpg)

1. An agent calls Gateway 1 over A2A or MCP.
2. Gateway 1's surface has a `fabric://` Target naming a surface on Gateway 2. Instead of
   forwarding over HTTP, it wraps the request in an encrypted DIDComm v2.1 message.
3. Gateway 2 unwraps it, verifies the sender, and forwards the original request to the
   real destination: another agent, a proxy, or a REST API.

The identity of the calling agent travels with the request, so Gateway 2 can confirm who
is asking and why. Neither agent needs to know any of this is happening.

Each gateway on the path applies its own policy and records its own telemetry, so every
hop is governed and observable by the organisation that runs it.

| Use case | What it enables |
| --- | --- |
| Cross-organisation calls | Company A's agents call Company B's services through linked gateways, and each side keeps full control of its own policies and observability. |
| Network boundaries | An agent on an internal network reaches an external service through a gateway in the DMZ, which forwards to a gateway in a public cloud, with the traffic between the gateways encrypted and the calling agent's identity verified on arrival. |

Gateways link through **Connection Points**, each a persistent, DID-authenticated,
bidirectional link to another gateway through a DIDComm mediator. See
[`FABRIC.md`](FABRIC.md).

## Carrying caller context across calls

When a managed agent calls out through a Transit Point, the gateway can attach a signed
**workload binding**: a verifiable presentation that travels with the call and records
who the agent is acting for and what was allowed on the way.

| It carries | Detail |
| --- | --- |
| The agent's identity | The managed agent's DID |
| Caller context | Only the claim names an operator allowlists, copied verbatim from the transit token or the bearer JWT on the call |
| Policy decisions | The allow and deny outcomes reached for this request |
| Trace, intent, target | So the receiving side can tie the call back to its origin |

Because the presentation ties the person the agent acts for to the agent's own identity
and to the decisions made, both the human and the agent are accountable for the call.

The allowlist is the disclosure boundary: a claim that is not listed never leaves the
gateway, and a listed claim that is missing is omitted rather than sent empty. The
receiving gateway verifies the presentation and exposes it to its own policy as
`input.identity_binding`, so a partner can decide based on who the agent is acting for.
See [`FABRIC.md`](FABRIC.md#peer-issuer-dids).

## Traffic management

Traffic controls, configured per surface and applied without a restart. Each applies to
both A2A and MCP surfaces and can be enabled on its own.

| Control | Behaviour |
| --- | --- |
| Timeouts | Three levels: overall request, connect (DNS and TCP handshake), and idle (the gap between data frames). A slow or unresponsive backend cannot hang a request indefinitely. |
| Retries | Exponential backoff with configurable attempts, initial delay, maximum delay, and multiplier. You choose which status codes are retriable, typically 502, 503, and 504. |
| Circuit breaker | Starts closed. After a configured run of consecutive failures it opens, and requests fail immediately without reaching the backend. After a timeout it goes half-open and lets a few test requests through; success closes it, failure reopens it. |
| Traffic mirroring | Sends a percentage of production traffic to a shadow endpoint, fire-and-forget or waiting for the reply, with its own timeout. Mirrored requests carry an `X-Mirrored-Request` header and never the Target credential, a delegated credential or an agent presentation. The mirror endpoint is held to the Target's cloud-metadata guard; see [`POLICY.md`](POLICY.md#other-pinned-egress-sinks). |
| Variants | A named alternate configuration of a surface, reachable at its own route alias, so a change can run beside the live version without a separate surface record. Variants are selected by alias, not by traffic share. |

The circuit breaker wraps the retry logic, which protects both the gateway and a failing
backend from being flooded during an outage.

## Access control

Several independent layers, evaluated before a request is forwarded.

| Layer | What it controls |
| --- | --- |
| Source authentication | Who the caller is: JWT bearer, API key, API key provider, DID Auth, or mTLS. |
| Rate limiting | A token bucket per surface, and per Transit Point, with a rate and a burst size, and optionally a bucket for each caller of a Transit Point. An empty bucket answers 429; the Access Point's and a Transit Point's per-caller buckets add a `Retry-After` header. |
| Policy | Rego policies, evaluated by an embedded engine, over the request method, path, headers, body, and agent identity. |
| MCP tool policies | An OPA policy attached to an individual MCP tool. |
| MCP tool gating | An ordered allow/deny firewall over MCP tool names, matched by pattern and optionally activated by a policy condition. It hides tools from discovery and blocks their invocation. |

A closed Access Point, which the admin API creates by default, refuses a missing or invalid
caller credential with a `401` before policy and the Target; until it has caller
authentication it is not ready and refuses every request with a `503`. A legacy Access Point
(stored without `public`) refuses a failed caller with `401` too. Only on a public Access
Point does the request continue with no caller identity and the failure is passed to policy, so
such a surface that must reject unauthenticated callers needs a policy that denies them. An
MCP Access Point that publishes protected resource metadata always refuses the request with
a `401`, direct or over Fabric; a direct request's challenge points at that metadata. See
[`SOURCE_AUTH.md`](SOURCE_AUTH.md#closed-and-public-access-points) and
[`POLICY.md`](POLICY.md#failed-caller-authentication).

A policy can express rules such as "only agents using a particular model may call these
tools", "these endpoints are reachable only by agents from one cloud provider", or "every
call must carry a user context from a given Microsoft Entra ID tenant, and that user must
be in a specific group".

There are two policy planes: an appliance-wide gateway plane evaluated first, whose deny
is final, and a per-surface plane. See [`POLICY.md`](POLICY.md) and
[`MCP_TOOL_GATING.md`](MCP_TOOL_GATING.md).

![Policy evaluation order: inbound request, authentication, gateway policy, surface policy, then forward to the target](assets/diagrams/policy-evaluation-order.png)

### Management access

The management API and dashboard have their own role-based access control, with three
roles.

| Role | Can |
| --- | --- |
| Administrator | Everything, including surfaces, gateways, trust registries, users, secrets, API keys, access tokens, policies, and system settings. |
| Power user | Manage mediators, MCP and A2A proxies, issuers, and notifications; capture a surface's traffic; view and retry payments. |
| User | Read most resources. |

These are the built-in defaults. The mapping from permission to role is configurable in
`rbac.json`. The dashboard hides
controls a user's role does not allow, and the backend checks the permission on every
protected route. See [`RBAC.md`](RBAC.md), and [`ACCESS_TOKENS.md`](ACCESS_TOKENS.md) for scoped
tokens that narrow a role further.

## Token exchange

The gateway includes an OAuth token service, so an agent can trade a proof of identity for
a short-lived token scoped to one audience.

| Endpoint | Purpose |
| --- | --- |
| `POST /oauth2/token` | RFC 8693 token exchange, which can also issue an ID-JAG, and RFC 7523 ID-JAG redemption |
| `GET /oauth2/jwks.json` | Public keys for verifying issued tokens |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 metadata |

An issued token carries an RFC 8693 `act` chain recording who acted for whom. Every mint is
authorised by a gateway policy, and each connection can run Trust Check queries first. See
[`STS.md`](STS.md).

## Credential delegation

A managed agent can call a third-party API such as Google or GitHub with **the user's own
credentials**, obtained with that user's consent, without ever holding them.

- Operators define credential providers: three-legged OAuth, client credentials, or a
  static API key.
- A surface binds a provider, chooses the scopes, and decides how the token is injected.
- When a token is missing, the gateway asks for consent in one of three ways: a
  `consent_required` response, a refusal at session start until every token exists, or an
  MCP elicitation prompt.
- Tokens are kept per agent, user, and provider, and refreshed when they expire.

See [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md).

## Trust registries

The gateway connects to trust registries over DIDComm and asks them, using the Trust
Registry Query Protocol, whether an agent is recognised or authorised. Any registry that
answers TRQP over DIDComm works. Affinidi Radix is one, built on the open-source
[`affinidi-trust-registry-rs`](https://github.com/affinidi/affinidi-trust-registry-rs), a Rust trust registry that answers TRQP v2.0
queries over HTTPS and DIDComm.

| Capability | What it does |
| --- | --- |
| Trust Check | Runs registry queries for the caller or the target on each request and hands the results to policy. It never denies on its own; the policy decides. |
| Trust Recorder | Writes an agent's record into a registry when it is seen, so recognition builds up without manual enrolment |

The gateway reaches a registry in one of two ways, its `transport`, chosen when the registry is
added (`POST /v1/trust-registries`) and kept for its lifetime:

| Transport | What the operator gives | How it connects | How writes are sent |
| --- | --- | --- | --- |
| `connection_point` (default) | `oob_url`, the registry's out-of-band invitation | Accepts the invitation under a new per-registry DID and sends the registry a setup message | The registry's admin DIDComm messages |
| `admin_did` | `registry_did` and `mediator_did` | Creates a new per-registry DID and connects to the registry's mediator with it, with no setup message | Trust Tasks (`registry/record/put/0.3`, `registry/record/delete/0.2`, `registry/record/query/0.3`) in the Trust Tasks DIDComm envelope, signed by the per-registry DID's `#key-1` with an `eddsa-jcs-2022` Data Integrity proof |

A request carries only the fields of its transport; any other field, a missing one, or a value
that is not a DID is refused with `400` before anything is stored. TRQP queries are the same on
both transports.

A `connection_point` connection moves from Connecting to Awaiting approval to Connected on setup
messages sent by that registry's own DID, and never moves back on them. The gateway records that
the registry approved it (`registry_approved` in the registry's response). When the registry's
reader starts, a Connected registry stored before that record existed is marked, trusting its
stored status. A rejection sent by the registry's own DID withdraws the approval; a refusal the
registry's mediator relays, such as a queue limit, does not.

A reconnect does not repeat the setup messages. After a reconnect from the API, and when the
gateway starts, a connection that shows Connecting and was approved is sent a tr-admin request, a
read of one record, and becomes Connected when the registry answers it. An unanswered request is
sent again after 10 and 30 seconds, and no more once the record changes or three have gone
unanswered. A public trust query
does not count, because the registry answers it whether or not it approved this connection. A
connection the registry never approved, or whose approval was withdrawn, stays as it is, and so
does a registry that got stuck at Connecting before this record existed: it becomes Connected when
the registry approves again, or when the connection is created again.

A rejection from the registry or its mediator marks the connection Failed, and it stays Failed
until an operator reconnects it. A DIDComm warning (a code starting `w.`, such as the mediator closing a websocket
another one replaced) is never a rejection, and leaves the status as it is; sent as a problem report it is not a
query's answer either, while a Trust Tasks refusal answers its query whatever its code. On a Connected
registry a report of a passing condition is not a rejection either and leaves the status as it is: a
mediator limit (a code containing `.limits.`, such as a full queue), a full forwarding queue
(`me.res.forwarding.queue.limit`), a message the mediator dropped after its forwarding retries
(`e.p.me.res.forwarding.abandoned`), full mediator storage (`me.res.storage.full`), a DID the
mediator could not resolve (`did.resolve`), or a Trust Tasks refusal marked `retryable`. The same holds for a registry
the registry has approved before, such as one Connecting again, and for one being retried after
a temporary failure, which stays Connecting or Failed for a temporary reason and goes on being
retried. Only before a never-approved setup is approved does such a report mark it Failed, since
a refused setup is never answered. Messages about the connection from any other sender are
ignored. An `admin_did` connection ignores setup messages: only an access check moves it to
Connected.

A query checks its connection with a status request before sending when nothing has been heard
on the connection's websocket yet, when it has delivered nothing for 30 seconds, when its
stream failed or disconnected, when an earlier query could not be forwarded or timed out (its
own deadline or its Trust Check's timeout) with nothing delivered since it was sent, or after the mediator warned that it closed the websocket
for a duplicate one; while answers keep arriving it sends at once. A connection that turns out
stale is rebuilt once per query, or moved to a replacement another build already installed. A
rebuild closes the stale connection once the registry's keys are loaded, before it opens the
new websocket. When a rebuild fails, the background retry under `[reconnect_policy]` rebuilds
it. Until that retry is due a query starts no rebuild of its own: it fails at once as
`TRUST_REGISTRY_UNREACHABLE`, naming when the next attempt is. A stale connection a rebuild
failed before closing stays installed, and the retry keeps it, ending the backoff, when its
websocket has delivered something within the last 30 seconds. Each rebuild opens a new
mediator websocket, so this keeps a mediator that throttles new websockets from refusing the
gateway for as long as traffic lasts. While the mediator limits a Connected registry it stays
Connected; see the mediator limit metric in [`OBSERVABILITY.md`](OBSERVABILITY.md#trust-registry-mediator-limit-metric).

When a query finds a Connected registry's connection dead and its rebuild fails,
the registry is marked Failed for a temporary reason (`failure_kind: "temporary"` on the record)
when the rebuild ends, even if the query stopped waiting for it first, and the gateway retries it
in the background by the reconnect policy's backoff. While an attempt runs the registry shows
Connecting, after a failed attempt Failed again, and once a connection is built, or the installed
one has recovered by itself, Connected, with no reconnect needed. A registry still Connecting, such as a setup the registry
has yet to approve, is retried the same way but stays Connecting: only the registry's approval,
or for an admin DID registry an access check, makes it Connected. A restart, or a return from
Standby to Active, tries such a registry again at once and goes on retrying it; a retry that
falls due on a Standby node, or cannot start, leaves it Failed. An attempt that cannot show the
registry Connecting, as when its record cannot be read or written, builds nothing and is tried
again at the next backoff, so a passing storage error never turns the failure into a rejection. A
retry of a registry no longer stored, as one removed from storage by hand or deleted on another
node, ends. A Connected registry that the
restart or the return from Standby cannot reconnect is marked Failed for a temporary reason and
retried the same way, rather than shown Connected while it is unreachable. A failed first build
for a query, or a failed manual reconnect, leaves the status as it was: no connection was found
dead. Queries meanwhile fail at once
with "temporarily unavailable; retrying automatically", followed by "next attempt in Ns" while
a retry is waiting. A registry Failed
by a rejection (`failure_kind: "rejected"`), or Failed with no recorded kind, is not retried and
stays Failed until an operator reconnects it; a background attempt that cannot be retried makes a
temporary failure a rejection. A registry left Failed by a busy mediator before this recovery
existed has no recorded kind, so after an upgrade it needs one reconnect (**Reconnect** on the
registry page, or `POST /v1/trust-registries/{id}/reconnect`) and is recovered by itself from then on.
Leaving Failed, by a reconnect, an access check or the registry's answer, clears the recorded kind,
and a background attempt changes only a registry it is still recovering, so one that moved on
meanwhile, such as one awaiting approval, keeps its status. A connection is found dead in two
ways. Its websocket has delivered nothing for 30 seconds, or since a query it left unanswered,
and a status check to the mediator also gets no answer while the websocket delivers nothing
else. A query that gives up during that check, such as a Trust Check whose timeout is shorter
than the check's 3 seconds, leaves the check running, and a dead connection it finds is rebuilt
all the same. Or its websocket reports a stream error: the queries waiting on it are released and rebuild
the connection at once, with no status check. Unanswered queries alone never mark a registry Failed: under mediator
throttling they are common while the websocket still delivers, and the mediator limit metric
shows them.

A refusal answering a query keeps the code `TRUST_REGISTRY_PROBLEM_REPORT` whether the registry
or its mediator sent it; the detail of the mediator's own refusal starts with "mediator refused". The
`trust check: error` log line names where the check failed in `failure_layer`: `mediator` when
the registry's mediator refused the query, `trust_registry` when the registry refused it (also when its mediator relays the
registry's `permissionDenied` or conflict) or its
answer could not be read (`TRUST_REGISTRY_PARSE_ERROR`), and `gateway` for every other error:
no answer came back (`TRUST_REGISTRY_UNREACHABLE`, `QUERY_FAILED`, `QUERY_TIMEOUT`), or the
gateway failed before sending a query, such as `TEMPLATE_RESOLUTION_FAILED`. A registry's denial
(`NOT_RECOGNIZED`, `NOT_AUTHORIZED`) leaves it empty. An access check the mediator refuses answers `502` naming the mediator
and its code.

An `admin_did` registry's `registry_did` and `mediator_did` must each be a `did:web`,
`did:webvh` or `did:peer`, and a DID rather than a DID URL (no path, query or fragment); a `did:web` with a port (`did:web:registry.example%3A8443`) is read
from that port. A `did:webvh`'s log is fetched like a `did:web` document and must verify, and a
deactivated `did:webvh` is refused. A `did:web` document is read up to 256 KiB and a
`did:webvh`'s log or witness proofs up to 200 KiB. The mediator's document must list a DIDComm endpoint, and
every endpoint it lists must be an address the strict egress policy allows; each DIDComm
endpoint the registry's document lists must be the mediator DID or such an address (see
[`POLICY.md`](POLICY.md#trust-registry-mediators)). Otherwise the request is refused with `400`
(`mediator_did: …` or `registry_did: …`) and nothing is stored. The checks run again whenever
the connection is built.

An `admin_did` connection is Awaiting approval once its DID exists. That DID, the registry's
`our_did`, is **the gateway's admin DID** for the registry. The registry accepts it only after
its operator appends it to the registry's `ADMIN_DIDS`, keeping the DIDs already listed, adds the
authorities the gateway records under other than that DID to `ADMIN_AUTHORITIES` (a JSON object
of admin DID to authority DIDs, such as `{"<admin DID>":["did:web:authority.example"]}`), and
restarts the registry, which reads both only at startup. Without an `ADMIN_AUTHORITIES` entry
the registry accepts records only with the admin DID itself as their authority. If the
registry's mediator admits only the DIDs it allows, its administrator admits the admin DID too.

When the mediator refuses the new admin DID, or cannot be reached, the create answers `502` with
`{"error": "Trust registry connection failed", "trust_registry_id": "<id>"}` and the registry is
stored Failed with its `our_did` kept, so the DID can be given to the mediator's administrator.
**Reconnect** (`POST /v1/trust-registries/{id}/reconnect`) then builds the connection from the
stored keys under the same DID and leaves the registry Awaiting approval; it makes a new DID only
for a registry that never got one. Every create that fails after storing the registry answers
with its id in the same body (a `500` when the connected registry could not be saved), so a
client retries by reconnecting it rather than adding another; only a Standby node's `503`, which
leaves the registry to the Active node, does not.

`POST /v1/trust-registries/{id}/check-access` (`trust_registries.edit`) asks the registry, over
that registry's own connection, for one record under the admin DID, signed by it, and stores the
answer: Connected when the registry answers, Awaiting approval when it refuses with
`permissionDenied`, also when its mediator relays that refusal. Connected therefore means the registry lists the admin DID. A check without
a verdict keeps the stored status and answers `409` when the connection is Failed or signs as
another DID, so it must be reconnected first; `502` naming the code when the registry refused for
another reason; `504` when it did not answer; and `502` when it could not be reached. The
registry's own message is logged, never returned. A `connection_point` registry gets `409`, and
so does one with no DID yet, which **Reconnect** sets up.

`POST /v1/trust-registries/{id}/list-records` lists the records over that registry's own
connection: every record through a connection point, and those under the admin DID by admin
DID, read 200 to a page up to 20 pages. One listing keeps at most 4,000 records, also from a
connection point that answers with every record at once, and takes at most 30 seconds, including
sending each request. `truncated` is `true` when the registry holds more than one listing reads.
A listing that fails answers `502` with a generic message.

A stored registry is addressed by its id. Check access, record listing, the Trust Recorder and
Trust Check go to the registry they name by id, over its own connection. The Trust Recorder and
Trust Check (on a surface or an STS client) use only a registry of the surface's or client's
tenant, or an appliance-wide one: a Trust Recorder entry naming another tenant's registry is
skipped as `registry_not_found`, and a Trust Check query to one answers as unreachable. An
Issuer's records go to the registry its `trust_registry_did` names among the Issuer's tenant's
registries, else an appliance-wide one, never another tenant's. A record the registry already
holds counts as written, so retrying a registration that stopped after its first record writes
the rest. Everything else addressed by a
registry DID, a policy's recognition queries and the names published as reference fields,
follows the same rule for the tenant of the surface, Issuer or Authority it is for, and goes
over a temporary connection under a throwaway DID when no registry qualifies. Of several
registries a tenant holds under one DID, a Connected one is used first. A stored registry's
connection and a temporary one to the same registry DID live side by side, so one tenant's
registry never answers for another. Over an admin DID connection only a TRQP query is sent this
way, since every other request on it is signed as the DID of the tenant that added it, so a
tenant that holds the same registry through both transports has every other request sent over
its connection point. A registry reached by admin DID has no reference fields, so no names are
published to it.

An Issuer whose records were written through another tenant's registry before this rule keeps
them there: deleting the Issuer finds no registry of its own tenant to remove them from, logs a
warning and still deletes it, so the registry's operator removes those records.

See [`POLICY.md`](POLICY.md#trust-check) and
[`SOURCE_AUTH.md`](SOURCE_AUTH.md#trust-recorder).

## Rewriting traffic in flight

The gateway can validate what arrives and add to what leaves, so it works as middleware
between agents.

**Extension validation** checks that an incoming A2A message declares the extension URIs a
surface requires, and that their metadata holds every mandatory field with the expected
type. A failure returns a JSON-RPC error naming exactly which fields are missing or
malformed.

**Metadata injection** merges operator-defined data into every outgoing request without
the sending agent knowing. Typical uses:

- Tenant IDs for multi-tenant backends.
- API keys, shared secrets, or tokens drawn from the secrets store.
- Version numbers or feature flags for A/B testing.
- Routing hints for downstream services.

**Identity credential injection** adds the agent's DID and a verifiable presentation to
outgoing messages, so a downstream service can verify the agent cryptographically.

**Secret resolution** replaces placeholders in a surface's configuration with values from
a secrets store, such as AWS Secrets Manager, at request time. Secrets never have to be
written into the surface itself.

## Payments

A surface charges for requests by delegating payment to a payment surface on a connected
agent-pay gateway, which owns the price, the accepted x402 and MPP methods, verification and
settlement. The gateway decides which requests are chargeable (selected MCP tools, A2A methods,
or every request) and asks agent-pay to take the payment after policy, just before forwarding.
The payment gateways on offer, `GET /v1/gateways/payment-providers`, are the active remote peers
that expose at least one payment surface, whichever side opened the connection; their surfaces
are cached for 5 minutes, and `?force_refresh=true` asks each peer again. When agent-pay only holds the funds (`payment-authorization`), the gateway captures them after the
Target delivers and voids them otherwise, and a reconciler on the Active node finishes any capture
or void left open; see [Capture on delivery](CONFIGURATION_REFERENCE.md#capture-on-delivery).
A streamed response is returned without waiting for the capture and is captured once a result
is passed on to the caller or the stream completes; an event stream ends with a `payment-receipt` event carrying the capture receipt. A
caller whose payment was held for review polls its case at
`<surface route>/.well-known/payment-cases/{case_id}`, answered only to the same authenticated
caller ([Polling a held payment](CONFIGURATION_REFERENCE.md#polling-a-held-payment-caller)).

```mermaid
sequenceDiagram
    participant A as Agent
    participant G as Agent Gateway
    participant P as agent-pay
    A->>G: Request
    G->>P: Payment request over the fabric
    P-->>G: 402 challenge
    G-->>A: 402 with the challenge
    Note over A: Signs a payment<br/>for the stated amount
    A->>G: Retry with the payment credential
    G->>P: Payment request with the credential
    P-->>G: Receipt
    G->>G: Forward to the target
    G-->>A: Response with the receipt
```

agent-pay can also hold a payment for human review; the request is then answered `202`, or
JSON-RPC error `1003` for MCP and A2A, and the client retries later. Payment receipts, metrics and
a payments ledger are kept for every call, with the reason a payment was refused or failed. The
Payments page is one list of payments. The payment audit events are read from
`GET /api/admin/payments/audit`, which returns them out of the audit log: it reaches as far back
as the audit log's own retention keeps, and one read examines at most its newest 256 MiB, so a
response says `truncated` when it stopped before the end of the history and `dropped_records` when
the history held records it could not read — either makes its counts lower bounds. See
[Audit log](#audit-log). Local x402 and MPP verification is no longer supported.
See [Surface payment policy](CONFIGURATION_REFERENCE.md#surface-payment-policy).

## Observability

| Capability | Behaviour |
| --- | --- |
| Metrics to several backends | Local JSON files feed the dashboard, while Prometheus, AWS CloudWatch, and OpenTelemetry collectors receive the same metrics for long-term analysis. All can be active at once. |
| Connection tracking | Every request is recorded with its timestamp, surface, source, destination, status, latency, trace ID, direction, and the agent's identity hash, and kept for the metrics retention window, six hours by default. For lasting evidence, use the audit log. |
| Request correlation | Every request gets a trace ID, carried as an `X-Gateway-Trace-Id` header and attached to the request's log entries. A trace ID an Access Point starts is 32 lowercase hexadecimal digits, the W3C Trace Context form. |
| Policy decision audit | Every policy evaluation records which policy version decided and why. |
| Live dashboard | A WebSocket stream updates the dashboard as traffic flows. |
| Payload capture | Start a capture session on a surface to see four stages side by side: the request as the client sent it, as the gateway forwarded it, the response as the target returned it, and as the gateway returned it. |
| Task monitoring | Active connections, totals, and error counts per surface, connection point, and proxy. |
| System performance | The underlying host's resource use alongside the gateway's own. |

![The Agent Gateway dashboard in use: totals for agent identities, surfaces, connections, and latency, a chart of connections over time, the split of traffic between two surfaces, and identity connections by surface](assets/diagrams/screenshot-dashboard-activity.jpg)

The in-appliance view is for a point-in-time picture of the system. The external backends
are for retention and analysis. See [`OBSERVABILITY.md`](OBSERVABILITY.md).

## Audit log

Logs are for diagnosing an incident. The **audit log** is for showing an auditor what
the gateway authorised, for whom, and under which policy.

| Records | When |
| --- | --- |
| Policy decisions | A gateway, surface, MCP tool, or response policy allows or denies a request |
| Trust checks | A trust registry query returns a result to policy |
| Trace terminated | A surface starts a fresh trace at an organisational boundary; the entry links the two trace IDs |
| VP injected | The managed agent's identity presentation is attached to a request or response |
| Consent granted | A user completes consent and a token is stored |
| Consent ended or revoked | A consent reaches its time limit, or an operator revokes a token or all of a user's tokens |
| Payments | A delegated agent-pay payment is taken, challenged, held for review, or refused |

Each use of a delegated credential, such as a token injected or refreshed or a prompt for
consent, is a line of the gateway's log and no audit record; see
[Delegation events: audited or logged](OBSERVABILITY.md#governance-audit-forwarding).

Entries are written as JSON Lines to a file that is rotated once it reaches its size cap, keeping
every rotated file beside it by default, so no audit record is deleted; it can also be set to
keep a fixed number of them and delete anything older. The sizes are set by `[audit]` in
`config.toml`, and they are read at startup only. One read of the audit API examines at most the
newest 256 MiB of that history and marks the response `truncated` when it stopped before the end,
so the dashboard shows its counts as lower bounds rather than as the whole log; see
[Governance audit forwarding](OBSERVABILITY.md#governance-audit-forwarding). Each policy decision
records the exact policy version and content hash that decided. On calls through a Transit
Point, policy decisions are also carried inside the signed workload-binding presentation,
so the receiving side can check them against the gateway's own key. Auditing is off until
enabled in the dashboard, where you choose to record policy decisions, trust checks, and
identity events.

Each record can also be forwarded as it is written to a Kafka, Kinesis, Pulsar, or Redis
stream, a webhook, email, or Slack, so a copy is kept outside the appliance. Forwarding is best-effort. See
[`OBSERVABILITY.md`](OBSERVABILITY.md#governance-audit-forwarding).

![The Audit page listing two denied requests, each showing the policy version and content hash that decided it, with the event details panel open](assets/diagrams/screenshot-audit-policy-decision.jpg)

## Onboarding an agent

When you do not yet know exactly what an agent sends, a temporary Access Point with an
automatic expiry lets you sample its traffic. The gateway derives schema metadata from the
payloads it sees, which you then use to configure validation and identity extraction.

- A `GET` returns the agent card of a temporary onboarding agent, which requires the
  agent identity extension.
- A `POST` accepts an A2A or MCP message and answers it locally. Nothing is forwarded, and
  authentication, policy, and payment checks do not run, so the endpoint is for observing
  traffic only.

After onboarding, payload capture lets you watch the traffic at every stage. See
[`AGENT_ONBOARDING_CAPTURE.md`](AGENT_ONBOARDING_CAPTURE.md).

## Managing the gateway

Everything is managed from a web dashboard, signed into with a passkey or, for enterprise
deployments, single sign-on through SAML or an OpenID Connect provider. An OIDC sign-in uses the
authorization code flow with PKCE, verifies the ID token's signature against the provider's keys,
admits only accounts that meet the tenant binding `oidc.json` sets (unless it sets
`allow_any_account`), is always throttled per client (`login_throttle` sets the limits), and creates each human user at their
first sign-in with the role their role claim maps to, set again at every sign-in
([`oidc.json`](CONFIGURATION_REFERENCE.md#oidcjson)). The provider's portal can link people
straight in (third-party-initiated login), signing out at the provider ends their dashboard
sessions (back-channel logout), and signing out of the dashboard signs them out at the provider
too (RP-initiated logout) ([Signing out of OIDC](CONFIGURATION_REFERENCE.md#signing-out-of-oidc)).
A SAML sign-in must return from the identity provider within
five minutes and is accepted once. The gateway holds at most 100,000 unfinished SAML sign-ins;
past that, `/api/saml/login` answers 503 until older ones expire. An optional per-client-IP
limit on `/api/saml/login` is off by default: set `login_throttle.enabled` to `true` in
`saml.json` for 20 sign-ins per client IP per minute (the default `per_ip`), with 429 and
`Retry-After` past that. With SAML sign-in, signing out leaves the identity provider session
in place ([`saml.json`](CONFIGURATION_REFERENCE.md#samljson)).

The SAML, OIDC and CLI login limits count by client IP, taken from the TCP connection. An MCP
tool policy's `input.request.source_ip`, the source address of connection metrics and of an agent
card fetch, and the `subscriptions/listen` limit of a caller without an identity use the same
client IP.
`X-Forwarded-For` is only read when the connection comes from an address in
`client_ip.trusted_proxies` (`gateway.json`), and then from the right, skipping trusted hops.
Every listed proxy must append the address it saw to `X-Forwarded-For`, or overwrite the
header. A proxy that passes the client's own `X-Forwarded-For` through unchanged (default
nginx, or an ALB in `preserve` mode) lets each client choose the address it is counted under.
RFC 7239 `Forwarded` is read only when a request has no `X-Forwarded-For`, so listed proxies
must write `X-Forwarded-For`. A gateway behind a load balancer or reverse proxy must list it
there before enabling a login limit, and in OIDC mode, whose sign-in limit is always on, before
anyone signs in; otherwise every user is counted as the balancer's address and shares one limit,
and the gateway logs a warning at startup. This list is separate from
`tls.client_auth.trusted_proxies`, which only gates forwarded client certificates.

An IPv4 address counts on its own, and an IPv6 address counts by its /64 prefix, so one host
cannot get a fresh limit by changing addresses inside its prefix.
Each of these limits tracks up to 10,000 client IPs active within a window. While that many are
active, a new client IP gets 429 with `Retry-After` until a slot frees up, IPs already tracked
keep their normal limit, and the gateway logs one warning per window. Refusing new IPs is
deliberate, because letting them through would switch the limit off for exactly the clients an
attacker controls. The cost is that an attacker holding about 10,000 addresses (or one IPv6
/48) can make new users wait up to one window for as long as it keeps the table full. A full
table is rescanned for expired IPs at most once a second. The STS token endpoint throttle keeps
its own address rule, see [`STS.md`](STS.md#token-endpoint-throttle).

The `fabric` CLI signs in through the browser. It opens `/api/auth/cli/authorize` with a
loopback port and a PKCE challenge. After the dashboard sign-in (passkey, SAML or OIDC) the browser
shows a confirmation page that names the signed-in user and the loopback port. Only when the
user chooses Allow does the dashboard request a short-lived, single-use code and return it to
`127.0.0.1`. Cancel issues no code and sends the browser to the CLI's callback with
`error=access_denied`, so the CLI stops waiting. A user whose account is not approved yet gets
the same, and the page asks them to have an administrator approve it. The CLI redeems the code
with its PKCE verifier at `/api/auth/cli/exchange`, so the session token never appears in a
URL. The loopback port must be 1024 or higher. RFC 8252 section 7.3 asks servers to allow any
loopback port, but CLIs listen on ephemeral ports far above 1024, so the floor only blocks
privileged ports. The challenge is a 43 character S256 value, and the verifier is 43 to 128
characters as defined in RFC 7636. The consent page and its API must be served from the same
origin: the consent request is accepted only when `Sec-Fetch-Site` is `same-origin`, or when
`Origin` equals `Host` for clients that do not send it. The user must also be approved. After
sign-in, the browser returns only to the dashboard root, the CLI authorize path, or the new
access token form (`/access-tokens/new`) with its preset query, which only fills in the form. An OIDC
sign-in keeps the return target with the sign-in's `state` on the gateway for ten minutes. For SAML the
gateway keeps that return target for five minutes and sends only a one-time 32 character key as
`RelayState`, within the 80 byte limit of the HTTP-Redirect binding. The assertion consumer
service uses the key once and checks the target again; an unknown, expired or reused key lands
on the dashboard root. A session holds at most three pending codes, and a new request replaces
the oldest. An optional per-client-IP limit is off by default: with `cli_login_throttle.enabled`
set to `true` in `gateway.json`, the authorize, consent and exchange endpoints each allow 20
requests per client IP per minute and answer 429 with `Retry-After` past that, before any code
is issued or redeemed. Every exchange failure answers uncached
JSON `{"error", "error_description"}`: `invalid_request` for a malformed request,
`invalid_grant` for an unknown, expired, used or mismatched code without saying which, and
`too_many_requests` when throttled. A code whose browser session has ended by the time of the
exchange also gets `invalid_grant`. Each code is also random, single use, expires in two
minutes and needs the PKCE verifier. The gateway logs each issued code, each redemption and
each failed redemption with the user id and client IP where known, never with the code or
verifier. The wire contract a CLI must follow is in
[`ACCESS_TOKENS.md`](ACCESS_TOKENS.md#cli-browser-login).

Known limitations: the login hands the CLI the browser's own session, so signing out in either
place ends both: the browser signing out, or the CLI calling `/api/auth/logout`. The code store
and the SAML and OIDC return targets are in memory, so the login works with one gateway instance. With
more than one replica, an exchange that reaches a different instance than the consent gets
`invalid_grant`, and session stickiness does not help, because the CLI's exchange request
carries no browser cookie.

Surfaces are built on a canvas by dragging in elements. Adding a caller context element
extracts the JWT claims a user presents to their agent from an identity provider such as
Microsoft Entra ID or Okta. Adding a policy element then enforces a rule over those claims
at runtime. The same surfaces can be written as JSON.

We plan to provide a CLI and SDK for automated configuration of Agent Gateway, for
scalable, reproducible, and automatable deployments.

![The Surface Builder canvas for an A2A surface named Booking Agent: a human and a calling agent reach the Access Point at gateway.example.com, pass through Rate Limit, Identity, and Policy elements to the managed agent, which reaches its external target, with the element palette on the left](assets/diagrams/screenshot-surface-builder.jpg)

The dashboard's pages load scripts, styles, fonts and images only from the gateway itself: its
static files are served with `Content-Security-Policy: default-src 'self'; script-src 'self';
style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src
'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none';
report-uri /api/v1/csp-reports` and `Cross-Origin-Opener-Policy: same-origin`, besides
`X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff`. Every `static` route in
`gateway.json` is served with these headers, not only the dashboard's. A page may run no inline
script and no `eval`, and a dashboard build whose `REACT_APP_WS_URL` names another origin loses its
live updates, since the page may connect only to the gateway. A browser reports what the policy
blocks to `POST /api/v1/csp-reports`, which the gateway logs
([`OBSERVABILITY.md`](OBSERVABILITY.md#dashboard-content-security-policy-reports)); the path assumes
the identity API at `/api`, so with it at another prefix the reports are not logged. `'self'` is
the dashboard's origin, which a listener shares with the Access Points it serves, so the policy
also admits scripts and connections to their paths: to keep the two apart, serve the dashboard on
a host or port of its own.

The gateway integrates with the rest of an enterprise estate: OpenTelemetry for metrics,
logs, and traces; email and Slack for operator notifications; and webhooks for system
integration. See [`INTEGRATIONS.md`](INTEGRATIONS.md) for the events and publishers.

A user's profile avatar, uploaded to `POST /api/v1/profile/avatar` as the multipart field
`avatar`, must be a PNG, JPEG, GIF or WebP image of at most 2 MiB. The gateway judges the type
by the bytes the file starts with, not by the type the upload claims. Anything else, SVG and
HTML included, is refused with `400`, and a larger file with `413`. The image is stored as
`avatars/<user id>.png`, `.jpg`, `.gif` or `.webp`, after what it is, so it is served with that
content type. A profile photo fetched from Microsoft Graph at a SAML sign-in is held to the same
four image types, and one in another format is not stored.

### Surface templates

New surfaces start from templates: complete starters for A2A and MCP, and partial
templates that add one capability, such as caller context, tool gating, or credential
delegation. Built-in templates ship with the gateway, and
operators can save, import, and export their own. See the
[templates README](../config/examples/agent_surface_templates/README.md).

### Multiple teams on one appliance

Management access can be divided by tenant. A tenant-scoped access token sees its own
tenant's records plus shared global ones, and cannot change the global ones. Tokens can
delegate narrower tokens, up to three levels deep, and revoking one revokes everything
below it. Tenancy divides management, not traffic: surfaces still run on one shared data
plane. See [`ACCESS_TOKENS.md`](ACCESS_TOKENS.md).

### Terms and consent

The gateway can require dashboard users to accept terms before using the product: the
Affinidi Terms, your own Customer Terms, or both. Every acceptance is kept as an immutable
record of exactly which version was accepted and when, and a new version can be marked to
require everyone to accept it again. See [`TERMS_AND_CONSENT.md`](TERMS_AND_CONSENT.md).

## Deployment

Agent Gateway ships as an appliance. It is most commonly run as a managed appliance
hosted by Affinidi, and can also be run in your own infrastructure. From this repository
it builds and runs locally as a single binary; see
[`development/GETTING_STARTED.md`](development/GETTING_STARTED.md). For what your own
infrastructure must provide, see [`DEPLOYMENT_REQUIREMENTS.md`](DEPLOYMENT_REQUIREMENTS.md).

### Secrets and encryption at rest

Secrets live in the gateway's secrets store, on disk or in AWS, and configuration refers
to them rather than containing them: by environment variable, file, AWS Secrets Manager, or
AWS Systems Manager Parameter Store. Stored records can be encrypted at rest with a master
key from the environment, a file, or AWS KMS. A configuration from `--generate-bootstrap`
has encryption at rest off, while the environments the development setup creates have it on;
enable it on any appliance that holds real credentials. A record saved while encryption is off
replaces its older encrypted copy, so turning encryption back on keeps that change. See
[`CONFIGURATION_REFERENCE.md`](CONFIGURATION_REFERENCE.md#secret-references).

### Backup and export

| Archive | Contains |
| --- | --- |
| `.agbak` | A full backup of the appliance's storage, encrypted with AES-256-GCM using the configured backup key |
| `.atgx` | A redacted export with personal data removed, encrypted to a recipient's public key, for sharing a configuration safely |

See [`DEVELOPMENT.md`](development/DEVELOPMENT.md#storage-export-and-backup).

### High availability

A gateway starts in **active** or **standby** mode. A standby instance holds no
listeners and reports itself unready, so a load balancer sends it no traffic. `SIGUSR1`
promotes it and `SIGUSR2` steps it down. Two instances sharing storage can keep their
caches in step with a periodic refresh. See
[`CONFIGURATION_RELOAD.md`](CONFIGURATION_RELOAD.md#server-mode). Instances sharing storage
need a volume whose file locks hold across hosts, so they create and repair one gateway DID; see
[`DEPLOYMENT_REQUIREMENTS.md`](DEPLOYMENT_REQUIREMENTS.md#shared-storage-for-several-instances).

Instances sharing storage also share the key that signs transit tokens, kept beside the
gateway's own keys, so a managed agent's Transit Point calls are accepted by whichever
instance serves them. Instances that do not share it refuse each other's transit tokens.
See [`SOURCE_AUTH.md`](SOURCE_AUTH.md#transit-token).

Set the same `AG_IDENTITY_HASH_PEPPER` on every node of a multi-node gateway. The pepper
derives the DIDs of agents identified by mTLS, API key or a JWT claim, so nodes with
different peppers give the same agent different DIDs. With encryption at rest off it also
seals the OAuth delegation `state`, so a callback that lands on another node can open the
state only when both nodes share the pepper. It also derives the ids of delegated grants by
binding, which the vault keeps only while the pepper is set, so a node with another pepper
finds none of them.

Used OAuth `state` nonces are checked per node, not across nodes. Each node remembers for
15 minutes the nonces its own callbacks used, so a state already used on one node is not
known to another. See
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#consent-flow).

## Related

- [`../README.md`](../README.md): the short introduction.
- [`../ARCHITECTURE.md`](../ARCHITECTURE.md): how each capability is built, and where.
- [`README.md`](README.md): every document in this repository.
