# Fabric and Gateway-to-Gateway Internals

Use the hosted [architecture](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/concepts/architecture/)
and [federated connectivity guides](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/how-to-guides/connections/)
for product concepts and connection procedures. This page records implementation details and
security invariants of the checked-out source revision.

## Fabric model

The Fabric is the set of DIDComm-based appliances connected through Connection Points. A
Gateway-to-Gateway (G2G) call targets an Agent Surface on a remote Agent Gateway while preserving
the authenticated sending gateway identity for policy evaluation.

An Agent Surface targets a remote surface with:

```text
fabric://{gateway_id}/{surface_id}
```

The DIDComm forward-request body still calls the second value `channel_id`. That identifier is a
legacy wire name; it carries the destination surface's `config_id`. Source methods and telemetry
fields that use `channel_id`, `channel_name`, or `channel_did` are likewise legacy code or wire
names, not current product terminology.

## Connection-point manager

[`ConnectionPointListenerManager`](../src/gateways/connection_points/ws_listener.rs) owns the
Connection Point listener lifecycle. Its runtime state includes:

- running listener information keyed by Connection Point ID;
- a gateway-to-Connection-Point index used by `fabric://` forwarding;
- stores for Connection Points, gateways, pending connections, mediators, notifications, and
  messages;
- a persistent, TTL-based [`DIDCache`](../src/gateways/did_cache.rs);
- a listener-start command channel for requests originating inside message handlers; and
- a `Weak<Self>` back-reference used by spawned tasks.

The manager is constructed with `Arc::new_cyclic`. A listener upgrades the weak reference only for
the duration of a callback, avoiding a manager-to-listener-to-manager strong-reference cycle.

## DIDComm listener

Each Connection Point maintains a persistent DIDComm connection through its mediator. The listener
authenticates, registers the receive ACL, receives encrypted envelopes, decrypts them, and dispatches
them by DIDComm message type. Applicable messages are persisted and connection metrics are updated.
The metrics keep, in memory, when the paired peer gateway was last heard from: an authenticated
message whose sender is the DID on the Connection Point's gateway, or a pong to a gateway ping.
`GET /v1/gateways` reports the latest per gateway as `peer_last_seen_at`, absent until the peer
has been heard from since the process started. It also reports `peer_envelope`: the DIDComm
envelope that peer last used toward the connection point (`last_envelope`, `post_quantum` or
`classical`), when it first sent a post-quantum one, its downgrades and when the administrators
were last alerted (see [Downgrade detection](#downgrade-detection)); absent until the peer has sent
a post-quantum message.
A forwarded G2G request also emits a dashboard `PayloadCaptured` event through the payload-capture
helper.

A gateway whose identity signs with ML-DSA-87 signs the DIDComm messages its new `did:web` and `did:webvh` connection points send, and their mediator login, with ML-DSA-87; see [Local signing](TRUST_AGENT_SIGNING.md#local-signing).

A peer packs the hybrid post-quantum envelope only when its own DID document opts in to it (an
ML-KEM `keyAgreement` key and the `didcomm/v2;env=pq-hybrid` accept profile). So when an authenticated
post-quantum message, request or reply, comes from a known peer (see [Downgrade detection](#downgrade-detection)) whose document the gateway
holds in its DID cache, the shared resolver or a client's resolver without that opt-in, the peer has just added ML-KEM keys:
the gateway re-resolves the document, replaces it in the DID cache (memory and disk), the shared
resolver and every connection point and trust registry client that holds it, and from then on
encrypts to the peer post-quantum. It re-resolves one peer at most once a minute; if resolution
fails, the old document stays.

### Downgrade detection

For each identity that publishes ML-KEM keys (a connection point or a trust registry), the gateway
records which envelope each known peer last sent it: the peer of a paired connection point, or the
trust registry itself. A connection point that admits any sender records nothing. A classical
message from a peer that has sent a post-quantum one to that identity is a downgrade; it is always
logged and counted. The administrators are notified at most once an hour per pair, and again when
`did.refuse_didcomm_downgrade` has changed since the last notification. With the setting on, a
refused request is deleted and a refused reply looks like no reply. Classical messages to an
identity without ML-KEM keys, and from peers never seen post-quantum, are not recorded. At most
10,000 pairs are kept. Records live under `<gateways storage path>/peer_envelopes/`; a node reads
them from its cache, so a record written by another node shows only after a restart or, with
`cache_refresh_interval_secs` above `0`, that interval. Settings and how to reset a pair:
[`did` in the configuration reference](CONFIGURATION_REFERENCE.md#gatewayjson).

Forward responses are correlated to pending requests by message ID. Resolving the pending
`oneshot` completes the HTTP request that initiated the G2G call.

The listener deletes a message from the mediator only after processing it, so every in-flight
fabric request stays queued at the mediator until it is answered. A mediator from v0.27 caps the
messages one sender may have queued for one recipient at `[limits] queued_send_messages_per_peer`
(default `50`, and not settable by environment variable in v0.33.2). A forward over the cap is
refused with `e.p.limits.queue.peer`, and the caller sees a fabric timeout (`504`; on an MCP surface the JSON-RPC
`target_unreachable` error, see [`MCP_METADATA.md`](MCP_METADATA.md)). Size the cap
for the concurrent requests expected between two gateways, below the recipient's
`queued_receive_messages_soft` (default `200`). The E2E mediators (`scripts/g2g-mediator.sh`) and
the local mediator (`make mediator-up`) run with `150`. `scripts/mediator/user-data-v2.sh` sets the
cap from its optional thirteenth argument, and without it leaves the mediator default.

Framed stream messages (`forward-stream/1.0` frames and capability queries) also arrive through the
listener. It answers a capability query only from a registered, active peer gateway, and admits an
Open off its reader loop, holding the stream's early frames until the Open is admitted. It answers
an Open it refuses with an `Error` frame to that peer saying why: `stale_offer` (the sender negotiates
again), `legacy_only` (sent only by an older peer whose surface does not admit modern MCP; the
sender's caller gets `-32022`, as from a legacy-only endpoint), `capacity_reached` when a
framed-stream cap, the Open replay table or the peer's or its tenant's share of it is full, or the
peer is past its Open rate, or `unavailable`. A sender treats a `capacity_reached` it receives as a
full cap and answers its caller `429` with `Retry-After`, and treats any code it does not recognise
as `unavailable`; a 1.0.0 sender cannot parse `capacity_reached` and waits for its response deadline
instead.

While a pair runs mixed versions, this matters only when the upgraded receiver is out of room: a
1.0.0 sender's callers then wait for their response deadline, holding the sender's own stream slots
meanwhile, instead of getting a fast `502`. Normal traffic is unaffected. Upgrade both gateways of a
pair together. Where that is not possible, upgrade the gateway that sends the requests first: an
upgraded sender understands both `capacity_reached` and the `unavailable` a 1.0.0 receiver answers
with. An Open's
envelope must carry a valid `expires_time`, as a `forward-request`'s must. See the Framed Fabric Transport section of
[`MCP_METADATA.md`](MCP_METADATA.md#framed-fabric-transport).

The Agent Gateway exposes DID documents at `/.well-known/did.json` for `did:web` and
`/.well-known/did.jsonl` for `did:webvh`. Resolution checks the JSON Lines form first and then the
JSON document. DIDComm envelopes are accepted through the configured `/didcomm` HTTP or WebSocket
surface.

## Connection establishment invariants

Invitation fetching is SSRF-protected. A gateway invitation reaches a local address only through
the test-mode egress allow-list (`AG_BDD_EGRESS_ALLOWLIST`, honoured only when `AG_TEST_MODE=true`);
the development override `AG_ALLOW_LOCAL_OOB=1`, which must not be set in production, applies
only to the trust-registry OOB and `did:web` fetches in `src/trust_registries/communication.rs`.
Pairing also resolves the inviter's and the mediator's DIDs, so a peer or mediator whose
`did:web` / `did:webvh` lives on a local or private host needs `[did_cache] allow_private_hosts`;
see [DID resolution host policy](POLICY.md#did-resolution-host-policy).

The wire payloads use `channel_did` for the persistent peer DID. This is an exact legacy wire field
name. A connection-accepted message must be authcrypt; accepting anoncrypt here would let an
unauthenticated sender complete the handshake.

`connection-setup` and `connection-accepted` must also carry a valid issuer attestation, or the
handshake is rejected. Pairing therefore fails closed against a peer built before attestations
existed, until that peer is upgraded. Both messages are also refused, failing the handshake with no
reply, when their DIDComm `expires_time` has passed or their `(sender DID, message id)` pair was
already processed: `connection-setup` after it proves control of its `channel_did` on a live
invitation, `connection-accepted` once its sender and `channel_did` are present; both verify their
issuer attestation afterwards. A pairing message without `expires_time` is remembered for one hour,
in memory and in the [single-use store](CONFIGURATION_REFERENCE.md#single-use-store), so a restart
does not make it acceptable again; one the store cannot record fails the handshake.

An invitation pairs one gateway. The inviting gateway records the id of the invitation message
its mediator serves, and accepts a `connection-setup` only when all of these hold:

- it arrives on a User Connection Point that has a secret, is enabled and has not expired;
- the Connection Point has not already been redeemed;
- the setup's `pthid` names that invitation message.

The secret is compared in constant time. It is returned only by the response that completes
creating a point: the create, or the continue that opens a paused point's invitation. Every other
route omits the `secret` field (the lists, get, use, update, exposed surfaces and reconnect, and a
continue of a point that is no longer paused), and the dashboard shows it only on the create
wizard's last step. A successful setup increments the invitation's `use_count`, so every later
setup on it is refused, even if an administrator rejects the resulting request; create a new invitation to pair again. A setup that fails after its secret is accepted
and before the request is stored, for example on an invalid issuer attestation or at the appliance
gateway limit, returns the invitation to unused so the peer can retry it. The redeemed Connection Point is kept, because
approval sends `connection-accepted` from its DID. System Connection Points (`oobresponder`,
`oobacceptor`, `system`) never accept a `connection-setup`. Invitations created before the gateway
recorded the message id are refused and must be created again.

A refused setup is answered with `connection-rejected` when the acceptor can act on it: a wrong
secret with `Invalid connection secret`, an issuer attestation that does not verify with
`Invalid issuer attestation`, and an invitation that is missing, disabled, expired or already used
with `This invitation can't be used any more. Ask for a new one.`, which never says which. Only an
invitation whose listener still runs can answer: a Connection Point deleted with its listener
answers nothing, and its acceptor waits until its pairing expires. A setup repeated by the acceptor
that redeemed the invitation (a mediator redelivery, or a Continue retry), while its first waits
for approval, is not refused. Other refusals get no reply. The answer is best effort: a failed send is logged as a
warning and changes nothing else. The acceptor takes a rejection only from the inviter its
setup went to, on that attempt's temporary Connection Point, and only while its gateway is
`pending`; the gateway turns `failed`, its description starting with `Connection rejected: <reason>`
and keeping the operator's text after it,
its temporary Connection Point and listener are removed, and it can be deleted. With no
Connection Point left to derive a status from, the gateway list keeps showing it `failed`.

The handshake always runs on the inviter's mediator. The acceptor's permanent connection point uses
the inviter's mediator too, unless `connect-via-oob` names one of the acceptor's own mediators in
`acceptor_mediator_id`. That mediator must be within the caller's tenant and token
scope, referenceable by the new gateway's tenant (as for connection points), Active, and registered
(`our_did` / `our_secrets`), otherwise the request fails with `400`
before any outbound call. If the pending connection is lost before `connection-accepted` arrives, the
acceptor recovers its mediator from the temporary connection point. If that is the temporary
connection point's own (the inviter's) mediator, recovery proceeds; otherwise it refuses to finish
unless the acceptor mediator record recorded at accept time is still Active with that DID. The
acceptor's permanent connection point stores that record id as its `mediator_id`, so finalize,
recovery and its listener read that record by id, never a mediator found by DID. See [per-gateway mediators](PER_GATEWAY_MEDIATOR_FEDERATION.md).

`pack_and_send_message` chooses each send's route from the recipient's DID: when its
`DIDCommMessaging` service endpoint names a mediator other than the sender's own, the send is wrapped
in a `routing/2.0/forward` addressed to the sender's mediator, which relays it. Otherwise it is sent
directly. Fabric stream frames always send
directly. Delegated `agent_pay` payment requests are ordinary fabric forwards and are routed like
any other send.

The gateway is not an x402 facilitator for its peers. An incoming `x402/verify-request` is
answered `{"valid": false, "error": "facilitator_disabled"}` and an `x402/settle-request`
`{"settled": false, "error": "facilitator_disabled"}`; a deferred-settlement record
(`action: "record"`) is dropped without a reply. Nothing is verified, settled or recorded,
whatever `facilitator_mode.facilitator_via_fabric` says. This gateway sends no verify or settle
request, so an `x402/verify-response` or `x402/settle-response` is dropped without touching the
transaction store. The x402 transactions already in that store are kept as they are: nothing
writes a new one or settles, retries or recovers them. Only an `x402/settlement-complete`
reporting `completed` from a transaction's own active facilitator gateway changes one, and only
while its settlement is in progress: it marks the settlement completed and issues the receipt
once, so a repeated message, or one for a settlement already completed, failed or refunded,
changes nothing.

## Peer issuer DIDs

A gateway sends fabric envelopes from a per-pairing Connection Point DID but signs the identity
credentials it issues with its gateway DID, or with the DID of the trust agent context it issues
through: a `did:key`, or a `did:webvh` with `[vta] context_did_method = "did_webvh"`, which the
receiver resolves from its hosted log and which keeps the same DID across a key rotation. An issuer attestation
([`issuer_attestation.rs`](../src/gateways/issuer_attestation.rs)) is a typed JWT
(`gateway-issuer-attestation+jwt`) binding those two DIDs together: `sub` is the sender's Connection
Point DID, `aud` the receiver's temporary DID, and `nonce` the handshake thread id. It is signed with
`EdDSA`, `ES256` or, by a trust agent context whose `did:webvh` lists an ML-DSA-87 key, `ML-DSA-87`;
the receiver accepts each only under a key of that type in the issuer's DID document.

Each Remote gateway record therefore carries a set of **connection issuers**
([`gateways::types::PeerIssuers`](../src/gateways/types.rs)):

- `issuer_did` — established by the gateway itself, either from the attestation in the pairing
  handshake or from the `gateway-issuer-request` exchange
  ([`issuer_exchange.rs`](../src/gateways/issuer_exchange.rs), run on demand and at listener start).
  `issuer_did_source` records which. It cannot be set through the API.
- `trusted_issuer_dids` — issuer DIDs an operator adds to this one connection.

Trust is connection-scoped, never per surface or appliance-wide, so a presentation another
gateway issued is not accepted from this peer. A sender with neither an established nor a trusted issuer is
rejected with 403; a sender with trusted issuers but a failed attestation exchange is admitted for
those issuers only.

The attestation names only the sender's gateway-wide issuer. A sender surface or issuer that signs
through its own trust agent issues credentials under that trust agent context's DID, which the
receiver accepts only once its operator adds that DID to the connection's `trusted_issuer_dids`
(see [`TRUST_AGENT_SIGNING.md`](TRUST_AGENT_SIGNING.md#issuer-dids)).

Every presentation sent over Fabric, whatever issuer signed it, must name the receiving
Connection Point DID in its proof's `domain`. The receiving gateway refuses a request whose
presentation names no receiver, a label or another receiver with `422`, before the Target is
called and before it looks at the presentation's issuer (see
[`SOURCE_AUTH.md`](SOURCE_AUTH.md#who-an-identity-presentation-is-for)). The same rule refuses
a trusted answer with `502`. An issuer in `trusted_issuer_dids` has no exemption: it makes the
issuer one the connection attributes presentations to, so its presentation, such as a managed
agent's own third-party presentation on an answer that names the calling Connection Point, is
attributed only when it names the receiving Connection Point. A gateway never forwards a
caller's own presentation to a peer: it strips it, and `inject_vp` makes it send its own,
addressed to the peer (see [What a peer receives over
Fabric](SOURCE_AUTH.md#what-a-peer-receives-over-fabric)). A deployment that passed the caller's
presentation through needs `inject_vp` on the gateway that sends it. Gateways that disagree on
this rule refuse each other's requests, so upgrade every paired gateway in one window.

A presentation is accepted once, from a record kept in the single-use store within fixed limits;
a restart keeps it, and with the `dynamodb` backend every active node shares it. See [Identity presentation receiver and
single use](SOURCE_AUTH.md#identity-presentation-receiver-and-single-use).

Earlier builds had a per-surface allowlist, `AgentSurface.trusted_binding_issuers`, which accepted
a presentation from any peer that forwarded it. The field no longer exists. A stored surface that
still carries it has the field removed at load, with a WARN naming the surface
(`AgentSurface::migrate_raw_json`), and a write that includes it is rejected as an unknown field.
Add those issuer DIDs to the Remote gateway connection's `trusted_issuer_dids` instead.

The issuer string is trustworthy because [`LocalVerifier::verify_vp`](../src/identity/ssi/verifier.rs)
verifies every embedded VC's Data Integrity proof and requires the proof key's DID to equal the VC
`issuer` (and the VP proof key's DID to equal `holder`). ssi alone verifies only the outer VP proof
and never binds a proof key to the document it signs.

ssi does not check the proof purpose either, so after each signature verifies `verify_vp` checks
the purpose the proof declares: `assertionMethod` for every VC, `assertionMethod` or
`authentication` for the VP, and the signer's DID document must list the proof key under that
purpose. A presentation with a proof that fails this, or that cannot be checked, is rejected
like one whose signature does not verify, and counted in
`agent_gateway_proof_purpose_mismatch_total`; there is no setting to turn the check off. The
request then carries no caller identity, so it is refused only where caller authentication or a
policy needs one (a policy that requires `input.identity_binding`, for example). Before rejecting
a key that a cached DID
document does not list, the gateway drops that document from its DID cache and verifies the whole
presentation again, signatures included, against the document as now published, so a signer that
has since fixed its document is accepted at once. It does this for each signer of the
presentation whose cached document is out of date, such as both the holder and a credential's
issuer, at most once a minute per signer DID. When the document cannot be fetched again, the
presentation is refused and the out-of-date document is not cached again. A peer
on a release whose gateway DID document lists its signing key (`#key-2`) under no relationship has
its presentations rejected until it upgrades, which repairs its document on its next start (see
[Proof purpose metric](OBSERVABILITY.md#proof-purpose-metric)).

The presentations this gateway sends claim `authentication` when the holder agent's `did:webvh`
DID log lists its signing key there, as every agent DID does once the gateway has repaired it on an Active
start or promotion, and `assertionMethod` otherwise. A DID repaired that way claims
`authentication` only 65 minutes after the repair, the hour a cached DID document lives plus a margin, so a peer
that cached the earlier document, which lists the key under `assertionMethod` only, keeps
accepting its presentations; a new agent DID lists the key from its first version and claims it at
once. A peer with this check accepts both purposes; a peer on an earlier release checks no purpose
at all.

![Presentation issuance: a verifiable credential is issued, wrapped in a verifiable presentation, signed with the agent key, and forwarded to the receiving gateway](assets/diagrams/vp-issuance.png)

![Presentation verification: receive the presentation, verify its signature, verify the credential signature, and check that the presentation holder equals the credential subject](assets/diagrams/vp-verification.png)

On the fabric path the credential's issuer must also be one of the connection's issuers,
which the diagram above does not show.

The credential names a JSON-LD context that both gateways build in: the earlier identity context
by default, or a published one while the `published_credential_contexts` feature flag is on. A
peer on a release that predates a published context cannot verify a credential that names it, or a
presentation this gateway signed around one, and forwards the request with no caller identity, so
the flag is turned on once every peer runs a release that verifies it; see
[Credential contexts](TRUST_AGENT_SIGNING.md#credential-contexts).

![Workload binding across the fabric: the caller reaches gateway 1, which builds and signs a presentation, sends it over fabric to gateway 2, which verifies it and exposes it to policy as input.identity_binding](assets/diagrams/workload-binding-fabric.png)

Attribution fails closed. A presentation that does not verify, or whose issuer is not one
of the connection's issuers, never falls back to the `did` claim beside it. The request
continues with no caller identity, only the audit record for the unverified DID is
written, and no weaker identity source is consulted for that request, neither the identity
binding VP nor a raw identity extension.

Each presentation on a Fabric request is also used once: the receiving gateway claims it at
admission, before the payment charge, and a repeat, or a proof format that cannot be keyed, is
refused with `422`. A Fabric message admitted but never answered releases its claim, so the
mediator's redelivery is accepted (the proof is forgotten in the store as a background task, and
if that fails the claim stays held until its record expires), unless its request was already being dispatched toward the
Target, after which the claim stays and the redelivery is refused; a framed stream is not
redelivered, so its claim is not held for that. The proofs of the claims are recorded in the single-use store, so with its `dynamodb` backend
every node shares them; only the limits are counted per node. See
[Identity presentation receiver and single
use](SOURCE_AUTH.md#identity-presentation-receiver-and-single-use).

The calling gateway checks the presentation on a `2xx` answer the same way, when the calling
surface's Target is `fabric://` and the surface has a managed identity. The presentation must
verify, which includes its holder being its credential's subject and its `domain` naming the
Connection Point DID the request was sent from, and its issuer must be one of
the issuers of the connection to the Remote gateway the Target names. The calling gateway
establishes that gateway's issuer DID through the issuer exchange when its record does not hold
one yet, and skips the exchange when the issuers its record holds already include the
presentation's issuer. An answer waits at most 3 seconds for the exchange, where a request waits
the exchange's full 10 seconds. Answers and requests that need the same gateway's issuer DID at
once share one exchange, which keeps running after an answer stops waiting and records the issuer
DID when it completes, so the next answer finds it. When the surface takes the agent's identity from the payload, a verified
presentation from one of those issuers is that identity, in place of the raw `agent-identity/v1`
extension the paired gateway replaced with it; the surface's identity schema and rules apply to
that raw payload, which the calling gateway never receives, so the issuer check stands in for
them. A surface that takes the identity from a key, a token claim, a certificate or a fixed DID
keeps it: the presentation is still checked and recorded, but the answering agent's DID is not
stored as an identity of the surface. A presentation the calling gateway has no VC issuer to verify
counts as one that fails verification. A presentation
that fails verification refuses the answer with `502` and records `identity_binding_failed` with
outcome `invalid`. One whose issuer is not one of the connection's issuers, including when they
cannot be established, also refuses the answer with `502`: the answering agent's DID is not
stored, and the VP Audit Log records `identity_binding_failed` with outcome `untrusted`. A verified
one records `identity_binding_verified` and the received presentation (`vp_injected`, detail
`response_path_fabric_received`), both with `via_fabric: true` and the request's trace id. A
verified presentation that was already used at this gateway refuses the answer with `502`,
recorded as `request_rejected` with neither of those records. A trusted answer whose presentation
names no receiver, a label or another receiver is refused with `502` as an `invalid` identity
binding, counted as `domain_missing`, `domain_wrong` or `domain_label` on `fabric_answer`. So is
one in a proof format that cannot be keyed (`suite`), and one that its record cannot take, at a
limit or with a store that cannot record: the answering agent's DID is neither stored nor recorded
as verified, no `vp_injected` record is written, and a payment held for the request is voided. On an
A2A answer the calling gateway reads the presentation from the status message; on an MCP answer,
from the credential in `result._meta`, the top-level `_meta` or `params._meta` (where canonical
metadata output moves a top-level `_meta` when the answer has `params`)
(`io.affinidi.fabric/agent-identity-credential`, or its historical extension URI key); a `did`
beside that presentation must name its verified holder, or the answer is refused as `invalid`. An answer to
a modern MCP request, which travels on a framed Fabric stream, is checked the same way, message by
message, for each `complete` result; an interim result (`input_required` or `task`) is passed on
unchecked and supplies no identity, since the paired gateway adds a presentation only to a
`complete` one. A modern answer sent as `text/event-stream` has its `200` and headers on the
wire before the check runs, so a refused one is not answered with `502`: its stream ends early,
and only the VP Audit Log record shows the refusal. Agent cards fetched over Fabric are not checked.

An answer to a Transit Point whose destination is `fabric://` is checked the same way, when the
Transit Point's surface has a managed identity, after an MCP answer's metadata is normalised
(an answer, or a modern result, whose metadata is refused gets the metadata error, and no
identity record) and before
the Transit Point's response policy and MCP tool gating read it. Its presentation is read in the Transit Point's protocol (an `http`
Transit Point's answer is not checked, and neither is an answer from a URL destination), and its issuer must be one of the issuers of the
connection to the Remote gateway the destination names. Its `domain` must name the Connection
Point this gateway sent the request from, and it is accepted once. A refused answer reaches the managed
agent as `502`, or, on a modern MCP answer sent as `text/event-stream`, as a stream that ends
early. The records are the same, and `vp_injected` names the Transit Point's destination as its
target endpoint and the caller of the Transit Point call. The answering agent is a destination,
not the surface's managed agent, so its DID is never stored as an identity of the surface,
whatever the surface takes its identity from.

Accepted risk: an answer that carries no presentation is not checked, and neither is a buffered
answer that is not one JSON document (such as an A2A `message/stream` answer framed as events),
which reads as carrying none, on a Target and a Transit Point alike. A paired gateway signs one
only when its surface has a managed identity and it has a VC issuer, so an answer from any other
paired surface carries the agent's raw `agent-identity/v1` extension instead, and a surface that
takes the identity from the payload derives it from that extension under its own schema and
rules, with no issuer check and no audit record. A paired gateway can therefore drop the
presentation and send `x-identity` fields copied from another agent to be given that agent's
identity. Only a gateway this one is paired with can do this; the mediator and the answering
agent cannot remove a presentation the paired gateway adds.

Accepted risk: the calling surface's identity schema and rules do not run on an answer that
carries a verified presentation, and response extension inspection skips that presentation's
credential extension while still checking every other watched extension. They are written for the raw `agent-identity/v1` extension,
which the paired gateway checked against its own schema and rules and replaced, and the
presentation's fields follow the paired gateway's schema, so checking them against the calling
surface's could refuse legitimate agents. A paired gateway whose rules are looser than the
calling surface's can therefore pass an agent the calling surface's rules would refuse; the issuer
check is the only check the calling gateway applies.

Accepted risk: an answer is refused with `502` after the Target has acted when its presentation
cannot be recorded (at a limit, or with a store that cannot record), so the caller may retry an
action that happened; the gateway fails closed rather than serve an answer whose presentation it
cannot record. A paired gateway whose answers carry more presentation proofs within 420 seconds than
`presentation_replay.max_per_caller` (25,000 by default, about 60 a second) reaches its limit and
gets `502` after the Target acted. The Fabric requests from that paired gateway have a count of
their own, so they never reduce the room for its answers. Size `max_per_caller` for the busiest peer, and raise `max_records` with it (at least
10 × `max_per_caller`; see
[`CONFIGURATION_REFERENCE.md`](CONFIGURATION_REFERENCE.md#single-use-store)). See
[Identity presentation receiver and single use](SOURCE_AUTH.md#identity-presentation-receiver-and-single-use).

Accepted risk: a sending gateway takes a stream the paired gateway refuses as a stale capability
offer or as legacy MCP only to have never reached the remote Target, so it gives back the caller's
payment claim and presentation and the caller can resend both. A paired gateway that sends one of
those refusals after its Target acted lets the caller reuse that payment credential and
presentation once more. Only a gateway this one is paired with can send them.

The presentation the receiving gateway signs for its agent's response, when the Target has a
Workload Binding, names the caller as the user the agent acted for (`userIdentity`, with
`delegated: true`) only when a presentation from one of the connection's issuers proved the
caller's DID (`vp` below), the caller a transit token issued for the request carries (see
[`SOURCE_AUTH.md`](SOURCE_AUTH.md#transit-token)). A payload pseudonym, a DID computed from the
extension's fields, or any other identity the peer named is left out, so the presentation never
attests a delegation the peer only claimed. A `vp` DID is still the peer's word: any paired
gateway's issuer can sign a presentation for any DID.

The `did` field is never a source of identity. A credential extension carrying only a
`did` claim yields nothing, and a `did` field in the raw `agent-identity/v1` extension is
ignored. The identity is instead computed from:

1. The extension's `x-identity` fields.
2. Failing that, when the surface has no identity schema or the gateway has no VC issuer,
   a hash of its `agentIdentity`, `agentId`, `id`, or `agent_id` value.
3. Failing that, a hash of the whole extension with its `did` removed.

A gateway with no VC issuer configured cannot verify presentations at all. It skips them
rather than rejecting them, so a raw identity extension beside one still yields a
payload-derived identity.

The direct A2A path applies the same no-fallback rule to payload identities: once a
presented VP is rejected, a raw `agent-identity/v1` extension beside it yields no identity
either. On that path no audit record is written, and a presentation it cannot verify
because no verifier is configured counts as rejected. A surface-configured
`inbound_identity`, meaning `static`, `from_mtls`, `from_api_key`, or `from_jwt_claim`,
still applies, except on public discovery paths where none is resolved. An inbound
`from_api_key` or `from_jwt_claim` replaces even a verified presentation with the DID the
presented key or token derives, and the caller's own identity credential is dropped from the
request before the Fabric send, so the peer never receives it; an identity binding an upstream
gateway injected stays. On a Fabric send the credential's DID reaches `access_point.inbound_policy`
only; `target.policy` keeps the target agent's card and the request body without the caller's
credential (see [`POLICY.md`](POLICY.md#caller-identity-verification-in-policy-input)).

The fabric receive path does not read an inbound `from_api_key`: there the presentation or
the identity extension in the request body sets the caller.

Policies read how the caller DID was established from
`input.extension_identity.verification` and `input.agent.did_verification`.

| Value | Meaning |
| --- | --- |
| `vp` | Verified presentation from a connection issuer. Fabric path only. |
| `vp_unanchored` | Verified presentation on the direct A2A path, where no authenticated sender vouches for the issuer. |
| `source_auth` | DID bound to this request's authenticated source credential: `from_jwt_claim`, or an API Key Provider key on an inbound `from_api_key` slot. |
| `unverified` | Payload-derived pseudonyms, and surface-configured identities such as `static`, `from_mtls`, a stored-key `from_api_key`, and a plain API Key on an inbound `from_api_key` slot. |

`input.extension_identity.verified` and `input.agent.did_verified` are the boolean
projections: everything but `unverified` is verified.

On the direct HTTP path there is no authenticated sender, so no issuer anchor exists; the verified
issuer is exposed to OPA as `input.identity_binding.issuer_gateway` for a binding presentation and
as `input.agent.identity_issuer_did` for an identity presentation, for policy to decide.

Management API: `GET /v1/gateways/{id}` (`gateways.view`) exposes `issuer_did`,
`issuer_did_source`, and `trusted_issuer_dids`. The rest are `gateways.edit`:
`POST /v1/gateways/{id}/issuer` runs the exchange; `DELETE /v1/gateways/{id}/issuer` forgets the
attested issuer; `POST /v1/gateways/{id}/trusted-issuers` and
`DELETE /v1/gateways/{id}/trusted-issuers/{issuer_did}` manage operator trust.

## Mediator account ACL

Each listener sets its Connection Point's mediator account ACL on every connect
(`mediators::utils::apply_inbound_acl`, chosen by `ws_listener::inbound_acl_for`). A paired
Connection Point (OOB responder or acceptor) admits only its peer: the account is explicit-allow
with anonymous receipt off, and its access list holds exactly the peer's DID. That DID is the secure
DID recorded on the Connection Point at pairing (`acceptor_secure_did` or `inviter_secure_did`),
else the DID on its remote gateway record, because a pairing's gateway record can still carry the
peer's temporary DID when the listener starts; with neither, the account stays open to every
sender and a warning names the Connection Point, so a pairing made before peer DIDs were recorded
keeps working. Every other
Connection Point (an invitation endpoint, a pairing's temporary listener, a legacy one) stays open
to every sender, since it does not serve a single known peer. The mediator's own replies are not
subject to the access list. The two Trust Tasks of an ACL change are serialized per DID. A failed
change is logged and the listener continues; the account check below restores it.

The account update names only the access-list mode and anonymous receipt; every other flag is
left as the mediator stored it. A mediator lets only its administrator change `blocked`, `local`
and the `selfManage*` flags, and refuses a whole update that names one of them at another value.
So on an `explicit_allow` mediator the account needs, from its registration or the mediator's
default ACL, the right to change its own access-list mode and anonymous receipt and the right to
manage its own access list (the Affinidi Portal registers DIDs with `71000`, which carries the
list right). Without them the update is refused with `not_self_manageable`, logged as a warning,
and a peer's messages are refused with `e.p.delivery.refused`.

## DID methods on a local DID domain

A did:web or did:webvh names the host its DID document is served from, the gateway's DID domain
(`did.domain` in `gateway.json`, see [CONFIGURATION_REFERENCE.md](CONFIGURATION_REFERENCE.md)).
A mediator fetches that document to authenticate the DID, so a hosted mediator can't resolve one
minted on a local DID domain. A did:peer carries its keys inside the DID and
works with any mediator ([`did_reach.rs`](../src/gateways/connection_points/did_reach.rs)).
Locality is read from the name alone; nothing is resolved. There are two tiers:

- **Loopback**: `localhost`, a `*.localhost` name, or a loopback or unspecified address, with or
  without a port. Nothing off this machine can fetch from it, so `POST /v1/connection-points`,
  `POST /v1/gateways/connect-via-oob` and `POST /v1/payment-gateways/connect-via-oob` refuse
  `did_method` `web` or `webvh` (the default is `web`) when a mediator the new DIDs sign in to is
  not local: for a Connection Point its mediator, for an acceptance the inviter's mediator and the
  acceptor mediator. The answer is `400` before any DID is minted and before anything is stored,
  a directory mediator's record included:
  `{"code": "did_method_unreachable", "did_method", "did_host", "mediator_host", "message"}`.
  A mediator counts as local when its endpoint is `localhost`, a `*.localhost` name, or a
  loopback, unspecified, private, link-local or unique-local address. On a `localhost` or
  `*.localhost` name a did:web is refused for every mediator, local ones included, with
  `mediator_host` `null`: see [Which scheme a DID is fetched with](#which-scheme-a-did-is-fetched-with).
- **Likely local**: loopback, or a private (RFC 1918), link-local, unique-local (`fc00::/7`),
  shared (`100.64.0.0/10`, e.g. Tailscale) address, or an mDNS `*.local` name. A mediator on the
  same network may still fetch from it, so did:web and did:webvh are never refused here; a new
  Connection Point defaults to did:peer, with a hint. A LAN or Docker host name such as
  `gateway.lan` or `host.docker.internal` counts as public.

`GET /v1/connection-points/did-methods` (`gateways.view`) answers with this gateway's DID domain
and the method a new Connection Point should use. `GET /v1/payment-gateways/did-methods`
(`payment_gateways.view`) gives the same answer to the payment gateway wizard, so a role that may
add payment gateways but not view peer gateways reads it too:

```json
{"did_host": "localhost:8451", "did_host_is_local": true, "did_host_is_loopback": true, "did_web_unresolvable": true, "recommended": "peer"}
```

`did_host_is_local` is the likely-local tier and `did_host_is_loopback` the loopback one;
`did_web_unresolvable` is `true` on a `localhost` or `*.localhost` name, where the wizards disable
did:web whatever the mediator;
`recommended` is `peer` when `did_host_is_local`, else `web`. The dashboard's pairing wizards
start on `recommended`. Every mediator in `GET /v1/mediators`, `GET /v1/mediators/{id}` and
`GET /v1/mediators/compatible` carries `endpoint_is_local`, by the mediator rule above applied to
its HTTP endpoint; `false` when the endpoint can't be resolved from its DID or document. A
mediator directory entry has no document of its own, so its `endpoint_is_local` comes from the
document of the provided record a Connection Point on that entry reuses, else from the entry's DID.

### Which scheme a DID is fetched with

Other gateways and mediators fetch this gateway's DIDs, its own identity DID included, which
signs the issuer attestation every pairing checks:

| DID domain host | did:webvh | did:web |
|---|---|---|
| `localhost`, `*.localhost` | `http` | `https` |
| Any other host name: `*.local`, VPC or LAN names, public domains | `https` | `https` |
| An IP address (`127.0.0.1`, `192.168.1.2`, `::1`) | refused | `https` |

`did.domain` names one port, so on a `localhost` name it can't serve both. The gateway's identity
DID is a did:webvh, so on startup a `localhost` or `*.localhost` DID domain is moved to the HTTP
listener on that host (HTTPS only when no inbound HTTP external URL names it), and a did:web there
is refused, as above. A did:webvh or did:peer works.

A did:webvh can't be on an IP address at all, so `did.domain` must be a host name for the
gateway's own DID to resolve; the gateway warns on startup when it is an IP address.

On any other host name, did:webvh and did:web are both fetched over `https`, so `did.domain` must name
an HTTPS listener, or a proxy in front of the gateway, with a certificate the other gateways
trust (resolvers check it against the operating system's trust store). In a private network
that's a name in your network's DNS with a certificate from a public CA for a domain you own, or
from a private CA every peer trusts. The other gateways also need `[did_cache] allow_private_hosts` to fetch from a
private host at all.

On startup the gateway warns when its DID domain is local and no inbound listener's
`external_urls` serves that scheme on that port. It also warns when its stored identity DID is on
another `localhost` port than `did.domain`, as one created before this rule is: other gateways
can't resolve it. To move it:

1. Stop the gateway.
2. In its `vc_keys` storage, move only the identity files aside: `issuer_config.json`,
   `x25519_key.json` and `p256_key.json` and any `.enc` copies of them, `did.json` and
   `did.jsonl`. Leave everything else in place: `vta_auth/` (trust-agent auth DIDs),
   `vta-issuer/` (hosted issuer DID logs) and the other keys.
3. Start the gateway. It creates a new DID on `did.domain`. Pair it again.

The other DIDs the gateway created before the move are on the old port too, and it keeps using
them. That port is its HTTPS listener and peers fetch a localhost did:webvh over HTTP, so they
can't resolve them:

- **The appliance's trust-agent auth DID** (`vta_auth/did.jsonl`): if the trust agent must
  resolve it, move that one file aside as well. The gateway creates a new one on `did.domain`
  with the same control key on its next start; grant it in the trust agent.
- **A managed trust-agent connection's auth DID** (`vta_auth/connections/<id>/`): leave it in
  place, since key rotation reads it. Re-create the connection to give it a DID on `did.domain`,
  and grant that in the trust agent.
- **A hosted issuer DID** (`vta-issuer/`): leave it in place. The context keeps it, so its
  credentials still name it. Re-create the context to issue from a DID on `did.domain`.

## Moving a connection to ML-KEM key agreement

`did.key_agreement_algorithm` only shapes new identities. An existing remote gateway's
connection points move with `POST /v1/gateways/{id}/didcomm/ml-kem` (`gateways.edit`; active
node only), in
[`key_agreement_upgrade.rs`](../src/gateways/connection_points/key_agreement_upgrade.rs). For
each connection point on did:web or did:webvh it publishes an ML-KEM-1024 and an ML-KEM-768 key
under `keyAgreement`, after the classical keys, and puts the `pq-hybrid` profile first in its
DIDComm service: a did:webvh gets a new log version signed by its update key (`#key-1`) and a
refreshed did:web form, a did:web a new `did.json`. The method is the one of the connection point's DID, not the one its
record stores, so a did:webvh stored as `web` still gets its log version; the connection point an
acceptor creates stores the method of its DID. The secrets are stored encrypted beside the
others, then the listener restarts to load them. A connection point already publishing
an ML-KEM key, ML-KEM-768 alone (`mlkem768`) included, is `unchanged`, and a
second request never adds keys twice. A failure leaves that document and its keys as they were and
is reported in its `error`, a short fixed message (the details are in the gateway log); the others
still move. A connection point that moved is `upgraded`; its DID is dropped from this gateway's DID
cache, its downgrade grace starts (see [Downgrade detection](#downgrade-detection)) and its
listener restarts to load the keys. A listener that does not restart is reported in
`restart_error`: the document already advertises the ML-KEM keys, but until the gateway restarts
that listener cannot open messages sent to them. Sending the request again repairs that: a
connection point that is `unchanged` whose running listener holds no ML-KEM keys gets the same
follow-up (grace start, only if none is recorded, DID cache drop, listener restart), and the
update runs to its end even when the client disconnects. A did:webvh whose new log version
was appended but whose did:web form or DID log storage could not be updated is reported in
`publish_error`: the outcome is still `upgraded`, and peers reading the did:web form or the log
storage see classical keys until they are refreshed. Sending the update again (the same
`POST /v1/gateways/{id}/didcomm/ml-kem`) republishes those
copies from the log (the did:web form when it publishes no ML-KEM key, the log storage when it
holds fewer entries than the log) and answers `unchanged` with a `publish_error` while one still
cannot be written. If the downgrade grace start could not be saved, `grace_error` says so: peers
whose caches still hold the earlier document may be taken for downgrades. Classical keys stay, so
peers keep working meanwhile.

The request answers `400` for this gateway's own record, `404` for an unknown gateway, `403`
outside the token's scope, `503` on a Standby node (or without a connection point store) and `422`
for a gateway without connection points. When every connection point it tried failed it answers
`409` if all were busy with another update and `500` otherwise, with the same body, so a client
reads each point's `error`.

ML-KEM is not yet supported for did:peer and did:key connection points; connecting with a
did:webvh domain is the way to get it today. A gateway with only those answers `422`. On a gateway
with other connection points they are listed in the result with the outcome `unsupported` and no
`error`, and do not make the request fail; the dashboard shows a note for them, not an error.

`GET /v1/gateways` and `GET /v1/gateways/{id}` carry `didcomm_key_agreement` on a remote
gateway with connection points: `classical` while any of them can still move,
`needs_webvh_domain` (ML-KEM not yet supported there) while any is on did:peer or did:key and none
is classical, `post_quantum` once all publish an ML-KEM key.

Peers read the new keys from their DID resolver caches. A gateway with peer document refresh (see
[DIDComm listener](#didcomm-listener)) re-resolves the document on the first post-quantum message
this gateway sends it after the update, so it switches within a round trip. An older gateway waits
for its caches to expire: its connection point listeners keep a document for
`did_cache.ttl_seconds`, 86400 by default, its shared resolver for an hour. A mediator takes up to 5
minutes. Until then a peer encrypts to the classical keys, and one whose caches disagree mixes
post-quantum and classical messages.

So for `peer_cache_seconds` after the update (in the answer: the longer of a day and this gateway's
`did_cache.ttl_seconds`), a classical message to that connection point is not a DIDComm downgrade:
it is neither alerted nor refused under `did.refuse_didcomm_downgrade`, and not counted. The update
time is stored with the peer envelope records, so the grace outlasts a restart. An older peer that
sets a longer `did_cache.ttl_seconds` than this gateway can still be taken for a downgrade after it.
During the grace, classical messages to the updated identity are not checked from any peer,
including peers that already sent post-quantum messages, because a peer whose DID caches disagree
sends both.

## Pausing for mediator access

A mediator in `explicit_allow` mode refuses every DID its administrator has not added, and the
gateway cannot tell from any record whether a mediator works that way. So creating a Connection
Point and adding a gateway can each stop after minting their DIDs and before their first mediator
call, show the DIDs, and continue when the operator says they are allowed. The API pauses only
when the request sets `await_mediator_access: true`, and otherwise behaves as without it
([`mediator_access.rs`](../src/gateways/mediator_access.rs)). The dashboard always asks for the
pause, then continues at once, and shows the DIDs only when the mediator refuses one; on a
mediator that admits them, pairing looks as it did before.

| Step | Mints | Continued by |
| --- | --- | --- |
| `POST /v1/connection-points` | The Connection Point DID and the permanent DID it reserves for the paired gateway (`reserved_permanent`) | `POST /v1/connection-points/{id}/continue`: opens the inbox, creates the invitation, starts the listener |
| `POST /v1/gateways/connect-via-oob` | The temporary DID for the handshake and the permanent DID for the pairing | `POST /v1/gateways/{id}/continue`: sends the connection-setup and leaves the gateway `pending` |

A paused Connection Point is stored with `awaiting_mediator_access: true`, no invitation and no
listener. A paused acceptance is a gateway with status `awaiting-mediator-access` and a temporary
Connection Point that keeps the invitation, its secret and the reserved permanent DID. It is a
System Connection Point, so the by-id Connection Point routes (get, use, update,
exposed-surfaces, reconnect, mediator-access and continue) answer `404` for it, as the lists
leave it out.
Both keep their keys and state on disk, survive a restart, and last until the invitation expires: the
Connection Point's own expiry, and for an acceptance the invitation's `expires_time`, capped at
seven days, or seven days without one. The startup cleanup of orphaned key directories keeps the
keys of a permanent DID minted ahead of the pairing, a reservation or an acceptance's
`secure_cp_id`, while a stored Connection Point names it; while a stored Connection Point cannot
be read, it removes none. The permanent record is stored only while the Connection Point that
reserved it still is, so deleting that point during the pairing fails the pairing rather than leave
the record without keys. The same expiry
bounds an acceptance's wait for approval, with or without the pause: a `pending` acceptance whose
temporary Connection Point is unexpired survives a restart, and its listener is started again. The
startup pass re-reads each Connection Point before it starts the listener, so a pairing that
finishes during that pass leaves no listener on its deleted temporary Connection Point. A
restart removes a paused gateway whose invitation has expired, and a `pending` one with no
unexpired temporary Connection Point; while any stored Connection Point cannot be read, both are
kept. Use, edit and exposed-surfaces changes of a
paused Connection Point wait for its Continue, as a delete does. `GET …/{id}/mediator-access`
returns the DIDs of a pause again: their role (`connection_point`, `temporary`, `permanent`), the
mediator that must admit each (an acceptance also names each one's mediator, since with mediator
federation its permanent DID sits on its own), and the expiry. Once the invitation has expired,
Continue answers `410` on both routes. The expired pause, its row on Connections, and its keys stay
until the next restart removes it, or until it is deleted; the dashboard shows such a Connection
Point as `EXPIRED` and offers no **Continue**. An acceptance made shortly before its invitation
expires waits only until that expiry, since approval needs the invitation, which the inviter's
expiry sweep deletes.

Continue authenticates every DID and reads its own mediator account first. While the mediator
refuses one (`403`, which a live `explicit_allow` mediator returns from `/authenticate/challenge`,
or an ACL denial) it answers `409` with `code: mediator_access_refused` and the refused DID's `role`
and `did`, and the pause stays. A `403` whose problem report is the mediator's unpack failure
(a JSON answer whose problem code is `e.p.message.unpack`: the mediator sends `errorCodeStr` `DIDCommProblemReport` with the report, and its `code`, as JSON text in `message`) for a sender key it could not get is not a
refusal: the mediator can't fetch the DID's document (see [DID methods on a local DID domain](#did-methods-on-a-local-did-domain)),
so Continue answers `502` "The mediator can't resolve <did>: it can't fetch this DID's document.",
adding the did:peer advice for a did:web or did:webvh when the gateway's DID domain is likely
local, and otherwise asking to check that the DID's host is reachable from the mediator. Any other failure, a socket
timeout included, answers `502`: it says nothing about admission. Continuing twice is serialised, a delete of the same record waits for it
(also for the writes after the connection-setup when the request is cancelled), and a pairing that already went on is returned as it is. An acceptance whose connection-setup was
sent but whose result was not fully stored (`pending` with its point still flagged) is finished by
the next Continue without sending again. Only the pairing flow sets or clears
`awaiting-mediator-access`: a gateway edit that sets it, or changes it on a paused gateway, is
refused with `400`, and the dashboard keeps **Gateway Enabled** locked while a gateway is paused. The inviter's connection-setup and approval use the
reserved permanent DID and mint none, so once both gateways continued, every DID of the pairing is
already admitted when approval completes it. A Connection Point created without the pause reserves
nothing and mints its permanent DID at approval as before.

## Runtime health behavior

After a Gateway Ping timeout, the Gateway checks its mediator account. It reauthenticates and
reregisters if the account has disappeared, or re-applies the Connection Point's ACL when the
account remains but its access-list mode is not the one that ACL sets (explicit-allow for a paired
Connection Point, explicit-deny for an open one).

Every connected Connection Point also runs this check on its own account every 30 seconds. A
mediator can lose accounts while the connections stay open, for example when its store is flushed
or fails over. It recreates an account only when that account sends, and refuses delivery to a
missing account with `e.p.delivery.refused`. Without the periodic check, a gateway that only
receives would stay unreachable.

A mediator says the account is gone in one of two ways, and both are recognised: the
`account.not_found` problem report of a mediator before v0.52, and the `trust-task-error` document
every later one answers with, under the code `messaging/account/get` declares for it. Another
task's `unknownAccount` is left alone, since it may be about a peer's account rather than this
one's.

Four Connection Points are checked at a time, so one slow mediator does not hold up the others.
Each probe waits up to 5 seconds, a restart up to 20 seconds, and re-applying an ACL up to
10 seconds; a repair that fails is tried again at the next check and logged at `warn`. A probe the
mediator answered, even with a refusal, changes nothing: the socket still carries traffic. A probe
it did not answer at all is the case a lost account produces, because a mediator that no longer
holds the account has nowhere to deliver its own answer either, so the second unanswered probe in
a row restarts the Connection Point, and then the fourth, eighth and so on, backing off while the
mediator stays silent. Only the Connection Points whose probe went unanswered are re-probed after
5 seconds, and every Connection Point is still visited at least every 30 seconds, so a mediator
that never answers for one of them cannot keep the others from being checked. A listener that is
not connected — one still re-authenticating after a restart, say — is not probed at all, and that
pass neither counts against it nor clears what it has counted. A Connection Point stopped or
removed while it is being checked is not started again.

When the appliance is Standby, fabric and trust listeners are inactive and the node reports not
ready. Periodic cache refresh keeps supported cached stores current on a Standby node.

## Peer exposure

Each Remote gateway record carries an exposure mode that decides which local surfaces that peer
reaches over Fabric ([`Gateway::exposes_surface`](../src/gateways/types.rs)):

| `exposure_mode` | The peer reaches |
| --- | --- |
| `none` | No surface. Every newly paired peer starts here, on every pairing path, including the inbound handshake. |
| `list` | Only the surface ids in `exposed_channels`. An empty list reaches nothing. |
| `all` | Every active surface. |

The same check applies to buffered `forward-request` traffic, framed-stream Opens, and the
`get-channels` capability query, which lists only the surfaces the sender may reach. The tenant rule
applies on top of every mode.

A payment gateway (`role: payment`) is created with `none`, and turning a peer into one, by hand
or by the startup migration, sets `none`; its exposure cannot be changed afterwards, because `/v1/gateways/{id}/exposed-surfaces`
does not act on payment gateways. The `gateway-info` query
(`https://affinidi.com/atm/client-actions/gateway-info`) asks agent-pay for its summary; this
gateway, not being a payment gateway, answers one with `{"info": null}`.

Records written before the mode existed have no `exposure_mode`. On boot,
[`migrate_exposure_modes`](../src/gateways/filesystem.rs) persists `all` for a record with an empty
list (its earlier meaning) and `list` for a record with a non-empty one, so existing peers keep their
access. On this version, until a record is migrated, it is read with that same earlier meaning,
never with more access.

Upgrade every node that shares gateway storage, such as both nodes of an active/standby pair,
before failing back to a node on an earlier version, and do not pair peers or change exposure
until every node runs a version with exposure modes. An earlier version ignores `exposure_mode`.
It reads a record with mode `none` and an empty list as every surface, and drops the mode when
it saves the record, including a background update, so the peer then reaches every surface on
the new version too. If a node on an earlier version ran after the upgrade, check each Remote
record's `exposure_mode` and set it again.

Set the mode with `PUT /v1/gateways/{id}/exposed-surfaces` (`gateways.edit`), body
`{"exposure_mode": "list", "exposed_channels": ["surface-id"]}`. The list is stored only in `list`
mode. A body without `exposure_mode` selects `list` for a non-empty list and `none` for an empty
one, so an empty list never means every surface. On a gateway that is not Remote, such as the
self gateway, the request is refused with 400. The dashboard sets it on the **Publishing** tab of
a remote gateway.

### Revoking access ends running streams

A change that narrows a peer's access also ends the framed streams it no longer allows on this
node ([`Revocation`](../src/proxy/fabric_stream/mod.rs)). They end the way a replaced listener ends
its streams: each side is told `unavailable`, and the caller's response ends with an error.

| Change | Streams that end |
| --- | --- |
| The peer's status leaves `active`, or its record is removed | Every stream with the peer, opened by either side |
| The peer's exposure no longer admits a surface (`none`, or a list without it) | The streams the peer opened here to that surface |
| A Connection Point is disabled or removed | Every stream it carries |
| A Connection Point's exposure list no longer admits a surface | The streams opened here through it to that surface |

When the streams end depends on where the change comes from:

- A write through this node's gateway or Connection Point store ends them at once. Only a change
  that narrows access does: a widened or reordered exposure list ends nothing.
- A change this node did not write ends them when its cache picks the change up: another node's
  write, read by the periodic cache refresh (`cache_refresh_interval_secs`) or by the refresh on
  promotion. The running streams are then checked against the stored records, and those the records
  no longer admit end.
- A write that cannot read the record it replaces checks the running streams against the stored
  records the same way.

Configuration reload does not re-read gateway or Connection Point records, and a backup restore
restarts the gateway, which ends every stream.

Streams of other peers, surfaces and Connection Points keep running. An Open admitted while a
revocation runs is refused, so it cannot outlive the change. Admission reads the Connection Point's
current record rather than the one its listener started with, so a disabled Connection Point admits
no new stream.

## Fabric receive pipeline

[`process_forward_request`](../src/gateways/connection_points/message_processor.rs) handles a G2G
request received by the destination gateway:

1. Decrypt and authenticate the DIDComm envelope.
2. Authorize the sender and admit the envelope once. The sender's Connection Point DID must belong
   to an active paired Remote gateway record that exposes the requested surface (403 otherwise).
   See [Peer exposure](#peer-exposure). Tenancy narrows that further: an appliance-wide peer, which
   includes every peer that arrived through the inbound handshake, may reach every surface its mode
   allows, while a tenant-owned peer reaches only surfaces of its own tenant and appliance-wide
   surfaces, whatever its exposure mode says
   ([`fabric_peer_may_reach_surface`](../src/gateways/connection_points/message_processor.rs)). A
   framed stream Open checks the same peer exposure and tenant rule, and also the receiving
   Connection Point's exposure list. A refused Open is answered with the `unavailable` stream error
   code, which 1.0.0 senders can parse, so a modern MCP caller sees `502` rather than `403`. The
   envelope is then checked by
   [`envelope_replay.rs`](../src/gateways/connection_points/envelope_replay.rs): its DIDComm
   `expires_time` must be present, in the future and at most one hour ahead, its `created_time`
   (when present) at most 120 s in the future, and its `(sender DID, message id)` pair not processed
   before. An undated envelope, or one dated too far ahead, is refused with 403 and an expired one
   with 504, before surface lookup, source authentication, policy, payment or dispatch. A
   re-delivered envelope is dropped without a reply: the mediator re-delivers a message that was not
   deleted after dispatch, and a reply threaded to the original id would displace the real response
   at the sender. The seen set holds a SHA-256 digest per pair in memory until the envelope's
   `expires_time`; expired entries are swept during admission, at most once a minute. It is exported
   as the `agent_gateway_fabric_envelope_seen_entries` gauge, which counts entries not yet swept.
   An admitted envelope is also recorded, until the same instant, in the gateway's
   [single-use store](CONFIGURATION_REFERENCE.md#single-use-store), so a replay is still refused
   after a restart and, with the `dynamodb` backend, on another node. An envelope the store cannot
   record is refused, never processed unguarded: a `forward-request` is answered `503`, and the
   error is logged. A dispatch aborted before it answers, such as by a reconnect, forgets its
   envelope in memory at once and in the store in the background, so the mediator's redelivery is
   processed; the redelivery's admission waits for that forget. On
   the sending side the envelope lifetime is capped at 3480 s (`sent_envelope_lifetime_secs`)
   whatever the request timeout says (see [Fabric envelope
   lifetime](CONFIGURATION_RELOAD.md#fabric-envelope-lifetime)), leaving 120 s of clock skew below the
   receiver's cap; the caller deadline (`deadline_ms`) keeps the full timeout.
3. Read the hop count (`X-Gateway-Fabric-Hops`) and remove it, and every `X-Transit-Token` the peer
   sent, from the request, buffered or framed. A count that is not one integer from 1 to 255 is
   refused with `400`, and one above the limit with `508`, before surface lookup. A framed stream
   resolves its surface and variant when it opens, so one to a surface or variant that is not
   available is refused for that before its hop count is read; see
   [Chains across gateways](#chains-across-gateways).
4. Resolve the destination surface from the legacy wire field `channel_id`.
5. Run the destination surface's configured source authentication and MCP request-boundary
   validation. DIDComm authentication proves the sending Gateway; source authentication separately
   evaluates caller evidence presented to the destination surface. On an MCP surface that
   publishes protected resource metadata, a missing or refused token for its JWT Bearer method
   is answered here with a `401` before policy, without `resource_metadata`, and a failed
   credential of another method with a plain `401`: the sending Gateway strips the caller's
   own `Authorization` header, so only a credential it injects, issued for this surface's
   resource, can pass. A buffered `ForwardResponse` refusing one credential read from a header
   names that header in the envelope field `caller_refusal`, beside `status`, `headers`, `body`
   and `error`, never in the body; a framed stream carries no such field. The sending gateway
   answers its caller `500 target_auth_rejected` when that header is the one its own Target
   credential went in, and drops the field either way (see [`SOURCE_AUTH.md`](SOURCE_AUTH.md)). A
   receiving gateway that relays another peer's answer builds its own `ForwardResponse`, so a
   `caller_refusal` never crosses more than one hop. There is no A2A counterpart:
   `A2A-Version` is negotiated and A2A requests are validated on the sending gateway, not here
   (see below).
6. Build policy input containing the authenticated sending Gateway and any source-auth result. An
   identity presentation is attributed to the caller only when its issuer is one of the sending
   connection's issuers (see [Peer issuer DIDs](#peer-issuer-dids)).
7. Run Gateway policy, caller identity extraction, the [gateway caller
   rule](POLICY.md#gateway-caller-rule), MCP per-tool policy, Trust Check, surface policy, and MCP
   tool gating in that order where configured. The sending gateway of a `fabric://` Target runs
   its own gateway caller rule on its caller before the request crosses Fabric.
8. Take the payment of a chargeable request through agent-pay, last, once every refusal that does
   not depend on payment has been made. Then forward to the local surface Target. When the surface
   has Transit Points and the Target is an HTTP or HTTPS URL, the request carries a transit token
   this gateway issued for it, naming the peer, the hop count and, when step 5 verified one, the
   caller the surface's own source authentication verified, so the agent can call its own Transit
   Points (see [`SOURCE_AUTH.md`](SOURCE_AUTH.md#transit-token)). A public discovery `GET` of the
   surface, such as an agent card fetch, carries none, nor does a request relayed to an MCP Target
   over the legacy HTTP+SSE transport. That is the token handed to this surface's Target; a
   discovery read the agent sends through one of its own Transit Points still needs its own
   token (see [Chains across gateways](#chains-across-gateways)). The surface's `target.auth` goes
   only with a request whose caller was vetted, and with the gateway's own agent card fetch, which
   follows the [direct path's rules](#agent-card-fetch-over-fabric); any other discovery read gets
   none (see
   [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#target-authentication-from-a-credential-provider)).
   The Target's answer travels back as text, so the request, a framed stream's included, asks
   for an uncompressed one (`Accept-Encoding: identity`) in place of whatever the sender accepts;
   a buffered answer compressed all the same is refused with `502` rather than carried corrupted.
   The sending gateway also sends `Accept-Encoding: identity` on every buffered forward and card
   read, from an Access Point's `fabric://` Target and from a Transit Point alike, so a receiving
   gateway without this check still gets an uncompressed answer.
9. Apply response processing, including MCP tool-list filtering when configured, then the response
   policy of the surface variant serving the request, before packaging the DIDComm response (see
   [`POLICY.md`](POLICY.md)). An answer the response policy refuses is not delivered, so the
   payment agent-pay holds for it is voided rather than captured.

The sending and receiving gateways enforce their own policies independently. For MCP surfaces, tool
gating on each side composes: a tool hidden or denied by either surface remains unavailable. The
same holds for response policies: the answer meets the receiving surface's, then the sending
surface's. The receiving surface settles a payment it took on its own delivery, so a refusal by
the sending surface's response policy does not void a payment the receiving surface already
captured. The sending surface checks every body of a buffered answer it relays, including the
peer's `402`s and its answers marked with an `error` field, and the error it writes itself with
the peer's `error` text; on a modern MCP response it checks the complete result only, as on every
other path. A policy that denies by default must allow the peer answers its callers need, such
as a `402` payment challenge or a `429`. See [`POLICY.md`](POLICY.md).

Fabric finds the destination surface by id, never by its Access Point route, but a surface reached
only over Fabric, or used only for its Transit Points, still needs a route a surface prefix serves:
the admin API refuses to save a new or changed route that none serves (see `channels` in
[`CONFIGURATION_REFERENCE.md`](CONFIGURATION_REFERENCE.md)). Moving the route changes nothing a peer
calls, but it moves the default paths of the surface's Transit Points, which follow the route.

### Agent card fetch over Fabric

On a surface with `target.auth`, the receiving gateway fetches the local Target's agent card with
the [direct path](PROTOCOLS.md#agent-card-fetch)'s header, body and failure rules. Only a `GET` whose
path is exactly `/.well-known/agent-card.json` or the surface's configured card location, the paths
a sending gateway's card fetch asks for, is a card fetch
([`is_fabric_card_fetch`](../src/proxy/handler.rs)). That fetch is the gateway's own request: a `GET` with no body, sent to the card path under the Target endpoint (or
the configured location on the Target's origin), carrying `target.auth`, the gateway's own
`Accept-Encoding: identity` and, from the peer, only `Accept`, `Accept-Language` and `User-Agent`.
The peer's `Authorization`, `Cookie`, other headers
and body are dropped, and the fetch carries no caller's material: no delegated credential from
`outbound_credentials` (so it never answers `consent_required`), no
[caller key](CREDENTIAL_DELEGATION.md#caller-keys), even for a caller whose JWT the surface verified
at a configured card location, no transit token, even at a configured card location, and no
`X-Gateway-Trace-Id`.

The Target's answer to that fetch reaches the peer with only `Content-Type`, `Content-Language`,
`Cache-Control`, `ETag`, `Last-Modified` and `Vary`, so a session cookie or authentication header
the Target sets for the credential stays on the receiving gateway, and a card is processed as an
agent card response. The client does not follow redirects: a 3xx answers the peer `502` "Upstream
redirected", as on the direct path, without the Target's `Location`. Any other non-2xx answer
reaches the peer as its status with the body "Upstream error: <status>", so nothing the Target says
about the credential reaches the peer.

Without `target.auth` none of these rules apply: the card fetch is forwarded as the peer sent it,
body included, with the header rules of any other forwarded request, and the Target's answer is
relayed as for any other request. A Target redirect is relayed with its status, so the sending
gateway's caller gets that 3xx status with the body "Upstream error: <status>" and no `Location`.

Every other public read skips caller authentication and is forwarded without the credential:
another discovery path such as `/discovery` or `/.well-known/ucp`, a `HEAD` of the card path, the
legacy `/.well-known/agent.json`, and a card path with a query, dot segments or percent-escapes.
Without a configured card location it is forwarded as the peer sent it. On a surface with a
configured card location, every `GET` or `HEAD` of a discovery path is sent to that location on the
Target's origin, still without the credential. A card path in another case, such as
`/.well-known/Agent-Card.json`, is not a public read, because the discovery path match is
case-sensitive: it is a caller's request, source authentication runs on it, and it carries the
credential when the caller authenticated. A credential that cannot be resolved under
`target.auth.fallback: reject` answers `500 target_auth_misconfigured` or `503
target_auth_unavailable` with the detail "Target authentication failed", as the direct path and
the MCP proxy path do (see [When a Target credential cannot be
obtained](CREDENTIAL_DELEGATION.md#when-a-target-credential-cannot-be-obtained)).

The sending gateway's agent card route gives its caller the same answer: a peer's Target
authentication refusal, whose `reason` is one of the gateway's own and matches its status, is
answered with that status, the detail "Target authentication failed" and that `reason`; a peer's
`502` whose detail is exactly "Target authentication failed" (from a gateway that sends no
`reason`) or "Upstream redirected" is answered with that text; and any other refusal with its
status and "Upstream error: <status>", never the peer's words. The sending gateway asks for `/.well-known/agent-card.json`, or
the configured card location of its own surface, so give both surfaces the same `agent_card_path`:
a location only the sending gateway configures is not a card fetch at the receiving gateway and
gets no `target.auth`.

Two things differ from the direct path:

- The direct path answers a request of any method to `/.well-known/agent-card.json` or the legacy
  `/.well-known/agent.json` with its card fetch. Over Fabric only a `GET` of
  `/.well-known/agent-card.json` or the configured card location is the card fetch; any other read
  of a card path is a public read without `target.auth`, or a caller's request as described above.
- Over Fabric a `GET` at the configured card location is the card fetch: the gateway sends it as
  its own request with `target.auth` and returns the card. When that location is not a public
  discovery path, such as `/cards/me`, source authentication still runs on it first. A caller who
  failed source authentication gets the card on a public Access Point (`access_point.public: true`),
  which hands failed callers to policy. Every other Access Point answers `401`: a closed one, a
  legacy one stored without `public`, and a public one whose inbound identity is `from_jwt_claim`
  or whose `caller_authentication.on_failure` is `reject`. The sending gateway's own card fetch
  carries no caller credential, so on such a surface it gets `401` at the configured location.

The card read for the receiving gateway's policy input also presents `target.auth` as the gateway,
resolving it from the gateway's secrets store rather than opening one per request, and drops a
provider token the Target refuses as `invalid_token`, as the forward does. Under
`target.auth.fallback: passthrough` a credential that cannot be resolved reads the card without it.
A Target that is not an `http(s)` URL, such as a `proxy://` MCP proxy, has no card to read, so no
credential is resolved for it. On a surface with `target.auth` the card is read only from a URL
the forward would send that credential to
([`is_target_credential_destination`](../src/proxy/paths.rs)): a path under the Target endpoint,
or the configured card location on the Target's origin; any other URL yields no card and is not
asked.
The outcome, card or none, is cached per surface and `target.auth` (so a variant with its own
`target.auth` reads its own card) for 60 seconds (10 seconds for none) and cleared on
configuration reload or a surface save; see
[`POLICY.md`](POLICY.md#other-pinned-egress-sinks).

### Modern MCP activation

Modern MCP (`2026-07-28`) is active on every MCP surface and crosses Fabric only
as framed streams, which any active MCP surface on the receiving gateway serves.
Pair single-tenant or trusted deployments first, and do not pair a
multi-tenant or internet-facing gateway: some gateway-wide tables and signals
are shared across tenants and peers (appliance-wide access changes still end
every subscription), and apart from the per-peer and per-tenant shares of the capability offer and
probe tables and of the Open replay table, the limits are per caller, per peer or per surface. The
shares apply once a table is half full, and a peer whose Remote gateway record has no tenant counts
against no tenant's share; see [how the shares apply](MCP_METADATA.md#framed-fabric-limits).
Framed streams are capped at 8 per peer and 16 per surface,
with listens counted apart from request streams under their own caps of the same size, so a partner's
long-lived listens do not use up its request slots. One peer can therefore hold 16 inbound streams and
one surface 32; only the total of 128 counts both. Past a cap on either gateway the caller gets `429`
with `Retry-After: 5`; the receiving gateway refuses with `capacity_reached`. The full list of limits is in
[Framed Fabric limits](MCP_METADATA.md#framed-fabric-limits). A buffered `ForwardRequest` receiver
does not recheck the caller's browser Origin against its own `mcp_http.allowed_origins`; it trusts
the paired sending gateway's check, as it trusts that peer for every other forwarded header. The
exception is the caller-info and `did:webvh` identity headers (`x-caller-did`,
`x-caller-identity-source`, `x-caller-dna-uai`, `x-gateway-did`, `x-did-identity`,
`x-did-signed-identity`) and the caller key family (`x-caller-key` and every name starting
`x-caller-key-`): the receiving gateway drops every copy the peer sent, so the agent
behind it never takes a peer's value for one. A receiving surface with `caller_key` derives its
own key for a JWT it verified on the request. That token is usually not the one the caller sent
the first gateway, and the key is bound to the token's issuer and how it was verified, so the
same user gets a different key through a peer than directly; see
[Caller keys](CREDENTIAL_DELEGATION.md#caller-keys).

### Which variant serves a request over Fabric

Each gateway picks its own surface variant. The sending gateway serves a request with the variant
its URL names (`/route$beta`), else its default variant, else its base surface, and records that
one. The URL's `$alias` stays on the sending gateway: it names a variant of the sending surface,
not of the peer's.

The receiving gateway serves the request with its own default variant, else its base surface,
unless the sending route's `fabric://` Target pins one of its variants:
`fabric://<gateway>/<surface>$<alias>`. A pinned alias is sent with the request, as
`active_variant_alias` (and `virtual_channel_alias`) on a buffered `ForwardRequest` and as the
`variant_alias` of a framed stream's `Open`, and the receiving gateway serves and records that
variant. This applies to an Access Point's Target and to a Transit Point's endpoint alike. To send
one variant of the sending surface to a particular peer variant, override that variant's Target
with the pinned URL. A pinned alias the receiving surface doesn't have, or has disabled, is refused
there (`unknown_variant` or `variant_disabled`); the sending gateway passes the `404` on to its
caller on a `ForwardRequest`, and answers `502` when a stream's `Open` is refused.

### Delegated credentials over Fabric

A sending surface's `outbound_credentials` reach a `fabric://` peer only when the route to that
peer opts in with `fabric_delegated_credentials: true`: on the Target for Access Point traffic, or
on the Transit Point for agent-initiated traffic. The setting is off by default, including on
surfaces saved before it existed, and no migration turns it on. With it off, the sending gateway
still strips the caller's own token and sends the peer no delegated credential, whatever the
request's protocol or MCP revision.

With it on, the access token crosses as it would to a local destination, injected as the
binding's `inject_as` says (a header or a `_meta` field); the refresh token never crosses. On the
Target, only modern (`2026-07-28`) MCP requests carry it: the sending gateway strips the caller's
own token, applies the delegated credential, and sends it inside the authcrypt framed stream.
Legacy MCP and A2A Access Point requests never carry it. On a Transit Point the setting applies to
every protocol: modern MCP requests, legacy MCP `_meta` injection, and header injection on any
request, including A2A. The receiving gateway, and its Target, can use that access token until it
expires. When the receiving gateway forwards the request to its Target it logs the name of each
forwarded header, never its value, so a delegated credential stays out of the logs whatever header
carries it. A Transit Point's legacy `forward-request` names, in `delegated_meta_fields`, the
`_meta` fields its delegated credentials went into, every one of them and the empty name `""`
among them; the receiving gateway posts such a request only to a Legacy SSE session endpoint
under its Target base path and leaves those fields out of its traffic mirror, as it does for its
own bindings' fields (see [Target base path](CREDENTIAL_DELEGATION.md#target-base-path)). A list
the receiving gateway cannot read whole (not an array, an entry that is not a string, or more
than 256 entries) is never cut short: every `_meta` field of the request is then held as
carrying a delegated credential, so the Legacy SSE session endpoint is checked and the mirror
gets no `_meta` at all. It also names, in `delegated_header_names`, the headers its delegated
credentials went in, read by the same rules. A request whose sender names any `_meta` field or
header, or lists either in a way the receiving gateway cannot read whole, is held to the Target
base path whatever path it reads: a card read routed to a configured agent card location outside
the base path is refused with `400 target_path_refused`, though a card read without them is
served from that location. A `2026-07-28` MCP call crosses Fabric as a framed stream, whose `Open`
names neither list, so the receiving gateway cannot see what its sender injected: every request it
carries is held as carrying a delegated credential for the base path check, as an unreadable list
is. An HTTP(S) Target's request URL, or the REST URL a tool call to an MCP proxy (`proxy://`) Target
builds from its path arguments, outside the base path is refused with `400 target_path_refused` and
recorded before the Target is called. The stream format is unchanged. That rule applies to that
check only, not to the traffic mirror, the Legacy SSE fallback or a card read. A sender that does
not name them is held only to the receiving surface's own bindings.

The setting applies to one route only. Another `fabric://` Target or Transit Point on the same
gateway sends no delegated credential unless it opts in too. A Transit Point on a surface without
`outbound_credentials` uses only its own `transit_credentials`, never another Transit Point's. A
Target variant can override the setting, a variant's `transit.points` override sets it for that
variant's Transit Points, and a complete (`complete: true`) variant's Target override that omits
it turns it off. A legacy request whose Transit Point variant fails to resolve carries no delegated
credential.

When the setting keeps bindings from a peer, the sending gateway logs `Delegated credentials
withheld from Fabric peer` at debug level under the `credential_delegation` target, with
`surface_id`, `route` (the Target endpoint or Transit Point alias) and
`reason = "fabric_delegated_credentials=false"`. It never logs credential values. Turn it on only
for peers you would trust with those tokens. In the dashboard it is the **Send delegated
credentials over Fabric** switch on the Managed Agent or Transit Point panel, shown for a
`fabric://` route on a surface with credential bindings. See
[Credential delegation](CREDENTIAL_DELEGATION.md#across-fabric).

The receiving gateway applies its own surface's `outbound_credentials` toward its Target. Since it
forwards only to that Target, a binding with `required_for.tools` applies there to a `tools/call`
whose `params.name` it lists, read after admission has refused batches and ambiguous keys. It keys
the grant only by the receiving surface and the caller its own source authentication verified on
the request: a pseudonym, DID, presentation or transit token the peer's request carries never
selects stored credentials. A per-user grant reaches a legacy Fabric request only when the view
that serves it sets `target.delegated_credentials_for_fabric_callers: true` (off by default) on an
HTTP or HTTPS Target and its caller authentication tells a partner's users apart, such as a JWT
that names an audience: the partner then forwards each person's own token, and the person's
grant, made by connecting to the surface directly with a legacy request, is sent to the Target.
The switch has no effect on a Target that is not an `http://` or `https://` URL exactly as
written, with a lower-case scheme and nothing before it. A grant made
through a `2026-07-28` MCP request is kept under the agent DID that request names and never
reaches a partner's request. A variant can override the switch, and a complete variant's Target
override that omits it turns it off. A partner's own `target_auth` credential names all of the
partner's users alike: never pair the switch with a partner that presents a static `target_auth`
JWT, which maps every one of its users to one grant. An Agent Gateway peer strips its caller's own
token from a legacy Fabric send and presents only its `target_auth`, so two Agent Gateways cannot
use the switch yet. Service-level credentials reach a request whose caller the surface
verified, without the switch. The receiving gateway never starts consent for a legacy Fabric
request. Each refusal is a `403` with a fixed reason (`delegation_not_enabled_for_partners`,
`partner_caller_not_verified` or `consent_not_available_for_partners`), answered before the
Target is called and recorded as a `request_rejected`; an agent card fetch is never refused for a
binding (see [`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#the-caller-on-fabric-receive)).
A receiving surface whose Target is bound by external consent (`consent_mode: external`) refuses
every request with `403`, public discovery reads included, before any payment is asked for or
verified: the caller the peer asserts never keys a grant by binding, and a discovery read would
carry the peer's headers to the vendor. Each refusal is recorded as a `request_rejected`
(`consent_identity_required`)
([`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#external-consent-on-the-access-point-target)).

The gateway that receives a request applies these rules; the sending gateway's release does not
matter. In a mixed-version fleet, a receiving node that predates them still keys its Target's
grants by the caller the peer's request names, releases per-user grants to partners without the
switch, and answers a missing grant with an authorization URL the partner sees. Such a node stays
exposed until it is upgraded, so upgrade every node that receives Fabric requests before relying
on these rules. A node that predates the Target's switch refuses to load a surface that sets it,
on the Target or in a variant, rather than serve it without these rules, and a save through such
a node that leaves the switch out, as that node's dashboard does, turns it off. Before moving a
node back to such a release, turn the switch off on every surface and variant.

When the agent behind the receiving surface then calls one of its own Transit Points with the
transit token it got for the peer's request, that Transit Point releases a delegated per-user
credential only when it sets `delegated_credentials_for_fabric_callers: true`, and only the grant
of the caller the receiving surface's own source authentication verified on the request, carried
as the token's `fabric.principal_hash`. What the peer says about its caller (a caller DID, a
presentation, a payload identity) never keys a vault lookup. Otherwise a binding that applies
refuses the call with `403`, and the Transit Point's target is not called; the log gives the
reason. The token names the call's caller, so a client the Transit Point's own `source_auth`
verified on the same call gets no grant either; static `target_auth` credentials are added as
for any caller (see
[`CREDENTIAL_DELEGATION.md`](CREDENTIAL_DELEGATION.md#the-caller-on-a-transit-point)).

What the agent serving a partner's request gets back from an opted-in Transit Point:

- the caller's grant, injected as the binding says, when one is already stored under its
  `fabric.principal_hash` and the Transit Point's managed identity, the same grant that user's
  direct calls through that Transit Point use;
- otherwise `403` with the fixed reason `consent_not_available_for_partners`, recorded as a
  `request_rejected` audit event: a JSON-RPC error (`-32001`) on an MCP Transit Point, a problem
  JSON otherwise. No consent is started for a Fabric caller and no authorization URL is sent,
  since whoever completed one would bind their provider account to that user;
- on a `2026-07-28` MCP call, whose grant is keyed by the Transit Point's resource-token
  caller, the grant only when that caller is the one the receiving surface verified, otherwise
  `403` (`-32001`); and with no grant, the same `consent_not_available_for_partners` refusal,
  never `input_required`.

A person therefore consents by connecting to this gateway directly, never through a partner:
the user first calls the surface's Access Point directly, with the credential the receiving
surface verifies (the same JWT issuer and `sub`), so the agent's call through the Transit Point
for that request gets the consent answer and the user completes it. The partner's calls for that
user, on a Transit Point that opts in, then use that grant. Tell partners to send their users to
the gateway once before relying on delegated credentials through it.

`make gw-e2e` verifies the Access Point Target case between two gateway binaries
(`tests/features/g2g/mcp_credential_delegation_over_fabric.feature`). The sending gateway has
`[mcp.continuations]`, `sts.mcp_issuer` and a credential provider whose consent identity strategy
trusts a local OpenID provider. The caller holds an MCP access token exchanged at that issuer. With
the setting on, a modern `tools/call` gets `input_required` with a consent URL, and the peer
gateway's received Fabric forward counter does not move. After consent, the retry carrying `requestState` reaches the peer's Target with
`Authorization: Bearer` set to the delegated access token, and neither the refresh token nor the
caller's own token appears in its URL, headers or body. A consent callback whose `state` was
altered is rejected before the gateway calls the provider's token endpoint; a retry with the
consent request state then still gets `input_required` and reaches nothing, and a new tool call
gets a new consent URL that completes normally. When the setting is
turned off after consent, the caller's stored credential does not reach the peer's Target: the
same call gets no consent request, and the Target receives neither an `Authorization` header, the
access token nor the caller's token. With the setting off and nothing stored, the call likewise
gets no consent request and the provider's token endpoint is never called. These checks observe
the peer's Target only; they do not inspect the Fabric message the receiving gateway gets. The
feature does not cover Transit Point routes or credential refresh across gateways.

A2A version negotiation, JSON-RPC and A2A request-shape validation, and the
`agent_gateway_a2a_protocol_version_total` metric run on the sending gateway, against the sending
surface's `access_point.a2a`, before a `fabric://` request is dispatched. The receive pipeline above
does not run them again, so the receiving surface's A2A settings do not apply to fabric requests;
see [Fabric coverage gap](PROTOCOLS.md#fabric-coverage-gap).

## Chains across gateways

A request can cross Fabric more than once: a caller reaches gateway A, which forwards it to
gateway C, whose agent calls its Transit Point to gateway B. Every hop is a new request, each
with its own deadline, so agents that call each other through their gateways could pass a
request back and forth without end. A hop count bounds them.

- Every Fabric send sets `X-Gateway-Fabric-Hops`, the number of Fabric crossings including this
  one, in the buffered forward's headers and in a framed stream Open's headers: `1` from an
  Access Point (its Target, an agent card fetch through it, a delegated payment), and from a
  Transit Point one more than the Fabric-issued transit token its agent sent records, or `1`
  with an Access Point token or none. No copy a caller, an agent or a peer sent is ever
  forwarded, to an HTTP target or over Fabric.
- The receiving gateway reads and removes it before anything else uses the request. Missing,
  as from a sender that predates it, means `1`. It carries the count into the transit token it
  issues (`fabric.hops`), signed, so an agent cannot lower the count in the token it was given.
  An agent that still holds an older valid token, from an Access Point request or an earlier
  Fabric request, can present that one instead, which records fewer crossings.
- The limit is 8 crossings, so a chain reaches at most 9 gateways. A request past it is refused
  with `508` and the message that it passed through too many gateways, recorded as a
  `request_rejected` audit event (stage `routing`, reason `fabric_chain_too_long`; a malformed
  count is `fabric_hops_invalid`, refused with `400`). A Transit Point whose next send would
  pass the limit refuses the call itself with `508`, before anything is resolved or forwarded,
  recorded as a `request_rejected` audit event (stage `forward`, reason
  `fabric_chain_too_long`).
- The trace continues along the chain: a receiving gateway continues the trace id the sender
  named, on a buffered forward-request and a framed stream alike, in the 32 lowercase hex form,
  so its audit records carry it, an MCP Proxy Target's (`proxy://`) included, and starts a new
  trace when the sender named none or one that
  is not valid (see [`OBSERVABILITY.md`](OBSERVABILITY.md));
  its onward trace id rides in the
  token, and the Transit Point sends it on the next hop, so caller to A to C to B is one trace
  unless a surface sets `terminate_trace_id`. The hop count crosses a terminated trace too.

Hops are counted only across Fabric. A chain through an `http` Transit Point into another
gateway's Access Point, or an agent calling an Access Point directly, its own gateway's
included, starts again at 1, and so does a call without a transit token through a Transit Point
that does not require one (it reads the count from a token the agent sends), and a call
through a Transit Point of a gateway with no transit token issuer, which reads no token. So does a chain through a gateway that predates the hop count,
which neither reads nor sends it. A peer that does not follow these rules can reset the count.

Discovery reads (a `GET` or `HEAD` of an agent card or other discovery document directly below
the Transit Point) require a transit token when the Transit Point is configured to require it and read hop count and trace id from the token, just like
other Transit Point requests.

The gateway's own read of a `fabric://` Transit Point target's agent card, for its Trust Checks
or a policy with `require_agent_context`, is a discovery read too: it goes straight over Fabric,
not through the Transit Point, with a count of 1 and a trace id of its own. It reads
`/.well-known/agent-card.json`, which the remote answers from its configured card location with
its Target credential when it has one, and falls back to `/.well-known/agent.json`, which the
remote reads as a public discovery read without that credential; a remote Target that serves its
card only at the legacy path and requires its credential there is reported as
`AGENT_CARD_UNAVAILABLE`. A `404` or `503` the remote gateway answers itself (an unknown or
inactive surface) ends the read without the fallback. See [`POLICY.md`](POLICY.md) for which reads are
cached. An Access Point with a `fabric://` Target gives its surface policy the card it serves,
built in process: one read over Fabric at its card location, uncached, within
`a2a.timeout_seconds` or the surface's shorter request timeout.
The limit bounds a chain of Transit Point calls through gateways that follow these rules, with
the agent sending the token it was given each time; two agents that call each other's Access
Points are not bounded by it, nor are agents that keep calling through any of the resets above.
It is not an access control, and an agent can escape it.

A Fabric-issued transit token, like an Access Point's, is a bearer token until it expires.
Nothing records which token IDs were presented, so the agent, or anyone who obtains the token,
can present it again on any call to a Transit Point it lists, and an agent holding several
valid tokens can choose which one a Transit Point sees, with its `fabric.hops` and
`fabric.caller_did`. The surface's [transit token
lifetime](SOURCE_AUTH.md#transit-token-lifetime) bounds this. The receiving gateway logs each
token it issues at `INFO`, with its token ID (`jti`), the peer's Remote gateway record and the
hop count, so a token presented later can be traced to the request it was issued for.

A managed agent serving a partner's request gets a transit token for every Transit Point of
the surface that served it, as it does for a direct caller, so it can call onward through any of
them. When a token should be issued and cannot be, the receiving gateway refuses the request with
`503`, recorded as a `request_rejected` audit event (stage `forward`, reason
`transit_token_unavailable`), rather than forwarding a partner's request as one with no token.
Earlier releases opened only the Transit Points that set `allow_fabric_callers`; that setting is
no longer read, a stored surface that has it still loads, and the next save drops it.

A Transit Point that was set to `require_transit_token: false`, with
`allow_unauthenticated_callers: true`, only so that agents serving partner requests could call
it should require the token again and drop `allow_unauthenticated_callers`: those agents get a
token, and while the Transit Point does not require it, an agent that sends none starts the hop
count again.

A create or update of a surface or of one of its variants is answered with a `Warning` header
for each `fabric://` Transit Point, on the surface or in a variant, that does not require the
transit token:

```
Warning: 299 - "Transit Point 'partner' sends to a peer gateway without requiring the transit token, so the Fabric hop limit holds through it only when the agent sends one; require the transit token"
```

`make gw-e2e` verifies a chain across three gateway binaries and the hop limit between two
(`tests/features/g2g/transit_token_over_fabric.feature`): an agent serving a partner's request
calls onward through its own Transit Point with the token it was given, in the caller's trace;
without the token, or with one issued for another surface, the Transit Point answers `401`;
two agents passing a request back and forth are stopped with `508` after 8 crossings; and a
Transit Point policy on `input.transit.caller.fabric.peer_issuer_did` admits one partner
gateway's requests and refuses another's with `403`.


### Which Transit Points a partner can drive

A partner gateway that reaches a surface can make that surface's managed agent call **every**
Transit Point of the surface while it serves the partner's request, with the credentials each
Transit Point sends, its static `target_auth` included. No per-Transit-Point setting limits this:
the token the receiving gateway issues names every Transit Point of the surface, as the Access
Point's token does for a direct caller. Partner reach is decided per surface, so decide, for each
surface you expose, whether partner-driven calls to all its Transit Points are expected.

- **Expose only the surfaces a partner should drive.** A Remote gateway record's exposure mode
  decides which local surfaces that peer reaches ([Peer exposure](#peer-exposure)): `none` for a
  newly paired peer, a `list`, or `all`. The dashboard sets it on the remote gateway's
  **Publishing** tab. Prefer `list` to `all`: with `all`, every active surface, and every
  Transit Point on it, is open to that partner's requests, surfaces created later included.
- **Use a separate surface for partners.** To keep a Transit Point, such as one that sends an
  administrator's credentials, away from partners, put it on a surface that no peer's exposure
  includes, and give partners a surface of their own with only the Transit Points they may
  drive. The same agent can sit behind both. A token opens only the Transit Points of the
  surface it was issued for, so a partner's request through the partner surface never opens the
  other surface's Transit Points.
- **Refuse or narrow partner calls in a Transit Point's policy**, for finer control: a partner's
  call carries `input.transit.caller.verification == "fabric_peer"` and names the peer in
  `input.transit.caller.fabric` ([`POLICY.md`](POLICY.md#fabric-callers-on-a-transit-point)).
  This holds only on a Transit Point that requires the transit token.

Things that do not separate partners:

- **Surface variants.** A peer's `fabric://` Target can pin any enabled variant
  ([Which variant serves a request over Fabric](#which-variant-serves-a-request-over-fabric)).
- **A Transit Point's Endpoint Type.** It decides where the Transit Point sends the call (a URL or
  a peer gateway), not who may drive it.
- **A policy that only checks the caller is not anonymous.** A partner's call is a `fabric_peer`
  caller: a rule that refuses only anonymous callers admits it, and one that admits any
  `verified` caller admits it whenever the receiving surface verified the partner's caller. Match
  `verification` explicitly.

After upgrading from a release that opened only the Transit Points that set
`allow_fabric_callers`, review each Remote gateway record's exposure and the Transit Points of
the surfaces it reaches. A peer migrated from a release before exposure modes keeps `all` when
its list was empty.
