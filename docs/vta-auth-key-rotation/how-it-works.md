# Trust agent control keys: how they rotate, in plain terms

## What the control key is

The Gateway and a trust agent (a VTA) know each other through a **control key**:

- The Gateway holds a private key, kept encrypted in its own storage. It never leaves the
  Gateway.
- Its public ID is either a `did:key` (the ID *is* the public key) or a `did:webvh` the Gateway
  publishes.
- The trust agent has an **access entry** for that ID. The entry says what the Gateway may do:
  sign tokens, sign documents, create keys and sub-areas, only inside its own area, with no admin
  rights.

Every time the Gateway talks to the trust agent, it proves it holds that private key.

The control key is **not** a signing key. Tokens, credentials and presentations are signed by
keys that live **inside the trust agent** when a trust agent is connected. The control key only
lets the Gateway *ask* the trust agent to sign.

There are two ways to replace a control key, one for each kind of ID. Neither is needed for the
Gateway to sign with its own keys.

A control key is Ed25519 or ML-DSA-87, a post-quantum signature. A new key is Ed25519 unless
`control_key_algorithm` asks for ML-DSA-87, since no released trust agent accepts ML-DSA-87 sign-ins
yet. A rotation keeps the current key's algorithm (for an on-demand rotation of the `[vta]`
block, unless `control_key_algorithm` is set) unless it asks for ML-DSA-87, so
rotating is also how an existing Gateway moves to ML-DSA-87. ML-DSA-87 is used only behind a
`did:webvh`: its public key is too large for a `did:key`. A Gateway with no domain to publish a
`did:webvh` under keeps its Ed25519 key.

## Rotating a `did:key` control key (`acl/swap-key`)

This applies to the trust agent connection set in the `[vta]` block of the Gateway's
configuration, when its control key is a `did:key` the Gateway keeps in a file
(`control_did_method = "did_key"` and `auth_key_source = "file://<path>"`).

Rotation gives the Gateway a new Ed25519 control key and moves its access entry to it:

1. The Gateway creates a new key and saves it, encrypted, as "pending".
2. Using the **current** key, it asks the trust agent to move its access entry to the new ID.
   The request carries a short proof, signed by the **new** key, that the new key agrees.
3. The trust agent moves the entry in one step. It copies it exactly: same rights, same area,
   nothing more.
4. The Gateway checks the new key works, then makes it the current key and drops the old one.

### What does not change

- The trust agent's own ID and the area the Gateway works in.
- The signing keys and their public keys, so everything already signed still verifies.
- The issuer ID on credentials. Receivers see no difference.

### When it happens

- **On demand**, from the dashboard: **Connections → Verifiable Trust Agent** → **Control key** card →
  **Rotate control key** (it asks you to confirm first). The same is available as
  `POST /v1/vta/control-key/rotate`.
- **On a schedule**, only if you set `control_key_rotation_days` in the `[vta]` block. The
  Gateway checks once an hour whether a rotation is due and adds a random delay of up to six
  hours, so many gateways don't rotate at the same moment.

The **Control key** card on Connections → Verifiable Trust Agent shows the current control ID, when it was last rotated and when the next
rotation is due. `GET /v1/vta/status` reports the same under `control_key`
(`control_did`, `control_key_algorithm`, `rotated_at`, `next_rotation_at`, `rotation_days`,
`pqc_rotation_available`); it is absent when the Gateway holds no control key it can rotate.

The Gateway keeps running during a rotation. Requests that are in flight finish normally, and
the next request uses the new key.

If a scheduled rotation fails, the current key keeps working. The Gateway tries again after an
hour, then after two, four and so on up to a day, and logs an error once three attempts in a row
have failed.

### Setup

```toml
[vta]
# Days between automatic control-key rotations. 0 (the default) turns automatic rotation off.
control_key_rotation_days = 90
```

It is read at startup. Nothing has to be done on the trust agent: it already supports moving an
access entry.

### Security measures

- **Rights can't grow.** The trust agent copies the access entry exactly; the Gateway can't ask
  for more in a rotation.
- **Strong new keys.** Each new key comes from the operating system's secure random number
  generator.
- **Encrypted at rest.** The current and pending keys are stored encrypted, like the rest of the
  Gateway's key material.
- **Nothing secret leaves the Gateway.** Logs, the API, audit records and the dashboard show only
  public IDs, never keys or tokens.
- **Safe if interrupted.** The new key is saved *before* the trust agent is asked. If the Gateway
  stops halfway, the next start asks the trust agent which key is live and finishes or cancels the
  rotation. A rotation can't lock the Gateway out.
- **Catches up if another process rotated.** If the trust agent refuses the key the Gateway holds,
  the Gateway looks at the key stored for it, finishing an interrupted rotation first, and tries
  once more only if that is a different key. It never retries the same key.
- **Safe if refused.** If the trust agent refuses, the old key keeps working and nothing changes.
  A failed rotation never makes the Gateway sign locally instead.
- **One at a time.** Only one rotation runs at once, only the Active instance rotates on schedule,
  and a manual rotation is refused within ten minutes of the previous one.
- **Only authorised people.** The button and the API need key-management edit rights.
- **Audited on both sides.** The Gateway logs `vta_control_key_rotated` with the old and new IDs
  and what triggered it. The trust agent records every move of an access entry.

### What rotation does not protect against

- **The 15-minute window.** After a rotation, a session the old key already opened can keep
  working until it expires, up to 15 minutes. This is how the trust agent works today. It also
  means in-flight requests don't fail during a rotation.
- **Someone who holds the current key right now.** They could rotate it to a key of their own
  first. The Gateway would then be refused, which is visible, and the trust agent's audit shows
  the move. Recovery is an operator re-granting the Gateway on the trust agent.

Rotation protects against **old copies** of the key: backups, disk snapshots, or a copied storage
folder stop working once the key has been rotated.

### Restoring a backup

A backup taken before the last rotation contains a control key the trust agent no longer accepts.
To recover **without losing any signing keys**:

1. Print the ID of the restored key: `agent-gateway --vta-print-control-did`.
2. Grant that ID the same rights again, with `pnm` as the trust agent's administrator:
   ```bash
   pnm acl create --did <that ID> --role initiator --contexts <context> \
     --capabilities context-create,key-mint,sign-jws,sign-document --label agent-gateway
   ```
   With `context_did_method = "did_webvh"`, use the command the Gateway prints instead: it also
   names `service-owner` and `context-did-create`.
3. Start the Gateway.

## Rotating a `did:webvh` control key

A connection you add from the dashboard authenticates as a `did:webvh` the Gateway publishes, so
its key can be replaced **without a new grant**: the ID stays the same and the trust agent's access
entry is untouched. This is done by hand, from the **Rotate control key** action on the
connection's row on Connections → Verifiable Trust Agent (or `POST /v1/vta/connections/{id}/control-key/rotate`).
There is no schedule for it.

1. The Gateway adds a new key to the published document, beside the old one: ML-DSA-87 when the
   rotation asks for it (`{"algorithm": "mldsa87"}`), otherwise one like the old key.
2. It signs in to the trust agent with the new key, through the connection it already has.
3. It removes the old key and deletes its secret.

The published document is changed with separate Ed25519 **update keys**, because a `did:webvh`
log can only be signed with Ed25519. Each change is signed by an update key the previous change
committed to only by its hash (pre-rotation), and that key is used once, so no public key anyone
can read today can sign the next change. The next update key is kept in an `update_keys` file
beside the DID's log in the Gateway's storage. A full backup includes it; if it is lost, the DID
cannot be changed again and the connection has to be added again.

The `[vta]` block's own `did:webvh`, published at `/vta-auth/did.jsonl` when its key is kept in a
file, rotates the same way, from the **Control key** card or `POST /v1/vta/control-key/rotate`, on
demand or on the `control_key_rotation_days` schedule. On demand the new key is of the algorithm
asked for, else of `control_key_algorithm` when set, else of the current key's algorithm; on the
schedule it keeps the current key's algorithm. If the trust agent
refuses the new key, the
old one is put back at once and stays the only one published. The key file and the published log
are all the state it needs: if the Gateway stops halfway, the next start keeps whichever key is in
the file and removes the other from the document. A key from `env://` or one made at each start
cannot be rotated (there is nowhere to keep the new key), nor can a `did:webvh` you host yourself
(`auth_did`), which you rotate where you publish it.

### Moving a `did:key` connection to a `did:webvh`

A connection created through the API as a `did:key` moves to a `did:webvh` when it is rotated to
ML-DSA-87, **still without a new grant** (a rotation that asks for no algorithm is refused, since a
`did:key` cannot hold an ML-DSA-87 key):

1. The Gateway publishes a `did:webvh` for the connection with the current Ed25519 key as
   `#key-1` and a new ML-DSA-87 key as `#key-2`.
2. Using its current session, it asks the trust agent (`acl/swap-key`) to move the access entry
   from the `did:key` to the `did:webvh`, with a short proof signed by `#key-1`. The trust agent
   reads the `did:webvh` to check that proof and copies the entry exactly.
3. It signs in with `#key-2`, then removes `#key-1` from the document.

If the trust agent refuses to move the entry, the Gateway takes the `did:webvh` down and the
connection keeps working as its `did:key`. If the answer is lost, the Gateway signs in as the
`did:key`: if that works, the entry did not move and the move is undone. If not, it signs in as the
`did:webvh`: if that works, the move carries on. If neither works yet (the trust agent may not
read the new `did:webvh` yet), it keeps the `did:webvh` published and asks again for a while,
then waits for the next rotate request or restart, saying why on the connection.

Normally this takes a few seconds and signing carries on throughout. If the trust agent refuses the
new key, the Gateway keeps trying for a while (`[vta] connection_key_switch_timeout_secs`, 330
seconds by default), then goes back to the old key and says so; the old key was never removed until
the new one had worked. A rotation that a restart interrupted is resumed, and one that has not
switched yet can be cancelled.

The same limits apply as above: after the old key is removed the trust agent may keep accepting it
for its own DID cache time (60 seconds by default, 300 at most), and a session it already opened
can last up to 15 minutes.

## Not covered

Scheduled rotation of a connection you added is not done. The `[vta]` block's `did:key` rotates
to a new Ed25519 `did:key`; to sign in with ML-DSA-87, give the gateway a `did:webvh`
(`control_did_method = "did_webvh"`) and grant that DID on the trust agent.
