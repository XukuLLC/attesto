# Operations

This guide covers what a deployment has to get right outside the request
path: where state lives, what to alert on, and what Attesto logs.

## Stores and clustering

Token and proof verification is pure: the same token and proof verify to the
same result on any node. State lives behind storage behaviours:

| State | Behaviour |
| --- | --- |
| Authorization codes and their token linkage | `Attesto.CodeStore` |
| Refresh-token families | `Attesto.RefreshStore` |
| Seen DPoP proofs | the `:replay_check` callback |
| DPoP nonces | `Attesto.DPoP.NonceStore` |
| Device codes, CIBA requests | `Attesto.DeviceCodeStore`, `Attesto.CIBAStore` |
| Logout sessions | `Attesto.LogoutSessionStore` |
| Credential issuance and presentation | the stores listed in the [verifiable credentials guide](verifiable_credentials.md) |

Each contract specifies the atomic operations that single use, reuse
detection, and replay rejection depend on: an atomic code `claim`, an atomic
refresh-family `rotate`, and sticky family revocation. A deployment is
cluster-safe when every node uses implementations of these behaviours over
one shared store, such as PostgreSQL or Redis.

[`attesto_phoenix`](https://hex.pm/packages/attesto_phoenix) ships Ecto
implementations of all of them, with migrations and an expiry sweeper. Its
`AttestoPhoenix.Store.EctoReplayCheck` makes the DPoP record-and-check atomic
across nodes with a unique constraint.

### The bundled ETS stores are for one node

Each behaviour has an ETS reference implementation. With a second node
holding its own table, a captured code, token, or proof would be accepted
once per node.

- The ETS stores call `Attesto.ClusterGuard` at boot and raise when the BEAM
  has connected peers, unless the store's `multi_node_acknowledged?: true`
  option is set.
- `Attesto.DPoP.ReplayCache` starts only as
  `{Attesto.DPoP.ReplayCache, single_node?: true}`. The host states that the
  deployment runs one node, because nodes behind a load balancer that are not
  connected to each other cannot be detected. It does not accept
  `:multi_node_acknowledged?`.
- A deployment with more than one node configures one shared `:replay_check`
  on every node and does not supervise the local cache.
- A deploy that starts the new node before stopping the old one has **two
  nodes** for that interval. A proof one of them accepted is accepted once
  more by the other.

### Writing an authorization-code store

A custom store implements every required `Attesto.CodeStore` callback. Call
`Attesto.CodeStore.validate!/1` at boot to check callback coverage, and run
the shared contract tests against the store:

```elixir
defmodule MyApp.CodeStoreContractTest do
  use ExUnit.Case, async: false
  use Attesto.Test.CodeStoreContract, store: MyApp.CodeStore
end
```

The suite starts the store for each test. For a supervised or
database-backed store, pass `:start` as a zero-arity setup function and give
each test isolated storage.

### Writing a refresh-token store

`Attesto.RefreshStore` holds the full callback contract and failure outcomes.
The points that most affect an adapter's design:

- `rotate/4` is one family-serialized transaction. It consumes the parent,
  persists the parent's complete retry state, and inserts the child. It also
  serializes against `revoke_family/1`. A successful call returns the exact
  committed parent and child snapshots.
- `get/1` uses strong primary reads, not an eventually consistent replica.
- `insert/1` reports a duplicate token hash or family generation as
  `{:error, :conflict}` and stores nothing.
- Revocation is sticky: a revoked family rejects later inserts.
- A positive `:rotation_grace_seconds` stores the successor credential for
  lost-response retries. Protect it with authenticated encryption under
  stable key material shared by every serving node and deployment. With
  `rotation_grace_seconds: 0` the store keeps only a non-secret tombstone.
- The canonical context keys `family_expires_at` and `attestation_jkt` are
  optional. A store preserves the presence and the exact value of each
  through every rotation.
- An expired ancestor can still revoke its family when the caller is
  authorized, which protects live descendants.

## Security telemetry

Most refusals are routine: an expired token, an unknown client, a scope that
was not granted. Attesto emits no event for those. It emits
[`telemetry`](https://hexdocs.pm/telemetry) events for the refusals that are
consistent with a stolen credential and for faults in stores and keystores,
so they can reach a pager or a SIEM without the host wrapping every call
site.

| Event | Fires when |
| --- | --- |
| `[:attesto, :refresh_token, :reuse_detected]` | The bound client presents a rotated refresh token again outside its retry conditions. Family revocation is attempted first; `metadata.revocation` says whether it succeeded |
| `[:attesto, :refresh_token, :client_mismatch]` | A refresh token is presented without its bound client or by another client. The rotation is refused and nothing is revoked; `metadata.consumed` says whether the token had already been rotated |
| `[:attesto, :refresh_token, :rotation_state_failed]` | Refresh rotation could not commit, recover, or read trustworthy state. The rotation is denied. This is an operational fault, **not** an allegation of reuse |
| `[:attesto, :introspection, :refresh_store_failed]` | Refresh-token introspection cannot read its store. The response is the same as for an inactive token |
| `[:attesto, :introspection, :code_store_failed]` | Access-token introspection cannot read revocation state from its code store. The token is reported inactive |
| `[:attesto, :keystore, :verification_keys_failed]` | A verification callback or key inventory is unusable. Request verification fails closed, and direct and JWKS reads raise |
| `[:attesto, :dpop, :replay_detected]` | A DPoP proof carries an identity the replay store already recorded |
| `[:attesto, :token, :sender_constraint_mismatch]` | A DPoP-bound or mTLS-bound token is presented with the wrong proof of possession |
| `[:attesto, :http, :connect_attempt]` | An outbound TCP/TLS connection attempt completes. Operational, with a duration measurement |

Attach to all of them with `Attesto.Telemetry.events/0`:

```elixir
:telemetry.attach_many(
  "attesto-security",
  Attesto.Telemetry.events(),
  &MyApp.Security.handle_event/4,
  nil
)
```

`Attesto.Telemetry` documents each event's metadata. Event names and metadata
keys are public API.

### Reading the events

- The events are indicators. None proves theft. A client can present its own
  bound token under a second key as often as it likes, and a key rotation or
  a stale cached key produces the same mismatch. Rate-limit and correlate
  before paging.
- Escalate `reuse_detected` fastest of the set: family revocation has been
  attempted, and `metadata.revocation` reports whether containment succeeded.
- A rotation that finds its family already revoked returns `:grant_revoked`
  and emits **nothing**. An ordinary logout causes this, and the library
  cannot tell the two cases apart.
- A missing proof (`:dpop_proof_required`, `:mtls_cert_required`) emits
  nothing. A client that has not implemented DPoP produces those constantly.

### Writing a handler

- Handlers run synchronously on the calling process with no timeout. A
  handler that blocks also blocks the refusal that produced the event. Hand
  the work to a queue and return.
- No token, code, secret, assertion, or digest of one appears in an event.
  Nothing emitted can be presented to obtain anything.
- Metadata carries correlation handles: `family_id`, `client_id`, `subject`,
  `replay_key`, `binding`, `reason`. Some come from the presented credential.
  Treat metadata as untrusted input wherever the handler sends it.
- **Do not use `replay_key`, `client_id`, `presented_client_id`, `subject`,
  or `family_id` as metric labels.** Their values are attacker-controlled or
  unbounded, so a remote party can create an unbounded number of time series.
  Hashing or truncating a value does not bound its cardinality. Label metrics
  with the event name, `binding`, or `reason`, and keep per-identifier
  correlation in protected logs.

## Error log messages

Every `Logger.error` call in Attesto passes a fixed message, with the varying
values in Logger metadata. The
[README](../README.md#error-log-messages) lists the messages and the metadata
keys to add to the formatter.

## Key rotation and runtime

- `Attesto.Keystore.rotation_health/2` reports the state of a key rotation;
  see the [configuration guide](configuration.md#rotation).
- `mix attesto.crypto.audit` inventories the OTP and OpenSSL versions, the
  runtime's algorithm support, and public keystore metadata; see the
  [post-quantum deployment guide](post_quantum.md#runtime-inventory).
- `SECURITY.md` in the repository lists the Erlang/OTP patch releases to run.
