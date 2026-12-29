# Protecting a resource server

A resource server verifies the access token on each request, checks the
sender constraint when the token has one, and checks the granted scopes. This
guide shows the plain functions first, then the Plug layer that wraps them.

## Verify a token

```elixir
{:ok, claims} = Attesto.Token.verify(config, access_token)
```

`Attesto.Token.verify/3` checks the signature against the keystore, the
issuer, the audience, the expiry, and the principal-kind claims. It needs no
token database and no call to the authorization server.

A resource that accepts RFC 8707 resource-audienced tokens passes
`:trusted_audiences`, a non-empty list or a resolver. An explicit list
replaces the configured audience, so include `config.audience` when it should
stay accepted.

## Sender-constrained tokens

A token carries a `cnf` claim when it was issued bound to a DPoP key
(`cnf.jkt`) or a client certificate (`cnf["x5t#S256"]`). The binding matrix is
enforced on issue and on verify:

- A bound token presented without its proof is rejected.
- A bound token presented with a mismatched proof is rejected.
- A proof presented with a token that is not bound that way is rejected.
- `:dpop_jkt` and `:mtls_cert_thumbprint` are mutually exclusive at issue.

### DPoP

Verify the proof, verify the token against the proof's key, and record the
proof last:

```elixir
{:ok, proof} =
  Attesto.DPoP.verify_proof(dpop_proof_jwt,
    http_method: "POST",
    http_uri: "https://api.example.com/documents",
    access_token: access_token
  )

{:ok, claims} = Attesto.Token.verify(config, access_token, dpop_jkt: proof.jkt)

:ok = MyApp.DPoPReplay.check_and_record(proof.replay_key, proof.replay_ttl)
```

RFC 9449 §11.1 says a server rejects a proof it has already seen. Record the
returned `replay_key` for `replay_ttl` seconds, and do it after the token and
its binding verify. Recording earlier lets a captured proof, sent with no
token or a token that fails binding, consume the identifier so that the
legitimate request is refused as a replay. `Attesto.DPoP.verify_proof/2` also
accepts an inline `:replay_check`; that option records during proof
verification and suits flows with no later binding step.

The verifier accepts the asymmetric algorithms listed in `Attesto.DPoP`,
intersected with what the runtime supports. Pass `accepted_algs: ["PS256"]`
when an endpoint and its clients have coordinated on PS256 proof keys. The
option narrows the set and cannot add to it. `:nonce_check` enables
server-issued nonces (RFC 9449 §8); `Attesto.DPoP.NonceStore` is the storage
behaviour.

`Attesto.DPoP.ReplayCache` is a ready-made replay store for one node. A
deployment with more than one node uses a shared store; see the
[operations guide](operations.md#stores-and-clustering).

### Mutual TLS

`Attesto.MTLS.compute_thumbprint/1` returns the RFC 8705 thumbprint of the
DER certificate the TLS layer authenticated. Pass it as
`:mtls_cert_thumbprint` to `Attesto.Token.mint/3` to bind a token and to
`Attesto.Token.verify/3` to check the binding.

## Scopes

`Attesto.Scope` matches granted scopes against required ones. The scope
catalog is your application's policy; Attesto defines the algebra.

```elixir
catalog = Attesto.Scope.new_catalog(~w(documents.read documents.write reports.read))

Attesto.Scope.grants?(catalog, ["documents.*"], "documents.write")
# => true

Attesto.Scope.grants_all?(catalog, ["documents.read"], ["documents.write"])
# => false
```

A granted scope is a concrete catalog entry, a resource wildcard such as
`documents.*`, or the full wildcard `*`. `customer_grant_form?/2` rejects `*`
and is the check for a public token endpoint; `valid_grant_form?/2` accepts
it for system-issued credentials. A required scope must be a concrete catalog
entry. `grants_all?/3` raises on a nil or empty requirement, so an endpoint
that declares no scope does not authorize every caller.

## The Plug layer

The plugs compile when the optional `:plug` dependency is present. They parse
an `Authorization: Bearer …` or `Authorization: DPoP …` credential and the
`DPoP` proof header, build the DPoP target URI, record the
proof after the token verifies, hand over the client-certificate thumbprint,
and render the error responses.

```elixir
plug Attesto.Plug.Authenticate,
  config: &MyApp.Attesto.config/0,
  origin: "https://api.example",
  replay_check: &MyApp.DPoPReplay.check_and_record/2,
  cert_der: &MyApp.TLS.client_cert_der/1

plug Attesto.Plug.RequireScopes, ["documents.read"]
```

`Attesto.Plug.Authenticate` assigns the verified claims to
`conn.assigns.attesto_claims`. `Attesto.Plug.RequireScopes` answers 403
`insufficient_scope` when the granted scopes do not cover the requirement.

### The DPoP target URI

A DPoP proof is bound to the URI of the request (RFC 9449 §4.3). `:origin` is
the origin clients address this resource server by, and a proof must name it.
A mount that accepts DPoP **refuses to start** without `:origin` or an `:htu`
callback, because the request's `Host` header is client-controlled and the
scheme and port can differ behind a TLS-terminating proxy. Use `:htu` when the
server answers on several origins or behind a path-rewriting proxy.

### Replay protection is required for DPoP

A DPoP request is rejected with 401 `invalid_dpop_proof` unless
`:replay_check` is set. Bearer and mTLS requests are unaffected. A host that
accepts replayable proofs on purpose sets
`dpop_replay_unprotected_acknowledged?: true`.

### DPoP-only resources

Set `dpop_bound_access_tokens_required: true` to reject Bearer presentation
before token verification and answer with a `DPoP` challenge that carries the
verifier's `algs` list. The option requires `:replay_check` or the
acknowledgement above. Advertise the same policy as
`dpop_bound_access_tokens_required: true` in the RFC 9728 metadata.

`dpop_algs: [...]` narrows proof verification. Attesto intersects the list
with runtime support and uses the result for verification, challenges, and
derived metadata. A policy that leaves no supported algorithm is rejected.

### Other options

`Attesto.Plug.Authenticate` documents every option. The ones most hosts reach
for:

- `:cert_der` returns the DER of the client certificate. TLS termination
  varies, so the host supplies it.
- `:nonce_check` and `:nonce_issue` enable server-issued DPoP nonces.
- `:step_up` declares an RFC 9470 requirement (`acr_values`, `max_age`) for a
  route. A token that does not satisfy it receives an
  `insufficient_user_authentication` challenge. `Attesto.StepUp` holds the
  evaluation.
- `:resource_metadata` adds the RFC 9728 metadata URL to every 401 challenge.
- `:verify` replaces the token verifier, for a resource server that verifies
  tokens from a remote issuer.
- `:send_error`, `:www_authenticate`, and `:no_store` let a host keep its own
  error envelope while Attesto keeps the status and challenge semantics.

### One resource with its own audience

`Attesto.Plug.ProtectResource` authenticates and authorizes one protected
resource in a single plug, with a pinned origin and an explicit audience
policy:

```elixir
plug Attesto.Plug.ProtectResource,
  config: {MyHost.Auth, :config},
  resource_path: "/documents",
  base_url: "https://api.example.com",
  resource_audience: :resource,
  scopes: ["documents.read"],
  principal: {MyHost.Auth, :load_principal}
```

It composes `Attesto.Plug.ResourceAuthenticate` and
`Attesto.Plug.ResourceScopes`, which can also be used separately.
`Attesto.Plug.ResourceMetadata` serves the RFC 9728 document for the same
resource. `Attesto.ResourceMetadata` explains origin pinning behind a proxy.

### Error responses

`Attesto.Plug.OAuthError` renders the RFC 6750 and RFC 9449 responses:
`invalid_token`, `invalid_dpop_proof`, `use_dpop_nonce` with a `DPoP-Nonce`
header, `insufficient_scope`, and a 503 `temporarily_unavailable` for a
verifier outage, each with the matching `WWW-Authenticate` challenge.

### What the Plug layer leaves out

There is no token-endpoint plug. Client authentication, grant policy, and
store wiring differ too much between hosts for a fixed plug;
`attesto_phoenix` supplies those endpoints.

## Testing a protected route

`Attesto.Test.DPoP` builds a DPoP-bound access token, the matching proof, and
deliberately invalid proofs through the production primitives.
`Attesto.Test.DPoPVerifier` runs the server side from a method, URL, and
headers, without Plug or an HTTP client.
