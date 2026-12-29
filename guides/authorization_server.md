# Building an authorization server

Attesto supplies the protocol logic of an authorization server as functions
over storage behaviours. The host supplies the HTTP endpoints, client
records, user authentication, consent, and the policy that decides which
principal may hold which scope.
[`attesto_phoenix`](https://hex.pm/packages/attesto_phoenix) is that host
layer for Phoenix and Ecto; read this guide when you write your own or need
to know what a function decides.

Start with the [configuration guide](configuration.md) for the config and
keystore every call below takes.

## Issuing access tokens

`Attesto.Token.mint/3` signs a JWT access token (RFC 9068, `typ: "at+jwt"`)
for a principal:

```elixir
{:ok, token} =
  Attesto.Token.mint(config, %{
    kind: "client",
    sub: "oc_live_4f2a",
    scopes: ["documents.read"],
    claims: %{"client_id" => "oc_live_4f2a"}
  })
```

The `:scopes` list is the final, policy-resolved set. Options:

- `:lifetime` shortens the configured lifetime. It cannot extend it.
- `:audience` sets the `aud` for a resource indicator
  (`Attesto.ResourceIndicator`, RFC 8707).
- `:dpop_jkt` or `:mtls_cert_thumbprint` binds the token to a sender. The two
  are mutually exclusive.
- `:acr` and `:auth_time` record the authentication context for RFC 9470
  step-up. They are reserved claims and cannot be set through `:claims`.

For machine-to-machine access with the client credentials grant, the host
authenticates the client and calls `mint/3` with a short lifetime and the
scopes its policy allows.

## Grants

Each stateful grant is a module that runs against a storage behaviour. An ETS
reference store is included for each; they are for one node only (see the
[operations guide](operations.md#stores-and-clustering)).

| Grant | Module | Store behaviour |
| --- | --- | --- |
| Authorization code with PKCE (RFC 6749 §4.1, RFC 7636) | `Attesto.AuthorizationCode` | `Attesto.CodeStore` |
| Refresh token (RFC 6749 §6) | `Attesto.RefreshToken` | `Attesto.RefreshStore` |
| Device authorization (RFC 8628) | `Attesto.DeviceCode` | `Attesto.DeviceCodeStore` |
| CIBA (poll and ping) | `Attesto.CIBA` | `Attesto.CIBAStore` |
| JWT assertion (RFC 7523 §4, ID-JAG) | `Attesto.IdentityAssertion` | none |
| OID4VCI pre-authorized code | `Attesto.PreAuthorizedCode` | `Attesto.PreAuthorizedCodeStore` |

### Authorization code

`Attesto.AuthorizationRequest.validate/2` validates the authorization
request. `Attesto.AuthorizationCode.issue/3` mints a single-use code, and
`redeem/4` validates it at the token endpoint and returns the grant.

- PKCE with S256 is required by default. `:require_pkce` on
  `Attesto.AuthorizationRequest` can relax it for a confidential client. A
  code issued with a challenge always enforces it, and a verifier presented
  for a code issued without one is refused.
- Redirect URIs match exactly (RFC 6749 §3.1.2.3). A caller opts a request
  into RFC 8252 §7.3 loopback matching with a variable port by passing
  `redirect_uri_matching: :exact_allow_loopback_port`. See
  `Attesto.RedirectURI`.
- Redemption compares the client, redirect URI, PKCE verifier, and DPoP key
  before it writes anything. A refusal leaves the store untouched.
- A matching second presentation of a code triggers reuse containment. This
  departs from the literal wording of RFC 6749 §4.1.2: revocation requires a
  matching presentation, so possession of a code alone cannot revoke another
  client's tokens.

#### Finishing a redemption

After `redeem/4`, build the access-token and ID-token response fields, then
finish the code with one of two calls:

- `Attesto.AuthorizationCode.issue_refresh_and_finalize/6` when the response
  includes a refresh token. It calls `Attesto.RefreshToken.issue/3` itself,
  captures the family ID that call returns, and binds replay containment to
  the family actually issued. The refresh context's subject and client must
  match the redeemed grant, and its scope and resource lists must be subsets
  of the grant's. Add the returned refresh token to the response only after
  `{:ok, issued}`.
- `Attesto.AuthorizationCode.finalize/3` when the flow issues no refresh
  token. Its replay marker records no family.

An issuance error leaves the code spent but unfinalized. A finalization error
never reports success.

The `:family_id` on an authorization-code grant is provenance only.
`Attesto.RefreshToken.issue/3` always creates a new family and rejects a
caller-supplied family ID.

### Refresh tokens

`Attesto.RefreshToken.issue/3` returns an opaque token and stores only its
hash. `rotate/3` consumes it and returns a successor. Presenting a rotated
token again revokes the whole family, except for an immediate retry within
`:rotation_grace_seconds` (default `10`) that matches the original request.
Set the grace to `0` for strict rotation.

Lifetimes:

- `:ttl` bounds inactivity between refreshes and defaults to 14 days.
- `:family_ttl` fixes an absolute deadline for the family at issue. Every
  successor and every lost-response retry inherits it and none can extend it
  ([RFC 10017 §6.3.2.3](https://www.rfc-editor.org/rfc/rfc10017.html#section-6.3.2.3)).
  A family issued without it keeps the inactivity policy alone.
- Issue and rotation results include the absolute `expires_at`, for an
  application that tells its client when the credential expires.

Bindings, each checked on every rotation and retry:

- `:client_id`. A token presented without its bound client or by another
  client is refused before expiry and reuse are evaluated, and nothing is
  revoked.
- `:dpop_jkt`. A bound token needs the matching key; presenting a proof for
  an unbound token is refused.
- `:attestation_jkt`, the verified Client Instance Key thumbprint of an
  attested client. It is independent of `:dpop_jkt`. A family issued without
  it cannot acquire it during refresh; the client authorizes again to
  establish it.
- `:mtls_cert_thumbprint`, for a public client using certificate-bound
  tokens.
- `:issuer`, for a refresh store shared across issuers.

`Attesto.Revocation.revoke/3` implements RFC 7009 for refresh tokens. It
revokes the whole family and returns `:ok` whether or not the token existed.

### Device authorization and CIBA

`Attesto.DeviceCode` and `Attesto.CIBA` hold the polling state machines and
their error vocabulary. In the device flow, `Attesto.DeviceCode.issue/3`
returns a `device_code` and a `user_code`. The client polls `redeem/4` with
the `device_code` while the verification page calls `approve/3` or `deny/2`
with the `user_code`. Two boundary rules:

- A device `user_code` is 8 characters by default. `:user_code_length`
  accepts 8 to 64.
- A CIBA approval carries the achieved `acr` through to the redeemed grant.

## Client authentication

- `Attesto.ClientAssertion.verify/5` verifies a `private_key_jwt` assertion
  (RFC 7523).
- `Attesto.MTLS.authenticate_client/3` implements RFC 8705 client
  authentication against a client's registered certificate metadata.
- `Attesto.ClientIdMetadata` verifies Client ID Metadata Documents, where the
  client ID is an `https` URL.
- `Attesto.WalletAttestation` verifies attestation-based client
  authentication for wallets.

Client secrets, the client registry, and the choice of method per client
belong to the host.

## Signed requests and responses

Attesto verifies signed authorization request objects (JAR, RFC 9101) and
builds signed authorization responses (JARM). Profile policy is data: the
default policy is broadly OpenID-compatible, and
`Attesto.RequestObject.Policy.fapi_message_signing/0` applies the FAPI 2.0
Message Signing rules.

```elixir
policy = Attesto.RequestObject.Policy.fapi_message_signing()

{:ok, request_claims} =
  Attesto.RequestObject.verify(request_jwt, client_jwks,
    [issuer: client_id, audience: config.issuer] ++
      Attesto.RequestObject.Policy.to_verify_opts(policy)
  )

{:ok, response_jwt} =
  Attesto.JARM.response_jwt(config, client_id, %{
    "code" => code,
    "state" => state
  })
```

`Attesto.AuthorizationRequest.validate/2` accepts `:request_object_policy`,
`:request_object_jwks`, and `:request_object_audience`, so an endpoint can
enforce the policy in one call.

For Pushed Authorization Requests (RFC 9126), Attesto provides the discovery
advertisement and the request-object primitives. The `request_uri` endpoint
and its store are in `attesto_phoenix`.

## Introspection

`Attesto.Introspection.introspect/3` makes the RFC 7662 active-token decision
without an HTTP endpoint.

```elixir
response =
  Attesto.Introspection.introspect(config, token,
    refresh_store: MyApp.RefreshStore,
    code_store: MyApp.CodeStore,
    token_type_hint: "access_token"
  )

{:ok, signed_response} =
  Attesto.SignedIntrospection.response_jwt(config, resource_server_id, response)
```

- An access token goes through the same verifier a resource server uses,
  except that the sender-binding proof match is skipped. The response echoes
  `cnf` for the resource server to enforce.
- With `:code_store`, an access token that verifies is still reported inactive
  when the store records it as revoked.
- A refresh token is active only while present, unconsumed, and unexpired in
  the `:refresh_store`.
- A store that cannot be read yields `%{"active" => false}` and a telemetry
  event, so a fault does not reveal whether a token exists.

`Attesto.SignedIntrospection.response_jwt/4` emits the RFC 9701
`application/token-introspection+jwt` payload. The endpoint and content
negotiation belong to the host.

## OpenID Connect

- `Attesto.IDToken` mints and verifies ID tokens.
- `Attesto.PairwiseSubject` derives pairwise subject identifiers (OpenID
  Connect Core §8.1).
- `Attesto.SignedUserInfo` builds a signed UserInfo response.
- `Attesto.LogoutToken` mints Back-Channel Logout tokens,
  `Attesto.FrontChannelLogout` builds Front-Channel Logout URIs, and
  `Attesto.SessionState` computes the Session Management `session_state`.
  `Attesto.LogoutSessionStore` is their storage behaviour.

### Authentication freshness

`Attesto.AuthorizationRequest.check_prompt_login/4` checks `prompt=login`
against the instant the request arrived or was parked, without reading a
clock or a store:

```elixir
Attesto.AuthorizationRequest.check_prompt_login(request, auth_time, since,
  allowance: 0,
  now: now
)
```

It returns `{:error, :reauthentication_required}` for an older
authentication, `{:error, :auth_time_required}` for a missing time, and
`{:error, :invalid_auth_time}` for an invalid or future time (OpenID Connect
Core §3.1.2.3). `check_auth_time/4` applies the request's `max_age`.

### Logout hints

`Attesto.EndSession.parse/3` validates an RP-Initiated Logout request and
verifies its `id_token_hint`, tolerating expiry.

- `require_typ: true` requires the hint's JOSE `typ` header. The default is
  `false`. Accepted values are `JWT` and `application/jwt`, case-insensitive
  (RFC 8725 §3.11, RFC 7515 §4.1.9). The option does not require a hint to be
  present.
- `:on_invalid_hint` is `:reject` (the default) or `:discard`. A missing
  required `typ` follows the same policy as any other invalid hint.

## Discovery and metadata

- `Attesto.Discovery.metadata/2` builds RFC 8414 authorization server
  metadata.
- `Attesto.OpenIDDiscovery.metadata/2` builds OpenID Provider metadata. Its
  `id_token_signing_alg_values_supported` derives from the keystore's actual
  signing key.
- `Attesto.JWKS.from_config/1` builds the JWK Set.
- `Attesto.ProtectedResourceMetadata` builds RFC 9728 documents.
