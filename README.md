# Attesto

[![Hex.pm](https://img.shields.io/hexpm/v/attesto)](https://hex.pm/packages/attesto)
[![Hexdocs.pm](https://img.shields.io/badge/docs-hexdocs.pm-blue)](https://hexdocs.pm/attesto)
[![Hex Downloads](https://img.shields.io/hexpm/dt/attesto)](https://hex.pm/packages/attesto)
[![Elixir CI](https://github.com/XukuLLC/attesto/actions/workflows/elixir.yml/badge.svg)](https://github.com/XukuLLC/attesto/actions/workflows/elixir.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/XukuLLC/attesto/blob/main/LICENSE)
[![Elixir](https://img.shields.io/badge/elixir-%E2%89%A5%201.18-purple)](https://elixir-lang.org)
[![OpenID Certified](https://img.shields.io/badge/OpenID-Certified-F78C40)](https://openid.net/certification/certified-openid-connect-implementations/)

Attesto is an [OAuth 2.0](https://oauth.net/2/) and
[OpenID Connect](https://openid.net/developers/how-connect-works/) engine for
Elixir. It issues and verifies JWT access tokens, binds them to a sender with
[DPoP](https://datatracker.ietf.org/doc/html/rfc9449) or
[mutual TLS](https://datatracker.ietf.org/doc/html/rfc8705), and provides the
protocol logic of an authorization server and a resource server as plain
functions and storage behaviours, with no HTTP layer and no database.

## What it is and is not

Use Attesto to:

1. Verify access tokens in a resource server. A JWT access token is verified
   locally by signature, issuer, audience, and sender constraint, with no token
   database and no introspection call. A stolen sender-constrained token cannot
   call the API without the holder's DPoP key or client certificate.
2. Issue tokens from your own authorization server. Attesto supplies the
   grants, token formats, key handling, request and response signing, metadata
   documents, and scope matching. The HTTP endpoints and persistence are
   separate; [`attesto_phoenix`](https://hex.pm/packages/attesto_phoenix)
   supplies them for Phoenix and Ecto.

Attesto does not sign users in. Session-oriented libraries such as Ueberauth,
Assent, Pow, AshAuthentication, and `mix phx.gen.auth` authenticate users to
your application; Attesto issues and verifies the OAuth and OIDC tokens that
APIs and machine clients present. It is not tied to any identity provider, web
framework, or database.

A wire-format or cryptographic check defined by a specification is Attesto's.
A decision that depends on your business rules is yours:

| You supply | Attesto provides |
| --- | --- |
| Principal definitions (`Attesto.PrincipalKind`) | Token issue and verify (`Attesto.Token`, `Attesto.IDToken`) |
| Signing and verification keys, rotation (`Attesto.Keystore`) | JWS signing, `kid` selection, claim validation |
| Issuer and audience values (`Attesto.Config`) | DPoP proof verification and replay protection (`Attesto.DPoP`) |
| Authorization policy: may this principal hold this scope | mTLS client authentication and certificate binding (`Attesto.MTLS`) |
| HTTP layer and routing | Scope grant-form matching (`Attesto.Scope`) |
| Persistence behind the storage behaviours | Grant logic, JAR, JARM, introspection, discovery metadata |
| Client records and endpoint rendering | Canonical SHA-256 thumbprints for `cnf.jkt` and `x5t#S256` (`Attesto.Thumbprint`) |
| Credential claim values, trust keys, revocation policy | Verifiable-credential issue and verify primitives |

### The Attesto family

- [`attesto_phoenix`](https://hex.pm/packages/attesto_phoenix): a Phoenix and
  Ecto authorization server over this package, with endpoints, router helpers,
  and database-backed stores.
- [`attesto_client`](https://hex.pm/packages/attesto_client): OAuth 2.0, OIDC,
  and FAPI client flows and verification.
- [`attesto_mcp_server`](https://hex.pm/packages/attesto_mcp_server): an
  authenticated Model Context Protocol server with HTTP and stdio transports,
  a Phoenix installer, and OAuth discovery.
- [`attesto_mcp`](https://hex.pm/packages/attesto_mcp): the protected-resource
  boundary alone, for a custom MCP transport.

## Installation

```elixir
def deps do
  [
    {:attesto, "~> 2.44"}
  ]
end
```

Attesto requires Elixir 1.18 or later. [SECURITY.md](https://github.com/XukuLLC/attesto/blob/main/SECURITY.md) lists the
Erlang/OTP patch releases to run.

Three dependencies are optional. Add the ones whose features you use:

| Dependency | Enables |
| --- | --- |
| `{:plug, ">= 1.21.0 and < 2.0.0"}` | The `Attesto.Plug.*` resource-server plugs |
| `{:cbor, "~> 1.0"}` | ISO 18013-5 mdoc and COSE (`Attesto.Mdoc`, `Attesto.Cose`) |
| `{:mint, ">= 1.12.2 and < 2.0.0"}` | Pinned-address outbound HTTP (`Attesto.PinnedHTTP`) |

## Quick start

### Configure

Declare the principal kinds your issuer serves, name a keystore, and set the
issuer and audience.

```elixir
config =
  Attesto.Config.new(
    issuer: "https://api.example.com/",
    audience: "https://api.example.com/",
    keystore: Attesto.Keystore.Static,
    principal_kinds: [
      Attesto.PrincipalKind.new("client", "oc_",
        required_claims: [{"client_id", :non_empty_string}]
      ),
      Attesto.PrincipalKind.new("user", "usr_",
        required_claims: [
          {"act", :non_empty_string},
          {"sid", :non_empty_string},
          {"token_version", :non_neg_integer}
        ]
      )
    ]
  )
```

The static keystore reads its signing key from application config:

```elixir
config :attesto, Attesto.Keystore.Static,
  signing_pem: System.fetch_env!("OAUTH_SIGNING_PRIVATE_KEY_PEM")
```

The `:issuer` must be an `https` URL, in development too. The
[configuration guide](guides/configuration.md) covers local HTTPS, key
rotation, and keys held in an HSM or KMS.

### Mint and verify a token

```elixir
{:ok, token} =
  Attesto.Token.mint(config, %{
    kind: "client",
    sub: "oc_live_4f2a",
    scopes: ["documents.read", "documents.write"],
    claims: %{"client_id" => "oc_live_4f2a"}
  })

# token.access_token  -> the compact JWS
# token.token_type    -> "Bearer"
# token.expires_in    -> 900
# token.scope         -> "documents.read documents.write"

{:ok, claims} = Attesto.Token.verify(config, token.access_token)
# claims["sub"]   -> "oc_live_4f2a"
# claims["scope"] -> "documents.read documents.write"
```

### Bind a token to a DPoP key

Pass the client's JWK thumbprint at issue time. On each request, verify the
proof, verify the token against the proof's key, then record the proof so it
cannot be replayed.

```elixir
{:ok, token} =
  Attesto.Token.mint(config, principal, dpop_jkt: proof_key_thumbprint)
# token.token_type -> "DPoP"

{:ok, proof} =
  Attesto.DPoP.verify_proof(dpop_proof_jwt,
    http_method: "POST",
    http_uri: "https://api.example.com/documents",
    access_token: token.access_token
  )

{:ok, _claims} =
  Attesto.Token.verify(config, token.access_token, dpop_jkt: proof.jkt)

:ok = Attesto.DPoP.ReplayCache.check_and_record(proof.replay_key, proof.replay_ttl)
```

A DPoP-bound or mTLS-bound token presented without its proof, or with a
mismatched one, is rejected. So is a proof presented with a token that is not
bound that way.

### Protect a Plug pipeline

With the optional `:plug` dependency, two plugs do the header parsing, proof
and token verification, replay recording, and RFC 6750 / RFC 9449 error
responses:

```elixir
plug Attesto.Plug.Authenticate,
  config: &MyApp.Attesto.config/0,
  origin: "https://api.example",
  replay_check: &MyApp.DPoPReplay.check_and_record/2,
  cert_der: &MyApp.TLS.client_cert_der/1

plug Attesto.Plug.RequireScopes, ["documents.read"]
```

The [resource server guide](guides/resource_server.md) covers DPoP-only
resources, nonces, mTLS, step-up authentication, and protected-resource
metadata.

### Match scopes

```elixir
catalog = Attesto.Scope.new_catalog(~w(documents.read documents.write reports.read))

Attesto.Scope.grants?(catalog, ["documents.*"], "documents.write")
# => true

Attesto.Scope.grants_all?(catalog, ["documents.read"], ["documents.write"])
# => false
```

## Capabilities

Each area below names the modules that implement it and the guide that holds
the detail. The [standards coverage](guides/standards.md) table maps every
supported specification to its module.

### Resource server

`Attesto.Token.verify/3` verifies an access token; `Attesto.DPoP` and
`Attesto.MTLS` verify the sender constraint; `Attesto.Scope` checks the granted
scopes. The `Attesto.Plug` modules wrap these for a Plug or Phoenix pipeline,
serve RFC 9728 protected-resource metadata, and issue RFC 9470 step-up
challenges (`Attesto.StepUp`). See the
[resource server guide](guides/resource_server.md).

### Authorization server

- Grants: authorization code with PKCE (`Attesto.AuthorizationCode`,
  `Attesto.PKCE`), refresh-token rotation with reuse detection
  (`Attesto.RefreshToken`), device authorization (`Attesto.DeviceCode`), CIBA
  (`Attesto.CIBA`), and the JWT-assertion grant (`Attesto.IdentityAssertion`).
  Client credentials is a direct `Attesto.Token.mint/3` call after the host
  authenticates the client.
- Authorization requests: validation (`Attesto.AuthorizationRequest`),
  redirect-URI matching (`Attesto.RedirectURI`), resource indicators
  (`Attesto.ResourceIndicator`), signed request objects
  (`Attesto.RequestObject`), and signed responses (`Attesto.JARM`).
- Client authentication: `private_key_jwt` (`Attesto.ClientAssertion`), mutual
  TLS (`Attesto.MTLS`), and Client ID Metadata Documents
  (`Attesto.ClientIdMetadata`).
- Token lifecycle: revocation (`Attesto.Revocation`), introspection
  (`Attesto.Introspection`), and signed introspection responses
  (`Attesto.SignedIntrospection`).
- Metadata: RFC 8414 (`Attesto.Discovery`), OpenID Provider metadata
  (`Attesto.OpenIDDiscovery`), and the JWK Set (`Attesto.JWKS`).

See the [authorization server guide](guides/authorization_server.md).

### OpenID Connect

ID tokens (`Attesto.IDToken`), pairwise subjects (`Attesto.PairwiseSubject`),
signed UserInfo (`Attesto.SignedUserInfo`), RP-Initiated Logout
(`Attesto.EndSession`), Back-Channel and Front-Channel Logout
(`Attesto.LogoutToken`, `Attesto.FrontChannelLogout`), and Session Management
(`Attesto.SessionState`). The
[authorization server guide](guides/authorization_server.md#openid-connect)
covers authentication freshness and logout hints.

### Keys and algorithms

`Attesto.Keystore` is the behaviour Attesto reads keys through.
`Attesto.Keystore.Static` reads PEMs from application config and derives the
public half from the private key. `Attesto.Signer` delegates signing to an HSM
or KMS, so the private key never enters the BEAM.
`Attesto.Keystore.rotation_health/2` reports the state of a rotation. See the
[configuration guide](guides/configuration.md).

### Verifiable credentials

The issuer and verifier roles of OpenID4VCI 1.0 and OpenID4VP 1.0 under the
[HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html)
profile: SD-JWT VC, ISO 18013-5 mdoc, and W3C `jwt_vc_json` credentials, DCQL
presentation requests, Token Status Lists, OpenID Federation, SIOPv2, DID
resolution, and wallet and key attestation. See the
[verifiable credentials guide](guides/verifiable_credentials.md).

### Post-quantum algorithms

RFC 9964 ML-DSA signatures for access tokens and DPoP, and RFC 9881 and
RFC 10073 certificate paths, are available only through explicit options.
Every default stays classical. Two Internet-Draft implementations
(`Attesto.JWE.HPKE`, `Attesto.JWS.CompositeMLDSA`) are experimental and run
only when a call names the draft revision. Run `mix attesto.crypto.audit` to
inventory the runtime, and read the
[post-quantum deployment guide](guides/post_quantum.md) before enabling an
algorithm.

### Outbound requests

`Attesto.OutboundTarget` screens a server-to-server URL against SSRF and pins
it to checked IP addresses. `Attesto.PinnedHTTP` sends a bounded request to
that pinned target and requires the optional `:mint` dependency.

### Test support

`Attesto.Test.DPoP` builds DPoP-bound tokens, proofs, and deliberately invalid
proofs for a host's test suite. `Attesto.Test.DPoPVerifier` runs the server
side of the exchange from a plain request description.
`Attesto.Test.CodeStoreContract` is a shared ExUnit suite for a custom
`Attesto.CodeStore`.

## Operations

The [operations guide](guides/operations.md) covers the three topics below in
full.

### Stores and clustering

Token and proof verification is stateless, so it gives the same result on any
node. Authorization codes, refresh-token families, seen DPoP proofs, and DPoP
nonces live behind storage behaviours whose contracts specify atomic
operations. The bundled ETS stores are for **one node only**. A deployment
with more than one node implements the behaviours over a shared store or uses
the Ecto stores in `attesto_phoenix`.

### Security telemetry

Attesto emits [`telemetry`](https://hexdocs.pm/telemetry) events for refusals
that can indicate a stolen credential (refresh-token reuse, DPoP replay,
sender-constraint mismatch) and for store and keystore faults. Routine
failures such as an expired token emit nothing. `Attesto.Telemetry` documents
every event and its metadata.

### Error log messages

Every `Logger.error` call passes one of the fixed messages below. The values
that vary are Logger metadata, as atoms or strings. The default formatter
prints a metadata key only when it is listed:

```elixir
config :logger, :default_formatter, metadata: [:store, :peers]
```

- `Attesto node-local store refused to start on a clustered BEAM`: `:store`
  is the store module and `:peers` the connected nodes.
- `Attesto DPoP algorithm policy left no accepted algorithms`: logged once per
  request when a per-request `:config` callback returns a post-quantum policy
  that empties `:dpop_algs` in `Attesto.Plug.Authenticate`. No request data is
  logged, and the request receives a 401 `invalid_dpop_proof` response.

## Certification

<a href="https://openid.net/certification/certified-openid-connect-implementations/"><img src="https://openid.net/wordpress-content/uploads/2016/04/oid-l-certification-mark-l-rgb-150dpi-90mm.png" alt="OpenID Certified" width="180" align="right"></a>

An authorization server built from `attesto` and `attesto_phoenix` is
[OpenID Certified](https://openid.net/certification/certified-openid-connect-implementations/)
for:

- FAPI 2.0 Security Profile and FAPI 2.0 Message Signing (OP)
- FAPI-CIBA (OP)
- OpenID Connect Basic OP and Config OP
- RP-Initiated, Back-Channel, and Front-Channel Logout, and Session Management
- OpenID4VCI 1.0 issuer and OpenID4VP 1.0 verifier, both with HAIP 1.0

`attesto_client` is separately certified as a Relying Party library and as an
OpenID4VCI and OpenID4VP wallet. The
[standards guide](guides/standards.md#certification) lists the certified
versions and dates.

## Guides

- [Configuration and keys](guides/configuration.md)
- [Protecting a resource server](guides/resource_server.md)
- [Building an authorization server](guides/authorization_server.md)
- [Verifiable credentials](guides/verifiable_credentials.md)
- [Post-quantum deployment](guides/post_quantum.md)
- [Operations](guides/operations.md)
- [Standards coverage and certification](guides/standards.md)
- Upgrading: [custom authorization-code stores](guides/code_store_upgrade.md)

The [CHANGELOG](CHANGELOG.md) records what changed in each release.

## Compatibility

Attesto is a stable `2.x` release. Public functions and behaviour contracts
remain compatible within 2.x where security permits. A security or correctness
fix may tighten validation or a derived default in a minor release; the
CHANGELOG identifies required migrations and behavior changes. Pin an exact
minor version when unchanged behavior is required. The experimental
Internet-Draft modules are outside this contract.

## Development

```sh
mix deps.get
mix test
mix precommit   # format --check-formatted, compile --warnings-as-errors, credo --strict, test
```

The test suite checks Attesto-issued tokens, proofs, and credentials against
reference implementations in other languages. The Python leg drives `joserfc`
and `cryptography` in-process through `erlang_python` and skips itself when
that stack is not installed; install it with `pip install joserfc cryptography`
against the interpreter `erlang_python` loads. The JavaScript leg covers the
wallet formats (SD-JWT VC, mdoc, `jwt_vc_json`, Token Status List) with
`sd-jwt-js`, `@auth0/mdl`, and `jose`; install its dependencies with
`npm install --no-audit --no-fund --prefix test/support/js`.

See [CONTRIBUTING](CONTRIBUTING.md) for the contribution process.

## License

MIT, Copyright (c) Neil Berkman. See [LICENSE](LICENSE).
