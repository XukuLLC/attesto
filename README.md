# Attesto

[![Hex.pm](https://img.shields.io/hexpm/v/attesto)](https://hex.pm/packages/attesto)
[![Hexdocs.pm](https://img.shields.io/badge/docs-hexdocs.pm-blue)](https://hexdocs.pm/attesto)
[![Hex Downloads](https://img.shields.io/hexpm/dt/attesto)](https://hex.pm/packages/attesto)
[![Elixir CI](https://github.com/XukuLLC/attesto/actions/workflows/elixir.yml/badge.svg)](https://github.com/XukuLLC/attesto/actions/workflows/elixir.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/XukuLLC/attesto/blob/main/LICENSE)
[![Elixir](https://img.shields.io/badge/elixir-%E2%89%A5%201.18-purple)](https://elixir-lang.org)
[![OpenID Certified](https://img.shields.io/badge/OpenID-Certified-F78C40)](https://openid.net/certification/certified-openid-connect-implementations/)

A vendor-neutral [OAuth 2.0](https://oauth.net/2/) / [OpenID Connect](https://openid.net/developers/how-connect-works/) engine for Elixir APIs that need modern token security, with first-class support for sender-constrained access tokens: [DPoP](https://datatracker.ietf.org/doc/html/rfc9449) and mutual TLS. It also provides the conn-free protocol pieces for JAR, JARM, token introspection, and FAPI 2.0 Message Signing.

The Attesto family also includes:

- [`attesto_phoenix`](https://hex.pm/packages/attesto_phoenix) — a Phoenix/Ecto
  authorization-server layer over this package.
- [`attesto_client`](https://hex.pm/packages/attesto_client) — OAuth 2.0, OIDC,
  and FAPI client flows and verification.
- [`attesto_mcp`](https://hex.pm/packages/attesto_mcp) — Plug/Phoenix helpers
  for protecting MCP servers.
- [`attesto_mcp_server`](https://hex.pm/packages/attesto_mcp_server) — an
  authenticated MCP server with HTTP and stdio transports.

## Certification

[![FAPI 2.0 Certified — AttestoPhoenix 4.2.0 / Attesto 2.6.1 (2026-10-18)](https://img.shields.io/badge/FAPI_2.0-Certified_(v4.2.0_/_v2.6.1,_2026--10--18)-F78C40)](https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/)
[![FAPI-CIBA Certified — Attesto 1.0 (2026-07-08)](https://img.shields.io/badge/FAPI--CIBA-Certified_(v1.0,_2026--07--08)-F78C40)](https://openid.net/certification/certified-fapi-ciba-openid-providers-profiles/)
[![OpenID Connect Certified — Attesto 1.0.0 / 1.0 (2026-07-04 / 2026-07-08)](https://img.shields.io/badge/OpenID_Connect-Certified_(v1.0.0,_2026--07--04)-F78C40)](https://openid.net/certification/certified-openid-providers-profiles/)
[![Logout Profiles Certified — Attesto 1.0.0 / 1.0 (2026-07-04 / 2026-07-07)](https://img.shields.io/badge/Logout_Profiles-Certified_(v1.0.0,_2026--07--04)-F78C40)](https://openid.net/certification/certified-openid-providers-for-logout-profiles/)
[![Session Management Certified — Attesto 1.0 (2026-07-07)](https://img.shields.io/badge/Session_Management-Certified_(v1.0,_2026--07--07)-F78C40)](https://openid.net/certification/certified-openid-providers-for-logout-profiles/)
[![Relying Party Certified — Attesto 1.0 (2026-07-07)](https://img.shields.io/badge/Relying_Party-Certified_(v1.0,_2026--07--07)-F78C40)](https://openid.net/certification/certified-openid-relying-parties-profiles/)

<a href="https://openid.net/certification/certified-openid-connect-implementations/"><img src="https://openid.net/wordpress-content/uploads/2016/04/oid-l-certification-mark-l-rgb-150dpi-90mm.png" alt="OpenID Certified" width="180" align="right"></a>

Attesto is [OpenID Certified](https://openid.net/certification/certified-openid-connect-implementations/),
as an authorization server built from `attesto` +
[`attesto_phoenix`](https://github.com/XukuLLC/attesto_phoenix), to:

- **FAPI 2.0 Security Profile Final — OP** and **FAPI 2.0 Message Signing
  Final — OP** ([Financial-grade API](https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/)) — `AttestoPhoenix 4.2.0` (`Attesto 2.6.1`), certified `2026-10-18` (and `Attesto 1.0`, certified `2026-07-06`)
- **FAPI-CIBA — OP** (Client-Initiated Backchannel Authentication; poll and ping) — `Attesto 1.0`, certified `2026-07-08`
- **OpenID Connect Core — Basic OP** (`Attesto 1.0.0`, certified `2026-07-04`) and **Config OP** (`Attesto 1.0`, certified `2026-07-08`)
- **RP-Initiated** and **Back-Channel Logout — OP** (`Attesto 1.0.0`, certified `2026-07-04`), and **Front-Channel Logout — OP** (`Attesto 1.0`, certified `2026-07-07`)
- **Session Management — OP** — `Attesto 1.0`, certified `2026-07-07`

The client side, [`attesto_client`](https://github.com/XukuLLC/attesto_client),
is separately certified as a **Relying Party library** (Basic, Config, and
Dynamic RP profiles — `Attesto 1.0`, certified `2026-07-07`) and as an
[**OpenID4VCI 1.0 + HAIP 1.0 wallet**](https://openid.net/certification/certified-oid4vci-haip-final/)
and [**OpenID4VP 1.0 + HAIP 1.0 wallet**](https://openid.net/certification/certified-oid4vp-haip-final/)
(`Attesto Client 2.7.0` / `Attesto 2.3.1`, certified `2026-10-08`).

Attesto also provides the shared credential protocol and cryptography for the
`attesto_phoenix` deployment certified as an
[**OpenID4VCI 1.0 + HAIP 1.0 issuer**](https://openid.net/certification/certified-oid4vci-haip-final/)
and an
[**OpenID4VP 1.0 + HAIP 1.0 verifier**](https://openid.net/certification/certified-oid4vp-haip-final/).
Both cover **SD-JWT VC** and **ISO mdoc**; issuer coverage includes
wallet-initiated and issuer-initiated authorization code flows, and verifier
coverage uses `direct_post.jwt`. The certified deployment versions are
`attesto` **2.2.2**, `attesto_phoenix` **3.5.1**, and `attesto_client` **2.6.1** (certified `2026-10-06`).

Certification runs against the OpenID Foundation's conformance suite and the
results are published on the OIDF site. The FAPI 2.0 certifications — bank-grade
sender-constrained ([DPoP](https://datatracker.ietf.org/doc/html/rfc9449) /
mTLS) tokens with signed request objects (JAR) and responses (JARM) — are the
first for an Elixir provider.

## Where it fits

Most Elixir authentication libraries focus on the application session: signing
in with an external provider, managing user accounts, or creating Phoenix
session cookies. Attesto sits on the token side of the boundary: short-lived,
scoped, locally-verifiable OAuth/OIDC tokens for APIs and machine clients.
That matters for everyday APIs as much as specialized high-assurance systems:
as exploit discovery gets cheaper and faster, stolen bearer tokens and
long-lived credentials become weaker defaults.

Use it when you need to:

1. Verify standards-based API tokens in a resource server. Attesto verifies
   JWT access tokens locally by signature, audience, issuer, and optional
   sender constraint. A stolen sender-constrained token is not enough to call
   the API without the holder's DPoP key or client certificate, and no token
   database or introspection call is required for the normal access-token path.

2. Issue tokens from your own authorization server. Attesto provides the
   protocol pieces: JWT access tokens, ID tokens, JWKS/key handling, DPoP,
   mutual-TLS binding, authorization-code helpers, refresh-token rotation,
   signed authorization requests, JARM response JWTs, token introspection,
   scope algebra, and OAuth error/challenge helpers. Machine-to-machine access
   can use OAuth client credentials with short-lived scoped tokens instead of
   long-lived API keys. Transport and persistence remain separate;
   `attesto_phoenix` supplies the Phoenix/Ecto layer.

This is different from session-oriented libraries such as Ueberauth, Assent,
Pow, AshAuthentication, or `mix phx.gen.auth`: those help your application
authenticate users. Attesto helps your application issue or verify OAuth/OIDC
tokens.

Attesto is the engine, not the framework. It mints and verifies JWTs, binds
them to a sender, and validates proofs and scopes. You bring the principals,
the keys, and the policy. It carries no opinion about your identity provider,
your web layer, or your persistence.

If you want a batteries-included Phoenix authorization server, use
[`attesto_phoenix`](https://github.com/XukuLLC/attesto_phoenix) on top of
this package: endpoints, router helpers, and Ecto-backed stores wired together.

To add a complete authenticated Model Context Protocol (MCP) server, use
[`attesto_mcp_server`](https://hex.pm/packages/attesto_mcp_server). It provides
the server, Phoenix installer, OAuth discovery, and Attesto-backed enforcement.
If you are building a custom MCP transport and only need the protected-resource
boundary, use the lower-level
[`attesto_mcp`](https://hex.pm/packages/attesto_mcp) package.

## Contents

- [Certification](#certification)
- [Where it fits](#where-it-fits)
- [Why this library](#why-this-library)
- [Installation](#installation)
- [Usage](#usage)
  - [Configure once](#configure-once)
  - [Mint and verify a token](#mint-and-verify-a-token)
  - [Sender-constrain a token to a DPoP key](#sender-constrain-a-token-to-a-dpop-key)
  - [Verification option conventions](#verification-option-conventions)
  - [Authorization request and response JWTs](#authorization-request-and-response-jwts)
  - [Token introspection](#token-introspection)
  - [Match scopes](#match-scopes)
- [Verifiable credentials & EU digital identity (OID4VC)](#verifiable-credentials--eu-digital-identity-oid4vc)
- [What you supply / what's in the box](#what-you-supply--whats-in-the-box)
- [RFC coverage](#rfc-coverage)
- [Plug integration (optional)](#plug-integration-optional)
- [Security telemetry](#security-telemetry)
- [Cluster safety](#cluster-safety)
- [Status](#status)
- [Development](#development)
- [License](#license)

## Why this library

- **Vendor-neutral.** No coupling to Auth0, Okta, Cognito, or any particular IdP. The token shape is yours, and the same issuer can serve several kinds of principal (a machine client, a human session) from one signing key and one verifier.
- **Sender-constrained by design.** DPoP (RFC 9449) and certificate-bound tokens (RFC 8705) are part of the core, with the `cnf` binding matrix enforced on both issue and verify.
- **Short-lived and locally verifiable.** Access tokens are signed JWTs that resource servers can verify without a shared token database. Refresh-token rotation, reuse detection, and revocation hooks cover the stateful parts that should stay stateful.
- **Protocol, not policy.** Attesto selects keys by key ID ([`kid`](https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.4)), verifies the configured signing algorithms, canonicalises thumbprints, compares in constant time, and rejects replay. Whether a given principal may hold a given scope stays in your application.
- **Pluggable keys.** Use the bundled static keystore (which derives the public half from the private key so the two can never drift), or implement the `Attesto.Keystore` behaviour against your own KMS or rotation story.
- **Cross-language parity.** The test suite verifies Attesto-issued tokens and proofs against reference implementations in other languages, so the wire format is exactly what other ecosystems expect. The wallet leg covers SD-JWT VC, mdoc, `jwt_vc_json`, and Token Status List artifacts against `sd-jwt-js`, `@auth0/mdl`, and `jose`.

## Installation

```elixir
def deps do
  [
    {:attesto, "~> 2.44"}
  ]
end
```

## Usage

### Configure once

Declare the principal kinds your issuer serves, point Attesto at a keystore, and name your issuer and audience.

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

The `:issuer` must be an `https` URL (RFC 8414 §2), including in development.
Don't downgrade to plain `http` locally — serve a locally-trusted
[mkcert](https://github.com/FiloSottile/mkcert) certificate so `https://localhost`
just works. If you use `attesto_phoenix`, `mix attesto_phoenix.gen.dev_https` and
`AttestoPhoenix.DevTLS.https_opts/1` wire it in one step; see its
[Local HTTPS guide](https://hexdocs.pm/attesto_phoenix/local_https.html).

The static keystore reads its signing key from application config:

```elixir
config :attesto, Attesto.Keystore.Static,
  signing_pem: System.fetch_env!("OAUTH_SIGNING_PRIVATE_KEY_PEM")
```

For non-extractable custody, implement `Attesto.Signer` on the keystore module:
`signing_jwk/0` returns only the public JWK and `sign/2` delegates the encoded
JWS signing input to the HSM/KMS. Keep `verification_pems/0` public-only for
verification and JWKS publication; `signing_pem/0` may be omitted entirely.
Existing PEM keystores need no changes.

Rotation can be inspected without minting a probe token:

```elixir
health = Attesto.Keystore.rotation_health(MyApp.Keystore)
# %{status: :healthy, overlap?: true, signing_kid: "...", keys: [...]}
```

An optional `verification_key_metadata/0` callback keyed by `kid` adds
`:not_after` values. An expired current signer makes health invalid; expired
overlap keys warn. Unknown metadata keys are invalid rather than silently
ignored, and malformed keys or values raise as configuration errors.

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

### Sender-constrain a token to a DPoP key

Pass a JWK thumbprint at issue time, then verify the proof and the binding together on each request.

```elixir
{:ok, token} =
  Attesto.Token.mint(config, principal, dpop_jkt: proof_key_thumbprint)
# token.token_type -> "DPoP"

{:ok, proof} =
  Attesto.DPoP.verify_proof(dpop_proof_jwt,
    http_method: "POST",
    http_uri: "https://api.example.com/documents",
    access_token: token.access_token,
    replay_check: &Attesto.DPoP.ReplayCache.check_and_record/2
  )

{:ok, _claims} =
  Attesto.Token.verify(config, token.access_token, dpop_jkt: proof.jkt)
```

A DPoP- or mTLS-bound token presented without (or with a mismatched) proof is rejected, and a proof presented against a token that is not bound that way is rejected too.
Pass `accepted_algs: ["PS256"]` to the direct verifier when an endpoint and
its clients have coordinated on PS256 proof keys; omit it to retain the
runtime-supported asymmetric set.

### Verification option conventions

Attesto keeps option names aligned with the protocol object being processed.
The following conventions explain the names that intentionally differ across
modules:

- `:lifetime` controls the lifetime of a newly issued object.
  `:max_lifetime` and `:max_lifetime_seconds` bound the lifetime of an object
  being verified. Protocol-specific bounds retain their full names, such as
  `:max_request_lifetime_seconds` for a CIBA request. These options are seconds;
  `:unbounded` is accepted only where the function documentation says so.
- Trusted verification keys are normally the verifier's second positional
  argument, named `trusted_jwks` in the function documentation. A nested proof
  uses a distinct option so its trust source cannot be confused with the outer
  signature: for example, `:key_attestation_trusted_jwks` applies only to the
  embedded key attestation in `Attesto.CredentialProof`. Resolver callbacks,
  such as an OID4VP issuer resolver, remain protocol-specific because they also
  locate metadata rather than merely supplying keys.
- `:accepted_algs` always narrows the library policy; it never enables an
  algorithm that Attesto does not support for verification. FAPI-bound inputs
  such as client assertions, Request Objects, credential proofs, and wallet or
  key attestations default to `Attesto.SigningAlg.fapi_algs/0`. Generic signed
  artifacts such as JWT VCs, identity assertions, status lists, SIOP tokens,
  Entity Statements, and Trust Marks default to
  `Attesto.SigningAlg.allowed/0`. Each verifier documents its own default.
- `:enforce_fapi_alg_policy` applies key-family and curve restrictions in
  addition to `:accepted_algs`. It defaults to `true` only on the protocol
  paths whose profile requires that policy.

All verification allow-lists fail closed: an explicit empty list accepts no
algorithms, and malformed option values raise before cryptographic work begins.

### Authorization request and response JWTs

Attesto verifies signed authorization request objects (JAR / RFC 9101) and can
build signed authorization responses (JARM). Profile policy is explicit data:
the generic defaults stay broadly OpenID-compatible, while
`Attesto.RequestObject.Policy.fapi_message_signing/0` applies the FAPI 2.0
Message Signing request-object rules.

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
`:request_object_jwks`, and `:request_object_audience` options so a transport
layer can enforce request-object policy while keeping controller code thin.

### Token introspection

`Attesto.Introspection` implements the RFC 7662 active-token decision without
owning an HTTP endpoint. Access tokens are introspected with the same verifier
used by resource servers, except the sender-binding proof match is skipped so
the response can echo `cnf` for the resource server to enforce. Refresh tokens
are active only while present, unconsumed, and unexpired in the configured
`Attesto.RefreshStore`.

```elixir
response =
  Attesto.Introspection.introspect(config, token,
    refresh_store: MyApp.RefreshStore,
    token_type_hint: "access_token"
  )

{:ok, signed_response} =
  Attesto.SignedIntrospection.response_jwt(config, resource_server_id, response)
```

The signed response helper emits the RFC 9701
`application/token-introspection+jwt` payload; the HTTP endpoint and content
negotiation belong to the host or integration layer.

### Match scopes

```elixir
catalog = Attesto.Scope.new_catalog(~w(documents.read documents.write reports.read))

Attesto.Scope.grants?(catalog, ["documents.*"], "documents.write")
# => true

Attesto.Scope.grants_all?(catalog, ["documents.read"], ["documents.write"])
# => false
```

## Verifiable credentials & EU digital identity (OID4VC)

Attesto implements the conn-free core of the OpenID for Verifiable Credentials
stack — the issuer and verifier roles behind an EUDI-wallet-facing service —
supporting the [OpenID4VC High Assurance Interoperability Profile
(HAIP)](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html).
As with the rest of the library, these are pure functions and behaviours; the
HTTP endpoints live in `attesto_phoenix`.

Both HAIP credential formats are supported: **IETF SD-JWT VC** and **ISO 18013-5
mdoc (`mso_mdoc`)**, issued and verified, with holder key binding on both.

**JWT credentials**

- `Attesto.JwtVc` — W3C VC Data Model 1.1 credentials signed as compact JWTs,
  the OID4VCI `jwt_vc_json` format: nested `vc` data, registered JWT claim
  mapping, issuer-key verification, and optional RFC 7800 holder `cnf`.

**Selective disclosure**

- `Attesto.SdJwt` — SD-JWT (RFC 9901): issue
  with per-claim disclosures, recursive verify (nested `_sd` + array element
  digests, unused/duplicate-disclosure rejection), and Key Binding JWT
  verification (nonce / audience / `sd_hash`).
- `Attesto.SdJwtVc` — the IETF SD-JWT VC profile (`dc+sd-jwt`):
  `vct`/`iss`/temporal rules, holder `cnf`, and an optional Token Status List
  reference on issued credentials.

**OID4VCI — credential issuance (issuer role)**

- `Attesto.CredentialIssuerMetadata` (§11.2), `Attesto.CredentialOffer` (§4.1,
  by-value/by-reference deep links, authorization_code and pre-authorized_code
  grants keyed by their standard names + `tx_code`),
  `Attesto.CredentialRequest` (§8.2 parse), `Attesto.CredentialResponse` (§8.3
  build, immediate + deferred), `Attesto.CredentialProof`
  (`openid4vci-proof+jwt` holder key proof → `cnf`).

**OID4VP — credential presentation (verifier role)**

- `Attesto.PresentationRequest` (§5, **DCQL** query language),
  `Attesto.VpToken` (§7 verify — mandatory holder binding, nonce/audience
  binding; dispatches SD-JWT VC and mdoc presentations), and
  `Attesto.PresentationSession` (the verifier state machine: single-use
  nonce↔response correlation).

**Encrypted credential exchanges**

- `Attesto.JWE` — bounded compact encryption and authenticated decryption
  with ECDH-ES/P-256 and A128GCM or A256GCM. It rejects noncanonical encoding,
  duplicate protected JSON members, unsupported critical extensions,
  compression, and invalid GCM or ephemeral-key parameters before decryption.
  Select the algorithms and recipient key from authenticated protocol metadata;
  application trust and protocol claim validation remain with the caller.
  Wallet transport and metadata negotiation are implemented by
  [`attesto_client`](https://hex.pm/packages/attesto_client).

**Self-issued identity & DID resolution**

- `Attesto.Siop` — verify SIOPv2 Self-Issued ID Tokens against an embedded
  holder JWK or a locally resolved `did:jwk` / `did:key`, including protected
  verification-method `kid`, subject binding, RP Client ID, nonce, and temporal
  claims.
- `Attesto.Did` — connection-free `did:key` (Ed25519 + P-256) and `did:jwk`
  resolution to public JWKs, plus safe `did:web` parsing. For `did:web`, HTTP,
  TLS, caching, and DID-document key selection stay with the host-supplied
  resolver.

**ISO mdoc / COSE** (optional `:cbor` dependency)

- `Attesto.Mdoc` — issue an IssuerSigned mdoc (MSO, tag-24 `IssuerSignedItemBytes`,
  `deviceKey` holder binding) and verify both IssuerSigned and full OID4VP
  DeviceResponse presentations (device authentication over the OID4VP 1.0
  SessionTranscript). `Attesto.Cose` — minimal COSE_Sign1 (ES256) + COSE_Key.
  These modules compile only when `{:cbor, "~> 1.0"}` is present; without it they
  degrade to a clear "add the optional dependency" error (the same optional-dep
  pattern as [Plug integration](#plug-integration-optional)).

**Revocation**

- `Attesto.StatusList` — IETF Token Status List (`statuslist+jwt`): build, sign,
  verify, and resolve a referenced token's status. `Attesto.StatusListStore` — a
  per-URI index-allocation + status store for issuers.

**Federation & wallet trust**

- `Attesto.Federation.EntityStatement` — build and verify OpenID Federation
  1.0 Entity Statements and self-issued Entity Configurations.
  `Attesto.Federation.TrustChain` validates an already-resolved chain from leaf
  to pinned Trust Anchor; `Attesto.Federation.MetadataPolicy` merges and applies
  the standard policy operators. Fetching and candidate-chain selection stay
  with the host.
- `Attesto.WalletAttestation` — verify the Client Attestation JWT + Client
  Attestation PoP JWT pair used by OAuth Attestation-Based Client
  Authentication against host-trusted Wallet Provider keys.
- `Attesto.KeyAttestation` — verify OID4VCI key-attestation JWTs, their attested
  public keys, nonce/expiry, and optional key-storage, user-authentication, and
  certification assurance claims.

## What you supply / what's in the box

| What you supply | What's in the box |
| --- | --- |
| Principal definitions (`Attesto.PrincipalKind`) | Token issue and verify (`Attesto.Token`) |
| Signing / verification keys, rotation (`Attesto.Keystore`) | JWS signing, `kid` selection, claim validation |
| Authorization policy ("may this principal do X?") | DPoP proof verification + replay protection (`Attesto.DPoP`) |
| HTTP layer, routing, plugs | mTLS certificate-binding checks (`Attesto.MTLS`) |
| Persistence, sessions, IdP integration | Scope grant-form matching (`Attesto.Scope`) |
| Issuer / audience values (`Attesto.Config`) | JAR, JARM, and introspection primitives |
| Client stores, PAR stores, endpoint rendering | Canonical SHA-256 thumbprints (`Attesto.Thumbprint`) |
| Credential claim values, issuer and trust keys, revocation policy | JWT VC + SD-JWT VC + mdoc issue/verify, OID4VCI/OID4VP, SIOPv2, DID, Federation, wallet/key attestation, and Token Status List primitives ([OID4VC](#verifiable-credentials--eu-digital-identity-oid4vc)) |

If a decision depends on your business rules, it is yours. If it is a wire-format or cryptographic check defined by an RFC, it is Attesto's.

## Post-quantum policy

RFC 9964 ML-DSA JWS, AKP JWKs, JWKS publication, and DPoP are available only
through explicit post-quantum options. RFC 9881 ML-DSA certificate paths
and RFC 10073 Composite ML-DSA certificate paths similarly require
`post_quantum: true`. Composite path verification checks both components and
uses an OpenSSL 3.5+ executable for the RFC's non-empty ML-DSA context. The
existing signing, DPoP, client, and FAPI 2.0 defaults remain classical and
unchanged.

`Attesto.JWE.HPKE` is an experimental implementation of the post-quantum HPKE
JWE algorithms in draft-ietf-jose-hpke-pq-pqt-02, for interoperability
testing. It runs only when a call names that draft revision. `Attesto.JWE`,
credential encryption, and every profile default stay on ECDH-ES.

`Attesto.JWS.CompositeMLDSA` is an experimental implementation of the composite
ML-DSA JWS algorithms in draft-ietf-jose-pq-composite-sigs-07 (ML-DSA paired
with ECDSA or Ed25519), under the same rule: every call names the draft
revision, and `Attesto.JWS`, keystores and every profile default never select
these algorithms.

Use `mix attesto.crypto.audit` to inventory the running OTP/OpenSSL stack and
read the [post-quantum deployment guide](guides/post_quantum.md) before enabling
a new algorithm. The guide covers RFC 10024 hybrid TLS, rollover, fallback,
interoperability, and the encrypted-JOSE boundary.

## RFC coverage

| RFC | Title | Status |
| --- | --- | --- |
| RFC 7519 | JSON Web Token (JWT) | Supported |
| RFC 7515 | JSON Web Signature (JWS) | Supported |
| RFC 7518 | JSON Web Algorithms (JWA) — the signing/verification alg set behind the JWT/JWS support | Supported (`Attesto.SigningAlg`) |
| RFC 9864 | Fully-Specified Algorithms for JOSE and COSE (`Ed25519` / `Ed448`) | Supported (`Attesto.SigningAlg`) |
| RFC 9964 | ML-DSA for JOSE and COSE, including AKP JWKs | JOSE/AKP portions supported with explicit opt-in (`Attesto.MLDSA`); COSE integration not yet exposed |
| RFC 9881 | Internet X.509 PKI Algorithm Identifiers for ML-DSA | Supported with explicit opt-in (`Attesto.X509`) |
| RFC 10073 | Composite ML-DSA Signatures for X.509 | All 18 registered certificate algorithms supported for verification with explicit opt-in (`Attesto.X509`); no JOSE composite-key representation |
| RFC 10024 | TLS 1.3 hybrid ML-KEM key exchange groups | Runtime/deployment capability; inventoried by `Attesto.CryptoAudit` |
| `draft-ietf-jose-hpke-pq-pqt-02` | JOSE HPKE PQ and PQ/T Algorithm Registrations | Experimental (`Attesto.JWE.HPKE`): `HPKE-8`, `HPKE-9`, `HPKE-10`, `HPKE-12`, `HPKE-13` and their `-KE` forms in the compact serialization, with a per-call draft opt-in. Decryption and key generation need ML-KEM seed import in `:crypto`, which OTP 29.2 lacks |
| RFC 7517 | JSON Web Key (JWK) | Supported |
| RFC 7638 | JWK Thumbprint | Supported |
| RFC 7800 | Proof-of-Possession Key Semantics (`cnf`) | Supported |
| RFC 8705 | Mutual-TLS / Certificate-Bound Access Tokens | Supported |
| RFC 9449 | Demonstrating Proof of Possession (DPoP) | Supported |
| RFC 6749 §4.1 | Authorization-code grant (single-use, PKCE-mandatory) | Supported |
| RFC 6749 §6 / §10.4 | Refresh-token rotation + reuse detection | Supported |
| RFC 6749 §3.3 | Access-token scope | Supported |
| RFC 9700 | OAuth 2.0 Security BCP — the current best-practice hardening (PKCE-everywhere, refresh rotation + reuse detection, registered redirect URIs) | Supported |
| RFC 10017 | OAuth 2.0 for Browser-Based Applications (BCP 212) | Supported |
| RFC 7523 §4 | JWT-assertion grant (`jwt-bearer`; ID-JAG draft) | Supported |
| RFC 8707 | Resource Indicators (`resource` → token `aud`) | Supported (one or more resources; `Attesto.ResourceIndicator`) |
| RFC 9470 | Step-Up Authentication Challenge (`acr`/`auth_time`) | Supported (`Attesto.StepUp`) |
| RFC 8628 | Device Authorization Grant (`device_code`/`user_code` polling) | Supported (`Attesto.DeviceCode`) |
| CIBA Core 1.0 | Client-Initiated Backchannel Authentication (poll/ping; signed requests per FAPI-CIBA) | Supported (`Attesto.CIBA`) |
| RFC 7636 | Proof Key for Code Exchange (PKCE) | Supported (S256) |
| RFC 8252 §7.3 | OAuth 2.0 for Native Apps — loopback interface redirection (variable port) | Supported (`Attesto.RedirectURI`). The core defaults to exact RFC 6749 §3.1.2.3 matching; the caller opts a request in with `redirect_uri_matching: :exact_allow_loopback_port`. `attesto_phoenix` selects it per client from its `client_native?` mark |
| RFC 8414 | Authorization Server Metadata (discovery) | Supported |
| RFC 9126 | Pushed Authorization Requests (PAR) — the client pushes the auth request to the AS for a one-time `request_uri`, so request params never ride the browser/URL | Supported (discovery advertisement + request-object primitives; the `request_uri` endpoint/store live in `attesto_phoenix`) |
| RFC 9728 | Protected Resource Metadata | Supported |
| CIMD draft | Client ID Metadata Documents (`https`-URL client ids) | Supported |
| RFC 7517 | JSON Web Key Set publication (JWKS endpoint) | Supported |
| RFC 7009 | Token Revocation (refresh-token family) | Supported |
| RFC 9449 §8 | DPoP server-issued nonce | Supported |
| RFC 9068 | JWT access-token `typ: "at+jwt"` header | Supported |
| RFC 9101 | JWT Secured Authorization Request (JAR) | Supported |
| JARM | JWT Secured Authorization Response Mode | Supported |
| RFC 7662 | OAuth 2.0 Token Introspection | Core primitive |
| RFC 9701 | JWT Response for OAuth Token Introspection | Core primitive |
| FAPI 2.0 Message Signing | JAR/JARM/signed introspection primitives | Core primitives |
| SD-JWT (RFC 9901) | Selective Disclosure JWT (issue + recursive verify + KB-JWT) | Supported (`Attesto.SdJwt`) |
| SD-JWT VC (`draft-ietf-oauth-sd-jwt-vc-28`) | SD-JWT-based Verifiable Digital Credentials (`dc+sd-jwt`) | Supported (`Attesto.SdJwtVc`) |
| W3C VC Data Model 1.1 / OID4VCI `jwt_vc_json` | W3C Verifiable Credentials signed as compact JWTs | Supported (`Attesto.JwtVc`) |
| OpenID4VCI 1.0 (2025-09-16) | Verifiable Credential Issuance (issuer role: metadata, offer, pre-auth + auth_code grants, credential/nonce endpoints, batch) | Supported (core primitives; endpoints in `attesto_phoenix`) |
| OpenID4VP 1.0 (2025-07-09) | Verifiable Presentations (verifier role: DCQL, `vp_token` verify, `direct_post`/`direct_post.jwt`, x509 client-id) | Supported (core primitives; endpoints in `attesto_phoenix`) |
| SIOPv2 | Self-Issued OpenID Provider v2 ID Token verification | Supported (`Attesto.Siop`) |
| OpenID Federation 1.0 Final (2026-02-17) | Entity Statements, Entity Configurations, Trust Chains, and metadata policies | Supported (`Attesto.Federation.{EntityStatement, TrustChain, MetadataPolicy}`) |
| W3C DID Core (`did:key` / `did:jwk` / `did:web`) | Connection-free DID resolution and host-mediated `did:web` resolution | Supported (`Attesto.Did`) |
| OAuth Attestation-Based Client Authentication (`draft-ietf-oauth-attestation-based-client-auth`) | Wallet/Client Attestation JWT + proof-of-possession JWT verification | Supported (`Attesto.WalletAttestation`) |
| ISO/IEC 18013-5:2021 | Mobile documents (mdoc / `mso_mdoc`: IssuerSigned + MSO + device auth) | Supported (`Attesto.Mdoc`, optional `:cbor`) |
| RFC 9052 / RFC 9053 (COSE) | COSE_Sign1 (ES256) + COSE_Key, as used by mdoc | Supported (`Attesto.Cose`, optional `:cbor`) |
| Token Status List (`draft-ietf-oauth-status-list-22`) | `statuslist+jwt` revocation | Supported (`Attesto.StatusList`) |
| OID4VC HAIP 1.0 (2025-12-24) | High Assurance Interoperability Profile (SD-JWT VC + mdoc, DCQL, encrypted responses) | Supported; [issuer/verifier certification](#certification) with `attesto_phoenix` |

## Plug integration (optional)

The core is plain functions, but a thin optional Plug layer wires them to
a Phoenix/Plug pipeline so you don't hand-roll header parsing, `htu`
construction, replay enforcement, the mTLS thumbprint handoff, or the
standard error responses:

```elixir
plug Attesto.Plug.Authenticate,
  config: &MyApp.Attesto.config/0,
  origin: "https://api.example",
  replay_check: &MyApp.DPoPReplay.check_and_record/2,
  dpop_bound_access_tokens_required: true,
  cert_der: &MyApp.TLS.client_cert_der/1

plug Attesto.Plug.RequireScopes, ["documents.read"]
```

`Authenticate` parses `Authorization: Bearer …` / `DPoP …`, verifies the
DPoP proof and the access token (and the mTLS binding when `:cert_der`
returns a certificate), and assigns the verified claims. `:origin` is the
origin clients address this resource server by; a DPoP proof must name it.
Without `:origin` (or an `:htu` callback) the origin is taken from the
request's `Host` header.
Set `dpop_bound_access_tokens_required: true` for a DPoP-only resource. It
requires replay protection (or the explicit single-node acknowledgement),
rejects Bearer presentation before token verification, and returns a `DPoP`
challenge carrying the verifier's actual `algs` list. Advertise the same policy
as `dpop_bound_access_tokens_required: true` in RFC 9728 protected-resource
metadata. Set `dpop_algs: [...]` to narrow proof verification; Attesto uses the
same runtime-filtered list for verification, challenges, and derived metadata,
and rejects a policy that enables no supported algorithm.
`Attesto.Plug.OAuthError` renders the RFC 6750 / RFC 9449 responses
(`WWW-Authenticate`, `DPoP-Nonce`, `invalid_token`, `invalid_dpop_proof`,
`insufficient_scope`, `use_dpop_nonce`). `Plug` is an optional dependency:
add it only if you use this layer. The token-endpoint grant logic stays
yours - client auth, policy, and store wiring are too host-specific for a
fixed plug.

## Security telemetry

Most refusals are routine — an expired token, an unknown client, a scope
that was not granted. Attesto emits the security indicators below, plus
operational events when refresh rotation cannot commit, recover, or read
trustworthy state and when introspection cannot read its store. Each is a
[`telemetry`](https://hexdocs.pm/telemetry) event, so it can reach a pager
or a SIEM without wrapping every call site:

| Event | Fires when |
|---|---|
| `[:attesto, :refresh_token, :reuse_detected]` | the bound client presents a rotated refresh token again outside its safe fixed-window retry conditions — family revocation is attempted first; inspect `metadata.revocation` to determine whether containment succeeded |
| `[:attesto, :refresh_token, :client_mismatch]` | a refresh token is presented without its bound client or by another client — the rotation is refused before expiry, the family lock and reuse detection, and nothing is revoked; `metadata.consumed` says whether the token had already been rotated, which is the case a host may choose to treat as a leak |
| `[:attesto, :refresh_token, :rotation_state_failed]` | refresh rotation could not commit, recover, or read trustworthy state — the rotation is denied; `metadata.revocation` says whether containment succeeded, failed, was already completed atomically, or was unnecessary because nothing changed. This is an operational fault, **not** an allegation of reuse |
| `[:attesto, :introspection, :refresh_store_failed]` | refresh-token introspection cannot read its store reliably; the response stays indistinguishable from an inactive token while this operational signal is emitted |
| `[:attesto, :keystore, :verification_keys_failed]` | a verification callback or inventory is unusable; request verification fails closed and direct/JWKS reads raise rather than using a partial set |
| `[:attesto, :dpop, :replay_detected]` | a DPoP proof carries a `jti` the replay store already recorded |
| `[:attesto, :token, :sender_constraint_mismatch]` | a DPoP- or mTLS-bound token is presented with the wrong proof of possession |

**Indicators, not verdicts.** None of them proves theft. A client can
present its own bound token under a second key as often as it likes, and a
key rotation or a stale cached key produces the same mismatch innocently —
so rate-limit and correlate before paging. `reuse_detected` is the one worth
escalating fastest, because family revocation is attempted; inspect
`metadata.revocation` to determine whether containment succeeded. A
rotation that finds its family revoked underneath it returns
`:grant_revoked` and emits **nothing**: an ordinary logout can cause it,
and the library cannot tell the two apart.

**Handlers run synchronously.** `:telemetry` invokes them on the calling
process with no timeout, so a handler that blocks blocks the refusal that
produced the event. Hand work to a queue and return.

```elixir
:telemetry.attach_many(
  "attesto-security",
  Attesto.Telemetry.events(),
  &MyApp.Security.handle_event/4,
  nil
)
```

Metadata carries correlation handles — `family_id`, `client_id`,
`subject`, `jti`, `binding`, `reason`. No token, code, secret, or assertion
is ever copied into an event, in plaintext or hashed, and nothing emitted
can be presented to obtain anything.

Some of those handles are read out of credentials, though — `jti` from the
DPoP proof, `client_id` from the presented token — and carry whatever their
author put there. `jti` in particular is the client's to choose. Treat
metadata as untrusted input wherever the handler sends it, and treat the
events as indicators to correlate rather than proof of theft;
`Attesto.Telemetry` covers both. Event names and metadata keys are public
API.

**Never use `jti`, `client_id`, `presented_client_id`, `subject`, or `family_id` as metric labels.**
Their values are attacker controlled or have unbounded cardinality, so a
remote party can create an unbounded number of time series and exhaust the
metrics backend. Hashing or truncating a value does not bound its cardinality.
Use bounded fields such as the event name, `binding`, or `reason` for metric
labels, and keep per-identifier correlation in appropriately protected logs.

Routine failures are deliberately **not** events. Emitting them would bury
these signals in traffic that is simply what a healthy authorization server
looks like.

## Cluster safety

Refresh issuance accepts `family_ttl: seconds` in addition to the inactivity
`ttl`. The resulting optional canonical-context `family_expires_at` deadline
caps the initial token and every successor, including lost-response retries,
as required for preestablished refresh expiry by
[RFC 10017 §6.3.2.3](https://www.rfc-editor.org/rfc/rfc10017.html#section-6.3.2.3).
Stores must preserve this key and value exactly. Existing families without it
retain their inactivity policy. Issue and rotation results expose the actual
absolute `expires_at` for applications that communicate credential expiry.

An attested client can additionally issue a family with canonical-context
`attestation_jkt`, the verified Client Instance Key thumbprint, and must pass
the same thumbprint as a rotation option. This is independent of `dpop_jkt`.
Stores must preserve both the presence and value of the binding. An unbound
legacy family cannot acquire this binding during refresh; authorize again to
establish it from the initial verified attestation.

The engine is pure and stateless, so it is **cluster-safe by
construction**: the same token/proof verifies to the same result on any
node. All *state* (authorization codes, refresh-token families, seen DPoP
`jti` values, DPoP nonces) lives behind storage behaviours whose contracts
mandate the atomic primitives (atomic `take`, atomic refresh-family
`rotate`, sticky family revocation). Implement those behaviours over a
shared store (Postgres, Redis) and the whole system is cluster-safe — or
take [`attesto_phoenix`](https://hex.pm/packages/attesto_phoenix), which
ships Ecto implementations of all of them (including
`AttestoPhoenix.Store.EctoReplayCheck`, whose unique constraint on `jti`
makes the DPoP record-and-check atomic across nodes) with migrations and
an expiry sweeper.

Attesto 2 requires custom `Attesto.RefreshStore` adapters to implement
`rotate/4`. That one family-serialized transaction consumes the parent,
persists its complete fixed-window retry state, and inserts the child. It must
also serialize against `revoke_family/1`; `get/1` must use strong primary reads,
not an eventually consistent replica. A positive rotation grace requires the
credential-equivalent successor state to be protected with authenticated
encryption under stable key material shared by every serving node and
deployment. Strict `rotation_grace_seconds: 0` stores only a non-secret
tombstone. `insert/1` reports a token-hash or family-generation
`{:error, :conflict}` without storing the candidate; successful `rotate/4`
returns the exact committed parent and child snapshots. An expired ancestor
can still revoke its family when the caller is authorized, protecting live
descendants. See `Attesto.RefreshStore` for the complete callback contract and
failure outcomes.

Authorization-code `:family_id` is provenance only in Attesto 2: public
`RefreshToken.issue/3` always creates a new family and rejects caller-supplied
continuation IDs. After redeeming the code, call
`AuthorizationCode.issue_refresh_and_finalize/6` with a refresh context whose
subject and client match the redeemed grant and whose scope and resource lists
are subsets of that grant. It owns `RefreshToken.issue/3`, captures the
returned family ID, and binds replay containment to the family actually
issued; no caller-supplied family ID can enter the flow. Keep
`AuthorizationCode.finalize/3` for code flows that issue no refresh token; its
replay marker records no family provenance. Construct all access-token and
ID-token response fields first, then call the composition API and add its
returned refresh token only after `{:ok, issued}`; issuance errors leave the
code spent but unfinalized, while finalization errors never report success.

The 2.0 stateful-grant adapters also keep their boundary rules explicit:
device user-code lengths are restricted to 8..64; security-sensitive boolean
options accept only `true` or `false` (omission uses the secure default and
`nil` is not an opt-out); and CIBA approvals carry the achieved `acr` through
to the redeemed grant.

The bundled ETS reference stores are deliberately **single-node**. A captured
credential would otherwise be replayable once per node.
`Attesto.DPoP.ReplayCache` starts only as
`{Attesto.DPoP.ReplayCache, single_node?: true}`: the host states that the
deployment runs one node, because a node cannot detect others that are not
connected to it. A deployment with more than one node configures one shared
`:replay_check` on every node, such as `AttestoPhoenix.Store.EctoReplayCheck`,
and does not supervise the local cache. A deploy that starts the new node
before stopping the old one has two nodes for that interval, and a proof one
of them accepted is accepted once more by the other. The other ETS stores keep
their connected-peer guard and its `:multi_node_acknowledged?` option.

## Status

A stable `2.x` release. Public functions and behaviour contracts remain compatible within 2.x where security permits. Security and correctness fixes may tighten validation or derived defaults in a minor release; the CHANGELOG identifies required migrations and behavior changes. Pin an exact minor when unchanged behavior is required. Implemented and tested: token issue/verify, DPoP, RFC 8705 mTLS client authentication and certificate-bound tokens, extractable and non-extractable signing, rotation health, scope, keystore, PKCE validation, JWKS publication, OIDC discovery, the authorization-code grant (single-use, optionally DPoP-bound), refresh-token rotation with reuse detection, token revocation (RFC 7009, refresh-token family), Pushed Authorization Request primitives (RFC 9126), Resource Indicators (RFC 8707), signed request-object policy (JAR) and JARM response signing, token introspection and signed introspection response JWTs, Step-Up Authentication challenges (RFC 9470), the JWT-assertion (`jwt-bearer`) grant, the Device Authorization Grant (RFC 8628), Client-Initiated Backchannel Authentication (CIBA; poll/ping, signed requests per FAPI-CIBA), the RP-Initiated / Back-Channel / Front-Channel Logout and Session Management primitives, RFC 9728 protected-resource metadata, Client ID Metadata Document (CIMD) verification, and `:telemetry` events for security-relevant refusals. The stateful grants run against documented storage behaviours with ETS reference implementations included; a production host either takes the Ecto implementations from `attesto_phoenix` or writes its own atomic adapters. Cross-language parity tests check Attesto-issued artifacts against a reference implementation in another language. Pin to `~> 2.38`.

## Authentication freshness and logout hints

`Attesto.AuthorizationRequest.check_prompt_login(request, auth_time, since,
allowance: 0, now: now)` checks `prompt=login` against the request or park instant
without reading a clock or store. It returns `:reauthentication_required` for an
older authentication, `:auth_time_required` for a missing time, or
`:invalid_auth_time` for an invalid/future time (OpenID Connect Core §3.1.2.3).

`Attesto.EndSession.parse(config, params, require_typ: true)` requires the
`id_token_hint` JOSE type. The default remains false; accepted types are `JWT`
and `application/jwt`, case-insensitive (RFC 8725 §3.11; RFC 7515 §4.1.9).
The existing `on_invalid_hint` rejection/discard policy also handles a missing
required type. The option does not require a hint to be present.


## Development

```sh
mix deps.get
mix test
mix precommit   # format --check-formatted, compile --warnings-as-errors, credo --strict, test
```

The cross-language parity tests drive a reference `joserfc` / `cryptography`
stack in-process via `erlang_python` and run as part of `mix test` (they
self-skip when that Python stack is not installed). Install it with
`pip install joserfc cryptography` against the interpreter `erlang_python`
loads. The JavaScript parity leg covers the wallet formats with `sd-jwt-js`,
`@auth0/mdl`, and `jose`; install its test-only dependencies with
`npm install --no-audit --no-fund --prefix test/support/js`.

## Error log messages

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

## License

MIT, Copyright (c) Neil Berkman. See [LICENSE](LICENSE).
