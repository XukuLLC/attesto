# Standards coverage and certification

This page maps each supported specification to the module that implements
it, then lists the OpenID Foundation certifications.

"Core primitives" means Attesto implements the protocol logic and the HTTP
endpoint belongs to the host or to
[`attesto_phoenix`](https://hex.pm/packages/attesto_phoenix).

## Tokens, keys, and signatures

| Specification | Coverage |
| --- | --- |
| RFC 7519, JSON Web Token (JWT) | Supported |
| RFC 7515, JSON Web Signature (JWS) | Supported |
| RFC 7518, JSON Web Algorithms (JWA) | Supported: the signing and verification algorithm set (`Attesto.SigningAlg`) |
| RFC 9864, Fully-Specified Algorithms for JOSE and COSE (`Ed25519`, `Ed448`) | Supported (`Attesto.SigningAlg`) |
| RFC 7517, JSON Web Key (JWK) and JWK Set publication | Supported (`Attesto.JWKS`) |
| RFC 7638, JWK Thumbprint | Supported |
| RFC 9068, JWT access tokens (`typ: "at+jwt"`) | Supported (`Attesto.Token`) |

## Sender-constrained tokens

| Specification | Coverage |
| --- | --- |
| RFC 7800, Proof-of-Possession Key Semantics (`cnf`) | Supported |
| RFC 9449, Demonstrating Proof of Possession (DPoP) | Supported (`Attesto.DPoP`) |
| RFC 9449 §8, DPoP server-issued nonce | Supported (`Attesto.DPoP.NonceStore`) |
| RFC 8705, Mutual-TLS client authentication and certificate-bound access tokens | Supported (`Attesto.MTLS`) |

## OAuth 2.0 grants and endpoints

| Specification | Coverage |
| --- | --- |
| RFC 6749 §4.1, authorization-code grant (single use, PKCE by default) | Supported (`Attesto.AuthorizationCode`) |
| RFC 7636, Proof Key for Code Exchange (PKCE) | Supported, S256 only (`Attesto.PKCE`) |
| RFC 6749 §6 and §10.4, refresh-token rotation and reuse detection | Supported (`Attesto.RefreshToken`) |
| RFC 6749 §3.3, access-token scope | Supported (`Attesto.Scope`) |
| RFC 9700, OAuth 2.0 Security Best Current Practice (PKCE everywhere, refresh rotation with reuse detection, registered redirect URIs) | Supported |
| RFC 10017, OAuth 2.0 for Browser-Based Applications (BCP 212) | Supported |
| RFC 8252 §7.3, loopback redirection with a variable port for native apps | Supported (`Attesto.RedirectURI`). The default is exact RFC 6749 §3.1.2.3 matching; the caller opts a request in with `redirect_uri_matching: :exact_allow_loopback_port`. `attesto_phoenix` selects it per client from its `client_native?` mark |
| RFC 7523 §4, JWT-assertion grant (`jwt-bearer`; ID-JAG draft) | Supported (`Attesto.IdentityAssertion`) |
| RFC 8628, Device Authorization Grant | Supported (`Attesto.DeviceCode`) |
| CIBA Core 1.0, Client-Initiated Backchannel Authentication (poll and ping; signed requests per FAPI-CIBA) | Supported (`Attesto.CIBA`) |
| RFC 8707, Resource Indicators (`resource` to token `aud`) | Supported for one or more resources (`Attesto.ResourceIndicator`) |
| RFC 9470, Step-Up Authentication Challenge (`acr`, `auth_time`) | Supported (`Attesto.StepUp`) |
| RFC 7009, Token Revocation (refresh-token family) | Supported (`Attesto.Revocation`) |
| RFC 7662, Token Introspection | Core primitives (`Attesto.Introspection`) |
| RFC 9701, JWT Response for Token Introspection | Core primitives (`Attesto.SignedIntrospection`) |
| RFC 9101, JWT-Secured Authorization Request (JAR) | Supported (`Attesto.RequestObject`) |
| JARM, JWT Secured Authorization Response Mode | Supported (`Attesto.JARM`) |
| RFC 9126, Pushed Authorization Requests (PAR) | Discovery advertisement and request-object primitives; the `request_uri` endpoint and store are in `attesto_phoenix` |
| FAPI 2.0 Message Signing | Core primitives: JAR, JARM, signed introspection |

## Metadata and client identity

| Specification | Coverage |
| --- | --- |
| RFC 8414, Authorization Server Metadata | Supported (`Attesto.Discovery`) |
| OpenID Connect Discovery 1.0 | Supported (`Attesto.OpenIDDiscovery`) |
| RFC 9728, Protected Resource Metadata | Supported (`Attesto.ProtectedResourceMetadata`) |
| Client ID Metadata Documents (`draft-ietf-oauth-client-id-metadata-document-03`) | Supported (`Attesto.ClientIdMetadata`) |

## OpenID Connect

| Specification | Coverage |
| --- | --- |
| OpenID Connect Core 1.0 | ID tokens (`Attesto.IDToken`), pairwise subjects (`Attesto.PairwiseSubject`), signed UserInfo (`Attesto.SignedUserInfo`) |
| RP-Initiated Logout 1.0 | Supported (`Attesto.EndSession`) |
| Back-Channel Logout 1.0 | Supported (`Attesto.LogoutToken`) |
| Front-Channel Logout 1.0 | Supported (`Attesto.FrontChannelLogout`) |
| Session Management 1.0 | Supported (`Attesto.SessionState`) |

## Verifiable credentials

| Specification | Coverage |
| --- | --- |
| RFC 9901, Selective Disclosure JWT (issue, recursive verify, KB-JWT) | Supported (`Attesto.SdJwt`) |
| SD-JWT VC (`draft-ietf-oauth-sd-jwt-vc-28`, `dc+sd-jwt`) | Supported (`Attesto.SdJwtVc`) |
| W3C VC Data Model 1.1, OID4VCI `jwt_vc_json` | Supported (`Attesto.JwtVc`) |
| OpenID4VCI 1.0 (2025-09-16), issuer role: metadata, offer, pre-authorized and authorization-code grants, credential and nonce endpoints, batch | Core primitives; endpoints in `attesto_phoenix` |
| OpenID4VP 1.0 (2025-07-09), verifier role: DCQL, `vp_token` verify, `direct_post` and `direct_post.jwt`, x509 client ID | Core primitives; endpoints in `attesto_phoenix` |
| OID4VC HAIP 1.0 (2025-12-24): SD-JWT VC and mdoc, DCQL, encrypted responses | Supported; see [Certification](#certification) |
| SIOPv2, Self-Issued ID Token verification | Supported (`Attesto.Siop`) |
| OpenID Federation 1.0 Final (2026-02-17): Entity Statements, Entity Configurations, Trust Chains, metadata policies, Trust Marks | Supported (`Attesto.Federation.EntityStatement`, `Attesto.Federation.TrustChain`, `Attesto.Federation.MetadataPolicy`, `Attesto.Federation.TrustMark`) |
| W3C DID Core (`did:key`, `did:jwk`, `did:web`) | Connection-free resolution, and host-mediated `did:web` (`Attesto.Did`) |
| OAuth Attestation-Based Client Authentication (`draft-ietf-oauth-attestation-based-client-auth`) | Supported (`Attesto.WalletAttestation`) |
| ISO/IEC 18013-5:2021, mdoc (`mso_mdoc`: IssuerSigned, MSO, device authentication) | Supported (`Attesto.Mdoc`, optional `:cbor`) |
| RFC 9052 and RFC 9053 (COSE): COSE_Sign1 with ES256, COSE_Key | Supported as used by mdoc (`Attesto.Cose`, optional `:cbor`) |
| Token Status List (`draft-ietf-oauth-status-list-22`, `statuslist+jwt`) | Supported (`Attesto.StatusList`) |

## Post-quantum

Each of these needs an explicit opt-in. The
[post-quantum deployment guide](post_quantum.md) covers them.

| Specification | Coverage |
| --- | --- |
| RFC 9964, ML-DSA for JOSE and COSE, including AKP JWKs | JOSE and AKP portions (`Attesto.MLDSA`); COSE integration is not exposed |
| RFC 9881, X.509 algorithm identifiers for ML-DSA | Supported (`Attesto.X509`) |
| RFC 10073, Composite ML-DSA signatures for X.509 | All 18 registered certificate algorithms, for verification (`Attesto.X509`); no JOSE composite-key representation |
| RFC 10024, TLS 1.3 hybrid ML-KEM key exchange groups | A runtime and deployment capability, inventoried by `Attesto.CryptoAudit` |
| `draft-ietf-jose-hpke-pq-pqt-02`, JOSE HPKE PQ and PQ/T algorithms | Experimental (`Attesto.JWE.HPKE`): `HPKE-8`, `HPKE-9`, `HPKE-10`, `HPKE-12`, `HPKE-13` and their `-KE` forms in the compact serialization, with a per-call draft opt-in. Decryption and key generation need ML-KEM seed import in `:crypto`, which OTP 29.2 lacks |
| `draft-ietf-jose-pq-composite-sigs-07`, composite ML-DSA for JOSE | Experimental (`Attesto.JWS.CompositeMLDSA`), with a per-call draft opt-in |

## Cross-language checks

The test suite verifies Attesto-issued tokens and proofs against reference
implementations in other languages. The wallet formats (SD-JWT VC, mdoc,
`jwt_vc_json`, Token Status List) are checked against `sd-jwt-js`,
`@auth0/mdl`, and `jose`.

## Certification

[![FAPI 2.0 Certified — AttestoPhoenix 4.2.0 / Attesto 2.6.1 (2026-10-18)](https://img.shields.io/badge/FAPI_2.0-Certified_(v4.2.0_/_v2.6.1,_2026--10--18)-F78C40)](https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/)
[![FAPI-CIBA Certified — Attesto 1.0 (2026-07-08)](https://img.shields.io/badge/FAPI--CIBA-Certified_(v1.0,_2026--07--08)-F78C40)](https://openid.net/certification/certified-fapi-ciba-openid-providers-profiles/)
[![OpenID Connect Certified — Attesto 1.0.0 / 1.0 (2026-07-04 / 2026-07-08)](https://img.shields.io/badge/OpenID_Connect-Certified_(v1.0.0,_2026--07--04)-F78C40)](https://openid.net/certification/certified-openid-providers-profiles/)
[![Logout Profiles Certified — Attesto 1.0.0 / 1.0 (2026-07-04 / 2026-07-07)](https://img.shields.io/badge/Logout_Profiles-Certified_(v1.0.0,_2026--07--04)-F78C40)](https://openid.net/certification/certified-openid-providers-for-logout-profiles/)
[![Session Management Certified — Attesto 1.0 (2026-07-07)](https://img.shields.io/badge/Session_Management-Certified_(v1.0,_2026--07--07)-F78C40)](https://openid.net/certification/certified-openid-providers-for-logout-profiles/)
[![Relying Party Certified — Attesto 1.0 (2026-07-07)](https://img.shields.io/badge/Relying_Party-Certified_(v1.0,_2026--07--07)-F78C40)](https://openid.net/certification/certified-openid-relying-parties-profiles/)

Certification runs against the OpenID Foundation's conformance suite, and the
Foundation publishes the results.

### Authorization server

An authorization server built from `attesto` and
[`attesto_phoenix`](https://hex.pm/packages/attesto_phoenix) is
[OpenID Certified](https://openid.net/certification/certified-openid-connect-implementations/)
for these profiles:

| Profile | Certified version | Date |
| --- | --- | --- |
| [FAPI 2.0 Security Profile Final and FAPI 2.0 Message Signing Final, OP](https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/) | AttestoPhoenix 4.2.0 with Attesto 2.6.1 | 2026-10-18 |
| FAPI 2.0 Security Profile Final and FAPI 2.0 Message Signing Final, OP | Attesto 1.0 | 2026-07-06 |
| FAPI-CIBA OP (poll and ping) | Attesto 1.0 | 2026-07-08 |
| OpenID Connect Core, Basic OP | Attesto 1.0.0 | 2026-07-04 |
| OpenID Connect Core, Config OP | Attesto 1.0 | 2026-07-08 |
| RP-Initiated Logout OP and Back-Channel Logout OP | Attesto 1.0.0 | 2026-07-04 |
| Front-Channel Logout OP | Attesto 1.0 | 2026-07-07 |
| Session Management OP | Attesto 1.0 | 2026-07-07 |

The FAPI 2.0 profiles cover sender-constrained tokens (DPoP or mTLS) with
signed request objects (JAR) and signed responses (JARM). They are the first
FAPI 2.0 certifications for an Elixir provider.

### Credential issuer and verifier

Attesto provides the credential protocol and cryptography for the
`attesto_phoenix` deployment certified as an
[OpenID4VCI 1.0 + HAIP 1.0 issuer](https://openid.net/certification/certified-oid4vci-haip-final/)
and an
[OpenID4VP 1.0 + HAIP 1.0 verifier](https://openid.net/certification/certified-oid4vp-haip-final/).
Both cover SD-JWT VC and ISO mdoc. Issuer coverage includes wallet-initiated
and issuer-initiated authorization code flows, and verifier coverage uses
`direct_post.jwt`. The certified versions are `attesto` **2.2.2**,
`attesto_phoenix` **3.5.1**, and `attesto_client` **2.6.1**, certified
2026-10-06.

### Client

[`attesto_client`](https://hex.pm/packages/attesto_client) is separately
certified:

- As a Relying Party library, for the Basic, Config, and Dynamic RP profiles
  (Attesto 1.0, 2026-07-07).
- As an
  [OpenID4VCI 1.0 + HAIP 1.0 wallet](https://openid.net/certification/certified-oid4vci-haip-final/)
  and an
  [OpenID4VP 1.0 + HAIP 1.0 wallet](https://openid.net/certification/certified-oid4vp-haip-final/)
  (Attesto Client 2.7.0 with Attesto 2.3.1, 2026-10-08).
