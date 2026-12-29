# Verifiable credentials

Attesto implements the issuer and verifier roles of the OpenID for Verifiable
Credentials stack, under the
[OpenID4VC High Assurance Interoperability Profile (HAIP) 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html).
These are the roles behind a service that issues credentials to, or requests
presentations from, an EUDI wallet.

Like the rest of the library, the modules are functions and storage
behaviours. The HTTP endpoints are in
[`attesto_phoenix`](https://hex.pm/packages/attesto_phoenix), and the wallet
role (transport and metadata negotiation) is in
[`attesto_client`](https://hex.pm/packages/attesto_client).

The host supplies the credential claim values, the issuer and trust keys, and
the revocation policy.

## Credential formats

Both HAIP formats are issued and verified, with holder key binding on each.

| Format | Module | Notes |
| --- | --- | --- |
| IETF SD-JWT VC (`dc+sd-jwt`) | `Attesto.SdJwtVc` | `vct`, `iss`, and temporal rules, holder `cnf`, optional Token Status List reference |
| ISO 18013-5 mdoc (`mso_mdoc`) | `Attesto.Mdoc` | Needs the optional `:cbor` dependency |
| W3C VC Data Model 1.1 (`jwt_vc_json`) | `Attesto.JwtVc` | Nested `vc` data, registered-claim mapping, optional RFC 7800 holder `cnf` |

### SD-JWT

`Attesto.SdJwt` implements RFC 9901. It issues with per-claim disclosures and
verifies recursively: nested `_sd` digests, array-element digests, and
rejection of unused or duplicate disclosures. It verifies the Key Binding JWT
(nonce, audience, `sd_hash`). `Attesto.SdJwtVc` adds the SD-JWT VC profile on
top.

### mdoc and COSE

`Attesto.Mdoc` issues an IssuerSigned mdoc (the MSO, tag-24
`IssuerSignedItemBytes`, and `deviceKey` holder binding). It verifies
IssuerSigned documents and full OID4VP DeviceResponse presentations, with
device authentication over the OID4VP 1.0 SessionTranscript. `Attesto.Cose`
provides COSE_Sign1 with ES256 and COSE_Key.

Both modules compile only when `{:cbor, "~> 1.0"}` is a dependency. Without
it, each function raises an error that names the missing dependency.

## Issuance (OpenID4VCI 1.0)

| Step | Module |
| --- | --- |
| Credential Issuer Metadata (§12.2) | `Attesto.CredentialIssuerMetadata` |
| Credential Offer (§4.1), by value or by reference | `Attesto.CredentialOffer`, `Attesto.CredentialOfferStore` |
| Pre-authorized code grant, with `tx_code` | `Attesto.PreAuthorizedCode`, `Attesto.PreAuthorizedCodeStore` |
| Server-issued `c_nonce` | `Attesto.CNonceStore` |
| Credential Request parsing (§8.2) | `Attesto.CredentialRequest` |
| Holder key proof (`openid4vci-proof+jwt`), yielding the `cnf` key | `Attesto.CredentialProof` |
| Key attestation | `Attesto.KeyAttestation` |
| Credential Response (§8.3), immediate and deferred | `Attesto.CredentialResponse` |
| Request and response encryption | `Attesto.CredentialEncryption` |

A Credential Offer carries the authorization-code grant or the
pre-authorized-code grant, keyed by their standard names.

`Attesto.KeyAttestation` verifies a key-attestation JWT, its attested public
keys, its nonce and expiry, and the optional key-storage, user-authentication,
and certification assurance claims.

## Presentation (OpenID4VP 1.0)

- `Attesto.PresentationRequest` builds the authorization request (§5) with a
  DCQL query.
- `Attesto.VpToken` verifies the `vp_token` (§7). Holder binding is mandatory,
  and the nonce and audience are bound. It dispatches SD-JWT VC and mdoc
  presentations.
- `Attesto.PresentationSession` is the verifier state machine. It correlates
  a single-use nonce with its response. `Attesto.PresentationSessionStore` is
  its storage behaviour.

## Encryption

`Attesto.JWE` provides bounded compact encryption and authenticated
decryption with ECDH-ES on P-256 and A128GCM or A256GCM. Before decrypting it
rejects noncanonical encoding, duplicate protected JSON members, unsupported
critical extensions, compression, and invalid GCM or ephemeral-key
parameters.

Select the algorithms and the recipient key from authenticated protocol
metadata. Application trust and protocol claim validation stay with the
caller.

## Revocation

`Attesto.StatusList` implements the IETF Token Status List
(`statuslist+jwt`): build, sign, verify, and resolve a referenced token's
status. `Attesto.StatusListStore` is the issuer-side store that allocates
indexes and records status per list URI. `Attesto.StatusList.Cache` is a
per-node cache of verified status-list tokens for a verifier.

## Trust

### Certificates

`Attesto.X509.verify/2` validates a leaf-first DER certificate chain against
explicit trust anchors and binds an SD-JWT VC issuer to its certificate. The
`:mdoc_issuer` purpose recognises the mdoc document-signer key usage. The
module has no revocation subsystem; its documentation describes how a host
keys its own deny list.

### OpenID Federation

- `Attesto.Federation.EntityStatement` builds and verifies OpenID Federation
  1.0 Entity Statements and self-issued Entity Configurations.
- `Attesto.Federation.TrustChain` validates an already-resolved chain from
  the leaf to a pinned Trust Anchor.
- `Attesto.Federation.MetadataPolicy` merges and applies the standard policy
  operators.
- `Attesto.Federation.TrustMark` verifies a Trust Mark JWT.

Fetching statements and choosing among candidate chains stay with the host.

### Wallet attestation

`Attesto.WalletAttestation` verifies the Client Attestation JWT and Client
Attestation PoP JWT pair of OAuth Attestation-Based Client Authentication
against Wallet Provider keys the host trusts.

## Self-issued identity and DIDs

- `Attesto.Siop` verifies SIOPv2 Self-Issued ID Tokens against an embedded
  holder JWK or a locally resolved `did:jwk` or `did:key`. It checks the
  protected verification-method `kid`, subject binding, RP Client ID, nonce,
  and temporal claims.
- `Attesto.Did` resolves `did:key` (Ed25519 and P-256) and `did:jwk` to
  public JWKs without a network connection, and parses `did:web` safely. For
  `did:web`, the HTTP request, TLS, caching, and DID-document key selection
  stay with a resolver the host supplies.

## Stores

Each store behaviour above has an ETS implementation for one node. The
[operations guide](operations.md#stores-and-clustering) covers deployments
with more than one node.

## Post-quantum boundary

Credential encryption and the HAIP profile use their standardized classical
algorithms and never select a post-quantum one. See the
[post-quantum deployment guide](post_quantum.md#current-boundary-encrypted-jose-and-wallet-protocols).
