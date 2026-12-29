# Post-quantum deployment

Attesto separates protocol compliance from migration policy. Post-quantum
algorithms are opt-in where an RFC defines their wire representation; existing
FAPI 2.0 defaults remain unchanged because the FAPI 2.0 Final profile permits
PS256, ES256, and the Ed25519 form of EdDSA, not ML-DSA.

This means a deployment can improve its cryptographic posture today without
advertising a profile it does not satisfy.

## What is available

Every item below is off until a call or a config names it. The signing, DPoP,
client, and FAPI 2.0 defaults stay classical.

| Capability | How it is enabled |
| --- | --- |
| RFC 9964 ML-DSA JWS, AKP JWKs, JWKS publication | `post_quantum_signatures: true` in `Attesto.Config`, with an ML-DSA keystore |
| RFC 9964 ML-DSA DPoP proofs | `post_quantum: true` on `Attesto.DPoP.verify_proof/2`, or the config flag with `Attesto.Plug.Authenticate` |
| RFC 9881 ML-DSA certificate paths | `post_quantum: true` on `Attesto.X509.verify/2` |
| RFC 10073 Composite ML-DSA certificate paths | `post_quantum: true` on `Attesto.X509.verify/2`, plus an OpenSSL 3.5 or later executable |
| Post-quantum HPKE JWE (Internet-Draft, experimental) | `Attesto.JWE.HPKE`, with the draft revision named on every call |
| Composite ML-DSA JWS (Internet-Draft, experimental) | `Attesto.JWS.CompositeMLDSA`, with the draft revision named on every call |

RFC 10024 hybrid TLS key exchange is a property of the runtime and the
deployment, not of Attesto; `mix attesto.crypto.audit` reports it.

## Recommended baseline

1. Run Erlang/OTP **28.5 or later** (patched to at least 28.5.0.10 or 29.2 per
   `SECURITY.md`) linked to **OpenSSL 3.5 or later** on every node that signs or
   verifies ML-DSA artifacts or validates RFC 9881 ML-DSA certificates. OTP 27
   (27.3.4.21+) — as well as OTP 28.5+ or OTP 29 linked against OpenSSL
   3.0–3.4 — continue to support all classical paths and can parse, thumbprint,
   and publish RFC 9964 AKP JWKs, but fail closed on ML-DSA cryptographic
   operations. Keep the stricter security-patch floor in `SECURITY.md` even when
   an older supported OTP release is otherwise sufficient.
2. Use TLS 1.3 and prefer the RFC 10024 `X25519MLKEM768` hybrid group. Retain
   an approved classical fallback until every required peer interoperates.
3. For a conservative classical migration step, use P-384 with ES384 where the
   protocol profile and every peer permit it. FAPI 2.0 does not include ES384,
   so use RSA keys of at least 3072 bits with PS256 in FAPI lanes. Rotate
   existing P-256 and RSA-2048 keys normally rather than invalidating them
   without a coordinated rollover. Neither option is post-quantum.
4. Add RFC 9964 ML-DSA keys only to endpoints and peer relationships that have
   explicitly enabled the post-quantum policy. Publish old and new verification
   keys through the overlap window.
5. Test issuance, verification, discovery, JWKS caching, HTTP header limits,
   rotation, revocation, and failure handling against every participating
   implementation before making the post-quantum key primary.

TLS key agreement, certificate authentication, and application signatures are
separate layers. A hybrid TLS connection does not make a classical certificate
or JWT signature post-quantum.

## Runtime inventory

Run:

```console
mix attesto.crypto.audit
```

For public key metadata and rotation health from a configured keystore:

```console
mix attesto.crypto.audit --keystore MyApp.AttestoKeystore
```

The report includes the OTP and crypto-library versions, ML-KEM and ML-DSA
runtime capabilities, default TLS groups, Attesto signing and DPoP algorithms,
and public keystore metadata. Confirm that `capabilities.mldsa` lists the exact
parameter sets you plan to deploy — OTP 28.5 or 29 alone is not sufficient when
linked to an OpenSSL library earlier than 3.5. The audit does not print private key
material; treat the result as an inventory, not as certification of FIPS status
or protocol interoperability.

## Generate an RFC 9964 key

On OTP 29.2 with OpenSSL 4.1.1, `Attesto.MLDSA.sign/2` uses the empty
context and hedged signing (FIPS 204 §5.2). Signing the same message twice
with the same key produces distinct signatures. OpenSSL's CLI verifies
the signature with an explicit empty context.

OTP's native ML-DSA generator currently returns an expanded private key. RFC
9964 instead encodes the 32-byte FIPS 204 seed, so an expanded key must not be
relabeled as an AKP `priv` value. Generate standard PKCS#8/SPKI keys with
OpenSSL 3.5 or later and let Attesto convert and cross-check them:

```console
mix attesto.mldsa.generate \
  --alg ML-DSA-65 \
  --private-out /run/secrets/attesto-mldsa-private.jwk.json \
  --public-out config/attesto-mldsa-public.jwk.json
```

The task refuses to overwrite either path, stages output inside a `0700`
directory, and sets the private file to `0600` before writing secret bytes. It
writes the public JWK as `0644`, checks that the public key and any embedded
expanded private key match the seed before returning, and deletes the private
output if writing the public output fails. Load the private JSON from secret
storage; do not commit it or place it in application logs.

### API return contracts

- `Attesto.MLDSA.generate_key/2` and `Attesto.MLDSA.import_pem/2` return
  `{:ok, private_jwk} | {:error, reason}` (such as `:unsupported`,
  `:generation_failed`, `:malformed_key`, or `:key_mismatch`).
- `Attesto.MLDSA.sign/2` returns
  `{:ok, signature} | {:error, :malformed_jwk | :unsupported | :key_mismatch}`.
- `Attesto.MLDSA.verify/3` returns a boolean (`true` or `false`); unsupported
  runtimes return `false`, not an error tuple.
- `Attesto.Test.DPoP.generate_key("ML-DSA-65")` returns the private JWK map
  directly and raises `ArgumentError` on generation failure.
- Higher-level verifiers fail closed with their standard errors when
  post-quantum support is disabled or unavailable in the runtime:
  `Attesto.Token.verify/3` returns `{:error, :invalid_signature}` and
  `Attesto.DPoP.verify_proof/2` returns `{:error, :invalid_alg}`.

### Private-seed lifetime and crash-dump caveat

`Attesto.Keystore.StaticAKP` holds `:signing_jwk` (including its extractable
32-byte FIPS 204 seed) in the `:attesto` application environment in BEAM memory
for the lifetime of the VM. Erlang binaries are immutable and are not zeroized
on garbage collection, so `Application.get_all_env(:attesto)`, BEAM crash dumps
(`erl_crash.dump`), OS core dumps, Observer, and remote shells can expose the
seed in plaintext. Restrict crash/core dumps, lock down remote debugging, and
keep application env out of logs. When non-extractable key custody is required,
implement `Attesto.Signer` backed by an HSM or KMS instead of `StaticAKP`.

## Wire sizes and HTTP header limits

ML-DSA public keys and signatures are substantially larger than RSA or ECDSA.
Approximate compact-JWS wire sizes (before application-specific claims):

| Algorithm | Raw public key | Raw signature | Typical access token | DPoP proof (no nonce) | DPoP proof (4 KiB nonce) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `ML-DSA-44` | 1,312 B | 2,420 B | ~3.6–4.2 KiB | 5,771 B | 11,247 B |
| `ML-DSA-65` | 1,952 B | 3,309 B | ~4.8–5.5 KiB | 8,094 B | 13,570 B |
| `ML-DSA-87` | 2,592 B | 4,627 B | ~6.5–7.5 KiB | 10,989 B | 16,465 B |

The DPoP totals are regression-tested compact proofs built by
`Attesto.Test.DPoP.proof/4` for `GET https://api.example/path`, with
`jti: "proof-id"`; the last column adds a 4,096-byte ASCII nonce. They include
the base64url-encoded protected header, payload, signature, and two separators.
Real payload fields vary, so measure your own request profile too.

Many reverse proxies, CDNs, ingress controllers, and HTTP servers default to
4 KiB or 8 KiB per header (or 8 KiB for the entire header block). A request
carrying both `Authorization: DPoP <ml-dsa-access-token>` and
`DPoP: <ml-dsa-proof>` can reach roughly **9–24 KiB** in headers alone. Test the full
network path (client, CDN, load balancer, reverse proxy, and Bandit/Cowboy
header limits) before enabling Phase 3.

In Attesto itself, `Attesto.DPoP.verify_proof/2` keeps its classical compact
input ceiling at **16 KiB** and raises it to **32 KiB** only when
`post_quantum: true` is passed.

## Authorization-server rotation

Use four deploy phases. Phases 1–3 are independently reversible; Phase 4 ends
zero-downtime rollback once the classical key leaves cached JWKS.

1. **Publish:** keep the classical signer primary and add the ML-DSA public JWK
   to `Attesto.Keystore.Static`:

   ```elixir
   config :attesto, Attesto.Keystore.Static,
     signing_pem: rsa_private_pem,
     signing_alg: "PS256",
     verification_pems: [rsa_public_pem],
     verification_jwks: [mldsa_public_jwk],
     key_algs: %{Attesto.Key.kid(rsa_public_pem) => "PS256"}
   ```

   OpenID Connect discovery (`id_token_signing_alg_values_supported`) derives
   from the general keystore's actual signing key, so adding a verification-only
   ML-DSA key does not advertise ML-DSA for ID tokens.

2. **Verify:** enable `post_quantum_signatures: true` in `Attesto.Config` only
   after every resource server in the lane runs OTP 28.5+ (patched per
   `SECURITY.md`) linked to OpenSSL 3.5+, accepts RFC 9964, and has refreshed
   the overlapping JWKS.

3. **Sign:** install `Attesto.Keystore.StaticAKP` as the dedicated access-token
   keystore while retaining the outgoing classical public PEM **and its
   `key_algs` mapping** if the outgoing key signed `PS256` (or legacy `EdDSA`).
   RSA PEMs infer `RS256` by default, so omitting `key_algs` causes in-flight
   `PS256` access tokens to fail verification during overlap. Keep the general
   `keystore` classical so ID tokens, `id_token_hint` / RP-initiated logout,
   JARM, logout tokens, and signed UserInfo/introspection remain on algorithms
   their clients registered:

   ```elixir
   config :attesto, Attesto.Keystore.StaticAKP,
     signing_jwk: mldsa_private_jwk,
     verification_jwks: [mldsa_public_jwk],
     verification_pems: [rsa_public_pem],
     key_algs: %{Attesto.Key.kid(rsa_public_pem) => "PS256"}

   Attesto.Config.new(
     # existing issuer, audience, and principal kinds
     keystore: MyApp.ClassicalServerKeystore,
     access_token_keystore: Attesto.Keystore.StaticAKP,
     post_quantum_signatures: true
   )
   ```

   `Attesto.Config.new/1` enforces a boot-time invariant: configuring an ML-DSA
   `access_token_keystore` with `post_quantum_signatures: false` raises
   `ArgumentError` (and dynamic signers that rotate to ML-DSA while disabled
   fail closed at mint time with `{:error, :post_quantum_signatures_disabled}`).
   If you roll back, switch `access_token_keystore` back to the classical
   keystore (Phase 3 -> Phase 2) before disabling `post_quantum_signatures`.

4. **Retire:** remove the outgoing classical key from
   `Attesto.Keystore.StaticAKP` (`verification_pems: []` and its `key_algs`
   entry) only after the maximum access-token lifetime, clock-skew allowance,
   JWKS cache lifetime, and rollback window have all elapsed.

   Understand the Phase-4 consequences before removing that key:
   - **Remaining classical access tokens fail immediately:** any access token
     still signed by the retired key will fail verification once removed from
     `StaticAKP` (and once resource servers expire cached JWKS).
   - **Instant rollback ends:** once downstream JWKS caches drop the retired
     classical key, switching back to classical access-token signing requires
     first re-publishing the classical key in `StaticAKP.verification_pems`
     (with `key_algs` if `PS256`) and waiting a full JWKS cache TTL before
     making it the signer again.
   - **Keep the general `keystore` classical:** do **not** remove the classical
     key from `config.keystore`. ID tokens, `Attesto.IDToken.verify_logout_hint/3`,
     `Attesto.EndSession.parse/3` (which verifies even expired `id_token_hint`
     tokens for RP-initiated logout), JARM, back-channel logout tokens, and
     signed UserInfo/introspection all verify against `config.keystore`, not
     `access_token_keystore`.

At every phase, check `Attesto.Keystore.rotation_health/1`, published JWKS, and
a real mint/verify transaction. `Attesto.JWKS.from_config/1` publishes both
the general and access-token key inventories. The config flag does not widen
FAPI client authentication or request-object algorithm policy.

Verification inventories are fail-safe: any malformed, weak, oversized, or
private JWK entry, callback failure, or empty inventory makes request-time
verification fail with `:invalid_signature`; verification never calls the
current signer, so an HSM/KMS signing outage does not take verification down.
Direct `verification_keys/1` and JWKS publication additionally require the
current signer to be present and raise when it is unavailable or omitted.
Attesto never publishes or trusts only the surviving subset. Use
`rotation_health/1` or `CryptoAudit.report/1` for the bounded diagnostic
inventory; private JWK members remain deliberately rejected from
`verification_jwks/0`.

For host tests, `Attesto.Test.DPoP.generate_key("ML-DSA-65")` creates and
returns an AKP proof key map (raising on failure), and both the proof builder
and verifier still require `post_quantum: true` explicitly.

For a protected-resource plug, enable post-quantum signatures in the resolved
`Attesto.Config` and name the algorithms in the route policy:

```elixir
plug Attesto.Plug.Authenticate,
  config: &MyApp.Attesto.config/0,
  origin: "https://api.example",
  replay_check: &MyApp.DPoPReplay.check_and_record/2,
  dpop_algs: ["ES384", "PS256", "ML-DSA-65"]
```

`:dpop_algs` is a narrowing policy, not an enablement bypass. Attesto
intersects it with runtime capabilities and `post_quantum_signatures`, then
uses that same effective list for proof verification, DPoP challenges, and
derived RFC 9728 metadata. A route whose configured list has no effective
algorithm fails closed.

## Compliance lanes

Use an explicit lane for each peer or endpoint:

- **FAPI 2.0:** keep the existing FAPI algorithm allowlist. PS256 with
  RSA-3072 is a compatible near-term hardening step.
- **General JOSE and DPoP:** where both peers advertise it and the governing
  profile permits it, ES384 with a newly generated P-384 key is a conservative
  classical hedge against a reduction in the security of 256-bit curves.
  RFC 9449 allows registered asymmetric JOSE algorithms, but many deployed
  DPoP implementations accept only ES256. Keep the negotiated overlap until
  every required peer has been tested.
- **RFC post-quantum:** opt in to RFC 9964 ML-DSA JWS/JWK support. RFC 9449
  allows registered asymmetric JOSE algorithms for DPoP, but both endpoints
  must support the selected algorithm.
- **General interoperability:** keep the current classical defaults and add
  post-quantum algorithms only through a negotiated, tested rollout.

Do not label an ML-DSA endpoint as FAPI 2.0 compliant unless the governing
profile is revised to permit it.

## Certificates

RFC 9881 defines pure ML-DSA public keys and signatures in X.509 certificates
and CRLs. Accept them only when the runtime supports the corresponding
algorithm, the certificate path is valid under the deployment trust policy,
and the endpoint has opted in. Runtime support alone does not establish trust
or certification status.

RFC 10073 defines 18 Composite ML-DSA certificate algorithms. Attesto verifies
all 18 through `Attesto.X509.verify/2` when `post_quantum: true` is explicit:

```elixir
Attesto.X509.verify(leaf_first_der_chain,
  trusted_certificates: trust_anchors,
  post_quantum: true,
  openssl: "/usr/bin/openssl"
)
```

Both the ML-DSA and traditional signature components must verify. Algorithm
identifiers must have absent parameters; the fixed RFC context label, exact
component split, key sizes, RSA modulus size and exponent, EC point, PSS
parameters, and signature encodings are enforced. A missing executable,
unsupported `context-string` option, timeout, or oversized subprocess output
rejects the path. External verification uses OpenSSL 3.5 or later to supply the
non-empty ML-DSA context specified by RFC 10073 across supported OTP releases
(OTP versions prior to 29.2 do not expose `:context_string` for ML-DSA). Attesto
invokes the configured executable directly without a shell, stores only public
verification inputs in a private temporary directory, and applies one bounded
subprocess budget across candidate trust anchors.

RFC 10073 establishes EUF-CMA security when at least one component remains
EUF-CMA secure and the pre-hash is collision resistant. It does not preserve
all strong-unforgeability properties of pure ML-DSA: none of the registered
composites provides quantum SUF-CMA security. Do not replace pure ML-DSA with a
composite in a protocol that requires SUF-CMA without a protocol-specific
analysis.

RFC 10073 Section 10.4 recommends that application profiles select a small
interoperable subset rather than enabling arbitrary negotiation. Its
general-purpose baseline is `id-MLDSA65-ECDSA-P256-SHA512`; treat that as the
RFC baseline rather than an unconditional operational default. For a new,
size-tolerant deployment seeking a larger traditional security margin and
NIST Level 5 parameters, prefer `id-MLDSA87-ECDSA-P384-SHA512`. The same
component pairing is used by
[`ssh-mldsa87-p384`](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/),
but SSH key and signature encodings are not wire-compatible with RFC 10073.
The RFC also recommends
`id-MLDSA65-RSA3072-PSS-SHA512` where RSA is required,
`id-MLDSA44-ECDSA-P256-SHA256` or `id-MLDSA44-Ed25519-SHA512` for bandwidth or
performance constraints, and `id-MLDSA65-Ed25519-SHA512` when the traditional
component primitive must provide SUF-CMA. That last profile does not make the
overall composite quantum SUF-CMA.

Attesto supports composite CA and intermediate certificates whose validated
leaf key is classical or pure ML-DSA. It rejects a composite leaf key instead
of returning only one component: RFC 10073 defines X.509 encodings, not a JOSE
composite key or JWS algorithm. This feature verifies certificate paths; it
does not generate composite keys or issue composite certificates. Component
keys MUST NOT be reused between composite and non-composite keys or across
multiple composite keys, as required by RFC 10073 Sections 3.1 and 9.3. This is
a key-generation and issuance obligation; path verification cannot establish
global key-reuse history.

## Current boundary: encrypted JOSE and wallet protocols

Attesto's encrypted JOSE and wallet-attestation paths use their standardized
classical algorithms, including P-256 ECDH where required. `Attesto.JWE`,
credential encryption, and the FAPI and HAIP profiles never select a
post-quantum algorithm, and no metadata advertises one. Do not invent a
private ML-KEM JWE encoding or silently substitute a new algorithm. Reduce
exposure with hybrid TLS, short-lived artifacts, audience restriction, replay
protection, key rotation, and minimum data retention.

### Experimental: post-quantum HPKE JWE

`Attesto.JWE.HPKE` implements the ten JWE algorithms of
[draft-ietf-jose-hpke-pq-pqt-02](https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-pq-pqt/02/),
which entered JOSE Working Group Last Call on 2026-12-04:

| `alg` | HPKE KEM | Public key | Encapsulated secret |
| --- | --- | --- | --- |
| `HPKE-8`, `HPKE-8-KE` | MLKEM768-P256 | 1249 bytes | 1153 bytes |
| `HPKE-9`, `HPKE-9-KE` | MLKEM768-X25519 | 1216 bytes | 1120 bytes |
| `HPKE-10`, `HPKE-10-KE` | MLKEM1024-P384 | 1665 bytes | 1665 bytes |
| `HPKE-12`, `HPKE-12-KE` | ML-KEM-768 | 1184 bytes | 1088 bytes |
| `HPKE-13`, `HPKE-13-KE` | ML-KEM-1024 | 1568 bytes | 1568 bytes |

The plain names use Integrated Encryption, where HPKE encrypts the plaintext.
The `-KE` names use Key Encryption, where HPKE encrypts a content encryption
key for `A128GCM` or `A256GCM`.

This is an Internet-Draft, not a published standard. The `alg` values are not
final registry assignments, and the drafts underneath it
(draft-ietf-hpke-hpke-05, draft-ietf-hpke-pq-05,
draft-irtf-cfrg-hybrid-kems-12 and draft-irtf-cfrg-concrete-hybrid-kems-03)
can still change. Use the module to test interoperability with a peer on the
same revision. Do not protect long-lived data with it, and do not advertise
its algorithms in metadata. It is outside the 2.x compatibility contract.

```elixir
opts = [draft: "draft-ietf-jose-hpke-pq-pqt-02"]
{:ok, private_jwk} = Attesto.JWE.HPKE.generate_key("HPKE-8", opts)
{:ok, public_jwk} = Attesto.JWE.HPKE.to_public(private_jwk)
{:ok, compact} = Attesto.JWE.HPKE.encrypt(public_jwk, "payload", %{"alg" => "HPKE-8"}, opts)
{:ok, "payload", _header} = Attesto.JWE.HPKE.decrypt(private_jwk, compact, opts)
```

- **The revision is named on every call.** Each function that reads or writes
  the draft's formats takes `draft: "draft-ietf-jose-hpke-pq-pqt-02"` and
  returns `{:error, :draft_opt_in_required}` without it. A release that
  implements a later revision will require that revision's name, so
  upgrading Attesto cannot change the wire format of an existing caller.
- **Keys are AKP JWKs bound to one algorithm.** `alg` is the JWE algorithm,
  `pub` the KEM public key, and `priv` the KEM seed: 64 bytes for ML-KEM, 32
  bytes for a hybrid. An `HPKE-8` key does not decrypt an `HPKE-8-KE`
  message. Decryption recomputes the public key from the seed and refuses a
  JWK whose `pub` does not match.
- **Decryption needs a runtime that released OTP does not yet provide.**
  Encryption needs ML-KEM in `:crypto` (OTP 28.1 or later linked to OpenSSL
  3.5 or later). Decryption and key generation also need
  `:crypto.generate_key/3` to accept an ML-KEM seed. OTP 29.2 does not, so
  there they return `{:error, :unsupported}`.
  `Attesto.JWE.HPKE.supported?/2` reports what the running release can do.
- **Compact serialization, HPKE base mode.** One recipient, no JWE AAD, no
  `psk_id`, no `zip`, no critical extensions.
- **The encapsulated secret dominates the size.** It travels as the JWE
  Encrypted Key (Integrated Encryption) or in the `ek` header parameter (Key
  Encryption). On top of the base64url-encoded content, a compact JWE carries
  about 1.5 to 2.3 kB with Integrated Encryption and 2.1 to 3.1 kB with Key
  Encryption. Check URL and header limits before carrying one there.

The test suite decrypts every compact and flattened example of the draft's
Appendix A and checks the KEMs against the vectors of draft-ietf-hpke-pq-05
and draft-irtf-cfrg-concrete-hybrid-kems-03. `jwe_hpke_interop_test.exs`
exchanges messages in both directions with the JavaScript `hpke` package when
Node.js 24.7 or later is available.

### Experimental: composite ML-DSA JWS

`Attesto.JWS.CompositeMLDSA` implements the five JWS algorithms of
[draft-ietf-jose-pq-composite-sigs-07](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/07/),
the RFC 10073 Composite ML-DSA algorithms used in JOSE. Each signature is an
ML-DSA signature and a traditional signature over the same message, and a
verifier accepts it only when both verify:

| `alg` | Components | Public key | Signature, at most |
| --- | --- | --- | --- |
| `ML-DSA-44-ES256` | ML-DSA-44, ECDSA P-256 | 1377 bytes | 2492 bytes |
| `ML-DSA-65-ES256` | ML-DSA-65, ECDSA P-256 | 2017 bytes | 3381 bytes |
| `ML-DSA-65-ES384` | ML-DSA-65, ECDSA P-384 | 2049 bytes | 3413 bytes |
| `ML-DSA-87-ES384` | ML-DSA-87, ECDSA P-384 | 2689 bytes | 4731 bytes |
| `ML-DSA-44-Ed25519` | ML-DSA-44, Ed25519 | 1344 bytes | 2484 bytes |

This is an Internet-Draft, not a published standard, and the `alg` values are
not final registry assignments. Use the module to test interoperability with a
peer on the same revision. Do not advertise its algorithms in metadata. It is
outside the 2.x compatibility contract. `Attesto.JWS`, `Attesto.SigningAlg`,
keystores, DPoP, and the FAPI and HAIP profiles do not accept these
algorithms; a composite key in a JWK Set is skipped like any key of an
unsupported type, so classical verification against that set is unaffected.

```elixir
opts = [draft: "draft-ietf-jose-pq-composite-sigs-07"]
{:ok, private_jwk} = Attesto.JWS.CompositeMLDSA.generate_key("ML-DSA-87-ES384", opts)
{:ok, public_jwk} = Attesto.JWS.CompositeMLDSA.to_public(private_jwk)
{:ok, compact} = Attesto.JWS.CompositeMLDSA.sign(private_jwk, "payload", %{"alg" => "ML-DSA-87-ES384"}, opts)
{:ok, "payload", _header} = Attesto.JWS.CompositeMLDSA.verify(public_jwk, compact, opts)
```

- **The revision is named on every call**, as for the HPKE module:
  `draft: "draft-ietf-jose-pq-composite-sigs-07"`, or
  `{:error, :draft_opt_in_required}`.
- **Keys are AKP JWKs bound to one algorithm.** `pub` is the ML-DSA public key
  followed by the traditional public key; `priv` is the 32-byte ML-DSA seed
  followed by the traditional private key (the draft's exact `ECPrivateKey`
  form, or the Ed25519 private key). Signing recomputes both public keys from
  `priv` and refuses a JWK whose `pub` does not match.
- **Generate composite keys; never assemble them.** The draft forbids using a
  component key anywhere else, including an existing EC or ML-DSA JWK.
  `generate_key/2` creates both components.
- **The caller picks the verification key.** `verify/3` takes one public JWK;
  nothing in the protected header selects a key.
- **ECDSA signatures are malleable.** A message can have more than one valid
  composite signature. Identify a JWS by a signed claim such as `jti`, not by
  its signature.
- **OTP 29.2 is required.** The module uses `:crypto` only: ML-DSA with the
  label as context string, and ML-DSA key generation from a seed, both new in
  OTP 29.2 (linked to OpenSSL 3.5 or later). Elsewhere every call returns
  `{:error, :unsupported}`; `Attesto.JWS.CompositeMLDSA.supported?/1` reports
  what the running release can do. RFC 10073 certificate paths keep using the
  OpenSSL executable described under [Certificates](#certificates).

The test suite verifies every example of the draft's Appendix A.1, checks the
thumbprint, key encodings and intermediate values each example carries, and
signs with each example key.

## Rollout checklist

- Record the runtime audit in deployment evidence without storing secrets.
- Inventory every signing, verification, encryption, TLS, HSM, and certificate
  key by algorithm, size, owner, peer, expiry, and rotation path.
- Confirm HSM/KMS support before selecting a non-extractable ML-DSA key.
- Add new verification keys before issuing artifacts with the new algorithm.
- Keep classical verification during the planned overlap and rollback window.
- Exercise negative tests: disallowed algorithms, malformed AKP keys, wrong
  parameter sets, invalid signature lengths, stale JWKS caches, and downgrade
  attempts.
- Monitor rejection rates and preserve a tested rollback to the previous
  primary key.

Relevant standards are [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024),
[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964),
[RFC 9881](https://www.rfc-editor.org/rfc/rfc9881),
[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073), and
[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449).
