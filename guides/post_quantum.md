# Post-quantum deployment

Attesto separates protocol compliance from migration policy. Post-quantum
algorithms are opt-in where an RFC defines their wire representation; existing
FAPI 2.0 defaults remain unchanged because the FAPI 2.0 Final profile permits
PS256, ES256, and the Ed25519 form of EdDSA, not ML-DSA.

This means a deployment can improve its cryptographic posture today without
advertising a profile it does not satisfy.

## Recommended baseline

1. Run a fully patched Erlang/OTP 29 release linked to OpenSSL 3.5 or later.
   Keep the stricter security-patch floor in `SECURITY.md` even when an older
   supported OTP release is otherwise sufficient.
2. Use TLS 1.3 and prefer the RFC 10024 `X25519MLKEM768` hybrid group. Retain
   an approved classical fallback until every required peer interoperates.
3. Use RSA keys of at least 3072 bits with PS256 when a current FAPI-compatible
   migration step is needed. Rotate existing RSA-2048 keys normally rather
   than invalidating them without a coordinated rollover.
4. Add RFC 9964 ML-DSA keys only to endpoints and peer relationships that have
   explicitly enabled the post-quantum policy. Publish old and new verification
   keys through the overlap window.
5. Test issuance, verification, discovery, JWKS caching, rotation, revocation,
   and failure handling against every participating implementation before
   making the post-quantum key primary.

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
and public keystore metadata. It does not print private key material. Treat the
result as an inventory, not as certification of FIPS status or protocol
interoperability.

## Generate an RFC 9964 key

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

The task refuses to overwrite either path. It writes the private JWK as `0600`
and the public JWK as `0644`, and verifies that the public key matches the seed
before returning. Load the private JSON from secret storage; do not commit it
or place it in application logs.

Programmatic and test-only generation is available as
`Attesto.MLDSA.generate_key/2`. `Attesto.MLDSA.import_pem/2` converts an
existing matching PKCS#8/SPKI pair.

## Authorization-server rotation

Use four deploy phases. Each phase is independently reversible.

1. **Publish:** keep the classical signer primary and add the ML-DSA public JWK
   to `Attesto.Keystore.Static`:

   ```elixir
   config :attesto, Attesto.Keystore.Static,
     signing_pem: rsa_private_pem,
     verification_pems: [rsa_public_pem],
     verification_jwks: [mldsa_public_jwk]
   ```

2. **Verify:** enable `post_quantum_signatures: true` in `Attesto.Config` only
   after every resource server in the lane accepts RFC 9964 and has refreshed
   the overlapping JWKS.
3. **Sign:** install `Attesto.Keystore.StaticAKP` as the dedicated access-token
   keystore, while retaining the outgoing classical public PEM. Keep the
   general `keystore` classical so ID tokens, JARM, logout tokens, and signed
   introspection remain on algorithms their clients registered:

   ```elixir
   config :attesto, Attesto.Keystore.StaticAKP,
     signing_jwk: mldsa_private_jwk,
     verification_jwks: [mldsa_public_jwk],
     verification_pems: [rsa_public_pem]

   Attesto.Config.new(
     # existing issuer, audience, and principal kinds
     keystore: MyApp.ClassicalServerKeystore,
     access_token_keystore: Attesto.Keystore.StaticAKP,
     post_quantum_signatures: true
   )
   ```

4. **Retire:** remove the classical verification key only after the maximum
   token lifetime, clock-skew allowance, JWKS cache lifetime, and rollback
   window have all elapsed.

At every phase, check `Attesto.Keystore.rotation_health/1`, published JWKS, and
a real mint/verify transaction. `Attesto.JWKS.from_config/1` publishes both
the general and access-token key inventories. The config flag does not widen
FAPI client authentication or request-object algorithm policy.

For host tests, `Attesto.Test.DPoP.generate_key("ML-DSA-65")` creates an AKP
proof key, and the proof builder/verifier still require
`post_quantum: true` explicitly.

## Compliance lanes

Use an explicit lane for each peer or endpoint:

- **FAPI 2.0:** keep the existing FAPI algorithm allowlist. PS256 with
  RSA-3072 is a compatible near-term hardening step.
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

## Current boundary: encrypted JOSE and wallet protocols

Attesto's encrypted JOSE and wallet-attestation paths currently use their
standardized classical algorithms, including P-256 ECDH where required. Do not
invent a private ML-KEM JWE encoding or silently substitute a new algorithm.
Until an applicable standard and peer support exist, reduce exposure with
hybrid TLS, short-lived artifacts, audience restriction, replay protection,
key rotation, and minimum data retention.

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
[RFC 9881](https://www.rfc-editor.org/rfc/rfc9881), and
[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449).
