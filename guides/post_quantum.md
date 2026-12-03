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
