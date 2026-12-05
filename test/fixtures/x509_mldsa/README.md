# RFC 9881 X.509 fixtures

This directory contains static ML-DSA-44, ML-DSA-65, and ML-DSA-87
certificate paths plus deliberately non-conforming leaf certificates. They
exercise certificate parsing and policy independently of runtime key
generation.

## Provenance

The checked-in corpus was created on 2026-12-05 on macOS arm64 with:

- Erlang/OTP 29.1.3;
- `public_key` 1.21.9 and `crypto` 5.10.1;
- OpenSSL library and CLI 4.1.1.

`test/support/generate_x509_mldsa_fixtures.exs` codifies the construction. It
uses OTP's ML-DSA key generation and PKIX signing, fixed serial numbers, and a
fixed validity interval (`2025-01-01T00:00:00Z` through
`2099-12-31T23:59:59Z`). ML-DSA key generation and signing consume randomness,
so a regeneration is semantically reproducible but is not expected to have
the same DER bytes.

Generate a fresh, self-validating corpus into an empty directory:

```console
output="$(mktemp -d)"
MIX_ENV=test mix run test/support/generate_x509_mldsa_fixtures.exs -- "$output"
(cd "$output" && shasum -a 256 -c SHA256SUMS)
```

The generator refuses to overwrite a non-empty directory. It validates every
positive path with `Attesto.X509` and verifies that every negative certificate
is rejected before completing.

`manifest.json` maps each JOSE parameter-set name to its DER filenames, public
key, algorithm name, key/signature lengths, and validity interval.
`SHA256SUMS` pins the exact DER corpus under review. The fixture provenance test
requires every DER filename in the manifest to occur exactly once in
`SHA256SUMS` and checks every digest.

## Fixture semantics

For each `mldsa{44,65,87}` prefix:

- `root.der` is the self-signed trust anchor.
- `leaf.der` is the conforming leaf signed by that root.
- `spki_null_params.der` adds forbidden NULL parameters to the ML-DSA SPKI
  AlgorithmIdentifier.
- `signature_null_params.der` adds forbidden NULL parameters to both
  certificate signature AlgorithmIdentifiers and re-signs the certificate.
- `short_key.der` and `long_key.der` shorten or extend the raw subject public
  key by one byte and re-sign the certificate.
- `key_agreement.der` adds the forbidden `keyAgreement` KeyUsage bit and
  re-signs the certificate.

The negative certificates remain well-formed DER. Where possible they remain
cryptographically signed so the policy check, rather than accidental
corruption, causes rejection.

## Independent checks

OpenSSL 4.1.1 verifies each positive path independently:

```console
fixtures=test/fixtures/x509_mldsa
scratch="$(mktemp -d)"
for parameter in 44 65 87; do
  openssl x509 -inform DER -in "$fixtures/mldsa${parameter}_root.der" \
    -out "$scratch/root${parameter}.pem"
  openssl x509 -inform DER -in "$fixtures/mldsa${parameter}_leaf.der" \
    -out "$scratch/leaf${parameter}.pem"
  openssl verify -CAfile "$scratch/root${parameter}.pem" \
    "$scratch/leaf${parameter}.pem"
done
```

The intended mutations can be inspected without Attesto:

```console
# NULL appears after each ML-DSA signature OID; RFC 9881 requires absence.
openssl asn1parse -inform DER \
  -in test/fixtures/x509_mldsa/mldsa44_signature_null_params.der -i |
  grep -E 'ML-DSA|NULL|BIT STRING'

# The forbidden Key Agreement usage is visible in the decoded extension.
openssl x509 -inform DER \
  -in test/fixtures/x509_mldsa/mldsa44_key_agreement.der -noout -text |
  grep -A2 'X509v3 Key Usage'
```

OpenSSL rejects the SPKI-NULL and wrong-key-length certificates while reading
their public keys. OpenSSL 4.1.1 still cryptographically verifies the
signature-NULL and key-agreement certificates, which is why Attesto separately
enforces RFC 9881's absent-parameter and KeyUsage requirements.
