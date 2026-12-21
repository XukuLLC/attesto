# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities **privately**. Do not open a public
issue, pull request, or discussion for a suspected security problem.

Use GitHub's private vulnerability reporting for this repository:
https://github.com/XukuLLC/attesto/security/advisories/new

(From the repository's **Security** tab, choose **Report a vulnerability**.)

Reports are acknowledged as quickly as possible, and you will be kept informed
while the issue is investigated and a fix is prepared. Please allow a
reasonable period for a fix to ship before any public disclosure.

For coordinated disclosure and CVE assignment across the Erlang/Elixir
ecosystem, you may also contact the Erlang Ecosystem Foundation's CNA at
cna@erlef.org.

## Supported Versions

Security fixes are applied to the latest release on
[Hex](https://hex.pm/packages/attesto). Please upgrade to the latest version before
reporting an issue.

## Runtime floor

Every outbound TLS connection a host makes for this package (JWKS, OpenID
Federation entity statements, status lists fetched through
`Attesto.StatusList.fetch/3` and `Attesto.PinnedHTTP`, and the targets
`Attesto.OutboundTarget` pins) rides Erlang/OTP `ssl`. Certificate path
validation in `Attesto.X509.verify/2` — including `x5c` validation in
`Attesto.SdJwtVc` and `Attesto.StatusList`, and `x5chain` validation in
`Attesto.Mdoc` and `Attesto.StatusList` — calls
`:public_key.pkix_path_validation/3`.

Two earlier 2026 OTP advisories let a TLS client skip server authentication:
CVE-2026-55953 (TLS 1.2 and DTLS client accepts an unoffered anonymous cipher
suite; fixed in OTP 27.3.4.15, 28.5.0.4, 29.0.4) and CVE-2026-89422 (TLS 1.3
client skips server authentication on an unsolicited `pre_shared_key`
extension; fixed in OTP 27.3.4.18, 28.5.0.7, 29.1.1).

Five December 2026 OTP advisories affect `public_key`, `ssl`, and `inet_drv`
(fixed in OTP 27.3.4.21, 28.5.0.10, and 29.2):

- CVE-2026-129343 (GHSA-c27v-55x7-wfvf, critical): `public_key`
  `pkix_path_validation` computes permitted name-constraint subtree
  intersections incorrectly, allowing a leaf certificate to carry a `dNSName`,
  `URI`, or `rfc822Name` that a subordinate CA does not permit. Affects
  `Attesto.X509.verify/2` and OTP `ssl` TLS client-certificate verification.
- CVE-2026-130425 (GHSA-89j7-9chq-5cc9): `public_key` takes the signature
  algorithm of a certificate, CRL, or OCSP response from the outer unsigned
  `signatureAlgorithm` field without checking it against the signed field or
  the issuer key (EdDSA, ML-DSA, and SLH-DSA issuers).
- CVE-2026-123639 (GHSA-2h93-86rm-vw2c): `ssl` builds candidate paths from
  unordered or extra peer certificates with a quadratic number of signature
  verifications before any trust decision, affecting outbound TLS clients and
  servers requesting client certificates.
- CVE-2026-128875 (GHSA-2vvw-vjfq-f59r): heap buffer overflow in `inet_drv`
  TCP packet parsing with `{read_ahead, false}` and `asn1`, `line`, or `http`
  packet modes. No fix exists for OTP 26.
- CVE-2026-133565 (GHSA-jg9p-6p65-g6mj): `{packet, 4}` length wrap exposes VM
  memory when `packet_size` is near `UINT_MAX`.

Run this package on OTP 27.3.4.21, 28.5.0.10, or 29.2 or later, which also
carry the October 2026 `ssl` and `inets` fixes. OTP 26 has received no security
patches since OTP 29.0 shipped.

## Post-quantum deployment posture

For new deployments, prefer a fully patched OTP 28.5+ (28.5.0.10+) or OTP 29
(29.2+) runtime linked to OpenSSL 3.5 or later, TLS 1.3, and the RFC 10024
`X25519MLKEM768` hybrid group with a tested classical fallback. This improves
TLS key establishment; it does not upgrade certificate authentication or
application-layer signatures.

Use `mix attesto.crypto.audit` to inventory the effective runtime. RFC 9964
ML-DSA support is opt-in and must not be added to the FAPI 2.0 algorithm
allowlist. RFC 9881 certificates require an explicitly enabled trust policy and
a capable runtime. Encrypted JOSE and wallet flows remain on their standardized
classical algorithms; the project does not define a private ML-KEM JWE format.
`Attesto.JWE.HPKE` implements draft-ietf-jose-hpke-pq-pqt-02 as an experiment
for interoperability testing. It runs only when a caller names that revision
and is outside the 2.x compatibility contract.
See the [post-quantum deployment guide](guides/post_quantum.md) for rollout and
rotation guidance.
