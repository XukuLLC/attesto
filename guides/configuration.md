# Configuration and keys

Every token operation runs against an `Attesto.Config` and reads keys through
an `Attesto.Keystore`. This guide covers both, and the option-naming
conventions shared by the verifiers.

## The config

Build one `Attesto.Config` at boot and pass it to every call. The host
typically memoises it.

```elixir
config =
  Attesto.Config.new(
    issuer: "https://api.example.com/",
    audience: "https://api.example.com/",
    keystore: Attesto.Keystore.Static,
    principal_kinds: [
      Attesto.PrincipalKind.new("client", "oc_",
        required_claims: [{"client_id", :non_empty_string}]
      )
    ]
  )
```

`Attesto.Config.new/1` raises `ArgumentError` on a malformed configuration, so
a mistake fails at boot instead of at the first token operation.

| Option | Meaning | Default |
| --- | --- | --- |
| `:issuer` | The `iss` claim, minted into every token and required on verify | required |
| `:audience` | The `aud` claim | required |
| `:keystore` | A module implementing `Attesto.Keystore` | required |
| `:principal_kinds` | The `Attesto.PrincipalKind` structs this issuer serves | required |
| `:access_token_keystore` | A separate keystore for access tokens only | `:keystore` |
| `:principal_kind_claim` | The claim that carries the principal kind | `"principal_kind"` |
| `:default_lifetime_seconds` | Access-token lifetime | `900` |
| `:token_endpoint_path` | Path of the token endpoint, used to derive its URL | `"/oauth/token"` |
| `:post_quantum_signatures` | Permits RFC 9964 ML-DSA verification | `false` |

`Attesto.Config` documents the remaining fields, which name the stores used by
the verifiable-credential modules.

### Principal kinds

One issuer can serve several kinds of principal, such as a machine client and
a human session, from one signing key and one verifier. Each
`Attesto.PrincipalKind` has a claim value, a subject prefix, and the claims a
token of that kind must carry. Claim values and subject prefixes must be
distinct across kinds, so the kind a token claims and the subject it carries
map to each other unambiguously.

Attesto assembles the protocol claims itself (`iss`, `aud`, `exp`, `iat`,
`jti`, `sub`, `scope`, `typ`, `cnf`, `acr`, `auth_time`, and the configured
principal-kind claim). `Attesto.Token.mint/3` refuses a principal whose extra
claims collide with one of them.

### The issuer is an https URL

The `:issuer` must be an `https` URL (RFC 8414 §2), including in development.
Serve a locally trusted [mkcert](https://github.com/FiloSottile/mkcert)
certificate on `https://localhost` instead of downgrading to `http`. With
`attesto_phoenix`, `mix attesto_phoenix.gen.dev_https` and
`AttestoPhoenix.DevTLS.https_opts/1` set this up; see its
[Local HTTPS guide](https://hexdocs.pm/attesto_phoenix/local_https.html).

## Keystores

### Static keys from application config

`Attesto.Keystore.Static` reads PEMs from the `:attesto` application
environment. Only `signing_pem` is required:

```elixir
config :attesto, Attesto.Keystore.Static,
  signing_pem: System.fetch_env!("OAUTH_SIGNING_PRIVATE_KEY_PEM")
```

When `verification_pems` is omitted, the verification set is the signing key.
Attesto derives the public half from the private key, so the two cannot drift.
The module documentation lists the optional `verification_pems`,
`verification_jwks`, `signing_alg`, and `key_algs` settings.

### Rotation

To rotate, set `verification_pems` to the new and old keys while `signing_pem`
names the new one. Remove the old key once no live token was signed with it.

`Attesto.Keystore.rotation_health/2` inspects a rotation without minting a
probe token:

```elixir
health = Attesto.Keystore.rotation_health(MyApp.Keystore)
# %{status: :healthy, overlap?: true, signing_kid: "...", keys: [...]}
```

The current signing key must appear in the verification set; otherwise the
status is `:invalid`. More than one verification key is reported as an overlap
window.

An optional `verification_key_metadata/0` callback, keyed by `kid`, adds
`:not_after` values. An expired current signer makes the status `:invalid`.
An expired overlap key is a warning. Metadata for an unknown `kid` is
`:invalid` and is not ignored, and a malformed key or value raises as a
configuration error. `:expiry_warning_seconds` sets the warning horizon and
defaults to seven days.

### Keys held in an HSM or KMS

For non-extractable custody, implement `Attesto.Signer` on the keystore
module. `signing_jwk/0` returns only the public JWK, and `sign/2` hands the
encoded JWS signing input to the HSM or KMS. Keep `verification_pems/0`
public-only for verification and JWKS publication. `signing_pem/0` can be
omitted. A PEM keystore needs no change to coexist with this.

A host with its own key resolution (a secrets manager, a boot-time check)
implements `Attesto.Keystore` directly.

### Publishing keys

`Attesto.JWKS.from_config/1` returns the JWK Set for the configured keystores,
ready to serve at the `jwks_uri`. Attesto selects a verification key by `kid`
([RFC 7515 §4.1.4](https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.4)).

### Verification fails closed

A malformed, weak, oversized, or private entry in the verification set, a
callback failure, or an empty set makes request-time verification fail with
`:invalid_signature`. Attesto does not trust or publish the surviving subset.
The `[:attesto, :keystore, :verification_keys_failed]` telemetry event reports
the fault; see the [operations guide](operations.md#security-telemetry).

### Post-quantum keys

`Attesto.Keystore.StaticAKP` holds an RFC 9964 ML-DSA key. The
[post-quantum deployment guide](post_quantum.md) covers key generation and the
rotation from a classical signer.

## Verification option conventions

Option names follow the protocol object being processed. These conventions
explain the names that differ across modules.

- `:lifetime` controls the lifetime of a newly issued object.
  `:max_lifetime` and `:max_lifetime_seconds` bound the lifetime of an object
  being verified. Protocol-specific bounds keep their full names, such as
  `:max_request_lifetime_seconds` for a CIBA request. These options are in
  seconds. `:unbounded` is accepted only where the function documentation says
  so.
- Trusted verification keys are normally the verifier's second positional
  argument, named `trusted_jwks` in the function documentation. A nested proof
  uses a distinct option so its trust source cannot be confused with the outer
  signature: `:key_attestation_trusted_jwks` applies only to the key
  attestation embedded in an `Attesto.CredentialProof`. Resolver callbacks,
  such as an OID4VP issuer resolver, stay protocol-specific because they also
  locate metadata.
- `:accepted_algs` narrows the library policy. It cannot enable an algorithm
  Attesto does not support for verification. FAPI-bound inputs (client
  assertions, request objects, credential proofs, wallet and key attestations)
  default to `Attesto.SigningAlg.fapi_algs/0`. Generic signed artifacts (JWT
  VCs, identity assertions, status lists, SIOP tokens, Entity Statements,
  Trust Marks) default to `Attesto.SigningAlg.allowed/0`. Each verifier
  documents its own default.
- `:enforce_fapi_alg_policy` applies key-family and curve restrictions in
  addition to `:accepted_algs`. It defaults to `true` only on the protocol
  paths whose profile specifies that policy.
- Security-sensitive boolean options accept only `true` or `false`. Omitting
  one selects the secure default; `nil` is not an opt-out.

Every allow-list fails closed. An explicit empty list accepts no algorithm,
and a malformed option value raises before any cryptographic work.
