defmodule Attesto.MLDSAKeystoreTest do
  use ExUnit.Case, async: false

  alias Attesto.{Config, JWKS, Key, Keystore, MLDSA, PrincipalKind, Token}
  alias Attesto.Keystore.{Static, StaticAKP}
  alias Attesto.Test.{Factory, MldsaFixtures}

  @openssl_mldsa MldsaFixtures.openssl_mldsa_executable()

  setup do
    on_exit(fn ->
      Application.delete_env(:attesto, Static)
      Application.delete_env(:attesto, StaticAKP)
    end)

    :ok
  end

  if MLDSA.supported?("ML-DSA-44") and is_nil(@openssl_mldsa) and not MldsaFixtures.require_mldsa?() do
    @tag skip: "OpenSSL 3.5+ CLI is not available on PATH for MLDSA.generate_key/2"
  end

  test "OpenSSL generation returns a canonical RFC 9964 seed JWK" do
    MldsaFixtures.assert_runtime_capability!()

    if MLDSA.supported?("ML-DSA-44") do
      assert {:ok, jwk} = MLDSA.generate_key("ML-DSA-44", openssl: @openssl_mldsa)
      assert {:ok, ^jwk} = MLDSA.private_jwk(jwk)
      assert {:ok, seed} = MLDSA.decode_seed(jwk)
      assert {:ok, public} = MLDSA.decode_public(jwk)
      assert byte_size(seed) == 32
      assert byte_size(public) == MLDSA.public_bytes("ML-DSA-44")
      assert {:ok, signature} = MLDSA.sign("generated-key-check", jwk)
      assert MLDSA.verify("generated-key-check", signature, Key.public_map(jwk))
    else
      assert {:error, :unsupported} = MLDSA.generate_key("ML-DSA-44")
    end
  end

  test "AKP signing, mixed rotation, JWKS publication, and token verification are end to end" do
    MldsaFixtures.assert_runtime_capability!()

    private_jwk = MldsaFixtures.rfc_private_jwk()
    classical_pem = Factory.rsa_pem()
    public_jwk = Key.public_map(private_jwk)

    Application.put_env(:attesto, Static,
      signing_pem: classical_pem,
      verification_pems: [classical_pem],
      verification_jwks: [public_jwk]
    )

    Application.put_env(:attesto, StaticAKP,
      signing_jwk: private_jwk,
      verification_jwks: [public_jwk],
      verification_pems: [classical_pem]
    )

    enabled = config(true)

    # Boot-time invariant: an ML-DSA access-token signer cannot run with post_quantum_signatures: false.
    assert_raise ArgumentError, ~r/requires post_quantum_signatures: true/, fn ->
      config(false)
    end

    # Phase-1 classical signer publishing the ML-DSA verification key with post_quantum_signatures: false
    # is valid and still refuses ML-DSA access tokens on verify.
    disabled =
      Config.new(
        issuer: "https://issuer.example/",
        audience: "https://resource.example/",
        keystore: Static,
        post_quantum_signatures: false,
        principal_kinds: [
          PrincipalKind.new("client", "oc_", required_claims: [{"client_id", :non_empty_string}])
        ]
      )

    assert enabled.keystore == Static
    assert Config.access_token_keystore(enabled) == StaticAKP
    assert Attesto.JWS.current_signing_context(enabled.keystore).alg == "RS256"
    assert Attesto.JWS.current_signing_context(Config.access_token_keystore(enabled)).alg == "ML-DSA-44"

    principal = %{
      kind: "client",
      sub: "oc_pq",
      scopes: ["read"],
      claims: %{"client_id" => "pq"}
    }

    health = Keystore.rotation_health(StaticAKP)
    assert %{overlap?: true, key_count: 2} = health

    if MLDSA.supported?("ML-DSA-44") do
      assert %{status: :healthy, issues: []} = health
    else
      # The inventory remains parseable when ML-DSA is unavailable in the runtime,
      # and the active signing probe reports the unavailable primitive instead of claiming health.
      assert %{status: :invalid, issues: [:signing_key_mismatch]} = health
    end

    assert %{"keys" => published} = JWKS.from_config(enabled)
    assert Enum.sort(Enum.map(published, & &1["kty"])) == ["AKP", "RSA"]
    refute Enum.any?(published, &Map.has_key?(&1, "priv"))

    if MLDSA.supported?("ML-DSA-44") do
      assert {:ok, %{access_token: token}} = Token.mint(enabled, principal, now: 1_700_000_000)
      assert {:ok, claims} = Token.verify(enabled, token, now: 1_700_000_001)
      assert claims["sub"] == "oc_pq"
      assert {:error, :invalid_signature} = Token.verify(disabled, token, now: 1_700_000_001)
    else
      assert_raise RuntimeError, fn -> Token.mint(enabled, principal, now: 1_700_000_000) end
    end

    # Split-keystore ID tokens and EndSession hints still verify against the classical general keystore
    # even when StaticAKP retires the classical verification key.
    Application.put_env(:attesto, StaticAKP,
      signing_jwk: private_jwk,
      verification_jwks: [public_jwk],
      verification_pems: []
    )

    assert {:ok, id_token} = Attesto.IDToken.mint(enabled, "usr_pq", "client-pq", sid: "sid-pq")
    assert {:ok, %{"sub" => "usr_pq"}} = Attesto.IDToken.verify(enabled, id_token, client_id: "client-pq")
    assert {:ok, %{"sid" => "sid-pq"}} = Attesto.IDToken.verify_logout_hint(enabled, id_token)

    assert {:ok, %{id_token_hint: :verified, sid: "sid-pq"}} =
             Attesto.EndSession.parse(enabled, %{"id_token_hint" => id_token})

    assert Attesto.OpenIDDiscovery.metadata(enabled)["id_token_signing_alg_values_supported"] == ["RS256"]
  end

  test "StaticAKP defaults its verification JWK set to the signing public key" do
    private_jwk = MldsaFixtures.rfc_private_jwk()
    Application.put_env(:attesto, StaticAKP, signing_jwk: private_jwk)

    assert StaticAKP.verification_jwks() == [Key.public_map(private_jwk)]
    assert StaticAKP.verification_pems() == []
    assert [%{alg: "ML-DSA-44"}] = Keystore.verification_keys(StaticAKP)
  end

  defp config(post_quantum_signatures) do
    Config.new(
      issuer: "https://issuer.example/",
      audience: "https://resource.example/",
      keystore: Static,
      access_token_keystore: StaticAKP,
      post_quantum_signatures: post_quantum_signatures,
      principal_kinds: [
        PrincipalKind.new("client", "oc_", required_claims: [{"client_id", :non_empty_string}])
      ]
    )
  end
end
