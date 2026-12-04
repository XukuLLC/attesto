defmodule Attesto.MLDSAKeystoreTest do
  use ExUnit.Case, async: false

  alias Attesto.{Config, JWKS, Key, Keystore, MLDSA, PrincipalKind, Token}
  alias Attesto.Keystore.{Static, StaticAKP}
  alias Attesto.Test.Factory

  setup do
    result = MLDSA.generate_key("ML-DSA-44")

    on_exit(fn ->
      Application.delete_env(:attesto, Static)
      Application.delete_env(:attesto, StaticAKP)
    end)

    {:ok, generated: result}
  end

  test "OpenSSL generation returns a canonical RFC 9964 seed JWK", %{generated: generated} do
    case generated do
      {:ok, jwk} ->
        assert {:ok, ^jwk} = MLDSA.private_jwk(jwk)
        assert {:ok, seed} = MLDSA.decode_seed(jwk)
        assert {:ok, public} = MLDSA.decode_public(jwk)
        assert byte_size(seed) == 32
        assert byte_size(public) == MLDSA.public_bytes("ML-DSA-44")
        assert {:ok, signature} = MLDSA.sign("generated-key-check", jwk)
        assert MLDSA.verify("generated-key-check", signature, Key.public_map(jwk))

      {:error, reason} ->
        assert reason in [:generation_failed, :unsupported]
    end
  end

  test "AKP signing, mixed rotation, JWKS publication, and token verification are end to end", %{generated: generated} do
    case generated do
      {:ok, private_jwk} ->
        classical_pem = Factory.rsa_pem()
        public_jwk = Key.public_map(private_jwk)
        Application.put_env(:attesto, Static, signing_pem: classical_pem)

        Application.put_env(:attesto, StaticAKP,
          signing_jwk: private_jwk,
          verification_jwks: [public_jwk],
          verification_pems: [classical_pem]
        )

        enabled = config(true)
        disabled = config(false)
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

        assert %{status: :healthy, overlap?: true, key_count: 2, issues: []} =
                 Keystore.rotation_health(StaticAKP)

        assert %{"keys" => published} = JWKS.from_config(enabled)
        assert Enum.sort(Enum.map(published, & &1["kty"])) == ["AKP", "RSA"]
        refute Enum.any?(published, &Map.has_key?(&1, "priv"))

        assert {:ok, %{access_token: token}} = Token.mint(enabled, principal, now: 1_700_000_000)
        assert {:ok, claims} = Token.verify(enabled, token, now: 1_700_000_001)
        assert claims["sub"] == "oc_pq"
        assert {:error, :invalid_signature} = Token.verify(disabled, token, now: 1_700_000_001)

      {:error, reason} ->
        assert reason in [:generation_failed, :unsupported]
    end
  end

  test "StaticAKP defaults its verification JWK set to the signing public key", %{generated: generated} do
    case generated do
      {:ok, private_jwk} ->
        Application.put_env(:attesto, StaticAKP, signing_jwk: private_jwk)
        assert StaticAKP.verification_jwks() == [Key.public_map(private_jwk)]
        assert StaticAKP.verification_pems() == []
        assert [%{alg: "ML-DSA-44"}] = Keystore.verification_keys(StaticAKP)

      {:error, reason} ->
        assert reason in [:generation_failed, :unsupported]
    end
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
