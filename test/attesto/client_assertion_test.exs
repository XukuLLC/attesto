defmodule Attesto.ClientAssertionTest do
  @moduledoc false
  use ExUnit.Case, async: false

  alias Attesto.ClientAssertion
  alias Attesto.Test.{Factory, JWT}

  @client_id "client-123"
  @audience "https://issuer.example/oauth/token"

  defp ec_key, do: JOSE.JWK.generate_key({:ec, "P-256"})

  defp public_jwk(jwk, overrides \\ %{}) do
    {_kty, map} = JOSE.JWK.to_public_map(jwk)
    Map.merge(map, Map.merge(%{"kid" => JOSE.JWK.thumbprint(jwk), "alg" => "ES256"}, overrides))
  end

  defp assertion(jwk, overrides \\ %{}, alg \\ "ES256", header_overrides \\ %{}) do
    now = System.system_time(:second)

    claims =
      Map.merge(
        %{
          "iss" => @client_id,
          "sub" => @client_id,
          "aud" => @audience,
          "iat" => now,
          "exp" => now + 60,
          "jti" => "jti-" <> Integer.to_string(System.unique_integer([:positive]))
        },
        overrides
      )

    header = Map.merge(%{"alg" => alg, "kid" => JOSE.JWK.thumbprint(jwk)}, header_overrides)
    JWT.sign_compact(jwk, header, claims)
  end

  test "rejects an assertion larger than 16 KiB before reading any claim" do
    key = ec_key()
    jwt = assertion(key, %{"padding" => String.duplicate("x", 16 * 1_024)})
    trusted = %{"keys" => [public_jwk(key)]}

    assert byte_size(jwt) > 16 * 1_024
    assert {:error, :invalid_assertion} = ClientAssertion.verify(jwt, @client_id, @audience, trusted)
    assert {:error, :invalid_assertion} = ClientAssertion.peek_client_id(jwt)
  end

  test "verifies a valid private_key_jwt assertion against a trusted JWK" do
    key = ec_key()
    jwt = assertion(key)

    assert {:ok, claims} =
             ClientAssertion.verify(jwt, @client_id, @audience, %{"keys" => [public_jwk(key)]})

    assert claims["iss"] == @client_id
    assert claims["sub"] == @client_id
  end

  test "accepts only client-assertion typ values and rejects tokens from other JWT contexts" do
    key = ec_key()
    trusted = %{"keys" => [public_jwk(key)]}

    for typ <- [nil, "JWT", "application/JWT", "client-authentication+jwt", "application/client-authentication+jwt"] do
      assert {:ok, _claims} =
               key
               |> assertion(%{}, "ES256", if(typ == nil, do: %{}, else: %{"typ" => typ}))
               |> ClientAssertion.verify(@client_id, @audience, trusted)
    end

    for typ <- ["oauth-authz-req+jwt", "application/oauth-authz-req+jwt", "dpop+jwt", "at+jwt"] do
      assert {:error, :invalid_assertion} =
               key
               |> assertion(%{}, "ES256", %{"typ" => typ})
               |> ClientAssertion.verify(@client_id, @audience, trusted)
    end
  end

  test "rejects authorization-request claims even when the JWT otherwise looks like a client assertion" do
    key = ec_key()
    trusted = %{"keys" => [public_jwk(key)]}

    for claim <- ~w(response_type redirect_uri code_challenge request request_uri) do
      assert {:error, :invalid_assertion} =
               key
               |> assertion(%{claim => "captured-authorization-request-value"})
               |> ClientAssertion.verify(@client_id, @audience, trusted)
    end
  end

  test "bounds assertion expiry by default and requires an explicit opt-out" do
    key = ec_key()
    now = 1_700_000_000
    trusted = %{"keys" => [public_jwk(key)]}
    jwt = assertion(key, %{"iat" => now, "exp" => now + 301})

    assert {:error, :invalid_assertion} =
             ClientAssertion.verify(jwt, @client_id, @audience, trusted, now: now)

    assert {:ok, _claims} =
             ClientAssertion.verify(jwt, @client_id, @audience, trusted,
               now: now,
               max_lifetime: :unbounded
             )
  end

  test "keeps zero expiry leeway and 60-second future iat skew" do
    key = ec_key()
    now = 1_700_000_000
    trusted = %{"keys" => [public_jwk(key)]}

    assert {:error, :expired} =
             ClientAssertion.verify(
               assertion(key, %{"iat" => now, "exp" => now}),
               @client_id,
               @audience,
               trusted,
               now: now
             )

    assert {:ok, _} =
             ClientAssertion.verify(
               assertion(key, %{"iat" => now + 60, "exp" => now + 300}),
               @client_id,
               @audience,
               trusted,
               now: now
             )

    assert {:error, :not_yet_valid} =
             ClientAssertion.verify(
               assertion(key, %{"iat" => now + 61, "exp" => now + 300}),
               @client_id,
               @audience,
               trusted,
               now: now
             )
  end

  test "honors an optional nbf with the same 60-second future skew" do
    key = ec_key()
    now = 1_700_000_000
    trusted = %{"keys" => [public_jwk(key)]}

    assert {:ok, _} =
             ClientAssertion.verify(
               assertion(key, %{"iat" => now, "nbf" => now + 60, "exp" => now + 300}),
               @client_id,
               @audience,
               trusted,
               now: now
             )

    assert {:error, :not_yet_valid} =
             ClientAssertion.verify(
               assertion(key, %{"iat" => now, "nbf" => now + 61, "exp" => now + 300}),
               @client_id,
               @audience,
               trusted,
               now: now
             )

    for invalid <- [-1, "soon"] do
      assert {:error, :not_yet_valid} =
               ClientAssertion.verify(
                 assertion(key, %{"iat" => now, "nbf" => invalid, "exp" => now + 300}),
                 @client_id,
                 @audience,
                 trusted,
                 now: now
               )
    end
  end

  test "rejects expiry before iat or nbf even inside clock skew" do
    key = ec_key()
    now = 1_700_000_000
    trusted = %{"keys" => [public_jwk(key)]}

    for claims <- [
          %{"iat" => now + 60, "exp" => now + 30},
          %{"iat" => now, "nbf" => now + 60, "exp" => now + 30}
        ] do
      assert {:error, :invalid_assertion} =
               ClientAssertion.verify(
                 assertion(key, claims),
                 @client_id,
                 @audience,
                 trusted,
                 now: now
               )
    end
  end

  test "rejects an empty client identifier even when iss and sub match it" do
    key = ec_key()
    jwt = assertion(key, %{"iss" => "", "sub" => ""})

    assert {:error, :invalid_client_id} =
             ClientAssertion.verify(jwt, "", @audience, %{"keys" => [public_jwk(key)]})
  end

  test "ignores unsupported trusted keys and rejects a set containing a malformed key" do
    key = ec_key()
    jwt = assertion(key)
    jwks = Factory.mixed_jwks(%{"keys" => [public_jwk(key)]})
    malformed = Factory.with_malformed_ec_key(jwks)

    assert {:ok, _} = ClientAssertion.verify(jwt, @client_id, @audience, jwks)
    assert {:error, :invalid_signature} = ClientAssertion.verify(jwt, @client_id, @audience, malformed)
  end

  test "verifies against a trusted set that also publishes encryption keys" do
    key = ec_key()
    jwt = assertion(key)
    {_kty, rsa_enc} = {:rsa, 2048} |> JOSE.JWK.generate_key() |> JOSE.JWK.to_public_map()
    {_kty, x25519} = {:okp, :X25519} |> JOSE.JWK.generate_key() |> JOSE.JWK.to_public_map()

    trusted = %{
      "keys" => [
        public_jwk(key),
        Map.merge(rsa_enc, %{"kid" => "enc-1", "use" => "enc", "alg" => "RSA-OAEP-256"}),
        Map.merge(x25519, %{"kid" => "enc-2", "use" => "enc", "alg" => "ECDH-ES"})
      ]
    }

    assert {:ok, %{"sub" => @client_id}} = ClientAssertion.verify(jwt, @client_id, @audience, trusted)
  end

  test "a trusted key without alg verifies the FAPI algorithms its key type supports" do
    rsa = JOSE.JWK.generate_key({:rsa, 2048})
    ed = JOSE.JWK.generate_key({:okp, :Ed25519})

    for {key, alg} <- [{rsa, "PS256"}, {ed, "Ed25519"}, {ed, "EdDSA"}] do
      trusted = %{"keys" => [public_jwk(key) |> Map.delete("alg")]}

      assert {:ok, %{"sub" => @client_id}} =
               ClientAssertion.verify(assertion(key, %{}, alg), @client_id, @audience, trusted),
             "expected #{alg} to verify"
    end

    # RS256 is outside the FAPI default even though the key type supports it.
    trusted = %{"keys" => [public_jwk(rsa) |> Map.delete("alg")]}

    assert {:error, :invalid_signature} =
             ClientAssertion.verify(assertion(rsa, %{}, "RS256"), @client_id, @audience, trusted)
  end

  test "rejects alg confusion: token header alg must match the trusted key alg" do
    key = ec_key()
    jwt = assertion(key)
    jwk = public_jwk(key, %{"alg" => "RS256"})

    assert {:error, :invalid_signature} =
             ClientAssertion.verify(jwt, @client_id, @audience, %{"keys" => [jwk]})
  end

  test "rejects wrong audience and missing jti" do
    key = ec_key()

    assert {:error, :invalid_audience} =
             key
             |> assertion(%{"aud" => "https://other.example/token"})
             |> ClientAssertion.verify(@client_id, @audience, %{"keys" => [public_jwk(key)]})

    assert {:error, :missing_jti} =
             key
             |> assertion(%{"jti" => ""})
             |> ClientAssertion.verify(@client_id, @audience, %{"keys" => [public_jwk(key)]})
  end

  test "accepts a 256-byte jti and rejects one byte over the cap" do
    key = ec_key()
    trusted = %{"keys" => [public_jwk(key)]}
    at_limit = String.duplicate("j", 256)
    over_limit = at_limit <> "j"

    assert byte_size(at_limit) == 256

    assert {:ok, %{"jti" => ^at_limit}} =
             key
             |> assertion(%{"jti" => at_limit})
             |> ClientAssertion.verify(@client_id, @audience, trusted)

    assert byte_size(over_limit) == 257

    assert {:error, :invalid_assertion} =
             key
             |> assertion(%{"jti" => over_limit})
             |> ClientAssertion.verify(@client_id, @audience, trusted)
  end

  test "rejects array aud values (one-member issuer, one-member endpoint, and two-member arrays)" do
    key = ec_key()
    trusted = %{"keys" => [public_jwk(key)]}
    endpoint = "https://issuer.example/oauth/par"

    for aud <- [
          [@audience],
          [endpoint],
          [@audience, endpoint],
          [@audience, "https://other.example/token"]
        ] do
      assert {:error, :invalid_audience} =
               key
               |> assertion(%{"aud" => aud})
               |> ClientAssertion.verify(@client_id, @audience, trusted)
    end
  end

  test "peek_client_id reads iss without trusting the assertion" do
    key = ec_key()
    assert {:ok, @client_id} = ClientAssertion.peek_client_id(assertion(key))
  end

  test "rejects an RS256-signed assertion - FAPI 2 forbids RS256 for client auth" do
    key = JOSE.JWK.generate_key({:rsa, 2048})
    now = System.system_time(:second)

    claims = %{
      "iss" => @client_id,
      "sub" => @client_id,
      "aud" => @audience,
      "iat" => now,
      "exp" => now + 60,
      "jti" => "jti-rs256"
    }

    header = %{"alg" => "RS256", "kid" => JOSE.JWK.thumbprint(key)}
    jwt = JWT.sign_compact(key, header, claims)

    {_kty, jwk} = JOSE.JWK.to_public_map(key)
    jwk = Map.merge(jwk, %{"kid" => JOSE.JWK.thumbprint(key), "alg" => "RS256"})

    assert {:error, :invalid_signature} =
             ClientAssertion.verify(jwt, @client_id, @audience, %{"keys" => [jwk]})
  end

  test "PS256 with an RSA modulus below 2048 bits is rejected with or without the FAPI policy" do
    key = JOSE.JWK.generate_key({:rsa, 1024})
    jwt = assertion(key, %{}, "PS256")
    trusted = public_jwk(key, %{"alg" => "PS256"})

    assert {:error, :invalid_signature} =
             ClientAssertion.verify(jwt, @client_id, @audience, %{"keys" => [trusted]})

    assert {:error, :invalid_signature} =
             ClientAssertion.verify(jwt, @client_id, @audience, %{"keys" => [trusted]},
               accepted_algs: ["PS256"],
               enforce_fapi_alg_policy: true
             )

    assert {:error, :invalid_signature} =
             ClientAssertion.verify(jwt, @client_id, @audience, %{"keys" => [trusted]},
               accepted_algs: ["PS256"],
               enforce_fapi_alg_policy: false
             )
  end

  test "default :accepted_algs keeps the FAPI set (current behaviour)" do
    key = ec_key()
    jwt = assertion(key)

    assert {:ok, _claims} =
             ClientAssertion.verify(jwt, @client_id, @audience, %{"keys" => [public_jwk(key)]})
  end

  test "malformed security policy options raise before assertion parsing" do
    for invalid <- [nil, 0, "true", :yes] do
      assert_raise ArgumentError, ~r/:enforce_fapi_alg_policy must be true or false/, fn ->
        ClientAssertion.verify("not-a-jwt", @client_id, @audience, %{}, enforce_fapi_alg_policy: invalid)
      end
    end

    for invalid <- [nil, 0, -1, 1.5, "60"] do
      assert_raise ArgumentError, ~r/:max_lifetime must be a positive integer or :unbounded/, fn ->
        ClientAssertion.verify("not-a-jwt", @client_id, @audience, %{}, max_lifetime: invalid)
      end
    end
  end

  test "explicitly narrowing :accepted_algs rejects an otherwise-accepted alg" do
    key = ec_key()
    jwt = assertion(key)

    assert {:error, :invalid_signature} =
             ClientAssertion.verify(jwt, @client_id, @audience, %{"keys" => [public_jwk(key)]},
               accepted_algs: ["EdDSA"]
             )
  end

  test "explicit :accepted_algs including the key's alg still verifies" do
    key = ec_key()
    jwt = assertion(key)

    assert {:ok, _claims} =
             ClientAssertion.verify(jwt, @client_id, @audience, %{"keys" => [public_jwk(key)]},
               accepted_algs: ["ES256"]
             )
  end

  test "the FAPI default accepts legacy EdDSA and RFC 9864 Ed25519 only over Ed25519" do
    key = JOSE.JWK.generate_key({:okp, :Ed25519})

    for alg <- ["EdDSA", "Ed25519"] do
      jwt = assertion(key, %{}, alg)
      trusted = public_jwk(key, %{"alg" => alg})

      assert {:ok, _claims} =
               ClientAssertion.verify(jwt, @client_id, @audience, %{"keys" => [trusted]})
    end
  end

  test "the FAPI default rejects Ed448 but an explicit non-FAPI policy can opt in" do
    enable_ed448_support()
    key = JOSE.JWK.generate_key({:okp, :Ed448})

    for alg <- ["EdDSA", "Ed448"] do
      jwt = assertion(key, %{}, alg)
      trusted = public_jwk(key, %{"alg" => alg})

      assert {:error, :invalid_signature} =
               ClientAssertion.verify(jwt, @client_id, @audience, %{"keys" => [trusted]})

      assert {:error, :invalid_signature} =
               ClientAssertion.verify(jwt, @client_id, @audience, %{"keys" => [trusted]},
                 accepted_algs: [alg],
                 enforce_fapi_alg_policy: true
               )

      if alg == "EdDSA" do
        assert {:error, :invalid_signature} =
                 ClientAssertion.verify(jwt, @client_id, @audience, %{"keys" => [trusted]}, accepted_algs: [alg])
      end

      assert {:ok, _claims} =
               ClientAssertion.verify(jwt, @client_id, @audience, %{"keys" => [trusted]},
                 accepted_algs: [alg],
                 enforce_fapi_alg_policy: false
               )
    end
  end

  defp enable_ed448_support do
    previous = JOSE.crypto_fallback()
    JOSE.crypto_fallback(true)
    on_exit(fn -> JOSE.crypto_fallback(previous) end)
  end
end
