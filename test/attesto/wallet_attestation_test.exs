defmodule Attesto.WalletAttestationTest do
  @moduledoc false
  use ExUnit.Case, async: true

  alias Attesto.Test.{Factory, JWT}
  alias Attesto.WalletAttestation

  @client_id "https://wallet.example.org"
  @audience "https://as.example.com"
  @now 1_772_487_595

  defp ec_key, do: JOSE.JWK.generate_key({:ec, "P-256"})

  defp public_map(key) do
    {_, map} = JOSE.JWK.to_public_map(key)
    map
  end

  defp sign(key, header, claims), do: JWT.sign_compact(key, header, claims)

  defp attestation(wallet_provider_key, instance_jwk_map, overrides \\ %{}) do
    header = %{"alg" => "ES256", "typ" => "oauth-client-attestation+jwt", "kid" => "wp-1"}

    claims =
      Map.merge(
        %{
          "sub" => @client_id,
          "iat" => @now,
          "exp" => @now + 3600,
          "cnf" => %{"jwk" => instance_jwk_map}
        },
        overrides
      )

    sign(wallet_provider_key, header, claims)
  end

  defp pop(instance_key, overrides \\ %{}, alg \\ "ES256") do
    header = %{"alg" => alg, "typ" => "oauth-client-attestation-pop+jwt"}

    claims =
      Map.merge(
        %{
          "aud" => @audience,
          "jti" => "pop-" <> Integer.to_string(System.unique_integer([:positive])),
          "iat" => @now
        },
        overrides
      )

    sign(instance_key, header, claims)
  end

  defp trusted(wallet_provider_key), do: %{"keys" => [Map.put(public_map(wallet_provider_key), "kid", "wp-1")]}

  defp verify_opts(overrides \\ []) do
    Keyword.merge([audience: @audience, now: @now], overrides)
  end

  test "verifies a valid attestation + PoP pair and returns the instance key" do
    wallet_provider = ec_key()
    instance = ec_key()
    instance_jwk_map = public_map(instance)

    att = attestation(wallet_provider, instance_jwk_map)
    pop_jwt = pop(instance)

    assert {:ok, result} =
             WalletAttestation.verify(att, pop_jwt, [
               {:trusted_wallet_provider_jwks, trusted(wallet_provider)} | verify_opts()
             ])

    assert result.instance_key.jwk == instance_jwk_map
    assert result.instance_key.jkt == JOSE.JWK.thumbprint(instance)
    assert result.attestation_claims["sub"] == @client_id
    assert result.pop_claims["aud"] == @audience
    assert is_binary(result.replay_key)
    assert is_integer(result.replay_ttl)
  end

  test "ignores unsupported trusted keys and rejects a set containing a malformed key" do
    provider = ec_key()
    instance = ec_key()
    att = attestation(provider, public_map(instance))
    pop_jwt = pop(instance)
    jwks = Factory.mixed_jwks(trusted(provider))
    malformed = Factory.with_malformed_ec_key(jwks)

    assert {:ok, _} = WalletAttestation.verify(att, pop_jwt, verify_opts(trusted_wallet_provider_jwks: jwks))

    assert {:error, :invalid_signature} =
             WalletAttestation.verify(att, pop_jwt, verify_opts(trusted_wallet_provider_jwks: malformed))
  end

  test "malformed security policy options raise before JWT parsing" do
    for invalid <- [nil, 0, "true", :yes] do
      assert_raise ArgumentError, ~r/:enforce_fapi_alg_policy must be true or false/, fn ->
        WalletAttestation.verify("not-a-jwt", "not-a-jwt", enforce_fapi_alg_policy: invalid)
      end
    end

    for invalid <- [nil, 0, -1, 1.5, "300"] do
      assert_raise ArgumentError, ~r/:max_age_seconds must be a positive integer/, fn ->
        WalletAttestation.verify("not-a-jwt", "not-a-jwt", max_age_seconds: invalid)
      end
    end

    assert_raise ArgumentError, ~r/invalid :now override/, fn ->
      WalletAttestation.verify("not-a-jwt", "not-a-jwt", now: "now")
    end

    assert_raise ArgumentError, ~r/:now must be a non-negative NumericDate/, fn ->
      WalletAttestation.verify("not-a-jwt", "not-a-jwt", now: -1)
    end
  end

  test "rejects an attestation not signed by a trusted wallet provider" do
    wallet_provider = ec_key()
    impostor = ec_key()
    instance = ec_key()

    att = attestation(impostor, public_map(instance))
    pop_jwt = pop(instance)

    assert {:error, :invalid_signature} =
             WalletAttestation.verify(att, pop_jwt, [
               {:trusted_wallet_provider_jwks, trusted(wallet_provider)} | verify_opts()
             ])
  end

  test "rejects an expired attestation" do
    wallet_provider = ec_key()
    instance = ec_key()

    att = attestation(wallet_provider, public_map(instance), %{"exp" => @now - 1})
    pop_jwt = pop(instance)

    assert {:error, :expired} =
             WalletAttestation.verify(att, pop_jwt, [
               {:trusted_wallet_provider_jwks, trusted(wallet_provider)} | verify_opts()
             ])
  end

  test "a malformed exp cannot be mistaken for a request to refresh the attestation" do
    provider = ec_key()
    instance = ec_key()
    opts = [trusted_wallet_provider_jwks: trusted(provider)] ++ verify_opts()

    for invalid_exp <- [nil, "expired", %{}] do
      att = attestation(provider, public_map(instance), %{"exp" => invalid_exp})
      assert {:error, :invalid_attestation} = WalletAttestation.verify(att, pop(instance), opts)
    end
  end

  test "optional attestation iat must be a NumericDate when present" do
    provider = ec_key()
    instance = ec_key()
    opts = [trusted_wallet_provider_jwks: trusted(provider)] ++ verify_opts()
    valid = attestation(provider, public_map(instance))
    assert {:ok, _} = WalletAttestation.verify(valid, pop(instance), opts)

    # Omitting this optional claim remains valid; explicitly supplying null
    # or another non-NumericDate value does not count as omission.
    header = valid |> JOSE.JWS.peek_protected() |> JSON.decode!()
    claims = valid |> JOSE.JWS.peek_payload() |> JSON.decode!() |> Map.delete("iat")
    omitted = sign(provider, header, claims)
    assert {:ok, _} = WalletAttestation.verify(omitted, pop(instance), opts)

    assert {:ok, _} =
             WalletAttestation.verify(
               attestation(provider, public_map(instance), %{"iat" => @now + 60}),
               pop(instance),
               opts
             )

    for invalid <- [-1, @now + 61, nil, false, "issued", %{}, [], 1.5] do
      invalid_attestation = attestation(provider, public_map(instance), %{"iat" => invalid})
      assert {:error, :invalid_attestation} = WalletAttestation.verify(invalid_attestation, pop(instance), opts)
    end
  end

  test "rejects attestation expiry before issued-at inside clock skew" do
    provider = ec_key()
    instance = ec_key()
    opts = [trusted_wallet_provider_jwks: trusted(provider)] ++ verify_opts()

    invalid_attestation =
      attestation(provider, public_map(instance), %{"iat" => @now + 60, "exp" => @now + 30})

    assert {:error, :invalid_attestation} =
             WalletAttestation.verify(invalid_attestation, pop(instance), opts)
  end

  test "rejects a PoP JWT with the wrong audience" do
    wallet_provider = ec_key()
    instance = ec_key()

    att = attestation(wallet_provider, public_map(instance))
    pop_jwt = pop(instance, %{"aud" => "https://other-as.example.com"})

    assert {:error, :invalid_pop_audience} =
             WalletAttestation.verify(att, pop_jwt, [
               {:trusted_wallet_provider_jwks, trusted(wallet_provider)} | verify_opts()
             ])
  end

  test "rejects a PoP JWT signed by a key other than the attestation's cnf key" do
    wallet_provider = ec_key()
    instance = ec_key()
    wrong_key = ec_key()

    att = attestation(wallet_provider, public_map(instance))
    pop_jwt = pop(wrong_key)

    assert {:error, :invalid_pop_signature} =
             WalletAttestation.verify(att, pop_jwt, [
               {:trusted_wallet_provider_jwks, trusted(wallet_provider)} | verify_opts()
             ])
  end

  test "rejects an expired PoP JWT (stale iat beyond max_age_seconds)" do
    wallet_provider = ec_key()
    instance = ec_key()

    att = attestation(wallet_provider, public_map(instance))
    pop_jwt = pop(instance, %{"iat" => @now - 301})

    assert {:error, :pop_expired} =
             WalletAttestation.verify(att, pop_jwt, [
               {:trusted_wallet_provider_jwks, trusted(wallet_provider)} | verify_opts()
             ])
  end

  test "honors optional PoP expiry and not-before even when iat is fresh" do
    provider = ec_key()
    instance = ec_key()
    att = attestation(provider, public_map(instance))
    opts = [trusted_wallet_provider_jwks: trusted(provider)] ++ verify_opts()

    assert {:error, :pop_expired} = WalletAttestation.verify(att, pop(instance, %{"exp" => @now - 1}), opts)
    assert {:error, :invalid_pop} = WalletAttestation.verify(att, pop(instance, %{"nbf" => @now + 1}), opts)
    assert {:ok, _} = WalletAttestation.verify(att, pop(instance, %{"exp" => @now + 1, "nbf" => @now}), opts)

    for claim <- [%{"exp" => nil}, %{"nbf" => "now"}, %{"challenge" => ["challenge"]}] do
      assert {:error, :invalid_pop} = WalletAttestation.verify(att, pop(instance, claim), opts)
    end
  end

  test "rejects a PoP JWT whose iat is unreasonably in the future" do
    wallet_provider = ec_key()
    instance = ec_key()

    att = attestation(wallet_provider, public_map(instance))
    pop_jwt = pop(instance, %{"iat" => @now + 61})

    assert {:error, :invalid_pop_iat} =
             WalletAttestation.verify(att, pop_jwt, [
               {:trusted_wallet_provider_jwks, trusted(wallet_provider)} | verify_opts()
             ])
  end

  test "enforces client_id against the attestation's sub when supplied" do
    wallet_provider = ec_key()
    instance = ec_key()

    att = attestation(wallet_provider, public_map(instance))
    pop_jwt = pop(instance)

    opts = [{:trusted_wallet_provider_jwks, trusted(wallet_provider)}, {:client_id, "not-the-wallet"} | verify_opts()]
    assert {:error, :invalid_client_id} = WalletAttestation.verify(att, pop_jwt, opts)
  end

  test "requires a nonempty attestation sub and honors its JWT not-before claim" do
    provider = ec_key()
    instance = ec_key()
    opts = [trusted_wallet_provider_jwks: trusted(provider)] ++ verify_opts()

    for invalid_sub <- [nil, "", 42] do
      att = attestation(provider, public_map(instance), %{"sub" => invalid_sub})
      assert {:error, :invalid_client_id} = WalletAttestation.verify(att, pop(instance), opts)
    end

    future = attestation(provider, public_map(instance), %{"nbf" => @now + 1})
    assert {:error, :invalid_attestation} = WalletAttestation.verify(future, pop(instance), opts)
    live = attestation(provider, public_map(instance), %{"nbf" => @now})
    assert {:ok, _} = WalletAttestation.verify(live, pop(instance), opts)
  end

  test "matches an expected challenge and rejects a mismatched one" do
    wallet_provider = ec_key()
    instance = ec_key()

    att = attestation(wallet_provider, public_map(instance))

    good_pop = pop(instance, %{"challenge" => "chal-1"})
    bad_pop = pop(instance, %{"challenge" => "chal-wrong"})
    missing_pop = pop(instance)

    opts = [{:trusted_wallet_provider_jwks, trusted(wallet_provider)}, {:expected_challenge, "chal-1"} | verify_opts()]

    assert {:ok, _} = WalletAttestation.verify(att, good_pop, opts)
    assert {:error, :invalid_pop_challenge} = WalletAttestation.verify(att, bad_pop, opts)
    assert {:error, :invalid_pop_challenge} = WalletAttestation.verify(att, missing_pop, opts)
  end

  test "checks a server-issued challenge only after authenticating the proof" do
    provider = ec_key()
    instance = ec_key()
    att = attestation(provider, public_map(instance))
    owner = self()

    check = fn challenge ->
      send(owner, {:challenge_checked, challenge})
      if challenge == "live-challenge", do: :ok, else: {:error, :invalid_pop_challenge}
    end

    opts = [trusted_wallet_provider_jwks: trusted(provider), challenge_check: check] ++ verify_opts()

    assert {:ok, _} = WalletAttestation.verify(att, pop(instance, %{"challenge" => "live-challenge"}), opts)
    assert_received {:challenge_checked, "live-challenge"}

    for claims <- [%{}, %{"challenge" => "expired-challenge"}] do
      assert {:error, :invalid_pop_challenge} = WalletAttestation.verify(att, pop(instance, claims), opts)
      assert_received {:challenge_checked, _}
    end

    assert {:error, :invalid_pop_signature} = WalletAttestation.verify(att, pop(ec_key()), opts)
    refute_received {:challenge_checked, _}
  end

  test "rejects a cnf key that carries private material" do
    wallet_provider = ec_key()
    instance = ec_key()
    leaky_jwk = Map.put(public_map(instance), "d", "leaked-private-scalar")

    att = attestation(wallet_provider, leaky_jwk)
    pop_jwt = pop(instance)

    assert {:error, :invalid_cnf} =
             WalletAttestation.verify(att, pop_jwt, [
               {:trusted_wallet_provider_jwks, trusted(wallet_provider)} | verify_opts()
             ])
  end

  test "applies the FAPI algorithm policy to the client instance key" do
    provider = ec_key()
    instance = JOSE.JWK.generate_key({:ec, "P-384"})
    att = attestation(provider, public_map(instance))
    pop_jwt = pop(instance, %{}, "ES384")
    base_opts = [trusted_wallet_provider_jwks: trusted(provider), accepted_algs: ["ES256", "ES384"]] ++ verify_opts()

    assert {:error, :invalid_cnf} = WalletAttestation.verify(att, pop_jwt, base_opts)

    assert {:error, :invalid_cnf} =
             WalletAttestation.verify(att, pop_jwt, [enforce_fapi_alg_policy: true] ++ base_opts)

    assert {:ok, _} =
             WalletAttestation.verify(att, pop_jwt, [enforce_fapi_alg_policy: false] ++ base_opts)
  end

  test "rejects an attestation with the wrong typ header" do
    wallet_provider = ec_key()
    instance = ec_key()

    header = %{"alg" => "ES256", "typ" => "some-other+jwt", "kid" => "wp-1"}
    claims = %{"sub" => @client_id, "iat" => @now, "exp" => @now + 3600, "cnf" => %{"jwk" => public_map(instance)}}
    att = sign(wallet_provider, header, claims)
    pop_jwt = pop(instance)

    assert {:error, :invalid_typ} =
             WalletAttestation.verify(att, pop_jwt, [
               {:trusted_wallet_provider_jwks, trusted(wallet_provider)} | verify_opts()
             ])
  end

  test "rejects a PoP JWT with the wrong typ header" do
    wallet_provider = ec_key()
    instance = ec_key()

    att = attestation(wallet_provider, public_map(instance))
    header = %{"alg" => "ES256", "typ" => "dpop+jwt"}
    claims = %{"aud" => @audience, "jti" => "x", "iat" => @now}
    pop_jwt = sign(instance, header, claims)

    assert {:error, :invalid_pop_typ} =
             WalletAttestation.verify(att, pop_jwt, [
               {:trusted_wallet_provider_jwks, trusted(wallet_provider)} | verify_opts()
             ])
  end

  test "invokes :replay_check with a stable, key-namespaced replay_key and honors {:error, :replay}" do
    wallet_provider = ec_key()
    instance = ec_key()

    att = attestation(wallet_provider, public_map(instance))
    pop_jwt = pop(instance, %{"jti" => "fixed-jti"})

    base_opts = [{:trusted_wallet_provider_jwks, trusted(wallet_provider)} | verify_opts()]

    assert {:ok, %{replay_key: replay_key}} =
             WalletAttestation.verify(att, pop_jwt, [{:replay_check, fn _key, _ttl -> :ok end} | base_opts])

    assert {:error, :replay} =
             WalletAttestation.verify(att, pop_jwt, [
               {:replay_check, fn _key, _ttl -> {:error, :replay} end} | base_opts
             ])

    assert is_binary(replay_key)
  end

  test "does not expose an unexpected replay-store return" do
    wallet_provider = ec_key()
    instance = ec_key()

    att = attestation(wallet_provider, public_map(instance))
    pop_jwt = pop(instance, %{"jti" => "fixed-jti"})

    error =
      assert_raise ArgumentError, ~r/:replay_check must return/, fn ->
        WalletAttestation.verify(att, pop_jwt, [
          {:replay_check, fn _key, _ttl -> {:error, "credential-sentinel-that-must-not-escape"} end},
          {:trusted_wallet_provider_jwks, trusted(wallet_provider)}
          | verify_opts()
        ])
      end

    refute Exception.message(error) =~ "credential-sentinel"
  end
end
