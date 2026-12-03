defmodule Attesto.MLDSATest do
  @moduledoc false
  use ExUnit.Case, async: true

  alias Attesto.{DPoP, JWKS, JWS, Key, MLDSA, SigningAlg, Thumbprint}

  # RFC 9964 Appendix A.1, ML-DSA-44 key generated from the all-zero seed.
  @rfc_public_key """
                  unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ
                  """
                  |> String.replace(~r/\s+/, "")

  @zero_seed Base.url_encode64(:binary.copy(<<0>>, 32), padding: false)

  @parameter_sets [
    {"ML-DSA-44", :mldsa44, 1312, 2420},
    {"ML-DSA-65", :mldsa65, 1952, 3309},
    {"ML-DSA-87", :mldsa87, 2592, 4627}
  ]

  defmodule ExternalSigner do
    @moduledoc false

    def install(jwk), do: Process.put({__MODULE__, :jwk}, jwk)
    def signing_jwk, do: Process.get({__MODULE__, :jwk}) |> Attesto.Key.public_map()
    def sign(input, "ML-DSA-44"), do: Attesto.MLDSA.sign(input, Process.get({__MODULE__, :jwk}))
  end

  defp rfc_private_jwk do
    %{"kty" => "AKP", "alg" => "ML-DSA-44", "pub" => @rfc_public_key, "priv" => @zero_seed}
  end

  test "RFC 9964 AKP thumbprint uses alg, kty, and pub" do
    private = Map.merge(rfc_private_jwk(), %{"kid" => "ignored", "use" => "sig"})
    public = Key.public_map(private)

    refute Map.has_key?(public, "priv")
    assert {:ok, "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o"} = Thumbprint.of_jwk(private)
    assert Thumbprint.of_jwk(private) == Thumbprint.of_jwk(public)
  end

  test "AKP parsing enforces the algorithm, canonical encoding, and exact key lengths" do
    assert {:ok, _jwk} = MLDSA.private_jwk(rfc_private_jwk())
    assert {:ok, _jwk} = MLDSA.public_jwk(Key.public_map(rfc_private_jwk()))

    for invalid <- [
          Map.delete(rfc_private_jwk(), "alg"),
          Map.put(rfc_private_jwk(), "alg", "ML-DSA-99"),
          Map.put(rfc_private_jwk(), "d", @zero_seed),
          Map.put(rfc_private_jwk(), "priv", Base.url_encode64(<<0::248>>, padding: false)),
          Map.put(rfc_private_jwk(), "priv", @zero_seed <> "="),
          Map.put(rfc_private_jwk(), "pub", Base.url_encode64(<<0::10_488>>, padding: false)),
          Map.put(rfc_private_jwk(), "pub", String.duplicate("A", 10_000))
        ] do
      assert {:error, :malformed_jwk} = MLDSA.private_jwk(invalid)
    end

    assert {:error, :private_material} = MLDSA.public_jwk(rfc_private_jwk())
  end

  test "all three parameter sets verify only exact-length signatures" do
    for {alg, crypto_alg, public_bytes, signature_bytes} <- @parameter_sets do
      assert MLDSA.public_bytes(alg) == public_bytes
      assert MLDSA.signature_bytes(alg) == signature_bytes

      if MLDSA.supported?(alg) do
        {public, expanded_private} = :crypto.generate_key(crypto_alg, [])
        signature = :crypto.sign(crypto_alg, :none, "message", {:expandedkey, expanded_private})
        jwk = %{"kty" => "AKP", "alg" => alg, "pub" => Base.url_encode64(public, padding: false)}

        assert byte_size(public) == public_bytes
        assert byte_size(signature) == signature_bytes
        assert MLDSA.verify("message", signature, jwk)
        refute MLDSA.verify("message", binary_part(signature, 0, signature_bytes - 1), jwk)
        refute MLDSA.verify("message", signature <> <<0>>, jwk)
        refute MLDSA.verify("different", signature, jwk)
      end
    end
  end

  test "RFC seed JWK signs JWS and verification is explicitly opt-in" do
    if MLDSA.supported?("ML-DSA-44") do
      token = JWS.sign_compact_jwk(rfc_private_jwk(), %{"alg" => "ML-DSA-44"}, %{"ok" => true})
      public = Key.public_map(rfc_private_jwk())
      header = %{"alg" => "ML-DSA-44"}

      assert {:error, :invalid_signature} = JWS.verify_trusted(token, header, [public], claims_map?: true)

      assert {:ok, %{"ok" => true}} =
               JWS.verify_trusted(token, header, [public], accepted_algs: ["ML-DSA-44"], claims_map?: true)

      assert {:ok, %{"ok" => true}} =
               JWS.verify_trusted(token, header, [public], post_quantum: true, claims_map?: true)

      [protected, payload, encoded_signature] = String.split(token, ".")
      signature = Base.url_decode64!(encoded_signature, padding: false)

      short_token =
        Enum.join([protected, payload, Base.url_encode64(binary_part(signature, 0, 2419), padding: false)], ".")

      assert {:error, :invalid_signature} =
               JWS.verify_trusted(short_token, header, [public], accepted_algs: ["ML-DSA-44"])
    else
      assert {:error, :unsupported} = MLDSA.sign("message", rfc_private_jwk())
    end
  end

  test "published JWKS contains only the RFC 9964 public key" do
    assert %{"keys" => [published]} = JWKS.from_keys([rfc_private_jwk(), Key.public_map(rfc_private_jwk())])
    refute Map.has_key?(published, "priv")
    assert published["alg"] == "ML-DSA-44"
    assert published["kty"] == "AKP"
    assert published["kid"] == "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o"
    assert published["use"] == "sig"
  end

  test "JWKS publication retains a compatible declared classical algorithm" do
    rsa =
      {:rsa, 2048}
      |> JOSE.JWK.generate_key()
      |> JOSE.JWK.to_map()
      |> elem(1)
      |> Map.put("alg", "PS256")

    assert %{"keys" => [%{"alg" => "PS256"}]} = JWKS.from_keys([rsa])
  end

  test "JWKS publication refuses contradictory public-key usage metadata" do
    public = Key.public_map(rfc_private_jwk())

    for invalid <- [
          Map.put(public, "use", "enc"),
          Map.put(public, "key_ops", ["encrypt"]),
          Map.put(public, "key_ops", ["sign"])
        ] do
      assert_raise ArgumentError, "invalid JWK for publication", fn -> JWKS.from_keys([invalid]) end
    end
  end

  test "a verification candidate cannot relabel an AKP parameter set" do
    if MLDSA.supported?("ML-DSA-65") do
      {public, expanded_private} = :crypto.generate_key(:mldsa65, [])
      protected = %{"alg" => "ML-DSA-44"} |> JSON.encode!() |> Base.url_encode64(padding: false)
      payload = %{"ok" => true} |> JSON.encode!() |> Base.url_encode64(padding: false)
      signing_input = protected <> "." <> payload
      signature = :crypto.sign(:mldsa65, :none, signing_input, {:expandedkey, expanded_private})
      token = signing_input <> "." <> Base.url_encode64(signature, padding: false)

      jwk65 = %{
        "kty" => "AKP",
        "alg" => "ML-DSA-65",
        "pub" => Base.url_encode64(public, padding: false)
      }

      assert {:error, :invalid_signature} =
               JWS.verify_strict(token, [{nil, "ML-DSA-44", jwk65}], accepted_algs: ["ML-DSA-44"])
    end
  end

  test "a missing required AKP alg obeys malformed-key policy" do
    malformed = rfc_private_jwk() |> Key.public_map() |> Map.delete("alg")

    assert_raise ArgumentError, fn ->
      JWS.verification_candidates(malformed,
        presented_alg: "ML-DSA-44",
        post_quantum: true,
        malformed_key: :raise
      )
    end

    good =
      {:ec, "P-256"}
      |> JOSE.JWK.generate_key()
      |> JOSE.JWK.to_public_map()
      |> elem(1)
      |> Map.put("alg", "ES256")

    assert [] =
             JWS.verification_candidates([malformed, good],
               accepted_algs: ["ML-DSA-44", "ES256"],
               post_quantum: true,
               malformed_key: :reject_set
             )
  end

  test "non-extractable signing verifies the callback result against its AKP public key" do
    if MLDSA.supported?("ML-DSA-44") do
      ExternalSigner.install(rfc_private_jwk())
      token = JWS.sign_current(ExternalSigner, %{"sub" => "external"})
      public = Key.public_map(rfc_private_jwk())

      assert {:ok, %{"sub" => "external"}} =
               JWS.verify_trusted(token, %{"alg" => "ML-DSA-44"}, [public], post_quantum: true)
    end
  end

  test "FAPI and existing signing defaults are unchanged" do
    assert SigningAlg.allowed() == ~w(RS256 PS256 ES256 ES384 ES512 EdDSA Ed25519 Ed448)
    assert SigningAlg.fapi_algs() == ~w(PS256 ES256 EdDSA Ed25519)
    assert SigningAlg.default_client_algs() == ~w(PS256 ES256 EdDSA Ed25519)
    assert SigningAlg.post_quantum_algs() == ~w(ML-DSA-44 ML-DSA-65 ML-DSA-87)
    assert SigningAlg.compatible_algs(Key.public_map(rfc_private_jwk())) == []
    assert SigningAlg.compatible_algs(Key.public_map(rfc_private_jwk()), post_quantum: true) == ["ML-DSA-44"]
    refute Enum.any?(DPoP.allowed_algs(), &String.starts_with?(&1, "ML-DSA-"))
    assert DPoP.post_quantum_algs() == MLDSA.supported_algorithms()
  end

  test "DPoP build and verification require post_quantum: true" do
    if MLDSA.supported?("ML-DSA-44") do
      opts = [now: 100, jti: "proof-id"]
      assert {:error, :unsupported_alg} = DPoP.Proof.build(rfc_private_jwk(), "GET", "https://api.example/path", opts)

      assert {:ok, proof} =
               DPoP.Proof.build(
                 rfc_private_jwk(),
                 "GET",
                 "https://api.example/path",
                 Keyword.put(opts, :post_quantum, true)
               )

      verify_opts = [http_method: "GET", http_uri: "https://api.example/path", now: 100]
      assert {:error, :invalid_alg} = DPoP.verify_proof(proof, verify_opts)

      assert {:ok, %{jkt: "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o"}} =
               DPoP.verify_proof(proof, Keyword.put(verify_opts, :post_quantum, true))
    end
  end

  test "ML-DSA-87 DPoP accepts the builder's maximum nonce within the proof bound" do
    if MLDSA.supported?("ML-DSA-87") do
      {public, expanded_private} = :crypto.generate_key(:mldsa87, [])

      jwk = %{
        "kty" => "AKP",
        "alg" => "ML-DSA-87",
        "pub" => Base.url_encode64(public, padding: false)
      }

      protected =
        %{"alg" => "ML-DSA-87", "typ" => "dpop+jwt", "jwk" => jwk}
        |> JSON.encode!()
        |> Base.url_encode64(padding: false)

      payload =
        %{
          "htm" => "GET",
          "htu" => "https://api.example/path",
          "iat" => 100,
          "jti" => "proof-id",
          "nonce" => String.duplicate("n", 4_096)
        }
        |> JSON.encode!()
        |> Base.url_encode64(padding: false)

      signing_input = protected <> "." <> payload
      signature = :crypto.sign(:mldsa87, :none, signing_input, {:expandedkey, expanded_private})
      proof = signing_input <> "." <> Base.url_encode64(signature, padding: false)

      assert byte_size(proof) > 16 * 1_024
      assert byte_size(proof) < 32 * 1_024

      test_process = self()

      assert {:ok, _verified} =
               DPoP.verify_proof(proof,
                 http_method: "GET",
                 http_uri: "https://api.example/path",
                 now: 100,
                 post_quantum: true,
                 nonce_check: fn nonce ->
                   send(test_process, {:verified_nonce, nonce})
                   :ok
                 end
               )

      assert_receive {:verified_nonce, nonce}
      assert nonce == String.duplicate("n", 4_096)
    end
  end
end
