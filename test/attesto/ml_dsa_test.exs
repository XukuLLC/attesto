defmodule Attesto.MLDSATest do
  @moduledoc false
  use ExUnit.Case, async: true

  alias Attesto.{DPoP, JWKS, JWS, Key, MLDSA, SigningAlg, Thumbprint}
  alias Attesto.Test.MldsaFixtures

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

  defp rfc_private_jwk, do: MldsaFixtures.rfc_private_jwk()
  defp zero_seed, do: rfc_private_jwk()["priv"]

  test "capable OTP 28.5+ and OpenSSL 3.5+ runtimes advertise all three ML-DSA parameter sets" do
    MldsaFixtures.assert_runtime_capability!()

    for invalid <- [nil, :mldsa44, ~c"ML-DSA-44", %{"alg" => "ML-DSA-44"}, 44] do
      refute MLDSA.supported?(invalid)
    end
  end

  test "default ML-DSA signatures are hedged and use the empty context" do
    MldsaFixtures.assert_runtime_capability!()
    openssl = MldsaFixtures.openssl_mldsa_executable()

    # Needs ML-DSA in both OTP and the OpenSSL CLI; older lanes skip the body.
    if MLDSA.supported?("ML-DSA-44") and is_binary(openssl) do
      dir = Path.join(System.tmp_dir!(), "attesto-mldsa-test-" <> Base.url_encode64(:crypto.strong_rand_bytes(16)))
      File.mkdir!(dir)
      on_exit(fn -> File.rm_rf!(dir) end)

      private = Path.join(dir, "private.pem")
      public = Path.join(dir, "public.pem")
      message = Path.join(dir, "message")
      signature = Path.join(dir, "signature")
      input = "Attesto ML-DSA default signing"

      assert {_, 0} = System.cmd(openssl, ["genpkey", "-algorithm", "ML-DSA-44", "-out", private])
      assert {_, 0} = System.cmd(openssl, ["pkey", "-in", private, "-pubout", "-out", public])
      assert {:ok, key} = MLDSA.import_pem(File.read!(private), File.read!(public))
      assert {:ok, first} = MLDSA.sign(input, key)
      assert {:ok, second} = MLDSA.sign(input, key)
      refute first == second

      File.write!(message, input)
      File.write!(signature, first)

      args = [
        "pkeyutl",
        "-verify",
        "-pubin",
        "-inkey",
        public,
        "-rawin",
        "-in",
        message,
        "-sigfile",
        signature,
        "-pkeyopt"
      ]

      assert {_, 0} = System.cmd(openssl, args ++ ["context-string:"], stderr_to_stdout: true)
      assert {_, 1} = System.cmd(openssl, args ++ ["context-string:nonempty"], stderr_to_stdout: true)
    end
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
          Map.put(rfc_private_jwk(), "d", zero_seed()),
          Map.put(rfc_private_jwk(), "priv", Base.url_encode64(<<0::248>>, padding: false)),
          Map.put(rfc_private_jwk(), "priv", zero_seed() <> "="),
          Map.put(rfc_private_jwk(), "pub", Base.url_encode64(<<0::10_488>>, padding: false)),
          Map.put(rfc_private_jwk(), "pub", String.duplicate("A", 10_000))
        ] do
      assert {:error, :malformed_jwk} = MLDSA.private_jwk(invalid)
    end

    assert {:error, :private_material} = MLDSA.public_jwk(rfc_private_jwk())
  end

  test "all three parameter sets verify only exact-length signatures" do
    MldsaFixtures.assert_runtime_capability!()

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
      else
        jwk = %{
          "kty" => "AKP",
          "alg" => alg,
          "pub" => Base.url_encode64(:binary.copy(<<0>>, public_bytes), padding: false)
        }

        refute MLDSA.verify("message", :binary.copy(<<0>>, signature_bytes), jwk)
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
    MldsaFixtures.assert_runtime_capability!()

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
    else
      jwk65 = %{
        "kty" => "AKP",
        "alg" => "ML-DSA-65",
        "pub" => Base.url_encode64(:binary.copy(<<0>>, 1952), padding: false)
      }

      assert [] =
               JWS.verification_candidates([jwk65], alg: "ML-DSA-44", accepted_algs: ["ML-DSA-44"], post_quantum: true)
    end
  end

  test "malformed public AKP entries in an untrusted JWKS are ignored without discarding valid candidates" do
    valid_akp = Key.public_map(rfc_private_jwk()) |> Map.put("kid", "valid-akp")
    ec_signer = JOSE.JWK.generate_key({:ec, "P-256"})
    good_ec = ec_signer |> JOSE.JWK.to_public_map() |> elem(1) |> Map.merge(%{"kid" => "good-ec", "alg" => "ES256"})

    malformed_akps = [
      Map.delete(valid_akp, "alg"),
      Map.put(valid_akp, "alg", nil),
      Map.put(valid_akp, "alg", "SLH-DSA-SHA2-128s"),
      Map.put(valid_akp, "alg", "ML-DSA-99"),
      Map.delete(valid_akp, "pub"),
      Map.put(valid_akp, "pub", "AAAA"),
      Map.put(valid_akp, "pub", valid_akp["pub"] <> "="),
      Map.put(valid_akp, "pub", 123),
      Map.put(valid_akp, "use", nil),
      Map.put(valid_akp, "key_ops", "verify")
    ]

    for malformed <- malformed_akps do
      for policy <- [:reject_set, :skip, :raise] do
        assert [] =
                 JWS.verification_candidates([malformed],
                   accepted_algs: ["ML-DSA-44", "ES256"],
                   post_quantum: true,
                   malformed_key: policy
                 )

        assert [{"good-ec", "ES256", %JOSE.JWK{}}, {"valid-akp", "ML-DSA-44", ^valid_akp}] =
                 JWS.verification_candidates([malformed, good_ec, valid_akp],
                   accepted_algs: ["ML-DSA-44", "ES256"],
                   post_quantum: true,
                   malformed_key: policy
                 )
      end

      ec_jwt = JWS.sign_compact_jwk(ec_signer, %{"alg" => "ES256", "kid" => "good-ec"}, %{"ok" => true})

      assert {:ok, %{"ok" => true}} =
               JWS.verify_trusted(ec_jwt, %{"alg" => "ES256", "kid" => "good-ec"}, %{"keys" => [malformed, good_ec]},
                 accepted_algs: ["ES256"],
                 malformed_key: :reject_set
               )
    end

    # Private AKP material and JWK-Set-shaped AKP entries remain subject to malformed-key rejection.
    for hostile <- [rfc_private_jwk(), Map.put(valid_akp, "keys", [good_ec])] do
      assert [] =
               JWS.verification_candidates([hostile, good_ec],
                 accepted_algs: ["ML-DSA-44", "ES256"],
                 post_quantum: true,
                 malformed_key: :reject_set
               )
    end
  end

  test "non-extractable signing verifies the callback result against its AKP public key" do
    MldsaFixtures.assert_runtime_capability!()
    ExternalSigner.install(rfc_private_jwk())

    if MLDSA.supported?("ML-DSA-44") do
      token = JWS.sign_current(ExternalSigner, %{"sub" => "external"})
      public = Key.public_map(rfc_private_jwk())

      assert {:ok, %{"sub" => "external"}} =
               JWS.verify_trusted(token, %{"alg" => "ML-DSA-44"}, [public], post_quantum: true)
    else
      assert_raise RuntimeError, fn -> JWS.sign_current(ExternalSigner, %{"sub" => "external"}) end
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
    MldsaFixtures.assert_runtime_capability!()
    opts = [now: 100, jti: "proof-id"]
    assert {:error, :unsupported_alg} = DPoP.Proof.build(rfc_private_jwk(), "GET", "https://api.example/path", opts)

    if MLDSA.supported?("ML-DSA-44") do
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
    else
      assert {:error, :unsupported_alg} =
               DPoP.Proof.build(
                 rfc_private_jwk(),
                 "GET",
                 "https://api.example/path",
                 Keyword.put(opts, :post_quantum, true)
               )
    end
  end

  test "ML-DSA-87 DPoP accepts the builder's maximum nonce within the proof bound" do
    MldsaFixtures.assert_runtime_capability!()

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
    else
      refute "ML-DSA-87" in DPoP.allowed_algs(post_quantum: true)
    end
  end

  describe "import_pem/2 hardening" do
    test "validates seed-only and both-format PEMs and rejects corrupted, mismatched, or expanded-only PEMs" do
      MldsaFixtures.assert_runtime_capability!()

      if MLDSA.supported?("ML-DSA-44") and MLDSA.supported?("ML-DSA-65") do
        seed = MldsaFixtures.rfc_seed_bytes()
        public = MldsaFixtures.rfc_public_bytes()
        expanded = MldsaFixtures.rfc_expanded_bytes()

        both_priv = encode_mldsa_private_pem(:mldsa44, seed, expanded)
        seed_priv = encode_mldsa_private_pem(:mldsa44, seed, "")
        priv_only = encode_mldsa_private_pem(:mldsa44, "", expanded)
        both_pub = encode_mldsa_public_pem(:mldsa44, public)

        {other_pub_bytes, other_expanded} = :crypto.generate_key(:mldsa44, [])
        other_pub = encode_mldsa_public_pem(:mldsa44, other_pub_bytes)

        {alg65_pub_bytes, _alg65_expanded} = :crypto.generate_key(:mldsa65, [])
        alg65_pub = encode_mldsa_public_pem(:mldsa65, alg65_pub_bytes)

        # Both standard RFC 9881 `both` and `seed-only` PKCS#8 PEMs import cleanly.
        assert {:ok, jwk_both} = MLDSA.import_pem(both_priv, both_pub)
        assert jwk_both == rfc_private_jwk()
        assert {:ok, _sig} = MLDSA.sign("import-both", jwk_both)

        assert {:ok, jwk_seed} = MLDSA.import_pem(seed_priv, both_pub)
        assert jwk_seed == rfc_private_jwk()
        assert {:ok, _sig} = MLDSA.sign("import-seed", jwk_seed)

        # Expanded-only (`priv-only`) PEM lacks the 32-byte RFC 9964 seed.
        assert {:error, :malformed_key} = MLDSA.import_pem(priv_only, both_pub)

        # Mismatched public key or cross-algorithm public key fails with :key_mismatch.
        assert {:error, :key_mismatch} = MLDSA.import_pem(both_priv, other_pub)
        assert {:error, :key_mismatch} = MLDSA.import_pem(both_priv, alg65_pub)

        # Corrupt individual regions of the expanded private key while keeping the
        # valid 32-byte seed and matching public key: rho (byte 0), K (byte 32),
        # tr (byte 64), secret vector bytes (byte 200), or another key's expanded key.
        for offset <- [0, 32, 64, 200] do
          tampered_expanded = flip_byte(expanded, offset)
          tampered_pem = encode_mldsa_private_pem(:mldsa44, seed, tampered_expanded)

          assert {:error, :key_mismatch} = MLDSA.import_pem(tampered_pem, both_pub),
                 "expected :key_mismatch for corrupted expanded key at byte offset #{offset}"
        end

        swapped_pem = encode_mldsa_private_pem(:mldsa44, seed, other_expanded)
        assert {:error, :key_mismatch} = MLDSA.import_pem(swapped_pem, both_pub)

        # Non-empty expanded key with wrong length fails as :malformed_key.
        short_expanded = binary_part(expanded, 0, byte_size(expanded) - 1)
        short_pem = encode_mldsa_private_pem(:mldsa44, seed, short_expanded)
        assert {:error, :malformed_key} = MLDSA.import_pem(short_pem, both_pub)
      else
        assert {:error, :unsupported} = MLDSA.import_pem("priv", "pub")
      end
    end
  end

  # OTP 29.1.2's public_key encoder used the wrong ASN.1 CHOICE atom for an
  # expanded-only ML-DSA key. Build that test-only PKCS#8 value through the
  # public DER API so the rejection test also runs on that supported patch.
  defp encode_mldsa_private_pem(crypto_alg, "", expanded) when expanded != "" do
    private_key =
      :public_key.der_encode(mldsa_private_key_type(crypto_alg), {:expandedKey, expanded})

    algorithm =
      {:PrivateKeyAlgorithmIdentifier, mldsa_algorithm_oid(crypto_alg), :asn1_NOVALUE}

    one_asymmetric_key =
      {:OneAsymmetricKey, :v1, algorithm, private_key, :asn1_NOVALUE, :asn1_NOVALUE}

    der = :public_key.der_encode(:OneAsymmetricKey, one_asymmetric_key)
    :public_key.pem_encode([{:PrivateKeyInfo, der, :not_encrypted}])
  end

  defp encode_mldsa_private_pem(crypto_alg, seed, expanded) do
    record = {:"ML-DSAPrivateKey", crypto_alg, seed, expanded}
    :public_key.pem_encode([:public_key.pem_entry_encode(:PrivateKeyInfo, record)])
  end

  defp mldsa_private_key_type(:mldsa44), do: :"ML-DSA-44-PrivateKey"
  defp mldsa_private_key_type(:mldsa65), do: :"ML-DSA-65-PrivateKey"
  defp mldsa_private_key_type(:mldsa87), do: :"ML-DSA-87-PrivateKey"

  defp mldsa_algorithm_oid(:mldsa44), do: {2, 16, 840, 1, 101, 3, 4, 3, 17}
  defp mldsa_algorithm_oid(:mldsa65), do: {2, 16, 840, 1, 101, 3, 4, 3, 18}
  defp mldsa_algorithm_oid(:mldsa87), do: {2, 16, 840, 1, 101, 3, 4, 3, 19}

  defp encode_mldsa_public_pem(crypto_alg, public) do
    record = {:"ML-DSAPublicKey", crypto_alg, public}
    :public_key.pem_encode([:public_key.pem_entry_encode(:SubjectPublicKeyInfo, record)])
  end

  defp flip_byte(bin, offset) do
    <<prefix::binary-size(^offset), byte, rest::binary>> = bin
    <<prefix::binary, Bitwise.bxor(byte, 0x01), rest::binary>>
  end
end
