defmodule Attesto.JWSTest do
  @moduledoc false
  use ExUnit.Case, async: true

  alias __MODULE__.{CurrentKeystore, ExternalSigner}
  alias Attesto.JWS
  alias Attesto.Key
  alias Attesto.Test.Factory
  alias Attesto.Test.JWT

  defp public_map(key, overrides) do
    {_kty, map} = JOSE.JWK.to_public_map(key)
    Map.merge(map, overrides)
  end

  defp signed_jwt(key, kid) do
    {_, jwt} =
      key
      |> JOSE.JWT.sign(%{"alg" => "ES256", "kid" => kid}, %{"ok" => true})
      |> JOSE.JWS.compact()

    jwt
  end

  defp protected_header(jwt), do: jwt |> JOSE.JWS.peek_protected() |> JSON.decode!()

  defp nested_json_array(depth) do
    ~s({"nested":) <> String.duplicate("[", depth) <> "0" <> String.duplicate("]", depth) <> "}"
  end

  describe "sign_compact/3 argument errors" do
    test "a caller type error raises without the PEM or JWK in any stack frame" do
      pem = Factory.rsa_pem()
      # Dynamic on purpose, so the type checker does not flag the deliberate misuse.
      not_a_map = Process.get(:never_set, "not a map")

      for call <- [
            fn -> JWS.sign_compact(pem, not_a_map, %{}) end,
            fn -> JWS.sign_compact(pem, %{"alg" => "RS256"}, not_a_map) end,
            fn -> JWS.sign_compact_jwk(Key.signing_jwk(pem), %{"alg" => "RS256"}, not_a_map) end
          ] do
        {error, stack} =
          try do
            call.()
          rescue
            error in ArgumentError -> {error, __STACKTRACE__}
          end

        refute error.message =~ pem

        refute Enum.any?(stack, fn {_module, _function, args, _location} ->
                 is_list(args) and (pem in args or Enum.any?(args, &match?(%JOSE.JWK{}, &1)))
               end)
      end

      charlist_pem = Process.get(:never_set, String.to_charlist(pem))
      assert_raise ArgumentError, ~r/PEM-encoded key as a binary/, fn -> Key.jwk(charlist_pem) end
    end
  end

  describe "sign_current/3" do
    test "derives the correct alg and kid for EC and RSA keys" do
      for {pem, alg} <- [{Factory.ec_pem(), "ES256"}, {Factory.rsa_pem(), "RS256"}] do
        CurrentKeystore.install(pem)

        jwt =
          JWS.sign_current(CurrentKeystore, %{"sub" => "user-123"},
            typ: "JWT",
            extra_protected: %{"cty" => "example"}
          )

        assert protected_header(jwt) == %{
                 "alg" => alg,
                 "kid" => Key.kid(pem),
                 "typ" => "JWT",
                 "cty" => "example"
               }

        assert {true, %JOSE.JWT{}, %JOSE.JWS{}} =
                 JOSE.JWT.verify_strict(Key.jwk(pem), [alg], jwt)

        assert CurrentKeystore.signing_pem_calls() == 1
      end
    end

    test "rejects extra protected members that collide with helper-owned fields" do
      pem = Factory.ec_pem()
      CurrentKeystore.install(pem)

      for reserved <- ["alg", "kid", "typ"] do
        assert_raise ArgumentError, fn ->
          JWS.sign_current(CurrentKeystore, %{"ok" => true}, extra_protected: Map.put(%{}, reserved, "caller-value"))
        end
      end
    end

    test "raises when the current PEM is empty or contains multiple keys" do
      multi_key_pem = Factory.rsa_pem() <> Factory.ec_pem()

      for pem <- ["", multi_key_pem] do
        CurrentKeystore.install(pem)

        assert_raise ArgumentError, fn ->
          JWS.sign_current(CurrentKeystore, %{"ok" => true})
        end

        assert CurrentKeystore.signing_pem_calls() == 1
      end
    end

    test "signs through a non-extractable Signer without reading private PEM material" do
      private_pem = Factory.rsa_pem()
      public_pem = Key.public_pem(private_pem)
      ExternalSigner.install(private_pem, public_pem)

      jwt = JWS.sign_current(ExternalSigner, %{"sub" => "hsm-backed"}, typ: "JWT")

      assert protected_header(jwt) == %{
               "alg" => "RS256",
               "kid" => Key.kid(public_pem),
               "typ" => "JWT"
             }

      assert {true, %JOSE.JWT{fields: %{"sub" => "hsm-backed"}}, %JOSE.JWS{}} =
               JOSE.JWT.verify_strict(Key.jwk(public_pem), ["RS256"], jwt)

      assert ExternalSigner.sign_calls() == 1
      refute function_exported?(ExternalSigner, :signing_pem, 0)
    end

    test "rejects an external signer that returns private key material" do
      private_jwk = JOSE.JWK.generate_key({:rsa, 2048})
      ExternalSigner.install_signing_jwk(private_jwk)

      assert_raise ArgumentError, ~r/invalid signer public JWK/, fn ->
        Attesto.Signer.signing_jwk!(ExternalSigner)
      end
    end

    test "does not expose an external signer's private failure reason" do
      private_pem = Factory.rsa_pem()
      public_pem = Key.public_pem(private_pem)
      ExternalSigner.install(private_pem, public_pem)
      ExternalSigner.install_failure({:backend_failure, private_pem})

      error =
        assert_raise RuntimeError, "external signer failed", fn ->
          JWS.sign_current(ExternalSigner, %{"sub" => "private-error"}, typ: "JWT")
        end

      refute Exception.message(error) =~ private_pem
    end

    test "does not expose exceptions, throws, or exits from an external sign callback" do
      private_pem = Factory.rsa_pem()
      public_pem = Key.public_pem(private_pem)

      for kind <- [:raise, :throw, :exit] do
        ExternalSigner.install(private_pem, public_pem)
        ExternalSigner.install_failure({kind, private_pem})

        error =
          assert_raise RuntimeError, "external signer failed", fn ->
            JWS.sign_current(ExternalSigner, %{"sub" => "private-callback-error"}, typ: "JWT")
          end

        refute Exception.message(error) =~ private_pem
      end
    end

    test "does not expose exceptions, throws, or exits from the public JWK callback" do
      private_pem = Factory.rsa_pem()
      public_pem = Key.public_pem(private_pem)

      for kind <- [:raise, :throw, :exit] do
        ExternalSigner.install(private_pem, public_pem)
        ExternalSigner.install_signing_jwk_failure({kind, private_pem})

        error =
          assert_raise RuntimeError, "external signer failed", fn ->
            Attesto.Signer.signing_jwk!(ExternalSigner)
          end

        refute Exception.message(error) =~ private_pem
      end
    end

    test "rejects a signature produced by a different remote key" do
      signing_private = JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_pem() |> elem(1)
      advertised_public = JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_public() |> JOSE.JWK.to_pem() |> elem(1)
      ExternalSigner.install(signing_private, advertised_public)

      assert_raise RuntimeError, ~r/does not match its public JWK and alg/, fn ->
        JWS.sign_current(ExternalSigner, %{"sub" => "wrong-key"}, typ: "JWT")
      end
    end

    test "honors an external public JWK alg instead of silently falling back to key-type inference" do
      private_pem = Factory.rsa_pem()
      public_pem = Key.public_pem(private_pem)
      ExternalSigner.install(private_pem, public_pem)

      {_kind, public_map} = public_pem |> Key.jwk() |> JOSE.JWK.to_public_map()
      ExternalSigner.install_signing_jwk(Map.put(public_map, "alg", "PS256"))

      jwt = JWS.sign_current(ExternalSigner, %{"sub" => "pss-hsm"}, typ: "JWT")
      assert protected_header(jwt)["alg"] == "PS256"
      assert {true, %JOSE.JWT{}, %JOSE.JWS{}} = JOSE.JWT.verify_strict(Key.jwk(public_pem), ["PS256"], jwt)
    end

    test "rejects an external PS256 signature with a non-JOSE salt length" do
      private_pem = Factory.rsa_pem()
      public_pem = Key.public_pem(private_pem)
      ExternalSigner.install(private_pem, public_pem)
      ExternalSigner.install_pss_saltlen(222)

      {_kind, public_map} = public_pem |> Key.jwk() |> JOSE.JWK.to_public_map()
      ExternalSigner.install_signing_jwk(Map.put(public_map, "alg", "PS256"))

      assert_raise RuntimeError, ~r/does not match its public JWK and alg/, fn ->
        JWS.sign_current(ExternalSigner, %{"sub" => "bad-pss-salt"}, typ: "JWT")
      end
    end
  end

  test "keeps candidate order and narrows by kid after algorithm filtering" do
    first = JOSE.JWK.generate_key({:ec, "P-256"})
    second = JOSE.JWK.generate_key({:ec, "P-256"})
    second_kid = JOSE.JWK.thumbprint(second)

    candidates =
      JWS.verification_candidates(
        [
          public_map(first, %{"kid" => JOSE.JWK.thumbprint(first), "alg" => "ES256"}),
          public_map(second, %{"kid" => second_kid, "alg" => "ES256"})
        ],
        accepted_algs: ["ES256"],
        kid: second_kid
      )

    assert [{^second_kid, "ES256", %JOSE.JWK{}}] = candidates
  end

  test "reject_set and skip preserve their distinct malformed-key policies" do
    key = JOSE.JWK.generate_key({:ec, "P-256"})
    valid = public_map(key, %{"kid" => "valid", "alg" => "ES256"})
    malformed = %{"not" => "a jwk"}

    assert JWS.verification_candidates([valid, malformed], accepted_algs: ["ES256"], malformed_key: :reject_set) ==
             []

    assert [{"valid", "ES256", %JOSE.JWK{}}] =
             JWS.verification_candidates([malformed, valid],
               accepted_algs: ["ES256"],
               malformed_key: :skip
             )
  end

  test "a well-formed key that cannot verify signatures is passed over instead of rejecting the set" do
    signer = JOSE.JWK.generate_key({:ec, "P-256"})
    kid = JOSE.JWK.thumbprint(signer)
    valid = public_map(signer, %{"kid" => kid, "alg" => "ES256"})
    jwt = signed_jwt(signer, kid)
    rsa = JOSE.JWK.generate_key({:rsa, 2048})
    ec = JOSE.JWK.generate_key({:ec, "P-256"})

    for other <- [
          public_map(rsa, %{"kid" => "enc-rsa", "use" => "enc", "alg" => "RSA-OAEP"}),
          public_map(ec, %{"kid" => "enc-ec", "use" => "enc"}),
          public_map(ec, %{"kid" => "ecdh", "alg" => "ECDH-ES"}),
          public_map(rsa, %{"kid" => "wrap", "key_ops" => ["wrapKey", "encrypt"]}),
          public_map(JOSE.JWK.generate_key({:okp, :X25519}), %{"kid" => "x25519"}),
          %{"kty" => "AKP", "kid" => "pq", "pub" => "AAAA"},
          %{"kty" => "AKP", "alg" => "ML-DSA-44", "kid" => "pq-short", "pub" => "AAAA"}
        ] do
      for keys <- [[other, valid], [valid, other]] do
        assert [{^kid, "ES256", %JOSE.JWK{}}] =
                 JWS.verification_candidates(keys, accepted_algs: ["ES256"], malformed_key: :reject_set),
               "expected #{inspect(other["kid"])} to be passed over"
      end

      assert {:ok, %{"ok" => true}} =
               JWS.verify_trusted(jwt, %{"kid" => kid}, %{"keys" => [other, valid]},
                 accepted_algs: ["ES256"],
                 malformed_key: :reject_set
               )
    end

    {_type, private_ec} = JOSE.JWK.to_map(ec)

    for malformed <- [
          %{"not" => "a jwk"},
          Map.put(valid, "use", nil),
          Map.put(valid, "key_ops", "verify"),
          Map.put(valid, "alg", nil),
          Map.merge(private_ec, %{"kid" => "private-enc", "use" => "enc"}),
          %{"kty" => "EC", "crv" => "P-256", "kid" => "no-coordinates"}
        ] do
      assert [] = JWS.verification_candidates([malformed, valid], accepted_algs: ["ES256"], malformed_key: :reject_set),
             "expected #{inspect(malformed)} to reject the set"
    end
  end

  test "with a fixed algorithm, a key whose own alg or type does not fit it is passed over" do
    signer = JOSE.JWK.generate_key({:ec, "P-256"})
    valid = public_map(signer, %{"kid" => "p256"})
    other_alg = public_map(JOSE.JWK.generate_key({:ec, "P-256"}), %{"kid" => "declared", "alg" => "ES384"})
    other_curve = public_map(JOSE.JWK.generate_key({:ec, "P-384"}), %{"kid" => "p384"})

    assert [{"p256", "ES256", %JOSE.JWK{}}] =
             JWS.verification_candidates([other_alg, other_curve, valid], alg: "ES256", malformed_key: :reject_set)
  end

  test "a trusted JWK without alg verifies any algorithm its key type supports inside the accepted list" do
    rsa = JOSE.JWK.generate_key({:rsa, 2048})
    rsa_keys = [public_map(rsa, %{"kid" => "rsa"})]
    claims = %{"ok" => true}

    for alg <- ["RS256", "PS256", "RS384"] do
      jwt = JWT.sign_compact(rsa, %{"alg" => alg, "kid" => "rsa"}, claims)

      assert {:ok, ^claims} =
               JWS.verify_trusted(jwt, %{"alg" => alg, "kid" => "rsa"}, rsa_keys,
                 accepted_algs: ["RS256", "PS256", "RS384"]
               ),
             "expected #{alg} to verify"
    end

    pss = JWT.sign_compact(rsa, %{"alg" => "PS256", "kid" => "rsa"}, claims)

    assert {:error, :invalid_signature} =
             JWS.verify_trusted(pss, %{"alg" => "PS256", "kid" => "rsa"}, rsa_keys, accepted_algs: ["RS256"])

    ed = JOSE.JWK.generate_key({:okp, :Ed25519})
    ed_keys = [public_map(ed, %{"kid" => "ed"})]

    for alg <- ["EdDSA", "Ed25519"] do
      jwt = JWT.sign_compact(ed, %{"alg" => alg, "kid" => "ed"}, claims)

      assert {:ok, ^claims} =
               JWS.verify_trusted(jwt, %{"alg" => alg, "kid" => "ed"}, ed_keys, accepted_algs: ["EdDSA", "Ed25519"]),
             "expected #{alg} to verify"
    end

    # The presented algorithm only selects among those the key's type can
    # verify; one it cannot leaves the key out without rejecting the set.
    signer = JOSE.JWK.generate_key({:ec, "P-256"})
    kid = JOSE.JWK.thumbprint(signer)
    jwt = signed_jwt(signer, kid)
    p384 = public_map(JOSE.JWK.generate_key({:ec, "P-384"}), %{"kid" => kid})

    assert {:ok, ^claims} =
             JWS.verify_trusted(jwt, protected_header(jwt), [p384, public_map(signer, %{"kid" => kid})],
               malformed_key: :reject_set
             )

    hs = JWT.sign_compact(JOSE.JWK.from_oct("secret"), %{"alg" => "HS256", "kid" => "rsa"}, claims)
    assert {:error, :invalid_signature} = JWS.verify_trusted(hs, %{"alg" => "HS256", "kid" => "rsa"}, rsa_keys, [])

    # Without a presented algorithm the default for the key type is kept.
    assert [{"rsa", "RS256", %JOSE.JWK{}}] = JWS.verification_candidates(rsa_keys)
  end

  test "trusted JWK candidates must be public verification keys" do
    key = JOSE.JWK.generate_key({:ec, "P-256"})
    public = public_map(key, %{"kid" => "valid", "alg" => "ES256"})
    {_type, private} = JOSE.JWK.to_map(key)

    for invalid <- [
          Map.merge(private, %{"kid" => "private", "alg" => "ES256"}),
          Map.put(public, "use", "enc"),
          Map.put(public, "key_ops", ["sign"])
        ] do
      assert [] = JWS.verification_candidates(invalid, malformed_key: :skip)
      assert [] = JWS.verification_candidates(invalid, malformed_key: :reject_set)
    end
  end

  test "a fixed algorithm cannot relabel an incompatible trusted key" do
    key = JOSE.JWK.generate_key({:ec, "P-256"})
    public = public_map(key, %{"kid" => "p256"}) |> Map.delete("alg")

    assert [] =
             JWS.verification_candidates(public,
               alg: "ES384",
               accepted_algs: ["ES384"],
               malformed_key: :skip
             )
  end

  test "RSA candidates below the minimum are skipped under every malformed-key policy" do
    weak = JOSE.JWK.generate_key({:rsa, 1024})
    weak_map = public_map(weak, %{"kid" => "weak", "alg" => "RS256"})
    strong = JOSE.JWK.generate_key({:rsa, 2048})
    strong_map = public_map(strong, %{"kid" => "strong", "alg" => "RS256"})

    for policy <- [:reject_set, :skip, :raise] do
      opts = [malformed_key: policy]
      assert [] = JWS.verification_candidates(weak_map, opts)
      assert [{"strong", "RS256", %JOSE.JWK{}}] = JWS.verification_candidates([weak_map, strong_map], opts)
    end

    assert_raise ArgumentError, ~r/:min_rsa_bits/, fn ->
      JWS.verification_candidates(weak_map, min_rsa_bits: 1024)
    end

    assert [{"strong", "RS256", %JOSE.JWK{}}] = JWS.verification_candidates(strong_map, min_rsa_bits: nil)
    assert [] = JWS.verification_candidates(strong_map, min_rsa_bits: 2049)

    builder = fn {kid, key} -> {kid, "RS256", key} end

    assert [{"strong", "RS256", %JOSE.JWK{}}] =
             JWS.verification_candidates([{"weak", weak}, {"strong", strong}], candidate_builder: builder)
  end

  test "ambiguous-kid policy counts only candidates that meet the RSA minimum" do
    signer = JOSE.JWK.generate_key({:ec, "P-256"})
    duplicate = public_map(signer, %{"kid" => "same", "alg" => "ES256"})

    assert length(JWS.verification_candidates([duplicate, duplicate], kid: "same")) == 2

    assert [] =
             JWS.verification_candidates([duplicate, duplicate],
               kid: "same",
               ambiguous_kid: :reject
             )

    lower = JOSE.JWK.generate_key({:rsa, 2048})
    higher = JOSE.JWK.generate_key({:rsa, 3072})

    assert [{"same", "RS256", %JOSE.JWK{}}] =
             JWS.verification_candidates(
               [
                 public_map(lower, %{"kid" => "same", "alg" => "RS256"}),
                 public_map(higher, %{"kid" => "same", "alg" => "RS256"})
               ],
               kid: "same",
               min_rsa_bits: 3072,
               ambiguous_kid: :reject
             )
  end

  test "candidate-selection options reject invalid configuration" do
    for opts <- [[min_rsa_bits: 0], [min_rsa_bits: "2048"], [ambiguous_kid: :first]] do
      assert_raise ArgumentError, fn -> JWS.verification_candidates([], opts) end
      assert_raise ArgumentError, fn -> JWS.verify_trusted("e30.e30.cw", %{}, [], opts) end
    end
  end

  test "verify_trusted skips unsupported keys and rejects malformed sets by default" do
    signer = JOSE.JWK.generate_key({:ec, "P-256"})
    kid = "signer"
    jwt = signed_jwt(signer, kid)
    header = %{"kid" => kid}
    valid = public_map(signer, %{"kid" => kid, "alg" => "ES256"})
    jwks = Factory.mixed_jwks(%{"keys" => [valid]})
    malformed = Factory.with_malformed_ec_key(jwks)
    opts = [ambiguous_kid: :reject, return_key?: true]

    assert {:ok, %{"ok" => true}, {^kid, "ES256", %JOSE.JWK{}}} =
             JWS.verify_trusted(jwt, header, jwks, opts)

    assert {:error, :invalid_signature} = JWS.verify_trusted(jwt, header, malformed, opts)

    assert {:ok, %{"ok" => true}, {^kid, "ES256", %JOSE.JWK{}}} =
             JWS.verify_trusted(jwt, header, malformed, [malformed_key: :skip] ++ opts)
  end

  test "verify_trusted composes candidate and strict-result policies" do
    signer = JOSE.JWK.generate_key({:ec, "P-256"})
    kid = JOSE.JWK.thumbprint(signer)
    jwt = signed_jwt(signer, kid)
    valid = public_map(signer, %{"kid" => kid, "alg" => "ES256"})
    malformed = %{"not" => "a jwk"}

    assert {:ok, %{"ok" => true}, {^kid, "ES256", %JOSE.JWK{}}} =
             JWS.verify_trusted(jwt, %{"kid" => kid}, [malformed, valid],
               accepted_algs: ["ES256"],
               malformed_key: :skip,
               malformed_result: :continue,
               terminal_error: :invalid_signature,
               return_key?: true
             )

    assert {:error, :invalid_signature} =
             JWS.verify_trusted(jwt, %{"kid" => kid}, [malformed, valid],
               accepted_algs: ["ES256"],
               malformed_key: :reject_set,
               malformed_result: :halt,
               malformed_error: :malformed,
               terminal_error: :invalid_signature
             )

    assert {:error, :invalid_signature} =
             JWS.verify_trusted(jwt, %{"kid" => "another-key"}, valid,
               accepted_algs: ["ES256"],
               malformed_key: :reject_set,
               terminal_error: :invalid_signature
             )

    assert {:error, :malformed} =
             JWS.verify_trusted("not.a.jwt", %{"kid" => kid}, valid,
               accepted_algs: ["ES256"],
               malformed_error: :malformed,
               terminal_error: :invalid_signature
             )
  end

  test "strict verification tries candidates in order and exposes the selected key when requested" do
    signer = JOSE.JWK.generate_key({:ec, "P-256"})
    wrong = JOSE.JWK.generate_key({:ec, "P-256"})
    signer_kid = JOSE.JWK.thumbprint(signer)
    jwt = signed_jwt(signer, signer_kid)

    candidates =
      JWS.verification_candidates(
        [
          public_map(wrong, %{"kid" => "wrong", "alg" => "ES256"}),
          public_map(signer, %{"kid" => signer_kid, "alg" => "ES256"})
        ],
        accepted_algs: ["ES256"]
      )

    assert {:ok, %{"ok" => true}, {^signer_kid, "ES256", %JOSE.JWK{}}} =
             JWS.verify_strict(jwt, candidates, return_key?: true)

    wrong_candidates =
      JWS.verification_candidates(public_map(wrong, %{"kid" => "wrong", "alg" => "ES256"}),
        accepted_algs: ["ES256"]
      )

    assert {:error, :wrong_key} = JWS.verify_strict(jwt, wrong_candidates, terminal_error: :wrong_key)

    assert {:error, :malformed} =
             JWS.verify_strict(String.duplicate(".", 100_000), wrong_candidates, malformed_error: :malformed)
  end

  test "strict verification rejects duplicate JSON claim members before using the claims" do
    signer = JOSE.JWK.generate_key({:ec, "P-256"})
    kid = JOSE.JWK.thumbprint(signer)
    payload = ~s({"iss":"https://trusted.example","iss":["https://trusted.example","https://evil.example"]})

    {_header, jwt} =
      signer
      |> JOSE.JWS.sign(payload, %{"alg" => "ES256", "kid" => kid})
      |> JOSE.JWS.compact()

    candidates =
      JWS.verification_candidates(
        public_map(signer, %{"kid" => kid, "alg" => "ES256"}),
        accepted_algs: ["ES256"]
      )

    assert {:error, :malformed} =
             JWS.verify_strict(jwt, candidates,
               terminal_error: :invalid_signature,
               malformed_error: :malformed
             )
  end

  # ── parser primitives (the compact-JWS parser consolidation) ──────────────

  describe "base64url helpers" do
    test "encode64/1 and decode64/2 round-trip binary data" do
      bytes = <<0, 1, 2, 253, 254, 255>>
      encoded = JWS.encode64(bytes)

      assert {:ok, ^bytes} = JWS.decode64(encoded)
      assert encoded == "AAEC_f7_"
    end

    test "decode64/2 rejects non-canonical trailing bits" do
      assert {:error, :non_canonical_base64url} = JWS.decode64("AAB")
    end
  end

  defp b64(bytes), do: JWS.encode64(bytes)

  defp noncanonical_equivalent(encoded) do
    {:ok, decoded} = Base.url_decode64(encoded, padding: false)
    prefix = binary_part(encoded, 0, byte_size(encoded) - 1)

    Enum.find_value(~c"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", fn character ->
      candidate = prefix <> <<character>>

      if candidate != encoded and Base.url_decode64(candidate, padding: false) == {:ok, decoded},
        do: candidate
    end)
  end

  describe "decode_compact/2" do
    test "splits a canonical three-segment JWT" do
      jwt = "#{b64("h")}.#{b64("p")}.#{b64("s")}"
      assert {:ok, seg} = JWS.decode_compact(jwt)
      assert seg.protected_segment == b64("h")
      assert seg.payload_segment == b64("p")
      assert seg.signature_segment == b64("s")
    end

    test "rejects anything that is not exactly three segments" do
      assert {:error, :malformed_compact} = JWS.decode_compact("only.two")
      assert {:error, :malformed_compact} = JWS.decode_compact("a.b.c.d")
      assert {:error, :malformed_compact} = JWS.decode_compact("nodots")
    end

    test "rejects separator floods without globally splitting attacker input" do
      flooded = String.duplicate(".", 100_000)
      assert {:error, :malformed_compact} = JWS.decode_compact(flooded)
    end

    test "bounds the encoded compact value before base64 decoding" do
      oversized_payload = String.duplicate("A", 1_048_576)
      jwt = "#{b64("h")}.#{oversized_payload}.#{b64("s")}"

      assert {:error, :malformed_compact} = JWS.decode_compact(jwt)
      assert {:ok, _segments} = JWS.decode_compact(jwt, max_compact_bytes: byte_size(jwt))
    end

    test "peek_json forwards a trusted caller's total-byte override" do
      oversized_payload = String.duplicate("A", 1_048_576)
      jwt = "#{b64(JSON.encode!(%{"alg" => "none"}))}.#{oversized_payload}.#{b64("s")}"

      assert {:error, :malformed_compact} = JWS.peek_json(jwt, :protected)

      assert {:ok, %{"alg" => "none"}} =
               JWS.peek_json(jwt, :protected, max_compact_bytes: byte_size(jwt))
    end

    test "bounds protected-header and signature segments independently" do
      oversized_segment = String.duplicate("A", 256 * 1_024 + 4)

      assert {:error, :malformed_compact} =
               JWS.decode_compact("#{oversized_segment}.#{b64("p")}.#{b64("s")}")

      assert {:error, :malformed_compact} =
               JWS.decode_compact("#{b64("h")}.#{b64("p")}.#{oversized_segment}")
    end

    test "rejects an empty signature by default; accepts it when allowed" do
      jwt = "#{b64("h")}.#{b64("p")}."
      assert {:error, :malformed_compact} = JWS.decode_compact(jwt)
      assert {:ok, _} = JWS.decode_compact(jwt, allow_empty_signature: true)
    end

    test "rejects a non-canonical base64url segment when canonical (the default)" do
      # "AAB" decodes to <<0, 0>> but canonically re-encodes to "AAA".
      jwt = "AAB.#{b64("p")}.#{b64("s")}"
      assert {:error, :non_canonical_base64url} = JWS.decode_compact(jwt)
    end

    test "verify_strict honors canonical: false throughout JSON segment validation" do
      protected = b64(JSON.encode!(%{"alg" => "ES256"}))
      payload = JSON.encode!(%{"ok" => true})
      noncanonical_payload = payload |> b64() |> noncanonical_equivalent()
      jwt = protected <> "." <> noncanonical_payload <> "." <> b64("signature")

      assert {:error, :malformed} =
               JWS.verify_strict(jwt, [], terminal_error: :no_candidates, malformed_error: :malformed)

      assert {:error, :no_candidates} =
               JWS.verify_strict(jwt, [],
                 canonical: false,
                 terminal_error: :no_candidates,
                 malformed_error: :malformed
               )
    end

    test "rejects non-binary input" do
      assert {:error, :malformed_compact} = JWS.decode_compact(123)
    end
  end

  describe "decode64/2 encoded input limit" do
    test "rejects before decoding when the configured encoded-byte cap is exceeded" do
      encoded = Base.url_encode64("0123456789", padding: false)

      assert {:error, :invalid_base64url} = JWS.decode64(encoded, max_encoded_bytes: byte_size(encoded) - 1)
      assert {:ok, "0123456789"} = JWS.decode64(encoded, max_encoded_bytes: byte_size(encoded))
    end
  end

  describe "peek_json/3" do
    test "decodes the protected header and the payload to maps" do
      header = %{"alg" => "ES256", "typ" => "x"}
      payload = %{"sub" => "u"}
      jwt = "#{b64(JSON.encode!(header))}.#{b64(JSON.encode!(payload))}.#{b64("s")}"

      assert {:ok, ^header} = JWS.peek_json(jwt, :protected)
      assert {:ok, ^payload} = JWS.peek_json(jwt, :payload)
    end

    test "errors on a segment that is not valid JSON" do
      jwt = "#{b64("not json")}.#{b64(JSON.encode!(%{}))}.#{b64("s")}"
      assert {:error, :invalid_json} = JWS.peek_json(jwt, :protected)
    end

    test "errors on JSON that is not an object" do
      jwt = "#{b64(JSON.encode!([1, 2]))}.#{b64(JSON.encode!(%{}))}.#{b64("s")}"
      assert {:error, :invalid_json} = JWS.peek_json(jwt, :protected)
    end

    test "rejects duplicate members at every JSON object depth" do
      duplicate_header = ~s({"alg":"ES256","alg":"RS256"})
      duplicate_nested_claim = ~s({"cnf":{"jkt":"first","jkt":"second"}})

      header_jwt = "#{b64(duplicate_header)}.#{b64(JSON.encode!(%{}))}.#{b64("s")}"
      payload_jwt = "#{b64(JSON.encode!(%{"alg" => "ES256"}))}.#{b64(duplicate_nested_claim)}.#{b64("s")}"

      assert {:error, :invalid_json} = JWS.peek_json(header_jwt, :protected)
      assert {:error, :invalid_json} = JWS.peek_json(payload_jwt, :payload)
    end

    test "bounds nested containers before materializing an attacker-controlled claim tree" do
      header = b64(JSON.encode!(%{"alg" => "none"}))
      within_limit = "#{header}.#{b64(nested_json_array(31))}."
      beyond_limit = "#{header}.#{b64(nested_json_array(32))}."

      assert {:ok, %{"nested" => _value}} = JWS.peek_json(within_limit, :payload)
      assert {:error, :invalid_json} = JWS.peek_json(beyond_limit, :payload)

      assert {:ok, %{"nested" => _value}} =
               JWS.peek_json(beyond_limit, :payload, max_json_depth: 33)
    end

    test "rejects a deeply nested near-limit compact value without building the nested value" do
      header = b64(JSON.encode!(%{"alg" => "none"}))
      payload = nested_json_array(380_000)
      jwt = "#{header}.#{b64(payload)}."

      assert byte_size(jwt) < 1_048_576
      assert {:error, :invalid_json} = JWS.peek_json(jwt, :payload)
    end

    test "applies the JSON depth bound before strict signature verification" do
      header = b64(JSON.encode!(%{"alg" => "ES256"}))
      jwt = "#{header}.#{b64(nested_json_array(32))}.#{b64("signature")}"

      assert {:error, :malformed} =
               JWS.verify_strict(jwt, [],
                 terminal_error: :no_candidates,
                 malformed_error: :malformed
               )

      assert {:error, :no_candidates} =
               JWS.verify_strict(jwt, [],
                 max_json_depth: 33,
                 terminal_error: :no_candidates,
                 malformed_error: :malformed
               )
    end

    test "peeks an alg=none header (empty signature) by default" do
      header = %{"alg" => "none"}
      jwt = "#{b64(JSON.encode!(header))}.#{b64(JSON.encode!(%{}))}."
      assert {:ok, %{"alg" => "none"}} = JWS.peek_json(jwt, :protected)
    end
  end

  describe "reject_unsupported_crit/2" do
    test "ok when there is no crit member" do
      assert :ok = JWS.reject_unsupported_crit(%{"alg" => "ES256"})
    end

    test "ok when every crit member is supported" do
      assert :ok =
               JWS.reject_unsupported_crit(%{"crit" => ["b64"], "b64" => false},
                 supported: ["b64"]
               )
    end

    test "rejects an unsupported crit member" do
      assert {:error, :unsupported_crit} = JWS.reject_unsupported_crit(%{"crit" => ["b64"]})
    end

    test "rejects an empty or non-array crit" do
      assert {:error, :unsupported_crit} = JWS.reject_unsupported_crit(%{"crit" => []})
      assert {:error, :unsupported_crit} = JWS.reject_unsupported_crit(%{"crit" => "b64"})
    end

    test "rejects duplicate critical names and names absent from the protected header" do
      assert {:error, :unsupported_crit} =
               JWS.reject_unsupported_crit(%{"crit" => ["b64", "b64"], "b64" => false},
                 supported: ["b64"]
               )

      assert {:error, :unsupported_crit} =
               JWS.reject_unsupported_crit(%{"crit" => ["b64"]}, supported: ["b64"])
    end
  end

  describe "protected_header/2" do
    test "strictly decodes a header and applies the caller's critical-header policy" do
      header = %{"alg" => "ES256", "crit" => ["example"], "example" => true}
      jwt = "#{b64(JSON.encode!(header))}.#{b64(JSON.encode!(%{}))}.#{b64("s")}"

      assert {:error, :critical_extension} =
               JWS.protected_header(jwt,
                 error: :bad_token,
                 crit_error: :critical_extension
               )

      assert {:ok, ^header} =
               JWS.protected_header(jwt,
                 error: :bad_token,
                 crit_error: :critical_extension,
                 supported_crit: ["example"]
               )
    end

    test "maps every strict parse failure to the caller's error" do
      assert {:error, :bad_token} =
               JWS.protected_header("not.a.jwt", error: :bad_token, crit_error: :bad_crit)

      duplicate = ~s({"alg":"ES256","alg":"RS256"})
      jwt = "#{b64(duplicate)}.#{b64(JSON.encode!(%{}))}.#{b64("s")}"
      assert {:error, :bad_token} = JWS.protected_header(jwt, error: :bad_token)
    end
  end

  describe "OKP EdDSA and curve-specific verification compatibility" do
    test "legacy EdDSA and explicit Ed25519 keys cross-verify while respecting accepted_algs" do
      key = JOSE.JWK.generate_key({:okp, :Ed25519})
      claims = %{"sub" => "user-1"}
      legacy_jwt = JWT.sign_compact(key, %{"alg" => "EdDSA", "kid" => "ed"}, claims)
      explicit_jwt = JWT.sign_compact(key, %{"alg" => "Ed25519", "kid" => "ed"}, claims)

      jwk_ed25519 = public_map(key, %{"kid" => "ed", "alg" => "Ed25519"})
      jwk_eddsa = public_map(key, %{"kid" => "ed", "alg" => "EdDSA"})

      assert {:ok, ^claims} = JWS.verify_trusted(legacy_jwt, protected_header(legacy_jwt), [jwk_ed25519], [])
      assert {:ok, ^claims} = JWS.verify_trusted(explicit_jwt, protected_header(explicit_jwt), [jwk_eddsa], [])

      # Explicit accepted_algs remains strict on the presented token alg.
      assert {:error, :invalid_signature} =
               JWS.verify_trusted(legacy_jwt, protected_header(legacy_jwt), [jwk_ed25519], accepted_algs: ["Ed25519"])

      assert {:error, :invalid_signature} =
               JWS.verify_trusted(explicit_jwt, protected_header(explicit_jwt), [jwk_eddsa], accepted_algs: ["EdDSA"])

      assert {:ok, ^claims} =
               JWS.verify_trusted(legacy_jwt, protected_header(legacy_jwt), [jwk_ed25519], accepted_algs: ["EdDSA"])
    end
  end

  defmodule CurrentKeystore do
    @moduledoc false
    @behaviour Attesto.Keystore

    def install(pem) when is_binary(pem) do
      Process.put({__MODULE__, :pem}, pem)
      Process.put({__MODULE__, :calls}, 0)
    end

    def signing_pem_calls, do: Process.get({__MODULE__, :calls}, 0)

    @impl true
    def signing_pem do
      Process.put({__MODULE__, :calls}, signing_pem_calls() + 1)
      Process.get({__MODULE__, :pem})
    end

    @impl true
    def verification_pems, do: [Process.get({__MODULE__, :pem})]
  end

  defmodule ExternalSigner do
    @moduledoc false
    @behaviour Attesto.Keystore
    @behaviour Attesto.Signer

    def install(private_pem, public_pem) do
      Process.put({__MODULE__, :private_pem}, private_pem)
      Process.put({__MODULE__, :public_pem}, public_pem)
      Process.put({__MODULE__, :sign_calls}, 0)
      Process.delete({__MODULE__, :failure})
    end

    def sign_calls, do: Process.get({__MODULE__, :sign_calls}, 0)

    def install_signing_jwk(jwk), do: Process.put({__MODULE__, :signing_jwk}, jwk)
    def install_signing_jwk_failure(failure), do: Process.put({__MODULE__, :signing_jwk_failure}, failure)
    def install_pss_saltlen(length), do: Process.put({__MODULE__, :pss_saltlen}, length)
    def install_failure(reason), do: Process.put({__MODULE__, :failure}, reason)

    @impl Attesto.Signer
    def signing_jwk do
      case Process.get({__MODULE__, :signing_jwk_failure}) do
        nil ->
          case Process.get({__MODULE__, :signing_jwk}) do
            nil ->
              {_kind, public_map} = Process.get({__MODULE__, :public_pem}) |> Key.jwk() |> JOSE.JWK.to_public_map()
              public_map

            jwk ->
              jwk
          end

        failure ->
          fail_callback(failure)
      end
    end

    @impl Attesto.Signer
    def sign(signing_input, "RS256") do
      Process.put({__MODULE__, :sign_calls}, sign_calls() + 1)

      case Process.get({__MODULE__, :failure}) do
        nil -> sign_rsa(signing_input)
        {kind, reason} when kind in [:raise, :throw, :exit] -> fail_callback({kind, reason})
        reason -> {:error, reason}
      end
    end

    def sign(signing_input, "PS256") do
      Process.put({__MODULE__, :sign_calls}, sign_calls() + 1)

      private_key =
        Process.get({__MODULE__, :private_pem})
        |> Key.signing_jwk()
        |> JOSE.JWK.to_key()
        |> elem(1)

      {:ok,
       :public_key.sign(signing_input, :sha256, private_key,
         rsa_padding: :rsa_pkcs1_pss_padding,
         rsa_pss_saltlen: Process.get({__MODULE__, :pss_saltlen}, 32)
       )}
    end

    defp sign_rsa(signing_input) do
      private_key =
        Process.get({__MODULE__, :private_pem})
        |> Key.signing_jwk()
        |> JOSE.JWK.to_key()
        |> elem(1)

      {:ok, :public_key.sign(signing_input, :sha256, private_key)}
    end

    defp fail_callback({:raise, reason}), do: raise("external backend failure: #{inspect(reason)}")
    defp fail_callback({:throw, reason}), do: throw(reason)
    defp fail_callback({:exit, reason}), do: exit(reason)

    @impl Attesto.Keystore
    def verification_pems, do: [Process.get({__MODULE__, :public_pem})]
  end
end
