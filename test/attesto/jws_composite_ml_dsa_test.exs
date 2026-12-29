defmodule Attesto.JWS.CompositeMLDSATest do
  # Tag: `:composite_mldsa` needs ML-DSA with a context string and seed key
  # generation in `:crypto` (OTP 29.2). test_helper.exs excludes it where the
  # runtime lacks them. Option, header, encoding and key-shape refusals happen
  # before any signature operation and run everywhere.
  use ExUnit.Case, async: true

  alias Attesto.JWS
  alias Attesto.JWS.CompositeMLDSA
  alias Attesto.Test.Factory

  @fixture_dir Path.expand("../fixtures/jose_composite_mldsa", __DIR__)
  @vectors @fixture_dir |> Path.join("jose-vectors.json") |> File.read!() |> JSON.decode!()
  @draft "draft-ietf-jose-pq-composite-sigs-07"
  @opts [draft: @draft]
  @algorithms ~w(ML-DSA-44-ES256 ML-DSA-65-ES256 ML-DSA-65-ES384 ML-DSA-87-ES384 ML-DSA-44-Ed25519)
  @payload "It's a dangerous business, Frodo, going out your door."

  # The draft's Table 3: the bytes around d in the one permitted ECPrivateKey.
  @ec_private_key_frame %{
    "ES256" => {Base.decode16!("30310201010420"), Base.decode16!("A00A06082A8648CE3D030107")},
    "ES384" => {Base.decode16!("303E0201010430"), Base.decode16!("A00706052B81040022")}
  }

  # ML-DSA signature and public key lengths, FIPS 204 Table 2.
  @mldsa_sizes %{"44" => {2420, 1312}, "65" => {3309, 1952}, "87" => {4627, 2592}}

  defp vector(alg), do: Enum.find(@vectors, &(&1["jwk"]["alg"] == alg))
  defp private(alg), do: vector(alg)["jwk"]
  defp public(alg), do: Map.delete(private(alg), "priv")
  defp mldsa_sizes("ML-DSA-" <> <<level::binary-size(2), _rest::binary>>), do: Map.fetch!(@mldsa_sizes, level)

  defp segments(compact), do: String.split(compact, ".")

  defp replace_segment(compact, index, encoded) do
    compact |> segments() |> List.replace_at(index, encoded) |> Enum.join(".")
  end

  defp rewrite_signature(compact, fun) do
    {:ok, signature} = compact |> segments() |> Enum.at(2) |> JWS.decode64()
    replace_segment(compact, 2, JWS.encode64(fun.(signature)))
  end

  defp header_segment(header), do: header |> JSON.encode!() |> JWS.encode64()

  defp flip_at(bytes, index) do
    <<before::binary-size(^index), byte, rest::binary>> = bytes
    <<before::binary, Bitwise.bxor(byte, 1), rest::binary>>
  end

  defp split_signature(alg, signature) do
    {mldsa_bytes, _public_bytes} = mldsa_sizes(alg)
    <<mldsa::binary-size(^mldsa_bytes), traditional::binary>> = signature
    {mldsa, traditional}
  end

  defp signature_bytes(compact) do
    {:ok, signature} = compact |> segments() |> Enum.at(2) |> JWS.decode64()
    signature
  end

  describe "identifiers" do
    test "draft/0 and algorithms/0 name revision 07 and its five JOSE algorithms" do
      assert CompositeMLDSA.draft() == @draft
      assert CompositeMLDSA.algorithms() == @algorithms
    end

    test "the fixture holds one example per algorithm and matches its manifest" do
      assert Enum.map(@vectors, & &1["jwk"]["alg"]) |> Enum.sort() == Enum.sort(@algorithms)

      manifest = @fixture_dir |> Path.join("manifest.json") |> File.read!() |> JSON.decode!()
      bytes = @fixture_dir |> Path.join("jose-vectors.json") |> File.read!()
      assert manifest["jose-vectors.json"]["sha256"] == :crypto.hash(:sha256, bytes) |> Base.encode16(case: :lower)
      assert manifest["jose-vectors.json"]["source"] =~ @draft
    end

    test "supported?/1 is false for anything outside algorithms/0" do
      for alg <- ["ML-DSA-44", "ES256", "ML-DSA-87-Ed448", "", nil, :"ML-DSA-44-ES256"] do
        refute CompositeMLDSA.supported?(alg)
      end
    end

    test "none of the composite algorithms enter the classical policy lists" do
      for alg <- @algorithms do
        refute Attesto.SigningAlg.valid_verification_algorithms?([alg])
        refute Attesto.SigningAlg.post_quantum_alg?(alg)
        refute alg in Attesto.SigningAlg.post_quantum_algs()
      end
    end
  end

  describe "draft test vectors (Appendix A.1)" do
    @describetag :composite_mldsa

    for alg <- ~w(ML-DSA-44-ES256 ML-DSA-65-ES256 ML-DSA-65-ES384 ML-DSA-87-ES384 ML-DSA-44-Ed25519) do
      @alg alg

      test "#{alg}: the example JWS verifies and returns its payload and header" do
        %{"jws" => jws, "jwk" => %{"kid" => kid}} = vector(@alg)

        assert {:ok, @payload, header} = CompositeMLDSA.verify(public(@alg), jws, @opts)
        assert header == %{"alg" => @alg, "kid" => kid}
      end

      test "#{alg}: kid is the RFC 9964 thumbprint and the raw values match the JWK and JWS" do
        vector = vector(@alg)
        [protected, payload, signature] = segments(vector["jws"])

        assert CompositeMLDSA.thumbprint(public(@alg)) == {:ok, vector["jwk"]["kid"]}
        assert CompositeMLDSA.thumbprint(private(@alg)) == {:ok, vector["jwk"]["kid"]}
        assert Base.decode16!(vector["raw_to_be_signed"], case: :lower) == protected <> "." <> payload

        assert {:ok, Base.decode16!(vector["raw_composite_public_key"], case: :lower)} ==
                 JWS.decode64(public(@alg)["pub"])

        assert {:ok, Base.decode16!(vector["raw_composite_signature"], case: :lower)} == JWS.decode64(signature)

        # M' = Prefix || Label || 0x00 || PH(JWS Signing Input); the label is
        # the RFC 10073 label of the draft's Table 6.
        representative = Base.decode16!(vector["raw_message_representative"], case: :lower)
        assert String.starts_with?(representative, "CompositeAlgorithmSignatures2025COMPSIG-MLDSA")
      end

      test "#{alg}: priv is the ML-DSA seed followed by the traditional private key in the draft's encoding" do
        vector = vector(@alg)
        {:ok, priv} = JWS.decode64(vector["jwk"]["priv"])
        seed = Base.decode16!(vector["mldsa_seed"], case: :lower)

        expected_traditional =
          String.split(@alg, "-")
          |> List.last()
          |> case do
            "Ed25519" ->
              Base.decode16!(vector["eddsa_seed"], case: :lower)

            curve ->
              {before, after_d} = Map.fetch!(@ec_private_key_frame, curve)
              before <> Base.decode16!(vector["ecdsa_d"], case: :lower) <> after_d
          end

        assert priv == seed <> expected_traditional
        assert {:ok, _jwk} = CompositeMLDSA.private_jwk(private(@alg))
        assert CompositeMLDSA.to_public(private(@alg)) == {:ok, public(@alg)}
      end

      test "#{alg}: the example private JWK signs, and the result verifies under the example public JWK" do
        header = %{"alg" => @alg, "kid" => vector(@alg)["jwk"]["kid"]}
        assert {:ok, compact} = CompositeMLDSA.sign(private(@alg), @payload, header, @opts)
        assert {:ok, @payload, ^header} = CompositeMLDSA.verify(public(@alg), compact, @opts)
        refute compact == vector(@alg)["jws"]
      end

      test "#{alg}: changing either component, the payload, or the header invalidates the example" do
        jws = vector(@alg)["jws"]
        public = public(@alg)
        signature = signature_bytes(jws)
        {mldsa, traditional} = split_signature(@alg, signature)

        # First and last byte of each component.
        for index <- [0, byte_size(mldsa) - 1, byte_size(mldsa), byte_size(signature) - 1] do
          tampered = rewrite_signature(jws, &flip_at(&1, index))

          assert CompositeMLDSA.verify(public, tampered, @opts) in [
                   {:error, :invalid_signature},
                   {:error, :invalid_jws}
                 ]
        end

        # Either component alone, or the components swapped.
        assert CompositeMLDSA.verify(public, rewrite_signature(jws, fn _ -> mldsa end), @opts) ==
                 {:error, :invalid_signature}

        assert CompositeMLDSA.verify(public, rewrite_signature(jws, fn _ -> traditional end), @opts) ==
                 {:error, :invalid_signature}

        assert CompositeMLDSA.verify(public, rewrite_signature(jws, fn _ -> traditional <> mldsa end), @opts) ==
                 {:error, :invalid_signature}

        assert CompositeMLDSA.verify(public, replace_segment(jws, 1, JWS.encode64(@payload <> " ")), @opts) ==
                 {:error, :invalid_signature}

        header = %{"alg" => @alg, "kid" => vector(@alg)["jwk"]["kid"], "typ" => "JWT"}

        assert CompositeMLDSA.verify(public, replace_segment(jws, 0, header_segment(header)), @opts) ==
                 {:error, :invalid_signature}
      end
    end
  end

  describe "round trip" do
    @describetag :composite_mldsa

    for alg <- ~w(ML-DSA-44-ES256 ML-DSA-65-ES256 ML-DSA-65-ES384 ML-DSA-87-ES384 ML-DSA-44-Ed25519) do
      @alg alg

      test "#{alg}: generate_key/2, sign/4 and verify/3" do
        assert CompositeMLDSA.supported?(@alg)
        assert {:ok, jwk} = CompositeMLDSA.generate_key(@alg, @opts)
        assert Map.keys(jwk) |> Enum.sort() == ~w(alg kty priv pub)
        assert %{"kty" => "AKP", "alg" => @alg} = jwk
        assert {:ok, public} = CompositeMLDSA.to_public(jwk)
        assert {:ok, ^public} = CompositeMLDSA.public_jwk(public)

        claims = JSON.encode!(%{"iss" => "https://issuer.example", "jti" => "1"})
        header = %{"alg" => @alg, "typ" => "JWT"}
        assert {:ok, compact} = CompositeMLDSA.sign(jwk, claims, header, @opts)
        assert {:ok, ^claims, ^header} = CompositeMLDSA.verify(public, compact, @opts)

        {mldsa_bytes, public_bytes} = mldsa_sizes(@alg)
        {:ok, pub} = JWS.decode64(public["pub"])
        assert byte_size(pub) > public_bytes
        assert byte_size(signature_bytes(compact)) > mldsa_bytes
      end
    end

    test "two generated keys share no component" do
      {:ok, first} = CompositeMLDSA.generate_key("ML-DSA-44-ES256", @opts)
      {:ok, second} = CompositeMLDSA.generate_key("ML-DSA-44-ES256", @opts)
      {:ok, <<first_seed::binary-size(32), first_ec::binary>>} = JWS.decode64(first["priv"])
      {:ok, <<second_seed::binary-size(32), second_ec::binary>>} = JWS.decode64(second["priv"])
      refute first_seed == second_seed
      refute first_ec == second_ec
    end

    test "an empty payload signs and verifies" do
      {:ok, jwk} = CompositeMLDSA.generate_key("ML-DSA-44-Ed25519", @opts)
      {:ok, public} = CompositeMLDSA.to_public(jwk)
      {:ok, compact} = CompositeMLDSA.sign(jwk, "", %{"alg" => "ML-DSA-44-Ed25519"}, @opts)
      assert [_, "", _] = segments(compact)
      assert {:ok, "", _header} = CompositeMLDSA.verify(public, compact, @opts)
    end
  end

  describe "domain separation" do
    @describetag :composite_mldsa

    test "a standalone ECDSA signature over the signing input does not replace the traditional component" do
      %{"jws" => jws} = vector("ML-DSA-44-ES256")
      [protected, payload, _signature] = segments(jws)
      {mldsa, _traditional} = split_signature("ML-DSA-44-ES256", signature_bytes(jws))
      d = Base.decode16!(vector("ML-DSA-44-ES256")["ecdsa_d"], case: :lower)
      standalone = :crypto.sign(:ecdsa, :sha256, protected <> "." <> payload, [d, :secp256r1])

      assert CompositeMLDSA.verify(
               public("ML-DSA-44-ES256"),
               rewrite_signature(jws, fn _ -> mldsa <> standalone end),
               @opts
             ) ==
               {:error, :invalid_signature}
    end

    test "an ML-DSA signature over M' without the label as context does not verify" do
      vector = vector("ML-DSA-44-Ed25519")
      representative = Base.decode16!(vector["raw_message_representative"], case: :lower)
      seed = Base.decode16!(vector["mldsa_seed"], case: :lower)
      {_mldsa, traditional} = split_signature("ML-DSA-44-Ed25519", signature_bytes(vector["jws"]))
      no_context = :crypto.sign(:mldsa44, :none, representative, {:seed, seed})

      assert CompositeMLDSA.verify(
               public("ML-DSA-44-Ed25519"),
               rewrite_signature(vector["jws"], fn _ -> no_context <> traditional end),
               @opts
             ) ==
               {:error, :invalid_signature}
    end

    test "a signature for one composite algorithm does not verify as another with the same components" do
      # ML-DSA-44-ES256 and ML-DSA-65-ES256 share the P-256 component; the
      # label and pre-hash differ, so M' differs.
      {:ok, jwk} = CompositeMLDSA.generate_key("ML-DSA-65-ES256", @opts)
      {:ok, public} = CompositeMLDSA.to_public(jwk)
      {:ok, compact} = CompositeMLDSA.sign(jwk, @payload, %{"alg" => "ML-DSA-65-ES256"}, @opts)
      relabelled = replace_segment(compact, 0, header_segment(%{"alg" => "ML-DSA-44-ES256"}))
      assert CompositeMLDSA.verify(public, relabelled, @opts) == {:error, :invalid_key}

      assert CompositeMLDSA.verify(%{public | "alg" => "ML-DSA-44-ES256"}, relabelled, @opts) == {:error, :invalid_key}
    end
  end

  describe "opt-in" do
    test "every operation refuses without the draft option or with another revision" do
      jws = vector("ML-DSA-44-ES256")["jws"]

      for opts <- [[], [draft: "draft-ietf-jose-pq-composite-sigs-06"], [draft: :latest], [accepted_algs: @algorithms]] do
        assert CompositeMLDSA.generate_key("ML-DSA-44-ES256", opts) == {:error, :draft_opt_in_required}
        assert CompositeMLDSA.verify(public("ML-DSA-44-ES256"), jws, opts) == {:error, :draft_opt_in_required}

        assert CompositeMLDSA.sign(private("ML-DSA-44-ES256"), @payload, %{"alg" => "ML-DSA-44-ES256"}, opts) ==
                 {:error, :draft_opt_in_required}
      end
    end

    test "options that are not a keyword list or carry invalid limits are refused" do
      jws = vector("ML-DSA-44-ES256")["jws"]
      assert CompositeMLDSA.generate_key("ML-DSA-44-ES256", [{"draft", @draft}]) == {:error, :invalid_options}

      for opts <- [
            [draft: @draft, accepted_algs: []],
            [draft: @draft, accepted_algs: ["ES256"]],
            [draft: @draft, accepted_algs: ["ML-DSA-44"]],
            [draft: @draft, accepted_algs: "ML-DSA-44-ES256"],
            [draft: @draft, max_compact_bytes: 0],
            [draft: @draft, max_compact_bytes: :infinity]
          ] do
        assert CompositeMLDSA.verify(public("ML-DSA-44-ES256"), jws, opts) == {:error, :invalid_options}
      end
    end

    test "generate_key/2 refuses algorithms outside the draft" do
      for alg <- ["ML-DSA-44", "ES256", "ML-DSA-87-Ed448", nil] do
        assert CompositeMLDSA.generate_key(alg, @opts) == {:error, :unsupported}
      end
    end
  end

  describe "header refusals" do
    setup do
      %{jws: vector("ML-DSA-44-ES256")["jws"], public: public("ML-DSA-44-ES256")}
    end

    test "an alg outside :accepted_algs", %{jws: jws, public: public} do
      opts = Keyword.put(@opts, :accepted_algs, ["ML-DSA-87-ES384"])
      assert CompositeMLDSA.verify(public, jws, opts) == {:error, :invalid_header}

      assert CompositeMLDSA.sign(private("ML-DSA-44-ES256"), @payload, %{"alg" => "ML-DSA-44-ES256"}, opts) ==
               {:error, :invalid_header}
    end

    test "missing, unknown, or non-string alg", %{jws: jws, public: public} do
      for header <- [%{}, %{"alg" => "ES256"}, %{"alg" => "ML-DSA-44"}, %{"alg" => 1}, %{"alg" => nil}] do
        assert CompositeMLDSA.verify(public, replace_segment(jws, 0, header_segment(header)), @opts) ==
                 {:error, :invalid_header}

        assert CompositeMLDSA.sign(private("ML-DSA-44-ES256"), @payload, header, @opts) == {:error, :invalid_header}
      end
    end

    test "crit and b64", %{jws: jws, public: public} do
      for extra <- [
            %{"crit" => ["exp"], "exp" => 1},
            %{"crit" => []},
            %{"crit" => ["b64"], "b64" => false},
            %{"b64" => true}
          ] do
        header = Map.merge(%{"alg" => "ML-DSA-44-ES256"}, extra)

        assert CompositeMLDSA.verify(public, replace_segment(jws, 0, header_segment(header)), @opts) ==
                 {:error, :invalid_header}

        assert CompositeMLDSA.sign(private("ML-DSA-44-ES256"), @payload, header, @opts) == {:error, :invalid_header}
      end
    end

    test "duplicate members and non-string member names", %{jws: jws, public: public} do
      duplicate = JWS.encode64(~s({"alg":"ML-DSA-44-ES256","alg":"ML-DSA-44-ES256"}))
      assert CompositeMLDSA.verify(public, replace_segment(jws, 0, duplicate), @opts) == {:error, :invalid_header}

      assert CompositeMLDSA.sign(private("ML-DSA-44-ES256"), @payload, %{"alg" => "ML-DSA-44-ES256", typ: "JWT"}, @opts) ==
               {:error, :invalid_header}
    end

    test "a header that is not a JSON object", %{jws: jws, public: public} do
      for protected <- [JWS.encode64("[]"), JWS.encode64("\"ML-DSA-44-ES256\""), JWS.encode64("{"), "%%%"] do
        assert CompositeMLDSA.verify(public, replace_segment(jws, 0, protected), @opts) == {:error, :invalid_header}
      end
    end
  end

  describe "compact and encoding refusals" do
    setup do
      %{jws: vector("ML-DSA-44-ES256")["jws"], public: public("ML-DSA-44-ES256")}
    end

    test "wrong segment counts and empty segments", %{jws: jws, public: public} do
      [protected, payload, signature] = segments(jws)

      for compact <- [
            protected <> "." <> payload,
            jws <> ".",
            jws <> "." <> signature,
            "." <> payload <> "." <> signature,
            protected <> "." <> payload <> ".",
            "",
            "..",
            "a"
          ] do
        assert CompositeMLDSA.verify(public, compact, @opts) == {:error, :invalid_jws}
      end
    end

    test "noncanonical Base64URL in any segment", %{jws: jws, public: public} do
      [protected, payload, signature] = segments(jws)

      assert CompositeMLDSA.verify(public, Enum.join([protected <> "=", payload, signature], "."), @opts) ==
               {:error, :invalid_header}

      assert CompositeMLDSA.verify(public, Enum.join([noncanonical(protected), payload, signature], "."), @opts) ==
               {:error, :invalid_header}

      for bad <- [
            Enum.join([protected, payload <> "=", signature], "."),
            Enum.join([protected, payload, signature <> "="], ".")
          ] do
        assert CompositeMLDSA.verify(public, bad, @opts) in [{:error, :invalid_jws}, {:error, :unsupported}]
      end

      # The signature segment has unused low bits in its last character.
      assert rem(byte_size(signature), 4) in [2, 3]

      assert CompositeMLDSA.verify(public, Enum.join([protected, payload, noncanonical(signature)], "."), @opts) in [
               {:error, :invalid_jws},
               {:error, :unsupported}
             ]
    end

    test "a compact JWS over :max_compact_bytes", %{jws: jws, public: public} do
      assert CompositeMLDSA.verify(public, jws, Keyword.put(@opts, :max_compact_bytes, byte_size(jws) - 1)) ==
               {:error, :size_limit}
    end

    @tag :composite_mldsa
    test "signatures of the wrong length", %{jws: jws, public: public} do
      signature = signature_bytes(jws)
      {mldsa, traditional} = split_signature("ML-DSA-44-ES256", signature)

      for bad <- [
            binary_part(signature, 0, byte_size(signature) - 1),
            signature <> <<0>>,
            mldsa <> traditional <> traditional,
            :binary.copy(<<0>>, 2420 + 73),
            <<>> <> binary_part(mldsa, 0, 2419) <> traditional
          ] do
        assert CompositeMLDSA.verify(public, rewrite_signature(jws, fn _ -> bad end), @opts) in [
                 {:error, :invalid_jws},
                 {:error, :invalid_signature}
               ]
      end
    end

    @tag :composite_mldsa
    test "an ECDSA component that is valid BER but not minimal DER", %{jws: jws, public: public} do
      {mldsa, traditional} = split_signature("ML-DSA-44-ES256", signature_bytes(jws))
      {:"ECDSA-Sig-Value", r, s} = :public_key.der_decode(:"ECDSA-Sig-Value", traditional)
      r_bytes = :binary.encode_unsigned(r)
      s_bytes = :binary.encode_unsigned(s)
      integer = fn bytes -> <<2, byte_size(bytes)>> <> bytes end

      # One leading zero more than the sign needs, and a long-form length.
      # Each adds one byte, so both stay within the algorithm's length bound
      # and reach the DER check.
      padded_r = integer.(<<0>> <> der_integer_body(r_bytes)) <> integer.(der_integer_body(s_bytes))
      long_form = <<0x30, 0x81, byte_size(der_integers(r_bytes, s_bytes))>> <> der_integers(r_bytes, s_bytes)

      for bad_traditional <- [<<0x30, byte_size(padded_r)>> <> padded_r, long_form] do
        assert CompositeMLDSA.verify(public, rewrite_signature(jws, fn _ -> mldsa <> bad_traditional end), @opts) ==
                 {:error, :invalid_signature}
      end

      # The same r and s in minimal DER still verify.
      minimal = <<0x30, byte_size(der_integers(r_bytes, s_bytes))>> <> der_integers(r_bytes, s_bytes)
      assert minimal == traditional
    end
  end

  @alphabet ~c"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

  # Set the lowest unused bit of the final character, which a lenient decoder
  # ignores. Only segments whose length is 2 or 3 modulo 4 have unused bits.
  defp noncanonical(segment) do
    true = rem(byte_size(segment), 4) in [2, 3]
    {head, last} = String.split_at(segment, -1)
    index = Enum.find_index(@alphabet, &(&1 == :binary.first(last)))
    head <> <<Enum.at(@alphabet, Bitwise.bor(index, 1))>>
  end

  defp der_integer_body(<<first, _::binary>> = bytes) when first >= 0x80, do: <<0>> <> bytes
  defp der_integer_body(bytes), do: bytes

  defp der_integers(r_bytes, s_bytes) do
    r = der_integer_body(r_bytes)
    s = der_integer_body(s_bytes)
    <<2, byte_size(r)>> <> r <> <<2, byte_size(s)>> <> s
  end

  describe "key refusals" do
    test "public_jwk/1 refuses wrong members, lengths, and encodings" do
      public = public("ML-DSA-44-ES256")
      {:ok, pub} = JWS.decode64(public["pub"])

      for bad <- [
            Map.put(public, "kty", "EC"),
            Map.put(public, "alg", "ML-DSA-44"),
            Map.put(public, "alg", "ML-DSA-44-Ed25519"),
            Map.delete(public, "alg"),
            Map.delete(public, "pub"),
            Map.put(public, "pub", JWS.encode64(binary_part(pub, 0, byte_size(pub) - 1))),
            Map.put(public, "pub", JWS.encode64(pub <> <<0>>)),
            Map.put(public, "pub", public["pub"] <> "="),
            Map.put(public, "pub", 1),
            Map.put(public, "d", "AA"),
            Map.put(public, "keys", []),
            private("ML-DSA-44-ES256"),
            %{},
            nil
          ] do
        assert CompositeMLDSA.public_jwk(bad) == {:error, :invalid_key}
      end
    end

    test "public_jwk/1 refuses an off-curve point, a compressed point, and a noncanonical Ed25519 key" do
      mldsa_bytes = 1312
      ec = public("ML-DSA-44-ES256")

      {:ok, <<mldsa_public::binary-size(^mldsa_bytes), 4, x::binary-size(32), y::binary-size(32)>>} =
        JWS.decode64(ec["pub"])

      off_curve = mldsa_public <> <<4>> <> x <> flip_at(y, 31)
      compressed = mldsa_public <> <<2>> <> x <> :binary.copy(<<0>>, 32)
      assert CompositeMLDSA.public_jwk(%{ec | "pub" => JWS.encode64(off_curve)}) == {:error, :invalid_key}
      assert CompositeMLDSA.public_jwk(%{ec | "pub" => JWS.encode64(compressed)}) == {:error, :invalid_key}

      ed = public("ML-DSA-44-Ed25519")
      {:ok, <<mldsa_public::binary-size(^mldsa_bytes), _ed::binary-size(32)>>} = JWS.decode64(ed["pub"])
      # y = p (2^255 - 19) is not a canonical encoding.
      p = Bitwise.bsl(1, 255) - 19
      noncanonical = mldsa_public <> <<p::little-size(256)>>
      assert CompositeMLDSA.public_jwk(%{ed | "pub" => JWS.encode64(noncanonical)}) == {:error, :invalid_key}
    end

    test "private_jwk/1 refuses ECPrivateKey forms other than the draft's" do
      jwk = private("ML-DSA-44-ES256")
      {:ok, <<seed::binary-size(32), _ec_private::binary>>} = JWS.decode64(jwk["priv"])
      d = Base.decode16!(vector("ML-DSA-44-ES256")["ecdsa_d"], case: :lower)
      {before, after_d} = Map.fetch!(@ec_private_key_frame, "ES256")
      {public_point, _} = :crypto.generate_key(:ecdh, :secp256r1, d)
      n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
      sequence = fn body -> <<0x30, byte_size(body)>> <> body end
      parameters = Base.decode16!("A00A06082A8648CE3D030107")

      # Both are valid RFC 5915 encodings of the same key: one adds the
      # optional publicKey field, the other omits the parameters.
      with_public_key = sequence.(<<2, 1, 1, 4, 32>> <> d <> parameters <> <<0xA1, 0x44, 3, 0x42, 0>> <> public_point)
      without_parameters = sequence.(<<2, 1, 1, 4, 32>> <> d)

      assert {:ECPrivateKey, _version, ^d, _curve, _public, _attributes} =
               :public_key.der_decode(:ECPrivateKey, with_public_key)

      assert {:ECPrivateKey, _version, ^d, _curve, _public, _attributes} =
               :public_key.der_decode(:ECPrivateKey, without_parameters)

      for bad <- [
            with_public_key,
            without_parameters,
            before <> :binary.copy(<<0>>, 32) <> after_d,
            before <> <<n::size(256)>> <> after_d,
            before <> <<n + 1::size(256)>> <> after_d,
            Base.decode16!("30310201020420") <> d <> after_d,
            before <> d <> Base.decode16!("A00706052B81040022"),
            before <> d
          ] do
        assert CompositeMLDSA.private_jwk(%{jwk | "priv" => JWS.encode64(seed <> bad)}) == {:error, :invalid_key}
      end

      assert CompositeMLDSA.private_jwk(%{jwk | "priv" => JWS.encode64(binary_part(seed, 0, 31))}) ==
               {:error, :invalid_key}

      assert CompositeMLDSA.private_jwk(Map.put(jwk, "d", "AA")) == {:error, :invalid_key}
    end

    @tag :composite_mldsa
    test "sign/4 refuses a JWK whose pub does not belong to priv" do
      jwk = private("ML-DSA-44-ES256")
      {:ok, other} = CompositeMLDSA.generate_key("ML-DSA-44-ES256", @opts)
      {:ok, <<seed::binary-size(32), _::binary>>} = JWS.decode64(jwk["priv"])
      {:ok, <<other_seed::binary-size(32), other_ec::binary>>} = JWS.decode64(other["priv"])
      {:ok, <<_::binary-size(32), ec::binary>>} = JWS.decode64(jwk["priv"])
      header = %{"alg" => "ML-DSA-44-ES256"}

      for priv <- [seed <> other_ec, other_seed <> ec] do
        assert CompositeMLDSA.sign(%{jwk | "priv" => JWS.encode64(priv)}, @payload, header, @opts) ==
                 {:error, :invalid_key}
      end

      assert CompositeMLDSA.sign(%{jwk | "pub" => other["pub"]}, @payload, header, @opts) == {:error, :invalid_key}
    end

    test "sign/4 needs a private JWK for the header's alg with signing permitted" do
      jwk = private("ML-DSA-44-ES256")

      for {bad, header} <- [
            {public("ML-DSA-44-ES256"), %{"alg" => "ML-DSA-44-ES256"}},
            {jwk, %{"alg" => "ML-DSA-65-ES256"}},
            {private("ML-DSA-65-ES256"), %{"alg" => "ML-DSA-44-ES256"}},
            {Map.put(jwk, "use", "enc"), %{"alg" => "ML-DSA-44-ES256"}},
            {Map.put(jwk, "key_ops", ["verify"]), %{"alg" => "ML-DSA-44-ES256"}},
            {Map.put(jwk, "key_ops", []), %{"alg" => "ML-DSA-44-ES256"}},
            {%{"kty" => "EC"}, %{"alg" => "ML-DSA-44-ES256"}},
            {nil, %{"alg" => "ML-DSA-44-ES256"}}
          ] do
        assert CompositeMLDSA.sign(bad, @payload, header, @opts) == {:error, :invalid_key}
      end

      assert CompositeMLDSA.sign(jwk, :not_bytes, %{"alg" => "ML-DSA-44-ES256"}, @opts) == {:error, :invalid_jws}
      assert CompositeMLDSA.sign(jwk, @payload, [alg: "ML-DSA-44-ES256"], @opts) == {:error, :invalid_jws}
    end

    test "verify/3 needs a public JWK for the header's alg with verification permitted" do
      jws = vector("ML-DSA-44-ES256")["jws"]
      public = public("ML-DSA-44-ES256")
      ec_public = Factory.ec_pem() |> Attesto.Key.jwk() |> Attesto.Key.public_map()

      for bad <- [
            private("ML-DSA-44-ES256"),
            public("ML-DSA-65-ES256"),
            public("ML-DSA-44-Ed25519"),
            Map.put(public, "use", "enc"),
            Map.put(public, "key_ops", ["sign"]),
            Map.put(public, "alg", "ML-DSA-44"),
            ec_public,
            %{"keys" => [public]},
            [public],
            nil
          ] do
        assert CompositeMLDSA.verify(bad, jws, @opts) == {:error, :invalid_key}
      end
    end

    test "to_public/1 drops priv and key_ops, and thumbprint/1 refuses invalid keys" do
      jwk = private("ML-DSA-44-ES256") |> Map.put("key_ops", ["sign"]) |> Map.put("use", "sig")
      assert {:ok, public} = CompositeMLDSA.to_public(jwk)
      refute Map.has_key?(public, "priv")
      refute Map.has_key?(public, "key_ops")
      assert public["use"] == "sig"

      assert CompositeMLDSA.thumbprint(%{}) == {:error, :invalid_key}
      assert CompositeMLDSA.thumbprint(Map.put(public("ML-DSA-44-ES256"), "alg", "ML-DSA-44")) == {:error, :invalid_key}
    end
  end

  describe "isolation from Attesto.JWS" do
    test "a composite key in a JWK Set is skipped, so classical verification is unaffected" do
      pem = Factory.ec_pem()
      token = JWS.sign_compact(pem, %{"alg" => "ES256"}, %{"sub" => "alice"})
      ec_jwk = pem |> Attesto.Key.jwk() |> Attesto.Key.public_map()
      keys = [public("ML-DSA-44-ES256"), ec_jwk]

      assert [{_kid, "ES256", _jwk}] = JWS.verification_candidates(keys, accepted_algs: ["ES256"])
      assert [{_kid, "ES256", _jwk}] = JWS.verification_candidates(keys)
      assert {:ok, %{"sub" => "alice"}} = JWS.verify_trusted(token, %{"alg" => "ES256"}, keys, accepted_algs: ["ES256"])
    end

    test "Attesto.JWS refuses a composite JWS even with the composite key and post_quantum: true" do
      %{"jws" => jws} = vector("ML-DSA-44-ES256")
      public = public("ML-DSA-44-ES256")
      header = %{"alg" => "ML-DSA-44-ES256", "kid" => public["kid"]}

      assert JWS.verification_candidates([public], post_quantum: true) == []
      assert {:error, _reason} = JWS.verify_trusted(jws, header, [public], post_quantum: true)

      # An accepted_algs list naming a composite algorithm is not a valid policy.
      assert JWS.verification_candidates([public], accepted_algs: ["ML-DSA-44-ES256"]) == []
      assert {:error, _reason} = JWS.verify_trusted(jws, header, [public], accepted_algs: ["ML-DSA-44-ES256"])
    end
  end
end
