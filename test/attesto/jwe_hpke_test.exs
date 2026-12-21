defmodule Attesto.JWE.HPKETest do
  # Tags: `:hpke_seal` needs ML-KEM in `:crypto`; `:hpke_open` also needs
  # ML-KEM seed import. test_helper.exs excludes what the runtime lacks.
  # Header, segment and key-shape refusals happen before any KEM operation
  # and run everywhere.
  use ExUnit.Case, async: true

  alias Attesto.JWE
  alias Attesto.JWE.HPKE
  alias Attesto.JWS

  # examples/jose-vectors.json of the draft's repository at 56727aa3c3, the
  # source of Appendix A in revision 02.
  @vectors "../fixtures/hpke_pq/jose-vectors.json" |> Path.expand(__DIR__) |> File.read!() |> JSON.decode!()
  @algorithms ~w(HPKE-8 HPKE-8-KE HPKE-9 HPKE-9-KE HPKE-10 HPKE-10-KE HPKE-12 HPKE-12-KE HPKE-13 HPKE-13-KE)
  @opts [draft: "draft-ietf-jose-hpke-pq-pqt-02"]
  @plaintext "You can trust us to stick with you through thick and thin–to the bitter end. " <>
               "And you can trust us to keep any secret of yours–closer than you keep it yourself. " <>
               "But you cannot trust us to let you face trouble alone, and go off without a word. " <>
               "We are your friends, Frodo."
  @enc_bytes %{"HPKE-8" => 1153, "HPKE-9" => 1120, "HPKE-10" => 1665, "HPKE-12" => 1088, "HPKE-13" => 1568}

  defp vector(alg), do: Enum.find(@vectors, &(&1["alg"] == alg))
  defp public(alg), do: Map.delete(vector(alg)["jwk"], "priv")
  defp key_encryption?(alg), do: String.ends_with?(alg, "-KE")
  defp header(alg), do: if(key_encryption?(alg), do: %{"alg" => alg, "enc" => "A256GCM"}, else: %{"alg" => alg})
  defp kem_alg(alg), do: String.replace_suffix(alg, "-KE", "")

  defp flattened_members(%{"flattened" => flattened}) do
    %{
      protected: flattened["protected"],
      encrypted_key: flattened["encrypted_key"],
      iv: Map.get(flattened, "iv", ""),
      ciphertext: flattened["ciphertext"],
      tag: Map.get(flattened, "tag", ""),
      aad: flattened["aad"]
    }
  end

  defp decode_protected(compact) do
    [protected | _rest] = String.split(compact, ".")
    {:ok, bytes} = JWS.decode64(protected)
    JSON.decode!(bytes)
  end

  defp replace_segment(compact, index, encoded) do
    compact |> String.split(".") |> List.replace_at(index, encoded) |> Enum.join(".")
  end

  defp rewrite_segment(compact, index, fun) do
    {:ok, bytes} = compact |> String.split(".") |> Enum.at(index) |> JWS.decode64()
    replace_segment(compact, index, JWS.encode64(fun.(bytes)))
  end

  defp rewrite_header(compact, fun) do
    replace_segment(compact, 0, compact |> decode_protected() |> fun.() |> JSON.encode!() |> JWS.encode64())
  end

  defp flip_byte(<<first, rest::binary>>), do: <<Bitwise.bxor(first, 1), rest::binary>>
  defp drop_byte(<<_first, rest::binary>>), do: rest

  describe "draft-ietf-jose-hpke-pq-pqt-02 Appendix A" do
    test "the fixture has one example per algorithm" do
      assert Enum.map(@vectors, & &1["alg"]) == @algorithms
      assert HPKE.algorithms() == @algorithms
      assert HPKE.draft() == @opts[:draft]
      assert byte_size(@plaintext) == 273
    end

    for alg <- @algorithms do
      @alg alg

      @tag :hpke_open
      test "#{alg}: the compact example decrypts" do
        %{"jwk" => jwk, "compact" => compact} = vector(@alg)
        assert {:ok, @plaintext, header} = HPKE.decrypt(jwk, compact, @opts)
        assert header["alg"] == @alg
        assert header["kid"] == jwk["kid"]
        assert Map.has_key?(header, "enc") == key_encryption?(@alg)
        assert Map.has_key?(header, "ek") == key_encryption?(@alg)
      end

      @tag :hpke_open
      test "#{alg}: the flattened example decrypts with its JWE AAD" do
        %{"jwk" => jwk} = example = vector(@alg)
        members = flattened_members(example)
        assert JWS.decode64(members.aad) == {:ok, "The Fellowship of the Ring"}
        assert {:ok, @plaintext, %{"alg" => @alg}} = HPKE.decrypt_members(jwk, members, @opts)

        assert HPKE.decrypt_members(jwk, Map.delete(members, :aad), @opts) == {:error, :invalid_jwe}
        other_aad = %{members | aad: JWS.encode64("The Two Towers")}
        assert HPKE.decrypt_members(jwk, other_aad, @opts) == {:error, :invalid_jwe}
        assert HPKE.decrypt_members(jwk, %{members | aad: members.aad <> "="}, @opts) == {:error, :invalid_jwe}
      end

      @tag :hpke_open
      test "#{alg}: a message encrypted to the example key decrypts" do
        %{"jwk" => jwk} = vector(@alg)
        assert {:ok, compact} = HPKE.encrypt(public(@alg), "to the example key", header(@alg), @opts)
        assert {:ok, "to the example key", _header} = HPKE.decrypt(jwk, compact, @opts)
      end

      test "#{alg}: the example key is a well-formed AKP JWK" do
        %{"jwk" => jwk} = vector(@alg)
        assert HPKE.private_jwk(jwk) == {:ok, jwk}
        assert {:ok, public} = HPKE.to_public(jwk)
        assert public == Map.delete(jwk, "priv")
        assert HPKE.public_jwk(public) == {:ok, public}
        assert HPKE.public_jwk(jwk) == {:error, :invalid_key}
        assert HPKE.private_jwk(public) == {:error, :invalid_key}
      end
    end
  end

  describe "encrypt/4" do
    @describetag :hpke_seal

    for alg <- ~w(HPKE-8 HPKE-9 HPKE-10 HPKE-12 HPKE-13) do
      @alg alg

      test "#{alg}: Integrated Encryption puts the encapsulated secret in the JWE Encrypted Key" do
        header = %{"alg" => @alg, "kid" => "recipient"}
        assert {:ok, compact} = HPKE.encrypt(public(@alg), "plaintext", header, @opts)
        assert [_protected, encrypted_key, "", ciphertext, ""] = String.split(compact, ".")
        assert decode_protected(compact) == header
        assert {:ok, enc} = JWS.decode64(encrypted_key)
        assert byte_size(enc) == @enc_bytes[@alg]
        assert {:ok, sealed} = JWS.decode64(ciphertext)
        assert byte_size(sealed) == byte_size("plaintext") + 16
      end

      test "#{alg}-KE: Key Encryption puts the encapsulated secret in ek" do
        alg = @alg <> "-KE"

        for {enc, key_bytes} <- [{"A128GCM", 16}, {"A256GCM", 32}] do
          header = %{"alg" => alg, "enc" => enc, "kid" => "recipient"}
          assert {:ok, compact} = HPKE.encrypt(public(alg), "plaintext", header, @opts)
          assert [_protected, encrypted_key, iv, ciphertext, tag] = String.split(compact, ".")
          assert %{"ek" => ek} = protected = decode_protected(compact)
          assert Map.delete(protected, "ek") == header
          assert {:ok, hpke_enc} = JWS.decode64(ek)
          assert byte_size(hpke_enc) == @enc_bytes[@alg]
          assert {:ok, wrapped} = JWS.decode64(encrypted_key)
          assert byte_size(wrapped) == key_bytes + 16
          assert {:ok, <<_iv::binary-size(12)>>} = JWS.decode64(iv)
          assert {:ok, <<_tag::binary-size(16)>>} = JWS.decode64(tag)
          assert {:ok, content} = JWS.decode64(ciphertext)
          assert byte_size(content) == byte_size("plaintext")
        end
      end
    end

    test "each encryption is fresh" do
      for alg <- ["HPKE-9", "HPKE-9-KE"] do
        assert {:ok, first} = HPKE.encrypt(public(alg), "same", header(alg), @opts)
        assert {:ok, second} = HPKE.encrypt(public(alg), "same", header(alg), @opts)
        refute first == second
        refute Enum.at(String.split(first, "."), 3) == Enum.at(String.split(second, "."), 3)
      end
    end

    test "a private JWK is reduced to its public part" do
      %{"jwk" => jwk} = vector("HPKE-12")
      assert {:ok, compact} = HPKE.encrypt(jwk, "plaintext", header("HPKE-12"), @opts)
      refute compact =~ jwk["priv"]
    end

    test "refuses headers that do not fit the algorithm" do
      integrated = public("HPKE-8")
      key_encryption = public("HPKE-8-KE")

      for header <- [
            %{},
            %{"alg" => "HPKE-0"},
            %{"alg" => "ECDH-ES", "enc" => "A256GCM"},
            %{"alg" => "HPKE-8", "enc" => "A256GCM"},
            %{"alg" => "HPKE-8", "ek" => "AA"},
            %{"alg" => "HPKE-8", "zip" => "DEF"},
            %{"alg" => "HPKE-8", "psk_id" => "AA"},
            %{"alg" => "HPKE-8", "epk" => %{}},
            %{"alg" => "HPKE-8", "crit" => ["exp"], "exp" => 1},
            %{"alg" => "HPKE-8", kid: "atom key"},
            %{alg: "HPKE-8"}
          ] do
        assert HPKE.encrypt(integrated, "plaintext", header, @opts) == {:error, :invalid_header}
      end

      for header <- [
            %{"alg" => "HPKE-8-KE"},
            %{"alg" => "HPKE-8-KE", "enc" => "A192GCM"},
            %{"alg" => "HPKE-8-KE", "enc" => "A256CBC-HS512"},
            %{"alg" => "HPKE-8-KE", "enc" => "A256GCM", "ek" => "AA"},
            %{"alg" => "HPKE-8-KE", "enc" => nil}
          ] do
        assert HPKE.encrypt(key_encryption, "plaintext", header, @opts) == {:error, :invalid_header}
      end
    end

    test "narrowed algorithm policy applies to encryption" do
      assert HPKE.encrypt(public("HPKE-8"), "x", header("HPKE-8"), @opts ++ [accepted_algs: ["HPKE-9"]]) ==
               {:error, :invalid_header}

      assert HPKE.encrypt(public("HPKE-8-KE"), "x", header("HPKE-8-KE"), @opts ++ [accepted_encs: ["A128GCM"]]) ==
               {:error, :invalid_header}
    end

    test "the key must carry the header's algorithm" do
      assert HPKE.encrypt(public("HPKE-8"), "x", header("HPKE-8-KE"), @opts) == {:error, :invalid_key}
      assert HPKE.encrypt(public("HPKE-8-KE"), "x", header("HPKE-8"), @opts) == {:error, :invalid_key}
      assert HPKE.encrypt(public("HPKE-9"), "x", header("HPKE-8"), @opts) == {:error, :invalid_key}
    end

    test "enforces plaintext, compact and protected-header bounds" do
      key = public("HPKE-12")
      header = header("HPKE-12")
      assert HPKE.encrypt(key, "12345", header, @opts ++ [max_plaintext_bytes: 4]) == {:error, :size_limit}
      assert HPKE.encrypt(key, "1234", header, @opts ++ [max_compact_bytes: 1_000]) == {:error, :size_limit}
      large = Map.put(header, "kid", String.duplicate("k", 16_384))
      assert HPKE.encrypt(key, "1234", large, @opts) == {:error, :size_limit}
    end
  end

  describe "round trip" do
    @describetag :hpke_open

    for alg <- @algorithms do
      @alg alg

      test "#{alg}: generate_key/2, encrypt/4 and decrypt/3" do
        assert {:ok, jwk} = HPKE.generate_key(@alg, @opts)
        assert %{"kty" => "AKP", "alg" => @alg, "pub" => _pub, "priv" => _priv} = jwk
        assert map_size(jwk) == 4
        assert HPKE.private_jwk(jwk) == {:ok, jwk}
        assert {:ok, public} = HPKE.to_public(jwk)

        encs = if key_encryption?(@alg), do: ["A128GCM", "A256GCM"], else: [nil]

        for enc <- encs, plaintext <- ["", "credential contents", :binary.copy(<<0>>, 5_000)] do
          header = if enc, do: %{"alg" => @alg, "enc" => enc, "kid" => "k1"}, else: %{"alg" => @alg, "kid" => "k1"}
          assert {:ok, compact} = HPKE.encrypt(public, plaintext, header, @opts)
          assert {:ok, ^plaintext, decoded} = HPKE.decrypt(jwk, compact, @opts)
          assert Map.take(decoded, Map.keys(header)) == header
        end
      end

      test "#{alg}: another key and modified segments fail authentication" do
        {:ok, jwk} = HPKE.generate_key(@alg, @opts)
        {:ok, other} = HPKE.generate_key(@alg, @opts)
        {:ok, compact} = HPKE.encrypt(jwk, "private", header(@alg), @opts)

        assert HPKE.decrypt(other, compact, @opts) == {:error, :invalid_jwe}
        assert HPKE.decrypt(jwk, rewrite_segment(compact, 1, &flip_byte/1), @opts) == {:error, :invalid_jwe}
        assert HPKE.decrypt(jwk, rewrite_segment(compact, 3, &flip_byte/1), @opts) == {:error, :invalid_jwe}
        with_kid = rewrite_header(compact, &Map.put(&1, "kid", "added"))
        assert HPKE.decrypt(jwk, with_kid, @opts) == {:error, :invalid_jwe}

        if key_encryption?(@alg) do
          assert HPKE.decrypt(jwk, rewrite_segment(compact, 2, &flip_byte/1), @opts) == {:error, :invalid_jwe}
          assert HPKE.decrypt(jwk, rewrite_segment(compact, 4, &flip_byte/1), @opts) == {:error, :invalid_jwe}

          flipped_ek =
            rewrite_header(compact, fn header ->
              {:ok, ek} = JWS.decode64(header["ek"])
              %{header | "ek" => JWS.encode64(flip_byte(ek))}
            end)

          assert HPKE.decrypt(jwk, flipped_ek, @opts) == {:error, :invalid_jwe}
          # The content encryption algorithm is bound into the HPKE info.
          other_enc = rewrite_header(compact, &%{&1 | "enc" => "A128GCM"})
          assert HPKE.decrypt(jwk, other_enc, @opts) == {:error, :invalid_jwe}
        end
      end
    end

    test "a key decrypts only messages for its own algorithm" do
      {:ok, integrated} = HPKE.generate_key("HPKE-8", @opts)
      {:ok, compact} = HPKE.encrypt(integrated, "private", header("HPKE-8"), @opts)
      relabelled = %{integrated | "alg" => "HPKE-8-KE"}
      assert HPKE.decrypt(relabelled, compact, @opts) == {:error, :invalid_key}

      {:ok, wrapped} = HPKE.encrypt(relabelled, "private", header("HPKE-8-KE"), @opts)
      assert HPKE.decrypt(integrated, wrapped, @opts) == {:error, :invalid_key}
      assert {:ok, "private", _header} = HPKE.decrypt(relabelled, wrapped, @opts)
    end

    test "refuses a JWK whose pub does not belong to priv" do
      for alg <- ["HPKE-9", "HPKE-13"] do
        {:ok, jwk} = HPKE.generate_key(alg, @opts)
        {:ok, other} = HPKE.generate_key(alg, @opts)
        {:ok, compact} = HPKE.encrypt(jwk, "private", header(alg), @opts)
        mixed = %{jwk | "pub" => other["pub"]}
        assert HPKE.private_jwk(mixed) == {:ok, mixed}
        assert HPKE.decrypt(mixed, compact, @opts) == {:error, :invalid_key}
      end
    end

    test "narrowed algorithm policy rejects another otherwise supported algorithm" do
      {:ok, jwk} = HPKE.generate_key("HPKE-12-KE", @opts)
      {:ok, compact} = HPKE.encrypt(jwk, "private", header("HPKE-12-KE"), @opts)
      assert {:ok, "private", _header} = HPKE.decrypt(jwk, compact, @opts ++ [accepted_algs: ["HPKE-12-KE"]])
      assert HPKE.decrypt(jwk, compact, @opts ++ [accepted_algs: ["HPKE-12"]]) == {:error, :invalid_header}
      assert HPKE.decrypt(jwk, compact, @opts ++ [accepted_encs: ["A128GCM"]]) == {:error, :invalid_header}
    end

    test "enforces the plaintext bound on decryption" do
      {:ok, jwk} = HPKE.generate_key("HPKE-12", @opts)
      {:ok, compact} = HPKE.encrypt(jwk, "12345", header("HPKE-12"), @opts)
      assert {:ok, "12345", _header} = HPKE.decrypt(jwk, compact, @opts ++ [max_plaintext_bytes: 5])
      assert HPKE.decrypt(jwk, compact, @opts ++ [max_plaintext_bytes: 4]) == {:error, :invalid_jwe}
      assert HPKE.decrypt(jwk, compact, @opts ++ [max_compact_bytes: 100]) == {:error, :size_limit}
    end
  end

  describe "experimental opt-in" do
    test "every draft-format function requires the pinned revision" do
      %{"jwk" => jwk, "compact" => compact} = vector("HPKE-8")

      for opts <- [[], [draft: "draft-ietf-jose-hpke-pq-pqt-03"], [draft: true], [max_plaintext_bytes: 10]] do
        assert HPKE.encrypt(jwk, "plaintext", header("HPKE-8"), opts) == {:error, :draft_opt_in_required}
        assert HPKE.decrypt(jwk, compact, opts) == {:error, :draft_opt_in_required}
        assert HPKE.decrypt_members(jwk, flattened_members(vector("HPKE-8")), opts) == {:error, :draft_opt_in_required}
        assert HPKE.generate_key("HPKE-8", opts) == {:error, :draft_opt_in_required}
      end

      assert HPKE.encrypt(jwk, "plaintext", header("HPKE-8")) == {:error, :draft_opt_in_required}
      assert HPKE.decrypt(jwk, compact) == {:error, :draft_opt_in_required}
    end

    test "Attesto.JWE never selects the HPKE algorithms" do
      %{"jwk" => jwk, "compact" => compact} = vector("HPKE-8")
      {_modules, p256} = JOSE.JWK.to_public_map(JOSE.JWK.generate_key({:ec, "P-256"}))

      assert JWE.decrypt(jwk, compact) == {:error, :invalid_header}
      assert JWE.peek_protected_header(compact) == {:ok, decode_protected(compact)}
      assert JWE.encrypt(p256, "plaintext", %{"alg" => "HPKE-8"}) == {:error, :invalid_header}
      assert JWE.encrypt(jwk, "plaintext", %{"alg" => "ECDH-ES", "enc" => "A256GCM"}) == {:error, :invalid_key}

      for alg <- @algorithms do
        assert JWE.decrypt(jwk, compact, accepted_algs: [alg]) == {:error, :invalid_options}
      end
    end

    test "malformed options return controlled errors" do
      %{"jwk" => jwk, "compact" => compact} = vector("HPKE-8")

      for extra <- [
            [max_compact_bytes: 0],
            [max_plaintext_bytes: -1],
            [max_plaintext_bytes: "1"],
            [accepted_algs: []],
            [accepted_algs: ["ECDH-ES"]],
            [accepted_algs: "HPKE-8"],
            [accepted_encs: []],
            [accepted_encs: ["A192GCM"]]
          ] do
        assert HPKE.decrypt(jwk, compact, @opts ++ extra) == {:error, :invalid_options}
        assert HPKE.encrypt(jwk, "plaintext", header("HPKE-8"), @opts ++ extra) == {:error, :invalid_options}
      end

      assert HPKE.decrypt(jwk, compact, [:draft]) == {:error, :invalid_options}
      assert HPKE.generate_key("HPKE-8", [:draft]) == {:error, :invalid_options}
      assert HPKE.generate_key(:hpke8, @opts) == {:error, :invalid_options}
      assert HPKE.generate_key("HPKE-0", @opts) == {:error, :unsupported}
      assert HPKE.generate_key("HPKE-11", @opts) == {:error, :unsupported}
      assert HPKE.encrypt(jwk, :plaintext, header("HPKE-8"), @opts) == {:error, :invalid_jwe}
      assert HPKE.decrypt(jwk, 123, @opts) == {:error, :invalid_jwe}
      assert HPKE.decrypt_members(jwk, %{}, @opts) == {:error, :invalid_jwe}
    end
  end

  describe "decrypt/3 refusals before any KEM operation" do
    test "headers that do not fit the algorithm" do
      %{"jwk" => jwk, "compact" => compact} = vector("HPKE-8")

      for rewrite <- [
            &Map.put(&1, "zip", "DEF"),
            &Map.put(&1, "psk_id", "AA"),
            &Map.put(&1, "epk", %{"kty" => "EC"}),
            &Map.put(&1, "enc", "A256GCM"),
            &Map.put(&1, "ek", "AA"),
            &Map.merge(&1, %{"crit" => ["exp"], "exp" => 1}),
            &Map.put(&1, "crit", []),
            &Map.put(&1, "alg", "HPKE-0"),
            &Map.put(&1, "alg", "HPKE-11"),
            &Map.put(&1, "alg", "ECDH-ES"),
            &Map.put(&1, "alg", nil),
            &Map.delete(&1, "alg")
          ] do
        assert HPKE.decrypt(jwk, rewrite_header(compact, rewrite), @opts) == {:error, :invalid_header}
      end

      %{"jwk" => jwk, "compact" => compact} = vector("HPKE-8-KE")

      for rewrite <- [
            &Map.delete(&1, "enc"),
            &Map.delete(&1, "ek"),
            &Map.put(&1, "ek", 1),
            &Map.put(&1, "enc", "A192GCM"),
            &Map.put(&1, "enc", "A256CBC-HS512"),
            &Map.put(&1, "zip", "DEF"),
            &Map.put(&1, "psk_id", "AA")
          ] do
        assert HPKE.decrypt(jwk, rewrite_header(compact, rewrite), @opts) == {:error, :invalid_header}
      end
    end

    test "protected headers that are not strict JSON objects" do
      %{"jwk" => jwk, "compact" => compact} = vector("HPKE-8")

      for json <- [~s({"alg":"HPKE-8","alg":"HPKE-8"}), ~s(["HPKE-8"]), ~s("HPKE-8"), "{", ""] do
        refused = replace_segment(compact, 0, JWS.encode64(json))
        assert HPKE.decrypt(jwk, refused, @opts) in [{:error, :invalid_header}, {:error, :invalid_jwe}]
      end

      assert HPKE.decrypt(jwk, replace_segment(compact, 0, "e30="), @opts) == {:error, :invalid_header}
    end

    test "Integrated Encryption segments of the wrong shape" do
      %{"jwk" => jwk, "compact" => compact} = vector("HPKE-8")

      for refused <- [
            replace_segment(compact, 2, JWS.encode64(<<0::96>>)),
            replace_segment(compact, 4, JWS.encode64(<<0::128>>)),
            rewrite_segment(compact, 1, &drop_byte/1),
            rewrite_segment(compact, 1, &(&1 <> <<0>>)),
            replace_segment(compact, 1, ""),
            replace_segment(compact, 3, JWS.encode64(<<0::120>>)),
            replace_segment(compact, 3, ""),
            replace_segment(compact, 3, Enum.at(String.split(compact, "."), 3) <> "="),
            compact <> ".AA",
            compact |> String.split(".") |> Enum.take(4) |> Enum.join("."),
            "." <> compact
          ] do
        assert HPKE.decrypt(jwk, refused, @opts) == {:error, :invalid_jwe}
      end
    end

    test "Key Encryption segments of the wrong shape" do
      %{"jwk" => jwk, "compact" => compact} = vector("HPKE-8-KE")
      short_ek = rewrite_header(compact, &%{&1 | "ek" => binary_part(&1["ek"], 0, byte_size(&1["ek"]) - 4)})
      padded_ek = rewrite_header(compact, &%{&1 | "ek" => &1["ek"] <> "="})

      for refused <- [
            short_ek,
            padded_ek,
            rewrite_segment(compact, 1, &drop_byte/1),
            rewrite_segment(compact, 1, &(&1 <> <<0>>)),
            replace_segment(compact, 1, ""),
            rewrite_segment(compact, 2, &drop_byte/1),
            replace_segment(compact, 2, ""),
            rewrite_segment(compact, 4, &drop_byte/1),
            replace_segment(compact, 4, "")
          ] do
        assert HPKE.decrypt(jwk, refused, @opts) == {:error, :invalid_jwe}
      end

      # A256GCM carries a 32-byte key; an A128GCM header no longer fits the
      # 48-byte JWE Encrypted Key.
      assert HPKE.decrypt(jwk, rewrite_header(compact, &%{&1 | "enc" => "A128GCM"}), @opts) == {:error, :invalid_jwe}
    end

    test "keys of the wrong shape" do
      %{"jwk" => jwk, "compact" => compact} = vector("HPKE-9")
      {:ok, pub} = JWS.decode64(jwk["pub"])
      {:ok, priv} = JWS.decode64(jwk["priv"])

      for refused <- [
            Map.delete(jwk, "priv"),
            Map.delete(jwk, "pub"),
            Map.delete(jwk, "alg"),
            %{jwk | "kty" => "OKP"},
            %{jwk | "alg" => "HPKE-9-KE"},
            %{jwk | "alg" => "HPKE-8"},
            %{jwk | "alg" => "ML-DSA-65"},
            %{jwk | "pub" => JWS.encode64(drop_byte(pub))},
            %{jwk | "pub" => JWS.encode64(pub <> <<0>>)},
            %{jwk | "pub" => jwk["pub"] <> "="},
            %{jwk | "pub" => nil},
            %{jwk | "priv" => JWS.encode64(drop_byte(priv))},
            %{jwk | "priv" => JWS.encode64(priv <> priv)},
            %{jwk | "priv" => jwk["priv"] <> "="},
            Map.put(jwk, "d", jwk["priv"]),
            Map.put(jwk, "k", jwk["priv"]),
            Map.put(jwk, "use", "sig"),
            Map.put(jwk, "use", nil),
            Map.put(jwk, "key_ops", ["encrypt"]),
            Map.put(jwk, "key_ops", ["sign"]),
            Map.put(jwk, "key_ops", []),
            Map.put(jwk, "key_ops", "decrypt"),
            Map.put(jwk, "keys", [jwk]),
            %{"keys" => [jwk]},
            [jwk],
            nil
          ] do
        assert HPKE.decrypt(refused, compact, @opts) == {:error, :invalid_key}
      end

      for refused <- [
            Map.put(public("HPKE-9"), "use", "sig"),
            Map.put(public("HPKE-9"), "key_ops", ["decrypt"]),
            Map.put(public("HPKE-9"), "key_ops", ["verify"]),
            Map.put(public("HPKE-9"), "d", jwk["priv"]),
            %{public("HPKE-9") | "pub" => JWS.encode64(drop_byte(pub))},
            %{jwk | "priv" => JWS.encode64(drop_byte(priv))},
            %{"keys" => [public("HPKE-9")]},
            "jwk"
          ] do
        assert HPKE.encrypt(refused, "plaintext", header("HPKE-9"), @opts) == {:error, :invalid_key}
      end
    end

    test "use and key_ops that permit the operation are accepted" do
      %{"jwk" => jwk} = vector("HPKE-12-KE")

      for extra <- [%{"use" => "enc"}, %{"key_ops" => ["decrypt"]}, %{"key_ops" => ["sign", "unwrapKey"]}] do
        assert {:ok, _jwk} = HPKE.private_jwk(Map.merge(jwk, extra))
      end

      assert HPKE.to_public(nil) == {:error, :invalid_key}
      assert HPKE.to_public(%{"kty" => "AKP", "alg" => "ML-DSA-65", "pub" => "AA"}) == {:error, :invalid_key}
    end
  end

  describe "runtime support" do
    test "supported?/2 answers per algorithm and operation" do
      for alg <- @algorithms do
        assert HPKE.supported?(alg, :encrypt) == Attesto.HPKE.supported?(kem(alg), :seal)
        assert HPKE.supported?(alg, :decrypt) == Attesto.HPKE.supported?(kem(alg), :open)
      end

      refute HPKE.supported?("HPKE-0", :encrypt)
      refute HPKE.supported?("HPKE-8", :sign)
      refute HPKE.supported?(:hpke8, :decrypt)
    end

    test "a runtime without ML-KEM seed import refuses private-key operations" do
      for alg <- @algorithms, not HPKE.supported?(alg, :decrypt) do
        %{"jwk" => jwk, "compact" => compact} = vector(alg)
        assert HPKE.decrypt(jwk, compact, @opts) == {:error, :unsupported}
        assert HPKE.generate_key(alg, @opts) == {:error, :unsupported}
      end
    end

    @tag :hpke_seal
    test "use and key_ops restrict encryption keys" do
      for extra <- [%{"use" => "enc"}, %{"key_ops" => ["encrypt"]}, %{"key_ops" => ["verify", "wrapKey"]}] do
        key = Map.merge(public("HPKE-12-KE"), extra)
        assert {:ok, _compact} = HPKE.encrypt(key, "plaintext", header("HPKE-12-KE"), @opts)
      end
    end
  end

  defp kem(alg) do
    Map.fetch!(
      %{
        "HPKE-8" => :mlkem768_p256,
        "HPKE-9" => :mlkem768_x25519,
        "HPKE-10" => :mlkem1024_p384,
        "HPKE-12" => :mlkem768,
        "HPKE-13" => :mlkem1024
      },
      kem_alg(alg)
    )
  end
end
