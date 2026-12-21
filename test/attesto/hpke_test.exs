defmodule Attesto.HPKETest do
  # Tags: `:hpke_seal` needs ML-KEM in `:crypto`; `:hpke_open` also needs
  # ML-KEM seed import. test_helper.exs excludes what the runtime lacks.
  use ExUnit.Case, async: true

  alias Attesto.HPKE
  alias Attesto.HPKE.KEM

  @vectors "../fixtures/hpke_pq/kem-vectors.json" |> Path.expand(__DIR__) |> File.read!() |> JSON.decode!()
  @kem_by_id %{
    0x0041 => :mlkem768,
    0x0042 => :mlkem1024,
    0x0050 => :mlkem768_p256,
    0x0051 => :mlkem1024_p384,
    0x647A => :mlkem768_x25519
  }
  @kem_by_name %{
    "MLKEM768-P256" => :mlkem768_p256,
    "MLKEM768-X25519" => :mlkem768_x25519,
    "MLKEM1024-P384" => :mlkem1024_p384
  }

  defp hex(value), do: Base.decode16!(value, case: :lower)

  defp flip_last(binary) do
    size = byte_size(binary) - 1
    <<head::binary-size(^size), last>> = binary
    <<head::binary, Bitwise.bxor(last, 1)>>
  end

  describe "fixtures" do
    test "match the checksums pinned in their manifest" do
      directory = Path.expand("../fixtures/hpke_pq", __DIR__)
      manifest = directory |> Path.join("manifest.json") |> File.read!() |> JSON.decode!()
      assert manifest |> Map.keys() |> Enum.sort() == ["jose-vectors.json", "kem-vectors.json"]

      for {file, %{"sha256" => sha256}} <- manifest do
        bytes = directory |> Path.join(file) |> File.read!()
        assert Base.encode16(:crypto.hash(:sha256, bytes), case: :lower) == sha256
      end

      assert File.exists?(Path.expand("../support/python/extract_hpke_pq_vectors.py", __DIR__))
    end
  end

  describe "draft-ietf-hpke-pq-05 Appendix A" do
    @describetag :hpke_open

    for vector <- @vectors["hpke"] do
      @vector vector
      test "#{vector["section"]} #{vector["title"]}: DeriveKeyPair and Decap" do
        kem = Map.fetch!(@kem_by_id, @vector["kem_id"])

        assert HPKE.derive_key_pair(kem, hex(@vector["ikmR"])) ==
                 {:ok, {hex(@vector["skRm"]), hex(@vector["pkRm"])}}

        assert KEM.decap(kem, hex(@vector["skRm"]), hex(@vector["enc"])) ==
                 {:ok, hex(@vector["shared_secret"])}
      end
    end
  end

  describe "one-stage key schedule" do
    # A.12 is the appendix's one SHAKE256 suite with a KEM of this module. Its
    # AEAD is ChaCha20Poly1305, whose key and nonce lengths equal AES-256-GCM's.
    test "matches the SHAKE256 vector of draft-ietf-hpke-pq-05" do
      assert [vector] = Enum.filter(@vectors["hpke"], &(&1["kdf_id"] == 0x0011))
      assert vector["mode"] == 0

      assert HPKE.key_schedule(
               vector["kem_id"],
               hex(vector["shared_secret"]),
               hex(vector["info"]),
               {vector["aead_id"], div(byte_size(vector["key"]), 2)}
             ) == {hex(vector["key"]), hex(vector["base_nonce"]), hex(vector["exporter_secret"])}
    end
  end

  describe "draft-irtf-cfrg-concrete-hybrid-kems-03 Appendix A" do
    for %{"kem" => name, "vectors" => vectors} <- @vectors["hybrid_kem"], {vector, index} <- Enum.with_index(vectors) do
      @name name
      @vector vector

      test "#{name} vector #{index}: the seed expands to the component private keys" do
        assert KEM.component_seeds(Map.fetch!(@kem_by_name, @name), hex(@vector["seed"])) ==
                 {:ok, {hex(@vector["decapsulation_key_pq"]), hex(@vector["decapsulation_key_t"])}}
      end

      @tag :hpke_open
      test "#{name} vector #{index}: DeriveKeyPair and Decaps" do
        kem = Map.fetch!(@kem_by_name, @name)
        seed = hex(@vector["seed"])
        assert HPKE.public_key(kem, seed) == {:ok, hex(@vector["encapsulation_key"])}
        assert KEM.decap(kem, seed, hex(@vector["ciphertext"])) == {:ok, hex(@vector["shared_secret"])}
      end
    end
  end

  describe "seal/5 and open/6" do
    @describetag :hpke_open

    for kem <- [:mlkem768, :mlkem1024, :mlkem768_p256, :mlkem768_x25519, :mlkem1024_p384] do
      @kem kem

      test "#{kem}: round trip with sizes of the ciphersuite" do
        sizes = HPKE.sizes(@kem)
        assert {:ok, {private, public}} = HPKE.generate_key_pair(@kem)
        assert byte_size(private) == sizes.private_key
        assert byte_size(public) == sizes.public_key
        assert HPKE.public_key(@kem, private) == {:ok, public}

        assert {:ok, enc, ciphertext} = HPKE.seal(@kem, public, "info", "aad", "plaintext")
        assert byte_size(enc) == sizes.enc
        assert byte_size(ciphertext) == byte_size("plaintext") + 16
        assert HPKE.open(@kem, private, enc, "info", "aad", ciphertext) == {:ok, "plaintext"}

        assert {:ok, other_enc, other_ciphertext} = HPKE.seal(@kem, public, "info", "aad", "plaintext")
        refute other_enc == enc
        refute other_ciphertext == ciphertext
      end

      test "#{kem}: any changed input fails to open" do
        {:ok, {private, public}} = HPKE.generate_key_pair(@kem)
        {:ok, {other_private, _other_public}} = HPKE.generate_key_pair(@kem)
        {:ok, enc, ciphertext} = HPKE.seal(@kem, public, "info", "aad", "plaintext")

        assert HPKE.open(@kem, other_private, enc, "info", "aad", ciphertext) == {:error, :open_failed}
        assert HPKE.open(@kem, private, enc, "other", "aad", ciphertext) == {:error, :open_failed}
        assert HPKE.open(@kem, private, enc, "info", "other", ciphertext) == {:error, :open_failed}
        assert HPKE.open(@kem, private, enc, "info", "aad", flip_last(ciphertext)) == {:error, :open_failed}

        # The first byte belongs to the ML-KEM ciphertext, which rejects
        # implicitly; the AEAD then fails.
        <<first, rest::binary>> = enc
        tampered = <<Bitwise.bxor(first, 1), rest::binary>>
        assert HPKE.open(@kem, private, tampered, "info", "aad", ciphertext) == {:error, :open_failed}
      end

      test "#{kem}: refuses keys and enc of the wrong length" do
        {:ok, {private, public}} = HPKE.generate_key_pair(@kem)
        {:ok, enc, ciphertext} = HPKE.seal(@kem, public, "", "", "plaintext")

        assert HPKE.seal(@kem, public <> <<0>>, "", "", "plaintext") == {:error, :invalid_key}
        assert HPKE.seal(@kem, binary_part(public, 1, byte_size(public) - 1), "", "", "x") == {:error, :invalid_key}
        assert HPKE.open(@kem, private <> <<0>>, enc, "", "", ciphertext) == {:error, :invalid_key}
        assert HPKE.public_key(@kem, binary_part(private, 1, byte_size(private) - 1)) == {:error, :invalid_key}
        assert HPKE.open(@kem, private, enc <> <<0>>, "", "", ciphertext) == {:error, :open_failed}

        assert HPKE.open(@kem, private, binary_part(enc, 1, byte_size(enc) - 1), "", "", ciphertext) ==
                 {:error, :open_failed}
      end
    end

    test "refuses an ML-KEM encapsulation key that fails the modulus check" do
      # Every 12-bit coefficient is 4095, above q = 3329.
      for kem <- [:mlkem768, :mlkem1024] do
        public = :binary.copy(<<0xFF>>, HPKE.sizes(kem).public_key)
        assert HPKE.seal(kem, public, "", "", "plaintext") == {:error, :invalid_key}
      end
    end

    test "refuses a hybrid public key whose traditional part is not a valid element" do
      for kem <- [:mlkem768_p256, :mlkem1024_p384] do
        {:ok, {_private, public}} = HPKE.generate_key_pair(kem)
        element_bytes = if kem == :mlkem768_p256, do: 65, else: 97
        pq_bytes = byte_size(public) - element_bytes
        <<pq::binary-size(^pq_bytes), 4, coordinates::binary>> = public

        # Compressed and hybrid SEC1 prefixes.
        for prefix <- [2, 3, 6, 7, 0] do
          assert HPKE.seal(kem, <<pq::binary, prefix, coordinates::binary>>, "", "", "x") == {:error, :invalid_key}
        end

        # A point that is not on the curve.
        assert HPKE.seal(kem, <<pq::binary, 4, flip_last(coordinates)::binary>>, "", "", "x") ==
                 {:error, :invalid_key}
      end
    end

    test "refuses a hybrid enc whose traditional part is not a valid element" do
      for kem <- [:mlkem768_p256, :mlkem1024_p384] do
        {:ok, {private, public}} = HPKE.generate_key_pair(kem)
        {:ok, enc, ciphertext} = HPKE.seal(kem, public, "", "", "plaintext")
        assert HPKE.open(kem, private, flip_last(enc), "", "", ciphertext) == {:error, :open_failed}
      end

      # X25519 with a low-order point gives an all-zero shared secret.
      {:ok, {private, public}} = HPKE.generate_key_pair(:mlkem768_x25519)
      {:ok, enc, ciphertext} = HPKE.seal(:mlkem768_x25519, public, "", "", "plaintext")
      <<pq::binary-size(1088), _element::binary-size(32)>> = enc
      assert HPKE.open(:mlkem768_x25519, private, <<pq::binary, 0::256>>, "", "", ciphertext) == {:error, :open_failed}
      <<pq_public::binary-size(1184), _element::binary>> = public
      assert HPKE.seal(:mlkem768_x25519, <<pq_public::binary, 0::256>>, "", "", "x") == {:error, :invalid_key}
    end

    test "refuses malformed arguments" do
      {:ok, {private, public}} = HPKE.generate_key_pair(:mlkem768)
      {:ok, enc, ciphertext} = HPKE.seal(:mlkem768, public, "", "", "plaintext")
      long_info = :binary.copy(<<0>>, 65_536)

      assert HPKE.seal(:mlkem768, public, long_info, "", "plaintext") == {:error, :invalid_input}
      assert HPKE.seal(:mlkem768, public, :info, "", "plaintext") == {:error, :invalid_input}
      assert HPKE.open(:mlkem768, private, enc, long_info, "", ciphertext) == {:error, :invalid_input}
      assert HPKE.open(:mlkem768, private, enc, "", "", binary_part(ciphertext, 0, 15)) == {:error, :invalid_input}
      assert HPKE.seal(:mlkem512, public, "", "", "plaintext") == {:error, :unsupported}
      assert HPKE.open(:mlkem512, private, enc, "", "", ciphertext) == {:error, :unsupported}
      assert HPKE.generate_key_pair(:mlkem512) == {:error, :unsupported}
      assert HPKE.derive_key_pair(:mlkem768, :ikm) == {:error, :invalid_key}
    end
  end

  describe "runtime support" do
    test "kems/0 and sizes/1 describe the five KEMs" do
      assert HPKE.kems() == [:mlkem768, :mlkem1024, :mlkem768_p256, :mlkem768_x25519, :mlkem1024_p384]
      assert HPKE.sizes(:mlkem768) == %{private_key: 64, public_key: 1184, enc: 1088}
      assert HPKE.sizes(:mlkem1024) == %{private_key: 64, public_key: 1568, enc: 1568}
      assert HPKE.sizes(:mlkem768_p256) == %{private_key: 32, public_key: 1249, enc: 1153}
      assert HPKE.sizes(:mlkem768_x25519) == %{private_key: 32, public_key: 1216, enc: 1120}
      assert HPKE.sizes(:mlkem1024_p384) == %{private_key: 32, public_key: 1665, enc: 1665}
      assert_raise ArgumentError, fn -> HPKE.sizes(:mlkem512) end
    end

    test "supported?/2 is false for unknown KEMs and operations" do
      refute HPKE.supported?(:mlkem512, :seal)
      refute HPKE.supported?(:mlkem768, :export)
      refute HPKE.supported?("mlkem768", :open)

      for kem <- HPKE.kems() do
        assert is_boolean(HPKE.supported?(kem, :seal))
        # Opening needs everything sealing needs.
        assert HPKE.supported?(kem, :seal) or not HPKE.supported?(kem, :open)
      end
    end

    test "private-key operations report an unsupported runtime" do
      for kem <- HPKE.kems(), not HPKE.supported?(kem, :open) do
        private = :binary.copy(<<1>>, HPKE.sizes(kem).private_key)
        enc = :binary.copy(<<1>>, HPKE.sizes(kem).enc)
        assert HPKE.generate_key_pair(kem) == {:error, :unsupported}
        assert HPKE.public_key(kem, private) == {:error, :unsupported}
        assert HPKE.open(kem, private, enc, "", "", :binary.copy(<<0>>, 16)) == {:error, :unsupported}
      end
    end

    @tag :hpke_seal
    test "sealing needs only the recipient's public key" do
      for vector <- @vectors["hpke"], kem = Map.fetch!(@kem_by_id, vector["kem_id"]) do
        assert HPKE.supported?(kem, :seal)
        assert {:ok, enc, ciphertext} = HPKE.seal(kem, hex(vector["pkRm"]), "info", "aad", "plaintext")
        assert byte_size(enc) == HPKE.sizes(kem).enc

        if HPKE.supported?(kem, :open) do
          assert HPKE.open(kem, hex(vector["skRm"]), enc, "info", "aad", ciphertext) == {:ok, "plaintext"}
        end
      end
    end
  end
end
