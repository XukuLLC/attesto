defmodule Attesto.MLDSAExpandedKeyTamperTest do
  use ExUnit.Case, async: true

  alias Attesto.MLDSA
  alias Attesto.Test.MldsaFixtures

  @parameter_sets [
    {"ML-DSA-44", :mldsa44, 4, 4, 2, 2560},
    {"ML-DSA-65", :mldsa65, 6, 5, 4, 4032},
    {"ML-DSA-87", :mldsa87, 8, 7, 2, 4896}
  ]
  @openssl MldsaFixtures.openssl_mldsa_executable()
  @runtime_supported Enum.all?(@parameter_sets, fn {alg, _, _, _, _, _} -> MLDSA.supported?(alg) end)

  if (not @runtime_supported or is_nil(@openssl)) and not MldsaFixtures.require_mldsa?() do
    @moduletag skip: "OTP/OpenSSL runtime and OpenSSL CLI must support all ML-DSA parameter sets"
  end

  test "both-format imports detect tampering throughout the s2 and t0 regions" do
    MldsaFixtures.assert_runtime_capability!()

    for {alg, crypto_alg, k, l, eta, expanded_bytes} <- @parameter_sets do
      with_openssl_key(alg, fn private_pem, public_pem ->
        {seed, expanded} = decode_both_private!(private_pem, crypto_alg)
        assert byte_size(expanded) == expanded_bytes
        assert {:ok, _jwk} = MLDSA.import_pem(private_pem, public_pem)

        # FIPS 204 skEncode is rho || K || tr || s1 || s2 || t0. These samples
        # cover the first, middle, and final byte of each trailing region. The
        # import's provider-backed sign/verify consistency check must reject
        # every mutation even though rho, K, tr, seed, and public key still match.
        for {region, offset} <- region_offsets(k, l, eta, expanded_bytes) do
          tampered = encode_both_private(crypto_alg, seed, flip_byte(expanded, offset))

          assert {:error, :key_mismatch} = MLDSA.import_pem(tampered, public_pem),
                 "expected #{alg} #{region} corruption at byte #{offset} to be detected"
        end
      end)
    end
  end

  defp region_offsets(k, l, eta, expanded_bytes) do
    eta_poly_bytes = if eta == 2, do: 96, else: 128
    s2_start = 128 + l * eta_poly_bytes
    t0_start = s2_start + k * eta_poly_bytes
    t0_end = t0_start + k * 416
    true = t0_end == expanded_bytes

    region_samples(:s2, s2_start, t0_start) ++ region_samples(:t0, t0_start, t0_end)
  end

  defp region_samples(name, first, exclusive_last) do
    [{name, first}, {name, div(first + exclusive_last, 2)}, {name, exclusive_last - 1}]
  end

  defp with_openssl_key(alg, test) do
    directory = temp_directory!()
    private_path = Path.join(directory, "private.pem")
    public_path = Path.join(directory, "public.pem")

    try do
      assert {_output, 0} =
               System.cmd(@openssl, ["genpkey", "-algorithm", alg, "-out", private_path], stderr_to_stdout: true)

      assert {_output, 0} =
               System.cmd(
                 @openssl,
                 ["pkey", "-in", private_path, "-pubout", "-out", public_path],
                 stderr_to_stdout: true
               )

      test.(File.read!(private_path), File.read!(public_path))
    after
      File.rm_rf!(directory)
    end
  end

  defp decode_both_private!(pem, crypto_alg) do
    [entry] = :public_key.pem_decode(pem)
    {:"ML-DSAPrivateKey", ^crypto_alg, seed, expanded} = :public_key.pem_entry_decode(entry)
    true = byte_size(seed) == 32
    {seed, expanded}
  end

  defp encode_both_private(crypto_alg, seed, expanded) do
    entry = :public_key.pem_entry_encode(:PrivateKeyInfo, {:"ML-DSAPrivateKey", crypto_alg, seed, expanded})
    :public_key.pem_encode([entry])
  end

  defp flip_byte(binary, offset) do
    <<prefix::binary-size(^offset), byte, suffix::binary>> = binary
    <<prefix::binary, Bitwise.bxor(byte, 0x01), suffix::binary>>
  end

  defp temp_directory! do
    suffix = 12 |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false)
    directory = Path.join(System.tmp_dir!(), "attesto-mldsa-tamper-#{suffix}")
    File.mkdir!(directory)
    File.chmod!(directory, 0o700)
    directory
  end
end
