defmodule Attesto.MLDSADPoPWireSizeTest do
  use ExUnit.Case, async: true

  alias Attesto.MLDSA
  alias Attesto.Test.{DPoP, MldsaFixtures}

  @openssl MldsaFixtures.openssl_mldsa_executable()
  @expected %{
    "ML-DSA-44" => %{no_nonce: {5771, [2444, 98, 3227]}, nonce_4096: {11_247, [2444, 5574, 3227]}},
    "ML-DSA-65" => %{no_nonce: {8094, [3582, 98, 4412]}, nonce_4096: {13_570, [3582, 5574, 4412]}},
    "ML-DSA-87" => %{no_nonce: {10_989, [4719, 98, 6170]}, nonce_4096: {16_465, [4719, 5574, 6170]}}
  }
  @runtime_supported Enum.all?(Map.keys(@expected), &MLDSA.supported?/1)

  if (not @runtime_supported or is_nil(@openssl)) and not MldsaFixtures.require_mldsa?() do
    @moduletag skip: "OTP/OpenSSL runtime and OpenSSL CLI must support all ML-DSA parameter sets"
  end

  test "the real proof builder has stable ML-DSA compact-wire sizes" do
    MldsaFixtures.assert_runtime_capability!()

    for {alg, expected} <- @expected do
      key = DPoP.generate_key({:mldsa, alg, @openssl})
      base_opts = [now: 100, jti: "proof-id", post_quantum: true]

      assert_proof_size(key, :no_nonce, base_opts, expected.no_nonce)

      nonce = String.duplicate("n", 4096)
      assert_proof_size(key, :nonce_4096, Keyword.put(base_opts, :nonce, nonce), expected.nonce_4096)
    end
  end

  defp assert_proof_size(key, nonce_case, build_opts, {expected_total, expected_segments}) do
    proof = DPoP.proof(key, "GET", "https://api.example/path", build_opts)
    segments = String.split(proof, ".")

    assert byte_size(proof) == expected_total, "unexpected #{key["alg"]} #{nonce_case} proof size"
    assert Enum.map(segments, &byte_size/1) == expected_segments

    verify_opts = [
      http_method: "GET",
      http_uri: "https://api.example/path",
      now: 100,
      post_quantum: true
    ]

    verify_opts =
      case Keyword.fetch(build_opts, :nonce) do
        {:ok, expected_nonce} ->
          Keyword.put(verify_opts, :nonce_check, fn nonce -> check_nonce(nonce, expected_nonce) end)

        :error ->
          verify_opts
      end

    assert {:ok, _verified} = Attesto.DPoP.verify_proof(proof, verify_opts)

    algorithm = key["alg"]

    assert {:ok, _verified} =
             Attesto.DPoP.verify_proof(proof, Keyword.put(verify_opts, :accepted_algs, [algorithm]))

    narrowed_error = if byte_size(proof) > 16 * 1_024, do: :invalid_proof, else: :invalid_alg

    assert {:error, ^narrowed_error} =
             Attesto.DPoP.verify_proof(proof, Keyword.put(verify_opts, :accepted_algs, ["PS256"]))

    assert {:error, ^narrowed_error} =
             proof
             |> Attesto.DPoP.verify_proof(
               verify_opts
               |> Keyword.delete(:post_quantum)
               |> Keyword.put(:accepted_algs, [algorithm])
             )
  end

  defp check_nonce(nonce, nonce), do: :ok
  defp check_nonce(_nonce, _expected), do: :error
end
