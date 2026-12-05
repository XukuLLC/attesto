defmodule Attesto.MLDSAInteropTest do
  use ExUnit.Case, async: true

  alias Attesto.{JWS, Key, MLDSA}
  alias Attesto.Test.MldsaFixtures

  @algorithms ~w(ML-DSA-44 ML-DSA-65 ML-DSA-87)
  @message "attesto ML-DSA interoperability"
  @openssl MldsaFixtures.openssl_mldsa_executable()
  @go MldsaFixtures.go_mldsa_executable()
  @runtime_supported Enum.all?(@algorithms, &MLDSA.supported?/1)

  if @runtime_supported and is_nil(@openssl) and not MldsaFixtures.require_mldsa?() do
    @tag skip: "OpenSSL 3.5+ CLI is not available on PATH"
  end

  test "OpenSSL and Attesto verify each other's signatures" do
    MldsaFixtures.assert_runtime_capability!()

    if @runtime_supported do
      for alg <- @algorithms do
        with_openssl_key(@openssl, alg, fn directory, jwk ->
          message_path = Path.join(directory, "message")
          openssl_signature_path = Path.join(directory, "openssl.sig")
          attesto_signature_path = Path.join(directory, "attesto.sig")
          File.write!(message_path, @message)

          assert {_output, 0} =
                   System.cmd(
                     @openssl,
                     [
                       "pkeyutl",
                       "-sign",
                       "-rawin",
                       "-inkey",
                       Path.join(directory, "private.pem"),
                       "-in",
                       message_path,
                       "-out",
                       openssl_signature_path
                     ],
                     stderr_to_stdout: true
                   )

          assert MLDSA.verify(@message, File.read!(openssl_signature_path), Key.public_map(jwk))

          assert {:ok, attesto_signature} = MLDSA.sign(@message, jwk)
          File.write!(attesto_signature_path, attesto_signature)

          assert {_output, 0} =
                   System.cmd(
                     @openssl,
                     [
                       "pkeyutl",
                       "-verify",
                       "-rawin",
                       "-pubin",
                       "-inkey",
                       Path.join(directory, "public.pem"),
                       "-in",
                       message_path,
                       "-sigfile",
                       attesto_signature_path
                     ],
                     stderr_to_stdout: true
                   )
        end)
      end
    else
      for alg <- @algorithms do
        assert {:error, :unsupported} = MLDSA.generate_key(alg)
      end
    end
  end

  cond do
    not @runtime_supported and not MldsaFixtures.require_mldsa?() ->
      @tag skip: "OTP/OpenSSL runtime does not support ML-DSA"

    is_nil(@go) and not MldsaFixtures.require_mldsa?() ->
      @tag skip: "Go toolchain with crypto/mldsa is not available on PATH"

    is_nil(@openssl) and not MldsaFixtures.require_mldsa?() ->
      @tag skip: "OpenSSL 3.5+ CLI is not available on PATH"

    true ->
      :ok
  end

  test "Go standard-library ML-DSA interoperates with RFC 9964 compact JWS" do
    MldsaFixtures.assert_runtime_capability!()

    assert is_binary(@go),
           "this lane requires a Go toolchain with crypto/mldsa on PATH"

    helper = Path.expand("../interop/mldsa.go", __DIR__)

    for alg <- @algorithms do
      assert {:ok, jwk} = MLDSA.generate_key(alg, openssl: @openssl)
      token = JWS.sign_compact_jwk(jwk, %{"alg" => alg}, %{"interop" => "go"})
      [protected, payload, encoded_attesto_signature] = String.split(token, ".")
      signing_input = protected <> "." <> payload

      {output, status} =
        System.cmd(
          @go,
          [
            "run",
            helper,
            alg,
            jwk["priv"],
            Base.url_encode64(signing_input, padding: false),
            encoded_attesto_signature
          ],
          stderr_to_stdout: true
        )

      assert status == 0, output
      result = JSON.decode!(output)
      assert result["verified"]
      assert result["public"] == jwk["pub"]

      go_token = Enum.join([protected, payload, result["signature"]], ".")

      assert {:ok, %{"interop" => "go"}} =
               JWS.verify_trusted(go_token, %{"alg" => alg}, [Key.public_map(jwk)], accepted_algs: [alg])
    end
  end

  defp with_openssl_key(openssl, alg, test) do
    directory = temp_directory!()
    private_path = Path.join(directory, "private.pem")
    public_path = Path.join(directory, "public.pem")

    try do
      assert {_output, 0} =
               System.cmd(openssl, ["genpkey", "-algorithm", alg, "-out", private_path], stderr_to_stdout: true)

      assert {_output, 0} =
               System.cmd(
                 openssl,
                 ["pkey", "-in", private_path, "-pubout", "-out", public_path],
                 stderr_to_stdout: true
               )

      assert {:ok, jwk} = MLDSA.import_pem(File.read!(private_path), File.read!(public_path))
      test.(directory, jwk)
    after
      File.rm_rf!(directory)
    end
  end

  defp temp_directory! do
    suffix = 12 |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false)
    path = Path.join(System.tmp_dir!(), "attesto-interop-#{suffix}")
    File.mkdir!(path)
    File.chmod!(path, 0o700)
    path
  end
end
