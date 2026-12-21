defmodule Attesto.JWE.HPKEInteropTest do
  # Interoperability with an independent implementation of
  # draft-ietf-jose-hpke-pq-pqt-02: the `hpke` JavaScript package, which also
  # produced the draft's Appendix A. test/support/js/hpke_jwe.mjs builds the
  # compact JWE around it. Needs Node.js 24.7 or later and `npm install` in
  # test/support/js; the module skips itself otherwise.
  use ExUnit.Case, async: true

  alias Attesto.JWE.HPKE
  alias Attesto.JWS
  alias Attesto.Test.NodeBridge

  @opts [draft: "draft-ietf-jose-hpke-pq-pqt-02"]
  @script Path.join(NodeBridge.js_dir(), "hpke_jwe.mjs")
  @node System.find_executable("node")
  @cases for alg <- HPKE.algorithms(),
             enc <- if(String.ends_with?(alg, "-KE"), do: ["A128GCM", "A256GCM"], else: [nil]),
             do: {alg, enc}

  @probe """
  const [major, minor] = process.versions.node.split(".").map(Number);
  if (major < 24 || (major === 24 && minor < 7)) process.exit(3);
  await import("hpke");
  """

  @unavailable (if is_nil(@node) do
                  "node is not on PATH"
                else
                  case System.cmd(@node, ["--input-type=module", "-e", @probe],
                         cd: NodeBridge.js_dir(),
                         stderr_to_stdout: true
                       ) do
                    {_output, 0} -> nil
                    {_output, 3} -> "Node.js 24.7 or later is required for ML-KEM"
                    {_output, _status} -> "the hpke package is not installed (run `npm install` in test/support/js)"
                  end
                end)

  if @unavailable, do: @moduletag(skip: @unavailable)

  setup do
    directory = Path.join(System.tmp_dir!(), "attesto-hpke-interop-#{System.unique_integer([:positive])}")
    File.mkdir_p!(directory)
    File.chmod!(directory, 0o700)
    on_exit(fn -> File.rm_rf!(directory) end)
    {:ok, directory: directory}
  end

  @tag :hpke_seal
  test "the independent implementation opens what Attesto encrypts to its keys", %{directory: directory} do
    for {alg, enc} <- @cases do
      %{"jwk" => jwk} = node(directory, %{operation: "generate", alg: alg})
      assert {:ok, public} = HPKE.to_public(jwk)
      header = header(alg, enc)
      plaintext = <<0, 255, "Attesto to hpke ", alg::binary, 10>>

      assert {:ok, compact} = HPKE.encrypt(public, plaintext, header, @opts)
      result = node(directory, %{operation: "decrypt", jwk: jwk, compact: compact})
      assert result["plaintext"] == JWS.encode64(plaintext)
      assert Map.take(result["header"], Map.keys(header)) == header

      # Attesto accepts the foreign private key only if it derives the same
      # public key from the seed.
      if HPKE.supported?(alg, :decrypt) do
        assert {:ok, ^plaintext, _header} = HPKE.decrypt(jwk, compact, @opts)
      end
    end
  end

  @tag :hpke_open
  test "Attesto opens what the independent implementation encrypts to its keys", %{directory: directory} do
    for {alg, enc} <- @cases do
      assert {:ok, jwk} = HPKE.generate_key(alg, @opts)
      assert {:ok, public} = HPKE.to_public(jwk)
      header = header(alg, enc)
      plaintext = <<0, 255, "hpke to Attesto ", alg::binary, 10>>

      %{"compact" => compact} =
        node(directory, %{operation: "encrypt", jwk: public, header: header, plaintext: JWS.encode64(plaintext)})

      assert {:ok, ^plaintext, decoded} = HPKE.decrypt(jwk, compact, @opts)
      assert Map.take(decoded, Map.keys(header)) == header

      # And the independent implementation opens its own output with the
      # private key Attesto generated.
      result = node(directory, %{operation: "decrypt", jwk: jwk, compact: compact})
      assert result["plaintext"] == JWS.encode64(plaintext)
    end
  end

  defp header(alg, nil), do: %{"alg" => alg, "kid" => "interop"}
  defp header(alg, enc), do: %{"alg" => alg, "enc" => enc, "kid" => "interop"}

  defp node(directory, request) do
    path = Path.join(directory, "request-#{System.unique_integer([:positive])}.json")
    File.write!(path, JSON.encode!(request))
    assert {output, 0} = System.cmd(@node, ["--no-warnings", @script, path], cd: NodeBridge.js_dir())
    JSON.decode!(output)
  end
end
