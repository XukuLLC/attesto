defmodule Attesto.Test.FetchRfc10073Fixtures do
  @moduledoc false

  require Record

  @records Record.extract_all(from_lib: "public_key/include/public_key.hrl")
  Record.defrecordp(:certificate, :Certificate, @records[:Certificate])
  Record.defrecordp(:tbs_certificate, :TBSCertificate, @records[:TBSCertificate])

  @source_url ~c"https://raw.githubusercontent.com/lamps-wg/draft-composite-sigs/f0627ab/src/testvectors.json"
  @source_sha256 "a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0"
  @validity {:Validity, {:utcTime, ~c"250101000000Z"}, {:generalTime, ~c"20991231235959Z"}}

  def run!([output_directory]) do
    prepare_output_directory!(output_directory)
    {body, 0} = System.cmd("curl", ["-fsSL", List.to_string(@source_url)])

    assert_source_hash!(body)
    vectors = JSON.decode!(body)

    certificates =
      vectors
      |> Map.fetch!("tests")
      |> Enum.filter(&String.starts_with?(&1["tcId"], "id-MLDSA"))
      |> Map.new(fn vector ->
        name = Map.fetch!(vector, "tcId")
        der = vector |> Map.fetch!("x5c") |> Base.decode64!()
        filename = filename(name)
        File.write!(Path.join(output_directory, filename), der)

        {name,
         %{
           "file" => filename,
           "sha256" => sha256(der),
           "source_commit" => "f0627ab",
           "source_sha256" => @source_sha256
         }}
      end)

    integration = write_classical_leaf!(output_directory)

    signature_vector =
      vectors["tests"]
      |> Enum.find(&(&1["tcId"] == "id-MLDSA65-ECDSA-P256-SHA512"))
      |> Map.take(["tcId", "pk", "s", "sWithContext"])
      |> Map.put("ctx", Map.fetch!(vectors, "ctx"))

    manifest = %{
      "message" => Map.fetch!(vectors, "m"),
      "source" => List.to_string(@source_url),
      "source_sha256" => @source_sha256,
      "integration" => integration,
      "signature_vector" => signature_vector,
      "certificates" => certificates
    }

    File.write!(Path.join(output_directory, "manifest.json"), JSON.encode!(manifest) <> "\n")

    checksums =
      certificates
      |> Map.values()
      |> Enum.map_join("\n", fn entry -> "#{entry["sha256"]}  #{entry["file"]}" end)

    checksums =
      checksums <>
        "\n#{integration["root_sha256"]}  #{integration["root_file"]}" <>
        "\n#{integration["sha256"]}  #{integration["file"]}"

    File.write!(Path.join(output_directory, "SHA256SUMS"), checksums <> "\n")
  end

  def run!(["--", output_directory]), do: run!([output_directory])

  def run!(_arguments) do
    raise "usage: MIX_ENV=test mix run test/support/fetch_rfc10073_fixtures.exs -- OUTPUT_DIRECTORY"
  end

  defp prepare_output_directory!(directory) do
    case File.ls(directory) do
      {:ok, []} -> :ok
      {:ok, _files} -> raise "refusing to overwrite non-empty output directory #{directory}"
      {:error, :enoent} -> File.mkdir_p!(directory)
      {:error, reason} -> raise File.Error, reason: reason, action: "list directory", path: directory
    end
  end

  defp assert_source_hash!(body) do
    actual = sha256(body)
    if actual != @source_sha256, do: raise("RFC 10073 vector source digest mismatch: #{actual}")
  end

  defp write_classical_leaf!(output_directory) do
    mldsa_seed = :crypto.hash(:sha256, "Attesto RFC 10073 integration ML-DSA-65 fixture seed")
    ed25519_seed = :crypto.hash(:sha256, "Attesto RFC 10073 integration Ed25519 fixture seed")
    leaf_seed = :crypto.hash(:sha256, "Attesto RFC 10073 integration P-256 leaf fixture seed")
    mldsa_public = openssl_mldsa_public!(mldsa_seed)
    {ed25519_public, ed25519_private} = :crypto.generate_key(:eddsa, :ed25519, ed25519_seed)
    {leaf_public, _leaf_private} = :crypto.generate_key(:ecdh, :secp256r1, leaf_seed)
    composite_public = mldsa_public <> ed25519_public

    donor_root =
      :public_key.pkix_test_root_cert(~c"RFC 10073 fixture donor",
        key: {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}},
        digest: :sha256
      )

    donor =
      :public_key.pkix_test_data(%{
        root: donor_root,
        intermediates: [],
        peer: [key: {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}}, digest: :sha256]
      })[:cert]

    donor_root_tbs = donor_root.cert |> :public_key.pkix_decode_cert(:plain) |> certificate(:tbsCertificate)
    donor_tbs = donor |> :public_key.pkix_decode_cert(:plain) |> certificate(:tbsCertificate)
    oid = {1, 3, 6, 1, 5, 5, 7, 6, 48}
    algorithm = {:AlgorithmIdentifier, oid, :asn1_NOVALUE}

    integration_root_tbs =
      tbs_certificate(donor_root_tbs,
        serialNumber: 10_072,
        validity: @validity,
        signature: {:TBSCertificate_signature, oid, :asn1_NOVALUE},
        subjectPublicKeyInfo: {:SubjectPublicKeyInfo, algorithm, composite_public}
      )

    integration_root = composite_certificate(integration_root_tbs, oid, mldsa_seed, ed25519_private)
    root_filename = "mldsa65-ed25519-sha512-integration-root.der"
    File.write!(Path.join(output_directory, root_filename), integration_root)

    leaf_tbs =
      tbs_certificate(donor_tbs,
        serialNumber: 10_073,
        signature: {:TBSCertificate_signature, oid, :asn1_NOVALUE},
        issuer: tbs_certificate(integration_root_tbs, :subject),
        validity: tbs_certificate(integration_root_tbs, :validity),
        subjectPublicKeyInfo:
          {:SubjectPublicKeyInfo,
           {:AlgorithmIdentifier, {1, 2, 840, 10_045, 2, 1}, {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}}}, leaf_public}
      )

    leaf = composite_certificate(leaf_tbs, oid, mldsa_seed, ed25519_private)

    filename = "mldsa65-ed25519-sha512-classical-leaf.der"
    File.write!(Path.join(output_directory, filename), leaf)

    %{
      "algorithm" => "id-MLDSA65-Ed25519-SHA512",
      "file" => filename,
      "not_after" => "2099-12-31T23:59:59Z",
      "not_before" => "2025-01-01T00:00:00Z",
      "root_file" => root_filename,
      "root_sha256" => sha256(integration_root),
      "sha256" => sha256(leaf)
    }
  end

  defp composite_certificate(tbs, oid, mldsa_seed, ed25519_private) do
    tbs_der = :public_key.der_encode(:TBSCertificate, tbs)
    label = "COMPSIG-MLDSA65-Ed25519-SHA512"
    message = "CompositeAlgorithmSignatures2025" <> label <> <<0>> <> :crypto.hash(:sha512, tbs_der)
    mldsa_signature = openssl_mldsa_sign!(mldsa_seed, label, message)
    traditional_signature = :crypto.sign(:eddsa, :none, message, [ed25519_private, :ed25519])

    certificate(
      tbsCertificate: tbs,
      signatureAlgorithm: {:Certificate_algorithmIdentifier, oid, :asn1_NOVALUE},
      signature: mldsa_signature <> traditional_signature
    )
    |> then(&:public_key.der_encode(:Certificate, &1))
  end

  defp openssl_mldsa_public!(seed) do
    suffix = 12 |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false)
    directory = Path.join(System.tmp_dir!(), "attesto-rfc10073-public-" <> suffix)
    File.mkdir!(directory)
    File.chmod!(directory, 0o700)

    try do
      private_path = Path.join(directory, "private.der")
      public_path = Path.join(directory, "public.der")
      write_mldsa_private!(private_path, seed)

      {_output, 0} =
        System.cmd("openssl", [
          "pkey",
          "-in",
          private_path,
          "-inform",
          "DER",
          "-pubout",
          "-outform",
          "DER",
          "-out",
          public_path
        ])

      {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, {2, 16, 840, 1, 101, 3, 4, 3, 18}, :asn1_NOVALUE}, public_key} =
        public_path |> File.read!() |> then(&:public_key.der_decode(:SubjectPublicKeyInfo, &1))

      true = byte_size(public_key) == 1952
      public_key
    after
      File.rm_rf!(directory)
    end
  end

  defp openssl_mldsa_sign!(seed, label, message) do
    suffix = 12 |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false)
    directory = Path.join(System.tmp_dir!(), "attesto-rfc10073-fixture-" <> suffix)
    File.mkdir!(directory)
    File.chmod!(directory, 0o700)

    try do
      private_path = Path.join(directory, "private.der")
      message_path = Path.join(directory, "message.bin")
      signature_path = Path.join(directory, "signature.bin")

      write_mldsa_private!(private_path, seed)
      File.write!(message_path, message)

      {_output, 0} =
        System.cmd("openssl", [
          "pkeyutl",
          "-sign",
          "-inkey",
          private_path,
          "-keyform",
          "DER",
          "-rawin",
          "-in",
          message_path,
          "-out",
          signature_path,
          "-pkeyopt",
          "context-string:" <> label,
          "-pkeyopt",
          "deterministic:1"
        ])

      File.read!(signature_path)
    after
      File.rm_rf!(directory)
    end
  end

  defp write_mldsa_private!(path, seed) do
    private_entry =
      :public_key.pem_entry_encode(:PrivateKeyInfo, {:"ML-DSAPrivateKey", :mldsa65, seed, ""})

    {:PrivateKeyInfo, private_der, :not_encrypted} = private_entry
    {:ok, private_file} = File.open(path, [:write, :binary, :exclusive])

    try do
      File.chmod!(path, 0o600)
      IO.binwrite(private_file, private_der)
    after
      File.close(private_file)
    end
  end

  defp filename(name) do
    name
    |> String.replace_prefix("id-", "")
    |> String.replace(~r/[^A-Za-z0-9]+/, "-")
    |> String.downcase()
    |> Kernel.<>(".der")
  end

  defp sha256(data), do: data |> then(&:crypto.hash(:sha256, &1)) |> Base.encode16(case: :lower)
end

Attesto.Test.FetchRfc10073Fixtures.run!(System.argv())
