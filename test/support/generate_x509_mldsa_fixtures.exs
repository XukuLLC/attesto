defmodule Attesto.Test.GenerateX509MldsaFixtures do
  @moduledoc false

  alias Attesto.X509

  require Record

  @records Record.extract_all(from_lib: "public_key/include/public_key.hrl")
  Record.defrecordp(:certificate, :OTPCertificate, @records[:OTPCertificate])
  Record.defrecordp(:tbs, :OTPTBSCertificate, @records[:OTPTBSCertificate])
  Record.defrecordp(:spki, :OTPSubjectPublicKeyInfo, @records[:OTPSubjectPublicKeyInfo])
  Record.defrecordp(:extension, :Extension, @records[:Extension])

  @key_usage_oid {2, 5, 29, 15}
  @validity {:Validity, {:utcTime, ~c"250101000000Z"}, {:generalTime, ~c"20991231235959Z"}}
  @parameter_sets [
    {"ML-DSA-44", :mldsa44, 1312, 2420, "mldsa44"},
    {"ML-DSA-65", :mldsa65, 1952, 3309, "mldsa65"},
    {"ML-DSA-87", :mldsa87, 2592, 4627, "mldsa87"}
  ]

  def run!([output_directory]) do
    prepare_output_directory!(output_directory)

    manifest =
      @parameter_sets
      |> Enum.with_index()
      |> Map.new(fn {{jose_alg, otp_alg, public_bytes, signature_bytes, prefix}, index} ->
        {root, leaf, leaf_public} = certificate_pair(jose_alg, otp_alg, index * 2 + 1)
        files = write_fixture_set!(output_directory, prefix, root, leaf)

        {jose_alg,
         %{
           "files" => files,
           "leaf_public_key_b64url" => Base.url_encode64(leaf_public, padding: false),
           "not_after" => "2099-12-31T23:59:59Z",
           "not_before" => "2025-01-01T00:00:00Z",
           "otp_algorithm" => Atom.to_string(otp_alg),
           "public_key_bytes" => public_bytes,
           "signature_bytes" => signature_bytes
         }}
      end)

    File.write!(Path.join(output_directory, "manifest.json"), JSON.encode!(manifest) <> "\n")
    write_checksums!(output_directory, manifest)
  end

  def run!(["--", output_directory]), do: run!([output_directory])

  def run!(_arguments) do
    raise "usage: MIX_ENV=test mix run test/support/generate_x509_mldsa_fixtures.exs -- OUTPUT_DIRECTORY"
  end

  defp prepare_output_directory!(directory) do
    case File.ls(directory) do
      {:ok, []} -> :ok
      {:ok, _files} -> raise "refusing to overwrite non-empty output directory #{directory}"
      {:error, :enoent} -> File.mkdir_p!(directory)
      {:error, reason} -> raise File.Error, reason: reason, action: "list directory", path: directory
    end
  end

  defp certificate_pair(jose_alg, otp_alg, root_serial) do
    {root_public, root_private} = :public_key.generate_key(otp_alg)

    generated_root =
      :public_key.pkix_test_root_cert(String.to_charlist("Attesto RFC 9881 #{jose_alg} Root"),
        key: {:both, root_public, root_private},
        digest: :none
      )

    root_tbs =
      generated_root.cert
      |> :public_key.pkix_decode_cert(:otp)
      |> certificate(:tbsCertificate)
      |> tbs(serialNumber: root_serial, validity: @validity)

    root = %{generated_root | cert: :public_key.pkix_sign(root_tbs, root_private), key: root_private}
    {leaf_public, leaf_private} = :public_key.generate_key(otp_alg)

    generated_leaf =
      :public_key.pkix_test_data(%{
        root: root,
        intermediates: [],
        peer: [
          key: {:both, leaf_public, leaf_private},
          digest: :none,
          extensions: [extension(extnID: @key_usage_oid, critical: false, extnValue: [:digitalSignature])]
        ]
      })[:cert]

    leaf_tbs =
      generated_leaf
      |> :public_key.pkix_decode_cert(:otp)
      |> certificate(:tbsCertificate)
      |> tbs(serialNumber: root_serial + 1, validity: @validity)

    leaf = :public_key.pkix_sign(leaf_tbs, root_private)
    {:"ML-DSAPublicKey", ^otp_alg, leaf_public_bytes} = leaf_public
    {root, leaf, leaf_public_bytes}
  end

  defp write_fixture_set!(directory, prefix, root, leaf) do
    fixtures = %{
      "root" => root.cert,
      "leaf" => leaf,
      "spki_null_params" => spki_with_null_parameters(leaf, root.key),
      "signature_null_params" => signature_with_null_parameters(leaf, root.key),
      "short_key" => resize_public_key(leaf, root.key, -1),
      "long_key" => resize_public_key(leaf, root.key, 1),
      "key_agreement" => replace_key_usage(leaf, root.key, [:digitalSignature, :keyAgreement])
    }

    validate_fixture_set!(fixtures)

    Map.new(fixtures, fn {kind, der} ->
      filename = "#{prefix}_#{kind}.der"
      File.write!(Path.join(directory, filename), der)
      {kind, filename}
    end)
  end

  defp validate_fixture_set!(%{"root" => root, "leaf" => leaf} = fixtures) do
    if !(X509.valid_trust_anchors?([root]) and
           match?({:ok, _verified}, X509.verify([leaf], trusted_certificates: [root], post_quantum: true))) do
      raise "generated ML-DSA root/leaf path did not validate"
    end

    fixtures
    |> Map.drop(["root", "leaf"])
    |> Enum.each(fn {kind, der} ->
      if X509.valid_trust_anchors?([der]) or
           X509.verify([der], trusted_certificates: [root], post_quantum: true) !=
             {:error, :untrusted_certificate} do
        raise "generated negative fixture #{kind} was unexpectedly accepted"
      end
    end)
  end

  defp spki_with_null_parameters(leaf, signer) do
    {0x30, cert, ""} = tlv(leaf)
    {0x30, tbs_body, certificate_tail} = tlv(cert)
    {prefix, spki_der} = take_fields(tbs_body, 6, "")
    {0x30, spki_body, extensions} = tlv(spki_der)
    {0x30, algorithm, key} = tlv(spki_body)
    subject_public_key = encode_tlv(0x30, encode_tlv(0x30, algorithm <> <<5, 0>>) <> key)
    encoded_tbs = encode_tlv(0x30, prefix <> subject_public_key <> extensions)
    resign_with_certificate_tail(encoded_tbs, certificate_tail, signer)
  end

  defp signature_with_null_parameters(leaf, signer) do
    {0x30, cert, ""} = tlv(leaf)
    {0x30, tbs_body, certificate_tail} = tlv(cert)
    {prefix, signature_and_rest} = take_fields(tbs_body, 2, "")
    {0x30, tbs_algorithm, tbs_rest} = tlv(signature_and_rest)
    encoded_tbs = encode_tlv(0x30, prefix <> encode_tlv(0x30, tbs_algorithm <> <<5, 0>>) <> tbs_rest)

    {0x30, outer_algorithm, _old_signature} = tlv(certificate_tail)
    resign_with_algorithm(encoded_tbs, encode_tlv(0x30, outer_algorithm <> <<5, 0>>), signer)
  end

  defp resize_public_key(leaf, signer, delta) do
    leaf_tbs = leaf |> :public_key.pkix_decode_cert(:otp) |> certificate(:tbsCertificate)
    subject_public_key = tbs(leaf_tbs, :subjectPublicKeyInfo)
    {:"ML-DSAPublicKey", otp_algorithm, public_key} = spki(subject_public_key, :subjectPublicKey)
    size = byte_size(public_key) + delta

    resized =
      if delta < 0,
        do: binary_part(public_key, 0, size),
        else: public_key <> :binary.copy(<<0>>, delta)

    subject_public_key = spki(subject_public_key, subjectPublicKey: {:"ML-DSAPublicKey", otp_algorithm, resized})
    leaf_tbs |> tbs(subjectPublicKeyInfo: subject_public_key) |> :public_key.pkix_sign(signer)
  end

  defp replace_key_usage(leaf, signer, usages) do
    leaf_tbs = leaf |> :public_key.pkix_decode_cert(:otp) |> certificate(:tbsCertificate)

    extensions =
      Enum.map(tbs(leaf_tbs, :extensions), fn
        extension(extnID: @key_usage_oid) = ext -> extension(ext, extnValue: usages)
        ext -> ext
      end)

    leaf_tbs |> tbs(extensions: extensions) |> :public_key.pkix_sign(signer)
  end

  defp resign_with_certificate_tail(encoded_tbs, certificate_tail, signer) do
    {0x30, outer_algorithm, _old_signature} = tlv(certificate_tail)
    resign_with_algorithm(encoded_tbs, encode_tlv(0x30, outer_algorithm), signer)
  end

  defp resign_with_algorithm(encoded_tbs, outer_algorithm, signer) do
    signature = :public_key.sign(encoded_tbs, :none, signer)
    encode_tlv(0x30, encoded_tbs <> outer_algorithm <> encode_tlv(0x03, <<0>> <> signature))
  end

  defp write_checksums!(directory, manifest) do
    lines =
      manifest
      |> Map.values()
      |> Enum.flat_map(&Map.fetch!(&1, "files"))
      |> Enum.map(fn {_kind, filename} ->
        digest = directory |> Path.join(filename) |> File.read!() |> then(&:crypto.hash(:sha256, &1))
        Base.encode16(digest, case: :lower) <> "  " <> filename
      end)
      |> Enum.sort()

    File.write!(Path.join(directory, "SHA256SUMS"), Enum.join(lines, "\n") <> "\n")
  end

  defp take_fields(rest, 0, prefix), do: {prefix, rest}

  defp take_fields(encoded, count, prefix) do
    {tag, value, rest} = tlv(encoded)
    take_fields(rest, count - 1, prefix <> encode_tlv(tag, value))
  end

  defp tlv(<<tag, length, rest::binary>>) when length < 128 do
    <<value::binary-size(^length), tail::binary>> = rest
    {tag, value, tail}
  end

  defp tlv(<<tag, length, rest::binary>>) do
    count = length - 128
    <<bytes::binary-size(^count), rest::binary>> = rest
    size = :binary.decode_unsigned(bytes)
    <<value::binary-size(^size), tail::binary>> = rest
    {tag, value, tail}
  end

  defp encode_tlv(tag, value) when byte_size(value) < 128, do: <<tag, byte_size(value)>> <> value

  defp encode_tlv(tag, value) do
    size = :binary.encode_unsigned(byte_size(value))
    <<tag, 128 + byte_size(size)>> <> size <> value
  end
end

Attesto.Test.GenerateX509MldsaFixtures.run!(System.argv())
