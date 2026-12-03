defmodule Attesto.X509MlDsaTest do
  use ExUnit.Case, async: false

  alias Attesto.X509

  require Record

  @records Record.extract_all(from_lib: "public_key/include/public_key.hrl")
  Record.defrecordp(:certificate, :Certificate, @records[:Certificate])
  Record.defrecordp(:otp_certificate, :OTPCertificate, @records[:OTPCertificate])
  Record.defrecordp(:otp_tbs, :OTPTBSCertificate, @records[:OTPTBSCertificate])
  Record.defrecordp(:otp_spki, :OTPSubjectPublicKeyInfo, @records[:OTPSubjectPublicKeyInfo])
  Record.defrecordp(:extension, :Extension, @records[:Extension])

  @key_usage_oid {2, 5, 29, 15}
  @algorithms [
    {:mldsa44, "ML-DSA-44", {2, 16, 840, 1, 101, 3, 4, 3, 17}, 1312, 2420},
    {:mldsa65, "ML-DSA-65", {2, 16, 840, 1, 101, 3, 4, 3, 18}, 1952, 3309},
    {:mldsa87, "ML-DSA-87", {2, 16, 840, 1, 101, 3, 4, 3, 19}, 2592, 4627}
  ]

  @mldsa_certificates_supported Enum.all?(@algorithms, fn {otp_algorithm, jose_algorithm, _, _, _} ->
                                  try do
                                    {public_key, private_key} = :public_key.generate_key(otp_algorithm)

                                    :public_key.pkix_test_root_cert(String.to_charlist(jose_algorithm <> " root"),
                                      key: {:both, public_key, private_key},
                                      digest: :none
                                    )

                                    true
                                  rescue
                                    _ -> false
                                  catch
                                    _, _ -> false
                                  end
                                end)

  if !@mldsa_certificates_supported do
    @moduletag skip: "OTP public_key and crypto backend do not support ML-DSA certificates"
  end

  setup_all do
    fixtures = Map.new(@algorithms, fn algorithm -> {elem(algorithm, 0), fixture(algorithm)} end)
    %{fixtures: fixtures}
  end

  test "accepts RFC 9881 ML-DSA-44, ML-DSA-65 and ML-DSA-87 paths", %{fixtures: fixtures} do
    for {otp_algorithm, jose_algorithm, oid, public_key_bytes, _signature_bytes} <- @algorithms do
      %{root: root, leaf: leaf, leaf_public_key: leaf_public_key} = fixtures[otp_algorithm]
      cert = :public_key.pkix_decode_cert(leaf, :otp)
      tbs = otp_certificate(cert, :tbsCertificate)
      spki = otp_tbs(tbs, :subjectPublicKeyInfo)

      assert byte_size(leaf_public_key) == public_key_bytes
      assert {:PublicKeyAlgorithm, ^oid, :asn1_NOVALUE} = otp_spki(spki, :algorithm)
      assert {:SignatureAlgorithm, ^oid, :asn1_NOVALUE} = otp_tbs(tbs, :signature)
      assert {:SignatureAlgorithm, ^oid, :asn1_NOVALUE} = otp_certificate(cert, :signatureAlgorithm)
      assert X509.valid_trust_anchors?([root.cert])

      assert {:error, :untrusted_certificate} =
               X509.verify([leaf], trusted_certificates: [root.cert])

      assert {:ok,
              %{
                public_key: %{
                  "kty" => "AKP",
                  "alg" => ^jose_algorithm,
                  "pub" => encoded_public_key
                }
              }} = X509.verify([leaf], options(root))

      assert Base.url_decode64!(encoded_public_key, padding: false) == leaf_public_key
    end
  end

  test "requires absent ML-DSA parameters in the SPKI and both signature identifiers", %{
    fixtures: fixtures
  } do
    for {otp_algorithm, _jose_algorithm, _oid, _public_key_bytes, _signature_bytes} <- @algorithms do
      %{root: root, leaf: leaf} = fixtures[otp_algorithm]

      for invalid <- [spki_with_null_parameters(leaf, root.key), signature_with_null_parameters(leaf, root.key)] do
        assert {:error, :untrusted_certificate} =
                 X509.verify([invalid], options(root))
      end
    end
  end

  test "requires the RFC 9881 public-key and signature sizes", %{fixtures: fixtures} do
    for {otp_algorithm, _jose_algorithm, _oid, public_key_bytes, signature_bytes} <- @algorithms do
      %{root: root, leaf: leaf} = fixtures[otp_algorithm]

      short_key = resize_public_key(leaf, root.key, public_key_bytes - 1)
      long_key = resize_public_key(leaf, root.key, public_key_bytes + 1)

      for invalid <- [short_key, long_key] do
        refute X509.valid_trust_anchors?([invalid])

        assert {:error, :untrusted_certificate} =
                 X509.verify([invalid], options(root))
      end

      assert signature_bytes == byte_size(certificate(:public_key.pkix_decode_cert(leaf, :plain), :signature))

      truncated_signature = resize_signature(leaf, signature_bytes - 1)

      refute X509.valid_trust_anchors?([truncated_signature])

      assert {:error, :untrusted_certificate} =
               X509.verify([truncated_signature], options(root))
    end
  end

  test "rejects ML-DSA key usages that RFC 9881 reserves for key establishment", %{fixtures: fixtures} do
    for {otp_algorithm, _jose_algorithm, _oid, _public_key_bytes, _signature_bytes} <- @algorithms do
      %{root: root, leaf: leaf} = fixtures[otp_algorithm]
      invalid = replace_key_usage(leaf, root.key, [:digitalSignature, :keyAgreement])

      assert {:error, :untrusted_certificate} =
               X509.verify([invalid], options(root))
    end
  end

  test "an unrelated ML-DSA anchor does not require opt-in for a classical path", %{fixtures: fixtures} do
    classical_root =
      :public_key.pkix_test_root_cert(~c"classical root",
        key: {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}},
        digest: :sha256
      )

    classical_leaf =
      :public_key.pkix_test_data(%{
        root: classical_root,
        intermediates: [],
        peer: [key: {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}}, digest: :sha256]
      })[:cert]

    assert {:ok, %{trust_anchor: trust_anchor}} =
             X509.verify([classical_leaf],
               trusted_certificates: [fixtures.mldsa44.root.cert, classical_root.cert]
             )

    assert trust_anchor == classical_root.cert
  end

  defp options(root), do: [trusted_certificates: [root.cert], post_quantum: true]

  defp fixture({otp_algorithm, jose_algorithm, _oid, _public_key_bytes, _signature_bytes}) do
    {root_public, root_private} = :public_key.generate_key(otp_algorithm)

    root =
      :public_key.pkix_test_root_cert(String.to_charlist(jose_algorithm <> " root"),
        key: {:both, root_public, root_private},
        digest: :none
      )

    {leaf_public, leaf_private} = :public_key.generate_key(otp_algorithm)

    leaf =
      :public_key.pkix_test_data(%{
        root: root,
        intermediates: [],
        peer: [
          key: {:both, leaf_public, leaf_private},
          digest: :none,
          extensions: [extension(extnID: @key_usage_oid, critical: false, extnValue: [:digitalSignature])]
        ]
      })[:cert]

    {:"ML-DSAPublicKey", ^otp_algorithm, public_key} = leaf_public
    %{root: root, leaf: leaf, leaf_public_key: public_key}
  end

  defp spki_with_null_parameters(leaf, signer) do
    {0x30, cert, ""} = tlv(leaf)
    {0x30, tbs_body, certificate_tail} = tlv(cert)
    {prefix, spki_der} = take_fields(tbs_body, 6, "")
    {0x30, spki_body, extensions} = tlv(spki_der)
    {0x30, algorithm, key} = tlv(spki_body)
    spki = encode_tlv(0x30, encode_tlv(0x30, algorithm <> <<5, 0>>) <> key)
    tbs = encode_tlv(0x30, prefix <> spki <> extensions)
    resign_with_certificate_tail(tbs, certificate_tail, signer)
  end

  defp signature_with_null_parameters(leaf, signer) do
    {0x30, cert, ""} = tlv(leaf)
    {0x30, tbs_body, certificate_tail} = tlv(cert)
    {prefix, tbs_signature_and_rest} = take_fields(tbs_body, 2, "")
    {0x30, tbs_algorithm, tbs_rest} = tlv(tbs_signature_and_rest)
    tbs = encode_tlv(0x30, prefix <> encode_tlv(0x30, tbs_algorithm <> <<5, 0>>) <> tbs_rest)

    {0x30, outer_algorithm, _old_signature} = tlv(certificate_tail)
    outer_algorithm = encode_tlv(0x30, outer_algorithm <> <<5, 0>>)
    resign_with_algorithm(tbs, outer_algorithm, signer)
  end

  defp resize_public_key(leaf, signer, size) do
    tbs = leaf |> :public_key.pkix_decode_cert(:otp) |> otp_certificate(:tbsCertificate)
    spki = otp_tbs(tbs, :subjectPublicKeyInfo)
    {:"ML-DSAPublicKey", otp_algorithm, public_key} = otp_spki(spki, :subjectPublicKey)

    resized =
      if size <= byte_size(public_key) do
        binary_part(public_key, 0, size)
      else
        public_key <> :binary.copy(<<0>>, size - byte_size(public_key))
      end

    spki = otp_spki(spki, subjectPublicKey: {:"ML-DSAPublicKey", otp_algorithm, resized})
    tbs |> otp_tbs(subjectPublicKeyInfo: spki) |> :public_key.pkix_sign(signer)
  end

  defp resize_signature(leaf, size) do
    cert = :public_key.pkix_decode_cert(leaf, :plain)
    signature = certificate(cert, :signature)
    :public_key.der_encode(:Certificate, certificate(cert, signature: binary_part(signature, 0, size)))
  end

  defp replace_key_usage(leaf, signer, usages) do
    tbs = leaf |> :public_key.pkix_decode_cert(:otp) |> otp_certificate(:tbsCertificate)

    extensions =
      Enum.map(otp_tbs(tbs, :extensions), fn
        extension(extnID: @key_usage_oid) = ext -> extension(ext, extnValue: usages)
        ext -> ext
      end)

    tbs |> otp_tbs(extensions: extensions) |> :public_key.pkix_sign(signer)
  end

  defp resign_with_certificate_tail(tbs, certificate_tail, signer) do
    {0x30, outer_algorithm, _old_signature} = tlv(certificate_tail)
    resign_with_algorithm(tbs, encode_tlv(0x30, outer_algorithm), signer)
  end

  defp resign_with_algorithm(tbs, outer_algorithm, signer) do
    signature = :public_key.sign(tbs, :none, signer)
    encode_tlv(0x30, tbs <> outer_algorithm <> encode_tlv(0x03, <<0>> <> signature))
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
