defmodule Attesto.X509CompositeMLDSATest do
  use ExUnit.Case, async: false

  alias Attesto.Test.MldsaFixtures
  alias Attesto.X509
  alias Attesto.X509.CompositeMLDSA

  require Record

  @records Record.extract_all(from_lib: "public_key/include/public_key.hrl")
  Record.defrecordp(:certificate, :Certificate, @records[:Certificate])
  Record.defrecordp(:tbs_certificate, :TBSCertificate, @records[:TBSCertificate])
  Record.defrecordp(:subject_public_key_info, :SubjectPublicKeyInfo, @records[:SubjectPublicKeyInfo])

  @fixture_dir Path.expand("../fixtures/x509_composite_mldsa", __DIR__)
  @manifest @fixture_dir |> Path.join("manifest.json") |> File.read!() |> JSON.decode!()
  @oid45 {1, 3, 6, 1, 5, 5, 7, 6, 45}
  @integration_validity {:Validity, {:utcTime, ~c"250101000000Z"}, {:generalTime, ~c"20991231235959Z"}}
  @openssl MldsaFixtures.openssl_mldsa_executable()
  @runtime_mldsa65 MldsaFixtures.runtime_expected_to_support_mldsa?()
  @openssl_skip_reason if(is_nil(@openssl) and not MldsaFixtures.require_mldsa?(),
                         do: "requires an OpenSSL CLI with ML-DSA and context-string support",
                         else: false
                       )

  setup_all do
    MldsaFixtures.assert_runtime_capability!()
  end

  test "recognizes all 18 RFC 10073 Appendix E certificates" do
    assert map_size(@manifest["certificates"]) == 18

    for {name, entry} <- @manifest["certificates"] do
      der = read_fixture!(entry["file"])
      assert digest(der) == entry["sha256"], name
      assert X509.valid_trust_anchors?([der]), name
    end
  end

  @tag skip: @openssl_skip_reason
  test "verifies all 18 RFC 10073 Appendix E certificates" do
    for {_name, entry} <- @manifest["certificates"] do
      der = read_fixture!(entry["file"])
      assert {:ok, _surrogate_anchor, [], verified} = CompositeMLDSA.validate_path(der, [], @openssl)
      assert MapSet.size(verified) == 1

      # RFC 10073 has no JOSE composite-key representation. Path validation
      # succeeds, but a composite end-entity key is never reduced to one JWK.
      assert {:error, :untrusted_certificate} =
               X509.verify([der], trusted_certificates: [der], post_quantum: true, openssl: @openssl)
    end
  end

  @tag skip: @openssl_skip_reason
  test "matches RFC message signatures with empty and non-empty contexts" do
    vector = @manifest["signature_vector"]
    message = Base.decode64!(@manifest["message"])
    public_key = Base.decode64!(vector["pk"])
    signature = Base.decode64!(vector["s"])
    context = Base.decode64!(vector["ctx"])
    contextual_signature = Base.decode64!(vector["sWithContext"])

    assert CompositeMLDSA.verify(@oid45, message, signature, public_key, "", @openssl)
    assert CompositeMLDSA.verify(@oid45, message, contextual_signature, public_key, context, @openssl)

    refute CompositeMLDSA.verify(@oid45, message, signature, public_key, context, @openssl)
    refute CompositeMLDSA.verify(@oid45, message, contextual_signature, public_key, "", @openssl)

    # The OID selects the fixed label and component parameters. Substitution
    # cannot reinterpret a valid signature under another composite algorithm.
    refute CompositeMLDSA.verify({1, 3, 6, 1, 5, 5, 7, 6, 40}, message, signature, public_key, "", @openssl)
    refute CompositeMLDSA.verify(@oid45, message, signature, public_key, "", "/missing/openssl")
  end

  @tag skip: @openssl_skip_reason
  test "returns a classical leaf JWK under a composite CA only after explicit opt-in" do
    integration = @manifest["integration"]
    root = read_fixture!(integration["root_file"])
    leaf = read_fixture!(integration["file"])

    assert digest(root) == integration["root_sha256"]
    assert digest(leaf) == integration["sha256"]
    assert integration["not_before"] == "2025-01-01T00:00:00Z"
    assert integration["not_after"] == "2099-12-31T23:59:59Z"

    root_spki = root |> decode() |> certificate(:tbsCertificate) |> tbs_certificate(:subjectPublicKeyInfo)
    integration_public = subject_public_key_info(root_spki, :subjectPublicKey)

    refute Enum.any?(@manifest["certificates"], fn {_name, entry} ->
             official_spki =
               entry["file"]
               |> read_fixture!()
               |> decode()
               |> certificate(:tbsCertificate)
               |> tbs_certificate(:subjectPublicKeyInfo)

             subject_public_key_info(official_spki, :subjectPublicKey) == integration_public
           end)

    for certificate_der <- [root, leaf] do
      tbs = certificate_der |> decode() |> certificate(:tbsCertificate)
      assert tbs_certificate(tbs, :validity) == @integration_validity
    end

    assert X509.valid_trust_anchors?([root])

    assert {:error, :untrusted_certificate} = X509.verify([leaf], trusted_certificates: [root])

    assert {:ok, %{public_key: %{"kty" => "EC", "crv" => "P-256"}, trust_anchor: ^root}} =
             X509.verify([leaf], trusted_certificates: [root], post_quantum: true, openssl: @openssl)

    assert {:error, :untrusted_certificate} =
             X509.verify([leaf],
               trusted_certificates: [root],
               post_quantum: true,
               openssl: "/missing/openssl"
             )
  end

  @tag skip: @openssl_skip_reason
  test "prefilters a non-issuer anchor before invoking OpenSSL" do
    wrong_anchor = read_fixture!(@manifest["integration"]["root_file"])
    correct_anchor = official_fixture!("id-MLDSA65-Ed25519-SHA512")
    directory = Path.join(System.tmp_dir!(), "attesto-openssl-test-#{System.unique_integer([:positive])}")
    wrapper = Path.join(directory, "openssl-wrapper")
    marker = Path.join(directory, "invocations")

    File.mkdir!(directory)

    try do
      quoted_openssl = String.replace(@openssl, "'", "'\"'\"'")
      quoted_marker = String.replace(marker, "'", "'\"'\"'")

      File.write!(
        wrapper,
        "#!/bin/sh\nprintf x >> '#{quoted_marker}'\nexec '#{quoted_openssl}' \"$@\"\n"
      )

      File.chmod!(wrapper, 0o700)

      assert {:error, :untrusted_certificate} =
               X509.verify([correct_anchor],
                 trusted_certificates: [wrong_anchor, correct_anchor],
                 post_quantum: true,
                 openssl: wrapper
               )

      # Only the matching self-signed anchor reaches composite verification.
      assert File.read!(marker) == "x"
    after
      File.rm_rf!(directory)
    end
  end

  @tag skip: @openssl_skip_reason
  test "requires both signature components and exact serialized lengths" do
    der = official_fixture!("id-MLDSA65-ECDSA-P256-SHA512")
    signature = certificate(decode(der), :signature)
    mldsa_invalid = replace_signature(der, flip(signature, 0))
    traditional_invalid = replace_signature(der, flip(signature, byte_size(signature) - 1))
    truncated = replace_signature(der, binary_part(signature, 0, byte_size(signature) - 1))

    for invalid <- [mldsa_invalid, traditional_invalid] do
      assert X509.valid_trust_anchors?([invalid])
      assert :error = CompositeMLDSA.validate_path(invalid, [], @openssl)
    end

    refute X509.valid_trust_anchors?([truncated])
    assert :error = CompositeMLDSA.validate_path(truncated, [], @openssl)
  end

  test "bounds OpenSSL verification by one deadline and an output cap" do
    der = official_fixture!("id-MLDSA65-RSA3072-PKCS15-SHA512")

    with_test_executable("sleep 2\nexit 0\n", fn executable ->
      started = System.monotonic_time(:millisecond)
      deadline = started + 50
      assert :error = CompositeMLDSA.validate_path(der, [], executable, deadline)
      assert System.monotonic_time(:millisecond) - started < 1_000
    end)

    with_test_executable("dd if=/dev/zero bs=20000 count=1 2>/dev/null\nexit 0\n", fn executable ->
      assert :error = CompositeMLDSA.validate_path(der, [], executable)
    end)
  end

  test "requires absent parameters, matching OIDs, and exact component key sizes" do
    der = official_fixture!("id-MLDSA65-ECDSA-P256-SHA512")
    cert = decode(der)
    tbs = certificate(cert, :tbsCertificate)
    spki = tbs_certificate(tbs, :subjectPublicKeyInfo)
    public_key = subject_public_key_info(spki, :subjectPublicKey)

    with_parameters = add_null_signature_parameters(der)
    with_key_parameters = add_null_spki_parameters(der)

    mismatched_oid =
      cert
      |> certificate(
        signatureAlgorithm:
          replace_algorithm(certificate(cert, :signatureAlgorithm), {1, 3, 6, 1, 5, 5, 7, 6, 46}, :asn1_NOVALUE)
      )
      |> encode()

    short_key =
      cert
      |> certificate(
        tbsCertificate:
          tbs_certificate(tbs,
            subjectPublicKeyInfo:
              subject_public_key_info(spki, subjectPublicKey: binary_part(public_key, 0, byte_size(public_key) - 1))
          )
      )
      |> encode()

    for invalid <- [with_parameters, with_key_parameters, mismatched_oid, short_key] do
      refute X509.valid_trust_anchors?([invalid])
      assert :error = CompositeMLDSA.validate_path(invalid, [], @openssl)
    end
  end

  test "normalizes self-issued distinguished names according to RFC 5280" do
    der = official_fixture!("id-MLDSA65-Ed25519-SHA512")
    cert = decode(der)
    tbs = certificate(cert, :tbsCertificate)

    {:rdnSequence, [[{:AttributeTypeAndValue, oid, encoded_value}] | rest]} = tbs_certificate(tbs, :issuer)

    differently_encoded_issuer =
      {:rdnSequence, [[{:AttributeTypeAndValue, oid, printable_string(encoded_value)}] | rest]}

    normalized =
      cert
      |> certificate(tbsCertificate: tbs_certificate(tbs, issuer: differently_encoded_issuer))
      |> encode()

    refute differently_encoded_issuer == tbs_certificate(tbs, :subject)
    assert {:ok, %{self_issued?: true}} = CompositeMLDSA.inspect_certificate(normalized)
  end

  test "rejects a byte-wide but sub-threshold RSA modulus" do
    der = official_fixture!("id-MLDSA44-RSA2048-PKCS15-SHA256")
    cert = decode(der)
    tbs = certificate(cert, :tbsCertificate)
    spki = tbs_certificate(tbs, :subjectPublicKeyInfo)
    <<mldsa_public::binary-size(1312), rsa_der::binary>> = subject_public_key_info(spki, :subjectPublicKey)
    {:RSAPublicKey, modulus, exponent} = :public_key.der_decode(:RSAPublicKey, rsa_der)
    sub_threshold = Bitwise.bsl(1, 2040) + rem(modulus, Bitwise.bsl(1, 2040))
    assert byte_size(:binary.encode_unsigned(sub_threshold)) == 256
    assert sub_threshold < Bitwise.bsl(1, 2047)
    weak_rsa = :public_key.der_encode(:RSAPublicKey, {:RSAPublicKey, sub_threshold, exponent})

    weak =
      cert
      |> certificate(
        tbsCertificate:
          tbs_certificate(tbs,
            subjectPublicKeyInfo: subject_public_key_info(spki, subjectPublicKey: mldsa_public <> weak_rsa)
          )
      )
      |> encode()

    refute X509.valid_trust_anchors?([weak])
    assert :error = CompositeMLDSA.validate_path(weak, [], @openssl)
  end

  if @runtime_mldsa65 do
    test "verifies a composite-subject certificate issued by a pure ML-DSA CA" do
      {root_public, root_private} = :public_key.generate_key(:mldsa65)

      root =
        :public_key.pkix_test_root_cert(~c"pure ML-DSA issuer",
          key: {:both, root_public, root_private},
          digest: :none
        )

      donor_root =
        :public_key.pkix_test_root_cert(~c"composite subject donor",
          key: {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}},
          digest: :sha256
        )

      donor =
        :public_key.pkix_test_data(%{
          root: donor_root,
          intermediates: [],
          peer: [
            key: {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}},
            digest: :sha256,
            extensions: [{:Extension, {2, 5, 29, 15}, true, [:digitalSignature]}]
          ]
        })[:cert]

      root_tbs = root.cert |> decode() |> certificate(:tbsCertificate)
      donor_tbs = donor |> decode() |> certificate(:tbsCertificate)
      composite_public = @manifest["signature_vector"]["pk"] |> Base.decode64!()
      mldsa65_oid = {2, 16, 840, 1, 101, 3, 4, 3, 18}

      child_tbs =
        tbs_certificate(donor_tbs,
          issuer: tbs_certificate(root_tbs, :subject),
          validity: tbs_certificate(root_tbs, :validity),
          signature: replace_algorithm(tbs_certificate(donor_tbs, :signature), mldsa65_oid, :asn1_NOVALUE),
          subjectPublicKeyInfo: {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @oid45, :asn1_NOVALUE}, composite_public}
        )

      tbs_der = :public_key.der_encode(:TBSCertificate, child_tbs)
      signature = :public_key.sign(tbs_der, :none, root_private)

      child =
        certificate(
          tbsCertificate: child_tbs,
          signatureAlgorithm:
            replace_algorithm(certificate(decode(donor), :signatureAlgorithm), mldsa65_oid, :asn1_NOVALUE),
          signature: signature
        )
        |> encode()

      assert X509.valid_trust_anchors?([root.cert])
      assert X509.valid_trust_anchors?([child])

      assert {:ok, _surrogate_root, [_surrogate_child], verified} =
               CompositeMLDSA.validate_path(root.cert, [child], "openssl")

      assert MapSet.size(verified) == 1

      invalid_child = replace_signature(child, flip(signature, 0))
      assert :error = CompositeMLDSA.validate_path(root.cert, [invalid_child], "openssl")
    end
  else
    @tag skip: "requires OTP with ML-DSA public-key support"
    test "verifies a composite-subject certificate issued by a pure ML-DSA CA", do: :ok
  end

  test "does not accept a composite component as a standalone issuer key" do
    integration = @manifest["integration"]
    root = read_fixture!(integration["root_file"])
    leaf = read_fixture!(integration["file"])
    cert = decode(leaf)
    tbs = certificate(cert, :tbsCertificate)

    standalone_component_signature =
      cert
      |> certificate(
        tbsCertificate:
          tbs_certificate(tbs,
            signature:
              replace_algorithm(
                tbs_certificate(tbs, :signature),
                {1, 2, 840, 113_549, 1, 1, 11},
                :asn1_NOVALUE
              )
          ),
        signatureAlgorithm:
          replace_algorithm(
            certificate(cert, :signatureAlgorithm),
            {1, 2, 840, 113_549, 1, 1, 11},
            :asn1_NOVALUE
          )
      )
      |> encode()

    assert :error = CompositeMLDSA.validate_path(root, [standalone_component_signature], @openssl)

    assert {:error, :untrusted_certificate} =
             X509.verify([standalone_component_signature], trusted_certificates: [root], post_quantum: true)
  end

  test "fixture manifest pins every DER file" do
    expected =
      @manifest["certificates"]
      |> Map.values()
      |> Enum.map(&{&1["sha256"], &1["file"]})
      |> Kernel.++([
        {@manifest["integration"]["root_sha256"], @manifest["integration"]["root_file"]},
        {@manifest["integration"]["sha256"], @manifest["integration"]["file"]}
      ])
      |> Enum.sort()

    actual =
      @fixture_dir
      |> Path.join("SHA256SUMS")
      |> File.read!()
      |> String.split("\n", trim: true)
      |> Enum.map(fn line ->
        [hash, filename] = String.split(line, "  ", parts: 2)
        {hash, filename}
      end)
      |> Enum.sort()

    assert actual == expected
    assert File.regular?(Path.join(@fixture_dir, "README.md"))
    assert File.regular?(Path.expand("../support/fetch_rfc10073_fixtures.exs", __DIR__))
  end

  defp official_fixture!(name), do: read_fixture!(@manifest["certificates"][name]["file"])
  defp read_fixture!(filename), do: @fixture_dir |> Path.join(filename) |> File.read!()
  defp decode(der), do: :public_key.pkix_decode_cert(der, :plain)
  defp encode(cert), do: :public_key.der_encode(:Certificate, cert)
  defp replace_algorithm({tag, _oid, _parameters}, oid, parameters), do: {tag, oid, parameters}

  defp printable_string({:utf8String, value}), do: {:printableString, String.to_charlist(value)}

  defp printable_string(<<12, length, value::binary-size(length)>>) when length < 128, do: <<19, length, value::binary>>

  defp with_test_executable(body, callback) do
    directory = Path.join(System.tmp_dir!(), "attesto-executable-test-#{System.unique_integer([:positive])}")
    executable = Path.join(directory, "runner")
    File.mkdir!(directory)

    try do
      File.write!(executable, "#!/bin/sh\n" <> body)
      File.chmod!(executable, 0o700)
      callback.(executable)
    after
      File.rm_rf!(directory)
    end
  end

  defp replace_signature(der, signature) do
    der |> decode() |> certificate(signature: signature) |> encode()
  end

  defp flip(binary, offset) do
    <<prefix::binary-size(^offset), byte, suffix::binary>> = binary
    prefix <> <<Bitwise.bxor(byte, 1)>> <> suffix
  end

  defp add_null_signature_parameters(der) do
    {0x30, certificate_body, ""} = tlv(der)
    {0x30, tbs_body, certificate_tail} = tlv(certificate_body)
    {tbs_prefix, tbs_algorithm_and_rest} = take_fields(tbs_body, 2, "")
    {0x30, tbs_algorithm, tbs_rest} = tlv(tbs_algorithm_and_rest)
    encoded_tbs = encode_tlv(0x30, tbs_prefix <> encode_tlv(0x30, tbs_algorithm <> <<5, 0>>) <> tbs_rest)
    {0x30, outer_algorithm, signature} = tlv(certificate_tail)
    encode_tlv(0x30, encoded_tbs <> encode_tlv(0x30, outer_algorithm <> <<5, 0>>) <> signature)
  end

  defp add_null_spki_parameters(der) do
    {0x30, certificate_body, ""} = tlv(der)
    {0x30, tbs_body, certificate_tail} = tlv(certificate_body)
    {tbs_prefix, spki_and_rest} = take_fields(tbs_body, 6, "")
    {0x30, spki_body, tbs_rest} = tlv(spki_and_rest)
    {0x30, key_algorithm, subject_public_key} = tlv(spki_body)
    encoded_algorithm = encode_tlv(0x30, key_algorithm <> <<5, 0>>)
    encoded_spki = encode_tlv(0x30, encoded_algorithm <> subject_public_key)
    encoded_tbs = encode_tlv(0x30, tbs_prefix <> encoded_spki <> tbs_rest)
    encode_tlv(0x30, encoded_tbs <> certificate_tail)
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

  defp digest(data), do: data |> then(&:crypto.hash(:sha256, &1)) |> Base.encode16(case: :lower)
end
