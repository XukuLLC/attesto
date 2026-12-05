defmodule Attesto.X509MlDsaTest do
  use ExUnit.Case, async: true

  alias Attesto.{MLDSA, X509}
  alias Attesto.Test.MldsaFixtures

  require Record

  @records Record.extract_all(from_lib: "public_key/include/public_key.hrl")
  Record.defrecordp(:certificate, :Certificate, @records[:Certificate])
  Record.defrecordp(:otp_certificate, :OTPCertificate, @records[:OTPCertificate])
  Record.defrecordp(:otp_tbs, :OTPTBSCertificate, @records[:OTPTBSCertificate])
  Record.defrecordp(:otp_spki, :OTPSubjectPublicKeyInfo, @records[:OTPSubjectPublicKeyInfo])

  @fixture_dir Path.expand("../fixtures/x509_mldsa", __DIR__)
  @manifest @fixture_dir |> Path.join("manifest.json") |> File.read!() |> JSON.decode!()

  @algorithms [
    {"ML-DSA-44", {2, 16, 840, 1, 101, 3, 4, 3, 17}, 1312, 2420},
    {"ML-DSA-65", {2, 16, 840, 1, 101, 3, 4, 3, 18}, 1952, 3309},
    {"ML-DSA-87", {2, 16, 840, 1, 101, 3, 4, 3, 19}, 2592, 4627}
  ]

  setup_all do
    fixtures =
      Map.new(@algorithms, fn {jose_alg, oid, pub_bytes, sig_bytes} ->
        entry = Map.fetch!(@manifest, jose_alg)
        files = Map.fetch!(entry, "files")

        {jose_alg,
         %{
           alg: jose_alg,
           oid: oid,
           public_key_bytes: pub_bytes,
           signature_bytes: sig_bytes,
           leaf_public_key_b64url: Map.fetch!(entry, "leaf_public_key_b64url"),
           leaf_public_key: Base.url_decode64!(Map.fetch!(entry, "leaf_public_key_b64url"), padding: false),
           root: read_der!(files["root"]),
           leaf: read_der!(files["leaf"]),
           spki_null_params: read_der!(files["spki_null_params"]),
           signature_null_params: read_der!(files["signature_null_params"]),
           short_key: read_der!(files["short_key"]),
           long_key: read_der!(files["long_key"]),
           key_agreement: read_der!(files["key_agreement"])
         }}
      end)

    %{fixtures: fixtures}
  end

  test "capable runtimes expose all RFC 9881 ML-DSA algorithms without skipping" do
    MldsaFixtures.assert_runtime_capability!()
  end

  test "validates static RFC 9881 ML-DSA-44, ML-DSA-65, and ML-DSA-87 paths independent of key generation", %{
    fixtures: fixtures
  } do
    MldsaFixtures.assert_runtime_capability!()

    for {jose_alg, oid, public_key_bytes, _signature_bytes} <- @algorithms do
      fixture = fixtures[jose_alg]
      assert byte_size(fixture.leaf_public_key) == public_key_bytes

      # Opt-out default always rejects ML-DSA paths on every runtime.
      assert {:error, :untrusted_certificate} =
               X509.verify([fixture.leaf], trusted_certificates: [fixture.root])

      if MLDSA.supported?(jose_alg) do
        cert = :public_key.pkix_decode_cert(fixture.leaf, :otp)
        tbs = otp_certificate(cert, :tbsCertificate)
        spki = otp_tbs(tbs, :subjectPublicKeyInfo)

        assert {:PublicKeyAlgorithm, ^oid, :asn1_NOVALUE} = otp_spki(spki, :algorithm)
        assert {:SignatureAlgorithm, ^oid, :asn1_NOVALUE} = otp_tbs(tbs, :signature)
        assert {:SignatureAlgorithm, ^oid, :asn1_NOVALUE} = otp_certificate(cert, :signatureAlgorithm)
        assert X509.valid_trust_anchors?([fixture.root])

        assert {:ok,
                %{
                  public_key: %{
                    "kty" => "AKP",
                    "alg" => ^jose_alg,
                    "pub" => encoded_public_key
                  },
                  trust_anchor: trust_anchor
                }} = X509.verify([fixture.leaf], options(fixture.root))

        assert encoded_public_key == fixture.leaf_public_key_b64url
        assert Base.url_decode64!(encoded_public_key, padding: false) == fixture.leaf_public_key
        assert trust_anchor == fixture.root
      else
        assert {:error, :untrusted_certificate} = X509.verify([fixture.leaf], options(fixture.root))
      end
    end
  end

  test "requires absent ML-DSA parameters in the SPKI and both signature identifiers", %{
    fixtures: fixtures
  } do
    for {jose_alg, _oid, _pub_bytes, _sig_bytes} <- @algorithms do
      fixture = fixtures[jose_alg]

      for invalid <- [fixture.spki_null_params, fixture.signature_null_params] do
        refute X509.valid_trust_anchors?([invalid])
        assert {:error, :untrusted_certificate} = X509.verify([invalid], options(fixture.root))
      end
    end
  end

  test "requires exact RFC 9881 public-key and signature sizes", %{fixtures: fixtures} do
    for {jose_alg, _oid, _pub_bytes, signature_bytes} <- @algorithms do
      fixture = fixtures[jose_alg]

      for invalid <- [fixture.short_key, fixture.long_key] do
        refute X509.valid_trust_anchors?([invalid])
        assert {:error, :untrusted_certificate} = X509.verify([invalid], options(fixture.root))
      end

      assert signature_bytes == byte_size(certificate(:public_key.pkix_decode_cert(fixture.leaf, :plain), :signature))

      truncated_signature = resize_signature(fixture.leaf, signature_bytes - 1)
      refute X509.valid_trust_anchors?([truncated_signature])
      assert {:error, :untrusted_certificate} = X509.verify([truncated_signature], options(fixture.root))
    end
  end

  test "rejects ML-DSA key usages that RFC 9881 reserves for key establishment", %{fixtures: fixtures} do
    for {jose_alg, _oid, _pub_bytes, _sig_bytes} <- @algorithms do
      fixture = fixtures[jose_alg]

      refute X509.valid_trust_anchors?([fixture.key_agreement])
      assert {:error, :untrusted_certificate} = X509.verify([fixture.key_agreement], options(fixture.root))
    end
  end

  test "an unrelated static ML-DSA anchor does not require opt-in for a classical path", %{fixtures: fixtures} do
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
               trusted_certificates: [fixtures["ML-DSA-44"].root, classical_root.cert]
             )

    assert trust_anchor == classical_root.cert
  end

  defp options(root_der), do: [trusted_certificates: [root_der], post_quantum: true]
  defp read_der!(name), do: @fixture_dir |> Path.join(name) |> File.read!()

  defp resize_signature(leaf, size) do
    cert = :public_key.pkix_decode_cert(leaf, :plain)
    signature = certificate(cert, :signature)
    :public_key.der_encode(:Certificate, certificate(cert, signature: binary_part(signature, 0, size)))
  end
end
