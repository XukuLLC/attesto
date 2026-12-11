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
  test "verifies the anchor link and traditional component before invoking OpenSSL" do
    integration = @manifest["integration"]
    attacker_ca = read_fixture!(integration["root_file"])
    attacker_leaf = read_fixture!(integration["file"])
    other_ca = official_fixture!("id-MLDSA65-Ed25519-SHA512")

    attacker_ca_subject = attacker_ca |> decode() |> certificate(:tbsCertificate) |> tbs_certificate(:subject)
    other_ca_cert = decode(other_ca)
    other_ca_tbs = certificate(other_ca_cert, :tbsCertificate)

    impersonated_anchor =
      other_ca_cert
      |> certificate(
        tbsCertificate: tbs_certificate(other_ca_tbs, issuer: attacker_ca_subject, subject: attacker_ca_subject)
      )
      |> encode()

    directory = Path.join(System.tmp_dir!(), "attesto-openssl-order-test-#{System.unique_integer([:positive])}")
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

      # Sanity check: the internal link [attacker_leaf, attacker_ca] is valid
      # under attacker_ca, and attacker_ca's issuer DN matches impersonated_anchor's
      # subject DN, but impersonated_anchor did not sign attacker_ca.
      assert {:ok, _} =
               X509.verify([attacker_leaf],
                 trusted_certificates: [attacker_ca],
                 post_quantum: true,
                 openssl: @openssl
               )

      assert {:error, :untrusted_certificate} =
               X509.verify([attacker_leaf, attacker_ca],
                 trusted_certificates: [impersonated_anchor],
                 post_quantum: true,
                 openssl: wrapper
               )

      refute File.exists?(marker)

      # Standalone CompositeMLDSA.verify/6 also checks the in-process traditional
      # signature before spawning OpenSSL for ML-DSA.
      vector = @manifest["signature_vector"]
      message = Base.decode64!(@manifest["message"])
      public_key = Base.decode64!(vector["pk"])
      signature = Base.decode64!(vector["s"])
      bad_traditional = flip(signature, byte_size(signature) - 1)

      refute CompositeMLDSA.verify(@oid45, message, bad_traditional, public_key, "", wrapper)
      refute File.exists?(marker)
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

  @tag skip: @openssl_skip_reason
  test "leaves a trap_exit caller mailbox empty after OpenSSL port runs" do
    der = official_fixture!("id-MLDSA65-RSA3072-PKCS15-SHA512")
    parent = self()

    worker =
      spawn(fn ->
        Process.flag(:trap_exit, true)

        assert {:ok, _anchor, [], _verified} = CompositeMLDSA.validate_path(der, [], @openssl)
        Process.sleep(10)
        assert Process.info(self(), :messages) == {:messages, []}

        with_test_executable("sleep 2\nexit 0\n", fn executable ->
          deadline = System.monotonic_time(:millisecond) + 50
          assert :error = CompositeMLDSA.validate_path(der, [], executable, deadline)
        end)

        Process.sleep(10)
        assert Process.info(self(), :messages) == {:messages, []}

        with_test_executable("dd if=/dev/zero bs=20000 count=1 2>/dev/null\nexit 0\n", fn executable ->
          assert :error = CompositeMLDSA.validate_path(der, [], executable)
        end)

        Process.sleep(10)
        assert Process.info(self(), :messages) == {:messages, []}

        if Attesto.MLDSA.supported?("ML-DSA-44") do
          assert {:ok, _jwk} = Attesto.MLDSA.generate_key("ML-DSA-44", openssl: @openssl)
          Process.sleep(10)
          assert Process.info(self(), :messages) == {:messages, []}
        end

        send(self(), {:keep, :sentinel})
        assert {:ok, _anchor, [], _verified} = CompositeMLDSA.validate_path(der, [], @openssl)
        Process.sleep(10)
        assert Process.info(self(), :messages) == {:messages, [{:keep, :sentinel}]}

        send(parent, {:worker_done, self()})
      end)

    ref = Process.monitor(worker)

    receive do
      {:worker_done, ^worker} ->
        Process.demonitor(ref, [:flush])

      {:DOWN, ^ref, :process, ^worker, reason} ->
        flunk("trap_exit worker failed: #{inspect(reason)}")
    after
      5_000 -> flunk("trap_exit worker timed out")
    end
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
      {root_public, root_private} = generate_mldsa65_keypair()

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

    @tag skip: @openssl_skip_reason
    test "refuses mismatched signature labels against issuer key family on composite classical path" do
      integration = @manifest["integration"]
      integration_root = read_fixture!(integration["root_file"])
      integration_leaf = read_fixture!(integration["file"])

      p256 = {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}}
      ed25519 = {1, 3, 101, 112}
      ed448 = {1, 3, 101, 113}
      mldsa44 = {2, 16, 840, 1, 101, 3, 4, 3, 17}
      mldsa65 = {2, 16, 840, 1, 101, 3, 4, 3, 18}
      rsa_sha256 = {1, 2, 840, 113_549, 1, 1, 11}
      ecdsa_sha256 = {1, 2, 840, 10_045, 4, 3, 2}
      ecdsa_sha384 = {1, 2, 840, 10_045, 4, 3, 3}

      {mldsa_pub, mldsa_priv} = generate_mldsa65_keypair()

      roots = %{
        mldsa65:
          :public_key.pkix_test_root_cert(~c"a6-1 ML-DSA-65 root",
            key: {:both, mldsa_pub, mldsa_priv},
            digest: :none
          ),
        ed25519:
          :public_key.pkix_test_root_cert(~c"a6-1 Ed25519 root",
            key: {:namedCurve, ed25519},
            digest: :none
          ),
        p256:
          :public_key.pkix_test_root_cert(~c"a6-1 P-256 root",
            key: p256,
            digest: :sha256
          )
      }

      sign = fn
        :mldsa65, data -> :public_key.sign(data, :none, mldsa_priv)
        :ed25519, data -> :public_key.sign(data, :none, roots.ed25519.key)
        :p256, data -> :public_key.sign(data, :sha256, roots.p256.key)
      end

      integration_cert = decode(integration_root)
      integration_tbs = certificate(integration_cert, :tbsCertificate)
      aki_oid = {2, 5, 29, 35}

      stripped_extensions =
        case tbs_certificate(integration_tbs, :extensions) do
          exts when is_list(exts) -> Enum.reject(exts, &(elem(&1, 1) == aki_oid))
          other -> other
        end

      build_intermediate = fn root_kind, label_oid, mode ->
        root_tbs = roots[root_kind].cert |> decode() |> certificate(:tbsCertificate)

        tbs =
          tbs_certificate(integration_tbs,
            issuer: tbs_certificate(root_tbs, :subject),
            signature: replace_algorithm(tbs_certificate(integration_tbs, :signature), label_oid, :asn1_NOVALUE),
            extensions: stripped_extensions
          )

        tbs_der = :public_key.der_encode(:TBSCertificate, tbs)
        to_sign = if mode == :digest_sha256, do: :crypto.hash(:sha256, tbs_der), else: tbs_der
        sig = sign.(root_kind, to_sign)

        integration_cert
        |> certificate(
          tbsCertificate: tbs,
          signatureAlgorithm:
            replace_algorithm(certificate(integration_cert, :signatureAlgorithm), label_oid, :asn1_NOVALUE),
          signature: sig
        )
        |> encode()
      end

      # Two controls: matching issuer key family and signature label are accepted.
      for {root_kind, label_oid} <- [{:mldsa65, mldsa65}, {:ed25519, ed25519}] do
        root = roots[root_kind].cert
        intermediate = build_intermediate.(root_kind, label_oid, :tbs)

        assert {:ok, _anchor, _path, _waived} =
                 CompositeMLDSA.validate_path(root, [integration_leaf, intermediate], @openssl)

        assert {:ok, %{public_key: %{"kty" => "EC", "crv" => "P-256"}}} =
                 X509.verify([integration_leaf, intermediate],
                   trusted_certificates: [root],
                   post_quantum: true,
                   openssl: @openssl
                 )
      end

      # Eight mismatched issuer-key / signature-label combinations are refused
      # before :public_key.verify/4 runs.
      mismatches = [
        {:mldsa65, ed25519, :tbs},
        {:mldsa65, ed448, :tbs},
        {:mldsa65, rsa_sha256, :digest_sha256},
        {:mldsa65, ecdsa_sha256, :digest_sha256},
        {:mldsa65, mldsa44, :tbs},
        {:ed25519, ed448, :tbs},
        {:ed25519, ecdsa_sha384, :tbs},
        {:p256, rsa_sha256, :tbs}
      ]

      for {root_kind, label_oid, mode} <- mismatches do
        root = roots[root_kind].cert
        intermediate = build_intermediate.(root_kind, label_oid, mode)

        assert :error =
                 assert_no_public_key_verify4(fn ->
                   CompositeMLDSA.validate_path(root, [integration_leaf, intermediate], @openssl)
                 end)

        assert {:error, :untrusted_certificate} =
                 X509.verify([integration_leaf, intermediate],
                   trusted_certificates: [root],
                   post_quantum: true,
                   openssl: @openssl
                 )
      end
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

  test "refuses a composite chain with post_quantum off without invoking composite inspection" do
    composite = official_fixture!("id-MLDSA87-ECDSA-brainpoolP384r1-SHA512")
    integration_leaf = read_fixture!(@manifest["integration"]["file"])

    classical_anchor =
      :public_key.pkix_test_root_cert(~c"classical anchor",
        key: {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}},
        digest: :sha256
      ).cert

    :ok = :meck.new(CompositeMLDSA, [:passthrough, :no_link])

    on_exit(fn ->
      if CompositeMLDSA in :meck.mocked(), do: :meck.unload(CompositeMLDSA)
    end)

    for cert <- [composite, integration_leaf], haip <- [false, true] do
      assert {:error, :untrusted_certificate} =
               X509.verify([cert], trusted_certificates: [classical_anchor], haip: haip)
    end

    assert :meck.num_calls(CompositeMLDSA, :inspect_certificate, :_) == 0
    assert :meck.num_calls(CompositeMLDSA, :surrogate, :_) == 0
    assert :meck.num_calls(CompositeMLDSA, :composite?, :_) == 0
    assert :meck.num_calls(CompositeMLDSA, :composite_subject?, :_) == 0
    assert :meck.num_calls(CompositeMLDSA, :validate_path, :_) == 0
  end

  test "inspects each composite chain certificate once regardless of anchor count" do
    chain = [
      official_fixture!("id-MLDSA87-ECDSA-brainpoolP384r1-SHA512"),
      official_fixture!("id-MLDSA65-ECDSA-P256-SHA512"),
      official_fixture!("id-MLDSA65-Ed25519-SHA512")
    ]

    classical_anchors =
      for idx <- 1..16 do
        :public_key.pkix_test_root_cert(~c"classical-anchor-#{idx}",
          key: {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}},
          digest: :sha256
        ).cert
      end

    :ok = :meck.new(CompositeMLDSA, [:passthrough, :no_link])

    on_exit(fn ->
      if CompositeMLDSA in :meck.mocked(), do: :meck.unload(CompositeMLDSA)
    end)

    assert {:error, :untrusted_certificate} =
             X509.verify(chain, trusted_certificates: [hd(classical_anchors)], post_quantum: true)

    single_anchor_calls =
      :meck.num_calls(CompositeMLDSA, :inspect_certificate, :_) +
        :meck.num_calls(CompositeMLDSA, :surrogate, :_)

    :meck.reset(CompositeMLDSA)

    assert {:error, :untrusted_certificate} =
             X509.verify(chain, trusted_certificates: classical_anchors, post_quantum: true)

    many_anchor_calls =
      :meck.num_calls(CompositeMLDSA, :inspect_certificate, :_) +
        :meck.num_calls(CompositeMLDSA, :surrogate, :_)

    assert single_anchor_calls == length(chain)
    assert many_anchor_calls == single_anchor_calls

    for cert <- chain do
      assert :meck.num_calls(CompositeMLDSA, :inspect_certificate, [cert]) == 1
    end
  end

  test "rejects an off-curve composite EC public key point" do
    der = official_fixture!("id-MLDSA87-ECDSA-brainpoolP384r1-SHA512")
    cert = decode(der)
    tbs = certificate(cert, :tbsCertificate)
    spki = tbs_certificate(tbs, :subjectPublicKeyInfo)
    public_key = subject_public_key_info(spki, :subjectPublicKey)
    off_curve_key = flip(public_key, byte_size(public_key) - 1)

    off_curve =
      cert
      |> certificate(
        tbsCertificate:
          tbs_certificate(tbs,
            subjectPublicKeyInfo: subject_public_key_info(spki, subjectPublicKey: off_curve_key)
          )
      )
      |> encode()

    assert :error = CompositeMLDSA.inspect_certificate(off_curve)
    refute X509.valid_trust_anchors?([off_curve])
  end

  test "refuses degenerate and non-canonical Ed25519 and Ed448 composite SPKIs in certificates and anchors" do
    ed25519_prime = Bitwise.bsl(1, 255) - 19
    ed25519_sign = Bitwise.bsl(1, 255)
    ed25519_order8_y = 0x05FC536D880238B13933C6D305ACDFD5F098EFF289F4C345B027B2C28F95E826

    ed25519_bad_keys = [
      # All 8 small-order torsion points (orders 1, 2, 4, 8)
      <<1::little-256>>,
      <<ed25519_prime - 1::little-256>>,
      <<0::little-256>>,
      <<ed25519_sign::little-256>>,
      <<ed25519_order8_y::little-256>>,
      <<ed25519_order8_y + ed25519_sign::little-256>>,
      <<ed25519_prime - ed25519_order8_y::little-256>>,
      <<ed25519_prime - ed25519_order8_y + ed25519_sign::little-256>>,
      # Non-canonical encodings: y = p, y = p + 1, sign bit set when x = 0 (y = 1, y = p - 1)
      <<ed25519_prime::little-256>>,
      <<ed25519_prime + 1::little-256>>,
      <<1 + ed25519_sign::little-256>>,
      <<ed25519_prime - 1 + ed25519_sign::little-256>>
    ]

    for {fixture_name, mldsa_size} <- [
          {"id-MLDSA44-Ed25519-SHA512", 1312},
          {"id-MLDSA65-Ed25519-SHA512", 1952}
        ] do
      der = official_fixture!(fixture_name)
      assert X509.valid_trust_anchors?([der])
      cert = decode(der)
      tbs = certificate(cert, :tbsCertificate)
      spki = tbs_certificate(tbs, :subjectPublicKeyInfo)

      <<mldsa_key::binary-size(^mldsa_size), _ed_key::binary-size(32)>> =
        subject_public_key_info(spki, :subjectPublicKey)

      for bad_ed <- ed25519_bad_keys do
        degenerate =
          cert
          |> certificate(
            tbsCertificate:
              tbs_certificate(tbs,
                subjectPublicKeyInfo: subject_public_key_info(spki, subjectPublicKey: mldsa_key <> bad_ed)
              )
          )
          |> encode()

        assert :error = CompositeMLDSA.inspect_certificate(degenerate)
        refute X509.valid_trust_anchors?([degenerate])
        assert :error = CompositeMLDSA.validate_path(degenerate, [], @openssl || "openssl")
      end
    end

    ed448_prime = Bitwise.bsl(1, 448) - Bitwise.bsl(1, 224) - 1

    ed448_bad_keys = [
      # All 4 small-order torsion points (orders 1, 2, 4)
      <<1::little-448, 0::8>>,
      <<ed448_prime - 1::little-448, 0::8>>,
      <<0::little-448, 0::8>>,
      <<0::little-448, 0x80::8>>,
      # Non-canonical encodings: y = p, y = p + 1, non-zero high bits, sign bit set when x = 0
      <<ed448_prime::little-448, 0::8>>,
      <<ed448_prime + 1::little-448, 0::8>>,
      <<2::little-448, 0x01::8>>,
      <<1::little-448, 0x80::8>>,
      <<ed448_prime - 1::little-448, 0x80::8>>
    ]

    der448 = official_fixture!("id-MLDSA87-Ed448-SHAKE256")
    assert X509.valid_trust_anchors?([der448])
    cert448 = decode(der448)
    tbs448 = certificate(cert448, :tbsCertificate)
    spki448 = tbs_certificate(tbs448, :subjectPublicKeyInfo)

    <<mldsa87_key::binary-size(2592), _ed448_key::binary-size(57)>> =
      subject_public_key_info(spki448, :subjectPublicKey)

    for bad_ed448 <- ed448_bad_keys do
      degenerate =
        cert448
        |> certificate(
          tbsCertificate:
            tbs_certificate(tbs448,
              subjectPublicKeyInfo: subject_public_key_info(spki448, subjectPublicKey: mldsa87_key <> bad_ed448)
            )
        )
        |> encode()

      assert :error = CompositeMLDSA.inspect_certificate(degenerate)
      refute X509.valid_trust_anchors?([degenerate])
      assert :error = CompositeMLDSA.validate_path(degenerate, [], @openssl || "openssl")
    end
  end

  @tag skip: @openssl_skip_reason
  test "refuses degenerate and non-canonical Ed25519 and Ed448 component keys in CompositeMLDSA.verify/6" do
    oid39 = {1, 3, 6, 1, 5, 5, 7, 6, 39}
    oid51 = {1, 3, 6, 1, 5, 5, 7, 6, 51}
    prefix = "CompositeAlgorithmSignatures2025"
    label39 = "COMPSIG-MLDSA44-Ed25519-SHA512"
    label51 = "COMPSIG-MLDSA87-Ed448-SHAKE256"

    directory = Path.join(System.tmp_dir!(), "attesto-b5-test-#{System.unique_integer([:positive])}")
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

      count_calls = fn ->
        case File.read(marker) do
          {:ok, data} -> byte_size(data)
          {:error, :enoent} -> 0
        end
      end

      seed = :crypto.hash(:sha256, "attesto b5 test seed")
      ml44_pub = openssl_mldsa_public!(directory, "ML-DSA-44", seed)
      ml87_pub = openssl_mldsa_public!(directory, "ML-DSA-87", seed)

      msg1 = "composite eddsa test message 1"
      msg2 = "composite eddsa test message 2"

      mp39_1 = prefix <> label39 <> <<0>> <> :crypto.hash(:sha512, msg1)
      mp39_2 = prefix <> label39 <> <<0>> <> :crypto.hash(:sha512, msg2)
      ml39_1 = openssl_mldsa_sign!(directory, "ML-DSA-44", seed, label39, mp39_1)
      ml39_2 = openssl_mldsa_sign!(directory, "ML-DSA-44", seed, label39, mp39_2)

      {ed25519_pub, ed25519_priv} = :crypto.generate_key(:eddsa, :ed25519)
      ed25519_sig = :crypto.sign(:eddsa, :none, mp39_1, [ed25519_priv, :ed25519])

      # Ed25519 control passes.
      assert CompositeMLDSA.verify(oid39, msg1, ml39_1 <> ed25519_sig, ml44_pub <> ed25519_pub, "", wrapper)

      # Ed25519 S + L is rejected.
      l25519 = Bitwise.bsl(1, 252) + 27_742_317_777_372_353_535_851_937_790_883_648_493
      <<r25519::binary-size(32), s25519::little-unsigned-size(256)>> = ed25519_sig
      s_plus_l = <<r25519::binary, s25519 + l25519::little-unsigned-size(256)>>
      refute CompositeMLDSA.verify(oid39, msg1, ml39_1 <> s_plus_l, ml44_pub <> ed25519_pub, "", wrapper)

      # Degenerate and non-canonical Ed25519 keys are refused before OpenSSL is invoked.
      ed25519_prime = Bitwise.bsl(1, 255) - 19
      identity25519 = <<1::little-256>>
      noncanon_p_plus_1 = <<ed25519_prime + 1::little-256>>
      order2_25519 = <<ed25519_prime - 1::little-256>>
      forged_ed25519_sig = identity25519 <> <<0::256>>

      calls_before = count_calls.()

      refute CompositeMLDSA.verify(oid39, msg1, ml39_1 <> forged_ed25519_sig, ml44_pub <> identity25519, "", wrapper)
      refute CompositeMLDSA.verify(oid39, msg2, ml39_2 <> forged_ed25519_sig, ml44_pub <> identity25519, "", wrapper)

      refute CompositeMLDSA.verify(
               oid39,
               msg1,
               ml39_1 <> forged_ed25519_sig,
               ml44_pub <> noncanon_p_plus_1,
               "",
               wrapper
             )

      refute CompositeMLDSA.verify(oid39, msg1, ml39_1 <> forged_ed25519_sig, ml44_pub <> order2_25519, "", wrapper)

      # Wrong Ed25519 signature and key lengths are rejected before OpenSSL.
      refute CompositeMLDSA.verify(
               oid39,
               msg1,
               ml39_1 <> binary_part(ed25519_sig, 0, 63),
               ml44_pub <> ed25519_pub,
               "",
               wrapper
             )

      refute CompositeMLDSA.verify(oid39, msg1, ml39_1 <> ed25519_sig <> <<0>>, ml44_pub <> ed25519_pub, "", wrapper)

      refute CompositeMLDSA.verify(
               oid39,
               msg1,
               ml39_1 <> ed25519_sig,
               ml44_pub <> binary_part(ed25519_pub, 0, 31),
               "",
               wrapper
             )

      refute CompositeMLDSA.verify(oid39, msg1, ml39_1 <> ed25519_sig, ml44_pub <> ed25519_pub <> <<0>>, "", wrapper)

      assert count_calls.() == calls_before

      # Ed448 control passes.
      mp51 = prefix <> label51 <> <<0>> <> :crypto.hash_xof(:shake256, msg1, 512)
      ml51 = openssl_mldsa_sign!(directory, "ML-DSA-87", seed, label51, mp51)
      {ed448_pub, ed448_priv} = :crypto.generate_key(:eddsa, :ed448)
      ed448_sig = :crypto.sign(:eddsa, :none, mp51, [ed448_priv, :ed448])

      assert CompositeMLDSA.verify(oid51, msg1, ml51 <> ed448_sig, ml87_pub <> ed448_pub, "", wrapper)

      # Ed448 S + L is rejected.
      l448 =
        Bitwise.bsl(1, 446) - 13_818_066_809_895_115_352_007_386_748_515_426_880_336_692_474_882_178_609_894_547_503_885

      <<r448::binary-size(57), s448::little-unsigned-size(456)>> = ed448_sig
      s448_plus_l = <<r448::binary, s448 + l448::little-unsigned-size(456)>>
      refute CompositeMLDSA.verify(oid51, msg1, ml51 <> s448_plus_l, ml87_pub <> ed448_pub, "", wrapper)

      # Degenerate Ed448 key and wrong lengths are rejected before OpenSSL.
      id448 = <<1::little-448, 0::8>>
      forged_ed448_sig = id448 <> <<0::456>>
      calls_before_448 = count_calls.()

      refute CompositeMLDSA.verify(oid51, msg1, ml51 <> forged_ed448_sig, ml87_pub <> id448, "", wrapper)

      refute CompositeMLDSA.verify(
               oid51,
               msg1,
               ml51 <> binary_part(ed448_sig, 0, 113),
               ml87_pub <> ed448_pub,
               "",
               wrapper
             )

      refute CompositeMLDSA.verify(
               oid51,
               msg1,
               ml51 <> ed448_sig,
               ml87_pub <> binary_part(ed448_pub, 0, 56),
               "",
               wrapper
             )

      assert count_calls.() == calls_before_448
    after
      File.rm_rf!(directory)
    end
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

  # OTP 28.5's public_key:generate_key/1 sets seed to <<>> rather than :undefined,
  # while its format_sign_key/1 checks `seed =/= undefined`. Clear an empty seed
  # to :undefined so test certificate signing works on both OTP 28.5 and OTP 29.
  defp generate_mldsa65_keypair do
    case :public_key.generate_key(:mldsa65) do
      {pub, {:"ML-DSAPrivateKey", alg, <<>>, expanded}} ->
        {pub, {:"ML-DSAPrivateKey", alg, :undefined, expanded}}

      pair ->
        pair
    end
  end

  defp assert_no_public_key_verify4(fun) do
    :erlang.trace_pattern({:public_key, :verify, 4}, true, [:call_count])

    try do
      result = fun.()
      assert {:call_count, 0} = :erlang.trace_info({:public_key, :verify, 4}, :call_count)
      result
    after
      :erlang.trace_pattern({:public_key, :verify, 4}, false, [:call_count])
    end
  end

  defp openssl_mldsa_public!(directory, algorithm, seed) do
    key_path = Path.join(directory, "#{algorithm}-#{System.unique_integer([:positive])}.pem")
    pub_path = key_path <> ".pub.der"

    {_, 0} =
      System.cmd(
        @openssl,
        [
          "genpkey",
          "-algorithm",
          algorithm,
          "-pkeyopt",
          "hexseed:" <> Base.encode16(seed, case: :lower),
          "-out",
          key_path
        ],
        stderr_to_stdout: true
      )

    {_, 0} =
      System.cmd(
        @openssl,
        ["pkey", "-in", key_path, "-pubout", "-outform", "DER", "-out", pub_path],
        stderr_to_stdout: true
      )

    {:SubjectPublicKeyInfo, _alg, public_key} = :public_key.der_decode(:SubjectPublicKeyInfo, File.read!(pub_path))
    public_key
  end

  defp openssl_mldsa_sign!(directory, algorithm, seed, context, message) do
    key_path = Path.join(directory, "#{algorithm}-sign-#{System.unique_integer([:positive])}.pem")
    msg_path = key_path <> ".msg"
    sig_path = key_path <> ".sig"

    {_, 0} =
      System.cmd(
        @openssl,
        [
          "genpkey",
          "-algorithm",
          algorithm,
          "-pkeyopt",
          "hexseed:" <> Base.encode16(seed, case: :lower),
          "-out",
          key_path
        ],
        stderr_to_stdout: true
      )

    File.write!(msg_path, message)

    {_, 0} =
      System.cmd(
        @openssl,
        [
          "pkeyutl",
          "-sign",
          "-inkey",
          key_path,
          "-rawin",
          "-in",
          msg_path,
          "-out",
          sig_path,
          "-pkeyopt",
          "context-string:" <> context
        ],
        stderr_to_stdout: true
      )

    File.read!(sig_path)
  end
end
