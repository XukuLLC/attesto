defmodule Attesto.X509.CompositeMLDSA do
  @moduledoc false

  alias Attesto.Key
  alias Attesto.OpenSSLPort
  alias Attesto.X509

  require Record

  @records Record.extract_all(from_lib: "public_key/include/public_key.hrl")
  Record.defrecordp(:certificate, :Certificate, @records[:Certificate])
  Record.defrecordp(:tbs_certificate, :TBSCertificate, @records[:TBSCertificate])
  Record.defrecordp(:otp_certificate, :OTPCertificate, @records[:OTPCertificate])
  Record.defrecordp(:otp_tbs_certificate, :OTPTBSCertificate, @records[:OTPTBSCertificate])

  Record.defrecordp(
    :subject_public_key_info,
    :SubjectPublicKeyInfo,
    @records[:SubjectPublicKeyInfo]
  )

  @prefix "CompositeAlgorithmSignatures2025"
  @openssl_timeout 5_000
  @max_openssl_output 16_384
  @rsa_encryption_oid {1, 2, 840, 113_549, 1, 1, 1}
  @rsa_pss_oid {1, 2, 840, 113_549, 1, 1, 10}
  @mgf1_oid {1, 2, 840, 113_549, 1, 1, 8}
  @ec_public_key_oid {1, 2, 840, 10_045, 2, 1}
  @sha256_oid {2, 16, 840, 1, 101, 3, 4, 2, 1}
  @sha384_oid {2, 16, 840, 1, 101, 3, 4, 2, 2}
  @sha512_oid {2, 16, 840, 1, 101, 3, 4, 2, 3}
  @ed25519_oid {1, 3, 101, 112}
  @ed448_oid {1, 3, 101, 113}
  @mldsa44_oid {2, 16, 840, 1, 101, 3, 4, 3, 17}
  @mldsa65_oid {2, 16, 840, 1, 101, 3, 4, 3, 18}
  @mldsa87_oid {2, 16, 840, 1, 101, 3, 4, 3, 19}

  @mldsa %{
    mldsa44: %{oid: {2, 16, 840, 1, 101, 3, 4, 3, 17}, public_bytes: 1312, signature_bytes: 2420},
    mldsa65: %{oid: {2, 16, 840, 1, 101, 3, 4, 3, 18}, public_bytes: 1952, signature_bytes: 3309},
    mldsa87: %{oid: {2, 16, 840, 1, 101, 3, 4, 3, 19}, public_bytes: 2592, signature_bytes: 4627}
  }

  @p256 {1, 2, 840, 10_045, 3, 1, 7}
  @p384 {1, 3, 132, 0, 34}
  @p521 {1, 3, 132, 0, 35}
  @bp256 {1, 3, 36, 3, 3, 2, 8, 1, 1, 7}
  @bp384 {1, 3, 36, 3, 3, 2, 8, 1, 1, 11}

  @algorithms %{
    {1, 3, 6, 1, 5, 5, 7, 6, 37} =>
      {:algorithm, "MLDSA44-RSA2048-PSS-SHA256", "COMPSIG-MLDSA44-RSA2048-PSS-SHA256", :sha256, :mldsa44,
       {:rsa_pss, 2048, :sha256, 32}},
    {1, 3, 6, 1, 5, 5, 7, 6, 38} =>
      {:algorithm, "MLDSA44-RSA2048-PKCS15-SHA256", "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256", :sha256, :mldsa44,
       {:rsa_pkcs1, 2048, :sha256}},
    {1, 3, 6, 1, 5, 5, 7, 6, 39} =>
      {:algorithm, "MLDSA44-Ed25519-SHA512", "COMPSIG-MLDSA44-Ed25519-SHA512", :sha512, :mldsa44,
       {:eddsa, :ed25519, 32, 64}},
    {1, 3, 6, 1, 5, 5, 7, 6, 40} =>
      {:algorithm, "MLDSA44-ECDSA-P256-SHA256", "COMPSIG-MLDSA44-ECDSA-P256-SHA256", :sha256, :mldsa44,
       {:ecdsa, @p256, :secp256r1, 65, :sha256}},
    {1, 3, 6, 1, 5, 5, 7, 6, 41} =>
      {:algorithm, "MLDSA65-RSA3072-PSS-SHA512", "COMPSIG-MLDSA65-RSA3072-PSS-SHA512", :sha512, :mldsa65,
       {:rsa_pss, 3072, :sha256, 32}},
    {1, 3, 6, 1, 5, 5, 7, 6, 42} =>
      {:algorithm, "MLDSA65-RSA3072-PKCS15-SHA512", "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512", :sha512, :mldsa65,
       {:rsa_pkcs1, 3072, :sha256}},
    {1, 3, 6, 1, 5, 5, 7, 6, 43} =>
      {:algorithm, "MLDSA65-RSA4096-PSS-SHA512", "COMPSIG-MLDSA65-RSA4096-PSS-SHA512", :sha512, :mldsa65,
       {:rsa_pss, 4096, :sha384, 48}},
    {1, 3, 6, 1, 5, 5, 7, 6, 44} =>
      {:algorithm, "MLDSA65-RSA4096-PKCS15-SHA512", "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512", :sha512, :mldsa65,
       {:rsa_pkcs1, 4096, :sha384}},
    {1, 3, 6, 1, 5, 5, 7, 6, 45} =>
      {:algorithm, "MLDSA65-ECDSA-P256-SHA512", "COMPSIG-MLDSA65-ECDSA-P256-SHA512", :sha512, :mldsa65,
       {:ecdsa, @p256, :secp256r1, 65, :sha256}},
    {1, 3, 6, 1, 5, 5, 7, 6, 46} =>
      {:algorithm, "MLDSA65-ECDSA-P384-SHA512", "COMPSIG-MLDSA65-ECDSA-P384-SHA512", :sha512, :mldsa65,
       {:ecdsa, @p384, :secp384r1, 97, :sha384}},
    {1, 3, 6, 1, 5, 5, 7, 6, 47} =>
      {:algorithm, "MLDSA65-ECDSA-brainpoolP256r1-SHA512", "COMPSIG-MLDSA65-ECDSA-BP256-SHA512", :sha512, :mldsa65,
       {:ecdsa, @bp256, :brainpoolP256r1, 65, :sha256}},
    {1, 3, 6, 1, 5, 5, 7, 6, 48} =>
      {:algorithm, "MLDSA65-Ed25519-SHA512", "COMPSIG-MLDSA65-Ed25519-SHA512", :sha512, :mldsa65,
       {:eddsa, :ed25519, 32, 64}},
    {1, 3, 6, 1, 5, 5, 7, 6, 49} =>
      {:algorithm, "MLDSA87-ECDSA-P384-SHA512", "COMPSIG-MLDSA87-ECDSA-P384-SHA512", :sha512, :mldsa87,
       {:ecdsa, @p384, :secp384r1, 97, :sha384}},
    {1, 3, 6, 1, 5, 5, 7, 6, 50} =>
      {:algorithm, "MLDSA87-ECDSA-brainpoolP384r1-SHA512", "COMPSIG-MLDSA87-ECDSA-BP384-SHA512", :sha512, :mldsa87,
       {:ecdsa, @bp384, :brainpoolP384r1, 97, :sha384}},
    {1, 3, 6, 1, 5, 5, 7, 6, 51} =>
      {:algorithm, "MLDSA87-Ed448-SHAKE256", "COMPSIG-MLDSA87-Ed448-SHAKE256", :shake256_64, :mldsa87,
       {:eddsa, :ed448, 57, 114}},
    {1, 3, 6, 1, 5, 5, 7, 6, 52} =>
      {:algorithm, "MLDSA87-RSA3072-PSS-SHA512", "COMPSIG-MLDSA87-RSA3072-PSS-SHA512", :sha512, :mldsa87,
       {:rsa_pss, 3072, :sha256, 32}},
    {1, 3, 6, 1, 5, 5, 7, 6, 53} =>
      {:algorithm, "MLDSA87-RSA4096-PSS-SHA512", "COMPSIG-MLDSA87-RSA4096-PSS-SHA512", :sha512, :mldsa87,
       {:rsa_pss, 4096, :sha384, 48}},
    {1, 3, 6, 1, 5, 5, 7, 6, 54} =>
      {:algorithm, "MLDSA87-ECDSA-P521-SHA512", "COMPSIG-MLDSA87-ECDSA-P521-SHA512", :sha512, :mldsa87,
       {:ecdsa, @p521, :secp521r1, 133, :sha512}}
  }

  @oids Map.keys(@algorithms)

  @type inspected_certificate :: %{
          der: binary(),
          surrogate: binary(),
          changed?: boolean(),
          self_issued?: boolean(),
          subject: :classical | {:composite, tuple(), binary(), binary()},
          signature: :classical | {:composite, tuple(), binary(), binary()},
          tbs_der: binary(),
          plain: tuple()
        }

  defguardp is_openssl(openssl) when is_binary(openssl) and openssl != ""

  @spec oids() :: [tuple()]
  def oids, do: @oids

  @doc false
  @spec verify(tuple(), binary(), binary(), binary(), binary(), String.t()) :: boolean()
  def verify(oid, message, signature, public_key, context, openssl) do
    with true <- valid_verification_inputs?(oid, message, signature, public_key, context, openssl),
         metadata = Map.fetch!(@algorithms, oid),
         {:ok, mldsa_public, traditional_public} <- split_public_key(metadata, public_key),
         true <- valid_traditional_public_key?(metadata, traditional_public),
         {:ok, mldsa_signature, traditional_signature} <- split_signature(metadata, signature),
         true <- valid_traditional_signature?(metadata, traditional_signature) do
      representative = message_representative(metadata, message, context)

      verify_traditional(metadata, representative, traditional_signature, traditional_public) and
        verify_mldsa(metadata, representative, mldsa_signature, mldsa_public, openssl, openssl_deadline())
    else
      _ -> false
    end
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp valid_verification_inputs?(oid, message, signature, public_key, context, openssl) do
    {
      oid in @oids,
      bounded_binary?(message, 65_536),
      bounded_binary?(signature, 8_192),
      bounded_binary?(public_key, 8_192),
      bounded_binary?(context, 255),
      is_binary(openssl) and openssl != ""
    } == {true, true, true, true, true, true}
  end

  defp bounded_binary?(value, maximum), do: is_binary(value) and byte_size(value) <= maximum

  @spec inspect_certificate(binary()) :: {:ok, inspected_certificate()} | :error
  def inspect_certificate(der) when is_binary(der) do
    plain = :public_key.pkix_decode_cert(der, :plain)
    tbs = certificate(plain, :tbsCertificate)
    outer_algorithm = certificate(plain, :signatureAlgorithm)
    tbs_algorithm = tbs_certificate(tbs, :signature)
    spki = tbs_certificate(tbs, :subjectPublicKeyInfo)
    {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, key_oid, key_parameters}, public_key} = spki

    with {:ok, {outer_tag, signature_oid, signature_parameters}} <-
           signature_algorithm(outer_algorithm, [:AlgorithmIdentifier, :Certificate_algorithmIdentifier]),
         {:ok, {tbs_tag, ^signature_oid, tbs_signature_parameters}} <-
           signature_algorithm(tbs_algorithm, [:AlgorithmIdentifier, :TBSCertificate_signature]),
         true <- matching_parameters?(signature_oid, signature_parameters, tbs_signature_parameters),
         {:ok, subject} <- inspect_subject(key_oid, key_parameters, public_key),
         {:ok, signature} <- inspect_signature(signature_oid, signature_parameters, certificate(plain, :signature)),
         {:ok, tbs_der} <- certificate_tbs_der(der),
         {:ok, surrogate} <-
           surrogate_certificate(der, plain, subject, signature, {tbs_tag, outer_tag}),
         {:ok, self_issued?} <- self_issued?(surrogate) do
      {:ok,
       %{
         der: der,
         surrogate: surrogate,
         changed?: subject != :classical or signature != :classical,
         self_issued?: self_issued?,
         subject: subject,
         signature: signature,
         tbs_der: tbs_der,
         plain: plain
       }}
    else
      _ -> :error
    end
  rescue
    _ -> :error
  catch
    _, _ -> :error
  end

  def inspect_certificate(_der), do: :error

  defp signature_algorithm({tag, oid, parameters}, allowed_tags) do
    if tag in allowed_tags and is_tuple(oid), do: {:ok, {tag, oid, parameters}}, else: :error
  end

  defp signature_algorithm(_algorithm, _allowed_tags), do: :error

  @spec composite?(binary()) :: boolean()
  def composite?(der) do
    case inspect_certificate(der) do
      {:ok, %{changed?: changed?}} -> changed?
      :error -> false
    end
  end

  @spec composite_subject?(binary()) :: boolean()
  def composite_subject?(der) do
    case inspect_certificate(der) do
      {:ok, %{subject: {:composite, _metadata, _mldsa, _traditional}}} -> true
      _ -> false
    end
  end

  @spec surrogate(binary()) :: {:ok, binary()} | :error
  def surrogate(der) do
    case inspect_certificate(der) do
      {:ok, %{surrogate: surrogate}} -> {:ok, surrogate}
      :error -> :error
    end
  end

  @doc false
  @spec classical_certificate(binary()) :: {:ok, inspected_certificate()} | :error
  def classical_certificate(der) when is_binary(der) do
    plain = :public_key.pkix_decode_cert(der, :plain)

    with {:ok, tbs_der} <- certificate_tbs_der(der),
         {:ok, self_issued?} <- self_issued?(der) do
      {:ok,
       %{
         der: der,
         surrogate: der,
         changed?: false,
         self_issued?: self_issued?,
         subject: :classical,
         signature: :classical,
         tbs_der: tbs_der,
         plain: plain
       }}
    else
      _ -> :error
    end
  rescue
    _ -> :error
  catch
    _, _ -> :error
  end

  def classical_certificate(_der), do: :error

  @spec validate_path(binary(), [binary()], String.t()) ::
          {:ok, binary(), [binary()], MapSet.t(binary())} | :error
  def validate_path(anchor, path_to_leaf, openssl) when is_binary(openssl) and openssl != "" do
    validate_path(anchor, path_to_leaf, openssl, openssl_deadline())
  end

  def validate_path(_anchor, _path_to_leaf, _openssl), do: :error

  @doc false
  @spec validate_path(binary(), [binary()], String.t(), integer()) ::
          {:ok, binary(), [binary()], MapSet.t(binary())} | :error
  def validate_path(anchor, path_to_leaf, openssl, deadline)
      when is_binary(openssl) and openssl != "" and is_integer(deadline) do
    with {:ok, anchor_info} <- inspect_certificate(anchor),
         {:ok, path_infos} <- inspect_all(path_to_leaf) do
      validate_inspected_path(anchor_info, path_infos, openssl, deadline)
    else
      _ -> :error
    end
  end

  def validate_path(_anchor, _path_to_leaf, _openssl, _deadline), do: :error

  @doc false
  @spec validate_inspected_path(inspected_certificate(), [inspected_certificate()], String.t(), integer()) ::
          {:ok, binary(), [binary()], MapSet.t(binary())} | :error
  def validate_inspected_path(anchor_info, path_infos, openssl, deadline)
      when is_map(anchor_info) and is_list(path_infos) and is_openssl(openssl) and is_integer(deadline) do
    with :ok <- validate_child_signatures(path_infos, anchor_info, openssl, deadline),
         :ok <- validate_self_signed_anchor(anchor_info, path_infos, openssl, deadline) do
      waived =
        path_infos
        |> Enum.filter(& &1.changed?)
        |> MapSet.new(& &1.surrogate)
        |> maybe_add_verified_self_signed_anchor(anchor_info, path_infos)

      {:ok, anchor_info.surrogate, Enum.map(path_infos, & &1.surrogate), waived}
    else
      _ -> :error
    end
  end

  def validate_inspected_path(_anchor_info, _path_infos, _openssl, _deadline), do: :error

  defp inspect_all(certificates) do
    Enum.reduce_while(certificates, {:ok, []}, fn der, {:ok, acc} ->
      case inspect_certificate(der) do
        {:ok, info} -> {:cont, {:ok, [info | acc]}}
        :error -> {:halt, :error}
      end
    end)
    |> case do
      {:ok, reversed} -> {:ok, Enum.reverse(reversed)}
      :error -> :error
    end
  end

  defp self_issued?(surrogate) do
    surrogate
    |> :public_key.pkix_decode_cert(:otp)
    |> :public_key.pkix_is_self_signed()
    |> then(&{:ok, &1})
  rescue
    _ -> :error
  catch
    _, _ -> :error
  end

  # path_infos is leaf first. Verify from the trust anchor down to the leaf so
  # an untrusted top link fails before any attacker-controlled internal link.
  defp validate_child_signatures(path_infos, anchor_info, openssl, deadline) do
    issuers = tl(path_infos ++ [anchor_info]) ++ [anchor_info]

    path_infos
    |> Enum.zip(issuers)
    |> Enum.reverse()
    |> Enum.reduce_while(:ok, fn {child, issuer}, :ok ->
      if signature_compatible?(child.signature, issuer.subject) and
           (not child.changed? or verify_original_signature(child, issuer, openssl, deadline)) do
        {:cont, :ok}
      else
        {:halt, :error}
      end
    end)
  end

  defp validate_self_signed_anchor(%{self_issued?: true, changed?: true} = anchor, _path_infos, openssl, deadline) do
    if signature_compatible?(anchor.signature, anchor.subject) and
         verify_original_signature(anchor, anchor, openssl, deadline),
       do: :ok,
       else: :error
  end

  defp validate_self_signed_anchor(_anchor, _path_infos, _openssl, _deadline), do: :ok

  defp maybe_add_verified_self_signed_anchor(waived, %{self_issued?: true, changed?: true} = anchor, _path_infos),
    do: MapSet.put(waived, anchor.surrogate)

  defp maybe_add_verified_self_signed_anchor(waived, _anchor, _path_infos), do: waived

  defp signature_compatible?(
         {:composite, metadata, _signature_mldsa, _signature_traditional},
         {:composite, metadata, _public_mldsa, _public_traditional}
       ), do: true

  defp signature_compatible?(:classical, :classical), do: true
  defp signature_compatible?(_signature, _subject), do: false

  defp verify_original_signature(
         %{signature: {:composite, metadata, mldsa_signature, traditional_signature}} = cert,
         %{subject: {:composite, metadata, mldsa_public, traditional_public}},
         openssl,
         deadline
       ) do
    message = message_representative(metadata, cert.tbs_der, "")

    verify_traditional(metadata, message, traditional_signature, traditional_public) and
      verify_mldsa(metadata, message, mldsa_signature, mldsa_public, openssl, deadline)
  end

  defp verify_original_signature(
         %{signature: :classical, plain: plain, tbs_der: tbs_der},
         %{subject: :classical} = issuer,
         _openssl,
         _deadline
       ) do
    verify_classical_signature(plain, tbs_der, issuer)
  end

  defp verify_original_signature(_cert, _issuer, _openssl, _deadline), do: false

  defp inspect_subject(oid, parameters, public_key) when oid in @oids do
    with :asn1_NOVALUE <- parameters,
         metadata = Map.fetch!(@algorithms, oid),
         {:ok, mldsa_public, traditional_public} <- split_public_key(metadata, public_key),
         true <- valid_traditional_public_key?(metadata, traditional_public) do
      {:ok, {:composite, metadata, mldsa_public, traditional_public}}
    else
      _ -> :error
    end
  end

  defp inspect_subject(_oid, _parameters, _public_key), do: {:ok, :classical}

  defp inspect_signature(oid, parameters, signature) when oid in @oids do
    with :asn1_NOVALUE <- parameters,
         metadata = Map.fetch!(@algorithms, oid),
         {:ok, mldsa_signature, traditional_signature} <- split_signature(metadata, signature),
         true <- valid_traditional_signature?(metadata, traditional_signature) do
      {:ok, {:composite, metadata, mldsa_signature, traditional_signature}}
    else
      _ -> :error
    end
  end

  defp inspect_signature(_oid, _parameters, _signature), do: {:ok, :classical}

  defp matching_parameters?(oid, outer, tbs) when oid in @oids, do: outer == :asn1_NOVALUE and tbs == :asn1_NOVALUE
  defp matching_parameters?(_oid, _outer, _tbs), do: true

  defp split_public_key({:algorithm, _name, _label, _ph, mldsa, _traditional}, public_key) do
    size = @mldsa[mldsa].public_bytes

    case public_key do
      <<mldsa_public::binary-size(^size), traditional_public::binary>> when traditional_public != "" ->
        {:ok, mldsa_public, traditional_public}

      _ ->
        :error
    end
  end

  defp split_signature({:algorithm, _name, _label, _ph, mldsa, _traditional}, signature) do
    size = @mldsa[mldsa].signature_bytes

    case signature do
      <<mldsa_signature::binary-size(^size), traditional_signature::binary>> when traditional_signature != "" ->
        {:ok, mldsa_signature, traditional_signature}

      _ ->
        :error
    end
  end

  defp valid_traditional_public_key?({:algorithm, _, _, _, _, {:rsa_pss, bits, _, _}}, encoded),
    do: valid_rsa_public_key?(encoded, bits)

  defp valid_traditional_public_key?({:algorithm, _, _, _, _, {:rsa_pkcs1, bits, _}}, encoded),
    do: valid_rsa_public_key?(encoded, bits)

  defp valid_traditional_public_key?(
         {:algorithm, _, _, _, _, {:ecdsa, _oid, curve, bytes, _digest}},
         <<4, _::binary>> = encoded
       ) do
    byte_size(encoded) == bytes and curve in :crypto.supports(:curves) and valid_ec_point?(curve, encoded)
  end

  defp valid_traditional_public_key?({:algorithm, _, _, _, _, {:eddsa, curve, bytes, _signature_bytes}}, encoded),
    do: byte_size(encoded) == bytes and Key.valid_edwards_public_key?(curve, encoded)

  defp valid_traditional_public_key?(_metadata, _encoded), do: false

  defp valid_rsa_public_key?(encoded, bits) do
    with {:RSAPublicKey, modulus, 65_537} = key <- :public_key.der_decode(:RSAPublicKey, encoded),
         true <- :public_key.der_encode(:RSAPublicKey, key) == encoded do
      modulus >= Bitwise.bsl(1, bits - 1) and modulus < Bitwise.bsl(1, bits)
    else
      _ -> false
    end
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp valid_ec_point?(curve, <<4, coordinates::binary>>) do
    # All supported RFC 10073 ECDSA curves are prime-field short Weierstrass
    # curves with cofactor 1. Every affine (x, y) in [0, p - 1]^2 satisfying
    # y^2 = x^3 + ax + b (mod p) is a valid non-infinity point in the subgroup.
    # `apply/3` because Dialyzer's success typing for `:crypto.ec_curve/1`
    # covers only binary-field curves; every curve passed here is prime-field.
    # credo:disable-for-next-line Credo.Check.Refactor.Apply
    curve_parameters = apply(:crypto, :ec_curve, [curve])

    with {{:prime_field, prime_bytes}, {a_bytes, b_bytes, _seed}, _base, _order, cofactor} <- curve_parameters,
         1 <- decode_cofactor(cofactor),
         coord_size = byte_size(prime_bytes),
         true <- byte_size(coordinates) == 2 * coord_size do
      <<x_bytes::binary-size(^coord_size), y_bytes::binary-size(^coord_size)>> = coordinates
      p = :binary.decode_unsigned(prime_bytes)
      a = :binary.decode_unsigned(a_bytes)
      b = :binary.decode_unsigned(b_bytes)
      x = :binary.decode_unsigned(x_bytes)
      y = :binary.decode_unsigned(y_bytes)
      x < p and y < p and rem(y * y, p) == rem(x * x * x + a * x + b, p)
    else
      _ -> false
    end
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp valid_ec_point?(_curve, _encoded), do: false

  defp decode_cofactor(cofactor) when is_binary(cofactor), do: :binary.decode_unsigned(cofactor)
  defp decode_cofactor(cofactor) when is_integer(cofactor), do: cofactor
  defp decode_cofactor(_cofactor), do: 0

  defp valid_traditional_signature?({:algorithm, _, _, _, _, {:rsa_pss, bits, _, _}}, signature),
    do: byte_size(signature) == div(bits, 8)

  defp valid_traditional_signature?({:algorithm, _, _, _, _, {:rsa_pkcs1, bits, _}}, signature),
    do: byte_size(signature) == div(bits, 8)

  defp valid_traditional_signature?({:algorithm, _, _, _, _, {:ecdsa, _oid, _curve, _bytes, _digest}}, signature) do
    with {:"ECDSA-Sig-Value", r, s} = value <- :public_key.der_decode(:"ECDSA-Sig-Value", signature),
         true <- r > 0 and s > 0 do
      :public_key.der_encode(:"ECDSA-Sig-Value", value) == signature
    else
      _ -> false
    end
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp valid_traditional_signature?({:algorithm, _, _, _, _, {:eddsa, _curve, _bytes, signature_bytes}}, signature),
    do: byte_size(signature) == signature_bytes

  defp message_representative({:algorithm, _name, label, ph, _mldsa, _traditional}, message, context) do
    @prefix <> label <> <<byte_size(context)>> <> context <> prehash(ph, message)
  end

  defp prehash(:sha256, message), do: :crypto.hash(:sha256, message)
  defp prehash(:sha512, message), do: :crypto.hash(:sha512, message)
  defp prehash(:shake256_64, message), do: :crypto.hash_xof(:shake256, message, 512)

  defp verify_mldsa(
         {:algorithm, _name, label, _ph, mldsa, _traditional},
         message,
         signature,
         public_key,
         openssl,
         deadline
       ) do
    with true <- before_deadline?(deadline),
         true <- executable?(openssl),
         {:ok, directory} <- secure_temp_directory() do
      try do
        verify_mldsa_in_directory(
          directory,
          openssl,
          mldsa,
          label,
          message,
          signature,
          public_key,
          deadline
        )
      after
        File.rm_rf(directory)
      end
    else
      _ -> false
    end
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp verify_mldsa_in_directory(directory, openssl, mldsa, label, message, signature, public_key, deadline) do
    key_path = Path.join(directory, "public.der")
    message_path = Path.join(directory, "message.bin")
    signature_path = Path.join(directory, "signature.bin")

    with :ok <- write_private_file(key_path, mldsa_spki(mldsa, public_key)),
         :ok <- write_private_file(message_path, message),
         :ok <- write_private_file(signature_path, signature),
         {:ok, 0} <-
           run_openssl(
             openssl,
             [
               "pkeyutl",
               "-verify",
               "-pubin",
               "-inkey",
               key_path,
               "-keyform",
               "DER",
               "-rawin",
               "-in",
               message_path,
               "-sigfile",
               signature_path,
               "-pkeyopt",
               "context-string:" <> label
             ],
             deadline
           ) do
      true
    else
      _ -> false
    end
  end

  defp executable?(openssl), do: OpenSSLPort.executable?(openssl)

  defp run_openssl(openssl, arguments, deadline) do
    OpenSSLPort.run(openssl, arguments,
      deadline: deadline,
      timeout: @openssl_timeout,
      max_output: @max_openssl_output
    )
  end

  defp openssl_deadline, do: System.monotonic_time(:millisecond) + @openssl_timeout
  defp before_deadline?(deadline), do: System.monotonic_time(:millisecond) < deadline

  defp secure_temp_directory do
    suffix = 12 |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false)
    directory = Path.join(System.tmp_dir!(), "attesto-rfc10073-" <> suffix)

    case File.mkdir(directory) do
      :ok ->
        case File.chmod(directory, 0o700) do
          :ok ->
            {:ok, directory}

          {:error, reason} ->
            File.rmdir(directory)
            {:error, reason}
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp write_private_file(path, contents) do
    with {:ok, device} <- File.open(path, [:write, :binary, :exclusive]) do
      try do
        with :ok <- File.chmod(path, 0o600), do: IO.binwrite(device, contents)
      after
        File.close(device)
      end
    end
  end

  defp mldsa_spki(mldsa, public_key) do
    oid = @mldsa[mldsa].oid

    :public_key.der_encode(
      :SubjectPublicKeyInfo,
      {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, oid, :asn1_NOVALUE}, public_key}
    )
  end

  defp verify_traditional(metadata, message, signature, public_key) do
    key = decode_traditional_public_key(metadata, public_key)

    case metadata do
      {:algorithm, _, _, _, _, {:rsa_pss, _bits, digest, salt_length}} ->
        :public_key.verify(message, digest, signature, key,
          rsa_padding: :rsa_pkcs1_pss_padding,
          rsa_mgf1_md: digest,
          rsa_pss_saltlen: salt_length
        )

      {:algorithm, _, _, _, _, {:rsa_pkcs1, _bits, digest}} ->
        :public_key.verify(message, digest, signature, key)

      {:algorithm, _, _, _, _, {:ecdsa, _oid, _curve, _bytes, digest}} ->
        :public_key.verify(message, digest, signature, key)

      {:algorithm, _, _, _, _, {:eddsa, _curve, _bytes, _signature_bytes}} ->
        :public_key.verify(message, :none, signature, key)
    end
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp decode_traditional_public_key(metadata, public_key) do
    der = traditional_spki_der(metadata, public_key)
    :public_key.pem_entry_decode({:SubjectPublicKeyInfo, der, :not_encrypted})
  end

  defp traditional_spki_der(metadata, public_key) do
    metadata
    |> traditional_spki(public_key, :decoded_parameters)
    |> then(&:public_key.der_encode(:SubjectPublicKeyInfo, &1))
  rescue
    _ ->
      metadata
      |> traditional_spki(public_key, :encoded_parameters)
      |> then(&:public_key.der_encode(:SubjectPublicKeyInfo, &1))
  end

  defp traditional_spki({:algorithm, _, _, _, _, {:rsa_pss, _bits, _digest, _salt}}, public_key, _encoding),
    do: {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @rsa_encryption_oid, :asn1_NOVALUE}, public_key}

  defp traditional_spki({:algorithm, _, _, _, _, {:rsa_pkcs1, _bits, _digest}}, public_key, _encoding),
    do: {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @rsa_encryption_oid, :asn1_NOVALUE}, public_key}

  defp traditional_spki({:algorithm, _, _, _, _, {:ecdsa, curve_oid, _curve, _bytes, _digest}}, public_key, encoding) do
    parameters = algorithm_parameters({:namedCurve, curve_oid}, encoding)
    {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @ec_public_key_oid, parameters}, public_key}
  end

  defp traditional_spki({:algorithm, _, _, _, _, {:eddsa, :ed25519, _bytes, _signature_bytes}}, public_key, _encoding),
    do: {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @ed25519_oid, :asn1_NOVALUE}, public_key}

  defp traditional_spki({:algorithm, _, _, _, _, {:eddsa, :ed448, _bytes, _signature_bytes}}, public_key, _encoding),
    do: {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @ed448_oid, :asn1_NOVALUE}, public_key}

  defp algorithm_parameters(parameters, :decoded_parameters), do: parameters

  defp algorithm_parameters({:namedCurve, oid}, :encoded_parameters),
    do: :public_key.der_encode(:EcpkParameters, {:namedCurve, oid})

  defp algorithm_parameters(parameters, :encoded_parameters),
    do: :public_key.der_encode(:"RSASSA-PSS-params", parameters)

  defp surrogate_certificate(der, _plain, :classical, :classical, _algorithm_tags), do: {:ok, der}

  defp surrogate_certificate(_der, plain, subject, signature, {tbs_tag, outer_tag}) do
    tbs = certificate(plain, :tbsCertificate)
    parameter_encoding = if tbs_tag == :AlgorithmIdentifier, do: :encoded_parameters, else: :decoded_parameters

    surrogate_spki =
      case subject do
        :classical ->
          tbs_certificate(tbs, :subjectPublicKeyInfo)

        {:composite, metadata, _mldsa, traditional} ->
          traditional_spki(metadata, traditional, parameter_encoding)
      end

    {surrogate_tbs_algorithm, surrogate_outer_algorithm, surrogate_signature} =
      case signature do
        :classical ->
          {tbs_certificate(tbs, :signature), certificate(plain, :signatureAlgorithm), certificate(plain, :signature)}

        {:composite, metadata, _mldsa, traditional} ->
          {tbs_alg, outer_alg} = traditional_signature_algorithms(metadata, tbs_tag, outer_tag)
          {tbs_alg, outer_alg, traditional}
      end

    surrogate_tbs =
      tbs_certificate(tbs,
        signature: surrogate_tbs_algorithm,
        subjectPublicKeyInfo: surrogate_spki
      )

    surrogate =
      certificate(plain,
        tbsCertificate: surrogate_tbs,
        signatureAlgorithm: surrogate_outer_algorithm,
        signature: surrogate_signature
      )

    {:ok, :public_key.der_encode(:Certificate, surrogate)}
  rescue
    _ -> :error
  catch
    _, _ -> :error
  end

  defp traditional_signature_algorithms(metadata, tbs_tag, outer_tag) do
    {oid, parameters} = traditional_signature_algorithm(metadata)
    tbs_parameters = signature_parameters(parameters, tbs_tag)
    outer_parameters = signature_parameters(parameters, outer_tag)
    {{tbs_tag, oid, tbs_parameters}, {outer_tag, oid, outer_parameters}}
  end

  defp signature_parameters(:asn1_NOVALUE, _tag), do: :asn1_NOVALUE
  defp signature_parameters(parameters, :AlgorithmIdentifier), do: algorithm_parameters(parameters, :encoded_parameters)
  defp signature_parameters(parameters, _tag), do: parameters

  defp traditional_signature_algorithm({:algorithm, _, _, _, _, {:rsa_pss, _bits, digest, salt_length}}) do
    hash = {:HashAlgorithm, hash_oid(digest), :NULL}
    params = {:"RSASSA-PSS-params", hash, {:MaskGenAlgorithm, @mgf1_oid, hash}, salt_length, 1}
    {@rsa_pss_oid, params}
  end

  defp traditional_signature_algorithm({:algorithm, _, _, _, _, {:rsa_pkcs1, _bits, :sha256}}),
    do: {{1, 2, 840, 113_549, 1, 1, 11}, :asn1_NOVALUE}

  defp traditional_signature_algorithm({:algorithm, _, _, _, _, {:rsa_pkcs1, _bits, :sha384}}),
    do: {{1, 2, 840, 113_549, 1, 1, 12}, :asn1_NOVALUE}

  defp traditional_signature_algorithm({:algorithm, _, _, _, _, {:ecdsa, _curve_oid, _curve, _bytes, :sha256}}),
    do: {{1, 2, 840, 10_045, 4, 3, 2}, :asn1_NOVALUE}

  defp traditional_signature_algorithm({:algorithm, _, _, _, _, {:ecdsa, _curve_oid, _curve, _bytes, :sha384}}),
    do: {{1, 2, 840, 10_045, 4, 3, 3}, :asn1_NOVALUE}

  defp traditional_signature_algorithm({:algorithm, _, _, _, _, {:ecdsa, _curve_oid, _curve, _bytes, :sha512}}),
    do: {{1, 2, 840, 10_045, 4, 3, 4}, :asn1_NOVALUE}

  defp traditional_signature_algorithm({:algorithm, _, _, _, _, {:eddsa, :ed25519, _bytes, _signature_bytes}}),
    do: {@ed25519_oid, :asn1_NOVALUE}

  defp traditional_signature_algorithm({:algorithm, _, _, _, _, {:eddsa, :ed448, _bytes, _signature_bytes}}),
    do: {@ed448_oid, :asn1_NOVALUE}

  defp hash_oid(:sha256), do: @sha256_oid
  defp hash_oid(:sha384), do: @sha384_oid

  defp verify_classical_signature(plain, tbs_der, issuer) do
    {:ok, {_tag, oid, parameters}} =
      signature_algorithm(certificate(plain, :signatureAlgorithm), [
        :AlgorithmIdentifier,
        :Certificate_algorithmIdentifier
      ])

    issuer_otp = :public_key.pkix_decode_cert(issuer.surrogate, :otp)
    issuer_otp_spki = issuer_otp |> otp_certificate(:tbsCertificate) |> otp_tbs_certificate(:subjectPublicKeyInfo)

    if X509.signature_oid_compatible_with_spki?(oid, issuer_otp_spki) do
      signature = certificate(plain, :signature)
      issuer_tbs = certificate(issuer.plain, :tbsCertificate)
      issuer_spki = tbs_certificate(issuer_tbs, :subjectPublicKeyInfo)
      issuer_der = :public_key.der_encode(:SubjectPublicKeyInfo, issuer_spki)
      issuer_key = :public_key.pem_entry_decode({:SubjectPublicKeyInfo, issuer_der, :not_encrypted})

      do_verify_classical_signature(oid, parameters, tbs_der, signature, issuer_key)
    else
      false
    end
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp do_verify_classical_signature({1, 2, 840, 113_549, 1, 1, 11}, params, tbs, signature, key)
       when params in [:NULL, :asn1_NOVALUE, <<5, 0>>], do: :public_key.verify(tbs, :sha256, signature, key)

  defp do_verify_classical_signature({1, 2, 840, 113_549, 1, 1, 12}, params, tbs, signature, key)
       when params in [:NULL, :asn1_NOVALUE, <<5, 0>>], do: :public_key.verify(tbs, :sha384, signature, key)

  defp do_verify_classical_signature({1, 2, 840, 113_549, 1, 1, 13}, params, tbs, signature, key)
       when params in [:NULL, :asn1_NOVALUE, <<5, 0>>], do: :public_key.verify(tbs, :sha512, signature, key)

  defp do_verify_classical_signature({1, 2, 840, 10_045, 4, 3, 2}, :asn1_NOVALUE, tbs, signature, key),
    do: :public_key.verify(tbs, :sha256, signature, key)

  defp do_verify_classical_signature({1, 2, 840, 10_045, 4, 3, 3}, :asn1_NOVALUE, tbs, signature, key),
    do: :public_key.verify(tbs, :sha384, signature, key)

  defp do_verify_classical_signature({1, 2, 840, 10_045, 4, 3, 4}, :asn1_NOVALUE, tbs, signature, key),
    do: :public_key.verify(tbs, :sha512, signature, key)

  defp do_verify_classical_signature(oid, :asn1_NOVALUE, tbs, signature, key)
       when oid in [@ed25519_oid, @ed448_oid, @mldsa44_oid, @mldsa65_oid, @mldsa87_oid],
       do: :public_key.verify(tbs, :none, signature, key)

  defp do_verify_classical_signature(@rsa_pss_oid, params, tbs, signature, key),
    do: verify_classical_pss(tbs, signature, key, params)

  defp do_verify_classical_signature(_oid, _params, _tbs, _signature, _key), do: false

  defp verify_classical_pss(tbs_der, signature, issuer_key, params) do
    {tag, hash_algorithm, mgf_algorithm, salt_length, 1} = decode_pss_parameters(params)
    {:HashAlgorithm, hash_oid, _} = hash_algorithm
    {:MaskGenAlgorithm, @mgf1_oid, {:HashAlgorithm, ^hash_oid, _}} = mgf_algorithm

    true = tag in [:RSASSA_PSS_params, :"RSASSA-PSS-params"]
    digests = %{@sha256_oid => :sha256, @sha384_oid => :sha384, @sha512_oid => :sha512}
    digest = Map.fetch!(digests, hash_oid)

    :public_key.verify(tbs_der, digest, signature, issuer_key,
      rsa_padding: :rsa_pkcs1_pss_padding,
      rsa_mgf1_md: digest,
      rsa_pss_saltlen: salt_length
    )
  end

  defp decode_pss_parameters(encoded) when is_binary(encoded), do: :public_key.der_decode(:"RSASSA-PSS-params", encoded)
  defp decode_pss_parameters(parameters), do: parameters

  defp certificate_tbs_der(der) do
    with {0x30, certificate_body, ""} <- der_value(der),
         {_tag, _value, rest} <- der_value(certificate_body) do
      size = byte_size(certificate_body) - byte_size(rest)
      {:ok, binary_part(certificate_body, 0, size)}
    else
      _ -> :error
    end
  end

  defp der_value(<<tag, length, rest::binary>>) when length < 128 do
    <<value::binary-size(^length), tail::binary>> = rest
    {tag, value, tail}
  end

  defp der_value(<<tag, length, rest::binary>>) when length in 129..131 do
    count = length - 128
    <<length_bytes::binary-size(^count), rest::binary>> = rest
    <<first, _::binary>> = length_bytes
    size = :binary.decode_unsigned(length_bytes)
    true = first != 0 and size >= 128
    <<value::binary-size(^size), tail::binary>> = rest
    {tag, value, tail}
  end
end
