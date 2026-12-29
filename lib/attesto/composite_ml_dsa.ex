defmodule Attesto.CompositeMLDSA do
  @moduledoc false

  # RFC 10073 Composite ML-DSA, shared by X.509 path validation
  # (`Attesto.X509.CompositeMLDSA`) and JOSE (`Attesto.JWS.CompositeMLDSA`):
  # the algorithm table, the component encodings used by SerializePublicKey,
  # SerializePrivateKey and SerializeSignatureValue, the message
  # representative M', and the component operations.
  #
  # Every function here fails closed: a malformed input gives `:error`,
  # `false`, or `{:error, reason}`, never an exception.

  alias Attesto.Key

  @prefix "CompositeAlgorithmSignatures2025"
  @seed_bytes 32
  @rsa_encryption_oid {1, 2, 840, 113_549, 1, 1, 1}
  @ec_public_key_oid {1, 2, 840, 10_045, 2, 1}
  @ed25519_oid {1, 3, 101, 112}
  @ed448_oid {1, 3, 101, 113}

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
  @native_cache_key {__MODULE__, :native_mldsa}

  @type metadata :: {:algorithm, String.t(), String.t(), atom(), atom(), tuple()}

  @spec prefix() :: binary()
  def prefix, do: @prefix

  @spec oids() :: [tuple()]
  def oids, do: @oids

  @spec fetch(term()) :: {:ok, metadata()} | :error
  def fetch(oid), do: Map.fetch(@algorithms, oid)

  @spec mldsa_parameters(atom()) :: %{oid: tuple(), public_bytes: pos_integer(), signature_bytes: pos_integer()}
  def mldsa_parameters(mldsa), do: Map.fetch!(@mldsa, mldsa)

  # -- message representative ---------------------------------------------------

  # RFC 10073: M' = Prefix || Label || len(ctx) || ctx || PH(M).
  @spec message_representative(metadata(), binary(), binary()) :: binary()
  def message_representative({:algorithm, _name, label, ph, _mldsa, _traditional}, message, context) do
    @prefix <> label <> <<byte_size(context)>> <> context <> prehash(ph, message)
  end

  defp prehash(:sha256, message), do: :crypto.hash(:sha256, message)
  defp prehash(:sha512, message), do: :crypto.hash(:sha512, message)
  defp prehash(:shake256_64, message), do: :crypto.hash_xof(:shake256, message, 512)

  # -- serialized public keys and signatures ------------------------------------

  @spec split_public_key(metadata(), binary()) :: {:ok, binary(), binary()} | :error
  def split_public_key({:algorithm, _name, _label, _ph, mldsa, _traditional}, public_key) do
    size = @mldsa[mldsa].public_bytes

    case public_key do
      <<mldsa_public::binary-size(^size), traditional_public::binary>> when traditional_public != "" ->
        {:ok, mldsa_public, traditional_public}

      _ ->
        :error
    end
  end

  @spec split_signature(metadata(), binary()) :: {:ok, binary(), binary()} | :error
  def split_signature({:algorithm, _name, _label, _ph, mldsa, _traditional}, signature) do
    size = @mldsa[mldsa].signature_bytes

    case signature do
      <<mldsa_signature::binary-size(^size), traditional_signature::binary>> when traditional_signature != "" ->
        {:ok, mldsa_signature, traditional_signature}

      _ ->
        :error
    end
  end

  @spec valid_traditional_public_key?(metadata(), binary()) :: boolean()
  def valid_traditional_public_key?({:algorithm, _, _, _, _, {:rsa_pss, bits, _, _}}, encoded),
    do: valid_rsa_public_key?(encoded, bits)

  def valid_traditional_public_key?({:algorithm, _, _, _, _, {:rsa_pkcs1, bits, _}}, encoded),
    do: valid_rsa_public_key?(encoded, bits)

  def valid_traditional_public_key?(
        {:algorithm, _, _, _, _, {:ecdsa, _oid, curve, bytes, _digest}},
        <<4, _::binary>> = encoded
      ) do
    byte_size(encoded) == bytes and curve in :crypto.supports(:curves) and valid_ec_point?(curve, encoded)
  end

  def valid_traditional_public_key?({:algorithm, _, _, _, _, {:eddsa, curve, bytes, _signature_bytes}}, encoded)
      when is_binary(encoded), do: byte_size(encoded) == bytes and Key.valid_edwards_public_key?(curve, encoded)

  def valid_traditional_public_key?(_metadata, _encoded), do: false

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
    with {:ok, %{prime: p, a: a, b: b, coordinate_bytes: coord_size}} <- prime_curve(curve),
         true <- byte_size(coordinates) == 2 * coord_size do
      <<x_bytes::binary-size(^coord_size), y_bytes::binary-size(^coord_size)>> = coordinates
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

  defp prime_curve(curve) do
    # `apply/3` because Dialyzer's success typing for `:crypto.ec_curve/1`
    # covers only binary-field curves; every curve passed here is prime-field.
    # credo:disable-for-next-line Credo.Check.Refactor.Apply
    case apply(:crypto, :ec_curve, [curve]) do
      {{:prime_field, prime_bytes}, {a_bytes, b_bytes, _seed}, _base, order, cofactor} ->
        if decode_unsigned(cofactor) == 1 do
          {:ok,
           %{
             prime: :binary.decode_unsigned(prime_bytes),
             a: :binary.decode_unsigned(a_bytes),
             b: :binary.decode_unsigned(b_bytes),
             order: decode_unsigned(order),
             coordinate_bytes: byte_size(prime_bytes)
           }}
        else
          :error
        end

      _ ->
        :error
    end
  rescue
    _ -> :error
  catch
    _, _ -> :error
  end

  defp decode_unsigned(value) when is_binary(value), do: :binary.decode_unsigned(value)
  defp decode_unsigned(value) when is_integer(value), do: value
  defp decode_unsigned(_value), do: 0

  @spec valid_traditional_signature?(metadata(), binary()) :: boolean()
  def valid_traditional_signature?({:algorithm, _, _, _, _, {:rsa_pss, bits, _, _}}, signature),
    do: byte_size(signature) == div(bits, 8)

  def valid_traditional_signature?({:algorithm, _, _, _, _, {:rsa_pkcs1, bits, _}}, signature),
    do: byte_size(signature) == div(bits, 8)

  # A DER Ecdsa-Sig-Value with positive r and s; re-encoding must give the
  # same bytes, so BER forms and non-minimal integers are refused.
  def valid_traditional_signature?({:algorithm, _, _, _, _, {:ecdsa, _oid, _curve, _bytes, _digest}}, signature) do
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

  def valid_traditional_signature?({:algorithm, _, _, _, _, {:eddsa, _curve, _bytes, signature_bytes}}, signature),
    do: byte_size(signature) == signature_bytes

  @doc false
  # The largest encoded traditional signature of an algorithm.
  @spec max_traditional_signature_bytes(metadata()) :: pos_integer()
  def max_traditional_signature_bytes({:algorithm, _, _, _, _, {:rsa_pss, bits, _, _}}), do: div(bits, 8)
  def max_traditional_signature_bytes({:algorithm, _, _, _, _, {:rsa_pkcs1, bits, _}}), do: div(bits, 8)

  # SEQUENCE header plus two INTEGERs of up to n + 1 bytes each with their
  # headers, where n is the coordinate size. Every curve here keeps this under
  # 128 bytes except P-521, whose SEQUENCE needs a two-byte length.
  def max_traditional_signature_bytes({:algorithm, _, _, _, _, {:ecdsa, _oid, _curve, point_bytes, _digest}}) do
    integer_bytes = 2 * (div(point_bytes - 1, 2) + 3)
    if integer_bytes < 128, do: integer_bytes + 2, else: integer_bytes + 3
  end

  def max_traditional_signature_bytes({:algorithm, _, _, _, _, {:eddsa, _curve, _bytes, signature_bytes}}),
    do: signature_bytes

  # -- traditional component verification ---------------------------------------

  @spec verify_traditional(metadata(), binary(), binary(), binary()) :: boolean()
  def verify_traditional(metadata, message, signature, public_key) do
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

  @spec traditional_spki(metadata(), binary(), :decoded_parameters | :encoded_parameters) :: tuple()
  def traditional_spki({:algorithm, _, _, _, _, {:rsa_pss, _bits, _digest, _salt}}, public_key, _encoding),
    do: {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @rsa_encryption_oid, :asn1_NOVALUE}, public_key}

  def traditional_spki({:algorithm, _, _, _, _, {:rsa_pkcs1, _bits, _digest}}, public_key, _encoding),
    do: {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @rsa_encryption_oid, :asn1_NOVALUE}, public_key}

  def traditional_spki({:algorithm, _, _, _, _, {:ecdsa, curve_oid, _curve, _bytes, _digest}}, public_key, encoding) do
    parameters = algorithm_parameters({:namedCurve, curve_oid}, encoding)
    {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @ec_public_key_oid, parameters}, public_key}
  end

  def traditional_spki({:algorithm, _, _, _, _, {:eddsa, :ed25519, _bytes, _signature_bytes}}, public_key, _encoding),
    do: {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @ed25519_oid, :asn1_NOVALUE}, public_key}

  def traditional_spki({:algorithm, _, _, _, _, {:eddsa, :ed448, _bytes, _signature_bytes}}, public_key, _encoding),
    do: {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @ed448_oid, :asn1_NOVALUE}, public_key}

  @spec algorithm_parameters(term(), :decoded_parameters | :encoded_parameters) :: term()
  def algorithm_parameters(parameters, :decoded_parameters), do: parameters

  def algorithm_parameters({:namedCurve, oid}, :encoded_parameters),
    do: :public_key.der_encode(:EcpkParameters, {:namedCurve, oid})

  def algorithm_parameters(parameters, :encoded_parameters),
    do: :public_key.der_encode(:"RSASSA-PSS-params", parameters)

  # -- native ML-DSA (OTP :crypto) ----------------------------------------------
  #
  # Composite signing passes the label as the ML-DSA context string, which
  # `:crypto` accepts from OTP 29.2 (`{context_string, Ctx}`), and keeps the
  # ML-DSA private key as its FIPS 204 seed, which needs
  # `:crypto.generate_key/3` with `{seed, Seed}`. Both are probed once.

  @doc false
  # Whether the running `:crypto` can sign, verify and generate keys for an
  # algorithm without an OpenSSL executable. RSA traditional components are
  # verify-only here and report `false`.
  @spec native_supported?(metadata()) :: boolean()
  def native_supported?({:algorithm, _name, _label, _ph, mldsa, traditional}) do
    native_mldsa?() and mldsa in public_key_algorithms() and native_traditional?(traditional)
  end

  def native_supported?(_metadata), do: false

  defp native_traditional?({:ecdsa, _oid, curve, _bytes, _digest}),
    do: :ecdsa in public_key_algorithms() and curve in :crypto.supports(:curves)

  defp native_traditional?({:eddsa, curve, _bytes, _signature_bytes}),
    do: :eddsa in public_key_algorithms() and curve in :crypto.supports(:curves)

  defp native_traditional?(_traditional), do: false

  defp public_key_algorithms do
    :crypto.supports(:public_keys)
  rescue
    _ -> []
  end

  defp native_mldsa? do
    case :persistent_term.get(@native_cache_key, :uncached) do
      :uncached ->
        supported = probe_native_mldsa()
        :persistent_term.put(@native_cache_key, supported)
        supported

      cached ->
        cached
    end
  end

  defp probe_native_mldsa do
    seed = <<0::size(@seed_bytes)-unit(8)>>
    context = "attesto-composite-probe"
    {public, _expanded} = :crypto.generate_key(:mldsa44, [], {:seed, seed})
    signature = :crypto.sign(:mldsa44, :none, "probe", {:seed, seed}, [{:context_string, context}])

    :crypto.verify(:mldsa44, :none, "probe", signature, public, [{:context_string, context}]) and
      not :crypto.verify(:mldsa44, :none, "probe", signature, public, [])
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  @doc false
  # Verify a serialized composite signature with `:crypto` alone. Both
  # components must verify.
  @spec verify(metadata(), binary(), binary(), binary(), binary()) :: boolean()
  def verify(metadata, message, signature, public_key, context)
      when is_binary(message) and is_binary(signature) and is_binary(public_key) and is_binary(context) and
             byte_size(context) <= 255 do
    with true <- native_supported?(metadata),
         {:ok, mldsa_public, traditional_public} <- split_public_key(metadata, public_key),
         true <- valid_traditional_public_key?(metadata, traditional_public),
         {:ok, mldsa_signature, traditional_signature} <- split_signature(metadata, signature),
         true <- valid_traditional_signature?(metadata, traditional_signature) do
      representative = message_representative(metadata, message, context)

      verify_mldsa(metadata, representative, mldsa_signature, mldsa_public) and
        verify_traditional(metadata, representative, traditional_signature, traditional_public)
    else
      _ -> false
    end
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  def verify(_metadata, _message, _signature, _public_key, _context), do: false

  defp verify_mldsa({:algorithm, _name, label, _ph, mldsa, _traditional}, message, signature, public_key) do
    :crypto.verify(mldsa, :none, message, signature, public_key, [{:context_string, label}])
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  @doc false
  # Sign with a serialized composite private key (SerializePrivateKey). The
  # private key must belong to `public_key`; both components are verified
  # before the signature is returned.
  @spec sign(metadata(), binary(), binary(), binary(), binary()) ::
          {:ok, binary()} | {:error, :unsupported | :invalid_key | :signing_failed}
  def sign(metadata, message, private_key, public_key, context)
      when is_binary(message) and is_binary(private_key) and is_binary(public_key) and is_binary(context) and
             byte_size(context) <= 255 do
    with {:native, true} <- {:native, native_supported?(metadata)},
         {:ok, seed, traditional_private} <- split_private_key(metadata, private_key),
         {:ok, ^public_key} <- derive_public_key(metadata, seed, traditional_private) do
      representative = message_representative(metadata, message, context)
      mldsa_signature = sign_mldsa(metadata, representative, seed)
      traditional_signature = sign_traditional(metadata, representative, traditional_private)
      signature = mldsa_signature <> traditional_signature

      if verify(metadata, message, signature, public_key, context),
        do: {:ok, signature},
        else: {:error, :signing_failed}
    else
      {:native, false} -> {:error, :unsupported}
      _ -> {:error, :invalid_key}
    end
  rescue
    _ -> {:error, :signing_failed}
  catch
    _, _ -> {:error, :signing_failed}
  end

  def sign(_metadata, _message, _private_key, _public_key, _context), do: {:error, :invalid_key}

  defp sign_mldsa({:algorithm, _name, label, _ph, mldsa, _traditional}, message, seed),
    do: :crypto.sign(mldsa, :none, message, {:seed, seed}, [{:context_string, label}])

  defp sign_traditional({:algorithm, _, _, _, _, {:ecdsa, _oid, curve, _bytes, digest}}, message, d),
    do: :crypto.sign(:ecdsa, digest, message, [d, curve])

  defp sign_traditional({:algorithm, _, _, _, _, {:eddsa, curve, _bytes, _signature_bytes}}, message, seed),
    do: :crypto.sign(:eddsa, :none, message, [seed, curve])

  @doc false
  # The serialized public key (SerializePublicKey) of a serialized private key.
  @spec public_key(metadata(), binary()) :: {:ok, binary()} | {:error, :unsupported | :invalid_key}
  def public_key(metadata, private_key) when is_binary(private_key) do
    with {:native, true} <- {:native, native_supported?(metadata)},
         {:ok, seed, traditional_private} <- split_private_key(metadata, private_key),
         {:ok, public_key} <- derive_public_key(metadata, seed, traditional_private) do
      {:ok, public_key}
    else
      {:native, false} -> {:error, :unsupported}
      _ -> {:error, :invalid_key}
    end
  end

  def public_key(_metadata, _private_key), do: {:error, :invalid_key}

  defp derive_public_key({:algorithm, _, _, _, mldsa, traditional} = metadata, seed, traditional_private) do
    {mldsa_public, _expanded} = :crypto.generate_key(mldsa, [], {:seed, seed})

    with {:ok, traditional_public} <- traditional_public_key(traditional, traditional_private),
         public_key = mldsa_public <> traditional_public,
         {:ok, ^mldsa_public, ^traditional_public} <- split_public_key(metadata, public_key),
         true <- valid_traditional_public_key?(metadata, traditional_public) do
      {:ok, public_key}
    else
      _ -> :error
    end
  rescue
    _ -> :error
  catch
    _, _ -> :error
  end

  defp traditional_public_key({:ecdsa, _oid, curve, point_bytes, _digest}, d) do
    {public, _private} = :crypto.generate_key(:ecdh, curve, d)
    if byte_size(public) == point_bytes, do: {:ok, public}, else: :error
  end

  defp traditional_public_key({:eddsa, curve, public_bytes, _signature_bytes}, seed) do
    {public, _private} = :crypto.generate_key(:eddsa, curve, seed)
    if byte_size(public) == public_bytes, do: {:ok, public}, else: :error
  end

  @doc false
  # A fresh key pair, serialized as {SerializePrivateKey, SerializePublicKey}.
  # Both component key generators run, as RFC 10073 requires.
  @spec generate_key(metadata()) :: {:ok, binary(), binary()} | {:error, :unsupported}
  def generate_key({:algorithm, _, _, _, _mldsa, traditional} = metadata) do
    with true <- native_supported?(metadata),
         seed = :crypto.strong_rand_bytes(@seed_bytes),
         {:ok, traditional_private} <- generate_traditional_private(traditional),
         private_key = seed <> encode_traditional_private(traditional, traditional_private),
         {:ok, public_key} <- public_key(metadata, private_key) do
      {:ok, private_key, public_key}
    else
      _ -> {:error, :unsupported}
    end
  rescue
    _ -> {:error, :unsupported}
  catch
    _, _ -> {:error, :unsupported}
  end

  def generate_key(_metadata), do: {:error, :unsupported}

  defp generate_traditional_private({:ecdsa, _oid, curve, point_bytes, _digest}) do
    {_public, d} = :crypto.generate_key(:ecdh, curve)
    {:ok, left_pad(d, div(point_bytes - 1, 2))}
  end

  defp generate_traditional_private({:eddsa, curve, _public_bytes, _signature_bytes}) do
    {_public, seed} = :crypto.generate_key(:eddsa, curve)
    {:ok, seed}
  end

  defp left_pad(bytes, size) when byte_size(bytes) >= size, do: bytes
  defp left_pad(bytes, size), do: :binary.copy(<<0>>, size - byte_size(bytes)) <> bytes

  # -- serialized private keys --------------------------------------------------

  @doc false
  # Split SerializePrivateKey output into the 32-byte ML-DSA seed and the raw
  # traditional private key: the ECDSA scalar d, read from the one
  # ECPrivateKey encoding RFC 10073 permits, or the EdDSA private key.
  @spec split_private_key(metadata(), binary()) :: {:ok, binary(), binary()} | :error
  def split_private_key({:algorithm, _, _, _, _mldsa, traditional}, private_key) when is_binary(private_key) do
    with <<seed::binary-size(@seed_bytes), encoded::binary>> <- private_key,
         {:ok, traditional_private} <- decode_traditional_private(traditional, encoded) do
      {:ok, seed, traditional_private}
    else
      _ -> :error
    end
  end

  def split_private_key(_metadata, _private_key), do: :error

  @doc false
  # The exact SerializePrivateKey length of an algorithm with a native
  # traditional component.
  @spec private_key_bytes(metadata()) :: pos_integer()
  def private_key_bytes({:algorithm, _, _, _, _mldsa, {:ecdsa, curve_oid, _curve, point_bytes, _digest}}) do
    d = :binary.copy(<<0>>, div(point_bytes - 1, 2))
    @seed_bytes + byte_size(ec_private_key_der(curve_oid, d))
  end

  def private_key_bytes({:algorithm, _, _, _, _mldsa, {:eddsa, _curve, public_bytes, _signature_bytes}}),
    do: @seed_bytes + public_bytes

  defp decode_traditional_private({:ecdsa, curve_oid, curve, point_bytes, _digest}, encoded) do
    size = div(point_bytes - 1, 2)

    # RFC 10073 and draft-ietf-jose-pq-composite-sigs Section 4.2.2: version 1,
    # the scalar as a fixed-length OCTET STRING, the named curve, and no
    # publicKey field. Rebuilding the encoding from d and comparing refuses
    # every other form, including ones RFC 5915 allows.
    with <<_header::binary-size(7), d::binary-size(^size), _parameters::binary>> <- encoded,
         true <- ec_private_key_der(curve_oid, d) == encoded,
         {:ok, %{order: order}} <- prime_curve(curve),
         scalar = :binary.decode_unsigned(d),
         true <- scalar > 0 and scalar < order do
      {:ok, d}
    else
      _ -> :error
    end
  end

  defp decode_traditional_private({:eddsa, _curve, public_bytes, _signature_bytes}, encoded) do
    if byte_size(encoded) == public_bytes, do: {:ok, encoded}, else: :error
  end

  defp decode_traditional_private(_traditional, _encoded), do: :error

  defp encode_traditional_private({:ecdsa, curve_oid, _curve, _point_bytes, _digest}, d),
    do: ec_private_key_der(curve_oid, d)

  defp encode_traditional_private({:eddsa, _curve, _public_bytes, _signature_bytes}, seed), do: seed

  # ECPrivateKey { version 1, privateKey d, parameters [0] namedCurve }. Every
  # RFC 10073 curve keeps each length under 128, so all lengths are one byte.
  defp ec_private_key_der(curve_oid, d) do
    curve = :public_key.der_encode(:EcpkParameters, {:namedCurve, curve_oid})
    body = <<2, 1, 1, 4, byte_size(d)>> <> d <> <<0xA0, byte_size(curve)>> <> curve
    <<0x30, byte_size(body)>> <> body
  end
end
