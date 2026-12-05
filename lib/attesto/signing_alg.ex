defmodule Attesto.SigningAlg do
  @moduledoc """
  Key-derived JOSE signing algorithm helpers.

  Attesto treats the algorithm as metadata of the trusted key selected by
  `kid`, never as policy learned from the presented token. RSA keys infer
  RS256 (RSASSA-PKCS1-v1_5) as the JWA default for the `RSA` key type, while
  EC and OKP keys infer their explicit curve-specific JOSE algorithm from the
  public JWK curve (`ES256`/`ES384`/`ES512`, and RFC 9864 `Ed25519`/`Ed448`).
  Legacy `EdDSA` remains accepted for verification and can still be selected
  explicitly through keystore metadata; RFC 9864 deprecates `EdDSA`. RSA
  deployments that intentionally use PS256 can likewise label the key through
  keystore metadata. Ed448 requires a JOSE backend with Curve448 and SHAKE256
  support.
  """

  alias Attesto.{Key, Thumbprint}

  @type alg :: String.t()

  @type oidc_hash_profile ::
          {:fixed, :sha256 | :sha384 | :sha512, pos_integer()}
          | {:xof, :shake256, pos_integer(), pos_integer()}

  @allowed ~w(RS256 PS256 ES256 ES384 ES512 EdDSA Ed25519 Ed448)
  @compatible_classical_algs @allowed ++ ~w(RS384 RS512 PS384 PS512)
  @post_quantum_algs ~w(ML-DSA-44 ML-DSA-65 ML-DSA-87)
  @verification_algs @allowed ++ @post_quantum_algs ++ ~w(RS384 RS512 PS384 PS512 HS256 HS384 HS512 ES256K)

  @doc "Classical algorithms Attesto enables by default when backed by a matching key."
  @spec allowed() :: [alg()]
  def allowed, do: @allowed

  @doc "RFC 9964 algorithms available only through an explicit post-quantum policy opt-in."
  @spec post_quantum_algs() :: [alg()]
  def post_quantum_algs, do: @post_quantum_algs

  @doc false
  @spec post_quantum_alg?(term()) :: boolean()
  def post_quantum_alg?(alg), do: alg in @post_quantum_algs

  @fapi_algs ~w(PS256 ES256 EdDSA Ed25519)
  @fapi_min_rsa_modulus_bits 2048

  @doc """
  Signing algorithms permitted for FAPI 2 client authentication and, when a
  signed Request Object is processed, its signature: PS256, ES256, legacy
  EdDSA over Ed25519, and RFC 9864 Ed25519.

  The algorithm list alone cannot express legacy EdDSA's curve. Verifiers
  using this policy also call `fapi_compatible?/2`, which requires an RSA
  modulus of at least 2048 bits and rejects an Ed448 key even when its trusted
  metadata uses the legacy `EdDSA` identifier.

  RS256 (RSASSA-PKCS1-v1_5) is deliberately excluded - FAPI 2 mandates PS256
  for RSA keys. This is the policy gate for verifying a signature a *client*
  presents; it is narrower than `allowed/0`, which still admits RS256 for the
  provider's own token signing.
  """
  @spec fapi_algs() :: [alg()]
  def fapi_algs, do: @fapi_algs

  @doc """
  Default set of algorithms accepted for signatures a *client* presents
  (client assertions and request objects).

  Equal to `fapi_algs/0`: PS256, ES256, legacy EdDSA over Ed25519, and explicit
  Ed25519. A host with a non-FAPI profile can pass an explicit `:accepted_algs`
  option to the relevant verifier. Algorithm lists never relax the FAPI 2
  key-strength and curve gates; only explicit `enforce_fapi_alg_policy: false`
  selects a broader profile. An empty list always denies all algorithms.
  """
  @spec default_client_algs() :: [alg()]
  def default_client_algs, do: @fapi_algs

  @doc false
  @spec default_fapi_policy?() :: boolean()
  def default_fapi_policy?, do: true

  @doc false
  @deprecated "use default_fapi_policy?/0"
  @spec default_fapi_policy?(keyword()) :: boolean()
  def default_fapi_policy?(_opts), do: default_fapi_policy?()

  @doc false
  @spec valid_verification_algorithms?(term()) :: boolean()
  def valid_verification_algorithms?(algs) when is_list(algs) do
    Enum.all?(algs, &(&1 in @verification_algs)) and length(Enum.uniq(algs)) == length(algs)
  end

  def valid_verification_algorithms?(_algs), do: false

  @doc false
  @spec verification_algs(alg(), JOSE.JWK.t() | map()) :: [alg()]
  def verification_algs(alg, %JOSE.JWK{keys: :undefined} = jwk) when alg in ["EdDSA", "Ed25519", "Ed448"] do
    case public_fields(jwk) do
      %{"kty" => "OKP", "crv" => "Ed25519"} when alg in ["EdDSA", "Ed25519"] ->
        if alg == "EdDSA", do: ["EdDSA", "Ed25519"], else: ["Ed25519", "EdDSA"]

      %{"kty" => "OKP", "crv" => "Ed448"} when alg in ["EdDSA", "Ed448"] ->
        if alg == "EdDSA", do: ["EdDSA", "Ed448"], else: ["Ed448", "EdDSA"]

      _other ->
        [alg]
    end
  end

  def verification_algs(alg, _jwk), do: [alg]

  @doc false
  @spec equivalent_okp_algs?(term(), term(), map()) :: boolean()
  def equivalent_okp_algs?(alg, alg, _fields), do: true

  def equivalent_okp_algs?("EdDSA", crv, %{"kty" => "OKP", "crv" => crv}) when crv in ["Ed25519", "Ed448"], do: true

  def equivalent_okp_algs?(crv, "EdDSA", %{"kty" => "OKP", "crv" => crv}) when crv in ["Ed25519", "Ed448"], do: true

  def equivalent_okp_algs?(_alg_a, _alg_b, _fields), do: false

  @doc """
  Resolve the algorithm for a key in `keystore`.

  Resolution order:

    * per-key metadata from `key_algs/0`, keyed by RFC 7638 `kid`
    * the trusted JWK's `alg` member, when present
    * `signing_alg/0` for the current signing key only
    * inference from the JWK type/curve
  """
  @spec for_key(module(), String.t(), keyword()) :: alg()
  def for_key(keystore, pem, opts \\ []) when is_atom(keystore) and is_binary(pem) do
    for_jwk(keystore, Key.jwk(pem), opts)
  end

  @doc """
  Resolve the algorithm for an already parsed key in the keystore.

  This is the key-preserving counterpart to for_key/3; callers that already
  loaded a PEM can derive its algorithm without parsing the PEM a second time.
  """
  @spec for_jwk(module(), JOSE.JWK.t() | map(), keyword()) :: alg()
  def for_jwk(keystore, jwk, opts \\ [])

  def for_jwk(keystore, %JOSE.JWK{} = jwk, opts) when is_atom(keystore) and is_list(opts) do
    do_for_jwk(keystore, jwk, opts)
  end

  def for_jwk(keystore, %{"kty" => "AKP"} = jwk, opts) when is_atom(keystore) and is_list(opts) do
    do_for_jwk(keystore, jwk, opts)
  end

  def for_jwk(keystore, %{"kty" => _kty} = jwk, opts) when is_atom(keystore) and is_list(opts) do
    do_for_jwk(keystore, jwk, opts)
  end

  defp do_for_jwk(keystore, jwk, opts) do
    {:ok, kid} = Thumbprint.of_jwk(jwk)

    key_algs(keystore)
    |> Map.get(kid)
    |> fallback_jwk_alg(jwk)
    |> fallback_signing_alg(keystore, opts)
    |> fallback_inferred_alg(jwk)
    |> validate_for_key!(jwk)
  end

  @doc """
  Validate an algorithm and bind it to a compatible trusted key.

  RFC 9864's explicit `Ed25519` and `Ed448` identifiers require the matching
  OKP curve. Legacy `EdDSA` remains compatible with either curve. RSA and EC
  algorithms are likewise checked against their key type and curve so trusted
  metadata cannot relabel a key with an incompatible algorithm.
  """
  @spec validate_for_key!(term(), JOSE.JWK.t() | map()) :: alg()
  def validate_for_key!(alg, jwk) when is_struct(jwk, JOSE.JWK) or is_map(jwk) do
    alg = validate_key_algorithm!(alg)
    fields = public_fields(jwk)

    if compatible?(alg, fields) do
      alg
    else
      raise ArgumentError,
            "signing algorithm #{inspect(alg)} is not compatible with trusted key " <>
              "#{inspect(Map.take(fields, ["kty", "crv"]))}"
    end
  end

  @doc """
  Return every Attesto signing algorithm compatible with a parsed public key.

  The result begins in `allowed/0` order. RSA keys additionally expose the
  RS384/RS512 and PS384/PS512 families accepted by Attesto's explicit DPoP and
  verification policies;
  Edwards keys include both the legacy EdDSA name and their explicit RFC 9864
  algorithm name. Unsupported key types or curves return an empty list. Pass
  `post_quantum: true` to include the compatible RFC 9964 ML-DSA algorithm for
  an AKP key; the default remains classical.
  """
  @spec compatible_algs(JOSE.JWK.t() | map(), keyword()) :: [alg()]
  def compatible_algs(jwk, opts \\ []) when (is_struct(jwk, JOSE.JWK) or is_map(jwk)) and is_list(opts) do
    fields = public_fields(jwk)

    algorithms =
      if Keyword.get(opts, :post_quantum, false) == true,
        do: @compatible_classical_algs ++ @post_quantum_algs,
        else: @compatible_classical_algs

    Enum.filter(algorithms, &compatible?(&1, fields))
  rescue
    _error -> []
  catch
    _kind, _reason -> []
  end

  @doc """
  Whether `alg` and its trusted key satisfy Attesto's default FAPI policy.

  RSA keys require a modulus of at least 2048 bits. The legacy `EdDSA`
  identifier is accepted only over an Ed25519 key. Ed448 and weaker RSA keys
  remain available to callers that explicitly select a non-FAPI algorithm
  policy.
  """
  @spec fapi_compatible?(term(), JOSE.JWK.t() | map()) :: boolean()
  def fapi_compatible?(alg, jwk) when is_struct(jwk, JOSE.JWK) or is_map(jwk) do
    alg = validate_for_key!(alg, jwk)
    fields = public_fields(jwk)

    alg in @fapi_algs and fapi_key_compatible?(alg, fields)
  rescue
    _ -> false
  end

  @doc """
  Whether an RSA JWK's unsigned modulus is at least `minimum_bits` long.

  Returns `false` for a non-RSA key or malformed modulus. This keeps protocol
  policy checks independent from JOSE's backend-specific key representation.
  """
  @spec rsa_modulus_at_least?(JOSE.JWK.t(), pos_integer()) :: boolean()
  def rsa_modulus_at_least?(%JOSE.JWK{} = jwk, minimum_bits) when is_integer(minimum_bits) and minimum_bits > 0 do
    fields = public_fields(jwk)
    Map.get(fields, "kty") == "RSA" and rsa_modulus_bits(fields) >= minimum_bits
  rescue
    _ -> false
  end

  # 8192-bit ceiling: verifying against a larger modulus (or a large public
  # exponent) is an unbounded modexp on a BEAM scheduler - an availability DoS,
  # not a signature bypass.
  @max_rsa_modulus_bytes 1024
  @max_rsa_exponent 65_537

  @doc """
  Returns `true` iff an RSA verification key's parameters are within safe
  bounds: modulus at most 8192 bits and public exponent an odd integer in
  `3..65537`. Non-RSA keys pass (not RSA's concern).

  This is a fail-closed DoS guard evaluated on the RAW base64url `n`/`e` - the
  encoded byte length is bounded BEFORE any bignum decode - so an attacker-
  supplied key with a multi-hundred-KB exponent or an oversized modulus is
  rejected in microseconds instead of pinning a scheduler inside
  OpenSSL/JOSE `modexp`. Call it at every gate that admits an untrusted key
  before handing it to a verifier.
  """
  @spec rsa_params_ok?(map()) :: boolean()
  def rsa_params_ok?(%{"kty" => "RSA", "n" => n, "e" => e}), do: rsa_modulus_ok?(n) and rsa_exponent_ok?(e)
  def rsa_params_ok?(%{"kty" => "RSA"}), do: false
  def rsa_params_ok?(_fields), do: true

  defp rsa_modulus_ok?(encoded) when is_binary(encoded) do
    case Base.url_decode64(encoded, padding: false) do
      {:ok, bytes} -> byte_size(bytes) >= 1 and byte_size(bytes) <= @max_rsa_modulus_bytes
      _other -> false
    end
  end

  defp rsa_modulus_ok?(_encoded), do: false

  defp rsa_exponent_ok?(encoded) when is_binary(encoded) do
    with {:ok, bytes} <- Base.url_decode64(encoded, padding: false),
         true <- byte_size(bytes) >= 1 and byte_size(bytes) <= 4 do
      exponent = :binary.decode_unsigned(bytes)
      exponent >= 3 and exponent <= @max_rsa_exponent and rem(exponent, 2) == 1
    else
      _other -> false
    end
  end

  defp rsa_exponent_ok?(_encoded), do: false

  @doc """
  The unique signing algorithms across a keystore's verification keys.

  Used to advertise the algorithms the server itself signs with (the
  `id_token_signing_alg_values_supported` and the JARM
  `authorization_signing_alg_values_supported`, which share the same keys).
  Returns `[]` when the keystore exposes no verification keys (or resolution
  fails), leaving the caller to apply any default.
  """
  @spec keystore_algs(module()) :: [alg()]
  def keystore_algs(keystore) when is_atom(keystore) do
    keystore
    |> Attesto.Keystore.verification_keys()
    |> Enum.map(& &1.alg)
    |> Enum.uniq()
  rescue
    _ -> []
  end

  @doc "Infer the default algorithm from a parsed JWK or raw public JWK map."
  @spec infer(JOSE.JWK.t() | map()) :: alg()
  def infer(%JOSE.JWK{} = jwk) do
    jwk
    |> public_fields()
    |> infer_from_fields()
  end

  def infer(fields) when is_map(fields), do: infer_from_fields(fields)

  @doc """
  Return the fixed digest associated with an ID Token signing algorithm.

  Deprecated because EdDSA's digest is curve-dependent. Its keyless EdDSA
  result corresponds to Ed25519; use `oidc_hash_profile/2` or `oidc_hash/3`
  for key-aware calculation.
  """
  @deprecated "EdDSA is curve-dependent; use oidc_hash_profile/2 or oidc_hash/3"
  @spec hash_alg(alg()) :: :sha256 | :sha384 | :sha512
  def hash_alg(alg) do
    case validate_key_algorithm!(alg) do
      alg when alg in ~w(RS256 PS256 ES256) ->
        :sha256

      "ES384" ->
        :sha384

      alg when alg in ~w(ES512 EdDSA Ed25519) ->
        :sha512

      "Ed448" ->
        raise ArgumentError, "Ed448 uses SHAKE256; use oidc_hash_profile/2 or oidc_hash/3"

      alg when alg in ~w(ML-DSA-44 ML-DSA-65 ML-DSA-87) ->
        raise ArgumentError, "#{alg} has no OIDC hash-claim profile"
    end
  end

  @doc """
  Return half the fixed digest length for an ID Token signing algorithm.

  Deprecated because EdDSA's digest length is curve-dependent. Its keyless
  EdDSA result corresponds to Ed25519; use `oidc_hash_profile/2` or
  `oidc_hash/3` for key-aware calculation.
  """
  @deprecated "EdDSA is curve-dependent; use oidc_hash_profile/2 or oidc_hash/3"
  @spec hash_half_bytes(alg()) :: pos_integer()
  def hash_half_bytes(alg) do
    case validate_key_algorithm!(alg) do
      alg when alg in ~w(RS256 PS256 ES256) ->
        16

      "ES384" ->
        24

      alg when alg in ~w(ES512 EdDSA Ed25519) ->
        32

      "Ed448" ->
        raise ArgumentError, "Ed448 uses SHAKE256; use oidc_hash_profile/2 or oidc_hash/3"

      alg when alg in ~w(ML-DSA-44 ML-DSA-65 ML-DSA-87) ->
        raise ArgumentError, "#{alg} has no OIDC hash-claim profile"
    end
  end

  @doc false
  @spec validate_verification_for_key!(term(), JOSE.JWK.t() | map()) :: alg()
  def validate_verification_for_key!(alg, jwk) when is_struct(jwk, JOSE.JWK) or is_map(jwk) do
    if alg not in @verification_algs do
      raise ArgumentError, "unsupported verification algorithm #{inspect(alg)}"
    end

    fields = public_fields(jwk)

    if verification_compatible?(alg, fields) do
      alg
    else
      raise ArgumentError,
            "verification algorithm #{inspect(alg)} is not compatible with trusted key " <>
              "#{inspect(Map.take(fields, ["kty", "crv"]))}"
    end
  end

  @doc """
  Return the OIDC hash profile bound to `alg` and a trusted key.

  Fixed-output hashes return `{:fixed, digest, half_bytes}`. Ed448 returns
  `{:xof, :shake256, output_bytes, half_bytes}`, making both SHAKE256 lengths
  explicit and avoiding the ambiguity of the keyless legacy helpers.
  """
  @spec oidc_hash_profile(alg(), JOSE.JWK.t() | map()) :: oidc_hash_profile()
  def oidc_hash_profile(alg, jwk) when is_struct(jwk, JOSE.JWK) or is_map(jwk) do
    do_oidc_hash_profile(validate_for_key!(alg, jwk), public_fields(jwk))
  end

  @doc """
  Calculate an OIDC `at_hash` / `c_hash` value for a key-bound algorithm.

  Applying OIDC's generic "hash associated with the signing algorithm" rule
  to RFC 8032, legacy EdDSA selects from the trusted key curve: SHA-512 (left
  32 bytes) for Ed25519, or SHAKE256 with 114 bytes of output (left 57 bytes)
  for Ed448. SHAKE256 is invoked through JOSE's configured SHA3 module,
  preserving the application's chosen pure-Erlang, NIF, or driver backend.
  """
  @spec oidc_hash(binary(), alg(), JOSE.JWK.t() | map()) :: String.t()
  def oidc_hash(value, alg, jwk) when is_binary(value) and (is_struct(jwk, JOSE.JWK) or is_map(jwk)) do
    profile = oidc_hash_profile(alg, jwk)

    profile
    |> digest(value)
    |> binary_part(0, profile_half_bytes(profile))
    |> Base.url_encode64(padding: false)
  end

  @doc "Validate that `alg` is one of Attesto's supported asymmetric JOSE algorithms."
  @spec validate!(term()) :: alg()
  def validate!(alg) when alg in @allowed, do: alg

  def validate!(alg) do
    raise ArgumentError,
          "unsupported signing algorithm #{inspect(alg)}; expected one of #{Enum.join(@allowed, ", ")}"
  end

  @doc false
  @spec validate_post_quantum!(term()) :: alg()
  def validate_post_quantum!(alg) when alg in @post_quantum_algs, do: alg

  def validate_post_quantum!(alg) do
    raise ArgumentError,
          "unsupported post-quantum signing algorithm #{inspect(alg)}; expected one of #{Enum.join(@post_quantum_algs, ", ")}"
  end

  defp validate_key_algorithm!(alg) when alg in @post_quantum_algs, do: validate_post_quantum!(alg)
  defp validate_key_algorithm!(alg), do: validate!(alg)

  defp key_algs(keystore) do
    if exports?(keystore, :key_algs, 0) do
      keystore.key_algs()
      |> Map.new(fn {kid, alg} -> {to_string(kid), alg} end)
    else
      %{}
    end
  end

  defp fallback_signing_alg(nil, keystore, opts) do
    if Keyword.get(opts, :signing?) && exports?(keystore, :signing_alg, 0),
      do: keystore.signing_alg()
  end

  defp fallback_signing_alg(alg, _keystore, _opts), do: alg

  defp fallback_jwk_alg(nil, jwk) do
    jwk
    |> public_fields()
    |> Map.get("alg")
  end

  defp fallback_jwk_alg(alg, _jwk), do: alg

  defp exports?(module, function, arity) do
    case Code.ensure_loaded(module) do
      {:module, ^module} -> function_exported?(module, function, arity)
      {:error, _reason} -> false
    end
  end

  defp fallback_inferred_alg(nil, jwk), do: infer(jwk)
  defp fallback_inferred_alg(alg, _jwk), do: alg

  defp public_fields(%JOSE.JWK{keys: :undefined} = jwk) do
    Attesto.Key.public_map(jwk)
  end

  defp public_fields(%{"kty" => "AKP"} = jwk), do: Attesto.Key.public_map(jwk)
  defp public_fields(%{"kty" => _kty} = jwk), do: Attesto.Key.public_map(jwk)

  # JOSE does not terminate when asked for the public form of a JWK Set.
  defp public_fields(_jwk) do
    raise ArgumentError, "unsupported signing key; expected one JWK, not a JWK Set"
  end

  defp infer_from_fields(%{"kty" => "RSA"}), do: "RS256"
  defp infer_from_fields(%{"kty" => "EC", "crv" => "P-256"}), do: "ES256"
  defp infer_from_fields(%{"kty" => "EC", "crv" => "P-384"}), do: "ES384"
  defp infer_from_fields(%{"kty" => "EC", "crv" => "P-521"}), do: "ES512"
  defp infer_from_fields(%{"kty" => "OKP", "crv" => crv}) when crv in ["Ed25519", "Ed448"], do: crv
  defp infer_from_fields(%{"kty" => "AKP", "alg" => alg}) when alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"], do: alg

  defp infer_from_fields(%{"kty" => kty} = fields) do
    raise ArgumentError,
          "unsupported signing key type #{inspect(kty)}#{curve_suffix(fields)}; expected RSA, EC P-256/P-384/P-521, OKP Ed25519/Ed448, or an RFC 9964 AKP key"
  end

  defp infer_from_fields(_fields) do
    raise ArgumentError, "unsupported signing key; missing JWK kty"
  end

  defp curve_suffix(%{"crv" => crv}), do: " curve #{inspect(crv)}"
  defp curve_suffix(_), do: ""

  defp compatible?(alg, %{"kty" => "RSA"}) when alg in ~w(RS256 RS384 RS512 PS256 PS384 PS512), do: true
  defp compatible?("ES256", %{"kty" => "EC", "crv" => "P-256"}), do: true
  defp compatible?("ES384", %{"kty" => "EC", "crv" => "P-384"}), do: true
  defp compatible?("ES512", %{"kty" => "EC", "crv" => "P-521"}), do: true
  defp compatible?("EdDSA", %{"kty" => "OKP", "crv" => crv}) when crv in ["Ed25519", "Ed448"], do: true
  defp compatible?("Ed25519", %{"kty" => "OKP", "crv" => "Ed25519"}), do: true
  defp compatible?("Ed448", %{"kty" => "OKP", "crv" => "Ed448"}), do: true
  defp compatible?(alg, %{"kty" => "AKP", "alg" => alg}) when alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"], do: true
  defp compatible?(_alg, _fields), do: false

  defp verification_compatible?(alg, %{"kty" => "RSA"}) when alg in ~w(RS256 RS384 RS512 PS256 PS384 PS512), do: true
  defp verification_compatible?("ES256K", %{"kty" => "EC", "crv" => "secp256k1"}), do: true

  defp verification_compatible?(alg, fields), do: compatible?(alg, fields)

  defp fapi_key_compatible?("PS256", %{"kty" => "RSA"} = fields) do
    rsa_modulus_bits(fields) >= @fapi_min_rsa_modulus_bits
  end

  defp fapi_key_compatible?("EdDSA", %{"kty" => "OKP", "crv" => "Ed25519"}), do: true
  defp fapi_key_compatible?("EdDSA", _fields), do: false
  defp fapi_key_compatible?(_alg, _fields), do: true

  defp rsa_modulus_bits(%{"n" => encoded_modulus}) when is_binary(encoded_modulus) do
    with {:ok, modulus_bytes} <- Base.url_decode64(encoded_modulus, padding: false),
         modulus when modulus > 0 <- :binary.decode_unsigned(modulus_bytes) do
      modulus
      |> Integer.to_string(2)
      |> byte_size()
    else
      _ -> 0
    end
  end

  defp rsa_modulus_bits(_fields), do: 0

  defp do_oidc_hash_profile(alg, _fields) when alg in ~w(RS256 PS256 ES256), do: {:fixed, :sha256, 16}
  defp do_oidc_hash_profile("ES384", _fields), do: {:fixed, :sha384, 24}
  defp do_oidc_hash_profile("ES512", _fields), do: {:fixed, :sha512, 32}
  defp do_oidc_hash_profile("EdDSA", %{"kty" => "OKP", "crv" => "Ed25519"}), do: {:fixed, :sha512, 32}
  defp do_oidc_hash_profile("EdDSA", %{"kty" => "OKP", "crv" => "Ed448"}), do: {:xof, :shake256, 114, 57}
  defp do_oidc_hash_profile("Ed25519", _fields), do: {:fixed, :sha512, 32}
  defp do_oidc_hash_profile("Ed448", _fields), do: {:xof, :shake256, 114, 57}

  defp do_oidc_hash_profile(alg, _fields) when alg in @post_quantum_algs do
    raise ArgumentError, "#{alg} has no OIDC hash-claim profile"
  end

  defp profile_half_bytes({:fixed, _algorithm, half_bytes}), do: half_bytes
  defp profile_half_bytes({:xof, _algorithm, _output_bytes, half_bytes}), do: half_bytes

  defp digest({:fixed, algorithm, _half_bytes}, value), do: :crypto.hash(algorithm, value)

  defp digest({:xof, :shake256, output_bytes, _half_bytes}, value) do
    digest_shake256(JOSE.sha3_module(), value, output_bytes)
  end

  defp digest_shake256(sha3_module, value, output_bytes) do
    case Code.ensure_loaded(sha3_module) do
      {:module, _module} ->
        if function_exported?(sha3_module, :shake256, 2) do
          sha3_module.shake256(value, output_bytes)
        else
          raise_missing_sha3!(sha3_module, "shake256/2 is not exported")
        end

      {:error, reason} ->
        raise_missing_sha3!(sha3_module, "module could not be loaded: #{inspect(reason)}")
    end
  rescue
    error in ErlangError ->
      if error.original == :operation_not_supported do
        raise_missing_sha3!(sha3_module, Exception.message(error))
      else
        reraise error, __STACKTRACE__
      end
  end

  defp raise_missing_sha3!(sha3_module, detail) do
    raise ArgumentError,
          "Ed448 OIDC hash claims require a configured JOSE SHA3 backend with " <>
            "SHAKE256 support; #{inspect(sha3_module)} could not provide shake256/2 " <>
            "(#{detail})"
  end
end
