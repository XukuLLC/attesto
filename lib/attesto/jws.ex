defmodule Attesto.JWS do
  @moduledoc false

  alias Attesto.{Key, MLDSA, Signer, SigningAlg, StrictJSON, Thumbprint}

  # Compact JOSE values arrive before authentication at several protocol
  # endpoints. Bound the encoded input before splitting or decoding it so one
  # request cannot force an unbounded list allocation or base64 decode. The
  # header/signature ceilings follow Authlib's hardened 256 KiB segment limit;
  # the total ceiling also bounds the payload and may be raised explicitly by
  # a trusted caller with an unusually large signed artifact.
  @default_max_compact_bytes 1_048_576
  @max_protected_segment_bytes 256 * 1_024
  @max_signature_segment_bytes 256 * 1_024

  @doc "Default maximum wire size in bytes of a compact JWS."
  @spec default_max_compact_bytes() :: pos_integer()
  def default_max_compact_bytes, do: @default_max_compact_bytes

  @doc "Maximum encoded size in bytes of a JWS compact protected header segment."
  @spec max_protected_segment_bytes() :: pos_integer()
  def max_protected_segment_bytes, do: @max_protected_segment_bytes

  @doc "Maximum encoded size in bytes of a JWS compact signature segment."
  @spec max_signature_segment_bytes() :: pos_integer()
  def max_signature_segment_bytes, do: @max_signature_segment_bytes

  # Curves whose keys can verify a JWS signature Attesto supports.
  @signature_ec_curves ~w(P-256 P-384 P-521 secp256k1)
  @signature_okp_curves ~w(Ed25519 Ed448)

  @type compact_segments :: %{
          protected_segment: binary(),
          payload_segment: binary(),
          signature_segment: binary()
        }

  @type verification_candidate :: {term(), binary(), JOSE.JWK.t() | map()}

  @type signing_context :: %{
          optional(:pem) => binary(),
          signer: module(),
          jwk: JOSE.JWK.t() | map(),
          alg: binary(),
          kid: binary()
        }

  @doc false
  @spec encode64(binary()) :: binary()
  def encode64(bytes) when is_binary(bytes), do: Base.url_encode64(bytes, padding: false)

  @doc false
  @spec decode64(binary(), keyword()) ::
          {:ok, binary()} | {:error, :invalid_base64url | :non_canonical_base64url}
  def decode64(value, opts \\ [])

  def decode64(value, opts) when is_binary(value) and is_list(opts) do
    canonical? = Keyword.get(opts, :canonical, true)

    if encoded_size_allowed?(value, opts) do
      decode_allowed64(value, canonical?)
    else
      {:error, :invalid_base64url}
    end
  rescue
    _ -> {:error, :invalid_base64url}
  end

  def decode64(_value, _opts), do: {:error, :invalid_base64url}

  defp decode_allowed64(value, canonical?) do
    case Base.url_decode64(value, padding: false) do
      {:ok, decoded} -> canonical_decoding_result(value, decoded, canonical?)
      :error -> {:error, :invalid_base64url}
    end
  end

  defp canonical_decoding_result(_value, decoded, false), do: {:ok, decoded}

  defp canonical_decoding_result(value, decoded, _canonical?) do
    if encode64(decoded) == value,
      do: {:ok, decoded},
      else: {:error, :non_canonical_base64url}
  end

  @doc false
  @spec decode_compact(binary(), keyword()) ::
          {:ok, compact_segments()}
          | {:error, :malformed_compact | :non_canonical_base64url}
  def decode_compact(jwt, opts \\ [])

  def decode_compact(jwt, opts) when is_binary(jwt) and is_list(opts) do
    canonical? = Keyword.get(opts, :canonical, true)
    allow_empty_signature? = Keyword.get(opts, :allow_empty_signature, false)

    case compact_segments(jwt, opts) do
      {:ok, {protected, payload, signature}} ->
        decode_compact_segments(
          protected,
          payload,
          signature,
          canonical?,
          allow_empty_signature?
        )

      {:error, :malformed_compact} = error ->
        error
    end
  rescue
    _ -> {:error, :malformed_compact}
  end

  def decode_compact(_jwt, _opts), do: {:error, :malformed_compact}

  defp decode_compact_segments(protected, payload, signature, canonical?, allow_empty_signature?) do
    with :ok <- check_empty_signature(signature, allow_empty_signature?),
         :ok <- decode_segments([protected, payload, signature], canonical?) do
      {:ok,
       %{
         protected_segment: protected,
         payload_segment: payload,
         signature_segment: signature
       }}
    end
  end

  defp check_empty_signature("", false), do: {:error, :malformed_compact}
  defp check_empty_signature(_signature, _allow_empty_signature), do: :ok

  @doc false
  @spec peek_json(binary(), :protected | :payload, keyword()) ::
          {:ok, map()}
          | {:error, :malformed_compact | :non_canonical_base64url | :invalid_json}
  def peek_json(jwt, segment, opts \\ [])

  def peek_json(jwt, segment, opts) when is_binary(jwt) and segment in [:protected, :payload] and is_list(opts) do
    with {:ok, compact} <-
           decode_compact(jwt,
             canonical: Keyword.get(opts, :canonical, true),
             # A peek must let the caller inspect an unsecured JWS header and
             # return its protocol-specific `alg=none` error before JOSE runs.
             allow_empty_signature: Keyword.get(opts, :allow_empty_signature, true),
             max_compact_bytes: Keyword.get(opts, :max_compact_bytes, @default_max_compact_bytes)
           ),
         encoded = Map.fetch!(compact, segment_key(segment)),
         {:ok, bytes} <- decode64(encoded, canonical: Keyword.get(opts, :canonical, true)),
         {:ok, map} <- decode_json_map(bytes, opts) do
      {:ok, map}
    else
      {:error, _reason} = error -> error
    end
  end

  def peek_json(_jwt, _segment, _opts), do: {:error, :malformed_compact}

  @doc false
  @spec reject_unsupported_crit(map(), keyword()) :: :ok | {:error, :unsupported_crit}
  def reject_unsupported_crit(header, opts \\ [])

  def reject_unsupported_crit(header, opts) when is_map(header) and is_list(opts) do
    supported = Keyword.get(opts, :supported, [])

    case Map.fetch(header, "crit") do
      :error ->
        :ok

      {:ok, crit} when is_list(crit) and crit != [] ->
        if valid_crit?(crit, header, supported), do: :ok, else: {:error, :unsupported_crit}

      _ ->
        # An empty or non-array `crit` member is malformed, even when the
        # caller understands no critical extensions.
        {:error, :unsupported_crit}
    end
  end

  def reject_unsupported_crit(_header, _opts), do: {:error, :unsupported_crit}

  defp valid_crit?(crit, header, supported) do
    length(Enum.uniq(crit)) == length(crit) and
      Enum.all?(crit, &(is_binary(&1) and &1 in supported and Map.has_key?(header, &1)))
  end

  @doc """
  Decode a compact JWS protected header and reject unsupported critical
  parameters in one strict boundary.

  Parsing failures are mapped to `:error` (default `:malformed`), while a
  rejected `crit` member is mapped to `:crit_error` (default
  `:unsupported_critical_header`). `:supported_crit` lists the critical
  parameters understood by the caller. The compact-parser options
  `:canonical`, `:allow_empty_signature`, `:max_compact_bytes`, and
  `:max_json_depth` are passed through to `peek_json/3`. A decoded header or
  claim set may nest at most `:max_json_depth` containers (default 32), and
  `:max_compact_bytes` defaults to 1 MiB; a verifier that runs before any
  authentication should pass the smallest bound its protocol permits.
  """
  @spec protected_header(binary(), keyword()) :: {:ok, map()} | {:error, atom()}
  def protected_header(jwt, opts \\ [])

  def protected_header(jwt, opts) when is_binary(jwt) and is_list(opts) do
    error = Keyword.get(opts, :error, :malformed)
    crit_error = Keyword.get(opts, :crit_error, :unsupported_critical_header)
    supported_crit = Keyword.get(opts, :supported_crit, [])

    validate_protected_header_options!(error, crit_error, supported_crit)

    peek_opts =
      Keyword.take(opts, [:canonical, :allow_empty_signature, :max_compact_bytes, :max_json_depth])

    with {:ok, header} <- peek_json(jwt, :protected, peek_opts),
         :ok <- reject_unsupported_crit(header, supported: supported_crit) do
      {:ok, header}
    else
      {:error, :unsupported_crit} -> {:error, crit_error}
      {:error, _reason} -> {:error, error}
    end
  end

  def protected_header(_jwt, opts) when is_list(opts) do
    error = Keyword.get(opts, :error, :malformed)
    crit_error = Keyword.get(opts, :crit_error, :unsupported_critical_header)
    supported_crit = Keyword.get(opts, :supported_crit, [])
    validate_protected_header_options!(error, crit_error, supported_crit)
    {:error, error}
  end

  @doc """
  Build the trusted candidates used by strict JWT verification.

  The returned tuples retain the input order and are `{kid, alg, jwk}`. The
  default map builder takes each JWK's algorithm from its `alg` member; for a
  JWK without one, from `:presented_alg` when given, else from its key
  material. It validates that algorithm against the key. Passing `alg:`
  deliberately uses one presented algorithm for every map; SD-JWT issuer
  verification uses that mode for compatibility with its existing policy.

  Options:

    * `:presented_alg` is the `alg` of the JWS being verified. A JWK without
      an `alg` member is bound to it when the key's type and curve can verify
      it, and is dropped when they cannot. RFC 7517 §4.4 lets such a key be
      used with any algorithm its type supports, so `:accepted_algs` is what
      bounds the choice. `verify_trusted/4` sets it from the protected header.
    * `:kid` narrows the result after conversion and algorithm filtering.
    * `:accepted_algs` filters algorithms; an explicit empty list denies all.
      Omitting the option leaves classical algorithms unrestricted at this
      low-level API but rejects RFC 9964 algorithms. Listing a specific ML-DSA
      algorithm is an explicit opt-in.
    * `:post_quantum` permits all runtime-supported RFC 9964 algorithms when
      `true`. It defaults to `false`; a narrower `:accepted_algs` list is
      preferred when the caller knows the intended parameter set.
    * `:fapi?` applies `SigningAlg.fapi_compatible?/2` after algorithm
      filtering.
    * `:min_rsa_bits` raises the 2048-bit minimum for RSA candidates
      (RFC 7518 §§3.3 and 3.5). Omit it or pass `nil` for the default.
      An integer below 2048 raises `ArgumentError`.
    * `:require_kid` is `false` (default), `true`, or `:multiple`. The last
      requires a non-empty `kid` when the original key set has more than one
      entry, before algorithm, usage, or strength filtering. See `Attesto.Key.validate_kid/3`.
    * `:ambiguous_kid` is `:allow` (default) or `:reject`. Rejection produces
      an empty candidate set when key selection leaves more than one eligible
      key, whether the protected header supplied a `kid` or omitted it.
    * `:malformed_key` is `:reject_set` (default), `:skip`, or `:raise`.
      The first returns an empty set when any map is malformed, the second
      drops only that map, and the last lets a custom builder's exception
      retain its caller-visible behavior. A well-formed public JWK that cannot
      verify the signature is dropped under every policy (RFC 7517 §5): one
      whose `use` is not `sig`, whose `key_ops` lacks `verify`, whose `alg`
      names no JWS signature algorithm, whose key type or curve has no
      supported signature algorithm, or, with `alg:`, whose type or own `alg`
      does not fit that algorithm, or whose RSA modulus is below the minimum.
    * `:candidate_builder` can build a candidate from non-JWK inputs, such as
      a PEM. Its result must be a `{kid, alg, jwk}` tuple.

  JWK maps must encode on-curve EC points with fixed-width coordinates below
  the field prime and canonical Ed25519 or Ed448 public keys. See
  `Attesto.Key.verification_jwk/2` for the point and encoding requirements.
  """
  @spec verification_candidates(term(), keyword()) :: [verification_candidate()]
  def verification_candidates(keys, opts \\ []) when is_list(opts) do
    malformed_key = Keyword.get(opts, :malformed_key, :reject_set)
    validate_malformed_key!(malformed_key)
    opts = validate_candidate_selection_options!(opts)

    if valid_verification_policy?(opts) and
         Key.validate_kid(normalize_verification_keys(keys), Keyword.get(opts, :kid), opts) == :ok do
      keys
      |> normalize_verification_keys()
      |> Enum.reduce_while([], &reduce_verification_candidate(&1, &2, opts, malformed_key))
      |> finish_verification_candidates(opts)
    else
      []
    end
  end

  @doc """
  Whether an entry can be ignored before validating a public signing JWK Set.

  RFC 7517 §5 recommends ignoring unsupported keys. This uses the same purpose,
  algorithm, and key type checks as `verification_candidates/2` and checks the
  entry's known public members before discarding it. Callers must validate the
  remaining entries and apply their own key-set requirements.
  """
  @spec unusable_public_jwk?(term()) :: boolean()
  def unusable_public_jwk?(jwk_map) when is_map(jwk_map) do
    public_jwk_map?(jwk_map) and Map.get(jwk_map, "kty") != "oct" and other_purpose_key?(jwk_map) and
      valid_jwk_metadata?(jwk_map) and SigningAlg.rsa_params_ok?(jwk_map) and
      Key.validate_public_point(jwk_map) == :ok and valid_public_members?(jwk_map)
  end

  def unusable_public_jwk?(_jwk_map), do: false

  @doc """
  Build trusted verification candidates from `keys` and verify `jwt` strictly.

  The protected header supplies the `kid` used for candidate selection and the
  `:presented_alg` a trusted JWK without an `alg` member is tried with. All
  candidate-building and strict-result options accepted by
  `verification_candidates/2` and `verify_strict/3` may be passed together,
  including the protocol-specific `:malformed_key`, `:malformed_result`,
  `:terminal_error`, and `:malformed_error` policies.

  Set `:select_kid` to `false` when a protocol carries one already-validated
  verification key in another protected member and a separate `kid` must not
  participate in candidate selection. It defaults to `true`.
  """
  @spec verify_trusted(binary(), map(), term(), keyword()) ::
          {:ok, map()} | {:ok, map(), verification_candidate()} | {:error, atom()}
  def verify_trusted(jwt, header, keys, opts)

  def verify_trusted(jwt, header, keys, opts) when is_binary(jwt) and is_map(header) and is_list(opts) do
    candidate_opts =
      if Keyword.get(opts, :select_kid, true),
        do: Keyword.put(opts, :kid, Map.get(header, "kid")),
        else: Keyword.delete(opts, :kid)

    candidate_opts =
      case Map.get(header, "alg") do
        alg when is_binary(alg) -> Keyword.put(candidate_opts, :presented_alg, alg)
        _missing -> Keyword.delete(candidate_opts, :presented_alg)
      end

    candidates = verification_candidates(keys, candidate_opts)

    verify_strict(jwt, candidates, opts)
  end

  def verify_trusted(_jwt, _header, _keys, opts) when is_list(opts) do
    {:error, Keyword.get(opts, :malformed_error, Keyword.get(opts, :terminal_error, :invalid_signature))}
  end

  @doc """
  Verify a compact JWT against candidates in order using a singleton strict
  algorithm allowlist for each candidate.

  `:terminal_error` is returned when no candidate verifies. A JOSE result
  other than a successful result or `{false, _, _}` is controlled by
  `:malformed_result` (`:halt` or `:continue`) and `:malformed_error`.
  `:claims_map?` treats a successful JOSE result with non-map claims as a
  malformed result when set.
  `:return_key?` optionally includes the successful candidate in the result.
  `:accepted_algs`, `:fapi?`, and `:post_quantum` also filter supplied
  candidates; an explicit empty algorithm list denies all, including manually
  constructed candidates. RFC 9964 algorithms require either an explicit
  entry in `:accepted_algs` or `post_quantum: true`.
  """
  @spec verify_strict(binary(), [verification_candidate()], keyword()) ::
          {:ok, map()} | {:ok, map(), verification_candidate()} | {:error, atom()}
  def verify_strict(jwt, candidates, opts \\ [])

  def verify_strict(jwt, candidates, opts) when is_binary(jwt) and is_list(candidates) and is_list(opts) do
    terminal_error = Keyword.get(opts, :terminal_error, :invalid_signature)
    malformed_result = Keyword.get(opts, :malformed_result, :halt)
    claims_map? = Keyword.get(opts, :claims_map?, false)
    return_key? = Keyword.get(opts, :return_key?, false)

    validate_verification_result_options!(malformed_result, claims_map?, return_key?)

    case valid_verification_policy?(opts) and decode_and_validate_jwt(jwt, opts) do
      {:ok, claims} ->
        Enum.reduce_while(candidates, {:error, terminal_error}, &verify_candidate(&1, &2, jwt, claims, opts))

      {:error, _reason} ->
        {:error, Keyword.get(opts, :malformed_error, terminal_error)}

      false ->
        {:error, terminal_error}
    end
  end

  def verify_strict(_jwt, _candidates, _opts), do: {:error, :invalid_signature}

  defp valid_verification_policy?(opts) do
    accepted? =
      case Keyword.fetch(opts, :accepted_algs) do
        :error -> true
        {:ok, algs} -> SigningAlg.valid_verification_algorithms?(algs)
      end

    accepted? and is_boolean(Keyword.get(opts, :fapi?, false)) and
      is_boolean(Keyword.get(opts, :post_quantum, false))
  end

  # Split at most twice, then scan the final segment for one extra separator.
  # `:binary.split(..., [:global])` builds one list entry per attacker supplied
  # period before it can reject the wrong part count.
  defp compact_segments(jwt, opts) do
    with {:ok, max_compact_bytes} <- max_compact_bytes(opts),
         true <- byte_size(jwt) <= max_compact_bytes,
         [protected, rest] <- :binary.split(jwt, "."),
         [payload, signature] <- :binary.split(rest, "."),
         :nomatch <- :binary.match(signature, "."),
         true <- byte_size(protected) <= @max_protected_segment_bytes,
         true <- byte_size(signature) <= @max_signature_segment_bytes do
      {:ok, {protected, payload, signature}}
    else
      _ -> {:error, :malformed_compact}
    end
  end

  defp max_compact_bytes(opts) do
    case Keyword.get(opts, :max_compact_bytes, @default_max_compact_bytes) do
      value when is_integer(value) and value > 0 -> {:ok, value}
      _ -> {:error, :malformed_compact}
    end
  end

  defp encoded_size_allowed?(value, opts) do
    case Keyword.get(opts, :max_encoded_bytes, :infinity) do
      :infinity -> true
      maximum when is_integer(maximum) and maximum >= 0 -> byte_size(value) <= maximum
      _invalid -> false
    end
  end

  defp decode_segments(segments, canonical?) do
    Enum.reduce_while(segments, :ok, fn segment, :ok ->
      case check_segment(segment, canonical?) do
        :ok -> {:cont, :ok}
        {:error, _reason} = error -> {:halt, error}
      end
    end)
  end

  defp check_segment(segment, canonical?) do
    case decode64(segment, canonical: canonical?) do
      {:ok, _decoded} -> :ok
      {:error, :invalid_base64url} -> {:error, :malformed_compact}
      {:error, :non_canonical_base64url} -> {:error, :non_canonical_base64url}
    end
  end

  defp decode_json_map(bytes, opts), do: StrictJSON.decode(bytes, opts)

  defp decode_and_validate_jwt(jwt, opts) do
    # Keep an empty signature structurally parseable at the verification
    # boundary so unsecured `alg=none` input is classified as a signature
    # failure, matching the verifier contract. It can never verify against a
    # permitted candidate key and algorithm.
    opts = Keyword.put(opts, :allow_empty_signature, true)
    decode_opts = [canonical: Keyword.get(opts, :canonical, true)]

    with {:ok, compact} <- decode_compact(jwt, opts),
         {:ok, protected} <- decode64(compact.protected_segment, decode_opts),
         {:ok, _header} <- decode_json_map(protected, opts),
         {:ok, payload} <- decode64(compact.payload_segment, decode_opts) do
      decode_json_map(payload, opts)
    end
  end

  defp segment_key(:protected), do: :protected_segment
  defp segment_key(:payload), do: :payload_segment

  # A map with `kty` is one JWK even when it also carries `keys`; it is never
  # expanded into the keys it carries, and `Key.verification_jwk/2` refuses it.
  defp normalize_verification_keys(%{"kty" => _kty} = jwk), do: [jwk]
  defp normalize_verification_keys(%{"keys" => keys}) when is_list(keys), do: keys
  defp normalize_verification_keys(keys) when is_list(keys), do: keys
  defp normalize_verification_keys(%{} = jwk), do: [jwk]
  defp normalize_verification_keys(_keys), do: []

  defp build_verification_candidate(key, opts, :raise) do
    build_candidate!(key, opts)
  end

  defp build_verification_candidate(key, opts, malformed_key) do
    build_candidate!(key, opts)
  rescue
    _ -> malformed_candidate(malformed_key)
  catch
    _, _ -> malformed_candidate(malformed_key)
  end

  defp reduce_verification_candidate(key, acc, opts, malformed_key) do
    case build_verification_candidate(key, opts, malformed_key) do
      {:ok, candidate} -> accepted_candidate_step(candidate, acc, opts, malformed_key)
      :skip -> {:cont, acc}
      :reject_set -> {:halt, :reject_set}
    end
  end

  defp accepted_candidate_step(candidate, acc, opts, malformed_key) do
    case allow_verification_candidate(candidate, opts, malformed_key) do
      true -> {:cont, [candidate | acc]}
      false -> {:cont, acc}
      :skip -> {:cont, acc}
      :reject_set -> {:halt, :reject_set}
    end
  end

  defp verify_candidate(candidate, acc, jwt, claims, opts) do
    if allow_verification_candidate(candidate, opts, :skip) == true,
      do: verify_allowed_candidate(candidate, acc, jwt, claims, opts),
      else: {:cont, acc}
  end

  # The claims returned are Attesto's strict decode of the payload segment, not
  # JOSE's `fields`. Both come from the same signed bytes, but JOSE decodes with
  # whichever JSON backend it selected, and the backends disagree on JSON null:
  # the builtin OTP backend yields `:null`, Jason and Poison yield `nil`. The
  # strict decode always yields `nil`, so every caller sees one representation.
  defp verify_allowed_candidate(candidate, acc, jwt, claims, opts) do
    allowed_algs = allowed_verification_algs(candidate, opts)

    verify_allowed_candidate(candidate, acc, jwt, claims, opts, allowed_algs)
  end

  defp verify_allowed_candidate(
         {_kid, alg, %{"kty" => "AKP", "alg" => alg} = jwk} = candidate,
         acc,
         jwt,
         claims,
         opts,
         allowed_algs
       ) do
    decode_opts = [canonical: Keyword.get(opts, :canonical, true)]

    with true <- alg in allowed_algs,
         {:ok, compact} <- decode_compact(jwt, opts),
         {:ok, protected} <- decode64(compact.protected_segment, decode_opts),
         {:ok, %{"alg" => ^alg}} <- decode_json_map(protected, opts),
         {:ok, signature} <- decode64(compact.signature_segment, decode_opts),
         signing_input = compact.protected_segment <> "." <> compact.payload_segment,
         true <- MLDSA.verify(signing_input, signature, jwk) do
      verified_candidate_result(claims, candidate, acc, opts)
    else
      _ -> {:cont, acc}
    end
  end

  defp verify_allowed_candidate(candidate, acc, jwt, claims, opts, allowed_algs) do
    case JOSE.JWT.verify_strict(candidate_jwk(candidate), allowed_algs, jwt) do
      {true, %JOSE.JWT{}, %JOSE.JWS{}} ->
        if signature_parameters_valid?(jwt, candidate, opts),
          do: verified_candidate_result(claims, candidate, acc, opts),
          else: {:cont, acc}

      {false, _jwt, _jws} ->
        {:cont, acc}

      _other ->
        malformed_result = Keyword.get(opts, :malformed_result, :halt)
        malformed_error = Keyword.get(opts, :malformed_error, Keyword.get(opts, :terminal_error, :invalid_signature))
        malformed_verification_result(acc, malformed_result, malformed_error)
    end
  end

  # JOSE's RSA-PSS verifier permits an automatically detected salt length.
  # RFC 7518 §3.5 fixes both the salt length and MGF1 hash for each PS* name.
  # Recheck successful PSS signatures with those explicit OTP parameters.
  defp signature_parameters_valid?(jwt, {_kid, alg, jwk}, opts) when alg in ["PS256", "PS384", "PS512"] do
    decode_opts = [canonical: Keyword.get(opts, :canonical, true)]

    with {:ok, compact} <- decode_compact(jwt, opts),
         {:ok, signature} <- decode64(compact.signature_segment, decode_opts) do
      signing_input = compact.protected_segment <> "." <> compact.payload_segment
      public_key = jwk |> JOSE.JWK.to_public() |> JOSE.JWK.to_key() |> elem(1)
      :public_key.verify(signing_input, hash_alg(alg), signature, public_key, pss_opts(alg))
    else
      _invalid -> false
    end
  rescue
    _error -> false
  catch
    _kind, _reason -> false
  end

  # JOSE before 1.11.13 splits an ECDSA signature at half its actual length,
  # so R and S halves padded with leading zero bytes still verify.
  # RFC 7518 §3.4 fixes the R || S length for each ES* name; accept only that.
  defp signature_parameters_valid?(jwt, {_kid, alg, _jwk}, opts) when alg in ["ES256", "ES256K", "ES384", "ES512"] do
    decode_opts = [canonical: Keyword.get(opts, :canonical, true)]

    with {:ok, compact} <- decode_compact(jwt, opts),
         {:ok, signature} <- decode64(compact.signature_segment, decode_opts) do
      byte_size(signature) == ecdsa_signature_bytes(alg)
    else
      _invalid -> false
    end
  end

  defp signature_parameters_valid?(_jwt, _candidate, _opts), do: true

  defp ecdsa_signature_bytes("ES256"), do: 64
  defp ecdsa_signature_bytes("ES256K"), do: 64
  defp ecdsa_signature_bytes("ES384"), do: 96
  defp ecdsa_signature_bytes("ES512"), do: 132

  defp verified_candidate_result(claims, candidate, acc, opts) do
    claims_map? = Keyword.get(opts, :claims_map?, false)
    malformed_result = Keyword.get(opts, :malformed_result, :halt)
    malformed_error = Keyword.get(opts, :malformed_error, Keyword.get(opts, :terminal_error, :invalid_signature))
    return_key? = Keyword.get(opts, :return_key?, false)

    if claims_map? and not is_map(claims),
      do: malformed_verification_result(acc, malformed_result, malformed_error),
      else: {:halt, successful_verification(claims, candidate, return_key?)}
  end

  # Returns `{:ok, candidate}`, or `:skip` for a key that is well formed but
  # cannot verify this signature. A malformed key raises, and the caller applies
  # the `:malformed_key` policy.
  defp build_candidate!(key, opts) do
    case Keyword.get(opts, :candidate_builder) do
      builder when is_function(builder, 1) -> {:ok, validate_candidate!(builder.(key))}
      nil -> map_candidate!(key, opts)
      _other -> raise ArgumentError, ":candidate_builder must be a unary function"
    end
  end

  defp map_candidate!(jwk_map, opts) when is_map(jwk_map) do
    # Reject an oversized-modulus / huge-exponent RSA key on the raw map before
    # constructing the JWK, so it never reaches a scheduler-pinning modexp. This
    # raise is caught by `build_verification_candidate/3` and handled per the
    # `:malformed_key` policy (a bad key in a set is rejected/skipped, not fatal).
    if !SigningAlg.rsa_params_ok?(jwk_map) do
      raise ArgumentError, "RSA verification key parameters are out of safe bounds"
    end

    if public_jwk_map?(jwk_map) and (other_purpose_key?(jwk_map) or unusable_akp_key?(jwk_map)),
      do: :skip,
      else: signature_key_candidate!(jwk_map, opts)
  end

  defp map_candidate!(_jwk_map, _opts), do: raise(ArgumentError, "verification candidate must be a JWK map")

  # RFC 7517 §5 / RFC 9964: in an untrusted JWKS, an unusable or malformed
  # public AKP entry (missing/unknown alg, bad pub length or encoding, or
  # invalid usage metadata) is ignored like other unusable keys so it cannot
  # discard valid candidates in the same set. Private material and JWK Sets
  # disguised as an AKP key remain subject to the `:malformed_key` policy.
  defp unusable_akp_key?(%{"kty" => "AKP"} = jwk_map), do: not valid_public_akp?(jwk_map)
  defp unusable_akp_key?(_jwk_map), do: false

  defp valid_public_akp?(%{"alg" => alg} = jwk_map) when is_binary(alg) do
    MLDSA.algorithm?(alg) and match?({:ok, _jwk}, Key.verification_jwk(jwk_map, alg: alg))
  end

  defp valid_public_akp?(_jwk_map), do: false

  defp signature_key_candidate!(jwk_map, opts) do
    {alg_source, alg} = candidate_alg(jwk_map, opts)

    case Key.verification_jwk(jwk_map, alg: alg, minimum_rsa_bits: Keyword.fetch!(opts, :min_rsa_bits)) do
      {:ok, jwk} ->
        {:ok, {Map.get(jwk_map, "kid"), alg, jwk}}

      {:error, :weak_key} ->
        :skip

      {:error, reason} ->
        if unusable_for_alg?(reason, alg_source, jwk_map),
          do: :skip,
          else: raise(ArgumentError, "invalid verification JWK: #{reason}")
    end
  end

  # The algorithm a key is tried with: the caller's fixed `:alg`, else the
  # key's own `alg` member, else the algorithm of the JWS being verified, else
  # the default for the key's type and curve. RFC 7517 §4.4 makes `alg`
  # optional and an omitted one restricts nothing, so a key without it is tried
  # with the presented algorithm; `Key.verification_jwk/2` checks that the
  # algorithm suits the key, and `:accepted_algs` still bounds which are used.
  defp candidate_alg(jwk_map, opts) do
    case {Keyword.fetch(opts, :alg), Map.fetch(jwk_map, "alg"), Keyword.get(opts, :presented_alg)} do
      {{:ok, fixed_alg}, _declared, _presented} when is_binary(fixed_alg) -> {:fixed, fixed_alg}
      {{:ok, _other}, _declared, _presented} -> raise ArgumentError, ":alg must be a string"
      {:error, {:ok, declared}, _presented} -> {:declared, declared || SigningAlg.infer(jwk_map)}
      {:error, :error, presented} when is_binary(presented) -> {:presented, presented}
      {:error, :error, _presented} -> {:inferred, SigningAlg.infer(jwk_map)}
    end
  end

  # A fixed or presented algorithm that the key's type cannot verify, or a fixed
  # one that differs from the key's own `alg`, leaves a well-formed key unusable
  # for this signature. A key whose own `alg` contradicts its type, or a present
  # `alg` that is not a string, is malformed.
  defp unusable_for_alg?(:incompatible_key, source, _jwk_map) when source in [:fixed, :presented], do: true
  defp unusable_for_alg?(:alg_mismatch, :fixed, %{"alg" => alg}) when is_binary(alg), do: true
  defp unusable_for_alg?(_reason, _alg_source, _jwk_map), do: false

  defp public_jwk_map?(jwk_map), do: Key.single_jwk_map?(jwk_map) and not Key.private_members?(jwk_map)

  defp other_purpose_key?(jwk_map) do
    other_use?(jwk_map) or other_key_ops?(jwk_map) or other_alg?(jwk_map) or other_key_type?(jwk_map)
  end

  defp other_use?(%{"use" => use}) when is_binary(use), do: use != "sig"
  defp other_use?(_jwk_map), do: false

  defp other_key_ops?(%{"key_ops" => ops}) when is_list(ops), do: Enum.all?(ops, &is_binary/1) and "verify" not in ops
  defp other_key_ops?(_jwk_map), do: false

  # An `alg` naming no JWS signature algorithm, such as `RSA-OAEP` or `ECDH-ES`.
  defp other_alg?(%{"alg" => alg}) when is_binary(alg), do: not SigningAlg.valid_verification_algorithms?([alg])
  defp other_alg?(_jwk_map), do: false

  # Key types and curves that cannot verify any supported JWS algorithm, such as
  # the X25519 and X448 key-agreement curves. A missing or non-string `crv` on
  # an EC or OKP key is malformed and left to `Key.verification_jwk/2`.
  defp other_key_type?(%{"kty" => kty}) when kty in ["RSA", "oct"], do: false
  defp other_key_type?(%{"kty" => "EC", "crv" => crv}) when is_binary(crv), do: crv not in @signature_ec_curves
  defp other_key_type?(%{"kty" => "OKP", "crv" => crv}) when is_binary(crv), do: crv not in @signature_okp_curves
  defp other_key_type?(%{"kty" => kty}) when kty in ["EC", "OKP"], do: false
  defp other_key_type?(%{"kty" => "AKP", "alg" => alg}) when is_binary(alg), do: not MLDSA.algorithm?(alg)
  defp other_key_type?(%{"kty" => "AKP"} = jwk_map), do: not Map.has_key?(jwk_map, "alg")
  defp other_key_type?(_jwk_map), do: true

  defp valid_jwk_metadata?(jwk_map) do
    ops = Map.get(jwk_map, "key_ops", [])

    Enum.all?(["use", "alg", "kid"], &is_binary(Map.get(jwk_map, &1, ""))) and
      is_list(ops) and Enum.all?(ops, &is_binary/1)
  end

  defp valid_public_members?(%{"kty" => "EC", "crv" => crv, "x" => x, "y" => y}) when is_binary(crv),
    do: encoded_public_member?(x) and encoded_public_member?(y)

  defp valid_public_members?(%{"kty" => "OKP", "crv" => crv, "x" => x}) when is_binary(crv),
    do: encoded_public_member?(x)

  defp valid_public_members?(%{"kty" => "AKP", "pub" => pub} = jwk_map) do
    if MLDSA.algorithm?(Map.get(jwk_map, "alg")),
      do: match?({:ok, _}, MLDSA.public_jwk(jwk_map)),
      else: encoded_public_member?(pub)
  end

  defp valid_public_members?(%{"kty" => kty}), do: kty not in ["EC", "OKP", "AKP"]

  defp encoded_public_member?(value), do: match?({:ok, <<_, _::binary>>}, decode64(value))

  defp validate_candidate!({kid, alg, %JOSE.JWK{} = jwk}) when is_binary(alg), do: {kid, alg, jwk}
  defp validate_candidate!({kid, alg, %{"kty" => "AKP"} = jwk}) when is_binary(alg), do: {kid, alg, jwk}

  defp validate_candidate!(_candidate), do: raise(ArgumentError, "verification candidate must be {kid, alg, jwk}")

  defp candidate_allowed?(candidate, opts), do: allowed_verification_algs(candidate, opts) != []

  defp allowed_verification_algs({_kid, alg, jwk}, opts) do
    if minimum_rsa_strength?(jwk, Keyword.get(opts, :min_rsa_bits)) do
      fapi? = Keyword.get(opts, :fapi?, false)

      alg
      |> SigningAlg.verification_algs(jwk)
      |> Enum.filter(fn candidate_alg ->
        alg_accepted?(candidate_alg, opts) and (not fapi? or SigningAlg.fapi_compatible?(candidate_alg, jwk))
      end)
    else
      []
    end
  end

  defp alg_accepted?(alg, opts) do
    case Keyword.fetch(opts, :accepted_algs) do
      :error -> not MLDSA.algorithm?(alg) or Keyword.get(opts, :post_quantum, false)
      {:ok, accepted_algs} when is_list(accepted_algs) -> alg in accepted_algs
      {:ok, _invalid} -> false
    end
  end

  defp allow_verification_candidate(candidate, opts, :raise), do: candidate_allowed?(candidate, opts)

  defp allow_verification_candidate(candidate, opts, malformed_key) do
    candidate_allowed?(candidate, opts)
  rescue
    _ -> malformed_candidate(malformed_key)
  catch
    _, _ -> malformed_candidate(malformed_key)
  end

  defp finish_verification_candidates(:reject_set, _opts), do: []

  defp finish_verification_candidates(candidates, opts) do
    candidates
    |> Enum.reverse()
    |> filter_verification_kid(Keyword.get(opts, :kid))
    |> apply_ambiguous_kid_policy(opts)
  end

  defp filter_verification_kid(candidates, nil), do: candidates
  defp filter_verification_kid(candidates, kid), do: Enum.filter(candidates, &match?({^kid, _, _}, &1))

  defp apply_ambiguous_kid_policy([_, _ | _] = candidates, opts) do
    if Keyword.get(opts, :ambiguous_kid, :allow) == :reject, do: [], else: candidates
  end

  defp apply_ambiguous_kid_policy(candidates, _opts), do: candidates

  defp minimum_rsa_strength?(_jwk, nil), do: true

  defp minimum_rsa_strength?(%{"kty" => "AKP"}, _minimum_bits), do: true

  defp minimum_rsa_strength?(jwk, minimum_bits) do
    case JOSE.JWK.to_public_map(jwk) do
      {_metadata, %{"kty" => "RSA"}} -> SigningAlg.rsa_modulus_at_least?(jwk, minimum_bits)
      {_metadata, _fields} -> true
    end
  end

  defp malformed_candidate(:skip), do: :skip
  defp malformed_candidate(:reject_set), do: :reject_set

  defp successful_verification(claims, candidate, true), do: {:ok, claims, candidate}
  defp successful_verification(claims, _candidate, false), do: {:ok, claims}

  defp malformed_verification_result(acc, :continue, _malformed_error), do: {:cont, acc}
  defp malformed_verification_result(_acc, :halt, malformed_error), do: {:halt, {:error, malformed_error}}

  defp candidate_jwk({_kid, _alg, jwk}), do: jwk

  defp validate_malformed_key!(mode) when mode in [:reject_set, :skip, :raise], do: :ok

  defp validate_malformed_key!(mode),
    do: raise(ArgumentError, ":malformed_key must be :reject_set, :skip, or :raise; got #{inspect(mode)}")

  defp validate_candidate_selection_options!(opts) do
    default_min_rsa_bits = Key.default_minimum_rsa_bits()
    min_rsa_bits = Keyword.get(opts, :min_rsa_bits)
    ambiguous_kid = Keyword.get(opts, :ambiguous_kid, :allow)

    if !(is_nil(min_rsa_bits) or (is_integer(min_rsa_bits) and min_rsa_bits >= default_min_rsa_bits)) do
      raise ArgumentError, ":min_rsa_bits must be nil or an integer of at least #{default_min_rsa_bits}"
    end

    if ambiguous_kid not in [:allow, :reject] do
      raise ArgumentError, ":ambiguous_kid must be :allow or :reject"
    end

    Keyword.put(opts, :min_rsa_bits, min_rsa_bits || default_min_rsa_bits)
  end

  defp validate_protected_header_options!(error, crit_error, supported_crit)
       when is_atom(error) and is_atom(crit_error) and is_list(supported_crit), do: :ok

  defp validate_protected_header_options!(_error, _crit_error, _supported_crit) do
    raise ArgumentError, ":error/:crit_error must be atoms and :supported_crit must be a list"
  end

  defp validate_verification_result_options!(malformed_result, claims_map?, return_key?)
       when malformed_result in [:halt, :continue] and is_boolean(claims_map?) and is_boolean(return_key?), do: :ok

  defp validate_verification_result_options!(_malformed_result, _claims_map?, _return_key?),
    do:
      raise(ArgumentError, ":malformed_result must be :halt or :continue and :claims_map?/return_key? must be boolean")

  @doc false
  @spec current_signing_context(module()) :: signing_context()
  def current_signing_context(keystore) when is_atom(keystore) do
    {jwk, source} = current_signing_jwk(keystore)
    alg = SigningAlg.for_jwk(keystore, jwk, signing?: true)
    {:ok, kid} = Thumbprint.of_jwk(jwk)

    Map.merge(%{signer: keystore, jwk: jwk, alg: alg, kid: kid}, source)
  end

  defp current_signing_jwk(keystore) do
    if Signer.external?(keystore) do
      {Signer.signing_jwk!(keystore), %{}}
    else
      pem = keystore.signing_pem()
      {Key.signing_jwk(pem), %{pem: pem}}
    end
  end

  @doc """
  Sign claims with a keystore's current signing key.

  The current key is loaded exactly once, from either the non-extractable
  signer contract or the PEM returned by `signing_pem/0`. `alg` and `kid` are
  derived from that same public key, while `typ` and `extra_protected` carry
  caller-specific protected-header members. The helper owns `alg`, `kid`, and
  `typ`; collisions in `extra_protected` raise `ArgumentError`.

  signing_context is an internal escape hatch for a caller that already needs
  the current parsed key to construct key-dependent claims. It must be a
  context returned by current_signing_context/1 and avoids reading a rotating
  keystore a second time.
  """
  @spec sign_current(module(), map(), keyword()) :: String.t()
  def sign_current(keystore, claims, opts \\ [])

  def sign_current(keystore, claims, opts) when is_atom(keystore) and is_map(claims) and is_list(opts) do
    context = Keyword.get(opts, :signing_context) || current_signing_context(keystore)
    sign_with_context(context, claims, opts)
  end

  defp sign_with_context(%{jwk: jwk, alg: alg, kid: kid, signer: signer} = context, claims, opts)
       when (is_struct(jwk, JOSE.JWK) or is_map(jwk)) and is_map(claims) and is_list(opts) do
    header = current_header(alg, kid, opts)

    case context do
      %{pem: pem} when is_binary(pem) -> sign_compact_with_jwk(context.jwk, header, claims)
      _ -> sign_compact_with_signer(signer, context.jwk, header, claims, alg)
    end
  end

  defp sign_with_context(_context, _claims, _opts),
    do: raise(ArgumentError, ":signing_context must come from current_signing_context/1")

  defp current_header(alg, kid, opts) do
    typ = Keyword.get(opts, :typ)
    extra_protected = Keyword.get(opts, :extra_protected, %{})

    validate_typ!(typ)
    validate_extra_protected!(extra_protected)

    %{"alg" => alg, "kid" => kid}
    |> maybe_put_typ(typ)
    |> Map.merge(extra_protected)
  end

  defp maybe_put_typ(header, nil), do: header
  defp maybe_put_typ(header, typ), do: Map.put(header, "typ", typ)

  defp validate_typ!(typ) when is_binary(typ) or is_nil(typ), do: :ok

  defp validate_typ!(typ), do: raise(ArgumentError, ":typ must be a string or nil; got #{inspect(typ)}")

  defp validate_extra_protected!(extra) when is_map(extra) do
    if Enum.any?(Map.keys(extra), &reserved_header_key?/1) do
      raise ArgumentError, ":extra_protected cannot override alg, kid, or typ"
    end

    :ok
  end

  defp validate_extra_protected!(extra),
    do: raise(ArgumentError, ":extra_protected must be a map; got #{inspect(extra)}")

  defp reserved_header_key?(key) when key in ["alg", "kid", "typ", :alg, :kid, :typ], do: true
  defp reserved_header_key?(_key), do: false

  # No function-head guards on the signing entry points: a caller's type error
  # must raise an ArgumentError, not a FunctionClauseError whose logged
  # arguments include the private key.
  @doc false
  @spec sign_compact(String.t(), map(), map()) :: String.t()
  def sign_compact(pem, header, claims) do
    if !(is_map(header) and is_map(claims)) do
      raise ArgumentError, "sign_compact/3 expects a header map and a claims map"
    end

    header |> Map.fetch!("alg") |> SigningAlg.validate!()
    pem |> Key.signing_jwk() |> sign_compact_with_jwk(header, claims)
  end

  @doc false
  @spec sign_compact_jwk(JOSE.JWK.t() | map(), map(), map()) :: String.t()
  def sign_compact_jwk(jwk, header, claims)

  def sign_compact_jwk(%JOSE.JWK{} = jwk, %{"alg" => alg} = header, claims)
      when alg in ["PS256", "PS384", "PS512"] and is_map(claims) do
    _ = rsa_private_key!(jwk)
    sign_ps_compact(Key.signing_jwk(jwk), header, JSON.encode!(claims), alg)
  end

  def sign_compact_jwk(%JOSE.JWK{} = jwk, header, claims) when is_map(header) and is_map(claims) do
    sign_compact_with_jwk(Key.signing_jwk(jwk), header, claims)
  end

  def sign_compact_jwk(%{"kty" => "AKP"} = jwk, header, claims) when is_map(header) and is_map(claims) do
    sign_compact_with_jwk(Key.signing_jwk(jwk), header, claims)
  end

  def sign_compact_jwk(_jwk, _header, _claims) do
    raise ArgumentError, "sign_compact_jwk/3 expects a private JWK, a header map, and a claims map"
  end

  defp sign_compact_with_jwk(jwk, header, claims) do
    alg = validate_signing_alg!(jwk, Map.fetch!(header, "alg"))
    payload = JSON.encode!(claims)

    case alg do
      "PS" <> _ -> sign_ps_compact(jwk, header, payload, alg)
      "ML-DSA-" <> _ -> sign_mldsa_compact(jwk, header, payload, alg)
      _ -> sign_jose_compact(jwk, header, payload)
    end
  end

  defp validate_signing_alg!(%{"kty" => "AKP", "alg" => alg}, alg), do: SigningAlg.validate_post_quantum!(alg)

  defp validate_signing_alg!(_jwk, alg), do: SigningAlg.validate!(alg)

  defp sign_compact_with_signer(signer, public_jwk, header, claims, alg) do
    encoded_header = encode_segment(header)
    encoded_payload = claims |> JSON.encode!() |> encode64()
    signing_input = encoded_header <> "." <> encoded_payload
    signature = Signer.sign!(signer, signing_input, alg)
    compact = signing_input <> "." <> encode64(signature)
    verify_external_signature!(public_jwk, alg, signing_input, signature, compact)
  end

  defp verify_external_signature!(public_jwk, "PS" <> _ = alg, signing_input, signature, compact) do
    public_key = public_jwk |> JOSE.JWK.to_key() |> elem(1)

    valid? =
      try do
        :public_key.verify(signing_input, hash_alg(alg), signature, public_key, pss_opts(alg))
      rescue
        _error -> false
      end

    if valid? do
      compact
    else
      raise RuntimeError, "external signer returned a signature that does not match its public JWK and alg"
    end
  end

  defp verify_external_signature!(%{"kty" => "AKP", "alg" => alg} = public_jwk, alg, signing_input, signature, compact) do
    if MLDSA.verify(signing_input, signature, public_jwk) do
      compact
    else
      raise RuntimeError, "external signer returned a signature that does not match its public JWK and alg"
    end
  end

  defp verify_external_signature!(public_jwk, alg, _signing_input, _signature, compact) do
    case JOSE.JWS.verify_strict(public_jwk, [alg], compact) do
      {true, _payload, %JOSE.JWS{}} -> compact
      _other -> raise RuntimeError, "external signer returned a signature that does not match its public JWK and alg"
    end
  end

  defp sign_jose_compact(jwk, header, payload) do
    signed =
      jwk
      |> JOSE.JWS.sign(payload, header)

    {_protected_header, compact} = JOSE.JWS.compact(signed)
    compact
  end

  defp sign_mldsa_compact(%{"kty" => "AKP", "alg" => alg} = jwk, header, payload, alg) do
    encoded_header = encode_segment(header)
    encoded_payload = encode64(payload)
    signing_input = encoded_header <> "." <> encoded_payload

    case MLDSA.sign(signing_input, jwk) do
      {:ok, signature} -> signing_input <> "." <> encode64(signature)
      {:error, :unsupported} -> raise ArgumentError, "#{alg} is unavailable on this OTP/OpenSSL runtime"
      {:error, :key_mismatch} -> raise ArgumentError, "AKP public and private key parameters do not match"
      {:error, _reason} -> raise ArgumentError, "invalid private ML-DSA JWK"
    end
  end

  defp sign_mldsa_compact(_jwk, _header, _payload, alg) do
    raise ArgumentError, "#{alg} signing requires a matching private AKP JWK"
  end

  # RFC 7518 §3.5: RSASSA-PSS salt length MUST equal the hash output length.
  # JOSE 1.11 signs PS* with OpenSSL's maximum salt length, which it can verify
  # itself but strict FAPI/OIDF validators correctly reject.
  defp sign_ps_compact(jwk, header, payload, alg) do
    encoded_header = encode_segment(header)
    encoded_payload = encode64(payload)
    signing_input = encoded_header <> "." <> encoded_payload

    signature =
      :public_key.sign(
        signing_input,
        hash_alg(alg),
        rsa_private_key!(jwk),
        pss_opts(alg)
      )

    signing_input <> "." <> encode64(signature)
  end

  defp encode_segment(value) do
    value
    |> JSON.encode!()
    |> encode64()
  end

  defp private_key(jwk), do: jwk |> JOSE.JWK.to_key() |> elem(1)

  defp rsa_private_key!(jwk) do
    case private_key(jwk) do
      {:RSAPrivateKey, _, _, _, _, _, _, _, _, _, _} = key -> key
      _key -> raise ArgumentError, "PSS signing requires an RSA private key"
    end
  end

  defp pss_opts(alg) do
    [
      {:rsa_padding, :rsa_pkcs1_pss_padding},
      {:rsa_pss_saltlen, salt_length(alg)},
      {:rsa_mgf1_md, hash_alg(alg)}
    ]
  end

  defp hash_alg("PS256"), do: :sha256
  defp hash_alg("PS384"), do: :sha384
  defp hash_alg("PS512"), do: :sha512

  defp salt_length("PS256"), do: 32
  defp salt_length("PS384"), do: 48
  defp salt_length("PS512"), do: 64
end
