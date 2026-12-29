defmodule Attesto.JWS.CompositeMLDSA do
  @moduledoc """
  Experimental composite ML-DSA JWS signatures, as defined by
  draft-ietf-jose-pq-composite-sigs-07.

  > #### Experimental {: .warning}
  >
  > This module implements an Internet-Draft of the JOSE Working Group. The
  > `alg` values and the key and signature encodings are those of revision 07
  > and are not final registry assignments. Every function that reads or
  > writes them requires `draft: "draft-ietf-jose-pq-composite-sigs-07"`, so
  > a later revision cannot be picked up by upgrading Attesto alone. The
  > module is outside the 2.x compatibility contract. `Attesto.JWS`,
  > `Attesto.SigningAlg`, keystores, FAPI and HAIP profiles, and published
  > metadata are unchanged and never select these algorithms.

  ## Algorithms

  | `alg` | ML-DSA | Traditional | Pre-hash |
  | --- | --- | --- | --- |
  | `ML-DSA-44-ES256` | ML-DSA-44 | ECDSA P-256 with SHA-256 | SHA-256 |
  | `ML-DSA-65-ES256` | ML-DSA-65 | ECDSA P-256 with SHA-256 | SHA-512 |
  | `ML-DSA-65-ES384` | ML-DSA-65 | ECDSA P-384 with SHA-384 | SHA-512 |
  | `ML-DSA-87-ES384` | ML-DSA-87 | ECDSA P-384 with SHA-384 | SHA-512 |
  | `ML-DSA-44-Ed25519` | ML-DSA-44 | Ed25519 | SHA-512 |

  ## Construction

  These are the RFC 10073 Composite ML-DSA algorithms. The JWS Signing Input
  is pre-hashed into the message representative
  `M' = Prefix || Label || 0x00 || PH(JWS Signing Input)`, where the prefix is
  `CompositeAlgorithmSignatures2025`, the label is the algorithm's RFC 10073
  label, and `0x00` is the length of the empty application context the draft
  requires. ML-DSA signs `M'` with the label as its context string and the
  traditional algorithm signs `M'`. The JWS Signature is the ML-DSA signature
  followed by the traditional one: a DER `Ecdsa-Sig-Value` for ECDSA, 64 bytes
  for Ed25519. A signature verifies only when both components verify.

  ## Keys

  Keys are AKP JWKs (RFC 9964): `kty` is `"AKP"` and `alg` is one of the values
  above. `pub` is the ML-DSA public key followed by the traditional public key
  (an uncompressed X9.62 point for ECDSA, 32 bytes for Ed25519). `priv` is the
  32-byte ML-DSA seed followed by the traditional private key: for ECDSA the
  one `ECPrivateKey` form of the draft's Section 4.2.2, for Ed25519 the 32-byte
  private key. A key is bound to its `alg`. `sign/4` recomputes both public
  keys from `priv` and refuses a JWK whose `pub` does not match.

  Section 6.2 forbids using a component key anywhere else, including as a
  standalone JWK. `generate_key/2` runs both component key generators; do not
  assemble a composite key from existing keys. `thumbprint/1` computes the
  RFC 7638 thumbprint over the RFC 9964 members `alg`, `kty` and `pub`.

  The caller chooses the verification key. Nothing in the protected header
  (`kid`, `jwk`, `jku`, `x5c`, `x5u`) selects one.

  ## Limits and refusals

  Compact input defaults to 1 MiB (`:max_compact_bytes`) and protected headers
  are limited to 16 KiB. Refused: a header `alg` that differs from the key's
  or is outside `:accepted_algs`, `crit`, `b64`, duplicate JSON members,
  non-string header names, noncanonical Base64URL, a signature longer than
  the algorithm allows, an ECDSA component that is not minimal DER, an
  off-curve point, a noncanonical Ed25519 key, an ECDSA scalar outside
  [1, n - 1], an `ECPrivateKey` in any other form, a JWK whose `use` is not
  `sig` or whose `key_ops` excludes the operation, and a private JWK passed
  to `verify/3`.

  ECDSA signatures are malleable, so one message can have several valid
  signatures (the draft's Section 6.4). Identify a JWS by a signed claim such
  as `jti`, never by its signature or a hash of the compact form.

  ## Runtime requirements

  Signing, verification and key generation use `:crypto` only. They need
  ML-DSA with a context string and ML-DSA key generation from a seed, which
  OTP 29.2 linked with OpenSSL 3.5 or later provides. `supported?/1` reports
  what the running release can do; where it is `false`, every operation on
  that algorithm returns `{:error, :unsupported}`.
  """

  alias Attesto.CompositeMLDSA, as: Composite
  alias Attesto.JWE.Compact
  alias Attesto.JWS

  @draft "draft-ietf-jose-pq-composite-sigs-07"
  @default_max_bytes 1_048_576
  @max_header_bytes Compact.max_header_bytes()

  # Each JOSE algorithm is an RFC 10073 algorithm, identified by its OID.
  @algorithms %{
    "ML-DSA-44-ES256" => {1, 3, 6, 1, 5, 5, 7, 6, 40},
    "ML-DSA-65-ES256" => {1, 3, 6, 1, 5, 5, 7, 6, 45},
    "ML-DSA-65-ES384" => {1, 3, 6, 1, 5, 5, 7, 6, 46},
    "ML-DSA-87-ES384" => {1, 3, 6, 1, 5, 5, 7, 6, 49},
    "ML-DSA-44-Ed25519" => {1, 3, 6, 1, 5, 5, 7, 6, 39}
  }
  @algorithm_list ~w(ML-DSA-44-ES256 ML-DSA-65-ES256 ML-DSA-65-ES384 ML-DSA-87-ES384 ML-DSA-44-Ed25519)

  @foreign_private_members ~w(d p q dp dq qi oth k)

  @type alg :: String.t()
  @type jwk :: %{optional(String.t()) => term()}
  @type error ::
          :draft_opt_in_required
          | :invalid_header
          | :invalid_jws
          | :invalid_key
          | :invalid_options
          | :invalid_signature
          | :signing_failed
          | :size_limit
          | :unsupported

  @doc "The Internet-Draft revision this module implements, as the `:draft` option expects it."
  @spec draft() :: String.t()
  def draft, do: @draft

  @doc "The JOSE `alg` values of the implemented revision."
  @spec algorithms() :: [alg()]
  def algorithms, do: @algorithm_list

  @doc "Whether this runtime can sign, verify and generate keys with `alg`."
  @spec supported?(term()) :: boolean()
  def supported?(alg) do
    case fetch_algorithm(alg) do
      {:ok, metadata} -> Composite.native_supported?(metadata)
      {:error, _reason} -> false
    end
  end

  @doc """
  Generate a private AKP JWK for `alg`.

  The JWK has `kty`, `alg`, `pub` and `priv`. Requires the `:draft` option.
  """
  @spec generate_key(alg(), keyword()) ::
          {:ok, jwk()} | {:error, :draft_opt_in_required | :invalid_options | :unsupported}
  def generate_key(alg, opts) when is_list(opts) do
    with :ok <- draft_opt_in(opts),
         {:ok, metadata} <- fetch_algorithm(alg),
         {:ok, private_key, public_key} <- Composite.generate_key(metadata) do
      {:ok,
       %{
         "kty" => "AKP",
         "alg" => alg,
         "pub" => JWS.encode64(public_key),
         "priv" => JWS.encode64(private_key)
       }}
    end
  end

  def generate_key(_alg, _opts), do: {:error, :invalid_options}

  @doc """
  Validate a public AKP JWK for one of `algorithms/0`.

  Checks the member lengths and that the traditional public key is a valid
  point (ECDSA) or a canonical public key (Ed25519). A JWK with `priv` is
  refused.
  """
  @spec public_jwk(term()) :: {:ok, jwk()} | {:error, :invalid_key}
  def public_jwk(%{"kty" => "AKP", "alg" => alg, "pub" => encoded} = jwk) when not is_map_key(jwk, "priv") do
    with true <- Attesto.Key.single_jwk_map?(jwk),
         {:ok, metadata} <- fetch_algorithm(alg),
         false <- Enum.any?(@foreign_private_members, &Map.has_key?(jwk, &1)),
         {:ok, _public_key} <- decode_public_key(metadata, encoded) do
      {:ok, jwk}
    else
      _other -> {:error, :invalid_key}
    end
  end

  def public_jwk(_jwk), do: {:error, :invalid_key}

  @doc """
  Validate the encoding of a private AKP JWK for one of `algorithms/0`.

  Checks `pub` as `public_jwk/1` does and that `priv` is a 32-byte seed
  followed by a traditional private key in the draft's encoding. `sign/4`
  also checks that `pub` belongs to `priv`.
  """
  @spec private_jwk(term()) :: {:ok, jwk()} | {:error, :invalid_key}
  def private_jwk(%{"kty" => "AKP", "alg" => alg, "pub" => public, "priv" => private} = jwk) do
    with true <- Attesto.Key.single_jwk_map?(jwk),
         {:ok, metadata} <- fetch_algorithm(alg),
         false <- Enum.any?(@foreign_private_members, &Map.has_key?(jwk, &1)),
         {:ok, _public_key} <- decode_public_key(metadata, public),
         {:ok, _private_key} <- decode_private_key(metadata, private) do
      {:ok, jwk}
    else
      _other -> {:error, :invalid_key}
    end
  end

  def private_jwk(_jwk), do: {:error, :invalid_key}

  @doc """
  Remove the private key from an AKP JWK.

  `key_ops` is removed with `priv`, since the operations of a private key do
  not describe its public key.
  """
  @spec to_public(term()) :: {:ok, jwk()} | {:error, :invalid_key}
  def to_public(%{"priv" => _private} = jwk) do
    with {:ok, _private_jwk} <- private_jwk(jwk) do
      jwk |> Map.drop(["priv", "key_ops"]) |> public_jwk()
    end
  end

  def to_public(jwk), do: public_jwk(jwk)

  @doc "The RFC 7638 thumbprint of an AKP JWK, over `alg`, `kty` and `pub` (RFC 9964)."
  @spec thumbprint(term()) :: {:ok, String.t()} | {:error, :invalid_key}
  def thumbprint(jwk) do
    with {:ok, %{"alg" => alg, "pub" => public}} <- to_public(jwk) do
      {:ok, Attesto.Thumbprint.of(~s({"alg":"#{alg}","kty":"AKP","pub":"#{public}"}))}
    end
  end

  @doc """
  Sign `payload` with a private AKP JWK and return a compact JWS.

  `header` is the protected header. It must contain `alg`, equal to the key's
  `alg`, and every member name must be a string. The payload is signed as
  given; encode claims as JSON before calling.

  Options: `:draft` (required), `:accepted_algs` and `:max_compact_bytes`.
  """
  @spec sign(jwk(), binary(), map(), keyword()) :: {:ok, binary()} | {:error, error()}
  def sign(private_jwk, payload, header, opts \\ [])

  def sign(private_jwk, payload, header, opts) when is_binary(payload) and is_map(header) and is_list(opts) do
    with {:ok, limits} <- options(opts),
         {:ok, alg, metadata} <- validate_header(header, limits),
         {:ok, private_key, public_key} <- signing_key(private_jwk, alg, metadata),
         :ok <- runtime(metadata),
         {:ok, protected} <- encode_header(header),
         signing_input = protected <> "." <> JWS.encode64(payload),
         {:ok, signature} <- composite_sign(metadata, signing_input, private_key, public_key),
         compact = signing_input <> "." <> JWS.encode64(signature),
         :ok <- Compact.within_limit(compact, limits.compact) do
      {:ok, compact}
    end
  rescue
    _error -> {:error, :invalid_jws}
  catch
    _kind, _reason -> {:error, :invalid_jws}
  end

  def sign(_private_jwk, _payload, _header, _opts), do: {:error, :invalid_jws}

  @doc """
  Verify a compact JWS with a public AKP JWK.

  Returns the payload bytes and the protected header. The header's `alg`
  must equal the key's. Options are those of `sign/4`.
  """
  @spec verify(jwk(), binary(), keyword()) :: {:ok, binary(), map()} | {:error, error()}
  def verify(public_jwk, compact, opts \\ [])

  def verify(public_jwk, compact, opts) when is_binary(compact) and is_list(opts) do
    with {:ok, limits} <- options(opts),
         :ok <- Compact.within_limit(compact, limits.compact),
         {:ok, protected, payload_segment, signature_segment} <- split(compact),
         {:ok, header} <- decode_header(protected),
         {:ok, alg, metadata} <- validate_header(header, limits),
         {:ok, public_key} <- verification_key(public_jwk, alg, metadata),
         :ok <- runtime(metadata),
         {:ok, payload} <- decode_segment(payload_segment, limits.compact),
         {:ok, signature} <- decode_signature(signature_segment, metadata) do
      if Composite.verify(metadata, protected <> "." <> payload_segment, signature, public_key, ""),
        do: {:ok, payload, header},
        else: {:error, :invalid_signature}
    end
  rescue
    _error -> {:error, :invalid_jws}
  catch
    _kind, _reason -> {:error, :invalid_jws}
  end

  def verify(_public_jwk, _compact, _opts), do: {:error, :invalid_jws}

  # -- signing -----------------------------------------------------------------

  defp composite_sign(metadata, signing_input, private_key, public_key) do
    case Composite.sign(metadata, signing_input, private_key, public_key, "") do
      {:ok, signature} -> {:ok, signature}
      {:error, :unsupported} -> {:error, :unsupported}
      {:error, :invalid_key} -> {:error, :invalid_key}
      {:error, _reason} -> {:error, :signing_failed}
    end
  end

  defp encode_header(header) do
    protected = header |> JSON.encode!() |> JWS.encode64()

    case Compact.within_limit(protected, @max_header_bytes) do
      :ok -> {:ok, protected}
      {:error, :size_limit} -> {:error, :invalid_header}
    end
  end

  # -- parsing -----------------------------------------------------------------

  defp split(compact) do
    with [protected, rest] <- :binary.split(compact, "."),
         [payload, signature] <- :binary.split(rest, "."),
         :nomatch <- :binary.match(signature, "."),
         true <- protected != "" and signature != "" do
      {:ok, protected, payload, signature}
    else
      _other -> {:error, :invalid_jws}
    end
  end

  defp decode_header(protected) do
    case Compact.decode_header(protected) do
      {:ok, header} -> {:ok, header}
      {:error, _reason} -> {:error, :invalid_header}
    end
  end

  defp decode_segment(segment, maximum) do
    case JWS.decode64(segment, max_encoded_bytes: maximum) do
      {:ok, bytes} -> {:ok, bytes}
      {:error, _reason} -> {:error, :invalid_jws}
    end
  end

  # The signature is the ML-DSA signature, of fixed length, followed by the
  # traditional one; nothing longer than their sum is decoded.
  defp decode_signature(segment, {:algorithm, _, _, _, mldsa, _} = metadata) do
    maximum = Composite.mldsa_parameters(mldsa).signature_bytes + Composite.max_traditional_signature_bytes(metadata)

    case JWS.decode64(segment, max_encoded_bytes: encoded_bytes(maximum)) do
      {:ok, signature} when byte_size(signature) <= maximum -> {:ok, signature}
      _other -> {:error, :invalid_jws}
    end
  end

  defp validate_header(%{"alg" => alg} = header, limits) when is_binary(alg) do
    with {:ok, metadata} <- fetch_algorithm(alg),
         true <- alg in limits.algs,
         true <- Enum.all?(Map.keys(header), &is_binary/1),
         false <- Map.has_key?(header, "b64"),
         :ok <- JWS.reject_unsupported_crit(header) do
      {:ok, alg, metadata}
    else
      _other -> {:error, :invalid_header}
    end
  end

  defp validate_header(_header, _limits), do: {:error, :invalid_header}

  # -- keys --------------------------------------------------------------------

  defp verification_key(jwk, alg, metadata) do
    with {:ok, %{"alg" => ^alg, "pub" => encoded}} <- public_jwk(jwk),
         :ok <- key_use(jwk, "verify") do
      decode_public_key(metadata, encoded)
    else
      _other -> {:error, :invalid_key}
    end
  end

  defp signing_key(jwk, alg, metadata) do
    with {:ok, %{"alg" => ^alg, "pub" => public, "priv" => private}} <- private_jwk(jwk),
         :ok <- key_use(jwk, "sign"),
         {:ok, public_key} <- decode_public_key(metadata, public),
         {:ok, private_key} <- decode_private_key(metadata, private) do
      {:ok, private_key, public_key}
    else
      _other -> {:error, :invalid_key}
    end
  end

  # An omitted `use` places no restriction; a present one must be "sig".
  defp key_use(jwk, operation) do
    if Map.fetch(jwk, "use") in [:error, {:ok, "sig"}],
      do: Compact.key_operations(jwk, [operation]),
      else: {:error, :invalid_key}
  end

  defp decode_public_key({:algorithm, _, _, _, mldsa, traditional} = metadata, encoded) do
    size = Composite.mldsa_parameters(mldsa).public_bytes + traditional_public_bytes(traditional)

    with {:ok, public_key} <- decode_member(encoded, size),
         {:ok, _mldsa_public, traditional_public} <- Composite.split_public_key(metadata, public_key),
         true <- Composite.valid_traditional_public_key?(metadata, traditional_public) do
      {:ok, public_key}
    else
      _other -> {:error, :invalid_key}
    end
  end

  defp decode_private_key(metadata, encoded) do
    with {:ok, private_key} <- decode_member(encoded, Composite.private_key_bytes(metadata)),
         {:ok, _seed, _traditional_private} <- Composite.split_private_key(metadata, private_key) do
      {:ok, private_key}
    else
      _other -> {:error, :invalid_key}
    end
  end

  defp traditional_public_bytes({:ecdsa, _oid, _curve, point_bytes, _digest}), do: point_bytes
  defp traditional_public_bytes({:eddsa, _curve, public_bytes, _signature_bytes}), do: public_bytes

  defp fetch_algorithm(alg) when is_binary(alg) do
    with {:ok, oid} <- Map.fetch(@algorithms, alg),
         {:ok, metadata} <- Composite.fetch(oid) do
      {:ok, metadata}
    else
      :error -> {:error, :unsupported}
    end
  end

  defp fetch_algorithm(_alg), do: {:error, :unsupported}

  defp runtime(metadata) do
    if Composite.native_supported?(metadata), do: :ok, else: {:error, :unsupported}
  end

  # -- options and decoding ----------------------------------------------------

  defp draft_opt_in(opts) do
    cond do
      not Keyword.keyword?(opts) -> {:error, :invalid_options}
      Keyword.get(opts, :draft) == @draft -> :ok
      true -> {:error, :draft_opt_in_required}
    end
  end

  defp options(opts) do
    with :ok <- draft_opt_in(opts) do
      limits = %{
        compact: Keyword.get(opts, :max_compact_bytes, @default_max_bytes),
        algs: Keyword.get(opts, :accepted_algs, @algorithm_list)
      }

      if positive_integer?(limits.compact) and selection?(limits.algs, @algorithm_list),
        do: {:ok, limits},
        else: {:error, :invalid_options}
    end
  end

  defp positive_integer?(value), do: is_integer(value) and value > 0

  # A non-empty list drawn from `allowed`.
  defp selection?(values, allowed), do: is_list(values) and values != [] and Enum.all?(values, &(&1 in allowed))

  # Canonical Base64URL of exactly `size` bytes.
  defp decode_member(encoded, size) when is_binary(encoded) do
    case JWS.decode64(encoded, max_encoded_bytes: encoded_bytes(size)) do
      {:ok, bytes} when byte_size(bytes) == size -> {:ok, bytes}
      _other -> {:error, :invalid_length}
    end
  end

  defp decode_member(_encoded, _size), do: {:error, :invalid_length}

  defp encoded_bytes(size), do: div(size * 4 + 2, 3)
end
