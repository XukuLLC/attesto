defmodule Attesto.JWE.HPKE do
  @moduledoc """
  Experimental compact JWE with post-quantum HPKE, as defined by
  draft-ietf-jose-hpke-pq-pqt-02.

  > #### Experimental {: .warning}
  >
  > This module implements an Internet-Draft in JOSE Working Group Last Call.
  > The `alg` values, the AKP key encoding and the wire format are those of
  > revision 02 and are not final registry assignments. Every function that
  > reads or writes them requires `draft: "draft-ietf-jose-hpke-pq-pqt-02"`,
  > so a later revision cannot be picked up by upgrading Attesto alone. The
  > module is outside the 2.x compatibility contract. `Attesto.JWE`, FAPI and
  > HAIP profiles, and published metadata are unchanged and never select these
  > algorithms.

  ## Algorithms

  | `alg` | HPKE KEM | Key Management Mode |
  | --- | --- | --- |
  | `HPKE-8`, `HPKE-8-KE` | MLKEM768-P256 | Integrated Encryption, Key Encryption |
  | `HPKE-9`, `HPKE-9-KE` | MLKEM768-X25519 | Integrated Encryption, Key Encryption |
  | `HPKE-10`, `HPKE-10-KE` | MLKEM1024-P384 | Integrated Encryption, Key Encryption |
  | `HPKE-12`, `HPKE-12-KE` | ML-KEM-768 | Integrated Encryption, Key Encryption |
  | `HPKE-13`, `HPKE-13-KE` | ML-KEM-1024 | Integrated Encryption, Key Encryption |

  All use the SHAKE256 KDF and AES-256-GCM inside HPKE (see `Attesto.HPKE`).
  With Integrated Encryption (draft-ietf-jose-hpke-encrypt-22 Section 5) HPKE
  encrypts the plaintext, the header has no `enc`, and the JWE Encrypted Key
  is the HPKE encapsulated secret. With Key Encryption (Section 6) HPKE
  encrypts a fresh content encryption key, the header carries `enc`
  (`A128GCM` or `A256GCM`) and the encapsulated secret in `ek`.

  ## Keys

  Keys are AKP JWKs (RFC 9964 Section 3): `kty` is `"AKP"`, `alg` is one of
  the values above, `pub` is the KEM public key and `priv` the private key
  seed. A key is bound to its `alg`: an `HPKE-8` key does not decrypt an
  `HPKE-8-KE` message. `decrypt/3` recomputes the public key from `priv` and
  refuses a JWK whose `pub` does not match.

  ## Limits and refusals

  Compact input and plaintext default to 1 MiB (`:max_compact_bytes`,
  `:max_plaintext_bytes`); protected headers are limited to 16 KiB. Refused
  before any private-key operation: `zip`, `crit` extensions, `psk_id` (HPKE
  PSK mode is not implemented), `epk`, duplicate JSON members, noncanonical
  Base64URL, and segments whose length does not fit the algorithm. Only the
  compact serialization is supported, so there is one recipient and no JWE
  AAD. The HPKE `info` of Integrated Encryption and the
  `recipient_extra_info` of Key Encryption are empty.

  ## Runtime requirements

  `encrypt/4` needs ML-KEM in `:crypto`. `decrypt/3` and `generate_key/2` also
  need `:crypto.generate_key/3` to accept an ML-KEM seed, which OTP 29.2 does
  not; without it they return `{:error, :unsupported}`. `supported?/2` reports
  what the running release can do.
  """

  alias Attesto.HPKE
  alias Attesto.JWE.Compact
  alias Attesto.JWS

  @draft "draft-ietf-jose-hpke-pq-pqt-02"
  @default_max_bytes 1_048_576
  @max_header_bytes Compact.max_header_bytes()

  @kems [
    {"HPKE-8", :mlkem768_p256},
    {"HPKE-9", :mlkem768_x25519},
    {"HPKE-10", :mlkem1024_p384},
    {"HPKE-12", :mlkem768},
    {"HPKE-13", :mlkem1024}
  ]
  @algorithm_list Enum.flat_map(@kems, fn {alg, _kem} -> [alg, alg <> "-KE"] end)
  @algorithms Map.new(
                Enum.flat_map(@kems, fn {alg, kem} ->
                  [{alg, %{kem: kem, mode: :integrated}}, {alg <> "-KE", %{kem: kem, mode: :key_encryption}}]
                end)
              )

  @encs %{
    "A128GCM" => %{cipher: :aes_128_gcm, key_bytes: 16},
    "A256GCM" => %{cipher: :aes_256_gcm, key_bytes: 32}
  }
  @enc_list ["A128GCM", "A256GCM"]
  @iv_bytes 12
  @tag_bytes 16

  @foreign_private_members ~w(d p q dp dq qi oth k)
  @encrypt_key_ops ~w(encrypt wrapKey deriveKey deriveBits)
  @decrypt_key_ops ~w(decrypt unwrapKey deriveKey deriveBits)

  @type alg :: String.t()
  @type jwk :: %{optional(String.t()) => term()}
  @type error ::
          :draft_opt_in_required
          | :invalid_jwe
          | :invalid_key
          | :invalid_header
          | :invalid_options
          | :size_limit
          | :unsupported

  @doc "The Internet-Draft revision this module implements, as the `:draft` option expects it."
  @spec draft() :: String.t()
  def draft, do: @draft

  @doc "The JOSE `alg` values of the implemented revision."
  @spec algorithms() :: [alg()]
  def algorithms, do: @algorithm_list

  @doc """
  Whether this runtime can perform `operation` with `alg`.

  `:decrypt` also covers `generate_key/2`.
  """
  @spec supported?(term(), :encrypt | :decrypt) :: boolean()
  def supported?(alg, operation) when is_binary(alg) and operation in [:encrypt, :decrypt] do
    case Map.fetch(@algorithms, alg) do
      {:ok, %{kem: kem}} -> HPKE.supported?(kem, if(operation == :encrypt, do: :seal, else: :open))
      :error -> false
    end
  end

  def supported?(_alg, _operation), do: false

  @doc """
  Generate a private AKP JWK for `alg`.

  The JWK has `kty`, `alg`, `pub` and `priv`. Requires the `:draft` option.
  """
  @spec generate_key(alg(), keyword()) ::
          {:ok, jwk()} | {:error, :draft_opt_in_required | :invalid_options | :unsupported}
  def generate_key(alg, opts) when is_binary(alg) and is_list(opts) do
    with :ok <- draft_opt_in(opts),
         {:ok, %{kem: kem}} <- fetch_algorithm(alg),
         {:ok, {private, public}} <- HPKE.generate_key_pair(kem) do
      {:ok, %{"kty" => "AKP", "alg" => alg, "pub" => JWS.encode64(public), "priv" => JWS.encode64(private)}}
    end
  end

  def generate_key(_alg, _opts), do: {:error, :invalid_options}

  @doc "Validate a public AKP JWK for one of `algorithms/0`."
  @spec public_jwk(term()) :: {:ok, jwk()} | {:error, :invalid_key}
  def public_jwk(%{"kty" => "AKP", "alg" => alg, "pub" => public} = jwk) when not is_map_key(jwk, "priv") do
    with {:ok, %{kem: kem}} <- fetch_algorithm(alg),
         false <- Enum.any?(@foreign_private_members, &Map.has_key?(jwk, &1)),
         {:ok, _public} <- decode_member(public, HPKE.sizes(kem).public_key) do
      {:ok, jwk}
    else
      _other -> {:error, :invalid_key}
    end
  end

  def public_jwk(_jwk), do: {:error, :invalid_key}

  @doc """
  Validate the shape of a private AKP JWK for one of `algorithms/0`.

  Checks member lengths only; `decrypt/3` also checks that `pub` belongs to
  `priv`.
  """
  @spec private_jwk(term()) :: {:ok, jwk()} | {:error, :invalid_key}
  def private_jwk(%{"kty" => "AKP", "alg" => alg, "pub" => public, "priv" => private} = jwk) do
    with {:ok, %{kem: kem}} <- fetch_algorithm(alg),
         false <- Enum.any?(@foreign_private_members, &Map.has_key?(jwk, &1)),
         sizes = HPKE.sizes(kem),
         {:ok, _public} <- decode_member(public, sizes.public_key),
         {:ok, _private} <- decode_member(private, sizes.private_key) do
      {:ok, jwk}
    else
      _other -> {:error, :invalid_key}
    end
  end

  def private_jwk(_jwk), do: {:error, :invalid_key}

  @doc "Remove the private key seed from an AKP JWK."
  @spec to_public(term()) :: {:ok, jwk()} | {:error, :invalid_key}
  def to_public(%{} = jwk), do: jwk |> Map.delete("priv") |> public_jwk()
  def to_public(_jwk), do: {:error, :invalid_key}

  @doc """
  Encrypt bytes to a recipient AKP JWK and return a compact JWE.

  `header` must contain `alg`, equal to the key's `alg`. For a Key Encryption
  algorithm it must also contain `enc`; this function adds `ek`. A private
  JWK is reduced to its public part.

  Options: `:draft` (required), `:max_plaintext_bytes`, `:max_compact_bytes`,
  `:accepted_algs` and `:accepted_encs`.
  """
  @spec encrypt(jwk(), binary(), map(), keyword()) :: {:ok, binary()} | {:error, error()}
  def encrypt(recipient, plaintext, header, opts \\ [])

  def encrypt(recipient, plaintext, header, opts) when is_binary(plaintext) and is_map(header) and is_list(opts) do
    with {:ok, limits} <- options(opts),
         :ok <- Compact.within_limit(plaintext, limits.plaintext),
         {:ok, algorithm} <- validate_header(header, limits, :encrypt),
         {:ok, public} <- recipient_public(recipient, header["alg"]),
         {:ok, compact} <- seal_jwe(algorithm, public, plaintext, header),
         :ok <- Compact.within_limit(compact, limits.compact) do
      {:ok, compact}
    end
  rescue
    _error -> {:error, :invalid_jwe}
  catch
    _kind, _reason -> {:error, :invalid_jwe}
  end

  def encrypt(_recipient, _plaintext, _header, _opts), do: {:error, :invalid_jwe}

  @doc """
  Authenticate and decrypt a compact JWE, returning its protected header.

  The recipient is a private AKP JWK whose `alg` equals the header's.
  Options are those of `encrypt/4`.
  """
  @spec decrypt(jwk(), binary(), keyword()) :: {:ok, binary(), map()} | {:error, error()}
  def decrypt(recipient, compact, opts \\ [])

  def decrypt(recipient, compact, opts) when is_binary(compact) and is_list(opts) do
    with {:ok, limits} <- options(opts),
         :ok <- Compact.within_limit(compact, limits.compact),
         {:ok, segments} <- Compact.split(compact) do
      open_segments(recipient, segments, limits)
    end
  rescue
    _error -> {:error, :invalid_jwe}
  catch
    _kind, _reason -> {:error, :invalid_jwe}
  end

  def decrypt(_recipient, _compact, _opts), do: {:error, :invalid_jwe}

  @doc false
  # Decrypt from still-encoded JWE members. `:aad`, when present, is the
  # encoded JWE AAD of the JSON serializations; the draft's flattened test
  # vectors carry one. The public API is compact-only.
  @spec decrypt_members(jwk(), map(), keyword()) :: {:ok, binary(), map()} | {:error, error()}
  def decrypt_members(recipient, %{protected: protected} = members, opts) when is_binary(protected) and is_list(opts) do
    segments = Map.merge(%{encrypted_key: "", iv: "", ciphertext: "", tag: ""}, members)

    with {:ok, limits} <- options(opts),
         true <- (protected != "" and byte_size(protected) <= @max_header_bytes) || {:error, :invalid_jwe} do
      open_segments(recipient, segments, limits)
    end
  rescue
    _error -> {:error, :invalid_jwe}
  catch
    _kind, _reason -> {:error, :invalid_jwe}
  end

  def decrypt_members(_recipient, _members, _opts), do: {:error, :invalid_jwe}

  # -- encryption ------------------------------------------------------------

  defp seal_jwe(%{kem: kem, mode: :integrated}, public, plaintext, header) do
    protected = encode_header(header)

    with :ok <- Compact.within_limit(protected, @max_header_bytes),
         {:ok, enc, ciphertext} <- hpke_seal(kem, public, "", protected, plaintext) do
      {:ok, Enum.join([protected, JWS.encode64(enc), "", JWS.encode64(ciphertext), ""], ".")}
    end
  end

  defp seal_jwe(%{kem: kem, mode: :key_encryption}, public, plaintext, header) do
    %{cipher: cipher, key_bytes: key_bytes} = Map.fetch!(@encs, header["enc"])
    cek = :crypto.strong_rand_bytes(key_bytes)
    iv = :crypto.strong_rand_bytes(@iv_bytes)

    with {:ok, enc, encrypted_key} <- hpke_seal(kem, public, recipient_structure(header["enc"]), "", cek),
         protected = header |> Map.put("ek", JWS.encode64(enc)) |> encode_header(),
         :ok <- Compact.within_limit(protected, @max_header_bytes) do
      {ciphertext, tag} = :crypto.crypto_one_time_aead(cipher, cek, iv, plaintext, protected, @tag_bytes, true)

      {:ok,
       Enum.join(
         [protected, JWS.encode64(encrypted_key), JWS.encode64(iv), JWS.encode64(ciphertext), JWS.encode64(tag)],
         "."
       )}
    end
  end

  defp hpke_seal(kem, public, info, aad, plaintext) do
    case HPKE.seal(kem, public, info, aad, plaintext) do
      {:ok, enc, ciphertext} -> {:ok, enc, ciphertext}
      {:error, :unsupported} -> {:error, :unsupported}
      {:error, :invalid_key} -> {:error, :invalid_key}
      {:error, _reason} -> {:error, :invalid_jwe}
    end
  end

  defp encode_header(header), do: header |> JSON.encode!() |> JWS.encode64()

  # -- decryption ------------------------------------------------------------

  defp open_segments(recipient, segments, limits) do
    with {:ok, header} <- Compact.decode_header(segments.protected),
         {:ok, algorithm} <- validate_header(header, limits, :decrypt),
         {:ok, parts} <- decode_segments(algorithm, header, segments, limits.plaintext),
         {:ok, private} <- recipient_private(recipient, header["alg"], algorithm.kem),
         {:ok, plaintext} <- open_jwe(algorithm, private, header, parts, aead_aad(segments)),
         :ok <- Compact.within_limit(plaintext, limits.plaintext) do
      {:ok, plaintext, header}
    end
  end

  # The Additional Authenticated Data encryption parameter of
  # draft-ietf-jose-hpke-encrypt-22 Section 7.2 step 16.
  defp aead_aad(%{protected: protected, aad: aad}) when is_binary(aad), do: protected <> "." <> aad
  defp aead_aad(%{protected: protected}), do: protected

  defp open_jwe(%{kem: kem, mode: :integrated}, private, _header, parts, aad) do
    hpke_open(kem, private, parts.enc, "", aad, parts.ciphertext)
  end

  defp open_jwe(%{kem: kem, mode: :key_encryption}, private, %{"enc" => enc}, parts, aad) do
    %{cipher: cipher, key_bytes: key_bytes} = Map.fetch!(@encs, enc)

    with {:ok, cek} when byte_size(cek) == key_bytes <-
           hpke_open(kem, private, parts.enc, recipient_structure(enc), "", parts.encrypted_key),
         plaintext when is_binary(plaintext) <-
           :crypto.crypto_one_time_aead(cipher, cek, parts.iv, parts.ciphertext, aad, parts.tag, false) do
      {:ok, plaintext}
    else
      {:error, reason} when reason in [:unsupported, :invalid_key] -> {:error, reason}
      _other -> {:error, :invalid_jwe}
    end
  end

  defp hpke_open(kem, private, enc, info, aad, ciphertext) do
    case HPKE.open(kem, private, enc, info, aad, ciphertext) do
      {:ok, plaintext} -> {:ok, plaintext}
      {:error, :unsupported} -> {:error, :unsupported}
      {:error, :invalid_key} -> {:error, :invalid_key}
      {:error, _reason} -> {:error, :invalid_jwe}
    end
  end

  # Every length is fixed by the algorithm except the ciphertext, which is
  # bounded by the plaintext limit. Nothing is decoded past its bound.
  defp decode_segments(%{kem: kem, mode: :integrated}, _header, segments, max_plaintext) do
    with %{iv: "", tag: ""} <- segments,
         {:ok, enc} <- decode_member(segments.encrypted_key, HPKE.sizes(kem).enc),
         {:ok, ciphertext} <- decode_bounded(segments.ciphertext, max_plaintext + @tag_bytes),
         true <- byte_size(ciphertext) >= @tag_bytes,
         :ok <- valid_aad(segments) do
      {:ok, %{enc: enc, ciphertext: ciphertext}}
    else
      _other -> {:error, :invalid_jwe}
    end
  end

  defp decode_segments(%{kem: kem, mode: :key_encryption}, %{"enc" => enc, "ek" => ek}, segments, max_plaintext) do
    key_bytes = Map.fetch!(@encs, enc).key_bytes

    with {:ok, hpke_enc} <- decode_member(ek, HPKE.sizes(kem).enc),
         {:ok, encrypted_key} <- decode_member(segments.encrypted_key, key_bytes + @tag_bytes),
         {:ok, iv} <- decode_member(segments.iv, @iv_bytes),
         {:ok, tag} <- decode_member(segments.tag, @tag_bytes),
         {:ok, ciphertext} <- decode_bounded(segments.ciphertext, max_plaintext),
         :ok <- valid_aad(segments) do
      {:ok, %{enc: hpke_enc, encrypted_key: encrypted_key, iv: iv, tag: tag, ciphertext: ciphertext}}
    else
      _other -> {:error, :invalid_jwe}
    end
  end

  defp valid_aad(%{aad: aad}) when is_binary(aad) do
    case JWS.decode64(aad, max_encoded_bytes: @default_max_bytes) do
      {:ok, _bytes} -> :ok
      _other -> {:error, :invalid_jwe}
    end
  end

  defp valid_aad(%{aad: _other}), do: {:error, :invalid_jwe}
  defp valid_aad(_segments), do: :ok

  # -- header ----------------------------------------------------------------

  defp validate_header(%{"alg" => alg} = header, limits, operation) when is_binary(alg) do
    with {:ok, algorithm} <- Map.fetch(@algorithms, alg),
         true <- alg in limits.algs,
         true <- Enum.all?(Map.keys(header), &is_binary/1),
         false <- Enum.any?(["zip", "psk_id", "epk"], &Map.has_key?(header, &1)),
         :ok <- JWS.reject_unsupported_crit(header),
         :ok <- mode_members(algorithm.mode, header, limits, operation) do
      {:ok, algorithm}
    else
      _other -> {:error, :invalid_header}
    end
  end

  defp validate_header(_header, _limits, _operation), do: {:error, :invalid_header}

  # Integrated Encryption: no `enc` and no `ek`.
  defp mode_members(:integrated, header, _limits, _operation) do
    if Map.has_key?(header, "enc") or Map.has_key?(header, "ek"), do: {:error, :invalid_header}, else: :ok
  end

  # Key Encryption: `enc` names the content encryption algorithm, and `ek`
  # is written by `encrypt/4` and required by `decrypt/3`.
  defp mode_members(:key_encryption, %{"enc" => enc} = header, limits, operation) do
    cond do
      enc not in limits.encs -> {:error, :invalid_header}
      operation == :encrypt and Map.has_key?(header, "ek") -> {:error, :invalid_header}
      operation == :decrypt and not is_binary(Map.get(header, "ek")) -> {:error, :invalid_header}
      true -> :ok
    end
  end

  defp mode_members(:key_encryption, _header, _limits, _operation), do: {:error, :invalid_header}

  # draft-ietf-jose-hpke-encrypt-22 Section 6.1, with empty recipient_extra_info.
  defp recipient_structure(enc), do: <<"JOSE-HPKE rcpt", 0xFF, enc::binary, 0xFF>>

  # -- keys ------------------------------------------------------------------

  defp recipient_public(%{} = key, alg) do
    validated = if Map.has_key?(key, "priv"), do: private_jwk(key), else: public_jwk(key)

    with true <- Attesto.Key.single_jwk_map?(key),
         {:ok, %{"alg" => ^alg, "pub" => public}} <- validated,
         :ok <- key_use(key, @encrypt_key_ops) do
      JWS.decode64(public)
    else
      _other -> {:error, :invalid_key}
    end
  end

  defp recipient_public(_key, _alg), do: {:error, :invalid_key}

  defp recipient_private(%{} = key, alg, kem) do
    with true <- Attesto.Key.single_jwk_map?(key),
         {:ok, %{"alg" => ^alg, "pub" => encoded_public, "priv" => encoded_private}} <- private_jwk(key),
         :ok <- key_use(key, @decrypt_key_ops),
         {:ok, public} <- JWS.decode64(encoded_public),
         {:ok, private} <- JWS.decode64(encoded_private) do
      # `pub` must be the public key of `priv`; a JWK assembled from two keys
      # is refused.
      case HPKE.public_key(kem, private) do
        {:ok, ^public} -> {:ok, private}
        {:error, :unsupported} -> {:error, :unsupported}
        _other -> {:error, :invalid_key}
      end
    else
      _other -> {:error, :invalid_key}
    end
  end

  defp recipient_private(_key, _alg, _kem), do: {:error, :invalid_key}

  # An omitted `use` places no restriction; a present one must be "enc".
  defp key_use(key, permitted_ops) do
    if Map.fetch(key, "use") in [:error, {:ok, "enc"}],
      do: Compact.key_operations(key, permitted_ops),
      else: {:error, :invalid_key}
  end

  defp fetch_algorithm(alg) do
    case Map.fetch(@algorithms, alg) do
      {:ok, algorithm} -> {:ok, algorithm}
      :error -> {:error, :unsupported}
    end
  end

  # -- options and decoding --------------------------------------------------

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
        plaintext: Keyword.get(opts, :max_plaintext_bytes, @default_max_bytes),
        algs: Keyword.get(opts, :accepted_algs, @algorithm_list),
        encs: Keyword.get(opts, :accepted_encs, @enc_list)
      }

      if positive_integer?(limits.compact) and positive_integer?(limits.plaintext) and
           selection?(limits.algs, @algorithm_list) and selection?(limits.encs, @enc_list),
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

  # Canonical Base64URL of at most `maximum` bytes.
  defp decode_bounded(encoded, maximum) when is_binary(encoded) do
    case JWS.decode64(encoded, max_encoded_bytes: encoded_bytes(maximum)) do
      {:ok, bytes} when byte_size(bytes) <= maximum -> {:ok, bytes}
      _other -> {:error, :invalid_length}
    end
  end

  defp decode_bounded(_encoded, _maximum), do: {:error, :invalid_length}

  defp encoded_bytes(size), do: div(size * 4 + 2, 3)
end
