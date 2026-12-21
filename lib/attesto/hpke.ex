defmodule Attesto.HPKE do
  @moduledoc """
  Experimental single-shot HPKE for the post-quantum ciphersuites of
  draft-ietf-jose-hpke-pq-pqt-02.

  > #### Experimental {: .warning}
  >
  > This module implements Internet-Drafts, not published standards:
  > draft-ietf-hpke-hpke-05 (base mode, one-stage key schedule),
  > draft-ietf-hpke-pq-05 (ML-KEM and PQ/T hybrid KEMs, SHAKE256 KDF),
  > draft-irtf-cfrg-hybrid-kems-12 and
  > draft-irtf-cfrg-concrete-hybrid-kems-03. Identifiers and encodings follow
  > those revisions and change when they do. It is outside the 2.x
  > compatibility contract.

  Every ciphersuite uses the SHAKE256 KDF (`0x0011`) and AES-256-GCM
  (`0x0002`). The KEM is one of:

  | KEM | HPKE id | private key | public key | `enc` |
  | --- | --- | --- | --- | --- |
  | `:mlkem768` | `0x0041` | 64 | 1184 | 1088 |
  | `:mlkem1024` | `0x0042` | 64 | 1568 | 1568 |
  | `:mlkem768_p256` | `0x0050` | 32 | 1249 | 1153 |
  | `:mlkem768_x25519` | `0x647a` | 32 | 1216 | 1120 |
  | `:mlkem1024_p384` | `0x0051` | 32 | 1665 | 1665 |

  Sizes are in bytes. A private key is always the seed defined by
  draft-ietf-hpke-pq-05, never an expanded ML-KEM decapsulation key.

  Only base mode is implemented; there is no PSK mode and no secret export.
  Each call sets up a fresh context and uses sequence number zero.

  ## Runtime requirements

  Sealing needs ML-KEM in `:crypto` (OTP 28.1 or later linked to OpenSSL 3.5
  or later). Opening, key generation and `public_key/2` also need
  `:crypto.generate_key/3` to accept `{:seed, Seed}` for ML-KEM, which
  OTP 29.2 does not. On a runtime without it they return
  `{:error, :unsupported}`; `supported?/2` reports which operations work.
  """

  alias Attesto.HPKE.KEM

  @kdf_id 0x0011
  @aead_id 0x0002
  @aead :aes_256_gcm
  @nk 32
  @nn 12
  @nh 64
  @nt 16
  # lengthPrefixed() carries a two-byte length.
  @max_info_bytes 65_535

  @type kem :: :mlkem768 | :mlkem1024 | :mlkem768_p256 | :mlkem768_x25519 | :mlkem1024_p384
  @type error :: :invalid_key | :invalid_input | :open_failed | :unsupported

  @doc "The KEMs of the implemented ciphersuites."
  @spec kems() :: [kem()]
  defdelegate kems, to: KEM

  @doc """
  Whether this runtime can perform `operation` with `kem`.

  `:seal` covers `seal/5`. `:open` covers `open/6`, `generate_key_pair/1`,
  `derive_key_pair/2` and `public_key/2`.
  """
  @spec supported?(term(), :seal | :open) :: boolean()
  def supported?(kem, :seal), do: KEM.encap_supported?(kem)
  def supported?(kem, :open), do: KEM.decap_supported?(kem)
  def supported?(_kem, _operation), do: false

  @doc "Private key, public key and `enc` sizes of `kem`, in bytes."
  @spec sizes(kem()) :: %{private_key: pos_integer(), public_key: pos_integer(), enc: pos_integer()}
  def sizes(kem) do
    case KEM.fetch(kem) do
      {:ok, %{nsk: nsk, npk: npk, nenc: nenc}} -> %{private_key: nsk, public_key: npk, enc: nenc}
      :error -> raise ArgumentError, "unknown HPKE KEM #{inspect(kem)}"
    end
  end

  @doc "Generate `{private_key, public_key}` from fresh randomness."
  @spec generate_key_pair(kem()) :: {:ok, {binary(), binary()}} | {:error, :unsupported}
  def generate_key_pair(kem) do
    case KEM.generate_key_pair(kem) do
      {:ok, pair} -> {:ok, pair}
      {:error, _reason} -> {:error, :unsupported}
    end
  end

  @doc """
  HPKE `DeriveKeyPair`: derive `{private_key, public_key}` from input keying
  material, which should be at least as long as the private key.
  """
  @spec derive_key_pair(kem(), binary()) :: {:ok, {binary(), binary()}} | {:error, :invalid_key | :unsupported}
  def derive_key_pair(kem, ikm) when is_binary(ikm) do
    with {:ok, %{id: id, nsk: nsk}} <- fetch(kem),
         private = labeled_derive(<<"KEM", id::16>>, ikm, "DeriveKeyPair", "", nsk),
         {:ok, public} <- public_key(kem, private) do
      {:ok, {private, public}}
    end
  end

  def derive_key_pair(_kem, _ikm), do: {:error, :invalid_key}

  @doc "The public key that belongs to a private key."
  @spec public_key(kem(), binary()) :: {:ok, binary()} | {:error, :invalid_key | :unsupported}
  def public_key(kem, private) do
    case KEM.public_key(kem, private) do
      {:ok, public} -> {:ok, public}
      {:error, :unsupported} -> {:error, :unsupported}
      {:error, _reason} -> {:error, :invalid_key}
    end
  end

  @doc """
  `SealBase`: encrypt `plaintext` to `public_key`.

  Returns `{:ok, enc, ciphertext}`. `ciphertext` ends with the 16-byte AEAD
  tag. `info` is limited to #{@max_info_bytes} bytes.
  """
  @spec seal(kem(), binary(), binary(), binary(), binary()) ::
          {:ok, binary(), binary()} | {:error, :invalid_key | :invalid_input | :unsupported}
  def seal(kem, public_key, info, aad, plaintext)
      when is_binary(info) and byte_size(info) <= @max_info_bytes and is_binary(aad) and is_binary(plaintext) do
    with {:ok, %{id: id}} <- fetch(kem),
         {:ok, shared_secret, enc} <- encap(kem, public_key) do
      {key, nonce} = key_schedule(id, shared_secret, info)
      {ciphertext, tag} = :crypto.crypto_one_time_aead(@aead, key, nonce, plaintext, aad, @nt, true)
      {:ok, enc, ciphertext <> tag}
    end
  end

  def seal(_kem, _public_key, _info, _aad, _plaintext), do: {:error, :invalid_input}

  @doc """
  `OpenBase`: decrypt `ciphertext` with `private_key` and the sender's `enc`.

  A wrong key, `enc`, `info`, `aad` or ciphertext all return
  `{:error, :open_failed}`.
  """
  @spec open(kem(), binary(), binary(), binary(), binary(), binary()) ::
          {:ok, binary()} | {:error, error()}
  def open(kem, private_key, enc, info, aad, ciphertext)
      when is_binary(info) and byte_size(info) <= @max_info_bytes and is_binary(aad) and is_binary(ciphertext) and
             byte_size(ciphertext) >= @nt do
    with {:ok, %{id: id}} <- fetch(kem),
         {:ok, shared_secret} <- decap(kem, private_key, enc) do
      {key, nonce} = key_schedule(id, shared_secret, info)
      body_bytes = byte_size(ciphertext) - @nt
      <<body::binary-size(^body_bytes), tag::binary-size(@nt)>> = ciphertext

      case :crypto.crypto_one_time_aead(@aead, key, nonce, body, aad, tag, false) do
        plaintext when is_binary(plaintext) -> {:ok, plaintext}
        _error -> {:error, :open_failed}
      end
    end
  end

  def open(_kem, _private_key, _enc, _info, _aad, _ciphertext), do: {:error, :invalid_input}

  @doc false
  # CombineSecrets_OneStage in base mode: psk and psk_id are empty. `aead`
  # carries the AEAD id and key length so the SHAKE256 test vectors of
  # draft-ietf-hpke-pq-05, which pair it with other AEADs, can be checked.
  @spec key_schedule(non_neg_integer(), binary(), binary(), {non_neg_integer(), pos_integer()}) ::
          {binary(), binary(), binary()}
  def key_schedule(kem_id, shared_secret, info, {aead_id, nk}) do
    suite_id = <<"HPKE", kem_id::16, @kdf_id::16, aead_id::16>>
    secrets = <<0::16, byte_size(shared_secret)::16, shared_secret::binary>>
    context = <<0, 0::16, byte_size(info)::16, info::binary>>

    <<key::binary-size(^nk), base_nonce::binary-size(@nn), exporter_secret::binary-size(@nh)>> =
      labeled_derive(suite_id, secrets, "secret", context, nk + @nn + @nh)

    {key, base_nonce, exporter_secret}
  end

  defp key_schedule(kem_id, shared_secret, info) do
    {key, base_nonce, _exporter_secret} = key_schedule(kem_id, shared_secret, info, {@aead_id, @nk})
    # Sequence number zero: the nonce is the base nonce.
    {key, base_nonce}
  end

  # LabeledDerive for a one-stage KDF, with SHAKE256 as Derive.
  defp labeled_derive(suite_id, ikm, label, context, length) do
    labeled_ikm = [ikm, "HPKE-v1", suite_id, <<byte_size(label)::16>>, label, <<length::16>>, context]
    :crypto.hash_xof(:shake256, labeled_ikm, length * 8)
  end

  defp fetch(kem) do
    case KEM.fetch(kem) do
      {:ok, params} -> {:ok, params}
      :error -> {:error, :unsupported}
    end
  end

  defp encap(kem, public_key) do
    case KEM.encap(kem, public_key) do
      {:ok, shared_secret, enc} -> {:ok, shared_secret, enc}
      {:error, :unsupported} -> {:error, :unsupported}
      {:error, _reason} -> {:error, :invalid_key}
    end
  end

  defp decap(kem, private_key, enc) do
    case KEM.decap(kem, private_key, enc) do
      {:ok, shared_secret} -> {:ok, shared_secret}
      {:error, :unsupported} -> {:error, :unsupported}
      {:error, :invalid_key} -> {:error, :invalid_key}
      {:error, _reason} -> {:error, :open_failed}
    end
  end
end
