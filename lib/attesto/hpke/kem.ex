defmodule Attesto.HPKE.KEM do
  @moduledoc false

  # HPKE KEMs of draft-ietf-hpke-pq-05: ML-KEM-768 and ML-KEM-1024 (Section 3)
  # and the PQ/T hybrids MLKEM768-P256, MLKEM768-X25519 and MLKEM1024-P384
  # (Section 4). The hybrids follow the CG framework of
  # draft-irtf-cfrg-hybrid-kems-12 Section 5.5 with the components of
  # draft-irtf-cfrg-concrete-hybrid-kems-03 Section 4.
  #
  # Private keys are always seeds: 64 bytes for ML-KEM, 32 bytes for a hybrid.
  # Expanding an ML-KEM seed needs `:crypto.generate_key/3` to accept
  # `{:seed, Seed}` for ML-KEM. Runtimes without that return
  # `{:error, :unsupported}` from every operation that takes a private key.

  # `:crypto.encapsulate_key/2` and `:crypto.decapsulate_key/3` arrived in
  # OTP 28.1; on earlier releases the calls below are never reached because
  # `:crypto.supports/1` lists no KEMs.
  @compile {:no_warn_undefined, [{:crypto, :encapsulate_key, 2}, {:crypto, :decapsulate_key, 3}]}

  @mlkem %{
    mlkem768: %{nek: 1184, nct: 1088},
    mlkem1024: %{nek: 1568, nct: 1568}
  }
  @mlkem_seed_bytes 64
  @shared_secret_bytes 32

  @groups %{
    p256: %{
      curve: :secp256r1,
      nseed: 128,
      nscalar: 32,
      nelem: 65,
      nss: 32,
      order: 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    },
    p384: %{
      curve: :secp384r1,
      nseed: 48,
      nscalar: 48,
      nelem: 97,
      nss: 48,
      order: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
    },
    x25519: %{curve: :x25519, nseed: 32, nscalar: 32, nelem: 32, nss: 32}
  }

  @kems %{
    mlkem768: %{id: 0x0041, pq: :mlkem768, nsk: 64, npk: 1184, nenc: 1088},
    mlkem1024: %{id: 0x0042, pq: :mlkem1024, nsk: 64, npk: 1568, nenc: 1568},
    mlkem768_p256: %{
      id: 0x0050,
      pq: :mlkem768,
      group: :p256,
      label: "MLKEM768-P256",
      nsk: 32,
      npk: 1249,
      nenc: 1153
    },
    mlkem768_x25519: %{
      id: 0x647A,
      pq: :mlkem768,
      group: :x25519,
      # "\.//^\", the X-Wing label.
      label: <<0x5C, 0x2E, 0x2F, 0x2F, 0x5E, 0x5C>>,
      nsk: 32,
      npk: 1216,
      nenc: 1120
    },
    mlkem1024_p384: %{
      id: 0x0051,
      pq: :mlkem1024,
      group: :p384,
      label: "MLKEM1024-P384",
      nsk: 32,
      npk: 1665,
      nenc: 1665
    }
  }

  @type kem :: :mlkem768 | :mlkem1024 | :mlkem768_p256 | :mlkem768_x25519 | :mlkem1024_p384
  @type error :: :invalid_key | :invalid_enc | :unsupported

  @spec kems() :: [kem()]
  def kems, do: [:mlkem768, :mlkem1024, :mlkem768_p256, :mlkem768_x25519, :mlkem1024_p384]

  @doc "KEM constants: `:id`, `:nsk`, `:npk` and `:nenc`."
  @spec fetch(term()) :: {:ok, map()} | :error
  def fetch(kem), do: Map.fetch(@kems, kem)

  @doc "Whether this runtime can encapsulate to a public key of the KEM."
  @spec encap_supported?(term()) :: boolean()
  def encap_supported?(kem) do
    case fetch(kem) do
      {:ok, params} -> primitives_available?(params)
      :error -> false
    end
  end

  @doc "Whether this runtime can also expand a private key seed of the KEM."
  @spec decap_supported?(term()) :: boolean()
  def decap_supported?(kem) do
    with {:ok, %{pq: pq} = params} <- fetch(kem),
         true <- primitives_available?(params),
         {:ok, _public, _expanded} <- mlkem_expand(pq, <<0::size(@mlkem_seed_bytes)-unit(8)>>) do
      true
    else
      _other -> false
    end
  end

  @doc "Generate a key pair. The private key is the seed."
  @spec generate_key_pair(kem()) :: {:ok, {binary(), binary()}} | {:error, error()}
  def generate_key_pair(kem) do
    with {:ok, %{nsk: nsk}} <- fetch_supported(kem) do
      seed = :crypto.strong_rand_bytes(nsk)

      case public_key(kem, seed) do
        {:ok, public} -> {:ok, {seed, public}}
        # A fresh P-384 seed is rejected with negligible probability, and any
        # other failure here is the runtime's.
        {:error, _reason} -> {:error, :unsupported}
      end
    end
  end

  @doc "Compute the public key that belongs to a private key seed."
  @spec public_key(kem(), binary()) :: {:ok, binary()} | {:error, error()}
  def public_key(kem, seed) do
    with {:ok, params} <- fetch_supported(kem),
         {:ok, expanded} <- expand(params, seed) do
      {:ok, expanded.public}
    end
  end

  @doc "Encapsulate to a public key, returning the shared secret and `enc`."
  @spec encap(kem(), binary()) :: {:ok, binary(), binary()} | {:error, error()}
  def encap(kem, public) do
    with {:ok, params} <- fetch_supported(kem),
         true <- (is_binary(public) and byte_size(public) == params.npk) || {:error, :invalid_key} do
      do_encap(params, public)
    end
  end

  @doc "Recover the shared secret from `enc` with a private key seed."
  @spec decap(kem(), binary(), binary()) :: {:ok, binary()} | {:error, error()}
  def decap(kem, seed, enc) do
    with {:ok, params} <- fetch_supported(kem),
         true <- (is_binary(enc) and byte_size(enc) == params.nenc) || {:error, :invalid_enc},
         {:ok, expanded} <- expand(params, seed) do
      do_decap(params, expanded, enc)
    end
  end

  # -- pure ML-KEM -----------------------------------------------------------

  defp do_encap(%{pq: pq} = params, public) when not is_map_key(params, :group) do
    mlkem_encap(pq, public)
  end

  # -- hybrid, CG framework --------------------------------------------------

  defp do_encap(%{pq: pq, group: group_name, label: label}, public) do
    group = Map.fetch!(@groups, group_name)
    nek = Map.fetch!(@mlkem, pq).nek
    <<ek_pq::binary-size(^nek), ek_t::binary>> = public

    with :ok <- valid_element(group, ek_t),
         {:ok, ss_pq, ct_pq} <- mlkem_encap(pq, ek_pq),
         {:ok, ct_t, sk_e} <- ephemeral(group),
         {:ok, ss_t} <- shared_element(group, ek_t, sk_e) do
      {:ok, combine(ss_pq, ss_t, ct_t, ek_t, label), ct_pq <> ct_t}
    else
      {:error, :unsupported} -> {:error, :unsupported}
      {:error, _reason} -> {:error, :invalid_key}
    end
  end

  defp do_decap(%{pq: pq} = params, expanded, enc) when not is_map_key(params, :group) do
    mlkem_decap(pq, expanded.pq_private, enc)
  end

  defp do_decap(%{pq: pq, group: group_name, label: label}, expanded, enc) do
    group = Map.fetch!(@groups, group_name)
    nct = Map.fetch!(@mlkem, pq).nct
    <<ct_pq::binary-size(^nct), ct_t::binary>> = enc

    with :ok <- valid_element(group, ct_t),
         {:ok, ss_pq} <- mlkem_decap(pq, expanded.pq_private, ct_pq),
         {:ok, ss_t} <- shared_element(group, ct_t, expanded.t_private) do
      {:ok, combine(ss_pq, ss_t, ct_t, expanded.ek_t, label)}
    else
      {:error, _reason} -> {:error, :invalid_enc}
    end
  end

  # C2PRICombiner with SHA3-256 as the KDF.
  defp combine(ss_pq, ss_t, ct_t, ek_t, label), do: :crypto.hash(:sha3_256, [ss_pq, ss_t, ct_t, ek_t, label])

  # -- private key expansion -------------------------------------------------

  defp expand(%{pq: pq, nsk: nsk} = params, seed)
       when is_binary(seed) and byte_size(seed) == nsk and not is_map_key(params, :group) do
    with {:ok, public, expanded} <- mlkem_expand(pq, seed) do
      {:ok, %{public: public, pq_private: expanded}}
    end
  end

  # expandDecapsKeyG.
  defp expand(%{pq: pq, group: group_name, nsk: nsk}, seed) when is_binary(seed) and byte_size(seed) == nsk do
    group = Map.fetch!(@groups, group_name)

    with {:ok, {seed_pq, dk_t}} <- split_seed(group, seed),
         {:ok, ek_t} <- element(group, dk_t),
         {:ok, ek_pq, expanded} <- mlkem_expand(pq, seed_pq) do
      {:ok, %{public: ek_pq <> ek_t, ek_t: ek_t, pq_private: expanded, t_private: dk_t}}
    end
  end

  defp expand(_params, _seed), do: {:error, :invalid_key}

  @doc false
  # The hybrid's component private keys, for the derivation test vectors.
  @spec component_seeds(kem(), binary()) :: {:ok, {binary(), binary()}} | {:error, :invalid_key}
  def component_seeds(kem, seed) do
    case fetch(kem) do
      {:ok, %{group: group, nsk: nsk}} when is_binary(seed) and byte_size(seed) == nsk ->
        split_seed(Map.fetch!(@groups, group), seed)

      _other ->
        {:error, :invalid_key}
    end
  end

  # PRG(seed) is the ML-KEM seed followed by the group seed, which
  # RandomScalar turns into the traditional private key.
  defp split_seed(group, seed) do
    <<seed_pq::binary-size(@mlkem_seed_bytes), seed_t::binary>> =
      :crypto.hash_xof(:shake256, seed, (@mlkem_seed_bytes + group.nseed) * 8)

    with {:ok, dk_t} <- random_scalar(group, seed_t), do: {:ok, {seed_pq, dk_t}}
  end

  # -- ML-KEM through :crypto ------------------------------------------------

  defp mlkem_expand(pq, seed) do
    nek = Map.fetch!(@mlkem, pq).nek

    case :crypto.generate_key(pq, [], {:seed, seed}) do
      {public, expanded} when is_binary(public) and byte_size(public) == nek and is_binary(expanded) ->
        {:ok, public, expanded}

      _other ->
        {:error, :unsupported}
    end
  rescue
    _error -> {:error, :unsupported}
  catch
    _kind, _reason -> {:error, :unsupported}
  end

  # OpenSSL rejects an encapsulation key that fails the FIPS 203 modulus check.
  defp mlkem_encap(pq, public) do
    nct = Map.fetch!(@mlkem, pq).nct

    case :crypto.encapsulate_key(pq, public) do
      {secret, ct} when byte_size(secret) == @shared_secret_bytes and byte_size(ct) == nct -> {:ok, secret, ct}
      _other -> {:error, :invalid_key}
    end
  rescue
    _error -> {:error, :invalid_key}
  catch
    _kind, _reason -> {:error, :invalid_key}
  end

  # ML-KEM rejects implicitly: a tampered ciphertext of the right length
  # yields a pseudorandom secret, and the AEAD then fails.
  defp mlkem_decap(pq, expanded, ct) do
    case :crypto.decapsulate_key(pq, expanded, ct) do
      secret when is_binary(secret) and byte_size(secret) == @shared_secret_bytes -> {:ok, secret}
      _other -> {:error, :invalid_enc}
    end
  rescue
    _error -> {:error, :invalid_enc}
  catch
    _kind, _reason -> {:error, :invalid_enc}
  end

  # -- nominal groups --------------------------------------------------------

  # Curve25519: RandomScalar is the identity.
  defp random_scalar(%{curve: :x25519, nscalar: n}, seed) when byte_size(seed) == n, do: {:ok, seed}

  # P-256 and P-384: rejection sampling over Nscalar-byte chunks of the seed.
  defp random_scalar(%{nscalar: n, order: order}, seed) do
    case seed do
      <<chunk::binary-size(^n), rest::binary>> ->
        value = :binary.decode_unsigned(chunk)

        if value == 0 or value >= order,
          do: random_scalar(%{nscalar: n, order: order}, rest),
          else: {:ok, chunk}

      _exhausted ->
        {:error, :invalid_key}
    end
  end

  defp element(%{curve: curve, nelem: nelem}, scalar) do
    case :crypto.generate_key(:ecdh, curve, scalar) do
      {public, _private} when byte_size(public) == nelem -> {:ok, public}
      _other -> {:error, :invalid_key}
    end
  rescue
    _error -> {:error, :invalid_key}
  end

  defp ephemeral(%{curve: curve, nelem: nelem}) do
    case :crypto.generate_key(:ecdh, curve) do
      {public, private} when byte_size(public) == nelem -> {:ok, public, private}
      _other -> {:error, :unsupported}
    end
  rescue
    _error -> {:error, :unsupported}
  end

  # P-256 and P-384 elements are uncompressed SEC1 points. `:crypto` would
  # also take the compressed and hybrid encodings, so the form is checked here.
  defp valid_element(%{curve: :x25519, nelem: nelem}, element) when byte_size(element) == nelem, do: :ok
  defp valid_element(%{nelem: nelem}, <<4, _rest::binary>> = element) when byte_size(element) == nelem, do: :ok
  defp valid_element(_group, _element), do: {:error, :invalid_element}

  # ElementToSharedSecret(Exp(element, scalar)). OpenSSL refuses a point that
  # is not on the curve and an all-zero X25519 result.
  defp shared_element(%{curve: curve, nss: nss}, element, scalar) do
    case :crypto.compute_key(:ecdh, element, scalar, curve) do
      secret when is_binary(secret) and byte_size(secret) <= nss ->
        {:ok, <<0::size(nss - byte_size(secret))-unit(8), secret::binary>>}

      _other ->
        {:error, :invalid_element}
    end
  rescue
    _error -> {:error, :invalid_element}
  catch
    _kind, _reason -> {:error, :invalid_element}
  end

  # -- runtime ---------------------------------------------------------------

  defp fetch_supported(kem) do
    case fetch(kem) do
      {:ok, params} -> if primitives_available?(params), do: {:ok, params}, else: {:error, :unsupported}
      :error -> {:error, :unsupported}
    end
  end

  defp primitives_available?(%{pq: pq} = params) do
    supports = :crypto.supports()
    hashes = Keyword.get(supports, :hashs, [])
    curves = Keyword.get(supports, :curves, [])

    pq in Keyword.get(supports, :kems, []) and
      function_exported?(:crypto, :encapsulate_key, 2) and
      function_exported?(:crypto, :decapsulate_key, 3) and
      :shake256 in hashes and :sha3_256 in hashes and
      (not is_map_key(params, :group) or Map.fetch!(@groups, params.group).curve in curves)
  rescue
    _error -> false
  catch
    _kind, _reason -> false
  end
end
