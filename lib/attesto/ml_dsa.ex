defmodule Attesto.MLDSA do
  @moduledoc """
  RFC 9964 ML-DSA and Algorithm Key Pair (AKP) support.

  AKP public keys contain `kty`, `alg`, and `pub`. Private keys add the
  32-byte FIPS 204 seed as `priv`; expanded ML-DSA private keys are not an
  RFC 9964 representation and are intentionally rejected.

  Cryptographic operations use OTP's `:crypto` ML-DSA support when it is
  available (OTP 29 with a capable OpenSSL provider). Parsing and publishing
  keys remains available on earlier supported OTP releases, while signing and
  verification fail with `{:error, :unsupported}`.
  """

  @algorithms %{
    "ML-DSA-44" => %{crypto: :mldsa44, public_bytes: 1312, signature_bytes: 2420},
    "ML-DSA-65" => %{crypto: :mldsa65, public_bytes: 1952, signature_bytes: 3309},
    "ML-DSA-87" => %{crypto: :mldsa87, public_bytes: 2592, signature_bytes: 4627}
  }
  @crypto_algorithms Map.new(@algorithms, fn {alg, %{crypto: crypto}} -> {crypto, alg} end)
  @seed_bytes 32
  @foreign_private_members ~w(d p q dp dq qi oth k)

  @type alg :: String.t()
  @type public_jwk :: %{required(String.t()) => term()}
  @type private_jwk :: %{required(String.t()) => term()}

  @doc "The RFC 9964 ML-DSA JOSE algorithm identifiers."
  @spec algorithms() :: [alg()]
  def algorithms, do: Map.keys(@algorithms) |> Enum.sort()

  @doc false
  @spec algorithm?(term()) :: boolean()
  def algorithm?(alg), do: is_binary(alg) and is_map_key(@algorithms, alg)

  @doc "Whether this runtime can perform the named ML-DSA algorithm."
  @spec supported?(term()) :: boolean()
  def supported?(alg) do
    with %{crypto: crypto_alg} <- Map.get(@algorithms, alg),
         true <- function_exported?(:crypto, :supports, 1),
         public_keys when is_list(public_keys) <- :crypto.supports(:public_keys) do
      crypto_alg in public_keys
    else
      _ -> false
    end
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  @doc "The ML-DSA algorithms usable by this runtime."
  @spec supported_algorithms() :: [alg()]
  def supported_algorithms, do: Enum.filter(algorithms(), &supported?/1)

  @doc """
  Generate an RFC 9964 private AKP JWK with OpenSSL.

  OpenSSL 3.5 or later is required because the generator must retain the
  32-byte FIPS 204 seed. OTP's ML-DSA generator currently exposes only an
  expanded private key, which RFC 9964 cannot encode. `:openssl` selects the
  executable and defaults to `"openssl"`.

  The temporary PKCS#8/SPKI files live in a mode-`0700` directory and are
  removed before this function returns.
  """
  @spec generate_key(alg(), keyword()) ::
          {:ok, private_jwk()} | {:error, :unsupported | :generation_failed | :malformed_key | :key_mismatch}
  def generate_key(alg, opts \\ [])

  def generate_key(alg, opts) when is_binary(alg) and is_list(opts) do
    openssl = Keyword.get(opts, :openssl, "openssl")

    cond do
      not algorithm?(alg) ->
        {:error, :unsupported}

      not supported?(alg) ->
        {:error, :unsupported}

      not (is_binary(openssl) and openssl != "") ->
        {:error, :generation_failed}

      true ->
        generate_with_openssl(alg, openssl)
    end
  end

  def generate_key(_alg, _opts), do: {:error, :unsupported}

  @doc """
  Convert matching PKCS#8 private and SPKI public PEMs into an RFC 9964 JWK.

  OpenSSL 3.5 or later can generate ML-DSA keys while retaining the FIPS 204
  32-byte seed required by RFC 9964. OTP's native generator currently returns
  only an expanded private key, which cannot be represented as `priv`. This
  converter accepts the standard OpenSSL output, checks that the seed and
  public key match, and returns the canonical AKP private JWK.

  Private PEMs without the seed, mismatched key pairs, and unsupported runtime
  parameter sets fail closed. No private material is included in an error.
  """
  @spec import_pem(String.t(), String.t()) ::
          {:ok, private_jwk()} | {:error, :malformed_key | :key_mismatch | :unsupported}
  def import_pem(private_pem, public_pem) when is_binary(private_pem) and is_binary(public_pem) do
    if supported_algorithms() == [], do: {:error, :unsupported}, else: do_import_pem(private_pem, public_pem)
  rescue
    _error -> {:error, :malformed_key}
  catch
    _kind, _reason -> {:error, :malformed_key}
  end

  def import_pem(_private_pem, _public_pem), do: {:error, :malformed_key}

  defp do_import_pem(private_pem, public_pem) do
    with {:ok, {private_alg, seed}} <- decode_private_pem(private_pem),
         {:ok, {^private_alg, public}} <- decode_public_pem(public_pem),
         alg when is_binary(alg) <- Map.get(@crypto_algorithms, private_alg),
         true <- supported?(alg),
         jwk = %{
           "kty" => "AKP",
           "alg" => alg,
           "pub" => Base.url_encode64(public, padding: false),
           "priv" => Base.url_encode64(seed, padding: false)
         },
         {:ok, jwk} <- private_jwk(jwk),
         {:ok, _signature} <- sign("attesto-rfc9964-key-match", jwk) do
      {:ok, jwk}
    else
      {:ok, {_other_alg, _public}} -> {:error, :key_mismatch}
      false -> {:error, :unsupported}
      nil -> {:error, :malformed_key}
      {:error, :key_mismatch} -> {:error, :key_mismatch}
      {:error, :unsupported} -> {:error, :unsupported}
      {:error, _reason} -> {:error, :malformed_key}
    end
  end

  @doc false
  @spec public_bytes(alg()) :: pos_integer()
  def public_bytes(alg), do: alg |> parameters!() |> Map.fetch!(:public_bytes)

  @doc false
  @spec signature_bytes(alg()) :: pos_integer()
  def signature_bytes(alg), do: alg |> parameters!() |> Map.fetch!(:signature_bytes)

  @doc false
  @spec seed_bytes() :: pos_integer()
  def seed_bytes, do: @seed_bytes

  @doc "Validate and normalize an RFC 9964 public AKP JWK."
  @spec public_jwk(map()) :: {:ok, public_jwk()} | {:error, :malformed_jwk | :private_material}
  def public_jwk(%{"kty" => "AKP", "alg" => alg, "pub" => encoded} = jwk) do
    with %{public_bytes: size} <- Map.get(@algorithms, alg),
         false <- Map.has_key?(jwk, "priv"),
         false <- Enum.any?(@foreign_private_members, &Map.has_key?(jwk, &1)),
         {:ok, _public} <- decode_member(encoded, size) do
      {:ok, jwk}
    else
      true -> {:error, :private_material}
      _ -> {:error, :malformed_jwk}
    end
  end

  def public_jwk(_jwk), do: {:error, :malformed_jwk}

  @doc "Validate an RFC 9964 private AKP JWK containing a 32-byte seed."
  @spec private_jwk(map()) :: {:ok, private_jwk()} | {:error, :malformed_jwk}
  def private_jwk(%{"kty" => "AKP", "alg" => alg, "pub" => public, "priv" => seed} = jwk) do
    with %{public_bytes: public_size} <- Map.get(@algorithms, alg),
         false <- Enum.any?(@foreign_private_members, &Map.has_key?(jwk, &1)),
         {:ok, _public} <- decode_member(public, public_size),
         {:ok, _seed} <- decode_member(seed, @seed_bytes) do
      {:ok, jwk}
    else
      _ -> {:error, :malformed_jwk}
    end
  end

  def private_jwk(_jwk), do: {:error, :malformed_jwk}

  @doc "Remove RFC 9964 private seed material from an AKP JWK."
  @spec to_public(map()) :: {:ok, public_jwk()} | {:error, :malformed_jwk}
  def to_public(%{"kty" => "AKP"} = jwk) do
    public =
      jwk
      |> Map.delete("priv")
      |> maybe_delete_private_key_ops(jwk)

    case public_jwk(public) do
      {:ok, public} -> {:ok, public}
      {:error, _reason} -> {:error, :malformed_jwk}
    end
  end

  def to_public(_jwk), do: {:error, :malformed_jwk}

  @doc false
  @spec decode_public(map()) :: {:ok, binary()} | {:error, :malformed_jwk}
  def decode_public(%{"alg" => alg, "pub" => encoded}) do
    case Map.get(@algorithms, alg) do
      %{public_bytes: size} -> normalize_decode_result(decode_member(encoded, size))
      _ -> {:error, :malformed_jwk}
    end
  end

  def decode_public(_jwk), do: {:error, :malformed_jwk}

  @doc false
  @spec decode_seed(map()) :: {:ok, binary()} | {:error, :malformed_jwk}
  def decode_seed(%{"priv" => encoded}), do: normalize_decode_result(decode_member(encoded, @seed_bytes))
  def decode_seed(_jwk), do: {:error, :malformed_jwk}

  @doc "Sign bytes with an RFC 9964 private AKP JWK."
  @spec sign(binary(), map()) :: {:ok, binary()} | {:error, :malformed_jwk | :unsupported | :key_mismatch}
  def sign(message, jwk) when is_binary(message) and is_map(jwk) do
    with {:ok, private} <- private_jwk(jwk),
         true <- supported?(private["alg"]),
         {:ok, seed} <- decode_seed(private),
         {:ok, public} <- decode_public(private),
         %{crypto: crypto_alg, signature_bytes: signature_size} <- Map.get(@algorithms, private["alg"]),
         signature when is_binary(signature) <- :crypto.sign(crypto_alg, :none, message, {:seed, seed}),
         true <- byte_size(signature) == signature_size,
         true <- safe_verify(crypto_alg, message, signature, public) do
      {:ok, signature}
    else
      false ->
        operation_failure(jwk)

      {:error, reason} ->
        {:error, reason}

      _ ->
        {:error, :malformed_jwk}
    end
  rescue
    _ -> operation_failure(jwk)
  catch
    _, _ -> operation_failure(jwk)
  end

  def sign(_message, _jwk), do: {:error, :malformed_jwk}

  @doc "Verify an ML-DSA signature with an RFC 9964 public AKP JWK."
  @spec verify(binary(), binary(), map()) :: boolean()
  def verify(message, signature, jwk) when is_binary(message) and is_binary(signature) and is_map(jwk) do
    with {:ok, public_jwk} <- public_jwk(jwk),
         true <- supported?(public_jwk["alg"]),
         %{crypto: crypto_alg, signature_bytes: signature_size} <- Map.get(@algorithms, public_jwk["alg"]),
         true <- byte_size(signature) == signature_size,
         {:ok, public} <- decode_public(public_jwk) do
      safe_verify(crypto_alg, message, signature, public)
    else
      _ -> false
    end
  end

  def verify(_message, _signature, _jwk), do: false

  defp parameters!(alg) do
    case Map.fetch(@algorithms, alg) do
      {:ok, parameters} -> parameters
      :error -> raise ArgumentError, "unsupported ML-DSA algorithm #{inspect(alg)}"
    end
  end

  defp generate_with_openssl(alg, openssl) do
    temp_dir = secure_temp_dir()

    try do
      private_pem = Path.join(temp_dir, "private.pem")
      public_pem = Path.join(temp_dir, "public.pem")

      with :ok <- openssl(openssl, ["genpkey", "-algorithm", alg, "-out", private_pem]),
           :ok <- openssl(openssl, ["pkey", "-in", private_pem, "-pubout", "-out", public_pem]),
           {:ok, private} <- File.read(private_pem),
           {:ok, public} <- File.read(public_pem) do
        import_pem(private, public)
      else
        {:error, reason} when reason in [:unsupported, :malformed_key, :key_mismatch] -> {:error, reason}
        _other -> {:error, :generation_failed}
      end
    after
      File.rm_rf!(temp_dir)
    end
  rescue
    _error -> {:error, :generation_failed}
  catch
    _kind, _reason -> {:error, :generation_failed}
  end

  defp openssl(executable, arguments) do
    case System.cmd(executable, arguments, stderr_to_stdout: true) do
      {_output, 0} -> :ok
      {_output, _status} -> {:error, :generation_failed}
    end
  rescue
    _error -> {:error, :generation_failed}
  end

  defp secure_temp_dir do
    suffix = 12 |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false)
    path = Path.join(System.tmp_dir!(), "attesto-mldsa-#{suffix}")
    File.mkdir!(path)
    File.chmod!(path, 0o700)
    path
  end

  defp decode_private_pem(pem) do
    case decode_single_pem(pem) do
      {:ok, {:"ML-DSAPrivateKey", crypto_alg, seed, _expanded}}
      when is_binary(seed) and byte_size(seed) == @seed_bytes ->
        {:ok, {crypto_alg, seed}}

      _other ->
        {:error, :malformed_key}
    end
  end

  defp decode_public_pem(pem) do
    with {:ok, {:"ML-DSAPublicKey", crypto_alg, public}} when is_binary(public) <-
           decode_single_pem(pem),
         alg when is_binary(alg) <- Map.get(@crypto_algorithms, crypto_alg),
         true <- byte_size(public) == public_bytes(alg) do
      {:ok, {crypto_alg, public}}
    else
      _other -> {:error, :malformed_key}
    end
  end

  defp decode_single_pem(pem) do
    case :public_key.pem_decode(pem) do
      [entry] -> {:ok, :public_key.pem_entry_decode(entry)}
      _other -> {:error, :malformed_key}
    end
  end

  defp decode_member(encoded, size) when is_binary(encoded) do
    if byte_size(encoded) == div(size * 4 + 2, 3) do
      decode_exact_member(encoded, size)
    else
      :error
    end
  rescue
    _ -> :error
  end

  defp decode_member(_encoded, _size), do: :error

  defp decode_exact_member(encoded, size) do
    case Base.url_decode64(encoded, padding: false) do
      {:ok, bytes} when byte_size(bytes) == size ->
        if Base.url_encode64(bytes, padding: false) == encoded, do: {:ok, bytes}, else: :error

      _ ->
        :error
    end
  end

  defp normalize_decode_result({:ok, bytes}), do: {:ok, bytes}
  defp normalize_decode_result(_error), do: {:error, :malformed_jwk}

  defp maybe_delete_private_key_ops(public, %{"priv" => _seed}), do: Map.delete(public, "key_ops")
  defp maybe_delete_private_key_ops(public, _jwk), do: public

  defp operation_failure(jwk) do
    alg = Map.get(jwk, "alg")
    if algorithm?(alg) and not supported?(alg), do: {:error, :unsupported}, else: {:error, :key_mismatch}
  end

  defp safe_verify(crypto_alg, message, signature, public) do
    :crypto.verify(crypto_alg, :none, message, signature, public)
  rescue
    _ -> false
  catch
    _, _ -> false
  end
end
