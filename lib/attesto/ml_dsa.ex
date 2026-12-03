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
