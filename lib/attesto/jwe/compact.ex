defmodule Attesto.JWE.Compact do
  @moduledoc false

  # Bounded parsing shared by the compact JWE modules: the five-segment split,
  # the strict protected-header decode, size limits and the `key_ops` check.

  alias Attesto.JWS

  @max_header_bytes 16_384

  @type segments :: %{
          protected: binary(),
          encrypted_key: binary(),
          iv: binary(),
          ciphertext: binary(),
          tag: binary()
        }

  @doc "The protected-header limit, in encoded bytes."
  @spec max_header_bytes() :: pos_integer()
  def max_header_bytes, do: @max_header_bytes

  @spec within_limit(binary(), non_neg_integer()) :: :ok | {:error, :size_limit}
  def within_limit(bytes, maximum) when byte_size(bytes) <= maximum, do: :ok
  def within_limit(_bytes, _maximum), do: {:error, :size_limit}

  @doc "Split a compact JWE into its five still-encoded segments."
  @spec split(binary()) :: {:ok, segments()} | {:error, :invalid_jwe}
  def split(compact) do
    with [protected, rest] <- :binary.split(compact, "."),
         [encrypted_key, rest] <- :binary.split(rest, "."),
         [iv, rest] <- :binary.split(rest, "."),
         [ciphertext, tag] <- :binary.split(rest, "."),
         :nomatch <- :binary.match(tag, "."),
         true <- protected != "" and byte_size(protected) <= @max_header_bytes do
      {:ok, %{protected: protected, encrypted_key: encrypted_key, iv: iv, ciphertext: ciphertext, tag: tag}}
    else
      _other -> {:error, :invalid_jwe}
    end
  end

  @doc "Decode an encoded protected header as a strict JSON object."
  @spec decode_header(binary()) :: {:ok, map()} | {:error, :invalid_header}
  def decode_header(encoded) do
    with {:ok, bytes} <- JWS.decode64(encoded, max_encoded_bytes: @max_header_bytes),
         {:ok, header} <- Attesto.StrictJSON.decode(bytes) do
      {:ok, header}
    else
      _other -> {:error, :invalid_header}
    end
  end

  @doc """
  Check a JWK's `key_ops`. An absent member places no restriction; a present
  one must be a non-empty list of strings naming at least one of `permitted`.
  """
  @spec key_operations(map(), [String.t()]) :: :ok | {:error, :invalid_key}
  def key_operations(key, permitted) do
    case Map.fetch(key, "key_ops") do
      :error ->
        :ok

      {:ok, operations} when is_list(operations) and operations != [] ->
        if Enum.all?(operations, &is_binary/1) and Enum.any?(operations, &(&1 in permitted)),
          do: :ok,
          else: {:error, :invalid_key}

      _other ->
        {:error, :invalid_key}
    end
  end
end
