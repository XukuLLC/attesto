defmodule Attesto.JWKS do
  @moduledoc """
  RFC 7517 - publish the signing keys' public halves as a JWK Set.

  A resource server (or a mobile / third-party client) that wants to
  verify Attesto-issued tokens without sharing a secret fetches a JWK Set
  from the issuer's `jwks_uri`, then selects the key whose `kid` matches
  the token's JWS header. This module builds that set from a keystore: for
  every verification key it derives the public JWK, stamps the RFC 7638
  `kid` Attesto signs with, and marks it `use: "sig"` plus the key's
  configured or inferred `alg`.

  Because the set carries every key in the combined verification inventory, it covers a
  rotation window: tokens minted under the outgoing key still verify
  against the set while the incoming key is also published.

  The result is a plain map (`%{"keys" => [...]}`) ready to serialise as
  the JSON body of a `/.well-known/jwks.json` (or equivalent) endpoint.
  Only public key material is emitted; private components never appear.
  """

  alias Attesto.Config
  alias Attesto.Key
  alias Attesto.SigningAlg
  alias Attesto.Thumbprint

  @doc """
  Build the JWK Set from a `Attesto.Config`'s keystore.

  Includes both PEM and JWK verification callbacks while preserving any
  per-key algorithm metadata the keystore exposes.
  """
  @spec from_config(Config.t()) :: %{required(String.t()) => [map()]}
  def from_config(%Config{} = config) do
    keys =
      [config.keystore, Config.access_token_keystore(config)]
      |> Enum.uniq()
      |> Enum.flat_map(&Attesto.Keystore.verification_keys/1)
      |> Enum.map(fn %{jwk: jwk, alg: alg} -> public_jwk(jwk, alg) end)
      |> Enum.uniq_by(&Map.get(&1, "kid"))

    %{"keys" => keys}
  end

  @doc "Build the JWK Set from a keystore module."
  @spec from_keystore(module()) :: %{required(String.t()) => [map()]}
  def from_keystore(keystore) when is_atom(keystore) do
    keys =
      keystore
      |> Attesto.Keystore.verification_keys()
      |> Enum.map(fn %{jwk: jwk, alg: alg} -> public_jwk(jwk, alg) end)
      |> Enum.uniq_by(&Map.get(&1, "kid"))

    %{"keys" => keys}
  end

  @doc """
  Build the JWK Set from a list of PEMs (private or public; only the
  public half is published).

  Returns `%{"keys" => [jwk, ...]}` where each `jwk` is the public JWK
  with `kid` (RFC 7638 thumbprint), `use: "sig"`, and an inferred `alg`.
  Duplicate keys (same `kid`) are de-duplicated so a key listed twice in
  the verification set appears once in the published set.
  """
  @spec from_pems([String.t()]) :: %{required(String.t()) => [map()]}
  def from_pems(pems) when is_list(pems) do
    keys =
      pems
      |> Enum.map(fn pem -> public_jwk(pem, SigningAlg.infer(Key.jwk(pem))) end)
      |> Enum.uniq_by(&Map.get(&1, "kid"))

    %{"keys" => keys}
  end

  @doc """
  Build a JWK Set from JWK maps or `JOSE.JWK` values.

  This is the RFC 9964 publication path for AKP keys, which do not pass
  through JOSE's PEM/JWK backend. Private members are removed, `kid` is
  recomputed from the public key, and the declared or inferred signing
  algorithm is retained. Duplicate public keys are de-duplicated by `kid`.
  """
  @spec from_keys([map() | JOSE.JWK.t()]) :: %{required(String.t()) => [map()]}
  def from_keys(keys) when is_list(keys) do
    public_keys =
      keys
      |> Enum.map(&public_jwk/1)
      |> Enum.uniq_by(&Map.fetch!(&1, "kid"))

    %{"keys" => public_keys}
  end

  defp public_jwk(key) do
    public = Key.public_map(key)
    validation_key = if public["kty"] == "AKP", do: public, else: JOSE.JWK.from_map(public)
    alg = Map.get(public, "alg") || SigningAlg.infer(validation_key)
    alg = SigningAlg.validate_for_key!(alg, validation_key)
    {:ok, _verified_public} = Key.verification_jwk(public, alg: alg)
    {:ok, kid} = Thumbprint.of_jwk(public)
    Map.merge(public, %{"kid" => kid, "use" => "sig", "alg" => alg})
  rescue
    _error -> raise ArgumentError, "invalid JWK for publication"
  catch
    _kind, _reason -> raise ArgumentError, "invalid JWK for publication"
  end

  defp public_jwk(pem, alg) when is_binary(pem) do
    public_map =
      pem
      |> Key.jwk()
      |> Key.public_map()

    Map.merge(public_map, %{"kid" => Key.kid(pem), "use" => "sig", "alg" => alg})
  end

  defp public_jwk(jwk, alg) when is_struct(jwk, JOSE.JWK) or is_map(jwk) do
    public = Key.public_map(jwk)
    {:ok, kid} = Thumbprint.of_jwk(public)
    Map.merge(public, %{"kid" => kid, "use" => "sig", "alg" => alg})
  end
end
