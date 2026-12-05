defmodule Attesto.Keystore.StaticAKP do
  @moduledoc """
  Application-configured RFC 9964 AKP keystore.

  Use this module when the current signing key is an extractable ML-DSA seed
  JWK. The signer callback exposes only its public half; private material stays
  inside the signing callback. Classical PEM verification keys and AKP JWK
  verification keys may coexist during a rotation.

      config :attesto, Attesto.Keystore.StaticAKP,
        signing_jwk: JSON.decode!(System.fetch_env!("OAUTH_MLDSA_PRIVATE_JWK")),
        verification_jwks: [incoming_or_outgoing_akp_public_jwk],
        verification_pems: [outgoing_rsa_public_pem],
        # Required when the outgoing RSA key signed PS256 (or an OKP key used legacy EdDSA):
        # RSA PEMs infer RS256 by default without an explicit `key_algs` mapping.
        key_algs: %{Attesto.Key.kid(outgoing_rsa_public_pem) => "PS256"}

  When `verification_jwks` is omitted or empty it defaults to the public half
  of `signing_jwk`. Once ML-DSA becomes the current signer, retain the outgoing
  classical PEM (and its `key_algs` entry if it signed `PS256` or legacy
  `EdDSA`) until every token minted under it has expired and your rollback
  window has closed.

  ## Private-seed custody and memory lifetime

  `:signing_jwk` is stored in the `:attesto` application environment in BEAM
  memory for the lifetime of the VM. Erlang binaries are immutable and are not
  zeroized on garbage collection, so the 32-byte FIPS 204 seed can be exposed
  through `Application.get_all_env(:attesto)`, BEAM crash dumps
  (`erl_crash.dump`), OS core dumps, Observer, or a remote shell. Restrict
  crash/core dumps and avoid dumping application config to logs; when
  non-extractable custody is required, implement `Attesto.Signer` backed by an
  HSM or KMS instead of `StaticAKP`.
  """

  @behaviour Attesto.Keystore
  @behaviour Attesto.Signer

  alias Attesto.{Key, MLDSA}

  @impl true
  def signing_jwk, do: private_signing_jwk() |> Key.public_map()

  @impl true
  def sign(input, alg) when is_binary(input) and is_binary(alg) do
    jwk = private_signing_jwk()

    if jwk["alg"] == alg,
      do: MLDSA.sign(input, jwk),
      else: {:error, :algorithm_mismatch}
  end

  @impl true
  def verification_jwks do
    case fetch(:verification_jwks) do
      nil -> [signing_jwk()]
      [] -> [signing_jwk()]
      jwks when is_list(jwks) -> jwks
      other -> raise ArgumentError, "#{inspect(__MODULE__)} :verification_jwks must be a list; got #{inspect(other)}."
    end
  end

  @impl true
  def verification_pems do
    case fetch(:verification_pems) do
      nil -> []
      pems when is_list(pems) -> validate_pems!(pems)
      other -> raise ArgumentError, "#{inspect(__MODULE__)} :verification_pems must be a list; got #{inspect(other)}."
    end
  end

  @impl true
  def key_algs do
    case fetch(:key_algs) do
      nil ->
        %{}

      algs when is_map(algs) or is_list(algs) ->
        Map.new(algs)

      other ->
        raise ArgumentError, "#{inspect(__MODULE__)} :key_algs must be a map or keyword/list; got #{inspect(other)}."
    end
  end

  defp private_signing_jwk do
    case fetch(:signing_jwk) do
      %{} = jwk ->
        case MLDSA.private_jwk(jwk) do
          {:ok, private} ->
            private

          {:error, _reason} ->
            raise ArgumentError, "#{inspect(__MODULE__)} :signing_jwk must be a private RFC 9964 AKP JWK"
        end

      _other ->
        raise ArgumentError, "#{inspect(__MODULE__)} has no valid :signing_jwk configured"
    end
  end

  defp validate_pems!(pems) do
    if Enum.all?(pems, &(is_binary(&1) and byte_size(&1) > 0)),
      do: pems,
      else: raise(ArgumentError, "#{inspect(__MODULE__)} :verification_pems entries must be non-empty PEM strings")
  end

  defp fetch(key) do
    :attesto
    |> Application.get_env(__MODULE__, [])
    |> Keyword.get(key)
  end
end
