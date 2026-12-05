defmodule Attesto.Keystore do
  @moduledoc """
  The behaviour Attesto uses to obtain signing and verification keys.

  A keystore answers two questions:

    * **What key do we sign new tokens with?** `signing_pem/0` returns the
      private signing key PEM. Attesto derives the public half and the `kid`
      from it (`Attesto.Key`), so the keystore never has to compute a
      thumbprint.

    * **What keys may verify a presented token?** `verification_pems/0`
      returns classical PEM keys and `verification_jwks/0` returns JWKs,
      including RFC 9964 AKP keys. A keystore implements either or both.
      During a rotation the combined set carries the outgoing and incoming
      keys, and `Attesto.Token.verify/3` selects the right one by `kid`.

  Implementations decide *where* keys come from - an environment variable, a
  secrets manager, or a file. The legacy signing path consumes a private PEM.
  A module backed by an HSM, KMS, enclave, or other non-extractable custody
  system instead implements `Attesto.Signer` alongside this behaviour and may
  omit `signing_pem/0`. Its public key is included in one of the verification
  callbacks.

  A FAPI deployment that uses RSA must provision every server signing and
  verification key with a modulus of at least 2048 bits. The generic keystore
  contract remains profile-neutral so non-FAPI applications can make their
  own compatibility decisions.

  `Attesto.Keystore.Static` is a ready-made implementation for the common
  classical case; `Attesto.Keystore.StaticAKP` provides a configured RFC 9964
  signing key and mixed classical/PQ verification overlap.
  """

  alias Attesto.{Key, SigningAlg, Telemetry, Thumbprint}

  @max_reported_invalid_keys 32
  @max_verification_pem_bytes 64 * 1_024

  @type key_metadata :: %{optional(:not_after) => DateTime.t() | non_neg_integer()}

  @type invalid_key_reason ::
          :weak_key
          | :oversized_key
          | :malformed_key
          | :malformed_jwk
          | :unsupported_key
          | :private_material
          | :invalid_use
          | :alg_mismatch
          | :incompatible_key
          | :invalid_callback

  @type invalid_verification_key :: %{
          source: :verification_pems | :verification_jwks,
          index: non_neg_integer() | nil,
          reason: invalid_key_reason()
        }

  @type rotation_key :: %{
          kid: String.t(),
          alg: String.t(),
          current?: boolean(),
          not_after: DateTime.t() | nil,
          state: :current | :overlap | :expiring | :expired
        }

  @type rotation_health :: %{
          status: :healthy | :warning | :invalid,
          signing_kid: String.t(),
          signing_alg: String.t(),
          overlap?: boolean(),
          key_count: non_neg_integer(),
          keys: [rotation_key()],
          invalid_verification_key_count: non_neg_integer(),
          invalid_verification_keys: [invalid_verification_key()],
          unknown_metadata_kids: [String.t()],
          issues: [atom()]
        }

  @doc """
  The private signing-key PEM used to sign newly issued tokens.

  The key must support one of the asymmetric algorithms accepted by
  `Attesto.SigningAlg`. FAPI server deployments using RSA require a modulus of
  at least 2048 bits.
  """
  @callback signing_pem() :: String.t()

  @doc """
  The PEMs (private or public) whose public halves are trusted to verify
  a presented token. MUST include the public half of whatever
  `signing_pem/0` currently returns.
  """
  @callback verification_pems() :: [String.t()]

  @doc """
  Public JWKs trusted to verify presented tokens.

  This callback is the publication and verification path for RFC 9964 AKP
  keys. Classical JWKs are also accepted. Private members are rejected; keep
  private signing material behind `signing_pem/0` or `Attesto.Signer`.

  A keystore may implement this callback, `verification_pems/0`, or both. The
  combined set is de-duplicated by RFC 7638 thumbprint.
  """
  @callback verification_jwks() :: [map() | JOSE.JWK.t()]

  @doc """
  Optional per-key JOSE algorithm metadata, keyed by RFC 7638 `kid`.

  When omitted, Attesto infers an algorithm from the public key type and curve:
  RSA -> RS256, P-256 -> ES256, P-384 -> ES384, P-521 -> ES512,
  Ed25519 -> Ed25519, and Ed448 -> Ed448 (RFC 9864). Use this callback to
  label RSA keys that should verify as PS256, opt into legacy `EdDSA` during
  a migration window, or make a rotation window explicit. Ed448 deployments
  must configure JOSE with Curve448 and SHAKE256 support.
  """
  @callback key_algs() :: %{String.t() => String.t()} | keyword(String.t())

  @doc """
  Optional global algorithm for the current signing key.

  This is a convenience for single-key RSA deployments that want PS256
  without precomputing the signing key's `kid`. A custom keystore whose value
  differs from key inference MUST expose the same binding through `key_algs/0`
  so its newly minted tokens also verify. `Attesto.Keystore.Static` does that
  automatically. Verification otherwise uses `key_algs/0` when present, then
  key inference.
  """
  @callback signing_alg() :: String.t()

  @doc """
  Optional operator metadata for verification keys, keyed by RFC 7638 `kid`.

  `:not_after` is either a UTC `DateTime` or a Unix timestamp. It is operational
  metadata: JWT verification continues to use token validity and the published
  key set, while `rotation_health/2` surfaces expired or soon-to-expire keys.
  Keys must be non-empty string `kid` values that exist in the combined
  verification key set; malformed and unknown metadata fails closed.
  """
  @callback verification_key_metadata() :: %{optional(String.t()) => key_metadata()}

  @doc """
  Inspect a keystore's rotation contract and exercise its signing key.

  Signs a fixed diagnostic message and verifies it against the published public
  key, for both PEM keystores and `Attesto.Signer` implementations. A failure
  adds `:signing_key_mismatch` and makes the status `:invalid`. This calls an
  external signer's `sign/2` callback once; it may incur that signer's latency
  or cost. No token is issued and no store is changed.

  The current signing key must appear in the combined verification set; otherwise newly
  issued tokens cannot be verified and the result is `:invalid`. More than one
  verification key is reported as an active overlap window. Optional
  `verification_key_metadata/0` expiry values turn expired and soon-to-expire
  keys into explicit health issues. An expired current signing key and metadata
  for an unknown key make the result `:invalid`; expired overlap keys warn.

  Options:

    * `:now` - UTC `DateTime` or Unix timestamp; defaults to the current time.
    * `:expiry_warning_seconds` - warning horizon; defaults to seven days.
  """
  @spec rotation_health(module(), keyword()) :: rotation_health()
  def rotation_health(keystore, opts \\ []) when is_atom(keystore) and is_list(opts) do
    validate!(keystore)
    now = opts |> Keyword.get(:now, DateTime.utc_now()) |> normalize_datetime!(:now)
    warning_seconds = Keyword.get(opts, :expiry_warning_seconds, 7 * 24 * 60 * 60)
    validate_warning_seconds!(warning_seconds)

    signing_context = Attesto.JWS.current_signing_context(keystore)
    signing_jwk = signing_context.jwk
    {:ok, signing_kid} = Thumbprint.of_jwk(signing_jwk)
    signing_alg = signing_context.alg

    %{
      keys: verification_keys,
      invalid_keys: invalid_verification_keys,
      invalid_count: invalid_verification_key_count
    } = verification_inventory(keystore)

    verification_kids = Enum.map(verification_keys, & &1.kid)
    metadata = verification_metadata(keystore)
    unknown_metadata_kids = validate_metadata!(metadata, verification_kids)

    keys =
      verification_keys
      |> Enum.map(&rotation_key(&1, signing_kid, metadata, now, warning_seconds))
      |> Enum.uniq_by(& &1.kid)

    issues =
      keys
      |> rotation_issues(signing_kid, signing_alg, unknown_metadata_kids, invalid_verification_key_count)
      |> maybe_issue(not signing_probe(signing_context, verification_keys), :signing_key_mismatch)

    %{
      status: rotation_status(issues),
      signing_kid: signing_kid,
      signing_alg: signing_alg,
      overlap?: length(keys) > 1,
      key_count: length(keys),
      keys: keys,
      invalid_verification_key_count: invalid_verification_key_count,
      invalid_verification_keys: invalid_verification_keys,
      unknown_metadata_kids: unknown_metadata_kids,
      issues: issues
    }
  end

  @doc false
  @spec validate!(module()) :: :ok
  def validate!(keystore) when is_atom(keystore) and not is_nil(keystore) do
    ensure_loaded!(keystore)

    if not function_exported?(keystore, :verification_pems, 0) and
         not function_exported?(keystore, :verification_jwks, 0) do
      raise ArgumentError,
            "#{inspect(keystore)} must export verification_pems/0, verification_jwks/0, or both"
    end

    signing_jwk? = function_exported?(keystore, :signing_jwk, 0)
    sign? = function_exported?(keystore, :sign, 2)

    cond do
      signing_jwk? != sign? ->
        raise ArgumentError,
              "#{inspect(keystore)} must export both signing_jwk/0 and sign/2 for external signing"

      signing_jwk? and sign? ->
        :ok

      function_exported?(keystore, :signing_pem, 0) ->
        :ok

      true ->
        raise ArgumentError,
              "#{inspect(keystore)} must export signing_pem/0 or both signing_jwk/0 and sign/2"
    end
  end

  def validate!(other) do
    raise ArgumentError, "keystore must be a module; got #{inspect(other)}"
  end

  @doc """
  Resolve a keystore's combined verification inventory.

  Each entry contains the public verification key, RFC 7638 `kid`, and trusted
  algorithm. PEM and JWK callbacks may be used together for a classical/PQ
  rotation window. The inventory is returned only when every configured entry
  is valid and it contains the current signing key. An invalid callback, an
  empty or partial inventory, private key material, or a missing current signer
  raises `ArgumentError` instead of silently publishing or trusting a subset.

  Request-time token verification requires a complete, non-empty verification
  inventory but does not consult the current signer, so verification remains
  available while an HSM/KMS signing callback is offline. JWKS publication and
  direct calls additionally require the current signer to be present and raise
  so operators cannot mistake a partial trust set for a healthy one.
  `rotation_health/2` and `Attesto.CryptoAudit.report/1` remain the diagnostic
  APIs and report a bounded list of rejected entries.
  """
  @spec verification_keys(module()) :: [
          %{required(:jwk) => JOSE.JWK.t() | map(), required(:kid) => String.t(), required(:alg) => String.t()}
        ]
  def verification_keys(keystore) when is_atom(keystore) do
    case verification_keys_result(keystore) do
      {:ok, keys} ->
        keys

      {:error, reason, invalid_count} ->
        raise ArgumentError,
              "#{inspect(keystore)} verification inventory is unusable " <>
                "(#{reason}; rejected entries: #{invalid_count})"
    end
  end

  @doc false
  @spec verification_keys_result(module()) ::
          {:ok,
           [
             %{required(:jwk) => JOSE.JWK.t() | map(), required(:kid) => String.t(), required(:alg) => String.t()}
           ]}
          | {:error,
             :invalid_verification_key
             | :empty_verification_set
             | :signing_key_unavailable
             | :signing_key_not_published, non_neg_integer()}
  def verification_keys_result(keystore) when is_atom(keystore) do
    inventory = verification_inventory(keystore)

    case strict_inventory_error(keystore, inventory) do
      nil ->
        {:ok, inventory.keys}

      reason ->
        Telemetry.keystore_verification_keys_failed(keystore, reason, inventory.invalid_count)
        {:error, reason, inventory.invalid_count}
    end
  end

  @doc false
  @spec verification_keys_for_verification(module()) ::
          {:ok,
           [
             %{required(:jwk) => JOSE.JWK.t() | map(), required(:kid) => String.t(), required(:alg) => String.t()}
           ]}
          | {:error, :invalid_verification_key | :empty_verification_set, non_neg_integer()}
  def verification_keys_for_verification(keystore) when is_atom(keystore) do
    inventory = verification_inventory(keystore)

    case verification_inventory_error(inventory) do
      nil ->
        {:ok, inventory.keys}

      reason ->
        Telemetry.keystore_verification_keys_failed(keystore, reason, inventory.invalid_count)
        {:error, reason, inventory.invalid_count}
    end
  end

  @doc false
  @spec verification_inventory(module()) :: %{
          keys: [
            %{required(:jwk) => JOSE.JWK.t() | map(), required(:kid) => String.t(), required(:alg) => String.t()}
          ],
          invalid_keys: [invalid_verification_key()],
          invalid_count: non_neg_integer()
        }
  def verification_inventory(keystore) when is_atom(keystore) do
    validate!(keystore)

    {pem_keys, pem_invalid} = load_verification_pems(keystore)
    {jwk_keys, jwk_invalid} = load_verification_jwks(keystore)
    all_invalid = pem_invalid ++ jwk_invalid

    %{
      keys: (pem_keys ++ jwk_keys) |> Enum.uniq_by(& &1.kid),
      invalid_keys: Enum.take(all_invalid, @max_reported_invalid_keys),
      invalid_count: length(all_invalid)
    }
  end

  defp verification_inventory_error(%{invalid_count: invalid_count}) when invalid_count > 0,
    do: :invalid_verification_key

  defp verification_inventory_error(%{keys: []}), do: :empty_verification_set
  defp verification_inventory_error(_inventory), do: nil

  defp strict_inventory_error(keystore, inventory) do
    case verification_inventory_error(inventory) do
      nil ->
        with {:ok, signing_kid} <- current_signing_kid(keystore),
             true <- Enum.any?(inventory.keys, &(&1.kid == signing_kid)) do
          nil
        else
          {:error, :signing_key_unavailable} -> :signing_key_unavailable
          false -> :signing_key_not_published
        end

      reason ->
        reason
    end
  end

  defp current_signing_kid(keystore) do
    with %{jwk: jwk} <- Attesto.JWS.current_signing_context(keystore),
         {:ok, kid} <- Thumbprint.of_jwk(jwk) do
      {:ok, kid}
    else
      _other -> {:error, :signing_key_unavailable}
    end
  rescue
    _error -> {:error, :signing_key_unavailable}
  catch
    _kind, _reason -> {:error, :signing_key_unavailable}
  end

  defp load_verification_pems(keystore) do
    if function_exported?(keystore, :verification_pems, 0) do
      case safe_callback(keystore, :verification_pems) do
        {:ok, pems} when is_list(pems) ->
          partition_entries(pems, :verification_pems, &parse_verification_pem(keystore, &1))

        _invalid ->
          {[], [%{source: :verification_pems, index: nil, reason: :invalid_callback}]}
      end
    else
      {[], []}
    end
  end

  defp load_verification_jwks(keystore) do
    if function_exported?(keystore, :verification_jwks, 0) do
      case safe_callback(keystore, :verification_jwks) do
        {:ok, jwks} when is_list(jwks) ->
          partition_entries(jwks, :verification_jwks, &parse_verification_jwk(keystore, &1))

        _invalid ->
          {[], [%{source: :verification_jwks, index: nil, reason: :invalid_callback}]}
      end
    else
      {[], []}
    end
  end

  defp safe_callback(keystore, fun) do
    {:ok, apply(keystore, fun, [])}
  rescue
    _error -> :error
  catch
    _kind, _reason -> :error
  end

  defp partition_entries(entries, source, parser) do
    {valid, invalid} =
      entries
      |> Enum.with_index()
      |> Enum.reduce({[], []}, fn {entry, index}, {valid_acc, invalid_acc} ->
        case parser.(entry) do
          {:ok, key} ->
            {[key | valid_acc], invalid_acc}

          {:error, reason} ->
            {valid_acc, [%{source: source, index: index, reason: reason} | invalid_acc]}
        end
      end)

    {Enum.reverse(valid), Enum.reverse(invalid)}
  end

  defp parse_verification_pem(keystore, pem) when is_binary(pem) and byte_size(pem) in 1..@max_verification_pem_bytes do
    with {:ok, jwk} <- Key.import_pem(pem),
         {:ok, public} <- safe_public_map(jwk),
         {:ok, alg} <- resolve_keystore_alg(keystore, jwk),
         {:ok, verified} <- Key.verification_jwk(public, alg: alg),
         {:ok, kid} <- Thumbprint.of_jwk(public) do
      {:ok, %{jwk: verified, kid: kid, alg: alg}}
    end
  rescue
    _error -> {:error, :malformed_key}
  catch
    _kind, _reason -> {:error, :malformed_key}
  end

  defp parse_verification_pem(_keystore, pem) when is_binary(pem) and byte_size(pem) > @max_verification_pem_bytes,
    do: {:error, :oversized_key}

  defp parse_verification_pem(_keystore, _other), do: {:error, :malformed_key}

  defp parse_verification_jwk(keystore, %JOSE.JWK{keys: :undefined} = jwk) do
    {_meta, fields} = JOSE.JWK.to_map(jwk)
    parse_verification_jwk(keystore, fields)
  rescue
    _error -> {:error, :malformed_jwk}
  catch
    _kind, _reason -> {:error, :malformed_jwk}
  end

  defp parse_verification_jwk(_keystore, %JOSE.JWK{}), do: {:error, :malformed_jwk}

  defp parse_verification_jwk(keystore, key) when is_map(key) do
    with :ok <- check_single_jwk(key),
         :ok <- check_no_private_members(key),
         :ok <- check_rsa_params(key),
         {:ok, initial_alg} <- initial_jwk_alg(key),
         {:ok, parsed} <- Key.verification_jwk(key, alg: initial_alg),
         {:ok, alg} <- resolve_keystore_alg(keystore, parsed),
         {:ok, verified} <- Key.verification_jwk(key, alg: alg),
         {:ok, kid} <- Thumbprint.of_jwk(key) do
      {:ok, %{jwk: verified, kid: kid, alg: alg}}
    end
  rescue
    _error -> {:error, :malformed_jwk}
  catch
    _kind, _reason -> {:error, :malformed_jwk}
  end

  defp parse_verification_jwk(_keystore, _other), do: {:error, :malformed_jwk}

  defp safe_public_map(jwk) do
    {:ok, Key.public_map(jwk)}
  rescue
    _error -> {:error, :malformed_key}
  catch
    _kind, _reason -> {:error, :malformed_key}
  end

  defp check_single_jwk(key) do
    if Key.single_jwk_map?(key), do: :ok, else: {:error, :malformed_jwk}
  end

  defp check_no_private_members(key) do
    if Key.private_members?(key), do: {:error, :private_material}, else: :ok
  end

  defp check_rsa_params(key) do
    if SigningAlg.rsa_params_ok?(key), do: :ok, else: {:error, :oversized_key}
  end

  defp initial_jwk_alg(key) do
    case Map.fetch(key, "alg") do
      {:ok, alg} when is_binary(alg) -> {:ok, alg}
      {:ok, _non_binary} -> {:error, :alg_mismatch}
      :error -> infer_initial_jwk_alg(key)
    end
  end

  defp infer_initial_jwk_alg(%{"kty" => "RSA"}), do: {:ok, "RS256"}
  defp infer_initial_jwk_alg(%{"kty" => "EC", "crv" => "P-256"}), do: {:ok, "ES256"}
  defp infer_initial_jwk_alg(%{"kty" => "EC", "crv" => "P-384"}), do: {:ok, "ES384"}
  defp infer_initial_jwk_alg(%{"kty" => "EC", "crv" => "P-521"}), do: {:ok, "ES512"}
  defp infer_initial_jwk_alg(%{"kty" => "OKP", "crv" => crv}) when crv in ["Ed25519", "Ed448"], do: {:ok, crv}
  defp infer_initial_jwk_alg(%{"kty" => "AKP"}), do: {:error, :malformed_jwk}
  defp infer_initial_jwk_alg(_key), do: {:error, :unsupported_key}

  defp resolve_keystore_alg(keystore, jwk) do
    {:ok, SigningAlg.for_jwk(keystore, jwk)}
  rescue
    _error -> {:error, :incompatible_key}
  catch
    _kind, _reason -> {:error, :incompatible_key}
  end

  defp verification_metadata(keystore) do
    if function_exported?(keystore, :verification_key_metadata, 0) do
      case keystore.verification_key_metadata() do
        metadata when is_map(metadata) -> metadata
        other -> raise ArgumentError, "verification_key_metadata/0 must return a map; got #{inspect(other)}"
      end
    else
      %{}
    end
  end

  defp validate_metadata!(metadata, verification_kids) do
    metadata
    |> Enum.map(fn
      {kid, value} when is_binary(kid) and kid != "" ->
        _ = metadata_not_after!(value, kid)
        kid

      {kid, _value} ->
        raise ArgumentError,
              "verification_key_metadata/0 keys must be non-empty RFC 7638 kid strings; got #{inspect(kid)}"
    end)
    |> Enum.reject(&(&1 in verification_kids))
    |> Enum.sort()
  end

  defp rotation_key(%{kid: kid, alg: alg}, signing_kid, metadata, now, warning_seconds) do
    not_after = metadata |> Map.get(kid, %{}) |> metadata_not_after!(kid)
    current? = kid == signing_kid

    %{
      kid: kid,
      alg: alg,
      current?: current?,
      not_after: not_after,
      state: key_state(current?, not_after, now, warning_seconds)
    }
  end

  defp metadata_not_after!(metadata, _kid) when metadata == %{}, do: nil

  defp metadata_not_after!(metadata, kid) when is_struct(metadata) do
    raise ArgumentError, "verification key metadata for #{kid} must be a map; got #{inspect(metadata)}"
  end

  defp metadata_not_after!(metadata, kid) when is_map(metadata) do
    keys = Map.keys(metadata)
    unknown_keys = keys -- [:not_after, "not_after"]

    cond do
      unknown_keys != [] ->
        raise ArgumentError,
              "verification key metadata for #{kid} has unsupported keys #{inspect(unknown_keys)}"

      :not_after in keys and "not_after" in keys ->
        raise ArgumentError,
              "verification key metadata for #{kid} must not contain both :not_after and \"not_after\""

      true ->
        case Map.get(metadata, :not_after, Map.get(metadata, "not_after")) do
          nil -> nil
          value -> normalize_datetime!(value, "verification key #{kid} :not_after")
        end
    end
  end

  defp metadata_not_after!(other, kid) do
    raise ArgumentError, "verification key metadata for #{kid} must be a map; got #{inspect(other)}"
  end

  defp key_state(current?, %DateTime{} = not_after, now, warning_seconds) do
    cond do
      DateTime.compare(not_after, now) != :gt -> :expired
      DateTime.diff(not_after, now, :second) <= warning_seconds -> :expiring
      current? -> :current
      true -> :overlap
    end
  end

  defp key_state(true, nil, _now, _warning_seconds), do: :current
  defp key_state(false, nil, _now, _warning_seconds), do: :overlap

  defp signing_probe(%{signer: keystore, alg: alg, kid: kid} = context, verification_keys) do
    case Enum.find(verification_keys, &(&1.kid == kid)) do
      nil ->
        false

      %{jwk: public} ->
        claims = %{"attesto_rotation_health" => "signing-key-check"}
        compact = Attesto.JWS.sign_current(keystore, claims, signing_context: context)

        match?({:ok, ^claims}, Attesto.JWS.verify_strict(compact, [{kid, alg, public}], accepted_algs: [alg]))
    end
  rescue
    _error -> false
  catch
    _kind, _reason -> false
  end

  defp rotation_issues(keys, signing_kid, signing_alg, unknown_metadata_kids, invalid_verification_key_count) do
    published_signing_alg =
      case Enum.find(keys, &(&1.kid == signing_kid)) do
        nil -> nil
        key -> key.alg
      end

    []
    |> maybe_issue(keys == [], :empty_verification_set)
    |> maybe_issue(not Enum.any?(keys, &(&1.kid == signing_kid)), :signing_key_not_published)
    |> maybe_issue(
      is_binary(published_signing_alg) and published_signing_alg != signing_alg,
      :signing_algorithm_not_published
    )
    |> maybe_issue(invalid_verification_key_count > 0, :invalid_verification_key)
    |> maybe_issue(Enum.any?(keys, &(&1.current? and &1.state == :expired)), :expired_signing_key)
    |> maybe_issue(Enum.any?(keys, &(&1.current? and &1.state == :expiring)), :expiring_signing_key)
    |> maybe_issue(Enum.any?(keys, &(not &1.current? and &1.state == :expired)), :expired_verification_key)
    |> maybe_issue(Enum.any?(keys, &(not &1.current? and &1.state == :expiring)), :expiring_verification_key)
    |> maybe_issue(unknown_metadata_kids != [], :unknown_verification_key_metadata)
  end

  defp maybe_issue(issues, true, issue), do: issues ++ [issue]
  defp maybe_issue(issues, false, _issue), do: issues

  @invalid_rotation_issues [
    :empty_verification_set,
    :signing_key_not_published,
    :signing_key_mismatch,
    :signing_algorithm_not_published,
    :invalid_verification_key,
    :expired_signing_key,
    :unknown_verification_key_metadata
  ]

  defp rotation_status([]), do: :healthy

  defp rotation_status(issues) do
    if Enum.any?(issues, &(&1 in @invalid_rotation_issues)), do: :invalid, else: :warning
  end

  defp normalize_datetime!(%DateTime{} = value, _field), do: DateTime.truncate(value, :second)

  defp normalize_datetime!(value, _field) when is_integer(value) and value >= 0 do
    case DateTime.from_unix(value) do
      {:ok, datetime} -> datetime
      {:error, reason} -> raise ArgumentError, "invalid Unix timestamp #{inspect(value)}: #{inspect(reason)}"
    end
  end

  defp normalize_datetime!(value, field) do
    raise ArgumentError, "#{field} must be a UTC DateTime or Unix timestamp; got #{inspect(value)}"
  end

  defp validate_warning_seconds!(value) when is_integer(value) and value >= 0, do: :ok

  defp validate_warning_seconds!(value) do
    raise ArgumentError, ":expiry_warning_seconds must be a non-negative integer; got #{inspect(value)}"
  end

  defp ensure_loaded!(module) do
    case Code.ensure_loaded(module) do
      {:module, ^module} -> :ok
      {:error, reason} -> raise ArgumentError, "could not load keystore #{inspect(module)}: #{inspect(reason)}"
    end
  end

  @optional_callbacks signing_pem: 0,
                      verification_pems: 0,
                      verification_jwks: 0,
                      key_algs: 0,
                      signing_alg: 0,
                      verification_key_metadata: 0
end
