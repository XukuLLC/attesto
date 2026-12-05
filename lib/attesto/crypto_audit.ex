defmodule Attesto.CryptoAudit do
  @moduledoc """
  Runtime and key-custody inventory for post-quantum migration planning.

  The report is deliberately observational: it does not change the VM's TLS
  or cryptographic configuration. It records the Erlang/OTP and OpenSSL
  capabilities actually available to the running release, the TLS groups the
  runtime would offer by default, Attesto's enabled signature algorithms, and
  optional keystore rotation/key-strength information.

  A positive capability report is not a FIPS or protocol certification. In
  particular, a post-quantum TLS key agreement does not imply that the peer's
  certificate or Attesto's application-layer signatures are post-quantum.
  """

  alias Attesto.{DPoP, Key, Keystore, SigningAlg}

  @hybrid_tls_groups [:x25519mlkem768, :secp256r1mlkem768, :secp384r1mlkem1024]
  @mldsa_algorithms [:mldsa44, :mldsa65, :mldsa87]
  @mlkem_algorithms [:mlkem512, :mlkem768, :mlkem1024]

  @type report :: %{
          runtime: map(),
          capabilities: map(),
          attesto: map(),
          keystore: map() | nil,
          warnings: [atom()]
        }

  @doc "Build a deterministic inventory of the running cryptographic stack."
  @spec report(keyword()) :: report()
  def report(opts \\ [])

  def report(opts) when is_list(opts) do
    keystore = Keyword.get(opts, :keystore)
    capabilities = capabilities()
    keystore_report = if !is_nil(keystore), do: keystore_report(keystore, opts)

    result = %{
      runtime: runtime(),
      capabilities: capabilities,
      attesto: %{
        default_signing_algorithms: SigningAlg.allowed(),
        opt_in_post_quantum_algorithms: SigningAlg.post_quantum_algs(),
        default_dpop_algorithms: DPoP.allowed_algs(),
        opt_in_post_quantum_dpop_algorithms: DPoP.post_quantum_algs()
      },
      keystore: keystore_report,
      warnings: []
    }

    %{result | warnings: warnings(result)}
  end

  def report(_opts), do: raise(ArgumentError, "options must be a keyword list")

  @doc "Return the runtime cryptographic capabilities relevant to migration."
  @spec capabilities() :: map()
  def capabilities do
    supports = crypto_supports()
    public_keys = Keyword.get(supports, :public_keys, [])
    kems = Keyword.get(supports, :kems, [])
    tls_groups = tls_groups()

    %{
      mldsa: Enum.filter(@mldsa_algorithms, &(&1 in public_keys)),
      mlkem: Enum.filter(@mlkem_algorithms, &(&1 in kems)),
      tls_default_groups: tls_groups,
      tls_hybrid_groups: Enum.filter(@hybrid_tls_groups, &(&1 in tls_groups)),
      hybrid_tls_preferred?: match?([group | _] when group in @hybrid_tls_groups, tls_groups)
    }
  end

  defp runtime do
    %{
      otp_release: :erlang.system_info(:otp_release) |> to_string(),
      crypto_library: crypto_library(),
      fips_enabled?: fips_enabled?()
    }
  end

  defp crypto_supports do
    :crypto.supports()
  rescue
    _error -> []
  end

  defp crypto_library do
    :crypto.info_lib()
    |> List.wrap()
    |> Enum.map(fn
      {name, version, text} ->
        %{name: to_string(name), version: version, description: to_string(text)}

      other ->
        %{description: inspect(other)}
    end)
  rescue
    _error -> []
  end

  defp fips_enabled do
    :crypto.info_fips()
  rescue
    _error -> :not_supported
  end

  defp fips_enabled?, do: fips_enabled() == :enabled

  defp tls_groups do
    with {:ok, _started} <- Application.ensure_all_started(:ssl),
         {:module, :ssl} <- :code.ensure_loaded(:ssl),
         groups when is_list(groups) <- :erlang.apply(:ssl, :groups, [:default]) do
      groups
    else
      _other -> []
    end
  rescue
    _error -> []
  catch
    _kind, _reason -> []
  end

  defp keystore_report(keystore, opts) when is_atom(keystore) do
    health_opts = Keyword.take(opts, [:now, :expiry_warning_seconds])
    health = Keystore.rotation_health(keystore, health_opts)

    keys =
      keystore
      |> Keystore.verification_inventory()
      |> Map.fetch!(:keys)
      |> Enum.map(&key_report/1)
      |> Enum.uniq_by(& &1.kid)

    %{module: keystore, rotation: health, keys: keys}
  end

  defp keystore_report(other, _opts) do
    raise ArgumentError, ":keystore must be a module; got #{inspect(other)}"
  end

  defp key_report(%{jwk: jwk, kid: kid, alg: alg}) do
    fields = Key.public_map(jwk)

    %{
      kid: kid,
      alg: alg,
      key_type: fields["kty"],
      curve: fields["crv"],
      rsa_bits: rsa_bits(fields),
      post_quantum?: String.starts_with?(alg, "ML-DSA-")
    }
  end

  defp rsa_bits(%{"kty" => "RSA", "n" => modulus}) when is_binary(modulus) do
    case Base.url_decode64(modulus, padding: false) do
      {:ok, bytes} -> unsigned_bit_length(bytes)
      :error -> nil
    end
  end

  defp rsa_bits(_fields), do: nil

  defp unsigned_bit_length(bytes) do
    :binary.bin_to_list(bytes)
    |> Enum.drop_while(&(&1 == 0))
    |> case do
      [] -> 0
      [first | rest] -> length(rest) * 8 + bit_length(first)
    end
  end

  defp bit_length(value), do: do_bit_length(value, 0)
  defp do_bit_length(0, bits), do: bits
  defp do_bit_length(value, bits), do: do_bit_length(Bitwise.bsr(value, 1), bits + 1)

  defp warnings(report) do
    []
    |> maybe_warn(report.capabilities.mldsa == [], :mldsa_unavailable)
    |> maybe_warn(report.capabilities.mlkem == [], :mlkem_unavailable)
    |> maybe_warn(report.capabilities.tls_hybrid_groups == [], :hybrid_tls_unavailable)
    |> maybe_warn(not report.capabilities.hybrid_tls_preferred?, :hybrid_tls_not_preferred)
    |> keystore_warnings(report.keystore)
  end

  defp keystore_warnings(warnings, nil), do: warnings

  defp keystore_warnings(warnings, %{keys: keys, rotation: rotation}) do
    warnings
    |> maybe_warn(:invalid_verification_key in rotation.issues, :invalid_verification_key)
    |> maybe_warn(Enum.any?(keys, &(not &1.post_quantum?)), :classical_signing_key_present)
    |> maybe_warn(Enum.any?(keys, &(is_integer(&1.rsa_bits) and &1.rsa_bits < 3072)), :rsa_below_3072_bits)
    |> maybe_warn(not Enum.any?(keys, & &1.post_quantum?), :no_post_quantum_signing_key)
  end

  defp maybe_warn(warnings, true, warning), do: warnings ++ [warning]
  defp maybe_warn(warnings, false, _warning), do: warnings
end
