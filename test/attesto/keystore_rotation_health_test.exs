defmodule Attesto.KeystoreRotationHealthTest do
  @moduledoc false
  use ExUnit.Case, async: false

  alias __MODULE__.RotationKeystore
  alias Attesto.{CryptoAudit, JWKS, Key, Keystore, Token}
  alias Attesto.Test.Factory

  setup do
    on_exit(fn -> Application.delete_env(:attesto, RotationKeystore) end)
    :ok
  end

  test "reports a healthy overlap and proves tokens under both keys verify" do
    old_pem = Factory.rsa_pem()
    new_pem = Factory.rsa_pem()
    now = DateTime.from_unix!(1_800_000_000)

    install(old_pem, [old_pem], %{})
    old_config = config()
    {:ok, %{access_token: old_token}} = Token.mint(old_config, principal("old"))

    install(new_pem, [new_pem, old_pem], %{
      Key.kid(old_pem) => %{not_after: DateTime.add(now, 86_400, :second)},
      Key.kid(new_pem) => %{not_after: DateTime.add(now, 31_536_000, :second)}
    })

    health = Keystore.rotation_health(RotationKeystore, now: now, expiry_warning_seconds: 3600)
    assert health.status == :healthy
    assert health.overlap?
    assert health.key_count == 2
    assert health.signing_kid == Key.kid(new_pem)
    assert Enum.count(health.keys, & &1.current?) == 1

    {:ok, %{access_token: new_token}} = Token.mint(config(), principal("new"))
    assert {:ok, _claims} = Token.verify(config(), old_token)
    assert {:ok, _claims} = Token.verify(config(), new_token)
  end

  test "fails health when the current signing key is absent from verification" do
    old_pem = Factory.rsa_pem()
    new_pem = Factory.rsa_pem()
    install(new_pem, [old_pem], %{})

    health = Keystore.rotation_health(RotationKeystore)
    assert health.status == :invalid
    assert :signing_key_not_published in health.issues

    assert_raise ArgumentError, ~r/signing_key_not_published/, fn ->
      Keystore.verification_keys(RotationKeystore)
    end
  end

  test "fails health when signing_alg is not published through key_algs" do
    current = Factory.rsa_pem()
    install(current, [current], %{}, signing_alg: "PS256")

    health = Keystore.rotation_health(RotationKeystore)
    assert health.status == :invalid
    assert health.signing_alg == "PS256"
    assert Enum.find(health.keys, & &1.current?).alg == "RS256"
    assert :signing_algorithm_not_published in health.issues
  end

  test "surfaces expiring and expired verification keys" do
    current = Factory.rsa_pem()
    expired = Factory.rsa_pem()
    now = DateTime.from_unix!(1_800_000_000)

    install(current, [current, expired], %{
      Key.kid(current) => %{not_after: DateTime.add(now, 300, :second)},
      Key.kid(expired) => %{not_after: DateTime.add(now, -1, :second)}
    })

    health = Keystore.rotation_health(RotationKeystore, now: now, expiry_warning_seconds: 600)
    assert health.status == :warning
    assert :expiring_signing_key in health.issues
    assert :expired_verification_key in health.issues
    assert Enum.find(health.keys, & &1.current?).state == :expiring
    assert Enum.find(health.keys, &(&1.kid == Key.kid(expired))).state == :expired
  end

  test "an expired current signing key is invalid and distinguished from stale overlap" do
    current = Factory.rsa_pem()
    now = DateTime.from_unix!(1_800_000_000)

    install(current, [current], %{
      Key.kid(current) => %{not_after: DateTime.add(now, -1, :second)}
    })

    health = Keystore.rotation_health(RotationKeystore, now: now)
    assert health.status == :invalid
    assert :expired_signing_key in health.issues
    refute :expired_verification_key in health.issues
  end

  test "unknown metadata kids are invalid instead of silently ignored" do
    current = Factory.rsa_pem()
    install(current, [current], %{"stale-or-typo" => %{not_after: 1_900_000_000}})

    health = Keystore.rotation_health(RotationKeystore)
    assert health.status == :invalid
    assert health.unknown_metadata_kids == ["stale-or-typo"]
    assert :unknown_verification_key_metadata in health.issues
  end

  test "rejects atom metadata keys and bare DateTime metadata values" do
    current = Factory.rsa_pem()
    kid = Key.kid(current)

    install(current, [current], %{String.to_atom(kid) => %{not_after: 1_900_000_000}})

    assert_raise ArgumentError, ~r/keys must be non-empty RFC 7638 kid strings/, fn ->
      Keystore.rotation_health(RotationKeystore)
    end

    install(current, [current], %{kid => DateTime.utc_now()})

    assert_raise ArgumentError, ~r/must be a map/, fn ->
      Keystore.rotation_health(RotationKeystore)
    end
  end

  test "rejects misspelled and duplicate expiry fields instead of disabling the check" do
    current = Factory.rsa_pem()
    kid = Key.kid(current)

    install(current, [current], %{kid => %{not_aftr: 1_900_000_000}})

    assert_raise ArgumentError, ~r/unsupported keys/, fn ->
      Keystore.rotation_health(RotationKeystore)
    end

    install(current, [current], %{
      kid => %{:not_after => 1_900_000_000, "not_after" => 1_900_000_001}
    })

    assert_raise ArgumentError, ~r/must not contain both/, fn ->
      Keystore.rotation_health(RotationKeystore)
    end
  end

  test "invalid verification entries fail request verification and publication without hiding audit diagnostics" do
    valid_pem = Factory.rsa_pem(2048)
    weak_pem = Factory.rsa_pem(1024)
    {_meta, valid_rsa_map} = valid_pem |> Key.jwk() |> JOSE.JWK.to_public_map()
    huge_exponent = :binary.copy(<<0xFF>>, 100_000) |> Base.url_encode64(padding: false)
    oversized_jwk = Map.put(valid_rsa_map, "e", huge_exponent)
    {_meta, private_ec_map} = {:ec, "P-256"} |> JOSE.JWK.generate_key() |> JOSE.JWK.to_map()

    install(
      valid_pem,
      [valid_pem, weak_pem, "not a pem"],
      %{},
      verification_jwks: [oversized_jwk, %{"kty" => "EC", "crv" => "P-256"}, private_ec_map]
    )

    cfg = config()
    {:ok, %{access_token: valid_token}} = Token.mint(cfg, principal("valid"))

    handler = "keystore-inventory-failure-#{System.unique_integer([:positive])}"
    parent = self()

    :ok =
      :telemetry.attach(
        handler,
        [:attesto, :keystore, :verification_keys_failed],
        fn event, measurements, metadata, _config ->
          send(parent, {:telemetry, event, measurements, metadata})
        end,
        nil
      )

    on_exit(fn -> :telemetry.detach(handler) end)

    # Request-time verification fails closed instead of trusting the valid
    # subset. The event reports only bounded operational metadata.
    {micros, verify_result} = :timer.tc(fn -> Token.verify(cfg, valid_token) end)
    assert {:error, :invalid_signature} = verify_result
    assert micros < 250_000

    assert_receive {:telemetry, [:attesto, :keystore, :verification_keys_failed],
                    %{invalid_count: 5, system_time: system_time},
                    %{keystore: RotationKeystore, reason: :invalid_verification_key}}

    assert is_integer(system_time)

    assert_raise ArgumentError, ~r/invalid_verification_key; rejected entries: 5/, fn ->
      Keystore.verification_keys(RotationKeystore)
    end

    assert_raise ArgumentError, ~r/invalid_verification_key/, fn -> JWKS.from_config(cfg) end
    assert_raise ArgumentError, ~r/invalid_verification_key/, fn -> JWKS.from_keystore(RotationKeystore) end

    # A token signed by an invalid key is rejected too.
    weak_config = Factory.foreign_config(weak_pem, issuer: cfg.issuer, audience: cfg.audience)
    {:ok, %{access_token: weak_token}} = Token.mint(weak_config, principal("weak"))
    assert {:error, :invalid_signature} = Token.verify(cfg, weak_token)

    # rotation_health surfaces bounded issues without raising or leaking key material.
    health = Keystore.rotation_health(RotationKeystore)
    assert health.status == :invalid
    assert health.key_count == 1
    assert :invalid_verification_key in health.issues
    assert health.invalid_verification_key_count == 5

    assert health.invalid_verification_keys == [
             %{source: :verification_pems, index: 1, reason: :weak_key},
             %{source: :verification_pems, index: 2, reason: :malformed_key},
             %{source: :verification_jwks, index: 0, reason: :oversized_key},
             %{source: :verification_jwks, index: 1, reason: :malformed_jwk},
             %{source: :verification_jwks, index: 2, reason: :private_material}
           ]

    # CryptoAudit surfaces the invalid inventory cleanly too.
    audit = CryptoAudit.report(keystore: RotationKeystore)
    assert audit.keystore.rotation.status == :invalid
    assert :invalid_verification_key in audit.keystore.rotation.issues
    assert :invalid_verification_key in audit.warnings
    assert [%{kid: kid}] = audit.keystore.keys
    assert kid == Key.kid(valid_pem)
  end

  test "invalid inventory reporting in rotation_health is bounded when many entries are invalid" do
    valid_pem = Factory.rsa_pem(2048)
    bad_jwks = List.duplicate(%{"not" => "a jwk"}, 50)
    install(valid_pem, [valid_pem], %{}, verification_jwks: bad_jwks)

    health = Keystore.rotation_health(RotationKeystore)
    assert health.status == :invalid
    assert health.invalid_verification_key_count == 50
    assert length(health.invalid_verification_keys) == 32
    assert :invalid_verification_key in health.issues
  end

  test "verification callback contract failures fail closed and remain diagnosable" do
    current = Factory.rsa_pem(2048)
    install(current, [current], %{})
    cfg = config()
    {:ok, %{access_token: token}} = Token.mint(cfg, principal("callback"))

    install(current, :not_a_list, %{})

    assert {:error, :invalid_signature} = Token.verify(cfg, token)
    assert_raise ArgumentError, ~r/invalid_verification_key/, fn -> JWKS.from_keystore(RotationKeystore) end

    health = Keystore.rotation_health(RotationKeystore)
    assert health.status == :invalid
    assert health.invalid_verification_key_count == 1

    assert health.invalid_verification_keys == [
             %{source: :verification_pems, index: nil, reason: :invalid_callback}
           ]
  end

  defp install(signing_pem, verification_pems, metadata, opts \\ []) do
    Application.put_env(:attesto, RotationKeystore,
      signing_pem: signing_pem,
      verification_pems: verification_pems,
      verification_jwks: Keyword.get(opts, :verification_jwks, []),
      metadata: metadata,
      signing_alg: Keyword.get(opts, :signing_alg, "RS256")
    )
  end

  defp config do
    Attesto.Config.new(
      issuer: "https://issuer.example.com",
      audience: "https://api.example.com",
      keystore: RotationKeystore,
      principal_kinds: [
        Attesto.PrincipalKind.new("client", "oc_", required_claims: [{"client_id", :non_empty_string}])
      ]
    )
  end

  defp principal(suffix) do
    %{
      kind: "client",
      sub: "oc_#{suffix}",
      scopes: ["read"],
      claims: %{"client_id" => suffix}
    }
  end

  defmodule RotationKeystore do
    @moduledoc false
    @behaviour Attesto.Keystore

    @impl true
    def signing_pem, do: config() |> Keyword.fetch!(:signing_pem)

    @impl true
    def verification_pems, do: config() |> Keyword.fetch!(:verification_pems)

    @impl true
    def verification_jwks, do: config() |> Keyword.get(:verification_jwks, [])

    @impl true
    def verification_key_metadata, do: config() |> Keyword.fetch!(:metadata)

    @impl true
    def signing_alg, do: config() |> Keyword.fetch!(:signing_alg)

    defp config, do: Application.fetch_env!(:attesto, __MODULE__)
  end
end
