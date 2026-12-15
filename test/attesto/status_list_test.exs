defmodule Attesto.StatusListTest do
  @moduledoc false
  use ExUnit.Case, async: true

  import Bitwise

  alias __MODULE__.TestKeystore
  alias Attesto.{JWS, Key, StatusList}
  alias Attesto.Test.Factory

  @uri "https://issuer.example/status/1"

  setup do
    pem = Factory.ec_pem()
    TestKeystore.install(pem)

    {_kty, public_jwk} = pem |> Key.jwk() |> JOSE.JWK.to_public_map()

    public_jwk =
      Map.merge(public_jwk, %{
        "alg" => "ES256",
        "kid" => Key.kid(pem)
      })

    %{jwks: %{"keys" => [public_jwk]}}
  end

  describe "pack/2 and status_at/3" do
    test "round-trip values for every supported width across byte boundaries" do
      for bits <- [1, 2, 4, 8] do
        maximum = 1 <<< bits
        statuses = Enum.map(0..19, &rem(&1 * 3 + 1, maximum))
        packed = StatusList.pack(statuses, bits)
        per_byte = div(8, bits)

        for idx <- Enum.uniq([0, per_byte - 1, per_byte, per_byte * 2 - 1, 19]) do
          assert StatusList.status_at(packed, bits, idx) == Enum.at(statuses, idx)
        end
      end
    end

    test "packs fields least-significant first" do
      assert StatusList.pack([1, 0, 1, 0, 0, 0, 0, 1], 1) == <<0x85>>
      assert StatusList.pack([3, 2, 1, 0], 2) == <<0x1B>>
      assert StatusList.pack([15, 1], 4) == <<0x1F>>
      assert StatusList.pack([0xAB], 8) == <<0xAB>>
    end

    test "rejects unsupported widths and values that do not fit" do
      for bits <- [0, 3, 16] do
        assert_raise ArgumentError, fn -> StatusList.pack([0], bits) end
      end

      for bits <- [1, 2, 4, 8] do
        assert_raise ArgumentError, fn -> StatusList.pack([1 <<< bits], bits) end
      end

      assert_raise ArgumentError, fn -> StatusList.pack([-1], 1) end
      assert_raise ArgumentError, fn -> StatusList.status_at(<<0>>, 1, 8) end
    end
  end

  describe "issue/4 and verify/3" do
    test "preserves the subject, width, optional claims, and status values", %{jwks: jwks} do
      statuses = [0, 1, 2, 3, 1, 0, 3, 2, 1]
      now = 1_700_000_000

      token =
        StatusList.issue(TestKeystore, @uri, statuses,
          bits: 2,
          now: now,
          exp: now + 300,
          ttl: 60
        )

      assert %{"typ" => "statuslist+jwt"} = token |> JOSE.JWS.peek_protected() |> JSON.decode!()

      assert {:ok, verified} = StatusList.verify(token, jwks, accepted_algs: ["ES256"], now: now)
      assert verified.sub == @uri
      assert verified.bits == 2
      assert verified.claims["iat"] == now
      assert verified.claims["exp"] == now + 300
      assert verified.claims["ttl"] == 60

      for idx <- [0, 3, 4, 7, 8] do
        assert StatusList.status_at(verified.statuses_binary, verified.bits, idx) == Enum.at(statuses, idx)
      end
    end

    test "rejects an expired token, honors leeway, accepts no-exp", %{jwks: jwks} do
      now = 1_700_000_000
      # exp well in the past → rejected
      expired = StatusList.issue(TestKeystore, @uri, [0, 1], exp: now - 3600, now: now - 3700)
      assert {:error, :expired} = StatusList.verify(expired, jwks, now: now)
      # within the 60s clock-skew leeway → accepted
      fresh_enough = StatusList.issue(TestKeystore, @uri, [0, 1], exp: now - 30, now: now - 100)
      assert {:ok, _} = StatusList.verify(fresh_enough, jwks, now: now)
      # no exp claim → never expires
      no_exp = StatusList.issue(TestKeystore, @uri, [0, 1], now: now)
      assert {:ok, _} = StatusList.verify(no_exp, jwks, now: now + 10_000_000)
    end

    test "rejects a present null exp instead of treating it as no expiry", %{jwks: jwks} do
      token = StatusList.sign(TestKeystore, Map.put(valid_claims([0, 1]), "exp", nil))

      assert [_header, payload, _signature] = String.split(token, ".")
      assert payload |> Base.url_decode64!(padding: false) |> JSON.decode!() |> Map.fetch!("exp") == nil
      assert {:error, :invalid_status_list} = StatusList.verify(token, jwks, now: 1_700_000_000)
    end

    test "enforces nbf with clock-skew leeway and rejects malformed nbf in JWT tokens", %{jwks: jwks} do
      now = 1_700_000_000

      future = StatusList.sign(TestKeystore, Map.put(valid_claims([0, 1]), "nbf", now + 3600))
      assert {:error, :not_yet_valid} = StatusList.verify(future, jwks, now: now)

      past_skew = StatusList.sign(TestKeystore, Map.put(valid_claims([0, 1]), "nbf", now + 61))
      assert {:error, :not_yet_valid} = StatusList.verify(past_skew, jwks, now: now)

      at_skew = StatusList.sign(TestKeystore, Map.put(valid_claims([0, 1]), "nbf", now + 60))
      assert {:ok, _} = StatusList.verify(at_skew, jwks, now: now)

      custom_nbf = StatusList.sign(TestKeystore, Map.put(valid_claims([0, 1]), "nbf", now + 10))
      assert {:error, :not_yet_valid} = StatusList.verify(custom_nbf, jwks, now: now, leeway: 5)
      assert {:ok, _} = StatusList.verify(custom_nbf, jwks, now: now, leeway: 10)

      for bad_nbf <- [(now + 3600) * 1.0, "soon", -1, nil] do
        malformed = StatusList.sign(TestKeystore, Map.put(valid_claims([0, 1]), "nbf", bad_nbf))

        assert {:error, :invalid_status_list} = StatusList.verify(malformed, jwks, now: now),
               "expected JWT nbf #{inspect(bad_nbf)} to be rejected"
      end
    end

    test "enforces nbf (claim 5) with clock-skew leeway and rejects malformed nbf in CWT tokens", %{jwks: jwks} do
      now = 1_700_000_000
      pem = TestKeystore.signing_pem()
      compressed = [0, 1] |> StatusList.pack(1) |> :zlib.compress()

      sign_cwt = fn extra_claims ->
        claims =
          Map.merge(
            %{
              2 => @uri,
              6 => now,
              4 => now + 600,
              65_533 => %{"bits" => 1, "lst" => %CBOR.Tag{tag: :bytes, value: compressed}}
            },
            extra_claims
          )

        Attesto.Cose.sign1(pem, CBOR.encode(claims), typ: "statuslist+cwt", tagged: true)
      end

      assert {:ok, _} = StatusList.verify_cwt(sign_cwt.(%{}), jwks, now: now)
      assert {:error, :not_yet_valid} = StatusList.verify_cwt(sign_cwt.(%{5 => now + 3600}), jwks, now: now)
      assert {:error, :not_yet_valid} = StatusList.verify_cwt(sign_cwt.(%{5 => now + 61}), jwks, now: now)
      assert {:ok, _} = StatusList.verify_cwt(sign_cwt.(%{5 => now + 60}), jwks, now: now)
      assert {:error, :not_yet_valid} = StatusList.verify_cwt(sign_cwt.(%{5 => now + 10}), jwks, now: now, leeway: 5)
      assert {:ok, _} = StatusList.verify_cwt(sign_cwt.(%{5 => now + 10}), jwks, now: now, leeway: 10)

      for bad_nbf <- [(now + 3600) * 1.0, "soon", -1, nil] do
        assert {:error, :invalid_status_list} = StatusList.verify_cwt(sign_cwt.(%{5 => bad_nbf}), jwks, now: now),
               "expected CWT nbf #{inspect(bad_nbf)} to be rejected"
      end
    end

    test "rejects a tampered signature", %{jwks: jwks} do
      token = StatusList.issue(TestKeystore, @uri, [0, 1, 0], now: 1_700_000_000)

      assert {:error, :invalid_signature} = StatusList.verify(tamper_signature(token), jwks)
    end

    test "rejects the wrong explicit type", %{jwks: jwks} do
      claims = valid_claims([0, 1])
      token = JWS.sign_current(TestKeystore, claims, typ: "JWT")

      assert {:error, :invalid_typ} = StatusList.verify(token, jwks)
    end

    test "rejects a missing or malformed status_list claim", %{jwks: jwks} do
      missing =
        StatusList.sign(TestKeystore, %{
          "sub" => @uri,
          "iat" => 1_700_000_000
        })

      malformed =
        StatusList.sign(TestKeystore, %{
          "sub" => @uri,
          "iat" => 1_700_000_000,
          "status_list" => %{"bits" => 1, "lst" => JWS.encode64("not zlib data")}
        })

      assert {:error, :invalid_status_list} = StatusList.verify(missing, jwks)
      assert {:error, :invalid_status_list} = StatusList.verify(malformed, jwks)
    end

    test "rejects a ZLIB stream cut short instead of reading it as a shorter list", %{jwks: jwks} do
      # Incompressible data, so cutting the stream loses real entries.
      statuses = :crypto.strong_rand_bytes(4_000)
      stream = :zlib.compress(statuses)

      token = fn lst ->
        StatusList.sign(TestKeystore, %{
          "sub" => @uri,
          "iat" => 1_700_000_000,
          "status_list" => %{"bits" => 1, "lst" => JWS.encode64(lst)}
        })
      end

      assert {:ok, %{statuses_binary: ^statuses}} = StatusList.verify(token.(stream), jwks)

      for keep <- [byte_size(stream) - 1, byte_size(stream) - 4, div(byte_size(stream), 2), 10] do
        assert {:error, :invalid_status_list} =
                 StatusList.verify(token.(binary_part(stream, 0, keep)), jwks),
               "a stream cut to #{keep} of #{byte_size(stream)} bytes was accepted"
      end

      # A complete stream whose checksum does not match its content.
      <<head::binary-size(byte_size(stream) - 1), last>> = stream
      assert {:error, :invalid_status_list} = StatusList.verify(token.(head <> <<Bitwise.bxor(last, 1)>>), jwks)

      # Bytes after the end of a complete stream are not part of the list.
      assert {:ok, %{statuses_binary: ^statuses}} = StatusList.verify(token.(stream <> "trailing"), jwks)
    end

    test "rejects a signed zlib decompression bomb without inflating it whole", %{jwks: jwks} do
      # A tiny compressed payload that inflates past the cap (17 MiB of zeros ->
      # a few KB compressed). The status issuer signs it, so it passes signature
      # verification; the bounded inflate must abort instead of allocating 17 MiB.
      bomb = :binary.copy(<<0>>, 17 * 1024 * 1024) |> :zlib.compress()
      assert byte_size(bomb) < 100_000

      token =
        StatusList.sign(TestKeystore, %{
          "sub" => @uri,
          "iat" => 1_700_000_000,
          "status_list" => %{"bits" => 1, "lst" => JWS.encode64(bomb)}
        })

      {micros, {:error, :invalid_status_list}} = :timer.tc(fn -> StatusList.verify(token, jwks) end)
      # Aborted at the cap, not after materializing 17 MiB.
      assert micros < 1_000_000
    end
  end

  for invalid_iat <- [:missing, "1700000000"] do
    @invalid_iat invalid_iat

    test "verify/3 rejects #{@invalid_iat} iat", %{jwks: jwks} do
      token = token_with_invalid_iat(@invalid_iat)

      assert {:error, :invalid_status_list} = StatusList.verify(token, jwks, [])
    end

    test "resolve/4 rejects #{@invalid_iat} iat", %{jwks: jwks} do
      token = token_with_invalid_iat(@invalid_iat)
      resolver = fn @uri -> {:ok, token} end

      assert {:error, :invalid_status_list} = StatusList.resolve(StatusList.reference(@uri, 0), resolver, jwks, [])
    end
  end

  test "inspection can explicitly allow missing iat but still rejects non-integer iat", %{jwks: jwks} do
    assert {:ok, _} = StatusList.verify(token_with_invalid_iat(:missing), jwks, require_iat: false)

    assert {:error, :invalid_status_list} =
             StatusList.verify(token_with_invalid_iat("1700000000"), jwks, require_iat: false)
  end

  defp token_with_invalid_iat(:missing) do
    StatusList.sign(TestKeystore, Map.delete(valid_claims([1]), "iat"))
  end

  defp token_with_invalid_iat(value) do
    StatusList.sign(TestKeystore, Map.put(valid_claims([1]), "iat", value))
  end

  describe "reference/2 and resolve/4" do
    test "builds the reference claim and resolves its status", %{jwks: jwks} do
      token = StatusList.issue(TestKeystore, @uri, [0, 2, 1, 3], bits: 2, now: 1_700_000_000)
      reference = StatusList.reference(@uri, 2)

      assert reference == %{"status_list" => %{"idx" => 2, "uri" => @uri}}

      resolver = fn uri ->
        assert uri == @uri
        {:ok, token}
      end

      assert {:ok, 1} = StatusList.resolve(reference, resolver, jwks)
      assert {:ok, 1} = StatusList.resolve(reference, resolver, fn @uri -> {:ok, jwks} end)
    end

    test "accepts additional members in JSON and CBOR status list references", %{jwks: jwks} do
      now = 1_700_000_000
      reference = %{"status_list" => %{"idx" => 0, "uri" => @uri, "extra" => true}}
      jwt = StatusList.issue(TestKeystore, @uri, [0], now: now)
      cwt = StatusList.issue_cwt(TestKeystore.signing_pem(), @uri, [0], now: now)

      assert {:ok, 0} = StatusList.resolve(Jason.decode!(Jason.encode!(reference)), fn @uri -> {:ok, jwt} end, jwks)
      {:ok, decoded, <<>>} = CBOR.decode(CBOR.encode(reference))

      assert :ok =
               StatusList.check_status(decoded, fn @uri, "application/statuslist+cwt" -> {:ok, cwt} end, jwks,
                 now: now,
                 format: :cwt
               )
    end

    test "CWT status lists try the next key after an unsupported or malformed JWKS entry", %{jwks: jwks} do
      cwt = StatusList.issue_cwt(TestKeystore.signing_pem(), @uri, [0])
      mixed = Factory.mixed_jwks(jwks)
      %{"keys" => [bad_ec, unknown_type, unknown_akp | _]} = malformed = Factory.with_malformed_ec_key(mixed)
      unusable = %{"keys" => [bad_ec, unknown_type, unknown_akp]}

      assert {:ok, _} = StatusList.verify_cwt(cwt, mixed)
      assert {:ok, _} = StatusList.verify_cwt(cwt, malformed)
      assert {:error, :invalid_signature} = StatusList.verify_cwt(cwt, unusable)
    end

    test "propagates a resolver error", %{jwks: jwks} do
      resolver = fn @uri -> {:error, :status_service_unavailable} end

      assert {:error, :status_service_unavailable} =
               StatusList.resolve(StatusList.reference(@uri, 0), resolver, jwks)
    end

    test "rejects an out-of-bounds index in StatusList.resolve/4 (draft-ietf-oauth-status-list-22 §8.3)",
         %{jwks: jwks} do
      token = StatusList.issue(TestKeystore, @uri, [0, 2, 1, 3], bits: 2, now: 1_700_000_000)
      resolver = fn @uri -> {:ok, token} end

      assert {:error, :status_index_out_of_range} =
               StatusList.resolve(StatusList.reference(@uri, 4), resolver, jwks)
    end

    test "does not invoke status resolution once referenced-token validation fails (draft-ietf-oauth-status-list-22 §8.3)",
         %{jwks: jwks} do
      test_pid = self()
      now = 1_700_000_000

      expired_vc =
        Attesto.SdJwtVc.issue(
          iss: "https://issuer.example",
          vct: "urn:example:id",
          pem: TestKeystore.signing_pem(),
          now: now - 3600,
          exp: now - 120,
          status: StatusList.reference(@uri, 0)
        )

      resolver = fn uri ->
        send(test_pid, {:status_fetched, uri})
        {:ok, StatusList.issue(TestKeystore, @uri, [0], now: now)}
      end

      result =
        with {:ok, vc} <- Attesto.SdJwtVc.verify(expired_vc, jwks, now: now) do
          StatusList.resolve(vc.claims["status"], resolver, jwks)
        end

      assert {:error, :expired} = result

      refute_receive {:status_fetched, _}
    end
  end

  test "handles a compressed 10,000-entry one-bit list", %{jwks: jwks} do
    revoked = MapSet.new([7, 255, 4_096, 9_999])
    statuses = Enum.map(0..9_999, &if(MapSet.member?(revoked, &1), do: 1, else: 0))
    token = StatusList.issue(TestKeystore, @uri, statuses, now: 1_700_000_000)

    assert {:ok, %{bits: 1, statuses_binary: packed}} = StatusList.verify(token, jwks)
    assert byte_size(packed) == 1_250

    for idx <- 0..9_999 do
      expected = if MapSet.member?(revoked, idx), do: 1, else: 0
      assert StatusList.status_at(packed, 1, idx) == expected
    end
  end

  defp valid_claims(statuses) do
    %{
      "sub" => @uri,
      "iat" => 1_700_000_000,
      "status_list" => StatusList.build(statuses)
    }
  end

  defp tamper_signature(token) do
    [protected, payload, signature] = String.split(token, ".")
    <<first, rest::binary>> = signature
    replacement = if first == ?A, do: ?B, else: ?A
    Enum.join([protected, payload, <<replacement, rest::binary>>], ".")
  end

  defmodule TestKeystore do
    @moduledoc false
    @behaviour Attesto.Keystore

    def install(pem), do: Process.put({__MODULE__, :pem}, pem)

    @impl true
    def signing_pem, do: Process.get({__MODULE__, :pem})

    @impl true
    def verification_pems, do: [signing_pem()]
  end
end
