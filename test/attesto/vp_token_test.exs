defmodule Attesto.VpTokenTest do
  @moduledoc false
  use ExUnit.Case, async: true

  alias Attesto.{Cose, JWS, Mdoc, SdJwt, SdJwtVc, VpToken}
  alias Attesto.Test.{CoseFixture, Factory}

  @doc_type "org.iso.18013.5.1.mDL"
  @mdl_namespace "org.iso.18013.5.1"

  defp keypair(spec \\ {:ec, "P-256"}) do
    jwk = JOSE.JWK.generate_key(spec)
    pem = jwk |> JOSE.JWK.to_pem() |> elem(1)
    {_kty, public} = JOSE.JWK.to_public_map(jwk)
    {pem, public}
  end

  defp kb_jwt(holder_pem, presentation, nonce, audience, now, sd_hash \\ nil) do
    sd_hash = sd_hash || hash(presentation)

    JWS.sign_compact(holder_pem, %{"alg" => "ES256", "typ" => "kb+jwt"}, %{
      "nonce" => nonce,
      "aud" => audience,
      "iat" => now,
      "sd_hash" => sd_hash
    })
  end

  defp hash(value), do: :crypto.hash(:sha256, value) |> Base.url_encode64(padding: false)

  defp valid_context(opts \\ []) do
    {issuer_pem, issuer_jwk} = keypair()
    {holder_pem, holder_jwk} = keypair()
    now = 1_700_000_000

    vc =
      SdJwtVc.issue([iss: "https://issuer.example", vct: "identity", pem: issuer_pem],
        claims: Map.merge(%{"given_name" => "Alice", "family_name" => "Example"}, opts[:extra_claims] || %{}),
        cnf: %{"jwk" => holder_jwk},
        iat: now
      )

    presentation = vc <> kb_jwt(holder_pem, vc, "nonce-1", "client-1", now)

    Map.merge(
      %{
        issuer_jwk: issuer_jwk,
        issuer_pem: issuer_pem,
        holder_pem: holder_pem,
        holder_jwk: holder_jwk,
        vc: vc,
        presentation: presentation,
        now: now,
        nonce: "nonce-1",
        audience: "client-1"
      },
      Map.new(opts)
    )
  end

  test "verifies a single credential and returns only safe fields" do
    ctx = valid_context()

    assert {:ok, %{"id" => [result]}} =
             VpToken.verify(%{"id" => [ctx.presentation]},
               nonce: ctx.nonce,
               audience: ctx.audience,
               issuer_jwks: ctx.issuer_jwk,
               now: ctx.now
             )

    assert result.vct == "identity"
    assert result.iss == "https://issuer.example"
    assert result.claims["given_name"] == "Alice"
    assert result.claims["family_name"] == "Example"
    assert result.cnf == %{"jwk" => ctx.holder_jwk}
    refute Map.has_key?(result, :issuer_jwt)
    refute Map.has_key?(result, :key_binding_jwt)
  end

  test "supports static issuer keys and an issuer resolver" do
    ctx = valid_context()
    caller = self()

    assert {:ok, %{"id" => _}} =
             VpToken.verify(%{"id" => [ctx.presentation]},
               nonce: ctx.nonce,
               audience: ctx.audience,
               issuer_jwks: ctx.issuer_jwk,
               now: ctx.now
             )

    assert {:ok, %{"id" => _}} =
             VpToken.verify(%{"id" => [ctx.presentation]},
               nonce: ctx.nonce,
               audience: ctx.audience,
               resolve_issuer: fn iss ->
                 send(caller, {:resolved_issuer, iss})
                 {:ok, ctx.issuer_jwk}
               end,
               now: ctx.now
             )

    assert_receive {:resolved_issuer, "https://issuer.example"}
  end

  test "rejects a wrong nonce and audience" do
    ctx = valid_context()

    assert {:error, {"id", _reason}} =
             VpToken.verify(%{"id" => [ctx.presentation]},
               nonce: "wrong",
               audience: ctx.audience,
               issuer_jwks: ctx.issuer_jwk,
               now: ctx.now
             )

    assert {:error, {"id", _reason}} =
             VpToken.verify(%{"id" => [ctx.presentation]},
               nonce: ctx.nonce,
               audience: "wrong",
               issuer_jwks: ctx.issuer_jwk,
               now: ctx.now
             )
  end

  test "requires a Key Binding JWT" do
    ctx = valid_context()
    [jwt | _] = String.split(ctx.vc, "~")

    assert {:error, {"id", :missing_key_binding}} =
             VpToken.verify(%{"id" => [jwt <> "~"]},
               nonce: ctx.nonce,
               audience: ctx.audience,
               issuer_jwks: ctx.issuer_jwk,
               now: ctx.now
             )
  end

  test "requires a holder key in cnf" do
    {issuer_pem, issuer_jwk} = keypair()
    {holder_pem, _holder_jwk} = keypair()
    now = 1_700_000_000

    vc =
      SdJwtVc.issue([iss: "https://issuer.example", vct: "identity", pem: issuer_pem],
        claims: %{"given_name" => "Alice"},
        iat: now
      )

    presentation = vc <> kb_jwt(holder_pem, vc, "nonce-1", "client-1", now)

    assert {:error, {"id", :missing_holder_key}} =
             VpToken.verify(%{"id" => [presentation]},
               nonce: "nonce-1",
               audience: "client-1",
               issuer_jwks: issuer_jwk,
               now: now
             )
  end

  test "rejects a tampered signature and wrong issuer keys" do
    ctx = valid_context()
    tampered = tamper_signature(ctx.presentation)
    opts = [nonce: ctx.nonce, audience: ctx.audience, now: ctx.now]

    assert {:error, {"id", _reason}} =
             VpToken.verify(%{"id" => [tampered]}, opts ++ [issuer_jwks: ctx.issuer_jwk])

    {_other_pem, wrong_jwk} = keypair()

    assert {:error, {"id", _reason}} =
             VpToken.verify(%{"id" => [ctx.presentation]}, opts ++ [issuer_jwks: wrong_jwk])
  end

  test "rejects an expired credential" do
    ctx = valid_context()

    expired_vc =
      SdJwtVc.issue([iss: "https://issuer.example", vct: "identity", pem: ctx.issuer_pem],
        claims: %{"given_name" => "Alice"},
        cnf: %{"jwk" => ctx.holder_jwk},
        iat: ctx.now - 3600,
        exp: ctx.now - 3600
      )

    expired = expired_vc <> kb_jwt(ctx.holder_pem, expired_vc, ctx.nonce, ctx.audience, ctx.now)

    assert {:error, {"id", :expired}} =
             VpToken.verify(%{"id" => [expired]},
               nonce: ctx.nonce,
               audience: ctx.audience,
               issuer_jwks: ctx.issuer_jwk,
               now: ctx.now
             )
  end

  test "preserves list-valued presentations" do
    ctx = valid_context()

    assert {:ok, %{"id" => results}} =
             VpToken.verify(%{"id" => [ctx.presentation, ctx.presentation]},
               nonce: ctx.nonce,
               audience: ctx.audience,
               issuer_jwks: ctx.issuer_jwk,
               now: ctx.now
             )

    assert is_list(results)
    assert length(results) == 2
    assert Enum.all?(results, &(&1.vct == "identity"))
  end

  test "final OID4VP arrays are required unless scalar compatibility is explicitly enabled" do
    ctx = valid_context()
    opts = [nonce: ctx.nonce, audience: ctx.audience, issuer_jwks: ctx.issuer_jwk, now: ctx.now]

    for mode <- [[], [legacy_scalar_values: false]] do
      assert {:error, :invalid_vp_token} = VpToken.verify(%{"id" => ctx.presentation}, opts ++ mode)
    end

    assert {:ok, %{"id" => [array_result]}} = VpToken.verify(%{"id" => [ctx.presentation]}, opts)

    assert {:ok, %{"id" => scalar_result}} =
             VpToken.verify(%{"id" => ctx.presentation}, opts ++ [legacy_scalar_values: true])

    assert scalar_result == array_result

    assert {:error, {"id", :invalid_key_binding}} =
             VpToken.verify(
               %{"id" => ctx.presentation},
               Keyword.merge(opts, audience: "wrong", legacy_scalar_values: true)
             )
  end

  test "legacy scalar compatibility never permits malformed arrays or non-boolean options" do
    ctx = valid_context()
    opts = [nonce: ctx.nonce, audience: ctx.audience, issuer_jwks: ctx.issuer_jwk, now: ctx.now]

    for legacy? <- [false, true], value <- [[], [""], [ctx.presentation, 123], "", 123, %{}] do
      assert {:error, :invalid_vp_token} = VpToken.verify(%{"id" => value}, opts ++ [legacy_scalar_values: legacy?])
    end

    for value <- [nil, "true", 1] do
      assert_raise ArgumentError, fn ->
        VpToken.verify(%{"id" => [ctx.presentation]}, opts ++ [legacy_scalar_values: value])
      end
    end
  end

  test "issuer policy is forwarded without restricting a different holder algorithm" do
    ctx = valid_context()
    {issuer_pem, issuer_jwk} = keypair({:rsa, 2048})

    vc =
      SdJwt.issue(
        %{
          "iss" => "https://issuer.example",
          "vct" => "identity",
          "iat" => ctx.now,
          "cnf" => %{"jwk" => ctx.holder_jwk}
        },
        pem: issuer_pem,
        alg: "PS256",
        typ: "dc+sd-jwt"
      )

    presentation = vc <> kb_jwt(ctx.holder_pem, vc, ctx.nonce, ctx.audience, ctx.now)
    token = %{"id" => [presentation]}
    opts = [nonce: ctx.nonce, audience: ctx.audience, issuer_jwks: issuer_jwk, now: ctx.now]

    assert {:ok, %{"id" => [_result]}} = VpToken.verify(token, opts ++ [accepted_algs: ["PS256"]])
    assert {:error, {"id", :unsupported_alg}} = VpToken.verify(token, opts ++ [accepted_algs: []])
    assert {:error, {"id", :unsupported_alg}} = VpToken.verify(token, opts ++ [accepted_algs: ["ES256"]])
  end

  test "checks expected query IDs before accepting the response" do
    ctx = valid_context()

    assert {:error, {:missing_credentials, ["missing"]}} =
             VpToken.verify(%{"id" => [ctx.presentation]},
               nonce: ctx.nonce,
               audience: ctx.audience,
               issuer_jwks: ctx.issuer_jwk,
               expected_query_ids: ["id", "missing"],
               now: ctx.now
             )
  end

  test "rejects a Key Binding JWT whose sd_hash covers another presentation" do
    ctx = valid_context()
    wrong_kb = kb_jwt(ctx.holder_pem, ctx.presentation, ctx.nonce, ctx.audience, ctx.now, hash("other"))
    presentation = ctx.vc <> wrong_kb

    assert {:error, {"id", :invalid_key_binding}} =
             VpToken.verify(%{"id" => [presentation]},
               nonce: ctx.nonce,
               audience: ctx.audience,
               issuer_jwks: ctx.issuer_jwk,
               now: ctx.now
             )
  end

  describe "programmer errors" do
    test "requires a map and valid presentation values" do
      opts = [nonce: "nonce", audience: "client", issuer_jwks: %{}]

      assert {:error, :invalid_vp_token} = VpToken.verify([], opts)
      assert {:error, :invalid_vp_token} = VpToken.verify(%{"id" => 123}, opts)
      assert {:error, :invalid_vp_token} = VpToken.verify(%{"id" => []}, opts)
      assert {:error, :invalid_vp_token} = VpToken.verify(%{"id" => [123]}, opts)
    end

    test "requires the nonce and audience" do
      assert_raise ArgumentError, fn -> VpToken.verify(%{}, issuer_jwks: %{}, audience: "client") end
      assert_raise ArgumentError, fn -> VpToken.verify(%{}, issuer_jwks: %{}, nonce: "nonce") end
    end

    test "requires exactly one issuer trust source" do
      opts = [nonce: "nonce", audience: "client"]

      assert_raise ArgumentError, fn -> VpToken.verify(%{}, opts) end

      assert_raise ArgumentError, fn ->
        VpToken.verify(%{}, opts ++ [issuer_jwks: %{}, resolve_issuer: fn _iss -> {:ok, %{}} end])
      end
    end
  end

  describe "mso_mdoc presentations" do
    defp mdoc_keypair, do: keypair()

    defp mdoc_context(overrides \\ []) do
      %{
        client_id: "client-1",
        response_uri: "https://verifier.example.com/response",
        nonce: "nonce-1",
        now: 1_700_000_000
      }
      |> Map.merge(Map.new(overrides))
    end

    defp issue_mdoc(issuer_pem, holder_public, now, namespaces) do
      {:ok, issued} =
        Mdoc.issue(
          device_key: holder_public,
          doc_type: @doc_type,
          issuer_pem: issuer_pem,
          namespaces: namespaces,
          validity: %{signed: now - 10, valid_from: now - 5, valid_until: now + 3600}
        )

      {:ok, issuer_signed, ""} = issued |> Base.url_decode64!(padding: false) |> CBOR.decode()
      issuer_signed
    end

    defp mdoc_device_response(issuer_signed, holder_pem, ctx) do
      session_transcript = mdoc_session_transcript(ctx)
      device_namespaces_tagged = mdoc_tagged(%{})

      device_authentication_bytes =
        ["DeviceAuthentication", session_transcript, @doc_type, device_namespaces_tagged]
        |> mdoc_tagged()
        |> CBOR.encode()

      {:ok, device_auth_cose, ""} =
        holder_pem |> Cose.sign1_detached(device_authentication_bytes, []) |> CBOR.decode()

      document = %{
        "docType" => @doc_type,
        "issuerSigned" => issuer_signed,
        "deviceSigned" => %{
          "nameSpaces" => device_namespaces_tagged,
          "deviceAuth" => %{"deviceSignature" => device_auth_cose}
        }
      }

      %{"documents" => [document], "status" => 0, "version" => "1.0"}
      |> CBOR.encode()
      |> Base.url_encode64(padding: false)
    end

    defp mdoc_session_transcript(%{dc_api_origin: origin} = ctx) do
      info = [origin, ctx.nonce, Map.get(ctx, :jwk_thumbprint)]
      [nil, nil, ["OpenID4VPDCAPIHandover", mdoc_bytes(:crypto.hash(:sha256, CBOR.encode(info)))]]
    end

    defp mdoc_session_transcript(ctx) do
      handover_info_hash =
        [ctx.client_id, ctx.nonce, nil, ctx.response_uri]
        |> CBOR.encode()
        |> then(&:crypto.hash(:sha256, &1))
        |> mdoc_bytes()

      [nil, nil, ["OpenID4VPHandover", handover_info_hash]]
    end

    defp mdoc_tagged(value), do: %CBOR.Tag{tag: 24, value: mdoc_bytes(CBOR.encode(value))}
    defp mdoc_bytes(value), do: %CBOR.Tag{tag: :bytes, value: value}

    defp mdoc_valid_context(opts \\ []) do
      {issuer_pem, issuer_jwk} = mdoc_keypair()
      {holder_pem, holder_jwk} = mdoc_keypair()
      ctx = mdoc_context()

      namespaces = %{@mdl_namespace => %{"given_name" => "Jane", "family_name" => "Doe"}}
      issuer_signed = issue_mdoc(issuer_pem, holder_jwk, ctx.now, namespaces)
      device_response = mdoc_device_response(issuer_signed, holder_pem, ctx)

      Map.merge(
        %{
          issuer_pem: issuer_pem,
          issuer_jwk: issuer_jwk,
          device_response: device_response,
          audience: ctx.client_id,
          nonce: ctx.nonce,
          response_uri: ctx.response_uri,
          now: ctx.now
        },
        Map.new(opts)
      )
    end

    defp dc_api_mdoc_fixture(overrides \\ []) do
      {issuer_pem, issuer_jwk} = mdoc_keypair()
      {holder_pem, holder_jwk} = mdoc_keypair()
      ctx = mdoc_context([dc_api_origin: "https://verifier.example.com"] ++ overrides)
      issuer_signed = issue_mdoc(issuer_pem, holder_jwk, ctx.now, %{@mdl_namespace => %{"given_name" => "Jane"}})

      opts = [
        nonce: ctx.nonce,
        audience: "origin:" <> ctx.dc_api_origin,
        dc_api_origin: ctx.dc_api_origin,
        issuer_jwks: issuer_jwk,
        formats: %{"mdl" => "mso_mdoc"},
        now: ctx.now
      ]

      %{
        presentation: mdoc_device_response(issuer_signed, holder_pem, ctx),
        opts: opts,
        holder_pem: holder_pem,
        issuer_signed: issuer_signed,
        context: ctx
      }
    end

    test "DC API verifies an independent origin-bound presentation without response_uri" do
      fixture = dc_api_mdoc_fixture()
      assert {:ok, %{"mdl" => [result]}} = VpToken.verify(%{"mdl" => [fixture.presentation]}, fixture.opts)
      assert result.namespaces[@mdl_namespace]["given_name"] == "Jane"

      assert {:error, {"mdl", :invalid_signature}} =
               VpToken.verify(
                 %{"mdl" => [fixture.presentation]},
                 Keyword.put(fixture.opts, :dc_api_origin, "https://other.example.com")
               )

      assert {:error, {"mdl", :invalid_signature}} =
               VpToken.verify(%{"mdl" => [fixture.presentation]}, Keyword.put(fixture.opts, :nonce, "other-nonce"))
    end

    test "DC API and redirect verification refuse presentations from the other flow" do
      fixture = dc_api_mdoc_fixture()

      redirect =
        mdoc_device_response(fixture.issuer_signed, fixture.holder_pem, Map.delete(fixture.context, :dc_api_origin))

      redirect_opts =
        fixture.opts
        |> Keyword.delete(:dc_api_origin)
        |> Keyword.put(:audience, fixture.context.client_id)
        |> Keyword.put(:response_uri, fixture.context.response_uri)

      assert {:ok, _} = VpToken.verify(%{"mdl" => [redirect]}, redirect_opts)
      assert {:error, {"mdl", :invalid_signature}} = VpToken.verify(%{"mdl" => [redirect]}, fixture.opts)
      assert {:error, {"mdl", :invalid_signature}} = VpToken.verify(%{"mdl" => [fixture.presentation]}, redirect_opts)

      prefixed_ctx = Map.update!(fixture.context, :dc_api_origin, &("origin:" <> &1))
      prefixed = mdoc_device_response(fixture.issuer_signed, fixture.holder_pem, prefixed_ctx)
      assert {:error, {"mdl", :invalid_signature}} = VpToken.verify(%{"mdl" => [prefixed]}, fixture.opts)
    end

    test "DC API encrypted handover binds the response encryption JWK thumbprint" do
      {_pem, jwk} = mdoc_keypair()
      {:ok, thumbprint} = Attesto.Thumbprint.of_jwk(jwk)
      fixture = dc_api_mdoc_fixture(jwk_thumbprint: mdoc_bytes(Base.url_decode64!(thumbprint, padding: false)))
      opts = Keyword.put(fixture.opts, :response_encryption_jwk, jwk)
      assert {:ok, _} = VpToken.verify(%{"mdl" => [fixture.presentation]}, opts)

      {_other_pem, other_jwk} = mdoc_keypair()

      for wrong_opts <- [fixture.opts, Keyword.put(opts, :response_encryption_jwk, other_jwk)] do
        assert {:error, {"mdl", :invalid_signature}} = VpToken.verify(%{"mdl" => [fixture.presentation]}, wrong_opts)
      end

      plain =
        mdoc_device_response(fixture.issuer_signed, fixture.holder_pem, Map.delete(fixture.context, :jwk_thumbprint))

      assert {:error, {"mdl", :invalid_signature}} = VpToken.verify(%{"mdl" => [plain]}, opts)
    end

    test "DC API options are validated before response parsing or issuer lookup" do
      fixture = dc_api_mdoc_fixture()

      opts =
        fixture.opts
        |> Keyword.delete(:issuer_jwks)
        |> Keyword.put(:resolve_issuer, fn _ -> flunk("issuer lookup ran") end)

      for origin <- [
            nil,
            false,
            "",
            "origin:https://verifier.example.com",
            "https://verifier.example.com/",
            "https://verifier.example.com:443",
            "https://verifier.example.com/path",
            "https://verifier.example.com?q=1",
            "https://user@verifier.example.com",
            "https://verifier.example.com#fragment",
            <<255>>
          ] do
        for presentation <- [nil, %{"mdl" => [fixture.presentation]}] do
          assert_raise ArgumentError, ~r/:dc_api_origin/, fn ->
            VpToken.verify(presentation, Keyword.put(opts, :dc_api_origin, origin))
          end
        end
      end

      for key <- [%{}, "not a JWK", %{"kty" => "EC"}] do
        assert_raise ArgumentError, ~r/:response_encryption_jwk/, fn ->
          VpToken.verify(nil, Keyword.put(opts, :response_encryption_jwk, key))
        end
      end
    end

    for {alg, name, curve} <- [{-35, "ES384", "P-384"}, {-36, "ES512", "P-521"}] do
      @alg alg
      @alg_name name
      @curve curve

      test "VpToken forwards issuer policy for #{@alg_name} and searches mixed-curve key sets" do
        fixture = dc_api_mdoc_fixture()
        issuer = JOSE.JWK.generate_key({:ec, @curve})
        public = issuer |> JOSE.JWK.to_public_map() |> elem(1)
        issuer_signed = CoseFixture.resign_issuer(fixture.issuer_signed, issuer, @alg)
        presentation = mdoc_device_response(issuer_signed, fixture.holder_pem, fixture.context)
        opts = fixture.opts |> Keyword.put(:issuer_jwks, public) |> Keyword.put(:accepted_algs, [@alg_name])
        assert {:ok, _} = VpToken.verify(%{"mdl" => [presentation]}, opts)

        assert {:error, {"mdl", :unsupported_algorithm}} =
                 VpToken.verify(%{"mdl" => [presentation]}, Keyword.put(opts, :accepted_algs, ["ES256"]))

        # A P-256 candidate must not stop lookup before the matching curve.
        candidates = %{"keys" => [Keyword.fetch!(fixture.opts, :issuer_jwks), public]}
        assert {:ok, _} = VpToken.verify(%{"mdl" => [presentation]}, Keyword.put(opts, :issuer_jwks, candidates))

        wrong_curve = Keyword.put(opts, :issuer_jwks, Keyword.fetch!(fixture.opts, :issuer_jwks))
        assert {:error, {"mdl", :algorithm_key_mismatch}} = VpToken.verify(%{"mdl" => [presentation]}, wrong_curve)
      end
    end

    defp tamper_mdoc_issuer_item(device_response) do
      {:ok, decoded, ""} = device_response |> Base.url_decode64!(padding: false) |> CBOR.decode()
      [document] = decoded["documents"]
      issuer_signed = document["issuerSigned"]
      [first_item | remaining_items] = issuer_signed["nameSpaces"][@mdl_namespace]
      %CBOR.Tag{tag: 24, value: encoded_item_value} = first_item
      %CBOR.Tag{tag: :bytes, value: encoded_item} = encoded_item_value
      {:ok, item, ""} = CBOR.decode(encoded_item)

      changed_item =
        %CBOR.Tag{
          tag: 24,
          value:
            mdoc_bytes(CBOR.encode(Map.update!(item, "elementValue", fn value -> "tampered:" <> to_string(value) end)))
        }

      tampered_issuer_signed =
        put_in(issuer_signed, ["nameSpaces", @mdl_namespace], [changed_item | remaining_items])

      decoded
      |> put_in(["documents"], [Map.put(document, "issuerSigned", tampered_issuer_signed)])
      |> CBOR.encode()
      |> Base.url_encode64(padding: false)
    end

    test "verifies a DCQL entry declared as mso_mdoc via :formats" do
      mctx = mdoc_valid_context()

      assert {:ok, %{"mdl" => [result]}} =
               VpToken.verify(%{"mdl" => [mctx.device_response]},
                 nonce: mctx.nonce,
                 audience: mctx.audience,
                 issuer_jwks: mctx.issuer_jwk,
                 response_uri: mctx.response_uri,
                 formats: %{"mdl" => "mso_mdoc"},
                 now: mctx.now
               )

      assert result.doc_type == @doc_type
      assert result.namespaces == %{@mdl_namespace => %{"given_name" => "Jane", "family_name" => "Doe"}}
      assert result.device_namespaces == %{}
    end

    test "mdoc tries the next issuer key after an unsupported or malformed JWKS entry" do
      ctx = mdoc_valid_context()
      mixed = Factory.mixed_jwks(%{"keys" => [ctx.issuer_jwk]})
      %{"keys" => [bad_ec, unknown_type, unknown_akp, _issuer]} = malformed = Factory.with_malformed_ec_key(mixed)
      unusable = %{"keys" => [bad_ec, unknown_type, unknown_akp]}
      opts = [nonce: ctx.nonce, audience: ctx.audience, response_uri: ctx.response_uri, now: ctx.now]
      token = %{"mdl" => [ctx.device_response]}

      assert {:ok, _} = VpToken.verify(token, [issuer_jwks: mixed] ++ opts)
      assert {:ok, _} = VpToken.verify(token, [issuer_jwks: malformed] ++ opts)
      assert {:error, {"mdl", _}} = VpToken.verify(token, [issuer_jwks: unusable] ++ opts)
    end

    test "detects mso_mdoc by encoding when :formats is omitted" do
      mctx = mdoc_valid_context()

      assert {:ok, %{"mdl" => [result]}} =
               VpToken.verify(%{"mdl" => [mctx.device_response]},
                 nonce: mctx.nonce,
                 audience: mctx.audience,
                 issuer_jwks: mctx.issuer_jwk,
                 response_uri: mctx.response_uri,
                 now: mctx.now
               )

      assert result.doc_type == @doc_type
    end

    test "a mixed vp_token verifies both an SD-JWT VC and an mso_mdoc entry" do
      sd_jwt_ctx = valid_context()
      mctx = mdoc_valid_context()

      vp_token = %{"identity" => [sd_jwt_ctx.presentation], "mdl" => [mctx.device_response]}

      assert {:ok, results} =
               VpToken.verify(vp_token,
                 nonce: sd_jwt_ctx.nonce,
                 audience: sd_jwt_ctx.audience,
                 issuer_jwks: [sd_jwt_ctx.issuer_jwk, mctx.issuer_jwk],
                 response_uri: mctx.response_uri,
                 now: sd_jwt_ctx.now
               )

      assert hd(results["identity"]).vct == "identity"
      assert hd(results["mdl"]).doc_type == @doc_type
    end

    test "rejects a wrong nonce, client_id, and response_uri" do
      mctx = mdoc_valid_context()
      base_opts = [issuer_jwks: mctx.issuer_jwk, response_uri: mctx.response_uri, now: mctx.now]

      assert {:error, {"mdl", _reason}} =
               VpToken.verify(
                 %{"mdl" => [mctx.device_response]},
                 [nonce: "wrong-nonce", audience: mctx.audience] ++ base_opts
               )

      assert {:error, {"mdl", _reason}} =
               VpToken.verify(
                 %{"mdl" => [mctx.device_response]},
                 [nonce: mctx.nonce, audience: "wrong-client"] ++ base_opts
               )

      assert {:error, {"mdl", _reason}} =
               VpToken.verify(%{"mdl" => [mctx.device_response]},
                 nonce: mctx.nonce,
                 audience: mctx.audience,
                 issuer_jwks: mctx.issuer_jwk,
                 response_uri: "https://attacker.example.com/response",
                 now: mctx.now
               )
    end

    test "missing :response_uri fails a DCQL entry that needs it" do
      mctx = mdoc_valid_context()

      assert {:error, {"mdl", :missing_response_uri}} =
               VpToken.verify(%{"mdl" => [mctx.device_response]},
                 nonce: mctx.nonce,
                 audience: mctx.audience,
                 issuer_jwks: mctx.issuer_jwk,
                 now: mctx.now
               )
    end

    test "supports an issuer resolver keyed on the unverified docType" do
      mctx = mdoc_valid_context()
      caller = self()

      assert {:ok, %{"mdl" => [result]}} =
               VpToken.verify(%{"mdl" => [mctx.device_response]},
                 nonce: mctx.nonce,
                 audience: mctx.audience,
                 response_uri: mctx.response_uri,
                 resolve_issuer: fn doc_type ->
                   send(caller, {:resolved_doc_type, doc_type})
                   {:ok, mctx.issuer_jwk}
                 end,
                 now: mctx.now
               )

      assert result.doc_type == @doc_type
      assert_receive {:resolved_doc_type, @doc_type}
    end

    test "accepts a PEM returned by the mdoc issuer resolver" do
      mctx = mdoc_valid_context()

      assert {:ok, %{"mdl" => [result]}} =
               VpToken.verify(%{"mdl" => [mctx.device_response]},
                 nonce: mctx.nonce,
                 audience: mctx.audience,
                 response_uri: mctx.response_uri,
                 resolve_issuer: fn @doc_type -> {:ok, mctx.issuer_pem} end,
                 now: mctx.now
               )

      assert result.doc_type == @doc_type
    end

    test "a nil mdoc resolver result fails without raising" do
      mctx = mdoc_valid_context()

      assert {:error, {"mdl", :invalid_signature}} =
               VpToken.verify(%{"mdl" => [mctx.device_response]},
                 nonce: mctx.nonce,
                 audience: mctx.audience,
                 response_uri: mctx.response_uri,
                 resolve_issuer: fn @doc_type -> {:ok, nil} end,
                 now: mctx.now
               )
    end

    test "preserves an expiry error after one issuer key verifies" do
      mctx = mdoc_valid_context()
      {_wrong_pem, wrong_jwk} = mdoc_keypair()

      assert {:error, {"mdl", :expired}} =
               VpToken.verify(%{"mdl" => [mctx.device_response]},
                 nonce: mctx.nonce,
                 audience: mctx.audience,
                 issuer_jwks: [mctx.issuer_jwk, wrong_jwk],
                 response_uri: mctx.response_uri,
                 now: mctx.now + 7200
               )
    end

    test "preserves a digest mismatch after one issuer key verifies" do
      mctx = mdoc_valid_context()
      {_wrong_pem, wrong_jwk} = mdoc_keypair()
      tampered = tamper_mdoc_issuer_item(mctx.device_response)

      assert {:error, {"mdl", :digest_mismatch}} =
               VpToken.verify(%{"mdl" => [tampered]},
                 nonce: mctx.nonce,
                 audience: mctx.audience,
                 issuer_jwks: [mctx.issuer_jwk, wrong_jwk],
                 response_uri: mctx.response_uri,
                 now: mctx.now
               )
    end

    test "programmer errors: :formats rejects unknown format strings" do
      mctx = mdoc_valid_context()

      assert_raise ArgumentError, fn ->
        VpToken.verify(%{"mdl" => [mctx.device_response]},
          nonce: mctx.nonce,
          audience: mctx.audience,
          issuer_jwks: mctx.issuer_jwk,
          response_uri: mctx.response_uri,
          formats: %{"mdl" => "not_a_format"},
          now: mctx.now
        )
      end
    end
  end

  defp tamper_signature(presentation) do
    [jwt | rest] = String.split(presentation, "~")
    [protected, payload, signature] = String.split(jwt, ".")
    replacement = if String.last(signature) == "A", do: "B", else: "A"
    tampered_jwt = Enum.join([protected, payload, String.slice(signature, 0..-2//1) <> replacement], ".")
    Enum.join([tampered_jwt | rest], "~")
  end

  describe "DCQL query-constraint enforcement" do
    defp verify_with_constraints(ctx, constraints) do
      VpToken.verify(%{"id" => [ctx.presentation]},
        nonce: ctx.nonce,
        audience: ctx.audience,
        issuer_jwks: ctx.issuer_jwk,
        now: ctx.now,
        query_constraints: constraints
      )
    end

    test "accepts a credential whose vct is in the query's vct_values" do
      ctx = valid_context()
      assert {:ok, %{"id" => _}} = verify_with_constraints(ctx, %{"id" => %{vct_values: ["identity"]}})
    end

    test "accepts an issuer-signed alias in the query's vct_values" do
      ctx = valid_context(extra_claims: %{"aka_vcts" => ["alias", "alias"]})
      assert {:ok, %{"id" => _}} = verify_with_constraints(ctx, %{"id" => %{vct_values: ["alias"]}})
    end

    test "rejects a validly-signed credential of the wrong type (vct not in vct_values)" do
      ctx = valid_context()

      assert {:error, {"id", :vct_mismatch}} =
               verify_with_constraints(ctx, %{"id" => %{vct_values: ["urn:eudi:pid:1"]}})
    end

    test "rejects a disclosed claim value outside the query's values set" do
      ctx = valid_context()

      assert {:error, {"id", {:claim_value_mismatch, ["given_name"]}}} =
               verify_with_constraints(ctx, %{
                 "id" => %{claims: [%{path: ["given_name"], values: ["Bob"]}]}
               })
    end

    test "accepts a disclosed claim value that is in the query's values set" do
      ctx = valid_context()

      assert {:ok, %{"id" => _}} =
               verify_with_constraints(ctx, %{
                 "id" => %{claims: [%{path: ["given_name"], values: ["Alice"]}]}
               })
    end

    test "rejects when a value-constrained claim is absent from the disclosure" do
      ctx = valid_context()

      assert {:error, {"id", {:claim_value_mismatch, ["age_over_21"]}}} =
               verify_with_constraints(ctx, %{
                 "id" => %{claims: [%{path: ["age_over_21"], values: [true]}]}
               })
    end

    test "an empty constraint set for the id enforces nothing" do
      ctx = valid_context()
      assert {:ok, %{"id" => _}} = verify_with_constraints(ctx, %{"id" => %{}})
    end

    test "a constraint's query id is required even when :expected_query_ids is omitted" do
      ctx = valid_context()

      # Constraint requests "pid"; the wallet returns a credential under a
      # different id. With no :expected_query_ids, the "pid" constraint must
      # still make "pid" required rather than silently going unlooked-up.
      assert {:error, {:unexpected_query_ids, ["swapped"]}} =
               VpToken.verify(%{"swapped" => [ctx.presentation]},
                 nonce: ctx.nonce,
                 audience: ctx.audience,
                 issuer_jwks: ctx.issuer_jwk,
                 now: ctx.now,
                 query_constraints: %{"pid" => %{vct_values: ["urn:eudi:pid:1"]}}
               )
    end

    test "rejects an SD-JWT presentation under a query that requested mso_mdoc" do
      ctx = valid_context()

      # The credential verifies as SD-JWT, but the query pinned mso_mdoc: the
      # doctype constraint would never be consulted for an sd-jwt result, so the
      # format itself must be rejected (cross-format substitution).
      assert {:error, {"id", :format_mismatch}} =
               verify_with_constraints(ctx, %{
                 "id" => %{format: "mso_mdoc", doctype_values: ["org.iso.18013.5.1.mDL"]}
               })
    end

    test "accepts an SD-JWT presentation under a query that requested dc+sd-jwt" do
      ctx = valid_context()

      assert {:ok, %{"id" => _}} =
               verify_with_constraints(ctx, %{"id" => %{format: "dc+sd-jwt", vct_values: ["identity"]}})
    end

    test "rejects an empty response when a required credential-set alternative exists" do
      ctx = valid_context()

      constraints =
        VpToken.constraints_from_dcql(%{
          credentials: [
            %{id: "pid", format: "dc+sd-jwt"},
            %{id: "mdl", format: "dc+sd-jwt"}
          ],
          credential_sets: [%{options: [["pid"], ["mdl"]]}]
        })

      assert {:error, {:unsatisfied_credential_sets, [0]}} =
               VpToken.verify(%{},
                 nonce: ctx.nonce,
                 audience: ctx.audience,
                 issuer_jwks: ctx.issuer_jwk,
                 expected_query_ids: [],
                 query_constraints: constraints,
                 now: ctx.now
               )
    end

    test "accepts an empty response only for an all-optional credential-set query" do
      ctx = valid_context()

      constraints =
        VpToken.constraints_from_dcql(%{
          credentials: [%{id: "nice_to_have", format: "dc+sd-jwt"}],
          credential_sets: [%{required: false, options: [["nice_to_have"]]}]
        })

      assert {:ok, %{}} =
               VpToken.verify(%{},
                 nonce: ctx.nonce,
                 audience: ctx.audience,
                 issuer_jwks: ctx.issuer_jwk,
                 expected_query_ids: [],
                 query_constraints: constraints,
                 now: ctx.now
               )

      assert {:error, :invalid_vp_token} =
               VpToken.verify(%{},
                 nonce: ctx.nonce,
                 audience: ctx.audience,
                 issuer_jwks: ctx.issuer_jwk,
                 expected_query_ids: [],
                 permitted_query_ids: ["nice_to_have"],
                 now: ctx.now
               )
    end

    test "requires every ID in a selected multi-credential option" do
      ctx = valid_context()

      constraints =
        VpToken.constraints_from_dcql(%{
          credentials: [
            %{id: "part_a", format: "dc+sd-jwt"},
            %{id: "part_b", format: "dc+sd-jwt"},
            %{id: "fallback", format: "dc+sd-jwt"}
          ],
          credential_sets: [%{options: [["part_a", "part_b"], ["fallback"]]}]
        })

      assert {:error, {:unsatisfied_credential_sets, [0]}} =
               VpToken.verify(%{"part_a" => [ctx.presentation]},
                 nonce: ctx.nonce,
                 audience: ctx.audience,
                 issuer_jwks: ctx.issuer_jwk,
                 expected_query_ids: [],
                 query_constraints: constraints,
                 now: ctx.now
               )
    end

    test "requires every required credential set independently" do
      ctx = valid_context()

      constraints =
        VpToken.constraints_from_dcql(%{
          credentials: [
            %{id: "identity", format: "dc+sd-jwt"},
            %{id: "address", format: "dc+sd-jwt"}
          ],
          credential_sets: [
            %{options: [["identity"]]},
            %{options: [["address"]]}
          ]
        })

      opts = [
        nonce: ctx.nonce,
        audience: ctx.audience,
        issuer_jwks: ctx.issuer_jwk,
        expected_query_ids: [],
        query_constraints: constraints,
        now: ctx.now
      ]

      assert {:error, {:unsatisfied_credential_sets, [1]}} =
               VpToken.verify(%{"identity" => [ctx.presentation]}, opts)

      assert {:ok, %{"identity" => [_], "address" => [_]}} =
               VpToken.verify(
                 %{"identity" => [ctx.presentation], "address" => [ctx.presentation]},
                 opts
               )
    end

    test "requires requested claims and accepts one complete claim-set option" do
      ctx = valid_context()

      all_claims =
        VpToken.constraints_from_dcql(%{
          credentials: [
            %{
              id: "id",
              format: "dc+sd-jwt",
              claims: [%{path: ["given_name"]}, %{path: ["age_over_18"]}]
            }
          ]
        })

      assert {:error, {"id", {:claim_missing, ["age_over_18"]}}} =
               verify_with_constraints(ctx, all_claims)

      alternatives =
        VpToken.constraints_from_dcql(%{
          credentials: [
            %{
              id: "id",
              format: "dc+sd-jwt",
              claims: [
                %{id: "age", path: ["age_over_18"]},
                %{id: "name", path: ["given_name"]}
              ],
              claim_sets: [["age"], ["name"]]
            }
          ]
        })

      assert {:ok, %{"id" => [_]}} = verify_with_constraints(ctx, alternatives)
    end

    test "empty type and claim-value constraints fail closed" do
      ctx = valid_context()

      assert {:error, {"id", :vct_mismatch}} =
               verify_with_constraints(ctx, %{"id" => %{vct_values: []}})

      assert {:error, {"id", {:claim_value_mismatch, ["given_name"]}}} =
               verify_with_constraints(ctx, %{
                 "id" => %{claims: [%{path: ["given_name"], values: []}]}
               })

      assert_raise ArgumentError, fn ->
        VpToken.constraints_from_dcql(%{
          credentials: [
            %{id: "id", format: "dc+sd-jwt", meta: %{vct_values: []}}
          ]
        })
      end
    end

    test "enforces the DCQL multiple response cardinality" do
      ctx = valid_context()

      single =
        VpToken.constraints_from_dcql(%{
          credentials: [%{id: "id", format: "dc+sd-jwt"}]
        })

      assert {:error, {"id", :multiple_presentations_not_allowed}} =
               VpToken.verify(%{"id" => [ctx.presentation, ctx.presentation]},
                 nonce: ctx.nonce,
                 audience: ctx.audience,
                 issuer_jwks: ctx.issuer_jwk,
                 now: ctx.now,
                 query_constraints: single
               )

      multiple =
        VpToken.constraints_from_dcql(%{
          credentials: [%{id: "id", format: "dc+sd-jwt", multiple: true}]
        })

      assert {:ok, %{"id" => [_, _]}} =
               VpToken.verify(%{"id" => [ctx.presentation, ctx.presentation]},
                 nonce: ctx.nonce,
                 audience: ctx.audience,
                 issuer_jwks: ctx.issuer_jwk,
                 now: ctx.now,
                 query_constraints: multiple
               )
    end

    test "a hand-built constraint defaults omitted :multiple to false" do
      ctx = valid_context()

      assert {:error, {"id", :multiple_presentations_not_allowed}} =
               VpToken.verify(%{"id" => [ctx.presentation, ctx.presentation]},
                 nonce: ctx.nonce,
                 audience: ctx.audience,
                 issuer_jwks: ctx.issuer_jwk,
                 now: ctx.now,
                 query_constraints: %{"id" => %{}}
               )
    end

    test "caps presentations per query even without DCQL constraints" do
      ctx = valid_context()
      presentations = List.duplicate(ctx.presentation, 17)

      assert {:error, {"id", :too_many_presentations}} =
               VpToken.verify(%{"id" => presentations},
                 nonce: ctx.nonce,
                 audience: ctx.audience,
                 issuer_jwks: ctx.issuer_jwk,
                 now: ctx.now
               )

      assert {:ok, %{"id" => [_, _]}} =
               VpToken.verify(%{"id" => Enum.take(presentations, 2)},
                 nonce: ctx.nonce,
                 audience: ctx.audience,
                 issuer_jwks: ctx.issuer_jwk,
                 now: ctx.now,
                 max_presentations_per_query: 2
               )

      assert_raise ArgumentError, fn ->
        VpToken.verify(%{"id" => [ctx.presentation]},
          nonce: ctx.nonce,
          audience: ctx.audience,
          issuer_jwks: ctx.issuer_jwk,
          max_presentations_per_query: 0
        )
      end
    end
  end

  describe "constraints_from_dcql/1" do
    test "derives vct_values, mdoc doctype, and claim value sets per query id" do
      dcql = %{
        "credentials" => [
          %{
            "id" => "pid",
            "format" => "dc+sd-jwt",
            "meta" => %{"vct_values" => ["urn:eudi:pid:1"]},
            "claims" => [%{"path" => ["age_over_21"], "values" => [true]}, %{"path" => ["given_name"]}]
          },
          %{
            "id" => "mdl",
            "format" => "mso_mdoc",
            "meta" => %{"doctype_value" => "org.iso.18013.5.1.mDL"}
          }
        ]
      }

      constraints = VpToken.constraints_from_dcql(dcql)

      assert constraints["pid"].vct_values == ["urn:eudi:pid:1"]

      assert constraints["pid"].claims == [
               %{path: ["age_over_21"], values: [true]},
               %{path: ["given_name"], values: nil}
             ]

      assert constraints["mdl"].doctype_values == ["org.iso.18013.5.1.mDL"]
    end

    test "rejects a malformed or empty query instead of deriving no constraints" do
      assert_raise ArgumentError, fn -> VpToken.constraints_from_dcql(%{}) end
      assert_raise ArgumentError, fn -> VpToken.constraints_from_dcql(%{"credentials" => "nope"}) end
    end

    test "derives constraints from an atom-keyed query identically to string keys" do
      atom_keyed = %{
        credentials: [
          %{
            id: "pid",
            format: "dc+sd-jwt",
            meta: %{vct_values: ["urn:eudi:pid:1"]},
            claims: [%{path: ["age_over_21"], values: [true]}]
          }
        ]
      }

      constraints = VpToken.constraints_from_dcql(atom_keyed)

      # The atom-keyed query must NOT silently produce an empty (type-blind) map.
      assert constraints["pid"].vct_values == ["urn:eudi:pid:1"]
      assert constraints["pid"].format == "dc+sd-jwt"
      assert constraints["pid"].claims == [%{path: ["age_over_21"], values: [true]}]
    end

    test "dcql_value_matches?/2 enforces strict equality and redirect_mdoc_context rejects bad response_encryption_jwk" do
      assert VpToken.dcql_value_matches?("DE", ["DE", "FR"])
      assert VpToken.dcql_value_matches?(true, [true])
      refute VpToken.dcql_value_matches?(1, [true, "1"])

      fixture = dc_api_mdoc_fixture()

      redirect_opts =
        fixture.opts
        |> Keyword.delete(:dc_api_origin)
        |> Keyword.merge(response_uri: "https://verifier.example.com/cb", response_encryption_jwk: "not-a-jwk")

      assert {:error, {"mdl", :invalid_key}} = VpToken.verify(%{"mdl" => [fixture.presentation]}, redirect_opts)
    end
  end

  test "a failed holder binding never fetches the credential status list" do
    ctx = valid_context()

    vc =
      SdJwtVc.issue([iss: "https://issuer.example", vct: "identity", pem: ctx.issuer_pem],
        cnf: %{"jwk" => ctx.holder_jwk},
        iat: ctx.now,
        status: Attesto.StatusList.reference("https://issuer.example/status", 0)
      )

    presentation = vc <> kb_jwt(ctx.holder_pem, vc, "wrong-nonce", ctx.audience, ctx.now)
    caller = self()

    assert {:error, _} =
             VpToken.verify(%{"id" => [presentation]},
               nonce: ctx.nonce,
               audience: ctx.audience,
               issuer_jwks: ctx.issuer_jwk,
               now: ctx.now,
               resolve_status: fn _, _ ->
                 send(caller, :status_fetched)
                 {:error, :unreachable}
               end
             )

    refute_received :status_fetched
  end

  test "presentation status enforcement defaults on after holder authentication" do
    ctx = valid_context()

    vc =
      SdJwtVc.issue([iss: "https://issuer.example", vct: "identity", pem: ctx.issuer_pem],
        cnf: %{"jwk" => ctx.holder_jwk},
        iat: ctx.now,
        status: Attesto.StatusList.reference("https://127.0.0.1/list", 0)
      )

    presentation = vc <> kb_jwt(ctx.holder_pem, vc, ctx.nonce, ctx.audience, ctx.now)
    opts = [nonce: ctx.nonce, audience: ctx.audience, issuer_jwks: ctx.issuer_jwk, now: ctx.now]
    assert {:error, _} = VpToken.verify(%{"id" => [presentation]}, opts)
    assert {:ok, _} = VpToken.verify(%{"id" => [presentation]}, Keyword.put(opts, :resolve_status, false))
  end

  describe ":key_binding_algs" do
    defp es384_presentation do
      {issuer_pem, issuer_jwk} = keypair()
      {holder_pem, holder_jwk} = keypair({:ec, "P-384"})
      now = 1_700_000_000

      vc =
        SdJwtVc.issue([iss: "https://issuer.example", vct: "identity", pem: issuer_pem],
          claims: %{"given_name" => "Alice"},
          cnf: %{"jwk" => holder_jwk},
          iat: now
        )

      kb =
        JWS.sign_compact(holder_pem, %{"alg" => "ES384", "typ" => "kb+jwt"}, %{
          "nonce" => "nonce-1",
          "aud" => "client-1",
          "iat" => now,
          "sd_hash" => hash(vc)
        })

      %{presentation: vc <> kb, issuer_jwk: issuer_jwk, now: now}
    end

    defp verify_es384(extra) do
      ctx = es384_presentation()

      VpToken.verify(
        %{"id" => [ctx.presentation]},
        [nonce: "nonce-1", audience: "client-1", issuer_jwks: ctx.issuer_jwk, now: ctx.now] ++ extra
      )
    end

    test "limits the key-binding JWT algorithm" do
      assert {:ok, _} = verify_es384([])
      assert {:error, _} = verify_es384(key_binding_algs: ["ES256"])
      assert {:ok, _} = verify_es384(key_binding_algs: ["ES256", "ES384"])
    end
  end
end
