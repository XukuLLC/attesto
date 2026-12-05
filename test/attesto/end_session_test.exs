defmodule Attesto.EndSessionTest do
  @moduledoc false
  use ExUnit.Case, async: false

  alias Attesto.EndSession
  alias Attesto.IDToken
  alias Attesto.Test.Factory

  @client_id "client-abc"
  @subject "usr_end_user_1"
  @sid "sess-123"

  setup do
    pem = Factory.rsa_pem()
    config = Factory.config(pem)
    {:ok, hint} = IDToken.mint(config, @subject, @client_id, sid: @sid)
    {:ok, config: config, hint: hint}
  end

  describe "require_typ" do
    defp hint_with_type(config, typ) do
      header = if typ == :absent, do: %{"alg" => "RS256"}, else: %{"alg" => "RS256", "typ" => typ}
      now = System.system_time(:second)
      claims = %{"iss" => config.issuer, "sub" => @subject, "aud" => @client_id, "iat" => now, "exp" => now + 300}

      config.keystore.signing_pem()
      |> JOSE.JWK.from_pem()
      |> JOSE.JWS.sign(JSON.encode!(claims), header)
      |> JOSE.JWS.compact()
      |> elem(1)
    end

    test "missing type remains optional and can be required or discarded", %{config: config} do
      params = %{
        "id_token_hint" => hint_with_type(config, :absent),
        "post_logout_redirect_uri" => "https://rp.example/after",
        "state" => "secret"
      }

      assert {:ok, _} = EndSession.parse(config, params)
      assert {:error, :invalid_id_token_hint} = EndSession.parse(config, params, require_typ: true)
      assert {:ok, discarded} = EndSession.parse(config, params, require_typ: true, on_invalid_hint: :discard)
      assert discarded.id_token_hint == :invalid
      assert discarded.post_logout_redirect_uri == nil
      assert discarded.state == nil
      assert {:ok, %{id_token_hint: :absent}} = EndSession.parse(config, %{}, require_typ: true)
    end

    test "accepts JWT media types case-insensitively and rejects other types", %{config: config} do
      for typ <- ["JWT", "jwt", "jWt", "application/jwt", "Application/JWT"], required <- [true, false] do
        assert {:ok, _} =
                 EndSession.parse(config, %{"id_token_hint" => hint_with_type(config, typ)}, require_typ: required)
      end

      for typ <- [nil, "at+jwt", "logout+jwt", "", 42], required <- [true, false] do
        assert {:error, :invalid_id_token_hint} =
                 EndSession.parse(config, %{"id_token_hint" => hint_with_type(config, typ)}, require_typ: required)
      end
    end

    test "validates the option even without a hint", %{config: config} do
      for value <- [nil, "true", 1] do
        assert_raise ArgumentError, ~r/:require_typ must be true or false/, fn ->
          EndSession.parse(config, %{}, require_typ: value)
        end
      end
    end
  end

  describe "parse/2 with id_token_hint" do
    test "extracts client_id, subject and sid from a valid hint", %{config: config, hint: hint} do
      assert {:ok, request} = EndSession.parse(config, %{"id_token_hint" => hint})
      assert request.client_id == @client_id
      assert request.subject == @subject
      assert request.sid == @sid
    end

    test "tolerates an expired hint (RP-Initiated Logout §2)", %{config: config} do
      # iat/exp in the past; verify_logout_hint must still accept it.
      past = 1_500_000_000
      {:ok, expired} = IDToken.mint(config, @subject, @client_id, sid: @sid, now: past)
      assert {:ok, request} = EndSession.parse(config, %{"id_token_hint" => expired})
      assert request.client_id == @client_id
      assert request.sid == @sid
    end

    test "a tampered hint is :invalid_id_token_hint", %{config: config, hint: hint} do
      tampered = hint <> "x"
      assert {:error, :invalid_id_token_hint} = EndSession.parse(config, %{"id_token_hint" => hint <> "garbage"})
      # also a structurally-broken token
      assert {:error, :invalid_id_token_hint} = EndSession.parse(config, %{"id_token_hint" => "not.a.jwt"})
      _ = tampered
    end

    test "on_invalid_hint: :discard keeps nothing that came with a failed hint", %{config: config, hint: hint} do
      params = %{
        "id_token_hint" => hint <> "garbage",
        "client_id" => @client_id,
        "post_logout_redirect_uri" => "https://rp.example/after",
        "state" => "xyz",
        "ui_locales" => "fr"
      }

      assert {:error, :invalid_id_token_hint} = EndSession.parse(config, params, on_invalid_hint: :reject)
      assert {:ok, request} = EndSession.parse(config, params, on_invalid_hint: :discard)

      assert %EndSession{
               id_token_hint: :invalid,
               client_id: nil,
               subject: nil,
               sid: nil,
               post_logout_redirect_uri: nil,
               state: nil,
               ui_locales: "fr"
             } = request

      assert {:ok, :no_redirect} = EndSession.confirm_redirect(request, ["https://rp.example/after"])
    end

    test "reports whether a hint was verified or absent", %{config: config, hint: hint} do
      assert {:ok, %EndSession{id_token_hint: :verified}} = EndSession.parse(config, %{"id_token_hint" => hint})
      assert {:ok, %EndSession{id_token_hint: :absent}} = EndSession.parse(config, %{"client_id" => @client_id})

      assert {:ok, %EndSession{id_token_hint: :absent}} =
               EndSession.parse(config, %{"client_id" => @client_id}, on_invalid_hint: :discard)
    end

    test "a present non-string hint is :invalid_id_token_hint", %{config: config} do
      for invalid <- [false, 123, %{}] do
        assert {:error, :invalid_id_token_hint} = EndSession.parse(config, %{"id_token_hint" => invalid})
      end
    end

    test "a client_id param disagreeing with the hint aud is :client_id_mismatch", %{config: config, hint: hint} do
      assert {:error, :client_id_mismatch} =
               EndSession.parse(config, %{"id_token_hint" => hint, "client_id" => "other-client"})
    end

    test "a client_id param matching the hint aud is accepted", %{config: config, hint: hint} do
      assert {:ok, request} = EndSession.parse(config, %{"id_token_hint" => hint, "client_id" => @client_id})
      assert request.client_id == @client_id
    end

    test "verifies id_token_hint against config.keystore when access_token_keystore is separate" do
      general_pem = Factory.rsa_pem()
      access_pem = Factory.ec_pem()
      Application.put_env(:attesto, Factory.ForeignKeystore, signing_pem: access_pem)
      on_exit(fn -> Application.delete_env(:attesto, Factory.ForeignKeystore) end)

      split_config = Factory.config(general_pem, access_token_keystore: Factory.ForeignKeystore)
      {:ok, split_hint} = IDToken.mint(split_config, @subject, @client_id, sid: @sid)

      assert {:ok, request} = EndSession.parse(split_config, %{"id_token_hint" => split_hint})
      assert request.id_token_hint == :verified
      assert request.client_id == @client_id
      assert request.subject == @subject
      assert request.sid == @sid

      # A hint signed by the separate access_token_keystore is rejected.
      access_only_config = %{split_config | keystore: Factory.ForeignKeystore}
      {:ok, wrong_hint} = IDToken.mint(access_only_config, @subject, @client_id, sid: @sid)
      assert {:error, :invalid_id_token_hint} = EndSession.parse(split_config, %{"id_token_hint" => wrong_hint})
    end
  end

  describe "parse/2 without id_token_hint" do
    test "uses the client_id param and leaves session ids nil", %{config: config} do
      assert {:ok, request} =
               EndSession.parse(config, %{
                 "client_id" => @client_id,
                 "post_logout_redirect_uri" => "https://rp.example/after",
                 "state" => "xyz"
               })

      assert request.client_id == @client_id
      assert request.subject == nil
      assert request.sid == nil
      assert request.post_logout_redirect_uri == "https://rp.example/after"
      assert request.state == "xyz"
    end

    test "no hint and no client_id leaves client_id nil", %{config: config} do
      assert {:ok, request} = EndSession.parse(config, %{})
      assert request.client_id == nil
    end
  end

  describe "confirm_redirect/2" do
    test "no requested uri yields :no_redirect", %{config: config} do
      {:ok, request} = EndSession.parse(config, %{"client_id" => @client_id})
      assert {:ok, :no_redirect} = EndSession.confirm_redirect(request, ["https://rp.example/after"])
    end

    test "an exactly-registered uri is honoured and state is appended", %{config: config} do
      {:ok, request} =
        EndSession.parse(config, %{
          "client_id" => @client_id,
          "post_logout_redirect_uri" => "https://rp.example/after",
          "state" => "xyz"
        })

      assert {:ok, url} = EndSession.confirm_redirect(request, ["https://rp.example/after"])
      assert url == "https://rp.example/after?state=xyz"
    end

    test "an unregistered uri is refused (no open redirect)", %{config: config} do
      {:ok, request} =
        EndSession.parse(config, %{
          "client_id" => @client_id,
          "post_logout_redirect_uri" => "https://evil.example/steal"
        })

      assert {:error, :invalid_post_logout_redirect_uri} =
               EndSession.confirm_redirect(request, ["https://rp.example/after"])
    end

    test "a requested uri with an empty registered list is refused", %{config: config} do
      {:ok, request} =
        EndSession.parse(config, %{"post_logout_redirect_uri" => "https://rp.example/after"})

      assert {:error, :invalid_post_logout_redirect_uri} = EndSession.confirm_redirect(request, [])
    end

    test "a requested uri is refused when the RP could not be identified", %{config: config} do
      registered = "https://rp.example/after"
      {:ok, request} = EndSession.parse(config, %{"post_logout_redirect_uri" => registered})

      assert {:error, :invalid_post_logout_redirect_uri} =
               EndSession.confirm_redirect(request, [registered])
    end

    test "state merges into an existing query on the registered uri", %{config: config} do
      registered = "https://rp.example/after?theme=dark"

      {:ok, request} =
        EndSession.parse(config, %{
          "client_id" => @client_id,
          "post_logout_redirect_uri" => registered,
          "state" => "xyz"
        })

      assert {:ok, url} = EndSession.confirm_redirect(request, [registered])
      assert url =~ "theme=dark"
      assert url =~ "state=xyz"
    end

    test "state append preserves repeated registered query parameters", %{config: config} do
      registered = "https://rp.example/after?a=1&a=2"

      {:ok, request} =
        EndSession.parse(config, %{
          "client_id" => @client_id,
          "post_logout_redirect_uri" => registered,
          "state" => "x y"
        })

      assert {:ok, "https://rp.example/after?a=1&a=2&state=x+y"} =
               EndSession.confirm_redirect(request, [registered])
    end

    test "a registered state is replaced, not duplicated", %{config: config} do
      registered = "https://rp.example/after?state=static&theme=dark"

      {:ok, request} =
        EndSession.parse(config, %{
          "client_id" => @client_id,
          "post_logout_redirect_uri" => registered,
          "state" => "xyz"
        })

      assert {:ok, "https://rp.example/after?theme=dark&state=xyz"} =
               EndSession.confirm_redirect(request, [registered])
    end

    test "rejects an unknown :on_invalid_hint option even without an id_token_hint", %{config: config} do
      assert_raise ArgumentError, ~r/:on_invalid_hint/, fn ->
        EndSession.parse(config, %{}, on_invalid_hint: :ignore)
      end
    end
  end
end
