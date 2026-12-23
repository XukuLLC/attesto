defmodule Attesto.Plug.OAuthErrorTest do
  @moduledoc false
  # Exercises the wire shape of the RFC 6750 / RFC 9449 error responses the
  # Attesto plugs render. Pure conn manipulation, no keystore or app env, so
  # the module is async-safe.
  use ExUnit.Case, async: true

  import Plug.Test

  alias Attesto.Plug.OAuthError

  defp www_authenticate(conn) do
    [value] = Plug.Conn.get_resp_header(conn, "www-authenticate")
    value
  end

  describe ":challenge_scopes" do
    test "an empty list leaves the uncredentialed challenge bare" do
      conn = OAuthError.missing_credentials(conn(:get, "/mcp"), challenge_scopes: [])
      assert www_authenticate(conn) == "Bearer"
    end

    test "invalid callback results are omitted as for resource metadata" do
      for result <- [nil, "documents.read", ["documents.read", "a b"], ["documents.read" | :invalid]] do
        callback = fn _conn -> result end

        conn =
          conn(:get, "/mcp")
          |> OAuthError.missing_credentials(challenge_scopes: callback, resource_metadata: callback)

        assert conn.status == 401
        assert www_authenticate(conn) == "Bearer"
      end
    end

    test "callback exceptions propagate as for resource metadata" do
      for opt <- [:challenge_scopes, :resource_metadata] do
        assert_raise RuntimeError, "callback failed", fn ->
          OAuthError.missing_credentials(conn(:get, "/mcp"), [{opt, fn _conn -> raise "callback failed" end}])
        end
      end
    end

    test "the custom challenge hook receives no configured scope" do
      response =
        OAuthError.unauthorized(conn(:get, "/mcp"), :bearer, "invalid_token",
          challenge_scopes: fn _conn -> flunk("overridden scope callback ran") end,
          www_authenticate: fn conn, challenge ->
            assert challenge == ~s(Bearer error="invalid_token")
            Plug.Conn.put_resp_header(conn, "www-authenticate", "Custom realm=api")
          end
        )

      assert www_authenticate(response) == "Custom realm=api"
    end

    test "insufficient_scope uses the operation scopes and resource metadata" do
      response =
        OAuthError.insufficient_scope(conn(:get, "/mcp"), ["documents.write"], :dpop,
          challenge_scopes: fn _conn -> flunk("scope callback ran on 403") end,
          resource_metadata: "https://api.example/.well-known/oauth-protected-resource"
        )

      assert response.status == 403

      assert www_authenticate(response) ==
               ~s(DPoP error="insufficient_scope", error_description="requires scope: documents.write", ) <>
                 ~s(scope="documents.write", resource_metadata="https://api.example/.well-known/oauth-protected-resource")
    end
  end

  describe "unauthorized/4" do
    test "Bearer challenge: 401, names the scheme, carries error, halts, JSON body" do
      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.unauthorized(:bearer, "invalid_token")

      assert conn.status == 401
      assert conn.halted

      challenge = www_authenticate(conn)
      assert String.starts_with?(challenge, "Bearer ")
      assert challenge =~ ~s(error="invalid_token")

      body = JSON.decode!(conn.resp_body)
      assert body["error"] == "invalid_token"
    end

    test "DPoP scheme is named in the challenge" do
      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.unauthorized(:dpop, "invalid_dpop_proof")

      challenge = www_authenticate(conn)
      assert String.starts_with?(challenge, "DPoP ")
      assert challenge =~ ~s(error="invalid_dpop_proof")
    end

    test "DPoP challenges advertise the accepted proof algorithms" do
      algs = ["ES256", "PS256", "ML-DSA-65"]

      responses = [
        OAuthError.missing_credentials(conn(:get, "/mcp"), :dpop, dpop_algs: algs),
        OAuthError.unauthorized(conn(:get, "/mcp"), :dpop, "invalid_dpop_proof", dpop_algs: algs),
        OAuthError.insufficient_user_authentication(
          conn(:get, "/mcp"),
          :dpop,
          %{acr_values: "phr"},
          dpop_algs: algs
        ),
        OAuthError.insufficient_scope(conn(:get, "/mcp"), ["documents.read"], :dpop, dpop_algs: algs)
      ]

      for response <- responses do
        assert www_authenticate(response) =~ ~s(algs="ES256 PS256 ML-DSA-65")
      end

      bearer =
        OAuthError.unauthorized(conn(:get, "/mcp"), :bearer, "invalid_token", dpop_algs: algs)

      refute www_authenticate(bearer) =~ "algs="
    end

    test "a downstream DPoP challenge can use algorithms retained on the connection" do
      conn =
        conn(:get, "/mcp")
        |> Plug.Conn.put_private(:attesto_dpop_algs, ["ES256", "PS256"])
        |> OAuthError.insufficient_scope(["documents.read"], :dpop)

      assert www_authenticate(conn) =~ ~s(algs="ES256 PS256")
    end

    test ":description is echoed into the challenge and the JSON body" do
      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.unauthorized(:bearer, "invalid_token", description: "token expired")

      assert www_authenticate(conn) =~ ~s(error_description="token expired")
      assert JSON.decode!(conn.resp_body)["error_description"] == "token expired"
    end

    test ":dpop_nonce sets a DPoP-Nonce response header (RFC 9449 §8)" do
      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.unauthorized(:dpop, "use_dpop_nonce", dpop_nonce: "nonce-abc")

      assert conn.status == 401
      assert ["nonce-abc"] = Plug.Conn.get_resp_header(conn, "dpop-nonce")
      assert www_authenticate(conn) =~ ~s(error="use_dpop_nonce")
    end

    test "without :dpop_nonce no DPoP-Nonce header is set" do
      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.unauthorized(:bearer, "invalid_token")

      assert [] == Plug.Conn.get_resp_header(conn, "dpop-nonce")
    end

    test ":resource_metadata is advertised as a quoted auth-param (RFC 9728 §5.1)" do
      url = "https://api.example.com/.well-known/oauth-protected-resource"

      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.unauthorized(:bearer, "invalid_token", resource_metadata: url)

      assert www_authenticate(conn) =~ ~s(resource_metadata="#{url}")
    end

    test "without :resource_metadata no resource_metadata auth-param is emitted" do
      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.unauthorized(:bearer, "invalid_token")

      refute www_authenticate(conn) =~ "resource_metadata"
    end

    test "a non-https / malformed :resource_metadata is dropped (RFC 9728 §1.2)" do
      # The pointer must be an https metadata URL; a bad value is omitted rather
      # than rendered into an unusable challenge.
      for bad <- [
            "",
            "http://api.example/x",
            "https://api.example/%ZZ",
            "https://user:password@api.example/x",
            "not-a-url",
            123
          ] do
        conn =
          conn(:get, "https://api.example.com/x")
          |> OAuthError.unauthorized(:bearer, "invalid_token", resource_metadata: bad)

        refute www_authenticate(conn) =~ "resource_metadata",
               "expected no resource_metadata for #{inspect(bad)}"
      end
    end
  end

  describe "insufficient_scope/2" do
    test "403, insufficient_scope error, scope auth-param naming the required scopes" do
      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.insufficient_scope(["documents.read", "positions.read"])

      assert conn.status == 403
      assert conn.halted

      challenge = www_authenticate(conn)
      assert String.starts_with?(challenge, "Bearer ")
      assert challenge =~ ~s(error="insufficient_scope")
      assert challenge =~ ~s(scope="documents.read positions.read")

      assert JSON.decode!(conn.resp_body)["error"] == "insufficient_scope"
    end

    test "defaults to the Bearer scheme but accepts DPoP" do
      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.insufficient_scope(["documents.read"], :dpop)

      assert String.starts_with?(www_authenticate(conn), "DPoP ")
    end

    test ":resource_metadata is advertised on the 403 challenge (RFC 9728 §5.1)" do
      url = "https://api.example.com/.well-known/oauth-protected-resource"

      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.insufficient_scope(["documents.read"], :bearer, resource_metadata: url)

      assert www_authenticate(conn) =~ ~s(resource_metadata="#{url}")
    end

    test "without :resource_metadata the 403 challenge omits the auth-param" do
      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.insufficient_scope(["documents.read"])

      refute www_authenticate(conn) =~ "resource_metadata"
    end

    test "default 403 sets the no-store cache headers and the error_description body" do
      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.insufficient_scope(["documents.read"])

      assert ["no-store"] == Plug.Conn.get_resp_header(conn, "cache-control")
      assert ["no-cache"] == Plug.Conn.get_resp_header(conn, "pragma")

      body = JSON.decode!(conn.resp_body)
      assert body["error"] == "insufficient_scope"
      assert body["error_description"] == "requires scope: documents.read"
    end

    test ":no_store hook is honored on the 403 path" do
      no_store = fn conn -> Plug.Conn.put_resp_header(conn, "x-no-store", "host") end

      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.insufficient_scope(["documents.read"], :bearer, no_store: no_store)

      assert ["host"] == Plug.Conn.get_resp_header(conn, "x-no-store")
      # The host hook replaced core's default no-store path entirely: core's
      # `pragma: no-cache` (which nothing else sets) is absent.
      assert [] == Plug.Conn.get_resp_header(conn, "pragma")
    end

    test ":www_authenticate hook receives core's 403 challenge and can rewrite it" do
      # Mirrors the MCP resource server: a per-conn closure injects the RFC 9728
      # resource_metadata pointer onto the scope-rejection challenge.
      inject = fn conn, challenge ->
        Plug.Conn.put_resp_header(
          conn,
          "www-authenticate",
          challenge <> ~s(, resource_metadata="https://rs.example/.well-known/oauth-protected-resource")
        )
      end

      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.insufficient_scope(["documents.read"], :bearer, www_authenticate: inject)

      challenge = www_authenticate(conn)
      assert challenge =~ ~s(error="insufficient_scope")
      assert challenge =~ ~s(scope="documents.read")
      assert challenge =~ ~s(resource_metadata="https://rs.example/.well-known/oauth-protected-resource")
    end

    test ":send_error hook overrides the 403 response envelope" do
      send_error = fn conn, status, body ->
        conn
        |> Plug.Conn.put_resp_content_type("application/problem+json")
        |> Plug.Conn.send_resp(status, JSON.encode!(Map.put(body, "host_rendered", true)))
        |> Plug.Conn.halt()
      end

      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.insufficient_scope(["documents.read"], :bearer, send_error: send_error)

      assert conn.status == 403
      assert conn.halted

      assert ["application/problem+json; charset=utf-8"] ==
               Plug.Conn.get_resp_header(conn, "content-type")

      body = JSON.decode!(conn.resp_body)
      assert body["error"] == "insufficient_scope"
      assert body["error_description"] == "requires scope: documents.read"
      assert body["host_rendered"] == true
    end

    test "every refusal is halted when the :send_error hook sends without halting" do
      send_error = fn conn, status, body -> Plug.Conn.send_resp(conn, status, JSON.encode!(body)) end
      opts = [send_error: send_error]
      base = conn(:get, "https://api.example.com/x")

      refusals = [
        OAuthError.missing_credentials(base, opts),
        OAuthError.unauthorized(base, :bearer, "invalid_token", opts),
        OAuthError.insufficient_user_authentication(base, :bearer, %{acr_values: "urn:acr:2fa"}, opts),
        OAuthError.insufficient_scope(base, ["documents.read"], :bearer, opts),
        OAuthError.temporarily_unavailable(base, opts)
      ]

      for refused <- refusals do
        assert refused.state == :sent
        assert refused.halted
      end
    end

    test "a refusal is halted when an MFA :send_error hook returns the connection unsent" do
      defmodule UnsentTransport do
        @moduledoc false
        def render(conn, _status, _body), do: conn
        def render(conn, _status, _body, :extra), do: conn
      end

      base = conn(:get, "https://api.example.com/x")

      for hook <- [{UnsentTransport, :render}, {UnsentTransport, :render, [:extra]}] do
        refused = OAuthError.insufficient_scope(base, ["documents.read"], :bearer, send_error: hook)
        assert refused.halted
      end
    end

    test "a :send_error hook that returns something other than a connection raises" do
      assert_raise ArgumentError, ~r/must return a Plug.Conn/, fn ->
        OAuthError.insufficient_scope(conn(:get, "https://api.example.com/x"), ["documents.read"], :bearer,
          send_error: fn _conn, _status, _body -> :ok end
        )
      end
    end

    test "all three transport hooks compose on one 403 (full delegation shape)" do
      parent = self()

      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.insufficient_scope(["documents.read"], :dpop,
          no_store: fn c ->
            send(parent, :no_store)
            c
          end,
          www_authenticate: fn c, challenge ->
            send(parent, {:wa, challenge})
            c
          end,
          send_error: fn c, status, body ->
            send(parent, {:se, status, body})
            Plug.Conn.halt(c)
          end
        )

      assert conn.halted
      assert_received :no_store
      assert_received {:wa, challenge}
      assert String.starts_with?(challenge, "DPoP ")
      assert_received {:se, 403, %{"error" => "insufficient_scope"}}
    end

    test "a non-https resource_metadata is dropped on the 403 path (RFC 9728 §3)" do
      # RFC 9728 requires an https metadata pointer; an http (incl. loopback) or
      # malformed value is omitted rather than advertised. A host that needs an
      # http loopback pointer in dev supplies the whole challenge via the
      # `:www_authenticate` hook instead.
      for bad <- [
            "http://localhost:9000/.well-known/oauth-protected-resource",
            "http://api.example.com/.well-known/oauth-protected-resource",
            "not-a-url"
          ] do
        conn =
          conn(:get, "https://api.example.com/x")
          |> OAuthError.insufficient_scope(["documents.read"], :bearer, resource_metadata: bad)

        refute www_authenticate(conn) =~ "resource_metadata",
               "expected no resource_metadata for #{inspect(bad)}"
      end
    end
  end

  describe "temporarily_unavailable/2" do
    test "returns a generic no-store 503 without an authentication challenge" do
      conn =
        conn(:get, "https://api.example.com/x")
        |> OAuthError.temporarily_unavailable(description: "must not leak")

      assert conn.status == 503
      assert conn.halted
      assert JSON.decode!(conn.resp_body) == %{"error" => "temporarily_unavailable"}
      assert [] == Plug.Conn.get_resp_header(conn, "www-authenticate")
      assert ["no-store"] == Plug.Conn.get_resp_header(conn, "cache-control")
    end
  end
end
