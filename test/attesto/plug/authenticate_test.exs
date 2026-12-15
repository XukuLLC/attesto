defmodule Attesto.Plug.AuthenticateTest do
  @moduledoc false
  # End-to-end plug tests: mint a real access token over Factory.config and
  # present it through the Authenticate plug, with the DPoP and mTLS
  # sender-constraint variants. Factory.config/2 installs a signing PEM into
  # the Attesto.Keystore.Static singleton via the global :attesto app env, so
  # the module runs serially.
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog
  import Plug.Test

  alias Attesto.DPoP
  alias Attesto.MLDSA
  alias Attesto.Plug.Authenticate
  alias Attesto.Plug.OAuthError
  alias Attesto.Plug.ProtectResource
  alias Attesto.Plug.RequireScopes
  alias Attesto.Plug.ResourceAuthenticate
  alias Attesto.Plug.ResourceScopes
  alias Attesto.Test.Factory
  alias Attesto.Test.MldsaFixtures
  alias Attesto.Token

  @uri "https://api.example.com/x"
  @mldsa65_skip_reason if(not MLDSA.supported?("ML-DSA-65") and not MldsaFixtures.require_mldsa?(),
                         do: "requires OTP with ML-DSA-65 support",
                         else: false
                       )

  defmodule ErrorTransport do
    @moduledoc false

    def send_error(conn, status, body) do
      conn
      |> Plug.Conn.put_resp_content_type("application/vnd.attesto-test+json")
      |> Plug.Conn.send_resp(status, JSON.encode!(%{"wrapped" => body}))
      |> Plug.Conn.halt()
    end
  end

  def config_callback(config), do: config

  def verify_callback(config, token, verify_opts, owner) do
    send(owner, {:custom_verify, config, token, verify_opts})
    {:ok, %{"sub" => "remote-subject", "scope" => "documents.read"}}
  end

  def verify_result_callback(_config, _token, _verify_opts, result), do: result

  def metadata_callback(conn, suffix), do: "https://#{conn.host}/.well-known/oauth-protected-resource#{suffix}"

  def challenge_scopes_callback(%Plug.Conn{request_path: "/x"}, scopes), do: scopes

  setup do
    pem = Factory.rsa_pem()
    {:ok, config: Factory.config(pem), pem: pem}
  end

  defp client_principal(overrides \\ %{}) do
    Map.merge(
      %{kind: "client", sub: "oc_abc123", scopes: ["documents.read"], claims: %{"client_id" => "oc_abc123"}},
      overrides
    )
  end

  defp request(headers) do
    Enum.reduce(headers, conn(:get, @uri), fn {k, v}, conn ->
      Plug.Conn.put_req_header(conn, k, v)
    end)
  end

  defp form_post(params) do
    :post
    |> conn(@uri, params)
    |> Plug.Conn.put_req_header("content-type", "application/x-www-form-urlencoded")
  end

  # A real DER-encoded self-signed X.509 root cert (OTP >= 24).
  defp cert_der(name \\ "cn=attesto-plug-test") do
    %{cert: der} = :public_key.pkix_test_root_cert(String.to_charlist(name), [])
    der
  end

  describe "RFC 6750 challenge scopes" do
    test "every authentication refusal advertises the configured scopes" do
      bearer = [{"authorization", "Bearer opaque"}]

      cases = [
        {[], [missing_credentials_challenge: :bare_bearer], "Bearer", nil},
        {[], [], "Bearer", "invalid_token"},
        {[{"authorization", "unsupported"}], [], "Bearer", "invalid_token"},
        {bearer, [], "Bearer", "invalid_token"},
        {bearer, [cert_der: fn _conn -> :invalid end], "Bearer", "invalid_token"},
        {[{"authorization", "DPoP opaque"}], [], "DPoP", "invalid_dpop_proof"},
        {bearer, [step_up: [acr_values: ["phr"]], verify: fn _, _, _ -> {:ok, %{"acr" => "pwd"}} end], "Bearer",
         "insufficient_user_authentication"}
      ]

      scopes = ["documents.read", "documents.write"]

      for {headers, extra, scheme, error} <- cases,
          spec <- [scopes, {__MODULE__, :challenge_scopes_callback, [scopes]}] do
        opts =
          Keyword.merge(
            [config: :remote, verify: fn _, _, _ -> {:error, :rejected} end, challenge_scopes: spec],
            extra
          )

        response = headers |> request() |> Authenticate.call(Authenticate.init(opts))

        assert response.status == 401
        assert [challenge] = Plug.Conn.get_resp_header(response, "www-authenticate")
        assert String.starts_with?(challenge, scheme <> " ")
        assert length(Regex.scan(~r/\bscope=/, challenge)) == 1
        assert challenge =~ ~s(scope="documents.read documents.write")

        if error, do: assert(challenge =~ ~s(error="#{error}")), else: refute(challenge =~ "error=")
      end
    end

    test "resource and scope boundaries advertise scopes on independent 401 paths" do
      resource_opts = [config: :remote, resource_audience: @uri, challenge_scopes: ["documents.read"]]
      scope_opts = [scopes: ["documents.write"], challenge_scopes: ["documents.read"]]

      for spec <- [["documents.read"], fn _conn -> ["documents.read"] end] do
        resource_opts = Keyword.put(resource_opts, :challenge_scopes, spec)
        scope_opts = Keyword.put(scope_opts, :challenge_scopes, spec)

        blocked_host =
          ResourceAuthenticate.init(resource_opts ++ [allow_dynamic_origin: true, allowed_hosts: ["allowed.example"]])

        principal_rejected =
          ResourceAuthenticate.init(
            resource_opts ++ [verify: fn _, _, _ -> {:ok, %{}} end, principal: fn _, _ -> {:error, :rejected} end]
          )

        responses = [
          ResourceAuthenticate.call(request([]), blocked_host),
          ResourceAuthenticate.call(request([{"authorization", "Bearer opaque"}]), principal_rejected),
          RequireScopes.call(request([]), RequireScopes.init(scope_opts)),
          ResourceScopes.call(request([]), ResourceScopes.init(scope_opts)),
          ProtectResource.authorize(request([]), ProtectResource.prepare(resource_opts), ["documents.write"])
        ]

        for response <- responses do
          assert response.status == 401
          assert [challenge] = Plug.Conn.get_resp_header(response, "www-authenticate")
          assert challenge =~ ~s(scope="documents.read")
        end
      end
    end

    test "a DPoP-only resource pre-auth refusal preserves the DPoP challenge and algorithm list" do
      parent = self()

      opts =
        ResourceAuthenticate.init(
          config: :remote,
          resource_audience: @uri,
          allow_dynamic_origin: true,
          allowed_hosts: ["allowed.example"],
          dpop_bound_access_tokens_required: true,
          dpop_replay_unprotected_acknowledged?: true,
          www_authenticate: fn conn, challenge ->
            send(parent, {:challenge, challenge})
            Plug.Conn.put_resp_header(conn, "www-authenticate", challenge)
          end
        )

      response = ResourceAuthenticate.call(request([]), opts)

      assert_receive {:challenge, challenge}
      assert String.starts_with?(challenge, "DPoP ")
      assert challenge =~ ~s(algs="#{Enum.join(DPoP.allowed_algs(), " ")}")
      assert response.status == 401
    end

    test "invalid static challenge scopes raise at initialization" do
      for scopes <- [[""], ["a b"], ["a\r\nb"], [~s(a"b)], ["a\\b"], ["café"], [123], ["a" | "b"]] do
        assert_raise ArgumentError, ~r/:challenge_scopes/, fn ->
          ResourceAuthenticate.init(config: :remote, resource_audience: @uri, challenge_scopes: scopes)
        end
      end
    end

    test "a downstream 400 and a verifier 503 have no authentication challenge" do
      token_request = request([{"authorization", "Bearer opaque"}])
      challenge_scopes = fn _conn -> flunk("scope callback ran outside a 401 challenge") end

      opts =
        ResourceAuthenticate.init(
          config: :remote,
          resource_audience: @uri,
          verify: fn _, _, _ -> {:ok, %{}} end,
          challenge_scopes: challenge_scopes
        )

      accepted = ResourceAuthenticate.call(token_request, opts)
      refute accepted.halted
      bad_request = Plug.Conn.send_resp(accepted, 400, "bad request")
      assert [] == Plug.Conn.get_resp_header(bad_request, "www-authenticate")

      outage_opts = Keyword.put(opts, :verify, fn _, _, _ -> {:error, {:temporarily_unavailable, :outage}} end)
      outage = ResourceAuthenticate.call(token_request, outage_opts)
      assert outage.status == 503
      assert [] == Plug.Conn.get_resp_header(outage, "www-authenticate")
    end
  end

  describe "Bearer access token" do
    test "a valid Bearer token authenticates and assigns the claims", %{config: config} do
      {:ok, %{access_token: token}} = Token.mint(config, client_principal())

      conn =
        [{"authorization", "Bearer " <> token}]
        |> request()
        |> Authenticate.call(Authenticate.init(config: config))

      refute conn.halted
      claims = conn.assigns.attesto_claims
      assert claims["sub"] == "oc_abc123"
      assert claims["principal_kind"] == "client"
    end

    test "honours a config function and a custom :claims_key", %{config: config} do
      {:ok, %{access_token: token}} = Token.mint(config, client_principal())

      conn =
        [{"authorization", "Bearer " <> token}]
        |> request()
        |> Authenticate.call(Authenticate.init(config: fn -> config end, claims_key: :who))

      refute conn.halted
      assert conn.assigns.who["sub"] == "oc_abc123"
    end

    test "honours an MFA config callback", %{config: config} do
      {:ok, %{access_token: token}} = Token.mint(config, client_principal())

      conn =
        [{"authorization", "Bearer " <> token}]
        |> request()
        |> Authenticate.call(Authenticate.init(config: {__MODULE__, :config_callback, [config]}))

      refute conn.halted
      assert conn.assigns.attesto_claims["sub"] == "oc_abc123"
    end

    test "an alternate verifier reuses the HTTP pipeline and receives binding opts" do
      owner = self()

      conn =
        [{"authorization", "Bearer remote-token"}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: :remote_issuer,
            verify: {__MODULE__, :verify_callback, [owner]},
            trusted_audiences: ["https://api.example.com"]
          )
        )

      refute conn.halted
      assert conn.assigns.attesto_claims["sub"] == "remote-subject"

      assert_received {:custom_verify, :remote_issuer, "remote-token", verify_opts}
      assert verify_opts[:dpop_jkt] == nil
      assert verify_opts[:mtls_cert_thumbprint] == nil
      assert verify_opts[:trusted_audiences] == ["https://api.example.com"]
    end

    test "an alternate verifier must return a plain claims map" do
      for invalid_claims <- [nil, [], %URI{scheme: "https"}] do
        assert_raise ArgumentError, ~r/plain map/, fn ->
          [{"authorization", "Bearer remote-token"}]
          |> request()
          |> Authenticate.call(
            Authenticate.init(
              config: :remote_issuer,
              verify: {__MODULE__, :verify_result_callback, [{:ok, invalid_claims}]}
            )
          )
        end
      end
    end

    test "an alternate verifier cannot skip DPoP confirmation binding" do
      conn =
        [{"authorization", "Bearer remote-token"}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: :remote_issuer,
            verify:
              {__MODULE__, :verify_result_callback,
               [
                 {:ok,
                  %{
                    "sub" => "remote-subject",
                    "cnf" => %{"jkt" => Base.url_encode64(:crypto.hash(:sha256, "remote-key"), padding: false)}
                  }}
               ]}
          )
        )

      assert conn.halted
      assert conn.status == 401
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_token"
      assert [challenge] = Plug.Conn.get_resp_header(conn, "www-authenticate")
      assert challenge =~ "dpop_proof_required"
    end

    test "an alternate verifier's nil cnf is refused instead of passing as a bearer token" do
      # JSON.decode/1 maps a JSON null to nil, so a host verifier that decodes
      # an introspection response this way hands back "cnf" => nil for a token
      # whose confirmation claim is null.
      claims = JSON.decode!(~s({"sub": "remote-subject", "cnf": null}))

      conn =
        [{"authorization", "Bearer remote-token"}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: :remote_issuer,
            verify: {__MODULE__, :verify_result_callback, [{:ok, claims}]}
          )
        )

      assert conn.halted
      assert conn.status == 401
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_token"
    end

    for scheme <- ["Bearer", "DPoP"], credential <- ["one two", "one:two", "one=two", ""] do
      @scheme scheme
      @credential credential

      test "#{@scheme} rejects malformed credential #{inspect(@credential)} before proof or verification" do
        owner = self()

        conn =
          [{"authorization", @scheme <> " " <> @credential}]
          |> request()
          |> Authenticate.call(
            Authenticate.init(config: :remote_issuer, verify: {__MODULE__, :verify_callback, [owner]})
          )

        assert conn.halted
        assert conn.status == 401

        assert %{
                 "error" => "invalid_token",
                 "error_description" => "missing or malformed Authorization header"
               } = JSON.decode!(conn.resp_body)

        refute_received {:custom_verify, _, _, _}
      end
    end

    test "Bearer and DPoP pass JWT and opaque token68 credentials to the verifier", %{config: config} do
      {:ok, %{access_token: jwt}} = Token.mint(config, client_principal())
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      owner = self()

      for scheme <- ["Bearer", "DPoP"], token <- [jwt, "Az09-._~+/=="] do
        {proof, jkt} = Factory.dpop_proof(jwk: jwk, htm: "GET", htu: @uri, ath: DPoP.compute_ath(token))

        {headers, claims} =
          case scheme do
            "Bearer" -> {[], %{}}
            "DPoP" -> {[{"dpop", proof}], %{"cnf" => %{"jkt" => jkt}}}
          end

        conn =
          [{"authorization", scheme <> " " <> token} | headers]
          |> request()
          |> Authenticate.call(
            Authenticate.init(
              config: :remote_issuer,
              origin: "https://api.example.com",
              replay_check: fn _key, _ttl -> :ok end,
              verify: fn _, credential, _ ->
                send(owner, {:verified, credential})
                {:ok, claims}
              end
            )
          )

        refute conn.halted
        assert_received {:verified, ^token}
      end
    end

    test "an alternate verifier accepts a matching DPoP confirmation binding" do
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      jkt = JOSE.JWK.thumbprint(jwk)
      token = "remote-dpop-token"
      ath = DPoP.compute_ath(token)
      {proof, ^jkt} = Factory.dpop_proof(jwk: jwk, htm: "GET", htu: @uri, ath: ath)

      conn =
        [{"authorization", "DPoP " <> token}, {"dpop", proof}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: :remote_issuer,
            origin: "https://api.example.com",
            replay_check: fn _key, _ttl -> :ok end,
            verify:
              {__MODULE__, :verify_result_callback, [{:ok, %{"sub" => "remote-subject", "cnf" => %{"jkt" => jkt}}}]}
          )
        )

      refute conn.halted
      assert conn.assigns.attesto_claims["sub"] == "remote-subject"
    end

    test "an alternate verifier accepts a matching mTLS confirmation binding" do
      der = cert_der("cn=attesto-custom-verifier")
      {:ok, thumbprint} = Attesto.MTLS.compute_thumbprint(der)

      conn =
        [{"authorization", "Bearer remote-mtls-token"}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: :remote_issuer,
            cert_der: fn _conn -> der end,
            verify:
              {__MODULE__, :verify_result_callback,
               [
                 {:ok,
                  %{
                    "sub" => "remote-subject",
                    "cnf" => %{"x5t#S256" => thumbprint}
                  }}
               ]}
          )
        )

      refute conn.halted
      assert conn.assigns.attesto_claims["sub"] == "remote-subject"
    end

    test "a structured verifier error returns a generic 401 instead of raising" do
      conn =
        [{"authorization", "Bearer remote-token"}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: :remote_issuer,
            verify: {__MODULE__, :verify_result_callback, [{:error, {:remote, :rejected}}]}
          )
        )

      assert conn.halted
      assert conn.status == 401

      assert JSON.decode!(conn.resp_body) == %{
               "error" => "invalid_token",
               "error_description" => "token verification failed"
             }
    end

    test "an alternate verifier preserves insufficient-scope semantics" do
      conn =
        [{"authorization", "Bearer remote-token"}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: :remote_issuer,
            required_scopes: ["documents.write"],
            verify: {__MODULE__, :verify_result_callback, [{:error, :insufficient_scope}]}
          )
        )

      assert conn.status == 403
      assert JSON.decode!(conn.resp_body)["error"] == "insufficient_scope"
      assert [challenge] = Plug.Conn.get_resp_header(conn, "www-authenticate")
      assert challenge =~ ~s(scope="documents.write")
    end

    test "an alternate verifier preserves issuer-key outage semantics" do
      for result <- [
            {:error, {:temporarily_unavailable, :upstream_timeout}},
            {:error, {:jwks_refresh_failed, :upstream_timeout}}
          ] do
        conn =
          [{"authorization", "Bearer remote-token"}]
          |> request()
          |> Authenticate.call(
            Authenticate.init(
              config: :remote_issuer,
              verify: {__MODULE__, :verify_result_callback, [result]}
            )
          )

        assert conn.status == 503
        assert JSON.decode!(conn.resp_body) == %{"error" => "temporarily_unavailable"}
        assert [] == Plug.Conn.get_resp_header(conn, "www-authenticate")
      end
    end

    test "rejects a resource-audienced token without an explicit trust policy", %{config: config} do
      resource = "https://resource.example/mcp"
      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), audience: resource)

      conn =
        [{"authorization", "Bearer " <> token}]
        |> request()
        |> Authenticate.call(Authenticate.init(config: config))

      assert conn.halted
      assert conn.status == 401
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_token"
    end

    test "accepts a resource-audienced token with the route's explicit trust list", %{config: config} do
      resource = "https://resource.example/mcp"
      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), audience: resource)

      conn =
        [{"authorization", "Bearer " <> token}]
        |> request()
        |> Authenticate.call(Authenticate.init(config: config, trusted_audiences: [resource]))

      refute conn.halted
      assert conn.assigns.attesto_claims["aud"] == resource
    end

    test "forwards the trusted-audience resolver to token verification", %{config: config} do
      resource = "https://resource.example/mcp"
      test_pid = self()
      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), audience: resource)

      resolver = fn claims ->
        send(test_pid, {:plug_audience_resolved, claims["client_id"]})
        [resource]
      end

      conn =
        [{"authorization", "Bearer " <> token}]
        |> request()
        |> Authenticate.call(Authenticate.init(config: config, trusted_audiences: resolver))

      refute conn.halted
      assert conn.assigns.attesto_claims["aud"] == resource
      assert_received {:plug_audience_resolved, "oc_abc123"}
    end

    test "a malformed trusted-audience policy fails closed", %{config: config} do
      resource = "https://resource.example/mcp"
      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), audience: resource)

      conn =
        [{"authorization", "Bearer " <> token}]
        |> request()
        |> Authenticate.call(Authenticate.init(config: config, trusted_audiences: []))

      assert conn.halted
      assert conn.status == 401
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_token"
    end

    test "rejects a form-body access_token by default",
         %{config: config} do
      {:ok, %{access_token: token}} = Token.mint(config, client_principal())

      conn =
        %{"access_token" => token}
        |> form_post()
        |> Authenticate.call(Authenticate.init(config: config))

      assert conn.halted
      assert conn.status == 401
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_token"
    end

    test "accepts a form-body access_token only when the body bearer method is enabled",
         %{config: config} do
      {:ok, %{access_token: token}} = Token.mint(config, client_principal())

      conn =
        %{"access_token" => token}
        |> form_post()
        |> Authenticate.call(Authenticate.init(config: config, bearer_methods: [:header, :body]))

      refute conn.halted
      assert conn.assigns.attesto_claims["sub"] == "oc_abc123"
    end

    test "accepts string bearer method names for metadata-aligned config",
         %{config: config} do
      {:ok, %{access_token: token}} = Token.mint(config, client_principal())

      conn =
        %{"access_token" => token}
        |> form_post()
        |> Authenticate.call(Authenticate.init(config: config, bearer_methods: ["header", "body"]))

      refute conn.halted
      assert conn.assigns.attesto_claims["sub"] == "oc_abc123"
    end

    test "does not accept a body access_token from a non-form request even when :body is enabled",
         %{config: config} do
      {:ok, %{access_token: token}} = Token.mint(config, client_principal())

      conn =
        :post
        |> conn(@uri, %{"access_token" => token})
        |> Plug.Conn.put_req_header("content-type", "application/json")
        |> Authenticate.call(Authenticate.init(config: config, bearer_methods: [:header, :body]))

      assert conn.halted
      assert conn.status == 401
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_token"
    end

    test "Authorization bearer still authenticates with header-only bearer methods",
         %{config: config} do
      {:ok, %{access_token: token}} = Token.mint(config, client_principal())

      conn =
        [{"authorization", "Bearer " <> token}]
        |> request()
        |> Authenticate.call(Authenticate.init(config: config, bearer_methods: [:header]))

      refute conn.halted
      assert conn.assigns.attesto_claims["sub"] == "oc_abc123"
    end

    test "Authorization bearer is rejected when the header bearer method is disabled",
         %{config: config} do
      {:ok, %{access_token: token}} = Token.mint(config, client_principal())

      conn =
        [{"authorization", "Bearer " <> token}]
        |> request()
        |> Authenticate.call(Authenticate.init(config: config, bearer_methods: [:body]))

      assert conn.halted
      assert conn.status == 401
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_token"
    end

    test "rejects unsupported bearer method configuration", %{config: config} do
      for bad <- [[], [:query], ["query"], [:header, :header], "header", nil] do
        assert_raise ArgumentError, ~r/:bearer_methods must be a non-empty list of distinct/, fn ->
          Authenticate.init(config: config, bearer_methods: bad)
        end
      end
    end

    test "accepts a host-provided fallback credential when no Authorization header is present",
         %{config: config} do
      {:ok, %{access_token: token}} = Token.mint(config, client_principal())

      conn =
        []
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: config,
            credential_from_conn: fn _conn -> {:ok, :bearer, token} end
          )
        )

      refute conn.halted
      assert conn.assigns.attesto_claims["sub"] == "oc_abc123"
    end

    test "host-provided fallback credential still authenticates with header-only bearer methods",
         %{config: config} do
      {:ok, %{access_token: token}} = Token.mint(config, client_principal())

      conn =
        %{"access_token" => "ignored"}
        |> form_post()
        |> Authenticate.call(
          Authenticate.init(
            config: config,
            bearer_methods: [:header],
            credential_from_conn: fn _conn -> {:ok, :bearer, token} end
          )
        )

      refute conn.halted
      assert conn.assigns.attesto_claims["sub"] == "oc_abc123"
    end

    test "Authorization header takes precedence over a host-provided fallback credential",
         %{config: config} do
      {:ok, %{access_token: header_token}} = Token.mint(config, client_principal())
      {:ok, %{access_token: fallback_token}} = Token.mint(config, client_principal(%{sub: "oc_other"}))

      conn =
        [{"authorization", "Bearer " <> header_token}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: config,
            credential_from_conn: fn _conn -> {:ok, :bearer, fallback_token} end
          )
        )

      refute conn.halted
      assert conn.assigns.attesto_claims["sub"] == "oc_abc123"
    end

    test "a missing Authorization header is 401 invalid_token with a Bearer challenge",
         %{config: config} do
      conn =
        []
        |> request()
        |> Authenticate.call(Authenticate.init(config: config))

      assert conn.status == 401
      assert conn.halted
      assert [challenge] = Plug.Conn.get_resp_header(conn, "www-authenticate")
      assert String.starts_with?(challenge, "Bearer ")
      assert challenge =~ ~s(error="invalid_token")
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_token"
    end

    test "uses custom error transport while preserving the challenge", %{config: config} do
      conn =
        []
        |> request()
        |> Authenticate.call(Authenticate.init(config: config, send_error: {ErrorTransport, :send_error}))

      assert conn.status == 401
      assert conn.halted
      assert [challenge] = Plug.Conn.get_resp_header(conn, "www-authenticate")
      assert String.starts_with?(challenge, "Bearer ")

      assert JSON.decode!(conn.resp_body) == %{
               "wrapped" => %{
                 "error" => "invalid_token",
                 "error_description" => "missing or malformed Authorization header"
               }
             }
    end

    test "a 401 carries the RFC 9728 resource_metadata pointer when configured", %{config: config} do
      url = "https://api.example.com/.well-known/oauth-protected-resource"

      conn =
        []
        |> request()
        |> Authenticate.call(Authenticate.init(config: config, resource_metadata: url))

      assert conn.status == 401
      [challenge] = Plug.Conn.get_resp_header(conn, "www-authenticate")
      assert challenge =~ ~s(resource_metadata="#{url}")
    end

    test "resource_metadata accepts a connection callback and MFA", %{config: config} do
      callback = {__MODULE__, :metadata_callback, ["/x"]}

      conn =
        []
        |> request()
        |> Authenticate.call(Authenticate.init(config: config, resource_metadata: callback))

      assert conn.status == 401
      [challenge] = Plug.Conn.get_resp_header(conn, "www-authenticate")

      assert challenge =~
               ~s(resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/x")
    end

    test "an HTTP resource_metadata URL requires explicit development opt-in", %{config: config} do
      url = "http://127.0.0.1:4000/.well-known/oauth-protected-resource"

      denied =
        []
        |> request()
        |> Authenticate.call(Authenticate.init(config: config, resource_metadata: url))

      [denied_challenge] = Plug.Conn.get_resp_header(denied, "www-authenticate")
      refute denied_challenge =~ "resource_metadata"

      allowed =
        []
        |> request()
        |> Authenticate.call(Authenticate.init(config: config, resource_metadata: url, allow_http: true))

      [allowed_challenge] = Plug.Conn.get_resp_header(allowed, "www-authenticate")
      assert allowed_challenge =~ ~s(resource_metadata="#{url}")
    end

    test "a 401 omits the resource_metadata pointer when not configured", %{config: config} do
      conn =
        []
        |> request()
        |> Authenticate.call(Authenticate.init(config: config))

      assert conn.status == 401
      [challenge] = Plug.Conn.get_resp_header(conn, "www-authenticate")
      refute challenge =~ "resource_metadata"
    end

    test "a garbage Authorization header is 401 invalid_token", %{config: config} do
      conn =
        [{"authorization", "not-a-real-scheme zzz"}]
        |> request()
        |> Authenticate.call(Authenticate.init(config: config))

      assert conn.status == 401
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_token"
    end

    test "an expired token is 401 invalid_token", %{config: config} do
      past = System.system_time(:second) - 10_000
      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), now: past)

      conn =
        [{"authorization", "Bearer " <> token}]
        |> request()
        |> Authenticate.call(Authenticate.init(config: config))

      assert conn.status == 401
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_token"
    end

    test "a token signed by a foreign key is 401 invalid_token", %{config: config} do
      foreign_pem = Factory.rsa_pem()
      foreign_config = Factory.foreign_config(foreign_pem)
      {:ok, %{access_token: token}} = Token.mint(foreign_config, client_principal())

      conn =
        [{"authorization", "Bearer " <> token}]
        |> request()
        |> Authenticate.call(Authenticate.init(config: config))

      assert conn.status == 401
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_token"
    end
  end

  describe "DPoP-bound access token" do
    test "DPoP-only mode accepts a matching proof and DPoP-bound token", %{config: config} do
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      jkt = JOSE.JWK.thumbprint(jwk)

      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), dpop_jkt: jkt)
      ath = DPoP.compute_ath(token)
      {proof, ^jkt} = Factory.dpop_proof(jwk: jwk, htm: "GET", htu: @uri, ath: ath)

      conn =
        [{"authorization", "DPoP " <> token}, {"dpop", proof}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: config,
            origin: "https://api.example.com",
            replay_check: fn _jti, _ttl -> :ok end,
            dpop_bound_access_tokens_required: true
          )
        )

      refute conn.halted
      assert conn.assigns.attesto_claims["sub"] == "oc_abc123"
      assert conn.assigns.attesto_claims["cnf"]["jkt"] == jkt
      assert "ES256" in conn.private.attesto_dpop_algs
    end

    test "dpop_algs is enforced and the effective policy is advertised", %{config: config} do
      es256_key = JOSE.JWK.generate_key({:ec, "P-256"})
      es256_jkt = JOSE.JWK.thumbprint(es256_key)

      {:ok, %{access_token: es256_token}} =
        Token.mint(config, client_principal(), dpop_jkt: es256_jkt)

      {es256_proof, ^es256_jkt} =
        Factory.dpop_proof(
          jwk: es256_key,
          htm: "GET",
          htu: @uri,
          ath: DPoP.compute_ath(es256_token)
        )

      opts =
        Authenticate.init(
          config: config,
          origin: "https://api.example.com",
          replay_check: fn _replay_key, _ttl -> :ok end,
          dpop_algs: ["PS256"]
        )

      rejected =
        [{"authorization", "DPoP " <> es256_token}, {"dpop", es256_proof}]
        |> request()
        |> Authenticate.call(opts)

      assert rejected.status == 401
      assert JSON.decode!(rejected.resp_body)["error"] == "invalid_dpop_proof"
      assert [challenge] = Plug.Conn.get_resp_header(rejected, "www-authenticate")
      assert challenge =~ ~s(algs="PS256")
      refute challenge =~ "ES256"
      assert rejected.private.attesto_dpop_algs == ["PS256"]

      ps256_key = JOSE.JWK.generate_key({:rsa, 2048})
      ps256_jkt = JOSE.JWK.thumbprint(ps256_key)

      {:ok, %{access_token: ps256_token}} =
        Token.mint(config, client_principal(), dpop_jkt: ps256_jkt)

      {ps256_proof, ^ps256_jkt} =
        Factory.dpop_proof(
          jwk: ps256_key,
          alg: "PS256",
          htm: "GET",
          htu: @uri,
          ath: DPoP.compute_ath(ps256_token)
        )

      accepted =
        [{"authorization", "DPoP " <> ps256_token}, {"dpop", ps256_proof}]
        |> request()
        |> Authenticate.call(opts)

      refute accepted.halted
      assert accepted.private.attesto_dpop_algs == ["PS256"]
    end

    test "invalid dpop_algs policies fail at initialization", %{config: config} do
      base = [
        config: config,
        origin: "https://api.example.com",
        replay_check: fn _replay_key, _ttl -> :ok end
      ]

      for algorithms <- [[], "PS256", [""], ["PS256", "PS256"], ["HS256"], ["none"], [123]] do
        assert_raise ArgumentError, ~r/:dpop_algs/, fn ->
          Authenticate.init(Keyword.put(base, :dpop_algs, algorithms))
        end
      end
    end

    @tag skip: @mldsa65_skip_reason
    test "static config fails at init when post-quantum policy empties dpop_algs", %{config: config} do
      classical_config = %{config | post_quantum_signatures: false}

      base = [
        config: classical_config,
        origin: "https://api.example.com",
        replay_check: fn _replay_key, _ttl -> :ok end
      ]

      assert_raise ArgumentError, ~r/:dpop_algs.*post-quantum policy/, fn ->
        Authenticate.init(Keyword.put(base, :dpop_algs, ["ML-DSA-65"]))
      end

      opts = Authenticate.init(Keyword.put(base, :dpop_algs, ["ES256", "ML-DSA-65"]))
      assert Keyword.get(opts, :dpop_algs) == ["ES256", "ML-DSA-65"]
    end

    @tag skip: @mldsa65_skip_reason
    test "per-request config fails closed with 401 and logs once without request data when dpop_algs empties", %{
      config: config
    } do
      classical_config = %{config | post_quantum_signatures: false}

      for resolver <- [
            fn -> classical_config end,
            {__MODULE__, :config_callback, [classical_config]}
          ] do
        opts =
          Authenticate.init(
            config: resolver,
            origin: "https://api.example.com",
            replay_check: fn _replay_key, _ttl -> :ok end,
            dpop_algs: ["ML-DSA-65"]
          )

        secret_token = "secret-token-value-12345"

        req =
          :get
          |> conn("/secret-tenant-path")
          |> Map.put(:scheme, :https)
          |> Map.put(:host, "api.example.com")
          |> Map.put(:port, 443)
          |> Plug.Conn.put_req_header("authorization", "DPoP " <> secret_token)
          |> Plug.Conn.put_req_header("dpop", "secret-proof-value-67890")

        {response, log} =
          with_log([level: :error], fn ->
            Authenticate.call(req, opts)
          end)

        assert response.status == 401
        assert response.halted
        assert response.private.attesto_dpop_algs == nil
        assert JSON.decode!(response.resp_body)["error"] == "invalid_dpop_proof"
        assert [challenge] = Plug.Conn.get_resp_header(response, "www-authenticate")
        assert String.starts_with?(challenge, "DPoP ")
        assert challenge =~ ~s(error="invalid_dpop_proof")
        refute challenge =~ "algs="
        refute challenge =~ "ML-DSA-65"

        matches = Regex.scan(~r/Attesto DPoP algorithm policy left no accepted algorithms/, log)
        assert length(matches) == 1
        refute log =~ "secret-tenant-path"
        refute log =~ secret_token
        refute log =~ "secret-proof-value-67890"
      end
    end

    test "DPoP-only mode rejects a valid Bearer token before verification", %{config: config} do
      {:ok, %{access_token: token}} = Token.mint(config, client_principal())

      conn =
        [{"authorization", "Bearer " <> token}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: config,
            origin: "https://api.example.com",
            replay_check: fn _jti, _ttl -> :ok end,
            dpop_bound_access_tokens_required: true
          )
        )

      assert conn.status == 401
      assert conn.halted
      assert JSON.decode!(conn.resp_body)["error_description"] == "dpop_proof_required"
      [challenge] = Plug.Conn.get_resp_header(conn, "www-authenticate")
      assert String.starts_with?(challenge, "DPoP ")
      assert challenge =~ ~s(algs=")
      assert challenge =~ "ES256"
      refute challenge =~ "ML-DSA-65"
    end

    test "DPoP-only mode gives an algorithm-bearing DPoP challenge when credentials are absent",
         %{config: config} do
      conn =
        request([])
        |> Authenticate.call(
          Authenticate.init(
            config: config,
            origin: "https://api.example.com",
            replay_check: fn _jti, _ttl -> :ok end,
            dpop_bound_access_tokens_required: true,
            missing_credentials_challenge: :bare_bearer
          )
        )

      assert conn.status == 401
      assert conn.halted
      assert JSON.decode!(conn.resp_body) == %{}
      [challenge] = Plug.Conn.get_resp_header(conn, "www-authenticate")
      assert String.starts_with?(challenge, "DPoP ")
      assert challenge =~ ~s(algs=")
    end

    test "accepts_dpop?/1 is true only with a replay check or the acknowledgement" do
      refute Authenticate.accepts_dpop?([])
      refute Authenticate.accepts_dpop?(replay_check: fn _key -> :ok end)
      refute Authenticate.accepts_dpop?(dpop_replay_unprotected_acknowledged?: false)
      assert Authenticate.accepts_dpop?(replay_check: fn _key, _ttl -> :ok end)
      assert Authenticate.accepts_dpop?(dpop_replay_unprotected_acknowledged?: true)
    end

    test "a DPoP request is REFUSED when :replay_check is not wired (fail closed)", %{config: config} do
      # RFC 9449 §11.1: without a replay check a captured proof is replayable
      # within the iat window. The plug must not silently authenticate an
      # unprotected DPoP request - it fails closed so an unprotected DPoP
      # endpoint cannot ship. (This is the Mythos-review finding.)
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      jkt = JOSE.JWK.thumbprint(jwk)

      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), dpop_jkt: jkt)
      ath = DPoP.compute_ath(token)
      {proof, ^jkt} = Factory.dpop_proof(jwk: jwk, htm: "GET", htu: @uri, ath: ath)

      conn =
        [{"authorization", "DPoP " <> token}, {"dpop", proof}]
        |> request()
        # No :replay_check, no acknowledgement.
        |> Authenticate.call(Authenticate.init(config: config))

      assert conn.status == 401
      assert conn.halted
      [challenge] = Plug.Conn.get_resp_header(conn, "www-authenticate")
      assert String.starts_with?(challenge, "DPoP ")
      body = JSON.decode!(conn.resp_body)
      assert body["error"] == "invalid_dpop_proof"
      assert body["error_description"] == "replay_check_unconfigured"
    end

    test "dpop_replay_unprotected_acknowledged?: true lets DPoP through without :replay_check",
         %{config: config} do
      # The explicit opt-out for a host that knowingly accepts unprotected
      # DPoP (mirrors the cluster store's :multi_node_acknowledged?). Off by
      # default; only an explicit true allows it.
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      jkt = JOSE.JWK.thumbprint(jwk)

      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), dpop_jkt: jkt)
      ath = DPoP.compute_ath(token)
      {proof, ^jkt} = Factory.dpop_proof(jwk: jwk, htm: "GET", htu: @uri, ath: ath)

      conn =
        [{"authorization", "DPoP " <> token}, {"dpop", proof}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: config,
            origin: "https://api.example.com",
            dpop_replay_unprotected_acknowledged?: true
          )
        )

      refute conn.halted
      assert conn.assigns.attesto_claims["sub"] == "oc_abc123"
    end

    # RFC 9449 §11.1 requires single-use enforcement of the proof `jti`, and
    # the default check is check-AND-record. Running it during proof
    # validation would mean an unauthenticated caller writes a row on every
    # request: a proof is signed by a key the caller generated, so anyone can
    # mint a valid one and pair it with any string in the Authorization
    # header. The claim therefore waits until the access token has verified.
    test "a valid proof with an unverifiable token never claims its jti", %{config: config} do
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      jkt = JOSE.JWK.thumbprint(jwk)

      # A syntactically fine proof, correctly bound to the presented string -
      # which is not a token this server issued.
      garbage = "not.a.token"
      {proof, ^jkt} = Factory.dpop_proof(jwk: jwk, htm: "GET", htu: @uri, ath: DPoP.compute_ath(garbage))

      test_pid = self()

      conn =
        [{"authorization", "DPoP " <> garbage}, {"dpop", proof}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: config,
            origin: "https://api.example.com",
            replay_check: fn jti, _ttl ->
              send(test_pid, {:claimed, jti})
              :ok
            end
          )
        )

      assert conn.status == 401
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_token"

      refute_received {:claimed, _jti},
                      "an unauthenticated request must not write to the replay store"
    end

    test "a valid request does claim its jti", %{config: config} do
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      jkt = JOSE.JWK.thumbprint(jwk)

      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), dpop_jkt: jkt)
      ath = DPoP.compute_ath(token)
      {proof, ^jkt} = Factory.dpop_proof(jwk: jwk, htm: "GET", htu: @uri, ath: ath)

      test_pid = self()

      conn =
        [{"authorization", "DPoP " <> token}, {"dpop", proof}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: config,
            origin: "https://api.example.com",
            replay_check: fn jti, ttl ->
              send(test_pid, {:claimed, jti, ttl})
              :ok
            end
          )
        )

      refute conn.halted
      assert_received {:claimed, jti, ttl}
      assert is_binary(jti)
      assert is_integer(ttl) and ttl > 0, "the claim must carry the verifier's own acceptance window"
    end

    # The property that must not regress: deferring WHEN the claim happens
    # does not weaken WHETHER a replay is refused.
    # The plug no longer routes through `DPoP.check_replay/2` (it defers the
    # claim), so the core's emission point is never reached on this path. The
    # advertised event has to come from the plug or it does not come at all.
    test "a replay refused by the plug still emits the advertised event", %{config: config} do
      handler = "plug-replay-telemetry"
      test_pid = self()

      :telemetry.attach(
        handler,
        [:attesto, :dpop, :replay_detected],
        fn _e, _m, meta, _c -> send(test_pid, {:replay_event, meta}) end,
        nil
      )

      on_exit(fn -> :telemetry.detach(handler) end)

      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      jkt = JOSE.JWK.thumbprint(jwk)
      raw_jti = "raw-plug-jti\r\n" <> String.duplicate("a", 80)
      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), dpop_jkt: jkt)

      {proof, ^jkt} =
        Factory.dpop_proof(jwk: jwk, jti: raw_jti, htm: "GET", htu: @uri, ath: DPoP.compute_ath(token))

      conn =
        [{"authorization", "DPoP " <> token}, {"dpop", proof}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: config,
            origin: "https://api.example.com",
            replay_check: fn replay_key, _ttl ->
              send(test_pid, {:replay_key, replay_key})
              {:error, :replay}
            end
          )
        )

      assert conn.status == 401
      assert_received {:replay_key, replay_key}
      assert_received {:replay_event, meta}
      assert meta.replay_key == replay_key
      assert byte_size(meta.replay_key) == 43
      refute Map.has_key?(meta, :jti)
      refute meta.replay_key =~ "raw-plug-jti"
    end

    # A replay store that is down must not be reported as a bad client.
    test "an unexpected :replay_check return raises rather than becoming a 401", %{config: config} do
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      jkt = JOSE.JWK.thumbprint(jwk)
      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), dpop_jkt: jkt)
      {proof, ^jkt} = Factory.dpop_proof(jwk: jwk, htm: "GET", htu: @uri, ath: DPoP.compute_ath(token))

      opts =
        Authenticate.init(
          config: config,
          origin: "https://api.example.com",
          replay_check: fn _jti, _ttl -> {:error, "credential-sentinel-that-must-not-escape"} end
        )

      error =
        assert_raise ArgumentError, ~r/must return :ok or \{:error, :replay\}/, fn ->
          [{"authorization", "DPoP " <> token}, {"dpop", proof}]
          |> request()
          |> Authenticate.call(opts)
        end

      refute Exception.message(error) =~ "credential-sentinel"
    end

    test "a replayed jti on an otherwise-valid request is still refused", %{config: config} do
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      jkt = JOSE.JWK.thumbprint(jwk)

      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), dpop_jkt: jkt)
      ath = DPoP.compute_ath(token)
      {proof, ^jkt} = Factory.dpop_proof(jwk: jwk, htm: "GET", htu: @uri, ath: ath)

      opts =
        Authenticate.init(
          config: config,
          origin: "https://api.example.com",
          replay_check: fn _jti, _ttl -> {:error, :replay} end
        )

      conn =
        [{"authorization", "DPoP " <> token}, {"dpop", proof}]
        |> request()
        |> Authenticate.call(opts)

      assert conn.status == 401
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_dpop_proof"
      assert JSON.decode!(conn.resp_body)["error_description"] == "replay"
    end

    test "a proof bound to the wrong htu is 401 invalid_dpop_proof", %{config: config} do
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      jkt = JOSE.JWK.thumbprint(jwk)

      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), dpop_jkt: jkt)
      ath = DPoP.compute_ath(token)

      {proof, ^jkt} =
        Factory.dpop_proof(jwk: jwk, htm: "GET", htu: "https://api.example.com/wrong", ath: ath)

      conn =
        [{"authorization", "DPoP " <> token}, {"dpop", proof}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: config,
            origin: "https://api.example.com",
            replay_check: fn _jti, _ttl -> :ok end
          )
        )

      assert conn.status == 401
      assert [challenge] = Plug.Conn.get_resp_header(conn, "www-authenticate")
      assert String.starts_with?(challenge, "DPoP ")
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_dpop_proof"
    end

    test "builds a bracketed htu for an IPv6 request host", %{config: config} do
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      jkt = JOSE.JWK.thumbprint(jwk)
      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), dpop_jkt: jkt)
      ath = DPoP.compute_ath(token)
      {proof, ^jkt} = Factory.dpop_proof(jwk: jwk, htm: "GET", htu: "https://[::1]/x", ath: ath)

      conn =
        [{"authorization", "DPoP " <> token}, {"dpop", proof}]
        |> request()
        |> Map.put(:host, "::1")
        |> Authenticate.call(
          Authenticate.init(
            config: config,
            origin: "https://[::1]",
            replay_check: fn _jti, _ttl -> :ok end
          )
        )

      refute conn.halted
    end

    test "with :origin, a proof made for another server is refused whatever the Host header names",
         %{config: config} do
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      jkt = JOSE.JWK.thumbprint(jwk)
      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), dpop_jkt: jkt)
      ath = DPoP.compute_ath(token)
      {proof, ^jkt} = Factory.dpop_proof(jwk: jwk, htm: "GET", htu: "https://other-rs.example/x", ath: ath)

      conn =
        [{"authorization", "DPoP " <> token}, {"dpop", proof}]
        |> request()
        |> Map.put(:host, "other-rs.example")
        |> Authenticate.call(
          Authenticate.init(
            config: config,
            origin: "https://api.example.com",
            replay_check: fn _jti, _ttl -> :ok end
          )
        )

      assert conn.status == 401
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_dpop_proof"
      assert JSON.decode!(conn.resp_body)["error_description"] == "invalid_htu"
    end

    test "with :origin, a proof for that origin verifies behind a proxy that changes scheme, host and port",
         %{config: config} do
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      jkt = JOSE.JWK.thumbprint(jwk)
      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), dpop_jkt: jkt)
      ath = DPoP.compute_ath(token)
      {proof, ^jkt} = Factory.dpop_proof(jwk: jwk, htm: "GET", htu: @uri, ath: ath)

      for origin <- ["https://api.example.com", "https://API.example.com:443/"] do
        conn =
          [{"authorization", "DPoP " <> token}, {"dpop", proof}]
          |> request()
          |> Map.merge(%{scheme: :http, host: "app.internal", port: 4000})
          |> Authenticate.call(
            Authenticate.init(config: config, origin: origin, replay_check: fn _jti, _ttl -> :ok end)
          )

        refute conn.halted, "expected #{origin} to authenticate"
        assert conn.assigns.attesto_claims["cnf"]["jkt"] == jkt
      end
    end

    test "a nonce_check demanding a nonce is 401 with a DPoP-Nonce header", %{config: config} do
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      jkt = JOSE.JWK.thumbprint(jwk)

      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), dpop_jkt: jkt)
      ath = DPoP.compute_ath(token)
      {proof, ^jkt} = Factory.dpop_proof(jwk: jwk, htm: "GET", htu: @uri, ath: ath)

      scopes = ["documents.read", "documents.write"]

      for spec <- [scopes, fn %Plug.Conn{request_path: "/x"} -> scopes end] do
        conn =
          [{"authorization", "DPoP " <> token}, {"dpop", proof}]
          |> request()
          |> Authenticate.call(
            Authenticate.init(
              config: config,
              origin: "https://api.example.com",
              replay_check: fn _jti, _ttl -> :ok end,
              nonce_check: fn _nonce -> {:error, :use_dpop_nonce} end,
              nonce_issue: fn -> "fresh-nonce-xyz" end,
              challenge_scopes: spec
            )
          )

        assert conn.status == 401
        assert conn.halted
        assert ["fresh-nonce-xyz"] = Plug.Conn.get_resp_header(conn, "dpop-nonce")

        [challenge] = Plug.Conn.get_resp_header(conn, "www-authenticate")
        assert String.starts_with?(challenge, "DPoP ")
        assert challenge =~ ~s(error="use_dpop_nonce")
        assert challenge =~ ~s(scope="documents.read documents.write")
      end
    end

    test "a DPoP-bound token sent as Bearer with no proof gets a DPoP challenge", %{config: config} do
      # RFC 9449 §7.1: a binding failure on a cnf.jkt-bound token is
      # answered with a DPoP challenge so the client re-presents under the
      # DPoP scheme. The token verifier returns :dpop_proof_required; the
      # challenge scheme must be DPoP even though this request carried no
      # DPoP header (which would otherwise default the challenge to Bearer).
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      jkt = JOSE.JWK.thumbprint(jwk)

      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), dpop_jkt: jkt)

      conn =
        [{"authorization", "Bearer " <> token}]
        |> request()
        |> Authenticate.call(Authenticate.init(config: config))

      assert conn.status == 401
      assert conn.halted
      [challenge] = Plug.Conn.get_resp_header(conn, "www-authenticate")
      assert String.starts_with?(challenge, "DPoP ")
      body = JSON.decode!(conn.resp_body)
      assert body["error"] == "invalid_token"
      assert body["error_description"] == "dpop_proof_required"
    end

    test "a DPoP header presented under the Bearer scheme is rejected, not ignored", %{config: config} do
      # RFC 9449 §7.1: a proof belongs to the DPoP auth scheme. A request
      # that ships a DPoP header while authorizing as Bearer is mixing
      # schemes; the proof binds nothing and must not be silently dropped.
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      jkt = JOSE.JWK.thumbprint(jwk)

      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), dpop_jkt: jkt)
      ath = DPoP.compute_ath(token)
      {proof, ^jkt} = Factory.dpop_proof(jwk: jwk, htm: "GET", htu: @uri, ath: ath)

      conn =
        [{"authorization", "Bearer " <> token}, {"dpop", proof}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(
            config: config,
            origin: "https://api.example.com",
            replay_check: fn _jti, _ttl -> :ok end
          )
        )

      assert conn.status == 401
      assert conn.halted
      [challenge] = Plug.Conn.get_resp_header(conn, "www-authenticate")
      assert String.starts_with?(challenge, "DPoP ")
      body = JSON.decode!(conn.resp_body)
      assert body["error"] == "invalid_dpop_proof"
      assert body["error_description"] == "dpop_scheme_required"
    end
  end

  describe "init/1 option validation" do
    test ":dpop_bound_access_tokens_required is boolean and requires enabled DPoP", %{config: config} do
      assert_raise ArgumentError, ~r/must be a boolean/, fn ->
        Authenticate.init(config: config, dpop_bound_access_tokens_required: :yes)
      end

      assert_raise ArgumentError, ~r/requires :replay_check/, fn ->
        Authenticate.init(config: config, dpop_bound_access_tokens_required: true)
      end

      opts =
        Authenticate.init(
          config: config,
          origin: "https://api.example.com",
          replay_check: fn _jti, _ttl -> :ok end,
          dpop_bound_access_tokens_required: true
        )

      assert opts[:dpop_bound_access_tokens_required] == true
    end

    test "a :nonce_check without a :nonce_issue raises at init", %{config: config} do
      # A use_dpop_nonce challenge is useless without a DPoP-Nonce header to
      # echo; fail at boot rather than emit a dead-end 401 at request time.
      assert_raise ArgumentError, ~r/nonce_check requires :nonce_issue/, fn ->
        Authenticate.init(config: config, nonce_check: fn _ -> {:error, :use_dpop_nonce} end)
      end
    end

    test "a :nonce_check paired with a :nonce_issue initializes cleanly", %{config: config} do
      opts = Authenticate.init(config: config, nonce_check: fn _ -> :ok end, nonce_issue: fn -> "n" end)
      assert Keyword.get(opts, :config) == config
    end

    test "an :origin that is not a bare https origin raises at init", %{config: config} do
      for origin <- [
            "http://api.example.com",
            "https://api.example.com/x",
            "https://api.example.com?x=1",
            "https://api.example.com#x",
            "https://user@api.example.com",
            "https://api.example.com:0",
            "https://",
            "",
            :api
          ] do
        assert_raise ArgumentError, ~r/:origin must be an https URL/, fn ->
          Authenticate.init(config: config, origin: origin)
        end
      end

      assert Authenticate.init(config: config, origin: "https://api.example.com:8443")[:origin] ==
               "https://api.example.com:8443"
    end

    test ":origin and :htu together raise at init", %{config: config} do
      assert_raise ArgumentError, ~r/either :origin or :htu/, fn ->
        Authenticate.init(config: config, origin: "https://api.example.com", htu: fn _conn -> @uri end)
      end
    end

    test "non-function :htu raises at init", %{config: config} do
      for bad_htu <- [nil, "https://api.example.com/x", {__MODULE__, :config_callback}, 123] do
        assert_raise ArgumentError, ~r/:htu must be a 1-arity function/, fn ->
          Authenticate.init(config: config, htu: bad_htu)
        end
      end
    end

    test "DPoP mount without :origin or :htu raises at init while Bearer-only mounts do not", %{config: config} do
      assert_raise ArgumentError, ~r/accepts DPoP requires :origin or :htu/, fn ->
        Authenticate.init(config: config, replay_check: fn _jti, _ttl -> :ok end)
      end

      assert_raise ArgumentError, ~r/accepts DPoP requires :origin or :htu/, fn ->
        Authenticate.init(config: config, dpop_replay_unprotected_acknowledged?: true)
      end

      assert is_list(Authenticate.init(config: config))
    end

    test "plug helper utilities parse headers, format challenges, compute pinned htu, and classify refusals" do
      assert Authenticate.origin_htu("https://api.example/", "/mcp") == "https://api.example/mcp"
      assert Authenticate.parse_authorization("Bearer  tok  ") == {:ok, :bearer, "tok"}
      assert Authenticate.parse_authorization("dpop proof") == {:ok, :dpop, "proof"}
      assert Authenticate.parse_authorization("Basic xyz") == :malformed

      assert OAuthError.format_challenge(:bearer, error: "invalid_token", resource_metadata: "https://a/b") ==
               ~s(Bearer error="invalid_token", resource_metadata="https://a/b")

      assert "dpop_proof_required" in Authenticate.sender_constraint_reasons()

      assert Authenticate.classify_refusal(401, %{"error" => "invalid_token", "error_description" => "expired"}) ==
               :token_expired

      assert Authenticate.classify_refusal(503, %{"error" => "invalid_token"}) == :verifier_unavailable
      assert Authenticate.classify_refusal(503, %{"error" => "temporarily_unavailable"}) == :verifier_unavailable
    end
  end

  describe "mTLS-bound access token" do
    test "a matching client certificate authenticates", %{config: config} do
      der = cert_der()
      {:ok, thumb} = Attesto.MTLS.compute_thumbprint(der)

      {:ok, %{access_token: token}} =
        Token.mint(config, client_principal(), mtls_cert_thumbprint: thumb)

      conn =
        [{"authorization", "Bearer " <> token}]
        |> request()
        |> Authenticate.call(Authenticate.init(config: config, cert_der: fn _conn -> der end))

      refute conn.halted
      assert conn.assigns.attesto_claims["sub"] == "oc_abc123"
      assert conn.assigns.attesto_claims["cnf"]["x5t#S256"] == thumb
    end

    test "the wrong client certificate is 401 invalid_token", %{config: config} do
      bound_der = cert_der("cn=attesto-plug-test-bound")
      {:ok, bound_thumb} = Attesto.MTLS.compute_thumbprint(bound_der)

      {:ok, %{access_token: token}} =
        Token.mint(config, client_principal(), mtls_cert_thumbprint: bound_thumb)

      other_der = cert_der("cn=attesto-plug-test-other")

      conn =
        [{"authorization", "Bearer " <> token}]
        |> request()
        |> Authenticate.call(Authenticate.init(config: config, cert_der: fn _conn -> other_der end))

      assert conn.status == 401
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_token"
    end
  end

  describe "RFC 9470 step-up (:step_up)" do
    defp step_up_conn(config, mint_opts, plug_opts) do
      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), mint_opts)

      [{"authorization", "Bearer " <> token}]
      |> request()
      |> Authenticate.call(Authenticate.init([config: config] ++ plug_opts))
    end

    test "a token meeting the acr + freshness requirement passes", %{config: config} do
      now = System.system_time(:second)

      conn =
        step_up_conn(config, [acr: "phr", auth_time: now], step_up: [acr_values: ["phr"], max_age: 300], now: now)

      refute conn.halted
      assert conn.assigns.attesto_claims["acr"] == "phr"
    end

    test "a wrong acr is challenged with insufficient_user_authentication naming acr_values + max_age", %{
      config: config
    } do
      now = System.system_time(:second)

      conn =
        step_up_conn(config, [acr: "pwd", auth_time: now], step_up: [acr_values: ["phr"], max_age: 300], now: now)

      assert conn.halted
      assert conn.status == 401
      assert JSON.decode!(conn.resp_body)["error"] == "insufficient_user_authentication"
      [challenge] = Plug.Conn.get_resp_header(conn, "www-authenticate")
      assert challenge =~ ~s(error="insufficient_user_authentication")
      assert challenge =~ ~s(acr_values="phr")
      assert challenge =~ ~s(max_age="300")
    end

    test "a stale auth_time is challenged even with the right acr", %{config: config} do
      now = System.system_time(:second)

      conn =
        step_up_conn(config, [acr: "phr", auth_time: now - 1000],
          step_up: [acr_values: ["phr"], max_age: 300],
          now: now
        )

      assert conn.halted
      assert conn.status == 401
    end

    test "a token with no auth_time (machine grant) fails closed against a freshness requirement", %{config: config} do
      now = System.system_time(:second)
      conn = step_up_conn(config, [], step_up: [max_age: 300], now: now)

      assert conn.halted
      assert conn.status == 401
      assert JSON.decode!(conn.resp_body)["error"] == "insufficient_user_authentication"
    end

    test "no :step_up requirement leaves authentication unchanged", %{config: config} do
      conn = step_up_conn(config, [], [])
      refute conn.halted
    end

    test "a malformed :step_up requirement fails closed at init", %{config: config} do
      assert_raise ArgumentError, fn -> Authenticate.init(config: config, step_up: []) end
    end
  end

  describe "sender-constraint classification" do
    test "classifies every real Token sender-constraint error description and omits removed aliases", %{
      config: config
    } do
      expected = ~w(
        invalid_dpop_jkt invalid_mtls_thumbprint
        dpop_proof_required dpop_binding_mismatch dpop_proof_unexpected
        mtls_cert_required mtls_binding_mismatch mtls_cert_unexpected
        conflicting_confirmation unsupported_confirmation
      )

      assert Enum.sort(Authenticate.sender_constraint_reasons()) == Enum.sort(expected)
      refute "dpop_thumbprint_mismatch" in Authenticate.sender_constraint_reasons()

      for reason <- expected do
        assert :sender_constraint_mismatch ==
                 Authenticate.classify_refusal(401, %{"error" => "invalid_token", "error_description" => reason})
      end

      bound_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      other_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      bound_jkt = JOSE.JWK.thumbprint(bound_jwk)
      {:ok, %{access_token: token}} = Token.mint(config, client_principal(), dpop_jkt: bound_jkt)
      ath = DPoP.compute_ath(token)
      {proof, _} = Factory.dpop_proof(jwk: other_jwk, htm: "GET", htu: @uri, ath: ath)

      conn =
        [{"authorization", "DPoP " <> token}, {"dpop", proof}]
        |> request()
        |> Authenticate.call(
          Authenticate.init(config: config, origin: "https://api.example.com", replay_check: fn _j, _t -> :ok end)
        )

      assert conn.status == 401
      body = JSON.decode!(conn.resp_body)
      assert body["error_description"] == "dpop_binding_mismatch"
      assert Authenticate.classify_refusal(conn.status, body) == :sender_constraint_mismatch
    end
  end
end
