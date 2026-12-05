defmodule Attesto.OpenIDDiscoveryTest do
  @moduledoc false
  use ExUnit.Case, async: true

  alias __MODULE__.MixedVerificationKeystore
  alias Attesto.Config
  alias Attesto.Key
  alias Attesto.Keystore.Static
  alias Attesto.OpenIDDiscovery
  alias Attesto.PrincipalKind
  alias Attesto.SignedUserInfo
  alias Attesto.Test.Factory
  alias Attesto.Test.PS256Keystore

  # RFC 9964 Appendix A.1 ML-DSA-44 public key (valid AKP verification-only key).
  @mldsa44_public_jwk %{
    "kty" => "AKP",
    "alg" => "ML-DSA-44",
    "pub" =>
      """
      unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ
      """
      |> String.replace(~r/\s+/, "")
  }

  defp config(overrides \\ []) do
    [
      issuer: "https://auth.example.com/",
      audience: "https://api.example.com/",
      keystore: Static,
      principal_kinds: [PrincipalKind.new("client", "oc_")]
    ]
    |> Keyword.merge(overrides)
    |> Config.new()
  end

  describe "metadata/2 protocol fields" do
    test "adds OpenID Provider required metadata over the OAuth discovery base" do
      meta = OpenIDDiscovery.metadata(config())

      assert meta["issuer"] == "https://auth.example.com/"
      assert meta["token_endpoint"] == "https://auth.example.com/oauth/token"
      assert meta["jwks_uri"] == "https://auth.example.com/.well-known/jwks.json"
      assert meta["response_types_supported"] == ["code"]
      assert meta["subject_types_supported"] == ["public"]
      assert meta["id_token_signing_alg_values_supported"] == ["RS256"]
      assert meta["claim_types_supported"] == ["normal"]
      assert meta["request_parameter_supported"] == false
      assert meta["code_challenge_methods_supported"] == ["S256"]
    end

    test "loads keystore modules before deriving advertised ID Token algorithms" do
      module_path = :code.which(PS256Keystore)
      :code.purge(PS256Keystore)
      :code.delete(PS256Keystore)

      assert function_exported?(PS256Keystore, :verification_pems, 0) == false
      assert is_list(module_path)

      meta = OpenIDDiscovery.metadata(config(keystore: PS256Keystore))

      assert meta["id_token_signing_alg_values_supported"] == ["PS256"]
      assert function_exported?(PS256Keystore, :verification_pems, 0)
    end

    test "derives id_token_signing_alg_values_supported from the actual general signing key, not verification-only ML-DSA keys" do
      rsa_pem = Factory.rsa_pem()
      ec_pem = Factory.ec_pem()

      MixedVerificationKeystore.install(
        signing_pem: rsa_pem,
        verification_pems: [rsa_pem, ec_pem],
        verification_jwks: [@mldsa44_public_jwk],
        key_algs: %{}
      )

      cfg = config(keystore: MixedVerificationKeystore)
      meta = OpenIDDiscovery.metadata(cfg)

      assert meta["id_token_signing_alg_values_supported"] == ["RS256"]
      assert OpenIDDiscovery.signing_algs(cfg) == ["RS256"]
      assert SignedUserInfo.signing_algs(cfg) == ["RS256"]
      refute "ML-DSA-44" in meta["id_token_signing_alg_values_supported"]

      # Also reflects explicit PS256 signing metadata while ignoring ML-DSA verification keys.
      MixedVerificationKeystore.install(
        signing_pem: rsa_pem,
        verification_pems: [rsa_pem],
        verification_jwks: [@mldsa44_public_jwk],
        key_algs: %{Key.kid(rsa_pem) => "PS256"}
      )

      assert OpenIDDiscovery.metadata(cfg)["id_token_signing_alg_values_supported"] == ["PS256"]
    end

    test "does not advertise optional host fields when omitted" do
      meta = OpenIDDiscovery.metadata(config())

      refute Map.has_key?(meta, "authorization_endpoint")
      refute Map.has_key?(meta, "userinfo_endpoint")
      refute Map.has_key?(meta, "claims_supported")
      refute Map.has_key?(meta, "scopes_supported")
    end
  end

  describe "metadata/2 host fields" do
    test "includes supplied endpoints, scopes, claims, and OIDC options" do
      meta =
        OpenIDDiscovery.metadata(config(),
          authorization_endpoint: "https://auth.example.com/oauth/authorize",
          userinfo_endpoint: "https://auth.example.com/userinfo",
          registration_endpoint: "https://auth.example.com/oauth/register",
          scopes_supported: ["profile", "email"],
          claims_supported: ["sub", "email", "email_verified"],
          acr_values_supported: ["phr"],
          request_parameter_supported: true,
          claims_parameter_supported: false
        )

      assert meta["authorization_endpoint"] == "https://auth.example.com/oauth/authorize"
      assert meta["userinfo_endpoint"] == "https://auth.example.com/userinfo"
      assert meta["registration_endpoint"] == "https://auth.example.com/oauth/register"
      assert meta["scopes_supported"] == ["openid", "profile", "email"]
      assert meta["claims_supported"] == ["sub", "email", "email_verified"]
      assert meta["acr_values_supported"] == ["phr"]
      assert meta["request_parameter_supported"] == true
      assert meta["claims_parameter_supported"] == false
    end

    test "preserves a valid host-supplied scope catalog" do
      meta = OpenIDDiscovery.metadata(config(), scopes_supported: ["openid", "profile"])
      assert meta["scopes_supported"] == ["openid", "profile"]
    end

    test "normalizes a catalog that omits the required openid scope" do
      meta = OpenIDDiscovery.metadata(config(), scopes_supported: ["profile"])
      assert meta["scopes_supported"] == ["openid", "profile"]
    end

    test "honors host response_types_supported override" do
      meta = OpenIDDiscovery.metadata(config(), response_types_supported: ["code", "code id_token"])
      assert meta["response_types_supported"] == ["code", "code id_token"]
    end
  end

  defmodule MixedVerificationKeystore do
    @moduledoc false
    @behaviour Attesto.Keystore

    def install(opts), do: Process.put({__MODULE__, :opts}, opts)

    @impl true
    def signing_pem, do: Process.get({__MODULE__, :opts}) |> Keyword.fetch!(:signing_pem)

    @impl true
    def verification_pems, do: Process.get({__MODULE__, :opts}) |> Keyword.fetch!(:verification_pems)

    @impl true
    def verification_jwks, do: Process.get({__MODULE__, :opts}) |> Keyword.fetch!(:verification_jwks)

    @impl true
    def key_algs, do: Process.get({__MODULE__, :opts}) |> Keyword.get(:key_algs, %{})
  end
end
