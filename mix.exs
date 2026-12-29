defmodule Attesto.MixProject do
  @moduledoc false
  use Mix.Project

  alias Attesto.AuthorizationCode.Grant
  alias Attesto.CodeStore.ETS
  alias Attesto.DPoP.NonceStore
  alias Attesto.DPoP.Proof
  alias Attesto.DPoP.ReplayCache
  alias Attesto.JWE.HPKE
  alias Attesto.JWS.CompositeMLDSA
  alias Attesto.Keystore.Static
  alias Attesto.Keystore.StaticAKP
  alias Attesto.Plug.Authenticate
  alias Attesto.Plug.OAuthError
  alias Attesto.Plug.RequireScopes
  alias Attesto.Test.CodeStoreAgent
  alias Attesto.Test.CodeStoreContract
  alias Attesto.Test.CodeStoreDelegates
  alias Attesto.Test.DPoP, as: TestDPoP
  alias Attesto.Test.DPoPVerifier, as: TestDPoPVerifier
  alias Attesto.Test.LogMessages

  @version "2.44.0"
  @url "https://github.com/XukuLLC/attesto"
  @maintainers ["Neil Berkman"]

  def project do
    [
      name: "Attesto",
      app: :attesto,
      version: @version,
      elixir: "~> 1.18",
      package: package(),
      source_url: @url,
      homepage_url: @url,
      maintainers: @maintainers,
      description:
        "Vendor-neutral OAuth2/OIDC engine for Elixir with DPoP, mTLS, and PKCE " <>
          "sender-constraint support.",
      deps: deps(),
      elixirc_paths: elixirc_paths(Mix.env()),
      docs: docs(),
      aliases: aliases(),
      dialyzer: [
        ignore_warnings: ".dialyzer_ignore.exs",
        plt_add_apps: [:mix]
      ]
    ]
  end

  def cli do
    [preferred_envs: [precommit: :test, check: :test]]
  end

  def application do
    [extra_applications: [:logger, :crypto, :public_key]]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp deps do
    [
      {:jose, ">= 1.11.13 and < 2.0.0"},
      # Optional: ISO 18013-5 mdoc / mso_mdoc issuance and verification.
      # Consumers that use Attesto without mdoc support do not pull in CBOR.
      {:cbor, "~> 1.0", optional: true},
      # `Attesto.Telemetry` emits security-relevant refusals (refresh-token
      # reuse, DPoP replay, sender-constraint mismatch) so a host can alert on
      # them without wrapping every call site. A hard dependency rather than an
      # optional one: a signal a host has to opt into compiling is a signal
      # nobody receives, and the package is dependency-free and ~30KB.
      {:telemetry, "~> 1.0"},
      # Optional: the Attesto.Plug.* integration layer. Hosts that use the
      # plugs already have Plug; the core library does not require it.
      {:plug, ">= 1.21.0 and < 2.0.0", optional: true},
      # Optional: pinned-address HTTP/HTTPS transport over Mint (`Attesto.PinnedHTTP`).
      {:mint, ">= 1.12.2 and < 2.0.0", optional: true},

      # test - cross-language parity / contract tests drive a reference
      # joserfc/cryptography stack in-process via the erlang_python `:py`
      # NIF (see Attesto.Test.PythonBridge). Never shipped. erlang_python 5.1
      # requires OTP 28; stay on 5.0.x while CI covers OTP 27.
      {:erlang_python, "~> 5.0.0", only: :test},
      # test - the parallel JavaScript reference (jose) drives a persistent
      # Node.js worker pool over Ports (see Attesto.Test.NodeBridge). Never shipped.
      {:nodejs, "~> 3.1", only: :test},
      # test - property-based and mutation-fuzz testing.
      {:stream_data, "~> 1.1", only: :test},
      {:meck, "~> 1.2", only: :test, runtime: false},

      # dev / quality
      {:ex_doc, "~> 0.40", only: :dev, runtime: false},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev], runtime: false},
      {:mix_test_watch, "~> 1.4", only: :dev, runtime: false},
      {:quokka, "~> 2.12", only: [:dev, :test], runtime: false}
    ]
  end

  defp aliases do
    [
      precommit: [
        "format --check-formatted",
        "compile --warnings-as-errors",
        "credo --strict",
        "test"
      ],
      # Developer-facing local gate. Runs the full suite -- including the
      # ExUnitProperties `property` cases in test/attesto/property_test.exs,
      # which run as part of `mix test` because they are not behind a
      # `:property` tag/filter. Mirrors `precommit` but is named for the
      # day-to-day "did I break anything?" loop rather than CI.
      check: [
        "format --check-formatted",
        "compile --warnings-as-errors",
        "test",
        "credo --strict"
      ]
    ]
  end

  defp docs do
    [
      main: "readme",
      source_ref: "v#{@version}",
      source_url: @url,
      # Hidden functions and modules that released changelog entries name;
      # render them as code without links.
      skip_code_autolink_to: [
        "c:Attesto.CodeStore.get/1",
        "Attesto.JWS",
        "Attesto.JWS.decode64/2",
        "Attesto.JWS.sign_compact/3",
        "Attesto.JWS.verify_strict/3",
        "Attesto.JWS.verify_trusted/4",
        "Attesto.Plug.Authenticate.init/1",
        "Attesto.RefreshStore.ETS.rotate/4",
        "Attesto.URI.valid_port?/2"
      ],
      extras: [
        "README.md",
        "CHANGELOG.md",
        "guides/configuration.md",
        "guides/resource_server.md",
        "guides/authorization_server.md",
        "guides/verifiable_credentials.md",
        "guides/post_quantum.md",
        "guides/operations.md",
        "guides/standards.md",
        "guides/code_store_upgrade.md",
        "CONTRIBUTING.md",
        "LICENSE"
      ],
      groups_for_extras: [
        Guides: [
          "guides/configuration.md",
          "guides/resource_server.md",
          "guides/authorization_server.md",
          "guides/verifiable_credentials.md",
          "guides/post_quantum.md",
          "guides/operations.md"
        ],
        Reference: ["guides/standards.md"],
        Upgrading: ["guides/code_store_upgrade.md"],
        Changelog: ~r/CHANGELOG\.md/,
        Contributing: ~r/CONTRIBUTING\.md/,
        License: ~r/LICENSE/
      ],
      groups_for_modules: [
        Core: [Attesto.Token, Attesto.IDToken, Attesto.Siop, Attesto.Config, Attesto.PrincipalKind],
        Grants: [
          Attesto.PKCE,
          Attesto.AuthorizationCode,
          Grant,
          Attesto.RefreshToken,
          Attesto.Revocation,
          Attesto.IdentityAssertion
        ],
        Plugs: [
          Authenticate,
          RequireScopes,
          OAuthError
        ],
        Stores: [
          Attesto.CodeStore,
          ETS,
          Attesto.RefreshStore,
          Attesto.RefreshStore.ETS,
          NonceStore,
          Attesto.DPoP.NonceStore.ETS
        ],
        "Sender-constraint": [Attesto.DPoP, Proof, ReplayCache, Attesto.MTLS],
        Scopes: [Attesto.Scope],
        Metadata: [Attesto.JWKS, Attesto.Discovery],
        Keys: [Attesto.Keystore, Attesto.Signer, Static, StaticAKP, Attesto.Key, Attesto.Did],
        Cryptography: [Attesto.MLDSA, Attesto.X509, Attesto.HPKE, HPKE, CompositeMLDSA],
        Observability: [Attesto.Telemetry, Attesto.CryptoAudit],
        Shared: [
          Attesto.Thumbprint,
          Attesto.SecureCompare,
          Attesto.Secret,
          Attesto.ClusterGuard
        ],
        Testing: [CodeStoreAgent, CodeStoreContract, CodeStoreDelegates, LogMessages, TestDPoP, TestDPoPVerifier]
      ]
    ]
  end

  defp package do
    [
      maintainers: @maintainers,
      licenses: ["MIT"],
      links: %{
        "Changelog" => "https://hexdocs.pm/attesto/changelog.html",
        "GitHub" => @url
      },
      files: ~w(lib guides LICENSE mix.exs README.md CHANGELOG.md CONTRIBUTING.md)
    ]
  end
end
