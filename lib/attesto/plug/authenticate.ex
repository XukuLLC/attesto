if Code.ensure_loaded?(Plug.Conn) do
  defmodule Attesto.Plug.Authenticate do
    @moduledoc """
    Authenticate a protected-resource request: verify the access token and,
    for a DPoP-bound or mTLS-bound token, the sender-constraint proof.

    A thin wrapper over the pure verifiers (`Attesto.Token`, `Attesto.DPoP`,
    `Attesto.MTLS`). It does the HTTP-specific work - parsing the
    `Authorization` and `DPoP` headers, building the `htu`, computing the
    client-certificate thumbprint via a host callback, wiring the replay
    and nonce checks - then delegates every decision to the engine and
    assigns the verified claims onto the conn.

    ## Options

      * `:config` (required) - an `Attesto.Config`, a zero-arity function, or an
        MFA tuple (`{module, function}` / `{module, function, args}`) returning
        one.
      * `:verify` - optional token-verification callback. It receives
        `(config, token, verify_opts)` and must return `{:ok, claims}` with a
        plain claims map, `{:error, reason}` for `invalid_token`,
        `{:error, :insufficient_scope}` for a 403 response, or
        `{:error, {:temporarily_unavailable, reason}}` /
        `{:error, {:jwks_refresh_failed, reason}}` for a generic 503 response.
        Function and MFA forms are accepted. Omit it to use
        `Attesto.Token.verify/3`. These tagged failures let a client-side
        resource server reuse this HTTP/DPoP/mTLS pipeline with a remote-issuer
        verifier without turning an issuer-key outage into a client error.
      * `:required_scopes` - scope strings named in the 403 challenge when a
        custom `:verify` callback returns `{:error, :insufficient_scope}`.
      * `:replay_check` - the DPoP `:replay_check` callback
        (`(jti, ttl) -> :ok | {:error, :replay}`), e.g.
        `&Attesto.DPoP.ReplayCache.check_and_record/2`. **Required for DPoP**:
        without it, RFC 9449 §11.1 replay rejection is off and a captured
        proof can be replayed within the `iat` window. This plug therefore
        fails closed - a DPoP request is rejected (401 `invalid_dpop_proof`,
        `replay_check_unconfigured`) unless `:replay_check` is wired, so an
        unprotected DPoP endpoint cannot silently ship. Bearer/mTLS requests
        are unaffected. A host that knowingly accepts unprotected DPoP sets
        `dpop_replay_unprotected_acknowledged?: true` to opt out.
      * `:dpop_replay_unprotected_acknowledged?` - set to `true` to allow
        DPoP requests through WITHOUT `:replay_check`, accepting that
        captured proofs are replayable. Off by default (fail closed).
      * `:dpop_bound_access_tokens_required` - set to `true` to reject Bearer
        presentation and require a DPoP-bound access token and proof for every
        request. Defaults to `false` and requires DPoP to be enabled with a
        replay check (or the explicit unprotected acknowledgement above).
      * `:nonce_check` - the DPoP `:nonce_check` callback
        (`(nonce | nil) -> :ok | {:error, :use_dpop_nonce}`).
      * `:nonce_issue` - a zero-arity function returning a fresh DPoP nonce
        for the `use_dpop_nonce` challenge (required if `:nonce_check` is
        set), e.g. `&Attesto.DPoP.NonceStore.ETS.issue/0`.
      * `:dpop_algs` - a non-empty list of asymmetric JOSE algorithm names
        that narrows DPoP proof verification. The same effective list is
        advertised in DPoP challenges and protected-resource metadata.
        Runtime support and `config.post_quantum_signatures` can narrow it
        further; the option can never enable an algorithm Attesto would
        otherwise reject.
      * `:cert_der` - `(conn -> der_binary | nil)`; the DER of the client
        certificate the TLS layer authenticated. TLS termination varies, so
        the host supplies it. When it returns a certificate, its RFC 8705
        thumbprint is handed to `Attesto.Token.verify/3`.
      * `:trusted_audiences` - a non-empty list of trusted audience
        identifiers, or a one-arity resolver returning that list, forwarded
        unchanged to `Attesto.Token.verify/3`. Configure this per protected
        resource when it accepts RFC 8707 resource-audienced tokens. An
        explicit list or resolver replaces the configured-audience policy, so
        include `config.audience` when it should remain accepted. When absent,
        the configured single-audience behavior is unchanged. Resolver safety
        and fail-closed semantics are documented on `Attesto.Token.verify/3`.
      * `:origin` - the external origin of this resource server as clients
        address it, such as `"https://api.example"` or
        `"https://api.example:8443"`: an `https` URL with a host, an optional
        port, and no path, userinfo, query, or fragment. The DPoP `htu` a
        proof must sign is then this origin followed by `conn.request_path`,
        and the request's scheme, `Host` header, and port are not used.
        Set it on every resource server that accepts DPoP-bound tokens; see
        "Choosing the DPoP target URI" below. Mutually exclusive with `:htu`.
      * `:htu` - `(conn -> https_uri_string)` building the request URI
        (without query/fragment) a DPoP proof must sign, for a resource
        server that answers on several origins or whose proxy rewrites the
        request path. Build it from configured origins, not from request
        headers. Mutually exclusive with `:origin`.
      * `:credential_from_conn` - optional fallback
        `(conn -> {:ok, :bearer | :dpop, token} | :missing)`. Use this for
        host-owned credential channels such as first-party cookies. The
        standard `Authorization` header remains authoritative when present;
        this callback is consulted only when no usable header credential is
        present.
      * `:bearer_methods` - standard RFC 6750 Bearer-token presentation
        methods this resource server accepts. Allowed values are `:header` /
        `"header"` (RFC 6750 §2.1 `Authorization: Bearer`) and `:body` /
        `"body"` (RFC 6750 §2.2 form-body `access_token`). Defaults to
        `[:header]`. Add `:body` only when the protected-resource metadata
        advertises body support and the deployment accepts the logging,
        caching, retry, and replay risks of credentials in request bodies.
        The URI-query method is intentionally unsupported. This setting does
        not disable `Authorization: DPoP`, mTLS binding, or a host-owned
        `:credential_from_conn` fallback.
      * `:claims_key` - the `conn.assigns` key the verified claims are put
        under (default `:attesto_claims`).
      * `:send_error`, `:www_authenticate`, `:no_store` - optional transport
        hooks forwarded to `Attesto.Plug.OAuthError` so a host can keep its
        own JSON error envelope while Attesto owns the RFC status/challenge
        semantics.
      * `:resource_metadata` - the URL of this resource's protected-resource
        metadata (RFC 9728), or a `(conn -> url)` / MFA callback resolving it.
        The URL is advertised as a `resource_metadata` auth-param on every 401
        `WWW-Authenticate` challenge (RFC 9728 §5.1) so a refused client can
        discover the authorization server.
      * `:challenge_scopes` - scope tokens (RFC 6749 §3.3) or a callback as in
        `Attesto.Plug.OAuthError.unauthorized/4`. A non-empty list adds `scope`
        to every built-in 401 challenge. A custom `:www_authenticate` hook
        replaces challenge handling and receives no `scope` from this option.
      * `:allow_http` - permits an HTTP `:resource_metadata` URL for deliberate
        development use. Defaults to `false`.

        plug Attesto.Plug.Authenticate,
          config: &MyApp.Attesto.config/0,
          origin: "https://api.example",
          replay_check: &MyApp.DPoPReplay.check_and_record/2,
          cert_der: &MyApp.TLS.client_cert_der/1

    ## Choosing the DPoP target URI

    RFC 9449 §4.3 binds a proof to the URI of the request it was made for, so
    that a proof sent to one server cannot be replayed to another. That holds
    only if the URI a proof is compared against names this server whatever
    the request says, so `:origin` or `:htu` is required whenever DPoP is
    enabled. Without a pinned target URI, `conn.host` comes from the client's
    `Host` header and the scheme and port can differ behind a TLS-terminating
    proxy, so a resource server with no pin refuses to start unless DPoP is
    disabled (by omitting `:replay_check` without
    `dpop_replay_unprotected_acknowledged?: true`).

    Set `:origin` to the origin clients use. Use `:htu` instead when the
    resource server answers on several origins or behind a path-rewriting
    proxy.
    """

    @behaviour Plug

    import Plug.Conn

    alias Attesto.DPoP
    alias Attesto.MTLS
    alias Attesto.NumericDate
    alias Attesto.Plug.OAuthError
    alias Attesto.StepUp.Requirement
    alias Attesto.Token

    require Logger

    @default_claims_key :attesto_claims
    @default_bearer_methods [:header]
    @supported_bearer_methods [:header, :body]

    @doc """
    Whether a plug built from `opts` can accept a DPoP-scheme request.

    It can when `:replay_check` is a 2-arity function or
    `dpop_replay_unprotected_acknowledged?: true` is set. Without either, every
    DPoP request is refused with `replay_check_unconfigured`, so the resource
    accepts Bearer (and mTLS-bound) tokens only.

    Resource metadata uses this to decide whether to advertise
    `dpop_signing_alg_values_supported` (RFC 9728 §2), so the advertisement and
    the plug's behavior come from the same rule.
    """
    @spec accepts_dpop?(keyword()) :: boolean()
    def accepts_dpop?(opts) when is_list(opts) do
      is_function(Keyword.get(opts, :replay_check), 2) or
        Keyword.get(opts, :dpop_replay_unprotected_acknowledged?, false) == true
    end

    @impl Plug
    def init(opts), do: normalize_options(opts)

    @doc """
    Validate and normalize plug options.

    Wrapper plugs that enforce their own boot-time DPoP origin policy and
    inject `:htu` per request (such as `AttestoMCP.Plug.Authenticate`) pass
    `require_dpop_pin?: false` so initialization still validates every option
    without requiring a static `:origin` or literal `:htu` callback up front.
    """
    @spec normalize_options(keyword(), keyword()) :: keyword()
    def normalize_options(opts, init_opts \\ []) when is_list(opts) and is_list(init_opts) do
      # RFC 9449 §8: a `use_dpop_nonce` challenge is only actionable if it
      # carries a `DPoP-Nonce` header for the client to echo. If the host
      # wires a `:nonce_check` (which can demand a nonce) it MUST also wire
      # a `:nonce_issue` to mint one, or the challenge is a dead end. Fail
      # at boot, not at the first nonce-less request.
      if Keyword.has_key?(opts, :nonce_check) and not Keyword.has_key?(opts, :nonce_issue) do
        raise ArgumentError,
              "Attesto.Plug.Authenticate: :nonce_check requires :nonce_issue so a " <>
                "use_dpop_nonce challenge can carry a DPoP-Nonce header."
      end

      validate_htu_options!(opts, Keyword.get(init_opts, :require_dpop_pin?, true))
      validate_dpop_required!(opts)
      validate_dpop_algs!(opts)
      OAuthError.validate_challenge_scopes!(opts)

      opts
      |> Keyword.put(:bearer_methods, bearer_methods(opts))
      |> normalize_step_up()
    end

    defp validate_htu_options!(opts, require_dpop_pin?) do
      validate_htu_fn!(opts)
      validate_origin_opt!(opts)
      if require_dpop_pin?, do: require_dpop_pin!(opts)
    end

    defp validate_dpop_required!(opts) do
      case Keyword.get(opts, :dpop_bound_access_tokens_required, false) do
        false ->
          :ok

        true ->
          if not accepts_dpop?(opts) do
            raise ArgumentError,
                  "Attesto.Plug.Authenticate: :dpop_bound_access_tokens_required requires " <>
                    ":replay_check or dpop_replay_unprotected_acknowledged?: true"
          end

        other ->
          raise ArgumentError,
                "Attesto.Plug.Authenticate: :dpop_bound_access_tokens_required must be a boolean; " <>
                  "got #{inspect(other)}"
      end
    end

    defp validate_dpop_algs!(opts) do
      case Keyword.fetch(opts, :dpop_algs) do
        :error ->
          :ok

        {:ok, algorithms} ->
          post_quantum =
            case Keyword.get(opts, :config) do
              %Attesto.Config{post_quantum_signatures: enabled} -> enabled
              _dynamic_or_other -> true
            end

          DPoP.validate_dpop_algs!(algorithms,
            caller: "Attesto.Plug.Authenticate",
            post_quantum: post_quantum
          )

          :ok
      end
    end

    defp validate_htu_fn!(opts) do
      has_htu? = Keyword.has_key?(opts, :htu)

      if has_htu? and not is_function(Keyword.get(opts, :htu), 1) do
        raise ArgumentError,
              "Attesto.Plug.Authenticate: :htu must be a 1-arity function (conn -> uri); " <>
                "got #{inspect(Keyword.get(opts, :htu))}"
      end

      if Keyword.has_key?(opts, :origin) and has_htu? do
        raise ArgumentError,
              "Attesto.Plug.Authenticate: set either :origin or :htu, not both; " <>
                ":htu builds the whole DPoP target URI."
      end
    end

    defp validate_origin_opt!(opts) do
      with {:ok, origin} <- Keyword.fetch(opts, :origin),
           false <- origin?(origin) do
        raise ArgumentError,
              "Attesto.Plug.Authenticate: :origin must be an https URL with a host, an " <>
                "optional port, and no path, userinfo, query, or fragment " <>
                "(e.g. \"https://api.example\"); got #{inspect(origin)}"
      end
    end

    defp require_dpop_pin!(opts) do
      if accepts_dpop?(opts) and not Keyword.has_key?(opts, :origin) and not Keyword.has_key?(opts, :htu) do
        raise ArgumentError,
              "Attesto.Plug.Authenticate: a mount that accepts DPoP requires :origin or :htu " <>
                "(so the request Host header cannot select the expected DPoP htu)."
      end
    end

    defp origin?(origin), do: Attesto.URI.origin?(origin)

    # RFC 9470: a route may declare a step-up requirement (`step_up:
    # [acr_values: [...], max_age: ...]` or a `%Attesto.StepUp.Requirement{}`).
    # Parse + validate it at boot so a malformed requirement fails closed here
    # rather than silently never (or always) challenging at request time.
    defp normalize_step_up(opts) do
      case Keyword.fetch(opts, :step_up) do
        :error -> opts
        {:ok, spec} -> Keyword.put(opts, :step_up, Requirement.parse(spec))
      end
    end

    @impl Plug
    def call(conn, opts) do
      config = resolve_config(opts)

      case resolve_dpop_challenge_algs(opts, config) do
        {:ok, opts} ->
          conn =
            conn
            |> put_private(:attesto_dpop_algs, Keyword.get(opts, :dpop_algs))
            |> put_private(:attesto_dpop_required, dpop_required?(opts))

          authenticate_request(conn, config, opts)

        {:error, :empty_dpop_algs} ->
          Logger.error("Attesto DPoP algorithm policy left no accepted algorithms")
          opts = Keyword.delete(opts, :dpop_algs)

          conn =
            conn
            |> put_private(:attesto_dpop_algs, nil)
            |> put_private(:attesto_dpop_required, dpop_required?(opts))

          OAuthError.unauthorized(
            conn,
            :dpop,
            "invalid_dpop_proof",
            error_opts(opts, maybe_description(opts, :invalid_alg, "DPoP proof verification failed"))
          )
      end
    end

    defp authenticate_request(conn, config, opts) do
      # The DPoP proof is verified before the token (its `jkt` is an input to
      # token verification), but its replay identity is claimed only after - see
      # `verify_dpop_proof/4`. Claiming earlier would let an unauthenticated
      # request write to the replay store.
      with {:ok, scheme, token} <- authorization(conn, opts),
           :ok <- require_dpop_scheme(scheme, opts),
           {:ok, dpop_jkt, dpop_replay_key, replay_ttl} <- verify_dpop(conn, scheme, token, config, opts),
           {:ok, mtls_thumb} <- cert_thumbprint(conn, opts),
           {:ok, claims} <- verify_token(config, token, dpop_jkt, mtls_thumb, opts),
           :ok <- claim_dpop_jti(dpop_replay_key, replay_ttl, opts) do
        conn = assign(conn, Keyword.get(opts, :claims_key, @default_claims_key), claims)

        # RFC 9470 §3: after the token is verified, enforce any route step-up
        # requirement against its authentication-context claims; an unsatisfied
        # requirement halts with the `insufficient_user_authentication` challenge.
        case step_up_check(claims, opts) do
          :ok ->
            conn

          {:challenge, challenge} ->
            OAuthError.insufficient_user_authentication(conn, step_up_scheme(claims), challenge, error_opts(opts, []))
        end
      else
        :missing ->
          missing_authorization(conn, opts)

        :malformed ->
          malformed_authorization(conn, opts)

        {:dpop_error, :use_dpop_nonce} ->
          dpop_nonce_challenge(conn, opts)

        {:dpop_error, reason} ->
          OAuthError.unauthorized(
            conn,
            :dpop,
            "invalid_dpop_proof",
            error_opts(opts, maybe_description(opts, reason, "DPoP proof verification failed"))
          )

        {:certificate_error, reason} ->
          OAuthError.unauthorized(
            conn,
            challenge_scheme(conn, opts),
            "invalid_token",
            error_opts(opts, maybe_description(opts, reason, "token verification failed"))
          )

        {:token_error, reason} ->
          OAuthError.unauthorized(
            conn,
            token_error_scheme(conn, reason, opts),
            "invalid_token",
            error_opts(opts, maybe_description(opts, reason, "token verification failed"))
          )

        {:scope_error, required} ->
          OAuthError.insufficient_scope(
            conn,
            required,
            scheme_for(conn),
            error_opts(opts, [])
          )

        {:token_service_error, _reason} ->
          OAuthError.temporarily_unavailable(conn, error_opts(opts, []))
      end
    end

    # ----- authorization header -----

    defp authorization(conn, opts) do
      case get_req_header(conn, "authorization") do
        [value] -> parse_authorization(value, opts)
        [] -> fallback_authorization(conn, opts)
        _ -> :malformed
      end
    end

    defp require_dpop_scheme(:dpop, _opts), do: :ok

    defp require_dpop_scheme(:bearer, opts) do
      if dpop_required?(opts), do: {:token_error, :dpop_proof_required}, else: :ok
    end

    @sender_constraint_reasons ~w(
      invalid_dpop_jkt invalid_mtls_thumbprint
      dpop_proof_required dpop_binding_mismatch dpop_proof_unexpected
      mtls_cert_required mtls_binding_mismatch mtls_cert_unexpected
      conflicting_confirmation unsupported_confirmation
    )

    @doc "Token verification failure descriptions corresponding to sender-constraint mismatches."
    @spec sender_constraint_reasons() :: [String.t()]
    def sender_constraint_reasons, do: @sender_constraint_reasons

    @doc """
    Classify an OAuth HTTP error response (`status` and decoded `body` map) into
    a bounded telemetry outcome atom.
    """
    @spec classify_refusal(integer(), term()) :: atom()
    def classify_refusal(503, _body), do: :verifier_unavailable

    def classify_refusal(status, %{"error" => error} = body) when is_integer(status) do
      error_outcome(error, Map.get(body, "error_description"), status)
    end

    def classify_refusal(status, _body) when is_integer(status), do: status_outcome(status)

    defp error_outcome("insufficient_scope", _description, _status), do: :insufficient_scope
    defp error_outcome("use_dpop_nonce", _description, _status), do: :dpop_nonce_required
    defp error_outcome("invalid_dpop_proof", "replay", _status), do: :dpop_replay
    defp error_outcome("invalid_dpop_proof", _description, _status), do: :invalid_dpop_proof
    defp error_outcome("insufficient_user_authentication", _description, _status), do: :step_up_required
    defp error_outcome("invalid_token", description, _status), do: token_outcome(description)
    defp error_outcome(_error, _description, status), do: status_outcome(status)

    defp token_outcome("missing or malformed Authorization header"), do: :missing_credentials
    defp token_outcome("expired"), do: :token_expired
    defp token_outcome("not_yet_valid"), do: :token_not_yet_valid
    defp token_outcome("invalid_audience"), do: :invalid_audience
    defp token_outcome("invalid_issuer"), do: :invalid_issuer
    defp token_outcome("request is not authenticated"), do: :unauthenticated
    defp token_outcome("request was not authenticated by this protected-resource boundary"), do: :unauthenticated
    defp token_outcome(reason) when reason in @sender_constraint_reasons, do: :sender_constraint_mismatch
    defp token_outcome(_reason), do: :invalid_token

    defp status_outcome(401), do: :invalid_token
    defp status_outcome(403), do: :insufficient_scope
    defp status_outcome(503), do: :verifier_unavailable
    defp status_outcome(_status), do: :other

    @doc "Compute the expected DPoP `htu` by joining a pinned `origin` and `request_path`."
    @spec origin_htu(String.t(), String.t()) :: String.t()
    def origin_htu(origin, request_path) when is_binary(origin) and is_binary(request_path) do
      String.trim_trailing(origin, "/") <> request_path
    end

    @doc "Resolve the expected DPoP `htu` from `conn` and plug `opts` without consulting `Host`."
    @spec expected_htu(Plug.Conn.t(), keyword()) :: {:ok, String.t()} | {:error, :invalid_http_uri}
    def expected_htu(conn, opts), do: htu(conn, opts)

    @doc """
    Parse an HTTP `Authorization` header value into `{:ok, :bearer | :dpop, token}`
    or `:malformed`. Requires a token68 credential, allowing extra spaces after the scheme
    and optional HTTP whitespace at the end of the field.
    """
    @spec parse_authorization(term()) :: {:ok, :bearer | :dpop, String.t()} | :malformed
    def parse_authorization(value) when is_binary(value) do
      case String.split(value, " ", parts: 2) do
        [scheme, token] ->
          case String.downcase(scheme) do
            "bearer" -> authorization_token(:bearer, token)
            "dpop" -> authorization_token(:dpop, token)
            _ -> :malformed
          end

        _ ->
          :malformed
      end
    end

    def parse_authorization(_value), do: :malformed

    defp parse_authorization(value, opts) do
      case parse_authorization(value) do
        {:ok, :bearer, token} ->
          if bearer_method?(opts, :header), do: {:ok, :bearer, token}, else: :malformed

        other ->
          other
      end
    end

    @token68 ~r/\A *([A-Za-z0-9._~+\/-]+=*)[ \t]*\z/

    defp authorization_token(scheme, token) do
      case Regex.run(@token68, token, capture: :all_but_first) do
        [credential] -> {:ok, scheme, credential}
        nil -> :malformed
      end
    end

    # RFC 6750 §2.2 permits bearer tokens in an application/x-www-form-urlencoded
    # request body. Keep this opt-in and fallback-only: an Authorization header
    # remains the primary credential channel, and GET query tokens are
    # intentionally not accepted here.
    defp form_body_authorization(%Plug.Conn{method: "POST", body_params: %{"access_token" => token}} = conn)
         when is_binary(token) do
      if form_urlencoded?(conn), do: authorization_token(:bearer, token), else: :missing
    end

    defp form_body_authorization(_conn), do: :missing

    defp fallback_authorization(conn, opts) do
      case custom_authorization(conn, opts) do
        :missing -> maybe_form_body_authorization(conn, opts)
        result -> result
      end
    end

    defp maybe_form_body_authorization(conn, opts) do
      if bearer_method?(opts, :body) do
        form_body_authorization(conn)
      else
        :missing
      end
    end

    defp form_urlencoded?(conn) do
      conn
      |> get_req_header("content-type")
      |> Enum.any?(fn value ->
        value
        |> String.downcase()
        |> String.starts_with?("application/x-www-form-urlencoded")
      end)
    end

    defp custom_authorization(conn, opts) do
      case Keyword.get(opts, :credential_from_conn) do
        fun when is_function(fun, 1) ->
          normalize_custom_authorization(fun.(conn))

        _ ->
          :missing
      end
    end

    defp normalize_custom_authorization({:ok, scheme, token}) when scheme in [:bearer, :dpop] and is_binary(token) do
      case String.trim(token) do
        "" -> :missing
        token -> {:ok, scheme, token}
      end
    end

    defp normalize_custom_authorization(:missing), do: :missing
    defp normalize_custom_authorization(_other), do: :missing

    defp bearer_method?(opts, method), do: method in bearer_methods(opts)

    defp bearer_methods(opts) do
      opts
      |> Keyword.get(:bearer_methods, @default_bearer_methods)
      |> normalize_bearer_methods()
    end

    defp normalize_bearer_methods(methods) when is_list(methods) do
      normalized = Enum.map(methods, &normalize_bearer_method/1)

      if normalized != [] and normalized == Enum.uniq(normalized) and
           Enum.all?(normalized, &(&1 in @supported_bearer_methods)) do
        normalized
      else
        raise ArgumentError,
              "Attesto.Plug.Authenticate: :bearer_methods must be a non-empty list of distinct " <>
                "RFC 6750 methods accepted by this resource server " <>
                "(#{inspect(@supported_bearer_methods)}); got #{inspect(methods)}."
      end
    end

    defp normalize_bearer_methods(methods) do
      raise ArgumentError,
            "Attesto.Plug.Authenticate: :bearer_methods must be a non-empty list of distinct " <>
              "RFC 6750 methods accepted by this resource server " <>
              "(#{inspect(@supported_bearer_methods)}); got #{inspect(methods)}."
    end

    defp normalize_bearer_method(:header), do: :header
    defp normalize_bearer_method("header"), do: :header
    defp normalize_bearer_method(:body), do: :body
    defp normalize_bearer_method("body"), do: :body
    defp normalize_bearer_method(other), do: other

    # ----- DPoP proof -----

    # Only a DPoP-scheme request carries a proof. A Bearer request is not
    # DPoP-bound here; if the token itself demands DPoP, Token.verify
    # returns :dpop_proof_required and we surface it as invalid_token.
    defp verify_dpop(conn, :dpop, token, config, opts) do
      case get_req_header(conn, "dpop") do
        [proof] ->
          verify_dpop_proof(conn, proof, token, config, opts)

        _ ->
          {:dpop_error, :missing_proof}
      end
    end

    # RFC 9449 §7.1: a DPoP proof is bound to the `DPoP` authentication
    # scheme. A request that carries a `DPoP` header while presenting its
    # token under `Authorization: Bearer` is mixing schemes - the proof is
    # not validated against anything and an mTLS- or bearer-bound token
    # could be shipped alongside an arbitrary proof. Reject it and steer
    # the client to the DPoP scheme rather than ignoring the header.
    defp verify_dpop(conn, :bearer, _token, _config, _opts) do
      case get_req_header(conn, "dpop") do
        [_ | _] -> {:dpop_error, :dpop_scheme_required}
        _ -> {:ok, nil, nil, nil}
      end
    end

    # RFC 9449 §11.1: without a replay check, a captured proof is replayable
    # within the iat window. `Attesto.DPoP.verify_proof/2` treats an absent
    # `:replay_check` as "no replay protection" and returns :ok, so an
    # unwired plug would silently authenticate replays. Fail closed: refuse
    # the DPoP request unless the host wired `:replay_check` or explicitly
    # acknowledged running unprotected. This is scoped to DPoP requests, so
    # a Bearer/mTLS-only deployment is never forced to provide a replay
    # store it has no use for.
    # The proof is validated here but its `jti` is NOT yet claimed, and the
    # ordering is deliberate. `:replay_check` is a check-AND-record operation:
    # the default (`Attesto.DPoP.ReplayCache.check_and_record/2`) claims the
    # identifier with `:ets.insert_new/2` in the same step that tests it.
    # Running it during proof validation would mean an unauthenticated caller
    # writes a row on every request: a DPoP proof is signed by a key the caller
    # generated, so anyone can mint a valid one, pair it with any string in the
    # `Authorization` header, and grow an unbounded table for the cost of a
    # signature.
    #
    # So the `jti` travels out of here unclaimed and is claimed by
    # `claim_dpop_jti/3` once the access token has verified. Nothing about the
    # guarantee changes: the claim still happens before the request is served,
    # it is still the same atomic check-and-record, and a replayed `jti` on an
    # otherwise-valid request is still refused (RFC 9449 §11.1).
    #
    # What changes is the population that can write: a caller must now present
    # a token this server issued before its proof costs the store anything.
    # The claim is deliberately NOT deferred past that point - a request that
    # authenticates and is then refused a step-up challenge (RFC 9470) has
    # still had its proof claimed, because by then the proof HAS been used
    # against a valid token and must not be replayable.
    defp verify_dpop_proof(conn, proof, token, config, opts) do
      if accepts_dpop?(opts) do
        case htu(conn, opts) do
          {:ok, http_uri} ->
            verify_dpop_signature(conn, proof, token, http_uri, config, opts)

          {:error, reason} ->
            {:dpop_error, reason}
        end
      else
        {:dpop_error, :replay_check_unconfigured}
      end
    end

    defp verify_dpop_signature(conn, proof, token, http_uri, config, opts) do
      verify_opts =
        [http_method: conn.method, http_uri: http_uri, access_token: token]
        |> put_opt(:post_quantum, post_quantum_signatures?(config))
        |> put_opt(:accepted_algs, Keyword.get(opts, :dpop_algs))
        |> put_opt(:nonce_check, Keyword.get(opts, :nonce_check))
        |> put_opt(:now, Keyword.get(opts, :now))
        |> put_opt(:max_age_seconds, Keyword.get(opts, :dpop_max_age_seconds))
        |> put_opt(:allow_http, Keyword.get(opts, :allow_http))

      case DPoP.verify_proof(proof, verify_opts) do
        # Record and report the bounded, namespaced `replay_key`, not the raw
        # client-chosen `jti`. `jkt` flows out for the token `cnf.jkt` check.
        {:ok, %{jkt: jkt, replay_key: replay_key, replay_ttl: ttl}} ->
          {:ok, jkt, replay_key, ttl}

        {:error, reason} ->
          {:dpop_error, reason}
      end
    end

    defp post_quantum_signatures?(%Attesto.Config{post_quantum_signatures: enabled}), do: enabled
    defp post_quantum_signatures?(_custom_verifier_config), do: false

    # Claim the proof's replay identity (the bounded, namespaced `replay_key`)
    # once the token behind it has verified. A Bearer/mTLS request carries no
    # proof and has nothing to claim.
    defp claim_dpop_jti(nil, _ttl, _opts), do: :ok

    defp claim_dpop_jti(replay_key, ttl_seconds, opts) when is_binary(replay_key) do
      case Keyword.get(opts, :replay_check) do
        fun when is_function(fun, 2) ->
          # The accepted results mirror `Attesto.DPoP.check_replay/2` exactly.
          # Accepting any `{:error, _}` here would turn a replay-store outage
          # (`{:error, :unavailable}` from a host's shared store, say) into a
          # 401 `invalid_dpop_proof`, blaming the client for a server fault and
          # hiding the outage. An unsupported return is a host integration bug
          # and is raised, not translated.
          case fun.(replay_key, ttl_seconds) do
            :ok ->
              :ok

            {:error, :replay} ->
              # RFC 9449 §11.1. Emitted here rather than in
              # `Attesto.DPoP.check_replay/2`, because this plug defers the
              # replay claim until the token has verified. Telemetry receives
              # the same bounded `replay_key` passed to the replay store.
              Attesto.Telemetry.dpop_replay_detected(replay_key)
              {:dpop_error, :replay}

            _other ->
              raise ArgumentError,
                    "Attesto.Plug.Authenticate :replay_check must return :ok or {:error, :replay}"
          end

        _ ->
          # `accepts_dpop?/1` already allowed this request through on the
          # host's explicit acknowledgement that it runs without replay
          # protection.
          :ok
      end
    end

    # ----- access token -----

    defp verify_token(config, token, dpop_jkt, mtls_thumb, opts) do
      verify_opts =
        [dpop_jkt: dpop_jkt, mtls_cert_thumbprint: mtls_thumb] ++
          Keyword.take(opts, [:trusted_audiences, :allow_ambient_mtls, :pairwise_subject_salt])

      opts
      |> Keyword.get(:verify)
      |> invoke_verifier(config, token, verify_opts)
      |> normalize_verifier_result(verify_opts, opts)
    end

    defp normalize_verifier_result({:ok, claims}, verify_opts, _opts) when is_map(claims) and not is_struct(claims) do
      case Token.check_confirmation(claims, verify_opts) do
        :ok -> {:ok, claims}
        {:error, reason} -> {:token_error, reason}
      end
    end

    defp normalize_verifier_result({:ok, claims}, _verify_opts, _opts) do
      raise ArgumentError,
            "Attesto.Plug.Authenticate :verify must return {:ok, claims} with a plain map; " <>
              "got #{inspect({:ok, claims})}"
    end

    defp normalize_verifier_result({:error, :insufficient_scope}, _verify_opts, opts),
      do: {:scope_error, required_scopes(opts)}

    defp normalize_verifier_result({:error, {:temporarily_unavailable, reason}}, _verify_opts, _opts),
      do: {:token_service_error, reason}

    defp normalize_verifier_result({:error, {:jwks_refresh_failed, reason}}, _verify_opts, _opts),
      do: {:token_service_error, reason}

    defp normalize_verifier_result({:error, reason}, _verify_opts, _opts), do: {:token_error, reason}

    defp normalize_verifier_result(other, _verify_opts, _opts) do
      raise ArgumentError,
            "Attesto.Plug.Authenticate :verify must return {:ok, claims} or " <>
              "{:error, reason}; got #{inspect(other)}"
    end

    defp required_scopes(opts) do
      case Keyword.get(opts, :required_scopes, []) do
        scopes when is_list(scopes) ->
          if Enum.all?(scopes, &is_binary/1),
            do: scopes,
            else: raise(ArgumentError, ":required_scopes must be a list of strings; got #{inspect(scopes)}")

        other ->
          raise ArgumentError, ":required_scopes must be a list of strings; got #{inspect(other)}"
      end
    end

    defp invoke_verifier(nil, config, token, verify_opts), do: Token.verify(config, token, verify_opts)

    defp invoke_verifier(fun, config, token, verify_opts) when is_function(fun, 3), do: fun.(config, token, verify_opts)

    defp invoke_verifier({module, fun}, config, token, verify_opts) when is_atom(module) and is_atom(fun),
      do: apply(module, fun, [config, token, verify_opts])

    defp invoke_verifier({module, fun, extra}, config, token, verify_opts)
         when is_atom(module) and is_atom(fun) and is_list(extra),
         do: apply(module, fun, [config, token, verify_opts | extra])

    defp invoke_verifier(other, _config, _token, _verify_opts) do
      raise ArgumentError,
            "Attesto.Plug.Authenticate :verify must be a 3-arity function or MFA tuple; " <>
              "got #{inspect(other)}"
    end

    defp safe_error_description(reason, _fallback) when is_atom(reason), do: Atom.to_string(reason)

    defp safe_error_description(reason, _fallback) when is_binary(reason) do
      if String.valid?(reason), do: reason, else: "verification failed"
    end

    defp safe_error_description(_reason, fallback), do: fallback

    defp maybe_description(opts, reason, fallback) do
      if Keyword.get(opts, :include_error_description, true) do
        [description: safe_error_description(reason, fallback)]
      else
        []
      end
    end

    defp missing_authorization(conn, opts) do
      if Keyword.get(opts, :missing_credentials_challenge) == :bare_bearer do
        OAuthError.missing_credentials(conn, challenge_scheme(conn, opts), error_opts(opts, []))
      else
        OAuthError.unauthorized(
          conn,
          challenge_scheme(conn, opts),
          "invalid_token",
          error_opts(opts, description: "missing or malformed Authorization header")
        )
      end
    end

    defp malformed_authorization(conn, opts) do
      description =
        if Keyword.get(opts, :missing_credentials_challenge) == :bare_bearer,
          do: "malformed Authorization header",
          else: "missing or malformed Authorization header"

      OAuthError.unauthorized(
        conn,
        challenge_scheme(conn, opts),
        "invalid_token",
        error_opts(opts, description: description)
      )
    end

    defp dpop_nonce_challenge(conn, opts) do
      case issue_nonce(opts) do
        {:ok, nonce} ->
          OAuthError.unauthorized(conn, :dpop, "use_dpop_nonce", error_opts(opts, dpop_nonce: nonce))

        :error ->
          OAuthError.unauthorized(
            conn,
            :dpop,
            "invalid_dpop_proof",
            error_opts(opts, maybe_description(opts, :invalid_nonce, "DPoP proof verification failed"))
          )
      end
    end

    # ----- mTLS thumbprint -----

    defp cert_thumbprint(conn, opts) do
      case Keyword.get(opts, :cert_der) do
        nil -> {:ok, nil}
        fun when is_function(fun, 1) -> thumbprint_of(fun.(conn))
      end
    end

    defp thumbprint_of(nil), do: {:ok, nil}

    defp thumbprint_of(der) when is_binary(der) and byte_size(der) > 0 do
      case MTLS.compute_thumbprint(der) do
        {:ok, thumb} -> {:ok, thumb}
        {:error, _} -> {:certificate_error, :invalid_certificate}
      end
    end

    defp thumbprint_of(_invalid), do: {:certificate_error, :invalid_certificate}

    # ----- helpers -----

    defp resolve_config(opts) do
      case Keyword.fetch!(opts, :config) do
        fun when is_function(fun, 0) -> fun.()
        {module, fun} when is_atom(module) and is_atom(fun) -> apply(module, fun, [])
        {module, fun, args} when is_atom(module) and is_atom(fun) and is_list(args) -> apply(module, fun, args)
        config -> config
      end
    end

    # Build the request URL string directly rather than constructing a
    # partial `%URI{}` and round-tripping through `URI.to_string/1`:
    # building the struct field-by-field trips a dialyzer
    # `call_without_opaque` warning on the `URI.to_string/1` call. The
    # output matches `URI.to_string/1` exactly, including its elision of
    # the scheme's default port (443 for https, 80 for http). Query and
    # fragment are intentionally omitted - the engine compares against the
    # normalized htu.
    #
    # A configured `:origin` takes the place of the request's scheme, host,
    # and port, so a proof made for another server cannot be matched by
    # sending that server's name in the `Host` header.
    defp htu(conn, opts) do
      case {Keyword.get(opts, :htu), Keyword.get(opts, :origin)} do
        {fun, _origin} when is_function(fun, 1) ->
          case fun.(conn) do
            value when is_binary(value) and value != "" -> {:ok, value}
            _invalid -> {:error, :invalid_http_uri}
          end

        {_htu, origin} when is_binary(origin) ->
          {:ok, origin_htu(origin, conn.request_path)}

        _default ->
          {:error, :invalid_http_uri}
      end
    end

    defp issue_nonce(opts) do
      case Keyword.get(opts, :nonce_issue) do
        fun when is_function(fun, 0) ->
          case fun.() do
            nonce when is_binary(nonce) and nonce != "" -> {:ok, nonce}
            _invalid -> :error
          end

        _ ->
          :error
      end
    end

    # A `:dpop_proof_required` token error means the access token is
    # sender-constrained to a DPoP key (`cnf.jkt`) but was not presented
    # with a valid proof - e.g. a DPoP-bound token sent under `Bearer`
    # with no DPoP header. RFC 9449 §7.1 says the resource server answers
    # such a binding failure with a `DPoP` challenge so the client knows
    # to re-present the token under the DPoP scheme. Steer there
    # regardless of whether this particular request carried a DPoP header.
    defp token_error_scheme(_conn, :dpop_proof_required, _opts), do: :dpop
    defp token_error_scheme(conn, _reason, opts), do: challenge_scheme(conn, opts)

    defp challenge_scheme(conn, opts) do
      if dpop_required?(opts), do: :dpop, else: scheme_for(conn)
    end

    defp dpop_required?(opts), do: Keyword.get(opts, :dpop_bound_access_tokens_required, false) == true

    defp scheme_for(conn) do
      case get_req_header(conn, "dpop") do
        [_ | _] -> :dpop
        _ -> :bearer
      end
    end

    defp put_opt(opts, _key, nil), do: opts
    defp put_opt(opts, key, value), do: Keyword.put(opts, key, value)

    defp error_opts(opts, extra) do
      opts
      |> Keyword.take([
        :send_error,
        :www_authenticate,
        :no_store,
        :resource_metadata,
        :challenge_scopes,
        :dpop_algs,
        :allow_http
      ])
      |> Keyword.merge(extra)
    end

    @doc false
    @spec dpop_challenge_options(keyword()) :: keyword()
    def dpop_challenge_options(opts) when is_list(opts) do
      validate_dpop_algs!(opts)

      if accepts_dpop?(opts) do
        config = if Keyword.has_key?(opts, :config), do: resolve_config(opts)

        case resolve_dpop_challenge_algs(opts, config) do
          {:ok, resolved} ->
            resolved

          {:error, :empty_dpop_algs} ->
            raise ArgumentError,
                  "Attesto.Plug.Authenticate: :dpop_algs enables no runtime-supported " <>
                    "algorithm under the configured post-quantum policy"
        end
      else
        Keyword.delete(opts, :dpop_algs)
      end
    end

    defp resolve_dpop_challenge_algs(opts, config) do
      if accepts_dpop?(opts) do
        alg_opts = [post_quantum: post_quantum_signatures?(config)]

        alg_opts =
          if Keyword.has_key?(opts, :dpop_algs),
            do: Keyword.put(alg_opts, :accepted_algs, Keyword.fetch!(opts, :dpop_algs)),
            else: alg_opts

        case DPoP.allowed_algs(alg_opts) do
          [] -> {:error, :empty_dpop_algs}
          algorithms -> {:ok, Keyword.put(opts, :dpop_algs, algorithms)}
        end
      else
        {:ok, Keyword.delete(opts, :dpop_algs)}
      end
    end

    # RFC 9470: evaluate the (init-parsed) route step-up requirement against the
    # verified token's authentication-context claims. No requirement => :ok.
    # The spec is normalized via `Requirement.parse/1` here as well as at
    # `init/1`, so a caller that invokes the plug without going through `init/1`
    # still gets a parsed, validated requirement rather than a raw keyword list.
    # `parse/1` is idempotent on an already-parsed `%Requirement{}`.
    defp step_up_check(claims, opts) do
      case Keyword.get(opts, :step_up) do
        nil ->
          :ok

        spec ->
          case Attesto.StepUp.evaluate(
                 Requirement.parse(spec),
                 claims,
                 NumericDate.now(opts, default: :system, invalid_override: :fallback)
               ) do
            :ok -> :ok
            {:error, :insufficient_user_authentication, challenge} -> {:challenge, challenge}
          end
      end
    end

    # The challenge scheme follows the token's own binding (a DPoP-bound token is
    # presented and re-challenged under DPoP), mirroring the scope-rejection path.
    defp step_up_scheme(%{"cnf" => %{"jkt" => jkt}}) when is_binary(jkt), do: :dpop
    defp step_up_scheme(_claims), do: :bearer
  end
else
  defmodule Attesto.Plug.Authenticate do
    @moduledoc "Requires the optional `:plug` dependency."

    @dep_error "Attesto.Plug.Authenticate requires the optional :plug dependency. " <>
                 "Add {:plug, \"~> 1.16\"} to your deps."

    def init(_opts), do: raise(@dep_error)
    def call(_conn, _opts), do: raise(@dep_error)
  end
end
