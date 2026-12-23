if Code.ensure_loaded?(Plug.Conn) do
  defmodule Attesto.Plug.OAuthError do
    @moduledoc """
    Render the RFC 6750 / RFC 9449 error responses for the Attesto plugs.

    Translates the verifier's error atoms into the wire responses a
    protected resource owes a client:

      * `invalid_token` (RFC 6750 §3.1) - 401 with a `WWW-Authenticate`
        challenge for the scheme the request used (`Bearer` or `DPoP`).
      * `invalid_dpop_proof` (RFC 9449 §7.1) - 401 with a `DPoP`
        challenge, for a DPoP proof that failed verification.
      * `use_dpop_nonce` (RFC 9449 §8) - 401 with a `DPoP` challenge and a
        fresh `DPoP-Nonce` header, telling the client to retry with the
        nonce.
      * `insufficient_scope` (RFC 6750 §3.1) - 403 naming the required
        scope.
      * `temporarily_unavailable` - 503 without an authentication challenge,
        for a verifier dependency outage that the client cannot correct.

    Each helper sets the status, the `WWW-Authenticate` header (and
    `DPoP-Nonce` when relevant), writes a small JSON body, and halts the
    pipeline. Hosts may override only the transport details with `:send_error`,
    `:www_authenticate`, and `:no_store` callbacks; the OAuth error code,
    status, and challenge semantics remain owned here. A `:send_error` hook
    receives `(conn, status, body)` and returns the connection after sending
    the response. The helper halts the connection the hook returns, so a
    refused request never reaches the next plug even when the hook does not
    call `Plug.Conn.halt/1`. This module is part of
    the optional `Attesto.Plug` layer; it only compiles when `Plug` is
    available.
    """

    import Plug.Conn

    alias Attesto.ResourceContext
    alias Attesto.Scope

    @type scheme :: :bearer | :dpop

    @doc """
    Respond 401 with a challenge and an empty JSON object body `{}` when a
    request omits credentials (RFC 6750 §3.1). The two-argument form uses
    `Bearer`; pass `:dpop` to the three-argument form for a DPoP-only resource.
    Honors `:send_error`,
    `:www_authenticate`, `:no_store`, `:resource_metadata`, and `:challenge_scopes`
    as in `unauthorized/4`. Halts.
    """
    @spec missing_credentials(Plug.Conn.t(), keyword()) :: Plug.Conn.t()
    def missing_credentials(conn, opts \\ []) do
      missing_credentials(conn, :bearer, opts)
    end

    @spec missing_credentials(Plug.Conn.t(), scheme(), keyword()) :: Plug.Conn.t()
    def missing_credentials(conn, scheme, opts) when scheme in [:bearer, :dpop] do
      params = unauthorized_params(conn, scheme, opts)
      challenge_str = if params == [], do: scheme_label(scheme), else: challenge(scheme, params)

      conn
      |> put_no_store(opts)
      |> put_www_authenticate(challenge_str, opts)
      |> send_error_body(401, %{}, opts)
    end

    @doc """
    Respond 401 with a `WWW-Authenticate` challenge for `scheme` carrying
    `error` (an OAuth error code string). Options: `:description`
    (`error_description`), `:dpop_nonce` (sets the `DPoP-Nonce` header, for
    `use_dpop_nonce`), and `:resource_metadata` (RFC 9728 §5.1: the URL of this
    resource's protected-resource metadata, or a `(conn -> url)` / MFA callback,
    advertised as a `resource_metadata` auth-param so the client can discover
    the authorization server). `allow_http: true` permits an HTTP metadata URL
    for deliberate development use.

    `:challenge_scopes` is a list of RFC 6749 §3.3 scope tokens, a `(conn -> list)`
    callback, or `{module, function}` / `{module, function, extra_args}`. MFA
    extras follow `conn`. A non-empty valid list produces one RFC 6750 §3
    `scope` auth-param. Derive callback results from trusted configuration.
    An empty list or invalid callback result omits the parameter. A
    callback exception reaches the host's error handling. A custom
    `:www_authenticate` hook handles the challenge entirely and receives no
    `scope` from this option. Halts.
    """
    @spec unauthorized(Plug.Conn.t(), scheme(), String.t(), keyword()) :: Plug.Conn.t()
    def unauthorized(conn, scheme, error, opts \\ []) do
      params =
        [{"error", error} | description_param(opts)] ++
          unauthorized_params(conn, scheme, opts)

      conn
      |> maybe_put_dpop_nonce(Keyword.get(opts, :dpop_nonce))
      |> put_no_store(opts)
      |> put_www_authenticate(challenge(scheme, params), opts)
      |> send_error(401, error, opts)
    end

    @doc """
    Respond RFC 9470 §3 `insufficient_user_authentication` (401): the presented
    token does not meet the route's step-up requirement.

    `challenge` is the `Attesto.StepUp` challenge map carrying the `:acr_values`
    (space-delimited) and/or `:max_age` the client must re-request at the
    authorization endpoint; both are appended as `WWW-Authenticate` auth-params.
    This is an *authentication* error (401, like `invalid_token`), built on the
    same machinery as `unauthorized/4`, honoring the same `:description`,
    `:resource_metadata`, `:challenge_scopes`, and `:send_error` /
    `:www_authenticate` / `:no_store` transport hooks. Halts.
    """
    @spec insufficient_user_authentication(Plug.Conn.t(), scheme(), map(), keyword()) :: Plug.Conn.t()
    def insufficient_user_authentication(conn, scheme, challenge, opts \\ []) when is_map(challenge) do
      description = Keyword.get(opts, :description, "requires a stronger or more recent authentication")

      params =
        [{"error", "insufficient_user_authentication"}, {"error_description", description}] ++
          step_up_params(challenge) ++ unauthorized_params(conn, scheme, opts)

      conn
      |> put_no_store(opts)
      |> put_www_authenticate(challenge(scheme, params), opts)
      |> send_error(401, "insufficient_user_authentication", Keyword.put(opts, :description, description))
    end

    # RFC 9470 §3: the unmet step-up dimensions, echoed so the client knows
    # exactly what to re-request. `acr_values` is already space-delimited; the
    # numeric `max_age` is stringified for the quoted-string auth-param.
    defp step_up_params(challenge) do
      []
      |> maybe_step_up_param("acr_values", Map.get(challenge, :acr_values))
      |> maybe_step_up_param("max_age", Map.get(challenge, :max_age))
    end

    defp maybe_step_up_param(params, _key, nil), do: params
    defp maybe_step_up_param(params, key, value), do: params ++ [{key, to_string(value)}]

    @doc """
    Respond 403 `insufficient_scope` naming the `required` scope list
    (RFC 6750 §3.1). The optional `opts` accepts `:resource_metadata` (RFC 9728
    §5.1: the URL of this resource's protected-resource metadata, advertised as
    a `resource_metadata` auth-param) and the SAME transport hooks
    `unauthorized/4` honors - `:send_error`, `:www_authenticate`, and
    `:no_store` - so a resource server can override the 403 response envelope and
    inject a per-conn challenge (e.g. a host-derived `resource_metadata` pointer)
    on the scope-rejection path too. The `insufficient_scope` error code, 403
    status, and the `error_description` / `scope` challenge semantics remain
    owned here. Halts.
    """
    @spec insufficient_scope(Plug.Conn.t(), [String.t()], scheme(), keyword()) :: Plug.Conn.t()
    def insufficient_scope(conn, required, scheme \\ :bearer, opts \\ [])

    # A keyword list in the `scheme` position is `opts` for the default Bearer
    # scheme: tolerate `insufficient_scope(conn, required, resource_metadata: url)`
    # so the RFC 9728 pointer is not silently dropped by the optional-arg order.
    def insufficient_scope(conn, required, opts, []) when is_list(opts) do
      insufficient_scope(conn, required, :bearer, opts)
    end

    def insufficient_scope(conn, required, scheme, opts) do
      scope = Enum.join(required, " ")
      description = "requires scope: #{scope}"

      params =
        [
          {"error", "insufficient_scope"},
          {"error_description", description},
          {"scope", scope}
        ] ++ resource_metadata_param(conn, opts) ++ dpop_alg_param(conn, scheme, opts)

      # Thread the host transport hooks exactly as `unauthorized/4` does. The
      # `error_description` is owned here, so it is forced into `opts` before
      # `send_error` reads it (overriding any caller `:description`) - this keeps
      # the default JSON body identical while letting `:send_error` /
      # `:www_authenticate` / `:no_store` override the envelope and challenge.
      conn
      |> put_no_store(opts)
      |> put_www_authenticate(challenge(scheme, params), opts)
      |> send_error(403, "insufficient_scope", Keyword.put(opts, :description, description))
    end

    @doc """
    Respond 503 `temporarily_unavailable` without a `WWW-Authenticate`
    challenge. The same `:send_error` and `:no_store` transport hooks accepted
    by the authentication helpers are honored. Internal failure details are
    deliberately omitted from the response. Halts.
    """
    @spec temporarily_unavailable(Plug.Conn.t(), keyword()) :: Plug.Conn.t()
    def temporarily_unavailable(conn, opts \\ []) do
      conn
      |> put_no_store(opts)
      |> send_error(503, "temporarily_unavailable", Keyword.delete(opts, :description))
    end

    # ----- internal -----

    @doc false
    @spec validate_challenge_scopes!(keyword()) :: :ok
    def validate_challenge_scopes!(opts) do
      with {:ok, spec} <- Keyword.fetch(opts, :challenge_scopes) do
        if not (valid_challenge_scopes?(spec) or callback?(spec, 1)) do
          raise ArgumentError, ":challenge_scopes must be a list of RFC 6749 scope tokens or a callback"
        end
      end

      :ok
    end

    @doc """
    Format a `WWW-Authenticate` header value for `:bearer` or `:dpop` with escaped
    quoted auth-params.
    """
    @spec format_challenge(:bearer | :dpop | atom(), [{atom() | String.t(), String.t()}]) :: String.t()
    def format_challenge(scheme, params) do
      param_str = Enum.map_join(params, ", ", fn {k, v} -> ~s(#{k}="#{escape(v)}") end)
      scheme_label(scheme) <> " " <> param_str
    end

    defp challenge(scheme, params), do: format_challenge(scheme, params)

    defp description_param(opts) do
      case Keyword.get(opts, :description) do
        nil -> []
        desc -> [{"error_description", desc}]
      end
    end

    defp unauthorized_params(conn, scheme, opts) do
      resource_metadata_param(conn, opts) ++
        challenge_scope_param(conn, opts) ++ dpop_alg_param(conn, scheme, opts)
    end

    defp dpop_alg_param(conn, :dpop, opts) do
      case Keyword.get(opts, :dpop_algs, conn.private[:attesto_dpop_algs]) do
        algs when is_list(algs) and algs != [] -> [{"algs", Enum.join(algs, " ")}]
        _other -> []
      end
    end

    defp dpop_alg_param(_conn, _scheme, _opts), do: []

    defp scheme_label(:dpop), do: "DPoP"
    defp scheme_label(_scheme), do: "Bearer"

    defp challenge_scope_param(conn, opts) do
      if callback?(Keyword.get(opts, :www_authenticate), 2) do
        []
      else
        scopes = resolve_parameter(Keyword.get(opts, :challenge_scopes), conn)
        if scopes != [] and valid_challenge_scopes?(scopes), do: [{"scope", Enum.join(scopes, " ")}], else: []
      end
    end

    # The guard also excludes improper lists returned by callbacks.
    defp valid_challenge_scopes?(scopes) when is_integer(length(scopes)), do: Scope.valid_list?(scopes)
    defp valid_challenge_scopes?(_scopes), do: false

    # RFC 9728 §5.1: a protected resource's `WWW-Authenticate` challenge MAY
    # carry a `resource_metadata` auth-param whose value is the URL of the
    # resource's protected-resource metadata, letting a client that received a
    # 401/403 discover which authorization server issues tokens for it. Quoted
    # like every other auth-param via `escape/1`. Omitted when no
    # `:resource_metadata` opt is present. A callback is evaluated against the
    # live connection so a resource mounted below more than one trusted origin
    # can advertise the matching document without replacing this module's
    # challenge builder. HTTP remains an explicit development-only opt-in.
    defp resource_metadata_param(conn, opts) do
      url = resolve_parameter(Keyword.get(opts, :resource_metadata), conn)

      if Attesto.URI.https_identifier?(url, allow_http: Keyword.get(opts, :allow_http, false)),
        do: [{"resource_metadata", url}],
        else: []
    end

    defp resolve_parameter(value, _conn) when is_binary(value) or is_list(value), do: value

    defp resolve_parameter(spec, conn) do
      if callback?(spec, 1), do: ResourceContext.invoke(spec, [conn])
    end

    defp callback?(fun, arity) when is_function(fun, arity), do: true
    defp callback?({module, fun}, _arity) when is_atom(module) and is_atom(fun), do: true
    defp callback?({module, fun, extra}, _arity) when is_atom(module) and is_atom(fun) and is_list(extra), do: true
    defp callback?(_value, _arity), do: false

    defp maybe_put_dpop_nonce(conn, nil), do: conn
    defp maybe_put_dpop_nonce(conn, nonce), do: put_resp_header(conn, "dpop-nonce", nonce)

    defp send_error(conn, status, error, opts) do
      body =
        %{"error" => error}
        |> maybe_put("error_description", Keyword.get(opts, :description))

      send_error_body(conn, status, body, opts)
    end

    # The stop belongs to this module, not to the host hook. Every plug that
    # calls these helpers reads `conn.halted` to tell a refusal from a pass,
    # so the connection a `:send_error` hook returns is halted here whether or
    # not the hook halted it.
    defp send_error_body(conn, status, body, opts) do
      conn
      |> render_error_body(status, body, Keyword.get(opts, :send_error))
      |> halt_refusal()
    end

    defp render_error_body(conn, status, body, fun) when is_function(fun, 3), do: fun.(conn, status, body)

    defp render_error_body(conn, status, body, {module, fun}) when is_atom(module) and is_atom(fun),
      do: apply(module, fun, [conn, status, body])

    defp render_error_body(conn, status, body, {module, fun, extra})
         when is_atom(module) and is_atom(fun) and is_list(extra), do: apply(module, fun, [conn, status, body | extra])

    defp render_error_body(conn, status, body, _none) do
      conn
      |> put_resp_content_type("application/json")
      |> send_resp(status, JSON.encode!(body))
    end

    defp halt_refusal(%Plug.Conn{} = conn), do: halt(conn)

    defp halt_refusal(_other) do
      raise ArgumentError, "Attesto.Plug.OAuthError: the :send_error hook must return a Plug.Conn"
    end

    defp maybe_put(map, _key, nil), do: map
    defp maybe_put(map, key, value), do: Map.put(map, key, value)

    defp put_www_authenticate(conn, challenge, opts) do
      case Keyword.get(opts, :www_authenticate) do
        fun when is_function(fun, 2) ->
          fun.(conn, challenge)

        {module, fun} when is_atom(module) and is_atom(fun) ->
          apply(module, fun, [conn, challenge])

        {module, fun, extra} when is_atom(module) and is_atom(fun) and is_list(extra) ->
          apply(module, fun, [conn, challenge | extra])

        _ ->
          put_resp_header(conn, "www-authenticate", challenge)
      end
    end

    defp put_no_store(conn, opts) do
      case Keyword.get(opts, :no_store) do
        fun when is_function(fun, 1) ->
          fun.(conn)

        {module, fun} when is_atom(module) and is_atom(fun) ->
          apply(module, fun, [conn])

        {module, fun, extra} when is_atom(module) and is_atom(fun) and is_list(extra) ->
          apply(module, fun, [conn | extra])

        _ ->
          conn
          |> put_resp_header("cache-control", "no-store")
          |> put_resp_header("pragma", "no-cache")
      end
    end

    # `WWW-Authenticate` auth-param values are quoted-strings; escape the
    # two characters that would break out of the quotes.
    defp escape(value) do
      value
      |> String.replace("\\", "\\\\")
      |> String.replace("\"", "\\\"")
    end
  end
else
  defmodule Attesto.Plug.OAuthError do
    @moduledoc "Requires the optional `:plug` dependency."

    @dep_error "Attesto.Plug.OAuthError requires the optional :plug dependency. " <>
                 "Add {:plug, \"~> 1.16\"} to your deps."

    def missing_credentials(_conn, _opts \\ []), do: raise(@dep_error)
    def missing_credentials(_conn, _scheme, _opts), do: raise(@dep_error)
    def unauthorized(_conn, _scheme, _error, _opts \\ []), do: raise(@dep_error)

    def insufficient_user_authentication(_conn, _scheme, _challenge, _opts \\ []), do: raise(@dep_error)

    def insufficient_scope(_conn, _required, _scheme \\ :bearer, _opts \\ []), do: raise(@dep_error)
    def temporarily_unavailable(_conn, _opts \\ []), do: raise(@dep_error)
  end
end
