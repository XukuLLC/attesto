defmodule Attesto.DPoP do
  @moduledoc """
  RFC 9449 - OAuth 2.0 Demonstrating Proof of Possession (DPoP).

  A DPoP proof is a JWS that a client signs with a key it holds and
  attaches to a token request (`POST /token`) or to every
  protected-resource request that uses a DPoP-bound access token. The
  proof carries:

    * a JOSE header with `typ: "dpop+jwt"`, an asymmetric signature
      `alg`, and the client's public key in `jwk`;
    * a JOSE payload with `htm` (HTTP method), `htu` (HTTP target URI),
      `iat` (creation timestamp), `jti` (unique replay identifier), and -
      when presented alongside an access token - `ath`, the
      base64url-encoded SHA-256 hash of that access token.

  The server validates the proof against the live request, computes the
  RFC 7638 SHA-256 thumbprint of the embedded JWK, and uses the
  thumbprint to bind issued/presented access tokens to the proof key via
  the access token's `cnf.jkt` claim (RFC 7800).

  This module verifies a single DPoP proof and returns the thumbprint and
  replay identifier so the caller (the token endpoint or the
  authenticated-request handler) can:

    * compare `jkt` to the bound access token's `cnf.jkt`, and
    * persist `jti` in a replay cache.

  It is framework-agnostic: no Plug, no database, no application config.
  It is a pure function of the proof JWT, the HTTP request context, and
  an optional access token. A resource server composes
  `Attesto.Token.verify/3` with this module's `verify_proof/2`.

  Clients can build matching proofs with `Attesto.DPoP.Proof.build/4`.

  ## Accepted algorithms

  Per RFC 9449 §4.2, DPoP proofs MUST be signed with an asymmetric
  algorithm. This verifier whitelists `ES256`, `ES384`, `ES512`, `RS256`,
  `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, legacy `EdDSA`, and RFC 9864
  `Ed25519` / `Ed448`, intersected with the algorithms the configured JOSE
  backend reports as available. The explicit Edwards identifiers must match
  the embedded public JWK's curve, and RSA proof keys must have a modulus of
  at least 2048 bits. Symmetric algorithms (`HS*`) and the unsecured `none`
  algorithm are rejected; there is no caller-facing knob to relax this.
  Callers can narrow the runtime-supported set with `accepted_algs: [...]`;
  this policy can never add an algorithm outside the fixed asymmetric
  whitelist.
  RFC 9964 `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` are available only when
  the verifier passes `post_quantum: true`, includes the algorithm in
  `:accepted_algs` when that option is present, and the runtime reports the
  corresponding OTP `:crypto` capability.

  ## Replay protection

  RFC 9449 §11.1 requires the resource server to reject a DPoP proof it
  has already seen. A captured-and-replayed proof is otherwise good for
  the entire `iat` acceptance window (default 60 seconds). This verifier
  enforces replay protection in two layers:

    1. The proof's `jti` is length-capped (see `@max_jti_length`) so an
      attacker cannot exhaust the cache by submitting proofs with
      megabyte-sized `jti` values.
    2. The proof's replay identity is recorded once, and rejected if already
      seen, for the acceptance window plus a one-second integer-boundary margin
      (`max_age_seconds` + future skew + 1 — see `replay_ttl/1`). The success
      map returns `replay_key`/`replay_ttl` so the caller can record it;
      deriving the TTL from the verifier's age policy keeps the cache from
      forgetting the identity while the proof is still acceptable.
      `Attesto.DPoP.ReplayCache` provides a default ETS-backed store.

  ### Claim the `jti` only after the whole request has authenticated

  A protected-resource pipeline MUST reject a replayed proof, but it MUST
  record the `jti` **after** the access token and its `cnf.jkt` binding
  verify - not during proof verification. Recording it earlier lets a
  captured-but-otherwise-valid proof (presented with no token, or a token
  that will fail binding) burn the `jti` first, so the legitimate request
  carrying that same proof is then rejected as a replay: a targeted denial
  of service. The token endpoint has the same obligation - record the
  identity only once the grant has validated.

  So the correct shape is: call `verify_proof/2` **without** `:replay_check`,
  verify the access token and compare its `cnf.jkt` to the returned `jkt`,
  and only then record the returned **`replay_key`** for `replay_ttl` seconds.
  Record `replay_key`, not the raw `jti`: it namespaces the identifier by the
  proof key (see the success map), so one key's proof cannot evict another's.
  `Attesto.Plug.Authenticate` does exactly this.

  The `:replay_check` opt records the identity inline, during verification,
  before any of that. It exists for flows with no subsequent binding step
  and for test scaffolding; a protected-resource or token pipeline should
  prefer the defer-then-record shape above.
  """

  alias Attesto.JWS
  alias Attesto.Key
  alias Attesto.MLDSA
  alias Attesto.NumericDate
  alias Attesto.SecureCompare
  alias Attesto.Thumbprint

  # RFC 9449 §4.2: asymmetric algorithms only.
  @allowed_algs ~w(ES256 ES384 ES512 RS256 RS384 RS512 PS256 PS384 PS512 EdDSA Ed25519 Ed448)
  @post_quantum_algs ~w(ML-DSA-44 ML-DSA-65 ML-DSA-87)
  @all_algs @allowed_algs ++ @post_quantum_algs
  @proof_typ "dpop+jwt"
  @default_max_age_seconds 60
  # Match the verifier-wide clock skew used for JWT assertions and ID/access
  # tokens. DPoP proofs are still short-lived by `@default_max_age_seconds`;
  # this only tolerates clients whose clocks are slightly ahead of the server.
  @future_skew_seconds NumericDate.default_clock_skew_seconds()
  # RFC 9449 places no upper bound on `jti` length, but the replay cache
  # holds every `jti` for the entire acceptance window. A malicious
  # client could exhaust memory with megabyte-sized values; cap at 256
  # bytes (a UUID is 36, a 256-bit b64url id is 43, so the cap is
  # generous for any legitimate scheme).
  @max_jti_length 256
  # A proof holds one public JWK plus a few registered claims and is read
  # before any authentication. Keep the classical ceiling at 16 KiB; allow up
  # to 32 KiB only when `post_quantum: true` is opted in so ML-DSA-87's public
  # key, signature, and bounded nonce fit without widening classical bounds.
  @max_classical_proof_bytes 16 * 1_024
  @max_post_quantum_proof_bytes 32 * 1_024

  @type replay_check_fun :: (String.t(), pos_integer() -> :ok | {:error, :replay})
  @type nonce_check_fun :: (String.t() | nil -> :ok | {:error, :use_dpop_nonce})

  @type verify_opts :: [
          {:http_method, String.t()}
          | {:http_uri, String.t()}
          | {:access_token, String.t() | nil}
          | {:now, DateTime.t() | non_neg_integer()}
          | {:max_age_seconds, pos_integer()}
          | {:replay_check, replay_check_fun() | nil}
          | {:nonce_check, nonce_check_fun() | nil}
          | {:accepted_algs, [String.t()]}
          | {:post_quantum, boolean()}
          | {:allow_http, boolean()}
        ]

  @type verified_proof :: %{
          ath: String.t() | nil,
          htm: String.t(),
          htu: String.t(),
          iat: non_neg_integer(),
          jkt: String.t(),
          jti: String.t(),
          replay_key: String.t(),
          replay_ttl: pos_integer()
        }

  @type verify_error ::
          :invalid_proof
          | :invalid_signature
          | :invalid_typ
          | :invalid_alg
          | :unsupported_critical_header
          | :missing_jwk
          | :invalid_jwk
          | :invalid_htm
          | :invalid_htu
          | :missing_jti
          | :invalid_jti
          | :missing_ath
          | :invalid_ath
          | :missing_iat
          | :invalid_iat
          | :proof_expired
          | :replay
          | :use_dpop_nonce

  @doc """
  Verify a DPoP proof JWS per RFC 9449 against the given request context.

  ## Required opts

    * `:http_method` - the HTTP method of the request the proof was
      attached to (`"POST"`, `"GET"`, …). Compared case-sensitively to
      the proof's `htm` claim per RFC 9449 §4.3.
    * `:http_uri` - the HTTP target URI of the request, including scheme
      and host. Query and fragment components are stripped before
      comparison so a client that signed `https://api.example/x` and the
      server-observed `https://api.example/x?cb=1` still match.

  ## Optional opts

    * `:access_token` - the bearer/DPoP access token presented on the
      same request. If supplied, the proof MUST carry an `ath` claim
      whose value is `base64url(SHA-256(access_token))` per RFC 9449
      §4.3. If `:access_token` is omitted (e.g. the proof is attached to
      a token endpoint request, where no access token exists yet), the
      `ath` claim - if present - is returned but not constrained.
    * `:now` - `DateTime` or unix-seconds integer used as the clock
      reference. Defaults to `DateTime.utc_now/0`. Test-facing.
    * `:max_age_seconds` - how far in the past `iat` may be. Default 60.
      A constant #{@future_skew_seconds}-second window into the future is
      also accepted to tolerate modest client-side clock skew.
    * `:replay_check` - a two-arity function called with the proof's
      **replay identity** and the TTL (seconds) the store must remember it
      for, AFTER every other proof check has passed. Returns `:ok` if the
      identity has not been seen, or `{:error, :replay}` if it has. The
      identity is an OPAQUE string (the `replay_key` in the success map: a
      fixed-length digest namespacing the `jti` by the proof key - do NOT
      assume it is the raw `jti` or parse it). This records it **inline**,
      before the caller has verified the access token and its `cnf.jkt`
      binding - so a protected-resource or token pipeline should NOT use it;
      omit it, verify the token, then record the returned
      `replay_key`/`replay_ttl` (see the "Replay protection" section and
      `Attesto.Plug.Authenticate`). Use it only for a flow with no later
      binding step, or in test scaffolding.
    * `:nonce_check` - a one-arity function called with the proof's
      `nonce` claim (which may be `nil`). Returns `:ok` or
      `{:error, :use_dpop_nonce}` (RFC 9449 §8), the latter telling the
      caller to answer with a fresh `DPoP-Nonce`. Omitted, no nonce is
      required. See `Attesto.DPoP.NonceStore`.
    * `:post_quantum` - explicitly permit runtime-supported RFC 9964 ML-DSA
      proof algorithms. Defaults to `false`; it does not alter FAPI policy.
    * `:accepted_algs` - a non-empty list narrowing verification to the named
      algorithms. It is intersected with the fixed asymmetric whitelist,
      runtime capabilities, and `:post_quantum`; unknown or malformed values
      therefore enable nothing. Omit it to accept every otherwise-permitted
      algorithm.

  ## Returns

    * `{:ok, %{jkt: ..., jti: ..., ath: ..., htm: ..., htu: ..., iat: ...}}`
      on success. `jkt` is the RFC 7638 SHA-256 thumbprint of the proof's
      embedded JWK; the caller compares it to the access token's
      `cnf.jkt`.
    * `{:error, reason}` otherwise. See the module typespecs for the full
      error set.

  The success map carries `jkt` (the RFC 7638 thumbprint of the proof key),
  `jti`, `iat`, `htm`, `htu`, `ath` (or `nil`), and `replay_ttl` - the
  acceptance window this verification derived, for a caller that claims the
  `jti` itself rather than through `:replay_check` (as
  `Attesto.Plug.Authenticate` does, to avoid claiming for a request whose
  token has not yet verified). Keys may be added in a minor release, so
  match the ones you need rather than the whole map.
  """
  @spec verify_proof(String.t(), verify_opts()) ::
          {:ok, verified_proof()} | {:error, verify_error()}
  def verify_proof(proof, opts \\ [])

  def verify_proof(proof, opts) when is_binary(proof) and is_list(opts) do
    with {:ok, header} <-
           JWS.protected_header(proof,
             error: :invalid_proof,
             crit_error: :unsupported_critical_header,
             max_compact_bytes: max_proof_bytes(opts)
           ),
         :ok <- check_typ(header),
         :ok <- check_alg(header, opts),
         {:ok, jwk} <- extract_jwk(header),
         {:ok, claims} <- verify_signature(proof, header, opts),
         :ok <- check_htm(claims, opts),
         :ok <- check_htu(claims, opts),
         {:ok, iat} <- check_iat(claims, opts),
         {:ok, jti} <- check_jti(claims),
         {:ok, ath} <- check_ath(claims, opts),
         :ok <- check_nonce(claims, opts),
         jkt = compute_jkt(jwk),
         replay_key = replay_key(jkt, jti),
         :ok <- check_replay(replay_key, opts) do
      {:ok,
       %{
         ath: ath,
         htm: claims["htm"],
         htu: claims["htu"],
         iat: iat,
         jkt: jkt,
         jti: jti,
         # The replay identity to record: a fixed-length digest of the `jti`
         # NAMESPACED by the proof key thumbprint. RFC 9449 §4.2 scopes a proof
         # to its key, and `jti` uniqueness is only guaranteed per key - two
         # clients (or an attacker's own key) may legitimately mint the same
         # `jti`. Keying replay on `jti` alone would let one key's proof evict
         # another's, both a cross-client false replay and a targeted DoS. A
         # caller that defers the claim MUST record `replay_key`, not the raw
         # `jti` (which is retained for telemetry).
         replay_key: replay_key,
         # The window this identity must be remembered for, so a caller that
         # claims it itself - rather than through `:replay_check` here - uses the
         # same acceptance window this verification applied instead of deriving
         # it a second time.
         replay_ttl: replay_ttl(opts)
       }}
    end
  end

  def verify_proof(_proof, _opts), do: {:error, :invalid_proof}

  # Namespace the replay identity by the proof-key thumbprint (RFC 9449 §4.2):
  # `jti` is unique only within a key, so the cache must not collide across keys.
  # Hash the (jkt, jti) pair to a FIXED-LENGTH (43-char base64url) identifier so
  # the recorded key is bounded regardless of `jti` length - a raw `jti` may be
  # up to `@max_jti_length` bytes, which a caller's store column need not size
  # for. `jkt` is fixed-length base64url with no `:`, so `jkt <> ":" <> jti` is
  # an injective encoding of the pair before hashing.
  defp replay_key(jkt, jti) do
    :sha256 |> :crypto.hash(jkt <> ":" <> jti) |> Base.url_encode64(padding: false)
  end

  @doc """
  RFC 7638 SHA-256 JWK thumbprint, base64url-encoded without padding.
  Accepts a `%JOSE.JWK{}` or a JWK as a plain map (e.g. the one in a DPoP
  proof's protected header).
  """
  @spec compute_jkt(JOSE.JWK.t() | map()) :: String.t()
  def compute_jkt(jwk) when is_map(jwk) do
    {:ok, jkt} = Thumbprint.of_jwk(jwk)
    jkt
  end

  @doc """
  The `ath` claim value defined by RFC 9449 §4.3:
  `base64url(SHA-256(access_token))`, unpadded.
  """
  @spec compute_ath(String.t()) :: String.t()
  def compute_ath(access_token) when is_binary(access_token), do: Thumbprint.of(access_token)

  @doc """
  Returns `true` iff the given access-token claims map advertises a DPoP
  binding via RFC 7800 `cnf.jkt`. Tolerates any verifier-accepted
  `cnf.jkt` value (non-empty string).
  """
  @spec dpop_bound?(map()) :: boolean()
  def dpop_bound?(%{"cnf" => %{"jkt" => jkt}}) when is_binary(jkt) and jkt != "", do: true
  def dpop_bound?(_claims), do: false

  @doc """
  The list of JOSE `alg` values accepted on a DPoP proof's protected
  header, filtered by the configured JOSE backend's capabilities.

  Discovering those capabilities costs more than verifying a proof's
  signature, and every proof needs them before that check, so the result is
  cached for the current JOSE backend configuration: the crypto fallback
  setting, the Curve25519, Curve448, and SHA-3 modules, and OpenSSL FIPS
  mode. A change to any of these through JOSE's or `:crypto`'s own functions
  is picked up on the next call. `prime_allowed_algs/0` instead pins one
  snapshot that does not follow such changes, and
  `clear_allowed_algs_cache/0` drops both.
  """
  @spec allowed_algs() :: [String.t()]
  @capabilities_cache_key {__MODULE__, :jws_capabilities, 1}
  @discovered_cache_key {__MODULE__, :discovered_jws_algs, 1}

  def allowed_algs, do: allowed_algs([])

  @doc "The RFC 9964 algorithms this runtime can use after an explicit DPoP post-quantum opt-in."
  @spec post_quantum_algs() :: [String.t()]
  def post_quantum_algs, do: Enum.filter(@post_quantum_algs, &MLDSA.supported?/1)

  @doc """
  Return DPoP algorithms permitted by the runtime and options.

  `post_quantum: true` adds runtime-supported RFC 9964 algorithms. An
  `accepted_algs: [...]` option narrows the result while preserving the
  caller's order. It cannot add symmetric, unsecured, unknown, unavailable,
  or non-opted-in post-quantum algorithms. A malformed or empty policy
  permits no algorithms.
  """
  @spec allowed_algs(keyword()) :: [String.t()]
  def allowed_algs(opts) when is_list(opts) do
    classical =
      case :persistent_term.get(@capabilities_cache_key, :uncached) do
        :uncached -> discovered_allowed_algs()
        algorithms -> Enum.filter(@allowed_algs, &(&1 in algorithms))
      end

    available =
      if Keyword.get(opts, :post_quantum, false) == true,
        do: classical ++ post_quantum_algs(),
        else: classical

    case Keyword.fetch(opts, :accepted_algs) do
      :error ->
        available

      {:ok, accepted} when is_list(accepted) and accepted != [] ->
        accepted
        |> Enum.filter(&(is_binary(&1) and &1 in available))
        |> Enum.uniq()

      {:ok, _malformed_or_empty} ->
        []
    end
  end

  @doc false
  @spec validate_dpop_algs!(term(), keyword()) :: [String.t()]
  def validate_dpop_algs!(algorithms, opts \\ []) when is_list(opts) do
    caller = Keyword.get(opts, :caller, "Attesto.DPoP")
    post_quantum = Keyword.get(opts, :post_quantum, true)

    if is_list(algorithms) and algorithms != [] and
         Enum.all?(algorithms, &(is_binary(&1) and &1 != "")) and
         Enum.uniq(algorithms) == algorithms and
         allowed_algs(post_quantum: true, accepted_algs: algorithms) == algorithms do
      case allowed_algs(post_quantum: post_quantum, accepted_algs: algorithms) do
        [] ->
          raise ArgumentError,
                "#{caller}: :dpop_algs enables no runtime-supported " <>
                  "algorithm under the configured post-quantum policy"

        effective ->
          effective
      end
    else
      raise ArgumentError,
            "#{caller}: :dpop_algs must be a non-empty list of " <>
              "unique, runtime-supported asymmetric DPoP algorithm strings; " <>
              "got #{inspect(algorithms)}"
    end
  end

  # The cache entry is keyed by the backend configuration it was discovered
  # under, so a backend change is a cache miss. A discovery that leaves no
  # accepted algorithm is not cached, so a transient failure is retried.
  defp discovered_allowed_algs do
    backend = jose_backend()

    case :persistent_term.get(@discovered_cache_key, :uncached) do
      {^backend, algorithms} ->
        algorithms

      _missing_or_stale ->
        supported = jose_jws_algs()
        algorithms = Enum.filter(@allowed_algs, &(&1 in supported))
        if algorithms != [], do: :persistent_term.put(@discovered_cache_key, {backend, algorithms})
        algorithms
    end
  end

  defp jose_backend do
    {JOSE.crypto_fallback(), JOSE.curve25519_module(), JOSE.curve448_module(), JOSE.sha3_module(), :crypto.info_fips()}
  end

  @doc """
  Pin the current JOSE signing capabilities for this VM.

  `allowed_algs/0` caches capabilities without this call. Priming pins one
  snapshot that `allowed_algs/0` then returns even if the JOSE backend
  configuration changes, until `clear_allowed_algs_cache/0` is called. Use it
  only when the application owns the node's crypto configuration and keeps it
  immutable until restart.

  This caches capability data only. Every proof still verifies its header,
  public key, signature, claims, target, freshness and replay policy. The fixed
  asymmetric algorithm whitelist is intersected with the snapshot on every call;
  callers cannot supply or widen it.
  """
  @spec prime_allowed_algs() :: :ok | {:error, :no_supported_algorithms}
  def prime_allowed_algs do
    supported = jose_jws_algs()

    if Enum.any?(@allowed_algs, &(&1 in supported)) do
      :persistent_term.put(@capabilities_cache_key, supported)
      :ok
    else
      clear_allowed_algs_cache()
      {:error, :no_supported_algorithms}
    end
  end

  @doc """
  Drop the primed snapshot and the cached capabilities, so the next
  `allowed_algs/0` call discovers them again from the current JOSE backend.
  """
  @spec clear_allowed_algs_cache() :: :ok
  def clear_allowed_algs_cache do
    :persistent_term.erase(@capabilities_cache_key)
    :persistent_term.erase(@discovered_cache_key)
    :ok
  end

  # ----- internal: header parsing -----

  # We pull the protected header out of the compact JWS ourselves rather
  # than letting `JOSE.JWT.verify_strict/3` do it: we need the embedded
  # `jwk` BEFORE we can verify the signature.
  defp check_typ(%{"typ" => @proof_typ}), do: :ok
  defp check_typ(_header), do: {:error, :invalid_typ}

  # The fixed whitelist is checked first, so `none`, `HS256`, and other names
  # it excludes are refused without consulting the backend at all.
  defp check_alg(%{"alg" => alg}, opts) when is_binary(alg) do
    if alg in @all_algs and alg in allowed_algs(opts), do: :ok, else: {:error, :invalid_alg}
  end

  defp check_alg(_header, _opts), do: {:error, :invalid_alg}

  defp extract_jwk(%{"jwk" => jwk} = header) when is_map(jwk) and map_size(jwk) > 0 do
    # RFC 9449 §4.2: the embedded JWK MUST be a public key for signing.
    # Reject any header that smuggles private-key material (accepting it
    # would still verify the signature but would leak the client's private
    # key into our logs / audit trail), any key whose own metadata
    # (RFC 7517 §4.2/§4.3 `use` / `key_ops`) marks it as not for signature
    # verification, and any key whose declared `alg` contradicts the JWS
    # header `alg`.
    case Key.verification_jwk(jwk, alg: header["alg"]) do
      {:ok, public_jwk} -> {:ok, public_jwk}
      {:error, _reason} -> {:error, :invalid_jwk}
    end
  end

  defp extract_jwk(_header), do: {:error, :missing_jwk}

  defp jose_jws_algs do
    case Keyword.get(JOSE.JWA.supports(), :jws) do
      {:alg, algorithms} when is_list(algorithms) -> algorithms
      _ -> []
    end
  rescue
    _ -> []
  end

  # ----- internal: signature verification -----

  defp verify_signature(proof, header, opts) do
    JWS.verify_trusted(proof, header, [Map.fetch!(header, "jwk")],
      alg: Map.get(header, "alg"),
      select_kid: false,
      malformed_key: :reject_set,
      terminal_error: :invalid_signature,
      malformed_result: :halt,
      malformed_error: :invalid_proof,
      claims_map?: true,
      max_compact_bytes: max_proof_bytes(opts),
      post_quantum: Keyword.get(opts, :post_quantum, false) == true
    )
  end

  defp max_proof_bytes(opts) do
    if post_quantum_proof_size?(opts),
      do: @max_post_quantum_proof_bytes,
      else: @max_classical_proof_bytes
  end

  defp post_quantum_proof_size?(opts) do
    Enum.any?(allowed_algs(opts), &(&1 in @post_quantum_algs))
  end

  # ----- internal: claim checks -----

  defp check_htm(%{"htm" => htm}, opts) when is_binary(htm) do
    expected = require_string!(opts, :http_method)
    if htm == expected, do: :ok, else: {:error, :invalid_htm}
  end

  defp check_htm(_claims, _opts), do: {:error, :invalid_htm}

  defp check_htu(%{"htu" => htu}, opts) when is_binary(htu) do
    expected = require_string!(opts, :http_uri)
    allow_http? = Keyword.get(opts, :allow_http, false) == true

    with {:ok, proof_uri} <- normalize_htu(htu, allow_http?),
         {:ok, expected_uri} <- normalize_htu(expected, allow_http?) do
      if proof_uri == expected_uri, do: :ok, else: {:error, :invalid_htu}
    end
  end

  defp check_htu(_claims, _opts), do: {:error, :invalid_htu}

  # RFC 9449 §4.3: compare the effective target URI without query/fragment.
  # URI scheme and host are case-insensitive, and an explicit scheme default
  # port (443 for https, 80 for http) is equivalent to an omitted port.
  # HTTP is permitted only when `:allow_http` is explicitly `true` AND the host
  # is a loopback address (`localhost` / `127.0.0.0/8` / `::1`).
  defp normalize_htu(uri, allow_http?) when is_binary(uri) and uri != "" do
    with true <- String.valid?(uri),
         {:ok, %Elixir.URI{} = parsed} <- Elixir.URI.new(uri),
         scheme when scheme in ["https", "http"] <- parsed.scheme && String.downcase(parsed.scheme),
         host when is_binary(host) and host != "" <- parsed.host && String.downcase(parsed.host),
         true <- scheme == "https" or (allow_http? and Attesto.URI.loopback_host?(host)),
         nil <- parsed.userinfo,
         true <- Attesto.URI.valid_port?(uri, parsed.port) do
      {:ok, {scheme, host, normalize_htu_port(scheme, parsed.port), Attesto.URI.normalize_path(parsed.path)}}
    else
      _ -> {:error, :invalid_htu}
    end
  rescue
    _ -> {:error, :invalid_htu}
  end

  defp normalize_htu(_uri, _allow_http?), do: {:error, :invalid_htu}

  defp normalize_htu_port("https", 443), do: nil
  defp normalize_htu_port("http", 80), do: nil
  defp normalize_htu_port(_scheme, port), do: port

  # RFC 3986 section 6.2.3: an empty path is equivalent to "/" for an
  # authority-based HTTP URI.
  defp check_iat(%{"iat" => iat}, opts) when is_integer(iat) and iat >= 0 do
    now = NumericDate.now(opts)
    max_age = Keyword.get(opts, :max_age_seconds, @default_max_age_seconds)

    case NumericDate.fresh?(iat, now, future_skew: @future_skew_seconds, max_age: max_age) do
      :ok -> {:ok, iat}
      :future -> {:error, :invalid_iat}
      :stale -> {:error, :proof_expired}
      :invalid -> {:error, :invalid_iat}
    end
  end

  defp check_iat(%{"iat" => _}, _opts), do: {:error, :invalid_iat}
  defp check_iat(_claims, _opts), do: {:error, :missing_iat}

  defp check_jti(%{"jti" => jti}) when is_binary(jti) and jti != "" do
    if byte_size(jti) > @max_jti_length do
      {:error, :invalid_jti}
    else
      {:ok, jti}
    end
  end

  defp check_jti(%{"jti" => _}), do: {:error, :invalid_jti}
  defp check_jti(_claims), do: {:error, :missing_jti}

  # RFC 9449 §8: a server may require a server-issued nonce in the proof's
  # `nonce` claim. When the caller supplies a `:nonce_check`, the proof's
  # `nonce` (which may be nil if the client sent none) is handed to it; a
  # `{:error, :use_dpop_nonce}` tells the caller to answer with a fresh
  # nonce (HTTP 401 + `DPoP-Nonce`). With no `:nonce_check`, no nonce is
  # required. See `Attesto.DPoP.NonceStore`.
  defp check_nonce(claims, opts) do
    case Keyword.get(opts, :nonce_check) do
      nil ->
        :ok

      fun when is_function(fun, 1) ->
        case fun.(Map.get(claims, "nonce")) do
          :ok ->
            :ok

          {:error, :use_dpop_nonce} ->
            {:error, :use_dpop_nonce}

          _other ->
            raise ArgumentError,
                  "Attesto.DPoP.verify_proof/2 :nonce_check must return :ok or " <>
                    "{:error, :use_dpop_nonce}"
        end

      other ->
        raise ArgumentError,
              "Attesto.DPoP.verify_proof/2 :nonce_check must be a 1-arity function or nil; " <>
                "got #{inspect(other)}"
    end
  end

  defp check_replay(replay_key, opts) do
    case Keyword.get(opts, :replay_check) do
      nil ->
        :ok

      fun when is_function(fun, 2) ->
        # Both the replay store and telemetry receive the bounded, namespaced
        # `replay_key` rather than raw client-chosen `jti` bytes.
        case fun.(replay_key, replay_ttl(opts)) do
          :ok ->
            :ok

          {:error, :replay} ->
            # RFC 9449 §11.1: this proof was captured and replayed, or a
            # client is reusing identifiers it must not. See
            # `Attesto.Telemetry`.
            Attesto.Telemetry.dpop_replay_detected(replay_key)
            {:error, :replay}

          _other ->
            raise ArgumentError,
                  "Attesto.DPoP.verify_proof/2 :replay_check must return :ok or " <>
                    "{:error, :replay}"
        end

      other ->
        raise ArgumentError,
              "Attesto.DPoP.verify_proof/2 :replay_check must be a 2-arity function " <>
                "(jti, ttl_seconds) or nil; got #{inspect(other)}"
    end
  end

  # The replay store MUST remember a `jti` for at least as long as the
  # proof itself remains acceptable, or a captured proof could be replayed
  # after the cache forgot it but before its `iat` window closed. The
  # acceptance window is `max_age_seconds` plus the future-skew allowance,
  # so the cache TTL is derived from the verifier's own age policy rather
  # than a fixed default that could diverge from it.
  defp replay_ttl(opts) do
    # `+ 1` closes an off-by-one at the edge of the proof's life. The freshness
    # checks are inclusive on integer seconds (`iat > now + skew` and
    # `iat < now - max_age` both reject only strictly), so a proof minted at the
    # furthest-future accepted `iat` stays acceptable through real-time
    # `max_age + skew` whole seconds. A TTL of exactly `max_age + skew` evicts
    # the `jti` a fraction before that boundary, leaving a sub-second window in
    # which the same proof is still fresh but no longer remembered - a replay.
    # One extra second of retention removes it.
    Keyword.get(opts, :max_age_seconds, @default_max_age_seconds) + @future_skew_seconds + 1
  end

  defp check_ath(claims, opts) do
    case {Keyword.get(opts, :access_token), fetch_ath(claims)} do
      {nil, ath} when is_binary(ath) or is_nil(ath) ->
        {:ok, ath}

      {token, ath} when is_binary(token) and is_binary(ath) ->
        if SecureCompare.equal?(ath, compute_ath(token)),
          do: {:ok, ath},
          else: {:error, :invalid_ath}

      {token, _ath} when is_binary(token) ->
        {:error, :missing_ath}

      {nil, _other} ->
        {:error, :invalid_ath}
    end
  end

  # An omitted `ath` is allowed when no access token is bound. A present `ath`,
  # a JSON null included, must be a string, so null maps to `:null`, which no
  # `check_ath/2` clause accepts.
  defp fetch_ath(claims) do
    case Map.fetch(claims, "ath") do
      :error -> nil
      {:ok, nil} -> :null
      {:ok, value} -> value
    end
  end

  # ----- internal: helpers -----

  defp require_string!(opts, key) do
    case Keyword.get(opts, key) do
      v when is_binary(v) and v != "" ->
        v

      other ->
        raise ArgumentError,
              "Attesto.DPoP.verify_proof/2 requires opt #{inspect(key)} as a non-empty " <>
                "string; got #{inspect(other)}"
    end
  end
end
