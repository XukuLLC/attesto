defmodule Attesto.Telemetry do
  @moduledoc """
  `:telemetry` events Attesto emits for security-relevant refusals.

  These events exist for one reason: some refusals are not routine. A
  refresh token presented twice outside the safe retry conditions, or a DPoP
  proof whose `jti` has already been seen, is consistent with a stolen
  credential. A return value tells
  the calling function; it does not tell whoever is on call. Attaching a
  handler is how that signal reaches a pager, a SIEM, or an audit log
  without a host wrapping every call site.

  Ordinary failures are deliberately NOT events. An expired token, an
  unknown client, a wrong scope - these happen constantly in healthy
  traffic, and emitting them would bury the useful signals below in noise.
  Attesto also emits operational events when refresh rotation cannot commit,
  recover, or read trustworthy state, and others when introspection cannot
  read its refresh store or code store reliably. Outbound connection attempts also
  emit an operational event. None of these implies theft.

  ## These are indicators, not verdicts

  None of them proves theft, and two are cheap for a client to produce
  deliberately:

    * A client can present its own sender-bound token under a second key as
      often as it likes. Verification fails before the proof's `jti` is
      claimed, so the same proof works repeatedly - one token and one proof
      can ring `sender_constraint_mismatch` indefinitely.
    * A mid-rotation key or certificate rotation, or a client with a stale
      cached key, produces the same mismatch for entirely benign reasons.
    * `refresh_token.client_mismatch` revokes nothing, so one token presented
      by the wrong client can ring it repeatedly, and `:presented_client_id`
      is whatever the request named.

  So treat them as inputs to a decision rather than the decision:
  rate-limit and deduplicate by `client_id` before alerting, correlate
  across events and requests, and page on a pattern rather than on a single
  occurrence. `refresh_token.reuse_detected` is the one worth escalating
  fastest, because family revocation is attempted first; inspect the event's
  `:revocation` metadata to determine whether containment succeeded.

  ## Events

  Every event carries `%{system_time: System.system_time()}` as its
  measurements. Refusal events fire when the refusal is decided; connection
  events fire when each attempt completes and also measure its duration.

  ### `[:attesto, :http, :connect_attempt]`

  One operational event after each TCP/TLS connection attempt. Measurements
  include `:system_time` and `:duration` in native monotonic time units.
  Metadata: `:address` (screened IP tuple), `:attempt` (one-based number), and
  `:outcome` (`:ok` or `:error`). No path, query, headers or hostname is emitted.
  Address values are unbounded; do not use them as metric labels.

  ### `[:attesto, :keystore, :verification_keys_failed]`

  A configured verification inventory could not be used safely. Attesto emits
  this operational event before request-time verification fails closed or a
  direct/JWKS inventory read raises. Measurements add `:invalid_count`, the
  number of rejected entries (the diagnostic list itself remains capped).
  Metadata is bounded to `:keystore` and `:reason`; reasons are
  `:invalid_verification_key`, `:empty_verification_set`,
  `:signing_key_unavailable`, or `:signing_key_not_published`. No key bytes,
  callback exception, or callback return value is emitted.

  ### `[:attesto, :refresh_token, :reuse_detected]`

  A refresh token was presented by the client it was issued to after it had
  already been rotated, outside the idempotency window or without matching the
  original DPoP or attestation binding, scope, and resource (RFC 6749 §10.4,
  RFC 9700 §4.14). A rotated token presented by another client is reported as
  `[:attesto, :refresh_token, :client_mismatch]` instead and revokes nothing. Family revocation is attempted
  before this fires. The event is emitted even when that cleanup fails, because
  losing the highest-value security signal along with the revocation would
  hide both the replay and its incomplete containment.

  This is the highest-value event here. Treat it as an alert, not a log
  line.

  Metadata:

    * `:family_id` - the revoked family, for correlating the sessions this
      terminated.
    * `:client_id` - the client the family was issued to, when the token
      carried one.
    * `:subject` - the resource owner whose session was revoked.
    * `:generation` - the generation of the presented token.
    * `:revocation` - `:succeeded` or `:failed` for the family cleanup attempt.

  ### `[:attesto, :refresh_token, :client_mismatch]`

  A refresh token bound to a client was presented without a client identifier
  or by a different client (RFC 6749 §10.4). The rotation is refused with
  `:client_required` or `:client_mismatch` before expiry, retry, or reuse is
  evaluated, and neither the token nor its family changes. The token reaching
  another client can mean it leaked; treat a stream of these as an alert.

  Metadata:

    * `:family_id` - the family of the presented token.
    * `:client_id` - the client the token was issued to.
    * `:presented_client_id` - the client named by the request after
      `sanitize_client_id/1`, or `nil` when absent or rejected.
    * `:consumed` - `true` when the token had already been rotated.
    * `:reason` - `:client_required` or `:client_mismatch`.

  ### `[:attesto, :refresh_token, :rotation_state_failed]`

  Attesto could not durably store or safely recover the credential-equivalent
  state required for refresh rotation. The rotation is always denied, but the
  containment action depends on what happened: a pre-commit protection failure,
  exhausted random token collision, or documented `:invalid_rotation` rollback
  leaves the parent untouched and needs no revocation; malformed or unreadable
  committed state triggers a family revocation attempt; a sibling-generation
  integrity failure is atomically revoked by the store. A callback exception during rotation has ambiguous
  commit status, so Attesto attempts revocation before propagating the
  original failure. An initial `get/1` exception has no trustworthy family
  identity and is reported without containment; a malformed record is revoked
  only when its presented hash and family ID still bind it to the credential.
  This is an operational or configuration fault, **not** refresh-token reuse.

  Metadata:

    * `:operation` - the failed rotation boundary: `:lookup`,
      `:rotate_successor`, or `:recover_successor`.
    * `:reason` - a bounded Attesto-defined atom identifying the failed
      invariant, including `:store_raised`, `:store_threw`, or `:store_exited`
      for a callback contract violation; it never contains the adapter's
      return value, exception, or throw/exit value.
    * `:revocation` - `:succeeded` or `:failed` for containment, or
      `:not_attempted` when no mutation committed by contract or no
      trustworthy family identity was available.
    * `:family_id`, `:client_id`, `:subject`, and `:generation` - the same
      correlation fields as the reuse event.

  ### `[:attesto, :introspection, :refresh_store_failed]`

  Refresh-token introspection could not reliably read its configured
  `Attesto.RefreshStore`. The RFC 7662 response remains
  `%{"active" => false}` so the failure cannot become a token-existence
  oracle, while this operational event makes the backing-store fault visible
  to the host.

  Metadata:

    * `:operation` - currently always `:get`.
    * `:reason` - one of `:store_contract_violation`, `:store_raised`,
      `:store_threw`, or `:store_exited`. It never contains the adapter's
      return value, exception, or throw/exit value.

  ### `[:attesto, :introspection, :code_store_failed]`

  Access-token introspection with a `:code_store` could not read the
  token's revocation state from that `Attesto.CodeStore`. The RFC 7662
  response is `%{"active" => false}`: a token whose revocation state is
  unknown is not reported active.

  Metadata:

    * `:operation` - currently always `:access_token_revoked?`.
    * `:reason` - one of `:store_contract_violation`, `:store_raised`,
      `:store_threw`, or `:store_exited`. It never contains the adapter's
      return value, exception, or throw/exit value.

  ### `[:attesto, :dpop, :replay_detected]`

  A DPoP proof carried a `jti` the replay store had already recorded
  (RFC 9449 §11.1) - the proof was captured and replayed, or a client is
  reusing identifiers it must not.

  Metadata:

    * `:replay_key` - the 43-character base64url SHA-256 replay key
      (`SHA-256(jkt <> ":" <> jti)`), the same identifier the replay store
      recorded. The client-chosen `jti` itself is not emitted.

  ### `[:attesto, :token, :sender_constraint_mismatch]`

  A token bound to a sender was presented with the WRONG proof of
  possession: a DPoP-bound token under a mismatched key (RFC 9449 §7.1),
  or an mTLS-bound token with a mismatched certificate (RFC 8705 §3).

  This is the weakest refusal indicator. A token separated from its holder
  produces it - but so does a key rotation, a stale cached key, and a
  client that simply chooses to send the wrong one, repeatedly and for
  free. Correlate before concluding anything; see "indicators, not
  verdicts" above.

  A *missing* proof (`:dpop_proof_required`, `:mtls_cert_required`) does
  not emit. A client that has not implemented DPoP yet produces those
  constantly, and they say nothing about where the token is.

  Metadata:

    * `:binding` - `:dpop` or `:mtls`, the constraint that failed.
    * `:reason` - the specific refusal (`:dpop_binding_mismatch` or
      `:mtls_binding_mismatch`).
    * `:client_id` - the `client_id` claim of the presented token after
      `sanitize_client_id/1`, or `nil` when absent or rejected.

  ## What metadata contains, and what it does not

  Attesto never copies a credential, or a digest of one, into an event: no
  access token, refresh token, authorization code, client secret, assertion,
  or DPoP proof appears in metadata, and nothing emitted can be presented to
  obtain anything.

  It does emit selected fields derived from credentials - `:replay_key` carries
  the SHA-256 replay key derived from the proof key thumbprint and `jti`,
  and `:client_id` / `:presented_client_id` are passed through
  `sanitize_client_id/1` (`nil` when absent or rejected):

    * **`replay_key` replaces the raw `jti`.** RFC 9449 constrains the proof
      `jti` only to be a unique string; the verifier bounds it for both replay
      storage and telemetry by hashing `jkt <> ":" <> jti` with SHA-256 and
      encoding the digest as unpadded base64url.
    * **`client_id`, `subject`, and `family_id` come from the host.** They
      are whatever the host's own identifiers are. `subject` in particular
      is usually personal data and falls under whatever retention policy
      covers your logs.

  Treat metadata as untrusted, attacker-influencable input on its way to
  wherever the handler sends it: escape it for the destination format, bound
  it, and do not interpolate it into anything that parses.

  **Never use `replay_key`, `client_id`, `presented_client_id`, `subject`, or `family_id` as metric labels.**
  Their values are attacker controlled or have unbounded cardinality, so a
  remote party can create an unbounded number of time series and exhaust the
  metrics backend. Hashing or truncating a value does not bound its cardinality.
  Use bounded fields such as the event name, `binding`, or `reason` for metric
  labels, and keep per-identifier correlation in appropriately protected logs.

  ## Handlers run synchronously

  `:telemetry` invokes handlers on the calling process, so a handler that
  blocks blocks the refusal that produced the event, and there is no timeout.
  Hand work to a queue, a task, or a `GenServer` and return; do not do I/O
  inline. A handler that raises or exits is caught and detached by
  `:telemetry` itself and cannot change the outcome - one that hangs can.

  ## Attaching

      :telemetry.attach_many(
        "attesto-security",
        [
          [:attesto, :refresh_token, :reuse_detected],
          [:attesto, :refresh_token, :client_mismatch],
          [:attesto, :refresh_token, :rotation_state_failed],
          [:attesto, :introspection, :refresh_store_failed],
          [:attesto, :introspection, :code_store_failed],
          [:attesto, :keystore, :verification_keys_failed],
          [:attesto, :dpop, :replay_detected],
          [:attesto, :token, :sender_constraint_mismatch]
        ],
        &MyApp.Security.handle_event/4,
        nil
      )

  ## Stability

  These names and metadata keys are public API and follow this package's
  version policy: keys may be added, but an existing event will not be
  renamed or have a documented key removed without a major version.
  """

  @refresh_token_reuse [:attesto, :refresh_token, :reuse_detected]
  @refresh_token_client_mismatch [:attesto, :refresh_token, :client_mismatch]
  @refresh_token_rotation_state_failure [:attesto, :refresh_token, :rotation_state_failed]
  @introspection_refresh_store_failure [:attesto, :introspection, :refresh_store_failed]
  @introspection_code_store_failure [:attesto, :introspection, :code_store_failed]
  @keystore_verification_keys_failure [:attesto, :keystore, :verification_keys_failed]
  @dpop_replay [:attesto, :dpop, :replay_detected]
  @sender_constraint_mismatch [:attesto, :token, :sender_constraint_mismatch]
  @max_client_id_bytes 256

  @doc "Every event this library emits, for `:telemetry.attach_many/4`."
  @spec events() :: [[atom()]]
  def events,
    do: [
      [:attesto, :http, :connect_attempt],
      @refresh_token_reuse,
      @refresh_token_client_mismatch,
      @refresh_token_rotation_state_failure,
      @introspection_refresh_store_failure,
      @introspection_code_store_failure,
      @keystore_verification_keys_failure,
      @dpop_replay,
      @sender_constraint_mismatch
    ]

  @doc """
  Sanitizes a `client_id` for use as telemetry metadata.

  Accepted identifiers are non-blank, valid UTF-8 strings of at most 256
  bytes without C0/C1 controls, Unicode line separators, or bidirectional
  formatting controls. The returned value is suitable as a structured
  telemetry value, but it is not quoted or escaped for any log format. A
  handler that renders metadata into text must still escape it for that sink.
  """
  @spec sanitize_client_id(term()) :: {:ok, String.t()} | :error
  def sanitize_client_id(value)
      when is_binary(value) and byte_size(value) > 0 and byte_size(value) <= @max_client_id_bytes do
    if String.valid?(value) and String.trim(value) != "" and safe_client_id_codepoints?(value),
      do: {:ok, value},
      else: :error
  end

  def sanitize_client_id(_value), do: :error

  @doc false
  @spec connect_attempt(non_neg_integer(), map()) :: :ok
  def connect_attempt(duration, metadata) do
    :telemetry.execute(
      [:attesto, :http, :connect_attempt],
      %{system_time: System.system_time(), duration: duration},
      metadata
    )
  end

  @doc false
  @spec refresh_token_reuse_detected(map()) :: :ok
  def refresh_token_reuse_detected(metadata) when is_map(metadata) do
    emit(@refresh_token_reuse, sanitize_client_id_fields(metadata, [:client_id]))
  end

  @doc false
  @spec refresh_token_client_mismatch(map()) :: :ok
  def refresh_token_client_mismatch(metadata) when is_map(metadata) do
    emit(
      @refresh_token_client_mismatch,
      sanitize_client_id_fields(metadata, [:client_id, :presented_client_id])
    )
  end

  @doc false
  @spec refresh_token_rotation_state_failed(map()) :: :ok
  def refresh_token_rotation_state_failed(metadata) when is_map(metadata) do
    emit(@refresh_token_rotation_state_failure, sanitize_client_id_fields(metadata, [:client_id]))
  end

  @doc false
  @spec introspection_refresh_store_failed(atom()) :: :ok
  def introspection_refresh_store_failed(reason)
      when reason in [:store_contract_violation, :store_raised, :store_threw, :store_exited] do
    emit(@introspection_refresh_store_failure, %{operation: :get, reason: reason})
  end

  @doc false
  @spec introspection_code_store_failed(atom()) :: :ok
  def introspection_code_store_failed(reason)
      when reason in [:store_contract_violation, :store_raised, :store_threw, :store_exited] do
    emit(@introspection_code_store_failure, %{operation: :access_token_revoked?, reason: reason})
  end

  @doc false
  @spec keystore_verification_keys_failed(
          module(),
          :invalid_verification_key
          | :empty_verification_set
          | :signing_key_unavailable
          | :signing_key_not_published,
          non_neg_integer()
        ) :: :ok
  def keystore_verification_keys_failed(keystore, reason, invalid_count)
      when is_atom(keystore) and
             reason in [
               :invalid_verification_key,
               :empty_verification_set,
               :signing_key_unavailable,
               :signing_key_not_published
             ] and is_integer(invalid_count) and invalid_count >= 0 do
    :telemetry.execute(
      @keystore_verification_keys_failure,
      %{system_time: System.system_time(), invalid_count: invalid_count},
      %{keystore: keystore, reason: reason}
    )
  end

  @doc false
  @spec dpop_replay_detected(String.t()) :: :ok
  def dpop_replay_detected(replay_key) when is_binary(replay_key) do
    emit(@dpop_replay, %{replay_key: replay_key})
  end

  @doc false
  @spec sender_constraint_mismatch(:dpop | :mtls, atom(), map()) :: :ok
  def sender_constraint_mismatch(binding, reason, claims) when is_map(claims) do
    emit(@sender_constraint_mismatch, %{
      binding: binding,
      reason: reason,
      client_id: sanitize_metadata_client_id(Map.get(claims, "client_id"))
    })
  end

  defp sanitize_client_id_fields(metadata, keys) do
    Enum.reduce(keys, metadata, fn key, acc ->
      if Map.has_key?(acc, key) do
        Map.update!(acc, key, &sanitize_metadata_client_id/1)
      else
        acc
      end
    end)
  end

  defp sanitize_metadata_client_id(value) do
    case sanitize_client_id(value) do
      {:ok, sanitized} -> sanitized
      :error -> nil
    end
  end

  defp safe_client_id_codepoints?(<<>>), do: true

  defp safe_client_id_codepoints?(<<codepoint::utf8, rest::binary>>) do
    not forbidden_client_id_codepoint?(codepoint) and safe_client_id_codepoints?(rest)
  end

  defp forbidden_client_id_codepoint?(codepoint) when codepoint < 0x20, do: true
  defp forbidden_client_id_codepoint?(codepoint) when codepoint in 0x7F..0x9F, do: true
  defp forbidden_client_id_codepoint?(codepoint) when codepoint in [0x061C, 0x200E, 0x200F], do: true
  defp forbidden_client_id_codepoint?(codepoint) when codepoint in 0x2028..0x202E, do: true
  defp forbidden_client_id_codepoint?(codepoint) when codepoint in 0x2066..0x2069, do: true
  defp forbidden_client_id_codepoint?(_codepoint), do: false

  # No catch here, deliberately.
  #
  # A handler that raises is already handled: `:telemetry.execute/3` catches it,
  # detaches the handler, and logs - so the refusal is never taken down by a bad
  # handler, and this function does not need to protect against one.
  #
  # What a blanket `catch _kind, _reason` DID protect against was the dispatcher
  # itself failing, and it did so by swallowing the failure whole.
  #
  # Removing it does not make every loss loud, and it is worth being exact:
  # with `:telemetry` stopped, `execute/3` finds an empty handler list and
  # returns `:ok`, so that particular loss is still silent. What the removal
  # buys is that a genuine dispatch failure surfaces instead of being absorbed.
  #
  # Delivery is SYNCHRONOUS and best-effort. A handler that blocks blocks the
  # refusal with it - `:telemetry` offers no timeout - so a handler must hand
  # work off and return promptly. That is a contract on the host, stated in the
  # moduledoc, not something this function can enforce.
  defp emit(event, metadata) do
    :telemetry.execute(event, %{system_time: System.system_time()}, metadata)
  end
end
