defmodule Attesto.X509 do
  @moduledoc """
  Bounded X.509 certificate path validation and SD-JWT VC issuer binding.

  `verify/2` accepts a leaf-first DER certificate chain and explicit DER trust
  anchors in `:trusted_certificates`. It validates the complete path with OTP's
  PKIX implementation, then applies an optional `:certificate_trust` callback
  for additional host policy. The callback cannot replace path validation.
  Returns the verified leaf public JWK and authority key identifiers from the
  validated chain, and the selected DER `:trust_anchor`. This module has no
  revocation subsystem. A host with its own revocation or deny list should
  use the certificate's issuer and serial number
  ([RFC 5280 §4.1.2.2](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.2)),
  or a hash of its SubjectPublicKeyInfo for a key-based list
  ([RFC 5280 §4.1.2.7](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.7)).
  Avoid hashing the presented certificate bytes for this purpose because
  different byte representations of a certificate can pass validation.

  `:purpose` defaults to `:generic`. The `:mdoc_issuer` purpose recognizes a
  critical mdoc document-signer extended key usage on the leaf certificate.
  It does not accept that extension on a CA or bypass any path-validation error.

  Each certificate in the selected path, including its trust anchor, must
  have an `rsaEncryption` key of at least 2048 bits with NULL or absent
  parameters, an `id-ecPublicKey` key on P-256, P-384 or P-521, an Ed25519 or
  Ed448 key, a pure ML-DSA-44, ML-DSA-65 or ML-DSA-87 key encoded according
  to RFC 9881, or an RFC 10073 Composite ML-DSA key. Certificate signatures
  must use RSA PKCS#1 v1.5 or ECDSA with
  SHA-256, SHA-384 or SHA-512, RSASSA-PSS with one of those digests and matching
  MGF1 digest, Ed25519 or Ed448, pure ML-DSA, or RFC 10073 Composite ML-DSA.
  ML-DSA verification requires an OTP and crypto backend with ML-DSA support;
  unsupported runtimes reject such paths without returning an unverified key.
  ML-DSA path acceptance is also disabled by default and requires the explicit
  `post_quantum: true` verification option. RFC 10073 verification additionally
  uses an OpenSSL 3.5 or later
  executable selected by `:openssl` (default `"openssl"`) to supply the
  non-empty ML-DSA context specified by the RFC across supported OTP releases
  (OTP versions prior to 29.2 do not expose `:context_string` for ML-DSA). OpenSSL must
  support ML-DSA and `pkeyutl`'s `context-string` option. It is invoked without
  a shell, with bounded output and runtime, and a missing capability rejects
  the path. One external-verification time budget is shared across candidate
  anchors. `valid_trust_anchors?/1` still recognizes conforming post-quantum
  certificates so hosts can inventory anchors before enabling them. Composite
  signatures provide EUF-CMA when at least one component remains EUF-CMA
  secure and the pre-hash is collision resistant, but do not preserve pure
  ML-DSA's quantum SUF-CMA property; RFC 10073 Section 10.4 recommends narrow
  application profiles rather than broad algorithm negotiation.

  RFC 10073 does not define a JOSE representation for composite public keys.
  Composite CA keys and signatures are supported, but a composite leaf key is
  rejected instead of returning one component as if it represented the whole
  key. A traditional or pure ML-DSA leaf under a composite CA still returns its
  ordinary public JWK.

  Each extension OID may appear at most once per certificate (RFC 5280 §4.2).
  A leaf with `cA` set to `TRUE` in `basicConstraints` is eligible only when
  the leaf is itself the selected trust anchor (RFC 5280 §4.2.1.9).

  `:haip` defaults to `false`. With `true`, a self-signed leaf or any supplied
  trust anchor in the chain is refused. Both the chain and anchor list contain
  1..8 certificates, each at most 65,536 DER bytes. No certificates, revocation
  information, or issuer metadata are fetched. OTP uses the system clock for
  certificate validity; credential `:now` options do not change that clock.

  ## SD-JWT VC issuer binding

  `matches_issuer?/2` checks an already validated leaf against an HTTPS `iss`.
  URI SAN entries take precedence: if any exist, one must equal the complete
  issuer string. Only when none exist may a dNSName SAN equal its host, ignoring
  ASCII case. No wildcard, common-name, IP-address, IDNA, percent-decoding, or
  trailing-dot equivalence is applied. A matching URI wins even if a DNS SAN
  differs; a conflicting URI cannot be rescued by a matching DNS SAN.

  This precedence is an explicit conservative policy, not a rule established
  by the specifications below:

    * [SD-JWT VC draft -08 §3.5](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-08.html#section-3.5)
      says "iss value matches a uniformResourceIdentifier SAN entry" and also
      permits matching the issuer's domain against a dNSName SAN. It specifies
      no precedence between the alternatives.
    * [SD-JWT VC draft -13 §3.5](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-13.html#section-3.5)
      requires the leaf key from `x5c` and "validates the X.509 certificate chain
      accordingly". It identifies the issuer by the certificate subject and
      does not retain the earlier SAN matching rule.
    * [HAIP 1.0 §6.1.1](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-6.1.1)
      states "The X.509 certificate of the trust anchor MUST NOT be included"
      in the SD-JWT VC `x5c` header. It also prohibits a self-signed signing
      certificate. HAIP §9.4 references SD-JWT VC draft -13.
    * [SD-JWT VC draft -28 §2.5](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-28.html#section-2.5)
      states "An iss claim, if present, is not authenticated by this mechanism".
      It permits recipients to require a binding according to their policy.

  Selecting `:trusted_certificates` in `Attesto.SdJwtVc.verify/3` opts into
  path validation and this issuer binding policy. It requires `iss` even in
  certificate identity mode. That opt-in path defaults to `haip: true`; this
  module's standalone `verify/2` retains `haip: false`. Host authorization and
  revocation remain the caller's responsibility.
  """

  alias Attesto.X509.CompositeMLDSA

  require Record

  @records Record.extract_all(from_lib: "public_key/include/public_key.hrl")
  Record.defrecordp(:certificate, :Certificate, @records[:Certificate])
  Record.defrecordp(:tbs_certificate, :TBSCertificate, @records[:TBSCertificate])
  Record.defrecordp(:extension, :Extension, @records[:Extension])
  Record.defrecordp(:otp_certificate, :OTPCertificate, @records[:OTPCertificate])
  Record.defrecordp(:otp_tbs_certificate, :OTPTBSCertificate, @records[:OTPTBSCertificate])

  Record.defrecordp(
    :subject_public_key_info,
    :SubjectPublicKeyInfo,
    @records[:SubjectPublicKeyInfo]
  )

  Record.defrecordp(
    :authority_key_identifier,
    :AuthorityKeyIdentifier,
    @records[:AuthorityKeyIdentifier]
  )

  @max_cert_bytes 65_536
  @max_chain_length 8
  @max_trust_anchors 64
  @composite_verification_timeout 5_000
  @extended_key_usage_oid {2, 5, 29, 37}
  @key_usage_oid {2, 5, 29, 15}
  @basic_constraints_oid {2, 5, 29, 19}
  @name_constraints_oid {2, 5, 29, 30}
  @subject_alt_name_oid {2, 5, 29, 17}
  @subject_key_id_oid {2, 5, 29, 14}
  @authority_key_id_oid {2, 5, 29, 35}
  @certificate_policies_oid {2, 5, 29, 32}
  @rsa_pss_oid {1, 2, 840, 113_549, 1, 1, 10}
  @rsa_encryption_oid {1, 2, 840, 113_549, 1, 1, 1}
  @ec_public_key_oid {1, 2, 840, 10_045, 2, 1}
  @ec_curves [{1, 2, 840, 10_045, 3, 1, 7}, {1, 3, 132, 0, 34}, {1, 3, 132, 0, 35}]
  @minimum_rsa_modulus Bitwise.bsl(1, 2047)
  @mgf1_oid {1, 2, 840, 113_549, 1, 1, 8}
  @sha256_oid {2, 16, 840, 1, 101, 3, 4, 2, 1}
  @sha384_oid {2, 16, 840, 1, 101, 3, 4, 2, 2}
  @sha512_oid {2, 16, 840, 1, 101, 3, 4, 2, 3}
  @ed25519_oid {1, 3, 101, 112}
  @ed448_oid {1, 3, 101, 113}
  @mldsa_algorithms %{
    {2, 16, 840, 1, 101, 3, 4, 3, 17} => %{
      alg: "ML-DSA-44",
      otp_algorithm: :mldsa44,
      public_key_bytes: 1312,
      signature_bytes: 2420,
      der_oid: <<96, 134, 72, 1, 101, 3, 4, 3, 17>>
    },
    {2, 16, 840, 1, 101, 3, 4, 3, 18} => %{
      alg: "ML-DSA-65",
      otp_algorithm: :mldsa65,
      public_key_bytes: 1952,
      signature_bytes: 3309,
      der_oid: <<96, 134, 72, 1, 101, 3, 4, 3, 18>>
    },
    {2, 16, 840, 1, 101, 3, 4, 3, 19} => %{
      alg: "ML-DSA-87",
      otp_algorithm: :mldsa87,
      public_key_bytes: 2592,
      signature_bytes: 4627,
      der_oid: <<96, 134, 72, 1, 101, 3, 4, 3, 19>>
    }
  }
  @mldsa_oids Map.keys(@mldsa_algorithms)
  @composite_oids CompositeMLDSA.oids()
  @post_quantum_oids @mldsa_oids ++ @composite_oids
  @rsa_pkcs1_signature_oids [
    {1, 2, 840, 113_549, 1, 1, 11},
    {1, 2, 840, 113_549, 1, 1, 12},
    {1, 2, 840, 113_549, 1, 1, 13}
  ]
  @rsa_signature_oids [@rsa_pss_oid | @rsa_pkcs1_signature_oids]
  @ecdsa_signature_oids [
    {1, 2, 840, 10_045, 4, 3, 2},
    {1, 2, 840, 10_045, 4, 3, 3},
    {1, 2, 840, 10_045, 4, 3, 4}
  ]
  @signature_oids @rsa_pkcs1_signature_oids ++ @ecdsa_signature_oids ++ [@ed25519_oid, @ed448_oid]
  @mdoc_document_signer_oid {1, 0, 18_013, 5, 1, 2}

  @type verified :: %{public_key: map(), authority_key_identifiers: [String.t()], trust_anchor: binary()}
  @type verify_error :: :untrusted_certificate | :invalid_certificate
  @type option ::
          {:trusted_certificates, [binary()]}
          | {:certificate_trust, ([binary()] -> :ok | {:error, term()})}
          | {:purpose, :generic | :mdoc_issuer}
          | {:post_quantum, boolean()}
          | {:openssl, String.t()}
          | {:haip, boolean()}

  @doc "Maximum accepted DER certificate size in bytes."
  @spec max_cert_bytes() :: pos_integer()
  def max_cert_bytes, do: @max_cert_bytes

  @doc "Maximum accepted X.509 certificate chain length."
  @spec max_chain_length() :: pos_integer()
  def max_chain_length, do: @max_chain_length

  @doc "Maximum accepted number of trust anchors in a verification call."
  @spec max_trust_anchors() :: pos_integer()
  def max_trust_anchors, do: @max_trust_anchors

  @doc """
  Return `true` when `anchors` is a non-empty bounded list of DER certificates
  and each meets the path's key, signature algorithm and extension uniqueness
  requirements. Use `verify/2` to validate a path to an anchor.
  """
  @spec valid_trust_anchors?(term()) :: boolean()
  def valid_trust_anchors?(anchors) do
    bounded_anchors?(anchors) and Enum.all?(anchors, &certificate_policy_allowed?/1)
  end

  @doc """
  Derive an OID4VP `x509_hash:<base64url-sha256>` client identifier from a leaf DER certificate.
  """
  @spec x509_hash_client_id(binary()) :: {:ok, String.t()} | {:error, :invalid_certificate}
  def x509_hash_client_id(leaf) when is_binary(leaf) and byte_size(leaf) in 1..@max_cert_bytes do
    {:ok, "x509_hash:" <> (:crypto.hash(:sha256, leaf) |> Base.url_encode64(padding: false))}
  end

  def x509_hash_client_id(_leaf), do: {:error, :invalid_certificate}

  @doc """
  Validate a leaf-first DER chain against explicit DER trust anchors.

  Options are `:trusted_certificates` (required), `:certificate_trust` (an
  optional function receiving the DER chain and returning `:ok` to allow it),
  `:purpose` (`:generic` or `:mdoc_issuer`), `:post_quantum` (default `false`),
  `:openssl` (default `"openssl"`), and `:haip` (default `false`). ML-DSA and
  Composite ML-DSA paths require `post_quantum: true`.
  Path validation and signing-key checks precede the callback. A rejection is
  `:untrusted_certificate`; malformed inputs or raised/thrown failures may
  return `:invalid_certificate`. No unverified key is returned.
  """
  @spec verify([binary()], [option()]) :: {:ok, verified()} | {:error, verify_error()}
  def verify(chain, opts) when is_list(chain) and is_list(opts) do
    with true <- valid_chain?(chain),
         anchors = Keyword.get(opts, :trusted_certificates),
         true <- bounded_anchors?(anchors),
         {:ok, profile} <- validate_options(opts),
         :ok <- check_post_quantum_chain(chain, profile.post_quantum),
         inspected_chain = inspect_chain_certificates(chain, profile.post_quantum),
         :ok <- check_haip_profile(chain, anchors, profile.haip, inspected_chain),
         deadline = System.monotonic_time(:millisecond) + @composite_verification_timeout,
         context = %{
           purpose: Keyword.get(opts, :purpose, :generic),
           post_quantum: profile.post_quantum,
           openssl: profile.openssl,
           deadline: deadline,
           inspected_chain: inspected_chain
         },
         anchor when is_binary(anchor) <-
           anchors |> Enum.uniq() |> Enum.find(&valid_path?(&1, chain, context)),
         {:ok, key} <- leaf_public_key(hd(chain), inspected_chain),
         :ok <- host_policy(chain, Keyword.get(opts, :certificate_trust)) do
      validated_path = path_to_leaf(chain, anchor)

      {:ok,
       %{
         public_key: key,
         authority_key_identifiers: authority_key_identifiers(validated_path),
         trust_anchor: anchor
       }}
    else
      {:error, :invalid_certificate} = error -> error
      _ -> {:error, :untrusted_certificate}
    end
  rescue
    _ -> {:error, :invalid_certificate}
  catch
    _, _ -> {:error, :invalid_certificate}
  end

  def verify(_chain, _opts), do: {:error, :invalid_certificate}

  @doc """
  Decode a leaf-first JOSE `x5c` list using standard base64 (not base64url).

  Enforces the chain and certificate size bounds; does not establish trust.
  """
  @spec decode_x5c(term()) :: {:ok, [binary()]} | {:error, :invalid_certificate}
  def decode_x5c(chain) when is_list(chain) and length(chain) in 1..@max_chain_length do
    Enum.reduce_while(chain, {:ok, []}, fn encoded, {:ok, acc} ->
      case decode_certificate(encoded) do
        {:ok, der} -> {:cont, {:ok, [der | acc]}}
        _ -> {:halt, {:error, :invalid_certificate}}
      end
    end)
    |> reverse_chain()
  end

  def decode_x5c(_chain), do: {:error, :invalid_certificate}

  @doc """
  Match a validated leaf DER certificate to an HTTPS issuer identifier.

  Returns `false` for a mismatch, absent names, or malformed input. This
  function only checks names: first validate the chain with `verify/2`.
  See the module documentation for URI precedence and specification versions.
  """
  @spec matches_issuer?(binary(), String.t()) :: boolean()
  def matches_issuer?(leaf, issuer)
      when is_binary(leaf) and byte_size(leaf) in 1..@max_cert_bytes and is_binary(issuer) do
    if Attesto.URI.https_identifier?(issuer) do
      names = subject_alternative_names(leaf)
      uris = for {:uniformResourceIdentifier, value} <- names, do: List.to_string(value)

      case uris do
        [] -> dns_name_matches?(names, URI.parse(issuer).host)
        _ -> issuer in uris
      end
    else
      false
    end
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  def matches_issuer?(_leaf, _issuer), do: false

  defp subject_alternative_names(leaf) do
    tbs = leaf |> :public_key.pkix_decode_cert(:plain) |> certificate(:tbsCertificate)

    case tbs_certificate(tbs, :extensions) do
      extensions when is_list(extensions) -> Enum.flat_map(extensions, &alternative_names/1)
      _ -> []
    end
  end

  defp alternative_names(extension(extnID: {2, 5, 29, 17}, extnValue: encoded)),
    do: :public_key.der_decode(:SubjectAltName, encoded)

  defp alternative_names(_extension), do: []

  defp dns_name_matches?(names, host) do
    # A dNSName is not an iPAddress SAN and does not authorize an IP literal.
    case :inet.parse_strict_address(String.to_charlist(host)) do
      {:ok, _address} -> false
      {:error, _} -> Enum.any?(names, &dns_name_matches_host?(&1, host))
    end
  end

  defp dns_name_matches_host?({:dNSName, name}, host) do
    name = List.to_string(name)
    not String.contains?(name, "*") and String.downcase(name, :ascii) == String.downcase(host, :ascii)
  end

  defp dns_name_matches_host?(_name, _host), do: false

  defp reverse_chain({:ok, chain}), do: {:ok, Enum.reverse(chain)}
  defp reverse_chain(error), do: error

  defp decode_certificate(encoded) when is_binary(encoded) and byte_size(encoded) <= 87_384 do
    with {:ok, der} <- Base.decode64(encoded),
         true <- byte_size(der) in 1..@max_cert_bytes,
         do: {:ok, der},
         else: (_ -> {:error, :invalid_certificate})
  end

  defp decode_certificate(_encoded), do: {:error, :invalid_certificate}

  defp certificate_binary?(der), do: is_binary(der) and byte_size(der) in 1..@max_cert_bytes

  defp bounded_anchors?(anchors) when is_list(anchors) and length(anchors) in 1..@max_trust_anchors do
    Enum.all?(anchors, &certificate_binary?/1)
  end

  defp bounded_anchors?(_anchors), do: false

  defp valid_chain?(chain), do: length(chain) in 1..@max_chain_length and Enum.all?(chain, &certificate_binary?/1)

  defp path_to_leaf(chain, anchor) do
    case Enum.find_index(chain, &(&1 == anchor)) do
      nil -> chain
      idx -> Enum.take(chain, idx)
    end
  end

  defp valid_path?(anchor, chain, context) do
    cond do
      context.purpose not in [:generic, :mdoc_issuer] -> false
      not context.post_quantum and post_quantum_certificate_oids?(anchor) -> false
      true -> valid_anchored_chain?(anchor, path_to_leaf(chain, anchor), context)
    end
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp valid_anchored_chain?(anchor, path_to_leaf, context) do
    certs_in_path = Enum.uniq([anchor | path_to_leaf])

    with {:ok, path_inspected} <- resolve_chain_inspections(path_to_leaf, context.inspected_chain),
         true <- issuer_subject_pairs_match?(path_to_leaf, path_inspected),
         {:ok, inspected} <- resolve_anchor_inspection(anchor, path_inspected, context),
         true <- issuer_subject_top_matches?(anchor, path_to_leaf, inspected),
         true <- Enum.all?(certs_in_path, &certificate_policy_allowed?(&1, Map.get(inspected, &1))),
         true <- post_quantum_path_allowed?(certs_in_path, context.post_quantum, inspected),
         true <- path_signature_algorithms_match_issuers?(anchor, path_to_leaf, inspected),
         {:ok, surrogate_anchor, surrogate_path, verified_composite_signatures} <-
           validate_composite_path(anchor, path_to_leaf, inspected, context) do
      validate_anchored_path(
        surrogate_anchor,
        surrogate_path,
        context.purpose,
        verified_composite_signatures
      ) and dns_constraints_hold_for_uri_sans?(anchor, path_to_leaf, inspected)
    else
      _ -> false
    end
  end

  defp issuer_subject_pairs_match?(certs, inspected) do
    certs
    |> Enum.chunk_every(2, 1, :discard)
    |> Enum.all?(fn [child, issuer] ->
      child_otp = :public_key.pkix_decode_cert(surrogate_for(child, inspected), :otp)
      issuer_otp = :public_key.pkix_decode_cert(surrogate_for(issuer, inspected), :otp)
      :public_key.pkix_is_issuer(child_otp, issuer_otp)
    end)
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp issuer_subject_top_matches?(_anchor, [], _inspected), do: true

  defp issuer_subject_top_matches?(anchor, path_to_leaf, inspected) do
    top = List.last(path_to_leaf)
    top_otp = :public_key.pkix_decode_cert(surrogate_for(top, inspected), :otp)
    anchor_otp = :public_key.pkix_decode_cert(surrogate_for(anchor, inspected), :otp)
    :public_key.pkix_is_issuer(top_otp, anchor_otp)
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp surrogate_for(der, inspected) do
    case Map.get(inspected, der) do
      %{surrogate: surrogate} -> surrogate
      nil -> der
    end
  end

  defp resolve_chain_inspections(path_to_leaf, inspected_chain) do
    Enum.reduce_while(path_to_leaf, {:ok, %{}}, fn der, {:ok, acc} ->
      case Map.fetch(inspected_chain, der) do
        {:ok, {:ok, info}} -> {:cont, {:ok, Map.put(acc, der, info)}}
        {:ok, :error} -> {:halt, :error}
        :error -> {:cont, {:ok, acc}}
      end
    end)
  end

  defp resolve_anchor_inspection(anchor, path_inspected, context) do
    cond do
      Map.has_key?(path_inspected, anchor) ->
        {:ok, path_inspected}

      Map.has_key?(context.inspected_chain, anchor) ->
        add_anchor_inspection(path_inspected, anchor, Map.fetch!(context.inspected_chain, anchor))

      context.post_quantum and composite_certificate_oids?(anchor) ->
        add_anchor_inspection(path_inspected, anchor, CompositeMLDSA.inspect_certificate(anchor))

      true ->
        {:ok, path_inspected}
    end
  end

  defp add_anchor_inspection(path_inspected, anchor, {:ok, info}), do: {:ok, Map.put(path_inspected, anchor, info)}
  defp add_anchor_inspection(_path_inspected, _anchor, :error), do: :error

  defp validate_composite_path(anchor, path_to_leaf, inspected, _context) when map_size(inspected) == 0 do
    {:ok, anchor, path_to_leaf, MapSet.new()}
  end

  defp validate_composite_path(anchor, path_to_leaf, inspected, context) do
    with {:ok, anchor_info} <- inspected_or_classical(anchor, inspected),
         {:ok, path_infos} <- inspected_or_classical_all(path_to_leaf, inspected) do
      CompositeMLDSA.validate_inspected_path(anchor_info, path_infos, context.openssl, context.deadline)
    end
  end

  defp inspected_or_classical(der, inspected) do
    case Map.fetch(inspected, der) do
      {:ok, info} -> {:ok, info}
      :error -> CompositeMLDSA.classical_certificate(der)
    end
  end

  defp inspected_or_classical_all(certs, inspected) do
    Enum.reduce_while(certs, {:ok, []}, fn der, {:ok, acc} ->
      case inspected_or_classical(der, inspected) do
        {:ok, info} -> {:cont, {:ok, [info | acc]}}
        :error -> {:halt, :error}
      end
    end)
    |> case do
      {:ok, reversed} -> {:ok, Enum.reverse(reversed)}
      :error -> :error
    end
  end

  defp validate_anchored_path(anchor, [], purpose, verified_composite_signatures) do
    anchor_otp = :public_key.pkix_decode_cert(anchor, :otp)

    if :public_key.pkix_is_self_signed(anchor_otp) do
      match?(
        {:ok, _},
        :public_key.pkix_path_validation(
          anchor,
          [anchor],
          pkix_options(anchor, purpose, nil, verified_composite_signatures)
        )
      )
    else
      valid_pinned_leaf_anchor?(anchor_otp, purpose)
    end
  end

  defp validate_anchored_path(anchor, path_to_leaf, purpose, verified_composite_signatures) do
    issuer_path = Enum.reverse(path_to_leaf)
    leaf = hd(path_to_leaf)
    anchor_otp = :public_key.pkix_decode_cert(anchor, :otp)
    waive_anchor = if !:public_key.pkix_is_self_signed(anchor_otp), do: anchor
    pkix_opts = pkix_options(leaf, purpose, waive_anchor, verified_composite_signatures)

    not ca_leaf?(leaf) and
      match?({:ok, _}, :public_key.pkix_path_validation(anchor, [anchor | issuer_path], pkix_opts))
  end

  defp ca_leaf?(der) do
    der
    |> :public_key.pkix_decode_cert(:otp)
    |> otp_certificate(:tbsCertificate)
    |> otp_extensions()
    |> Enum.any?(&match?(extension(extnID: @basic_constraints_oid, extnValue: {:BasicConstraints, true, _}), &1))
  end

  defp valid_pinned_leaf_anchor?(anchor_otp, purpose) do
    tbs = otp_certificate(anchor_otp, :tbsCertificate)
    extensions = otp_extensions(tbs)

    valid_certificate_time?(tbs) and
      Enum.all?(extensions, &valid_pinned_leaf_extension?(&1, purpose))
  end

  defp valid_pinned_leaf_extension?(extension(extnID: @key_usage_oid, extnValue: usages), _purpose)
       when is_list(usages) do
    :digitalSignature in usages
  end

  defp valid_pinned_leaf_extension?(
         extension(extnID: @extended_key_usage_oid, critical: true, extnValue: purposes),
         purpose
       ) do
    purpose == :mdoc_issuer and is_list(purposes) and @mdoc_document_signer_oid in purposes
  end

  defp valid_pinned_leaf_extension?(extension(critical: true, extnID: oid), _purpose) do
    oid in [
      @basic_constraints_oid,
      @subject_alt_name_oid,
      @subject_key_id_oid,
      @authority_key_id_oid,
      @certificate_policies_oid
    ]
  end

  defp valid_pinned_leaf_extension?(_extension, _purpose), do: true

  defp dns_constraints_hold_for_uri_sans?(_anchor, [], _inspected), do: true

  defp dns_constraints_hold_for_uri_sans?(anchor, [leaf | intermediates], inspected) do
    uri_sans =
      for {:uniformResourceIdentifier, uri} <- subject_alternative_names(leaf) do
        to_string(uri)
      end

    if uri_sans == [] do
      true
    else
      Enum.all?([anchor | intermediates], &ca_dns_constraints_allow_uris?(&1, uri_sans, inspected))
    end
  end

  defp ca_dns_constraints_allow_uris?(ca_der, uri_sans, inspected) do
    extensions =
      ca_der
      |> surrogate_for(inspected)
      |> :public_key.pkix_decode_cert(:otp)
      |> otp_certificate(:tbsCertificate)
      |> otp_extensions()

    case Enum.find(extensions, &(extension(&1, :extnID) == @name_constraints_oid)) do
      nil ->
        true

      extension(extnValue: {:NameConstraints, permitted, excluded}) ->
        uri_sans_allowed_by_name_constraints?(subtree_list(permitted), subtree_list(excluded), uri_sans)

      _other ->
        false
    end
  end

  defp uri_sans_allowed_by_name_constraints?(permitted_list, excluded_list, uri_sans) do
    # Only a permitted URI subtree bounds which URI hosts are allowed; an excluded
    # URI subtree leaves permitted dNSName constraints governing the leaf URIs.
    if Enum.any?(permitted_list, &(subtree_form(&1) == :uniformResourceIdentifier)) do
      true
    else
      dns_permitted = for {:GeneralSubtree, {:dNSName, constraint}, _, _} <- permitted_list, do: to_string(constraint)
      dns_excluded = for {:GeneralSubtree, {:dNSName, constraint}, _, _} <- excluded_list, do: to_string(constraint)

      (dns_permitted == [] and dns_excluded == []) or
        Enum.all?(uri_sans, &uri_satisfies_dns_constraints?(&1, dns_permitted, dns_excluded))
    end
  end

  defp uri_satisfies_dns_constraints?(uri, dns_permitted, dns_excluded) do
    case URI.new(uri) do
      {:ok, %URI{host: host}} when is_binary(host) and host != "" ->
        not Enum.any?(dns_excluded, &dns_matches_constraint?(host, &1)) and
          (dns_permitted == [] or Enum.any?(dns_permitted, &dns_matches_constraint?(host, &1)))

      _other ->
        dns_permitted == []
    end
  end

  defp subtree_list(:asn1_NOVALUE), do: []
  defp subtree_list(list) when is_list(list), do: list

  defp subtree_form({:GeneralSubtree, name, _min, _max}), do: elem(name, 0)

  defp dns_matches_constraint?(host, constraint) do
    host = host |> String.downcase() |> String.trim_trailing(".")
    constraint = constraint |> String.downcase() |> String.trim_trailing(".")

    cond do
      constraint == "" -> true
      String.starts_with?(constraint, ".") -> String.ends_with?(host, constraint)
      true -> host == constraint or String.ends_with?(host, "." <> constraint)
    end
  end

  defp valid_certificate_time?(tbs) do
    {:Validity, not_before, not_after} = otp_tbs_certificate(tbs, :validity)
    now = System.system_time(:second)

    with {:ok, from_unix} <- asn1_time_to_unix(not_before),
         {:ok, to_unix} <- asn1_time_to_unix(not_after) do
      now >= from_unix and now <= to_unix
    else
      _ -> false
    end
  end

  defp asn1_time_to_unix({:utcTime, chars}) do
    with [y1, y2, m1, m2, d1, d2, h1, h2, min1, min2, s1, s2, ?Z] <- chars,
         {:ok, two_digit_year} <- parse_two_digits(y1, y2) do
      year = if two_digit_year >= 50, do: 1900 + two_digit_year, else: 2000 + two_digit_year
      fields_to_unix(year, [m1, m2], [d1, d2], [h1, h2], [min1, min2], [s1, s2])
    else
      _ -> :error
    end
  end

  defp asn1_time_to_unix({:generalTime, chars}) do
    with [y1, y2, y3, y4, m1, m2, d1, d2, h1, h2, min1, min2, s1, s2, ?Z] <- chars,
         {year, ""} <- Integer.parse(List.to_string([y1, y2, y3, y4])) do
      fields_to_unix(year, [m1, m2], [d1, d2], [h1, h2], [min1, min2], [s1, s2])
    else
      _ -> :error
    end
  end

  defp asn1_time_to_unix(_time), do: :error

  defp parse_two_digits(d1, d2) when d1 in ?0..?9 and d2 in ?0..?9 do
    {:ok, (d1 - ?0) * 10 + (d2 - ?0)}
  end

  defp parse_two_digits(_d1, _d2), do: :error

  defp fields_to_unix(year, m, d, h, min, s) do
    with {month, ""} <- Integer.parse(List.to_string(m)),
         {day, ""} <- Integer.parse(List.to_string(d)),
         {hour, ""} <- Integer.parse(List.to_string(h)),
         {minute, ""} <- Integer.parse(List.to_string(min)),
         {second, ""} <- Integer.parse(List.to_string(s)),
         {:ok, ndt} <- NaiveDateTime.new(year, month, day, hour, minute, second),
         {:ok, dt} <- DateTime.from_naive(ndt, "Etc/UTC") do
      {:ok, DateTime.to_unix(dt)}
    else
      _ -> :error
    end
  end

  defp otp_extensions(tbs) do
    case otp_tbs_certificate(tbs, :extensions) do
      list when is_list(list) -> list
      :asn1_NOVALUE -> []
    end
  end

  defp certificate_policy_allowed?(der) do
    if composite_certificate_oids?(der) do
      case CompositeMLDSA.inspect_certificate(der) do
        {:ok, composite_info} -> certificate_policy_allowed?(der, composite_info)
        :error -> false
      end
    else
      certificate_policy_allowed?(der, nil)
    end
  end

  defp certificate_policy_allowed?(der, composite_info) do
    case der_value(der) do
      {0x30, encoded_cert, ""} ->
        {surrogate, subject, signature} =
          case composite_info do
            %{surrogate: surrogate, subject: subject, signature: signature} -> {surrogate, subject, signature}
            nil -> {der, :classical, :classical}
          end

        cert = :public_key.pkix_decode_cert(surrogate, :otp)
        tbs = otp_certificate(cert, :tbsCertificate)
        spki = otp_tbs_certificate(tbs, :subjectPublicKeyInfo)

        certificate_key_algorithm_allowed?(encoded_cert, spki, subject) and
          certificate_key_usage_allowed?(tbs, subject) and
          certificate_signature_algorithm_allowed?(encoded_cert, cert, tbs, signature) and
          self_signed_signature_compatible?(cert, spki, subject, signature) and
          unique_extension_oids?(tbs)

      _ ->
        false
    end
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp unique_extension_oids?(tbs) do
    oids = Enum.map(otp_extensions(tbs), &extension(&1, :extnID))
    length(oids) == MapSet.size(MapSet.new(oids))
  end

  defp certificate_signature_algorithm_allowed?(
         _encoded_cert,
         _cert,
         _tbs,
         {:composite, _metadata, _mldsa_signature, _traditional_signature}
       ), do: true

  defp certificate_signature_algorithm_allowed?(encoded_cert, cert, tbs, :classical) do
    outer_alg = otp_certificate(cert, :signatureAlgorithm)
    tbs_alg = otp_tbs_certificate(tbs, :signature)

    matching_signature_algorithms?(outer_alg, tbs_alg) and
      allowed_signature_algorithm?(outer_alg) and
      signature_encoding_allowed?(encoded_cert, outer_alg)
  end

  defp matching_signature_algorithms?(
         {:SignatureAlgorithm, oid, _outer_params} = outer,
         {:SignatureAlgorithm, oid, _tbs_params} = tbs
       )
       when oid in @mldsa_oids, do: outer == tbs

  defp matching_signature_algorithms?(outer, tbs), do: normalized_sig_alg(outer) == normalized_sig_alg(tbs)

  defp normalized_sig_alg({:SignatureAlgorithm, oid, :asn1_NOVALUE}), do: {:SignatureAlgorithm, oid, :NULL}

  defp normalized_sig_alg(alg), do: alg

  defp self_signed_signature_compatible?(cert, spki, :classical, :classical) do
    if :public_key.pkix_is_self_signed(cert) do
      {:SignatureAlgorithm, sig_oid, _params} = otp_certificate(cert, :signatureAlgorithm)
      signature_oid_compatible_with_spki?(sig_oid, spki)
    else
      true
    end
  end

  defp self_signed_signature_compatible?(_cert, _spki, {:composite, metadata, _, _}, {:composite, metadata, _, _}),
    do: true

  defp self_signed_signature_compatible?(cert, _spki, _subject, _signature) do
    not :public_key.pkix_is_self_signed(cert)
  end

  defp path_signature_algorithms_match_issuers?(anchor, path_to_leaf, inspected) do
    pairs = Enum.chunk_every(path_to_leaf ++ [anchor], 2, 1, :discard)

    anchor_self_signed? =
      anchor
      |> surrogate_for(inspected)
      |> :public_key.pkix_decode_cert(:otp)
      |> :public_key.pkix_is_self_signed()

    pairs = if anchor_self_signed?, do: [[anchor, anchor] | pairs], else: pairs

    Enum.all?(pairs, fn [child_der, issuer_der] ->
      pair_signature_compatible?(child_der, issuer_der, inspected)
    end)
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp pair_signature_compatible?(child_der, issuer_der, inspected) do
    case {certificate_signature_kind(child_der, inspected), certificate_subject_kind(issuer_der, inspected)} do
      {:classical, :classical} ->
        child_otp = :public_key.pkix_decode_cert(surrogate_for(child_der, inspected), :otp)
        issuer_otp = :public_key.pkix_decode_cert(surrogate_for(issuer_der, inspected), :otp)
        {:SignatureAlgorithm, sig_oid, _params} = otp_certificate(child_otp, :signatureAlgorithm)
        issuer_spki = issuer_otp |> otp_certificate(:tbsCertificate) |> otp_tbs_certificate(:subjectPublicKeyInfo)
        signature_oid_compatible_with_spki?(sig_oid, issuer_spki)

      {{:composite, metadata, _, _}, {:composite, metadata, _, _}} ->
        true

      _ ->
        false
    end
  end

  defp certificate_signature_kind(der, inspected) do
    case Map.get(inspected, der) do
      %{signature: signature} -> signature
      nil -> :classical
    end
  end

  defp certificate_subject_kind(der, inspected) do
    case Map.get(inspected, der) do
      %{subject: subject} -> subject
      nil -> :classical
    end
  end

  @doc false
  @spec signature_oid_compatible_with_spki?(tuple(), tuple()) :: boolean()
  def signature_oid_compatible_with_spki?(
        sig_oid,
        {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, @rsa_encryption_oid, _}, {:RSAPublicKey, _, _}}
      ) do
    sig_oid in @rsa_signature_oids
  end

  def signature_oid_compatible_with_spki?(
        sig_oid,
        {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, @ec_public_key_oid, {:namedCurve, curve}}, _}
      )
      when curve in @ec_curves do
    sig_oid in @ecdsa_signature_oids
  end

  def signature_oid_compatible_with_spki?(
        @ed25519_oid,
        {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, @ed25519_oid, _}, _}
      ), do: true

  def signature_oid_compatible_with_spki?(
        @ed448_oid,
        {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, @ed448_oid, _}, _}
      ), do: true

  def signature_oid_compatible_with_spki?(
        oid,
        {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, oid, :asn1_NOVALUE}, {:"ML-DSAPublicKey", otp_algorithm, _}}
      )
      when oid in @mldsa_oids do
    match?(%{otp_algorithm: ^otp_algorithm}, @mldsa_algorithms[oid])
  end

  def signature_oid_compatible_with_spki?(_sig_oid, _spki), do: false

  defp allowed_signature_algorithm?({:SignatureAlgorithm, @rsa_pss_oid, params}) do
    allowed_pss_signature_params?(params)
  end

  defp allowed_signature_algorithm?({:SignatureAlgorithm, oid, :asn1_NOVALUE}) when oid in @mldsa_oids, do: true

  defp allowed_signature_algorithm?({:SignatureAlgorithm, oid, _params}), do: oid in @signature_oids

  defp allowed_signature_algorithm?(_alg), do: false

  defp signature_encoding_allowed?(encoded_cert, {:SignatureAlgorithm, oid, _params}) when oid in @mldsa_oids do
    expected_size = @mldsa_algorithms[oid].signature_bytes

    with {0x30, _tbs, signature_fields} <- der_value(encoded_cert),
         {0x30, algorithm, signature_value} <- der_value(signature_fields),
         {0x06, encoded_oid, ""} <- der_value(algorithm),
         true <- encoded_oid == @mldsa_algorithms[oid].der_oid,
         {0x03, <<0, signature::binary>>, ""} <- der_value(signature_value) do
      byte_size(signature) == expected_size
    else
      _ -> false
    end
  end

  defp signature_encoding_allowed?(_encoded_cert, _algorithm), do: true

  defp allowed_pss_signature_params?(encoded) when is_binary(encoded) do
    :"RSASSA-PSS-params"
    |> :public_key.der_decode(encoded)
    |> allowed_pss_signature_params?()
  end

  defp allowed_pss_signature_params?({tag, hash_alg, mgf_alg, _salt_len, _trailer})
       when tag in [:RSASSA_PSS_params, :"RSASSA-PSS-params"] do
    with {:HashAlgorithm, hash_oid, hash_params}
         when hash_oid in [@sha256_oid, @sha384_oid, @sha512_oid] and
                hash_params in [:NULL, :asn1_NOVALUE] <- hash_alg,
         {:MaskGenAlgorithm, @mgf1_oid, {:HashAlgorithm, ^hash_oid, mgf_params}}
         when mgf_params in [:NULL, :asn1_NOVALUE] <- mgf_alg do
      true
    else
      _other -> false
    end
  end

  defp allowed_pss_signature_params?(_params), do: false

  defp pkix_options(leaf, purpose, waive_anchor, verified_composite_signatures) do
    if purpose == :generic and is_nil(waive_anchor) and Enum.empty?(verified_composite_signatures) do
      []
    else
      state = %{
        leaf: leaf,
        purpose: purpose,
        waive_anchor: waive_anchor,
        verified_composite_signatures: verified_composite_signatures
      }

      [verify_fun: {&verify_cert_extension/4, state}]
    end
  end

  defp verify_cert_extension(_cert, der, {:bad_cert, :invalid_signature}, state) do
    if MapSet.member?(state.verified_composite_signatures, der) or der == state.waive_anchor,
      do: {:valid, state},
      else: {:fail, :invalid_signature}
  end

  defp verify_cert_extension(_cert, der, {:bad_cert, reason}, %{waive_anchor: anchor} = state)
       when is_binary(anchor) and der == anchor and reason in [:invalid_issuer, :invalid_signature] do
    {:valid, state}
  end

  defp verify_cert_extension(_cert, _der, {:bad_cert, reason}, _state), do: {:fail, reason}

  defp verify_cert_extension(
         _cert,
         der,
         {:extension, extension(extnID: @extended_key_usage_oid, critical: true, extnValue: purposes)},
         %{purpose: :mdoc_issuer, leaf: leaf} = state
       )
       when der == leaf and is_list(purposes) do
    if @mdoc_document_signer_oid in purposes, do: {:valid, state}, else: {:unknown, state}
  end

  # RFC 5280 §6.1.5 (erratum 9259): OTP rejects unhandled critical extensions, including on the leaf.
  defp verify_cert_extension(_cert, _der, {:extension, _extension}, state), do: {:unknown, state}

  defp verify_cert_extension(_cert, _der, valid, state) when valid in [:valid, :valid_peer], do: {:valid, state}

  defp validate_options(opts) do
    with haip when is_boolean(haip) <- Keyword.get(opts, :haip, false),
         post_quantum when is_boolean(post_quantum) <- Keyword.get(opts, :post_quantum, false),
         openssl when is_binary(openssl) and openssl != "" <- Keyword.get(opts, :openssl, "openssl") do
      {:ok, %{haip: haip, post_quantum: post_quantum, openssl: openssl}}
    else
      _invalid -> {:error, :invalid_certificate}
    end
  end

  defp check_post_quantum_chain(_chain, true), do: :ok

  defp check_post_quantum_chain(chain, false) do
    if Enum.any?(chain, &post_quantum_certificate_oids?/1),
      do: {:error, :untrusted_certificate},
      else: :ok
  end

  defp inspect_chain_certificates(_chain, false), do: %{}

  defp inspect_chain_certificates(chain, true) do
    Enum.reduce(Enum.uniq(chain), %{}, fn der, acc ->
      if composite_certificate_oids?(der) do
        Map.put(acc, der, CompositeMLDSA.inspect_certificate(der))
      else
        acc
      end
    end)
  end

  defp check_haip_profile(_chain, _anchors, false, _inspected_chain), do: :ok

  defp check_haip_profile(chain, anchors, true, inspected_chain) do
    leaf = hd(chain)

    cond do
      Enum.any?(chain, &(&1 in anchors)) ->
        {:error, :untrusted_certificate}

      haip_leaf_self_signed?(leaf, inspected_chain) ->
        {:error, :untrusted_certificate}

      true ->
        :ok
    end
  end

  defp haip_leaf_self_signed?(leaf, inspected_chain) do
    case Map.fetch(inspected_chain, leaf) do
      {:ok, {:ok, %{self_issued?: self_issued?}}} -> self_issued?
      {:ok, :error} -> true
      :error -> :public_key.pkix_is_self_signed(:public_key.pkix_decode_cert(leaf, :otp))
    end
  end

  defp post_quantum_path_allowed?(_certificates, true, _inspected), do: true

  defp post_quantum_path_allowed?(certificates, false, inspected) do
    Enum.all?(certificates, &(not mldsa_certificate?(&1, Map.get(inspected, &1))))
  end

  defp mldsa_certificate?(der, composite_info) do
    changed? = match?(%{changed?: true}, composite_info)
    surrogate = if composite_info, do: composite_info.surrogate, else: der
    cert = :public_key.pkix_decode_cert(surrogate, :otp)
    tbs = otp_certificate(cert, :tbsCertificate)

    {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, key_oid, _parameters}, _key} =
      otp_tbs_certificate(tbs, :subjectPublicKeyInfo)

    {:SignatureAlgorithm, signature_oid, _parameters} = otp_certificate(cert, :signatureAlgorithm)
    changed? or key_oid in @mldsa_oids or signature_oid in @mldsa_oids
  end

  defp extract_certificate_oids(der) do
    plain = :public_key.pkix_decode_cert(der, :plain)
    tbs = certificate(plain, :tbsCertificate)
    outer_oid = algorithm_oid(certificate(plain, :signatureAlgorithm))
    tbs_oid = algorithm_oid(tbs_certificate(tbs, :signature))

    {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, key_oid, _parameters}, _key} =
      tbs_certificate(tbs, :subjectPublicKeyInfo)

    {:ok, {key_oid, tbs_oid, outer_oid}}
  rescue
    _ -> :error
  catch
    _, _ -> :error
  end

  defp algorithm_oid({_tag, oid, _parameters}) when is_tuple(oid), do: oid
  defp algorithm_oid(_algorithm), do: nil

  defp post_quantum_certificate_oids?(der) do
    case extract_certificate_oids(der) do
      {:ok, {key_oid, tbs_oid, outer_oid}} ->
        key_oid in @post_quantum_oids or tbs_oid in @post_quantum_oids or outer_oid in @post_quantum_oids

      :error ->
        false
    end
  end

  defp composite_certificate_oids?(der) do
    case extract_certificate_oids(der) do
      {:ok, {key_oid, tbs_oid, outer_oid}} ->
        key_oid in @composite_oids or tbs_oid in @composite_oids or outer_oid in @composite_oids

      :error ->
        false
    end
  end

  defp host_policy(_chain, nil), do: :ok

  defp host_policy(chain, callback) when is_function(callback, 1) do
    case callback.(chain) do
      :ok -> :ok
      _ -> {:error, :untrusted_certificate}
    end
  end

  defp host_policy(_chain, _callback), do: {:error, :untrusted_certificate}

  defp leaf_public_key(der, inspected_chain) do
    cert = :public_key.pkix_decode_cert(der, :plain)
    tbs = certificate(cert, :tbsCertificate)
    spki = tbs_certificate(tbs, :subjectPublicKeyInfo)

    if signing_usage_allowed?(tbs) and not composite_subject_cached?(der, inspected_chain) do
      case mldsa_subject_public_key(der) do
        {:ok, oid, public_key} ->
          {:ok,
           %{
             "kty" => "AKP",
             "alg" => @mldsa_algorithms[oid].alg,
             "pub" => Base.url_encode64(public_key, padding: false)
           }}

        :not_mldsa ->
          der = :public_key.der_encode(:SubjectPublicKeyInfo, spki)

          key =
            {:SubjectPublicKeyInfo, der, :not_encrypted}
            |> :public_key.pem_entry_decode()
            |> JOSE.JWK.from_key()

          {:ok, Attesto.Key.public_map(key)}

        :error ->
          {:error, :unsupported_certificate_key}
      end
    else
      {:error, :unsupported_certificate_key}
    end
  end

  # RFC 5280 §4.2.1.3: a present KeyUsage limits the permitted uses even when
  # noncritical. These leaf keys authenticate signatures, not key agreement.
  defp signing_usage_allowed?(tbs) do
    case tbs_certificate(tbs, :extensions) do
      extensions when is_list(extensions) -> Enum.all?(extensions, &signing_usage_extension?/1)
      :asn1_NOVALUE -> true
    end
  end

  defp signing_usage_extension?(extension(extnID: @key_usage_oid, extnValue: encoded)) do
    :digitalSignature in :public_key.der_decode(:KeyUsage, encoded)
  end

  defp signing_usage_extension?(_extension), do: true

  defp certificate_key_algorithm_allowed?(
         encoded_cert,
         {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, @rsa_encryption_oid, _}, {:RSAPublicKey, modulus, _}},
         :classical
       ) do
    modulus >= @minimum_rsa_modulus and rsa_parameters_allowed?(encoded_cert)
  end

  defp certificate_key_algorithm_allowed?(
         _encoded_cert,
         {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, @ec_public_key_oid, {:namedCurve, curve}}, _},
         :classical
       ), do: curve in @ec_curves

  defp certificate_key_algorithm_allowed?(
         encoded_cert,
         {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, oid, :asn1_NOVALUE},
          {:"ML-DSAPublicKey", otp_algorithm, public_key}},
         :classical
       )
       when oid in @mldsa_oids and is_binary(public_key) do
    case @mldsa_algorithms[oid] do
      %{otp_algorithm: ^otp_algorithm, public_key_bytes: expected_size} ->
        byte_size(public_key) == expected_size and
          mldsa_subject_public_key_from_certificate(encoded_cert) == {:ok, oid, public_key}

      _ ->
        false
    end
  end

  defp certificate_key_algorithm_allowed?(
         _encoded_cert,
         {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, oid, _}, _},
         :classical
       ), do: oid in [@ed25519_oid, @ed448_oid]

  defp certificate_key_algorithm_allowed?(
         _encoded_cert,
         _surrogate_spki,
         {:composite, _metadata, _mldsa_public, _traditional_public}
       ), do: true

  defp certificate_key_usage_allowed?(tbs, subject) do
    {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, oid, _parameters}, _key} =
      otp_tbs_certificate(tbs, :subjectPublicKeyInfo)

    if oid in @mldsa_oids or match?({:composite, _, _, _}, subject) do
      allowed = [:digitalSignature, :nonRepudiation, :keyCertSign, :cRLSign]

      case Enum.find(otp_extensions(tbs), &(extension(&1, :extnID) == @key_usage_oid)) do
        nil ->
          true

        extension(extnValue: usages) when is_list(usages) ->
          Enum.any?(usages, &(&1 in allowed)) and Enum.all?(usages, &(&1 in allowed))

        _ ->
          false
      end
    else
      true
    end
  end

  defp mldsa_subject_public_key(der) do
    case der_value(der) do
      {0x30, encoded_cert, ""} -> mldsa_subject_public_key_from_certificate(encoded_cert)
      _ -> :error
    end
  end

  defp mldsa_subject_public_key_from_certificate(encoded_cert) do
    with {0x30, tbs, _signature} <- der_value(encoded_cert),
         {0x30, spki, _extensions} <-
           tbs |> without_version() |> skip_der_fields(5) |> der_value(),
         {0x30, algorithm, encoded_key} <- der_value(spki),
         {0x06, encoded_oid, parameters} <- der_value(algorithm) do
      decode_mldsa_subject_public_key(encoded_oid, parameters, encoded_key)
    else
      _ -> :error
    end
  end

  defp decode_mldsa_subject_public_key(encoded_oid, parameters, encoded_key) do
    case Enum.find(@mldsa_algorithms, fn {_oid, metadata} -> metadata.der_oid == encoded_oid end) do
      nil -> :not_mldsa
      algorithm -> validate_mldsa_subject_public_key(algorithm, parameters, encoded_key)
    end
  end

  defp validate_mldsa_subject_public_key({oid, %{public_key_bytes: expected_size}}, parameters, encoded_key) do
    with "" <- parameters,
         {0x03, <<0, public_key::binary>>, ""} <- der_value(encoded_key),
         true <- byte_size(public_key) == expected_size do
      {:ok, oid, public_key}
    else
      _ -> :error
    end
  end

  defp rsa_parameters_allowed?(encoded_cert) do
    # OTP normalizes some rsaEncryption parameter values to NULL on decode.
    # Inspect the original DER before that normalization loses information.
    with {0x30, tbs, _signature} <- der_value(encoded_cert),
         {0x30, spki, _extensions} <-
           tbs |> without_version() |> skip_der_fields(5) |> der_value(),
         {0x30, algorithm, _key} <- der_value(spki),
         {0x06, oid, parameters} <- der_value(algorithm) do
      oid == <<42, 134, 72, 134, 247, 13, 1, 1, 1>> and parameters in ["", <<5, 0>>]
    else
      _ -> false
    end
  end

  defp without_version(<<0xA0, _rest::binary>> = encoded) do
    {_tag, _version, rest} = der_value(encoded)
    rest
  end

  defp without_version(encoded), do: encoded
  defp skip_der_fields(encoded, 0), do: encoded

  defp skip_der_fields(encoded, count) do
    {_tag, _value, rest} = der_value(encoded)
    skip_der_fields(rest, count - 1)
  end

  defp der_value(<<tag, length, rest::binary>>) when length < 128 do
    <<value::binary-size(^length), tail::binary>> = rest
    {tag, value, tail}
  end

  defp der_value(<<tag, length, rest::binary>>) when length in 129..131 do
    count = length - 128
    <<length_bytes::binary-size(^count), rest::binary>> = rest
    <<first, _::binary>> = length_bytes
    size = :binary.decode_unsigned(length_bytes)
    true = first != 0 and size >= 128
    <<value::binary-size(^size), tail::binary>> = rest
    {tag, value, tail}
  end

  defp authority_key_identifiers(chain) do
    chain |> Enum.flat_map(&certificate_identifiers/1) |> Enum.uniq()
  end

  defp certificate_identifiers(der) do
    cert = :public_key.pkix_decode_cert(der, :plain)
    tbs = certificate(cert, :tbsCertificate)

    case tbs_certificate(tbs, :extensions) do
      extensions when is_list(extensions) -> Enum.flat_map(extensions, &extension_identifier/1)
      _ -> []
    end
  end

  defp extension_identifier(ext) do
    case extension(ext, :extnID) do
      {2, 5, 29, 35} ->
        value = :public_key.der_decode(:AuthorityKeyIdentifier, extension(ext, :extnValue))
        encode_identifier(authority_key_identifier(value, :keyIdentifier))

      _ ->
        []
    end
  end

  defp encode_identifier(value) when is_binary(value), do: [Base.url_encode64(value, padding: false)]

  defp encode_identifier(_value), do: []

  defp composite_subject_cached?(der, inspected_chain) do
    case Map.fetch(inspected_chain, der) do
      {:ok, {:ok, %{subject: {:composite, _metadata, _mldsa, _traditional}}}} -> true
      {:ok, :error} -> true
      _ -> false
    end
  end
end
