defmodule Attesto.AttackClassRegressionTest do
  @moduledoc false
  # Tripwires for recurring OAuth/OIDC attack classes: each test drives a
  # specific attack against a security-critical, SILENTLY-failing control and
  # asserts attesto rejects it. Public CVEs are cited only as the canonical
  # example of a class - never to describe an unpatched bug anywhere.
  #
  # Attribution rule: cite only the governing RFC requirement or an ALREADY-
  # PUBLIC CVE. Do not describe an unpatched or undisclosed vulnerability in any
  # other project - this file is public, and a comment naming a peer's live bug
  # would be a disclosure. The value here is protecting attesto's own controls,
  # not cataloguing anyone else's.
  #
  # These are not tests of attesto features - they are tests that a control has
  # not regressed into a weakened shape. Every one was verified to FAIL if the
  # control is removed; a regression test that cannot fail is false confidence,
  # not coverage. When adding one, revert the guard once to watch it go red.
  use ExUnit.Case, async: true

  alias Attesto.AuthorizationRequest
  alias Attesto.DPoP
  alias Attesto.IDToken
  alias Attesto.JWE
  alias Attesto.JWS
  alias Attesto.MLDSA
  alias Attesto.RedirectURI
  alias Attesto.RequestObject
  alias Attesto.SigningAlg
  alias Attesto.StrictJSON
  alias Attesto.Test.Factory
  alias Attesto.Test.JWT
  alias Attesto.Token

  @registered ["https://app.example.com/cb"]

  describe "open redirect via error emitted before redirect_uri validation" do
    # Authlib CVE-2026-41479: an unsupported response_type with an
    # attacker-controlled redirect_uri turned the authorization endpoint into an
    # unauthenticated open redirect, because the error was produced BEFORE the
    # redirect_uri was validated against the client. attesto establishes the
    # redirect target first, so an unregistered URI is a DIRECT (non-redirected)
    # error under every failure it could otherwise ride out on.
    test "an unsupported response_type with an unregistered redirect_uri is a direct error" do
      result =
        AuthorizationRequest.validate(
          %{
            "client_id" => "c1",
            "response_type" => "token",
            "redirect_uri" => "https://evil.example/cb",
            "scope" => "openid",
            "state" => "s"
          },
          registered_redirect_uris: @registered,
          require_pkce: false
        )

      assert match?({:error, {:direct, _}}, result),
             "an error must not be redirected to an unregistered redirect_uri (Authlib CVE-2026-41479 class)"
    end

    # Same class via an invalid scope rather than response_type.
    test "an invalid scope with an unregistered redirect_uri is a direct error" do
      result =
        AuthorizationRequest.validate(
          %{
            "client_id" => "c1",
            "response_type" => "code",
            "redirect_uri" => "https://evil.example/cb",
            "scope" => "nope",
            "state" => "s"
          },
          registered_redirect_uris: @registered,
          require_pkce: false
        )

      assert match?({:error, {:direct, _}}, result)
    end
  end

  describe "redirect_uri validation bypass via crafted authority" do
    # Keycloak CVE-2026-7504: an `@` in the authority (userinfo) bypassed
    # redirect validation - `https://app.example.com@evil.example/cb` has host
    # `evil.example`, not `app.example.com`. attesto matches byte-exactly (no
    # wildcards, so it never matches the registered URI) AND unambiguous?/1
    # refuses userinfo outright, so it can never enter a registered set either.
    test "an @-authority (userinfo) redirect_uri is neither a match nor admissible" do
      crafted = "https://app.example.com@evil.example/cb"
      refute RedirectURI.registered?(crafted, @registered, :exact)
      refute RedirectURI.unambiguous?(crafted)
    end

    # An `@` in the PATH (not the authority) is legitimate and must stay
    # admissible - guards the assertion above against over-rejecting.
    test "an @ in the path is still admissible" do
      assert RedirectURI.unambiguous?("https://app.example.com/@handle/cb")
    end

    # Keycloak CVE-2026-3872: `..;/` path traversal bypassed validation.
    # Byte-exact matching has no normalization to exploit.
    test "a ..;/ path-traversal redirect_uri does not match a registered one" do
      refute RedirectURI.registered?("https://app.example.com/..;/cb", @registered, :exact)
    end

    # The parser-differential class attesto fixed in 1.5.0 (RFC 3986 vs WHATWG):
    # a backslash-userinfo authority two parsers read differently.
    test "a parser-ambiguous backslash-userinfo redirect_uri is inadmissible" do
      refute RedirectURI.unambiguous?("https://evil.example\\@app.example.com/cb")
    end
  end

  describe "DPoP proof is signature-verified with alg constrained" do
    # RFC 9449 §4.3: a DPoP proof MUST be a JWS verified against the key in its
    # own header, and §4.2 restricts the algorithm to asymmetric. attesto
    # verifies the signature and whitelists asymmetric algs, so alg:none (and
    # symmetric algs) are refused rather than trusted.
    test "a proof with alg:none is refused" do
      # Build a syntactically shaped proof claiming alg:none.
      header = Base.url_encode64(JSON.encode!(%{"typ" => "dpop+jwt", "alg" => "none", "jwk" => %{}}), padding: false)
      payload = Base.url_encode64(JSON.encode!(%{"htm" => "GET", "htu" => "https://api.example.com/x"}), padding: false)
      none_proof = header <> "." <> payload <> "."

      assert {:error, _} =
               DPoP.verify_proof(none_proof, http_method: "GET", http_uri: "https://api.example.com/x")
    end

    test "a well-formed proof verifies (guards against a vacuous refusal above)" do
      {proof, _jkt} = Factory.dpop_proof(htm: "GET", htu: "https://api.example.com/x")

      assert {:ok, _} =
               DPoP.verify_proof(proof, http_method: "GET", http_uri: "https://api.example.com/x")
    end
  end

  describe "request object (JAR) is signature-verified" do
    # RFC 9101 §6.3: the authorization server MUST validate the signature of a
    # request object against the client's registered keys. Decoding its claims
    # without verifying the signature (a "peek") would let an attacker forge
    # authorization parameters. attesto verifies against the client's trusted
    # JWKS and constrains the algorithm, so alg:none and unknown-key request
    # objects are refused.
    setup do
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      {_, pub} = JOSE.JWK.to_public_map(jwk)
      %{jwk: jwk, trusted: %{"keys" => [pub]}}
    end

    test "an alg:none request object is refused", %{trusted: trusted} do
      header = Base.url_encode64(JSON.encode!(%{"alg" => "none"}), padding: false)

      payload =
        Base.url_encode64(JSON.encode!(%{"client_id" => "c1", "scope" => "admin", "iss" => "c1"}), padding: false)

      none = header <> "." <> payload <> "."

      assert {:error, _} = RequestObject.verify(none, trusted)
    end

    test "a request object signed by a key the server does not trust is refused", %{trusted: trusted} do
      attacker = JOSE.JWK.generate_key({:ec, "P-256"})
      now = System.system_time(:second)

      forged =
        JWT.sign_compact(attacker, %{"alg" => "ES256"}, %{
          "client_id" => "c1",
          "scope" => "admin",
          "iss" => "c1",
          "exp" => now + 300
        })

      assert {:error, :invalid_signature} = RequestObject.verify(forged, trusted)
    end
  end

  describe "JWS serialization confusion (flattened and general JSON rejected)" do
    # RFC 7515 §7.1 vs §7.2: OAuth/OIDC JWTs, DPoP proofs, and JAR request
    # objects use JWS Compact Serialization exclusively. Accepting Flattened or
    # General JSON JWS inputs lets an attacker smuggle unprotected headers or
    # bypass compact-only parsers.
    test "flattened and general JSON JWS serializations are rejected across every JWT verifier" do
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      {_, pub} = JOSE.JWK.to_public_map(jwk)
      trusted = %{"keys" => [pub]}
      config = Factory.config(Factory.rsa_pem())
      now = System.system_time(:second)

      compact =
        JWT.sign_compact(jwk, %{"alg" => "ES256"}, %{
          "client_id" => "c1",
          "iss" => "c1",
          "aud" => "https://issuer.example.com",
          "exp" => now + 300
        })

      [protected_b64, payload_b64, sig_b64] = String.split(compact, ".")

      flattened =
        JSON.encode!(%{
          "payload" => payload_b64,
          "protected" => protected_b64,
          "signature" => sig_b64
        })

      general =
        JSON.encode!(%{
          "payload" => payload_b64,
          "signatures" => [%{"protected" => protected_b64, "signature" => sig_b64}]
        })

      # Include two dots inside an unprotected JSON field so naive three-segment
      # splitters still cannot confuse JSON JWS for compact serialization.
      dotted_flattened =
        JSON.encode!(%{
          "header" => %{"hint" => "a.b.c"},
          "payload" => payload_b64,
          "protected" => protected_b64,
          "signature" => sig_b64
        })

      for json_jws <- [flattened, general, dotted_flattened] do
        assert {:error, :malformed_compact} = JWS.decode_compact(json_jws)

        assert {:error, :invalid_signature} =
                 JWS.verify_trusted(json_jws, %{"alg" => "ES256"}, trusted, accepted_algs: ["ES256"])

        assert {:error, :invalid_token} = Token.verify(config, json_jws)
        assert {:error, :invalid_token} = IDToken.verify(config, json_jws, client_id: "c1")

        assert {:error, :invalid_proof} =
                 DPoP.verify_proof(json_jws, http_method: "GET", http_uri: "https://api.example.com/x")

        assert {:error, :invalid_request_object} =
                 RequestObject.verify(json_jws, trusted,
                   issuer: "c1",
                   audience: "https://issuer.example.com"
                 )
      end

      # Positive control: the exact same signature in compact serialization verifies.
      assert {:ok, %{"client_id" => "c1"}} =
               RequestObject.verify(compact, trusted,
                 issuer: "c1",
                 audience: "https://issuer.example.com"
               )
    end
  end

  describe "JWE epk generation input and untrusted ephemeral key validation" do
    # RFC 7518 §4.6.1.1: ECDH-ES ephemeral keys must be freshly generated by the
    # encrypter and validated as public P-256 keys before decryption. Sentinel
    # strings such as "generate", caller-supplied epk headers, wrong key types,
    # private members, and JWK-Set shapes are all rejected.
    test "encrypt rejects caller-supplied epk values including generate sentinels" do
      recipient = JOSE.JWK.generate_key({:ec, "P-256"})
      {_, other_pub} = JOSE.JWK.generate_key({:ec, "P-256"}) |> JOSE.JWK.to_public_map()
      {_, rsa_pub} = JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_public_map()

      for bad_epk <- ["generate", :generate, nil, other_pub, rsa_pub, %{"keys" => [other_pub]}] do
        header = %{"alg" => "ECDH-ES", "enc" => "A256GCM", "epk" => bad_epk}
        assert {:error, :invalid_header} = JWE.encrypt(recipient, "secret", header)
        assert {:error, :invalid_header} = JWE.encrypt_deflated(recipient, "secret", header)
      end

      assert {:error, :invalid_key} =
               JWE.encrypt("generate", "secret", %{"alg" => "ECDH-ES", "enc" => "A256GCM"})

      assert {:error, :invalid_key} =
               JWE.encrypt(:generate, "secret", %{"alg" => "ECDH-ES", "enc" => "A256GCM"})

      # Positive control: omitting epk generates a fresh ephemeral key and round-trips.
      assert {:ok, compact} = JWE.encrypt(recipient, "secret", %{"alg" => "ECDH-ES", "enc" => "A256GCM"})
      assert {:ok, "secret", %{"epk" => %{"kty" => "EC", "crv" => "P-256"}}} = JWE.decrypt(recipient, compact)
    end

    test "decrypt rejects non-map, non-P-256, private, JWK-Set, and off-curve epk headers" do
      recipient = JOSE.JWK.generate_key({:ec, "P-256"})
      {_, valid_epk_priv} = JOSE.JWK.generate_key({:ec, "P-256"}) |> JOSE.JWK.to_map()
      {_, valid_epk_pub} = JOSE.JWK.generate_key({:ec, "P-256"}) |> JOSE.JWK.to_public_map()
      {_, rsa_pub} = JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_public_map()
      {_, p521_pub} = JOSE.JWK.generate_key({:ec, "P-521"}) |> JOSE.JWK.to_public_map()
      zero_coord = Base.url_encode64(:binary.copy(<<0>>, 32), padding: false)

      {:ok, valid_compact} = JWE.encrypt(recipient, "secret", %{"alg" => "ECDH-ES", "enc" => "A256GCM"})
      [_protected, encrypted_key, iv, ciphertext, tag] = String.split(valid_compact, ".")

      for bad_epk <- [
            "generate",
            rsa_pub,
            p521_pub,
            valid_epk_priv,
            Map.put(valid_epk_pub, "priv", zero_coord),
            Map.put(valid_epk_pub, "keys", [valid_epk_pub])
          ] do
        protected =
          %{"alg" => "ECDH-ES", "enc" => "A256GCM", "epk" => bad_epk}
          |> JSON.encode!()
          |> Base.url_encode64(padding: false)

        forged = Enum.join([protected, encrypted_key, iv, ciphertext, tag], ".")
        assert {:error, :invalid_header} = JWE.decrypt(recipient, forged)
      end

      off_curve_protected =
        %{
          "alg" => "ECDH-ES",
          "enc" => "A256GCM",
          "epk" => %{"kty" => "EC", "crv" => "P-256", "x" => zero_coord, "y" => zero_coord}
        }
        |> JSON.encode!()
        |> Base.url_encode64(padding: false)

      off_curve_jwe = Enum.join([off_curve_protected, encrypted_key, iv, ciphertext, tag], ".")
      assert {:error, reason} = JWE.decrypt(recipient, off_curve_jwe)
      assert reason in [:invalid_header, :invalid_jwe]
    end
  end

  describe "huge numeric JSON headers" do
    # RFC 8259 §6: unbounded numeric literals in untrusted JSON headers can
    # trigger expensive bignum conversion or float overflow. StrictJSON caps
    # integer digit length and rejects non-finite float exponents before any
    # signature or decryption operation runs.
    test "oversized integer and overflowing float headers are rejected rapidly across JOSE entry points" do
      config = Factory.config(Factory.rsa_pem())
      recipient = JOSE.JWK.generate_key({:ec, "P-256"})
      payload_b64 = Base.url_encode64(~s({"sub":"u1"}), padding: false)
      sig_b64 = Base.url_encode64(:binary.copy(<<1>>, 64), padding: false)
      iv_b64 = Base.url_encode64(:binary.copy(<<2>>, 12), padding: false)
      tag_b64 = Base.url_encode64(:binary.copy(<<3>>, 16), padding: false)

      huge_headers = [
        ~s({"alg":"ES256","typ":"dpop+jwt","n":) <> String.duplicate("9", 1_000) <> "}",
        ~s({"alg":"ES256","typ":"dpop+jwt","n":) <> String.duplicate("9", 10_000) <> "}",
        ~s({"alg":"ES256","typ":"dpop+jwt","n":1e309}),
        ~s({"alg":"ES256","typ":"dpop+jwt","n":1e999999999})
      ]

      for raw_header <- huge_headers do
        {elapsed_us, :ok} =
          :timer.tc(fn ->
            assert {:error, :invalid_json} = StrictJSON.decode(raw_header)

            header_b64 = Base.url_encode64(raw_header, padding: false)
            jws = Enum.join([header_b64, payload_b64, sig_b64], ".")
            jwe = Enum.join([header_b64, "", iv_b64, payload_b64, tag_b64], ".")

            assert {:error, :malformed} = JWS.protected_header(jws)
            assert {:error, :invalid_token} = Token.verify(config, jws)

            assert {:error, :invalid_proof} =
                     DPoP.verify_proof(jws, http_method: "GET", http_uri: "https://api.example.com/x")

            assert {:error, :invalid_header} = JWE.peek_protected_header(jwe)
            assert {:error, :invalid_header} = JWE.decrypt(recipient, jwe)
            :ok
          end)

        assert elapsed_us < 250_000, "huge numeric header took #{elapsed_us}us"
      end

      # Positive control: normal numeric headers continue to decode cleanly.
      assert {:ok, %{"alg" => "ES256", "iat" => 1_700_000_000}} =
               StrictJSON.decode(~s({"alg":"ES256","iat":1700000000}))
    end
  end

  describe "oversized RSA keys, oversized DPoP proofs, and unsupported post-quantum names" do
    # RFC 7518 §§3.3/3.5 & RFC 9449 §4.2: attacker-supplied RSA keys with
    # huge moduli (>8192 bits) or huge public exponents (>65537) must be
    # rejected on raw JWK parameters before any modular exponentiation runs.
    test "oversized RSA modulus and huge exponent are rejected rapidly in DPoP proofs and client JWKS" do
      oversized_n = Base.url_encode64(<<1::8>> <> :binary.copy(<<0>>, 2_047), padding: false)
      normal_n = Base.url_encode64(<<0x80::8>> <> :binary.copy(<<0>>, 255), padding: false)
      huge_e = Base.url_encode64(:binary.copy(<<0xFF>>, 2_048), padding: false)

      hostile_rsa_jwks = [
        %{"kty" => "RSA", "kid" => "big-n", "n" => oversized_n, "e" => "AQAB"},
        %{"kty" => "RSA", "kid" => "big-e", "n" => normal_n, "e" => huge_e}
      ]

      payload_b64 =
        %{"htm" => "GET", "htu" => "https://api.example.com/x", "iat" => System.system_time(:second), "jti" => "j1"}
        |> JSON.encode!()
        |> Base.url_encode64(padding: false)

      sig_b64 = Base.url_encode64(:binary.copy(<<1>>, 256), padding: false)

      for bad_jwk <- hostile_rsa_jwks do
        header_b64 =
          %{"typ" => "dpop+jwt", "alg" => "RS256", "jwk" => bad_jwk}
          |> JSON.encode!()
          |> Base.url_encode64(padding: false)

        dpop = Enum.join([header_b64, payload_b64, sig_b64], ".")
        assert byte_size(dpop) < 16 * 1_024

        {dpop_us, dpop_res} =
          :timer.tc(fn ->
            DPoP.verify_proof(dpop, http_method: "GET", http_uri: "https://api.example.com/x")
          end)

        assert {:error, :invalid_jwk} = dpop_res
        assert dpop_us < 250_000, "oversized RSA DPoP proof took #{dpop_us}us"

        jar_header =
          %{"alg" => "PS256", "kid" => bad_jwk["kid"]}
          |> JSON.encode!()
          |> Base.url_encode64(padding: false)

        jar = Enum.join([jar_header, payload_b64, sig_b64], ".")

        {jar_us, jar_res} =
          :timer.tc(fn ->
            RequestObject.verify(jar, %{"keys" => [bad_jwk]})
          end)

        assert {:error, :invalid_signature} = jar_res
        assert jar_us < 250_000, "oversized RSA JWKS verification took #{jar_us}us"
      end
    end

    test "oversized DPoP proofs are bounded at 16 KiB classical and 32 KiB post-quantum" do
      big_classical = String.duplicate("a", 16 * 1_024 + 1)
      big_pq = String.duplicate("a", 32 * 1_024 + 1)

      assert {:error, :invalid_proof} =
               DPoP.verify_proof(big_classical, http_method: "GET", http_uri: "https://api.example.com/x")

      assert {:error, :invalid_proof} =
               DPoP.verify_proof(big_pq,
                 http_method: "GET",
                 http_uri: "https://api.example.com/x",
                 post_quantum: true
               )
    end

    test "unsupported composite and SLH-DSA algorithm names remain rejected" do
      for unsupported <- ~w(SLH-DSA-SHA2-128s SLH-DSA-SHAKE-256f ML-DSA-44-Ed25519 MLDSA65-RSA3072-PSS-SHA512) do
        refute unsupported in SigningAlg.allowed()
        refute unsupported in SigningAlg.post_quantum_algs()
        refute unsupported in DPoP.allowed_algs(post_quantum: true)
        refute MLDSA.supported?(unsupported)
        assert {:error, :unsupported} = MLDSA.generate_key(unsupported)
      end
    end
  end
end
