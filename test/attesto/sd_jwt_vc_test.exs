defmodule Attesto.SdJwtVcTest do
  @moduledoc false
  use ExUnit.Case, async: true

  alias Attesto.{SdJwt, SdJwtVc, StatusList}

  defp keypair(spec \\ {:ec, "P-256"}) do
    jwk = JOSE.JWK.generate_key(spec)
    pem = jwk |> JOSE.JWK.to_pem() |> elem(1)
    {_kty, public} = JOSE.JWK.to_public_map(jwk)
    {pem, public}
  end

  describe "issue/2 + verify/3" do
    test "issues a typed credential and reconstructs its claims" do
      {pem, jwk} = keypair()

      vc =
        SdJwtVc.issue(
          [iss: "https://issuer.example", vct: "https://credentials.example/identity", pem: pem],
          claims: %{"given_name" => "Alice", "family_name" => "Example", "birthdate" => "1990-01-01"},
          exp: System.system_time(:second) + 3600
        )

      assert {:ok, verified} = SdJwtVc.verify(vc, jwk)
      assert verified.iss == "https://issuer.example"
      assert verified.vct == "https://credentials.example/identity"
      assert verified.claims["given_name"] == "Alice"
      assert verified.claims["birthdate"] == "1990-01-01"
    end

    test "all subject claims are selectively disclosable by default" do
      {pem, jwk} = keypair()

      vc =
        SdJwtVc.issue([iss: "iss", vct: "t", pem: pem], claims: %{"a" => 1, "b" => 2})

      # Nothing disclosed: the subject claims are hidden, registered ones remain.
      [jwt | _] = String.split(vc, "~")
      bare = jwt <> "~"

      assert {:ok, verified} = SdJwtVc.verify(bare, jwk)
      assert verified.claims["iss"] == "iss"
      refute Map.has_key?(verified.claims, "a")
      refute Map.has_key?(verified.claims, "b")
    end

    test "an atom-keyed subject-claim collision cannot corrupt the registered cnf" do
      {pem, jwk} = keypair()
      holder = %{"kty" => "EC", "crv" => "P-256", "x" => "abc", "y" => "def"}

      # A caller passes an atom-keyed `:cnf` in :claims that collides with the
      # real string `"cnf"` registered claim. Without string-keying, both would
      # survive Map.merge as separate keys -> a duplicate JSON member.
      vc =
        SdJwtVc.issue([iss: "https://issuer.example", vct: "identity", pem: pem],
          claims: %{"given_name" => "Alice", cnf: "attacker-atom"},
          cnf: %{"jwk" => holder}
        )

      [jwt | _] = String.split(vc, "~")
      assert {:ok, verified} = SdJwtVc.verify(jwt <> "~", jwk, resolve_status: false)
      # cnf is the real holder key, unambiguously (no duplicate member).
      assert verified.cnf == %{"jwk" => holder}
      # The raw payload has exactly one "cnf" member.
      {:ok, payload} = Attesto.JWS.peek_json(jwt, :payload)
      assert payload["cnf"] == %{"jwk" => holder}
    end

    test "carries an always-visible Token Status List reference" do
      {pem, jwk} = keypair()
      uri = "https://issuer/statuslists/1"

      vc =
        SdJwtVc.issue([iss: "https://issuer.example", vct: "identity", pem: pem],
          claims: %{"given_name" => "Alice"},
          status: StatusList.reference(uri, 42)
        )

      [jwt | _disclosures] = String.split(vc, "~")

      assert {:ok, verified} = SdJwtVc.verify(jwt <> "~", jwk, resolve_status: false)

      assert verified.claims["status"] == %{
               "status_list" => %{"idx" => 42, "uri" => uri}
             }

      refute Map.has_key?(verified.claims, "given_name")
    end

    test "registered claims can never be made selectively disclosable" do
      {pem, jwk} = keypair()
      {_holder_pem, holder_jwk} = keypair()
      uri = "https://issuer/statuslists/1"

      vc =
        SdJwtVc.issue([iss: "https://issuer.example", vct: "identity", pem: pem],
          claims: %{"given_name" => "Alice"},
          cnf: %{"jwk" => holder_jwk},
          status: StatusList.reference(uri, 1),
          # Attempt to strip holder-binding and status by listing them
          # (and a registered claim not even present, "sub") alongside a
          # real subject claim.
          disclosable: ["given_name", "cnf", "status", "sub"]
        )

      # No Disclosure was minted for cnf/status at all - they cannot be
      # stripped by a holder because there is nothing to omit.
      [_jwt | disclosures] = vc |> String.split("~") |> Enum.reject(&(&1 == ""))

      disclosed_names =
        Enum.map(disclosures, fn d ->
          [_salt, name, _value] = d |> Base.url_decode64!(padding: false) |> JSON.decode!()
          name
        end)

      assert disclosed_names == ["given_name"]

      # A holder presenting zero disclosures still gets cnf/status in the
      # clear: they were never behind an `_sd` digest to omit.
      [jwt | _] = String.split(vc, "~")
      assert {:ok, bare} = SdJwtVc.verify(jwt <> "~", jwk, resolve_status: false)
      assert bare.claims["cnf"] == %{"jwk" => holder_jwk}
      assert bare.claims["status"] == %{"status_list" => %{"idx" => 1, "uri" => uri}}
      refute Map.has_key?(bare.claims, "given_name")

      # The normal subject claim IS disclosable, proving the reject only
      # excludes registered names rather than disabling disclosure entirely.
      assert {:ok, full} = SdJwtVc.verify(vc, jwk, resolve_status: false)
      assert full.claims["given_name"] == "Alice"
    end

    test "rejects a non-map status option" do
      {pem, _jwk} = keypair()

      assert_raise ArgumentError, ":status must be a map; got \"invalid\"", fn ->
        SdJwtVc.issue([iss: "i", vct: "t", pem: pem], status: "invalid")
      end
    end
  end

  describe "verify/3 VC claim rules" do
    test "certificate identity permits an omitted issuer only when explicitly selected" do
      %{cert: der, key: key} =
        :public_key.pkix_test_root_cert(~c"wallet-issuer", key: {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}})

      jwk = JOSE.JWK.from_key(key)
      {_type, pem} = JOSE.JWK.to_pem(jwk)
      {_type, public} = JOSE.JWK.to_public_map(jwk)

      credential =
        SdJwt.issue(%{"vct" => "identity"},
          pem: pem,
          typ: "dc+sd-jwt",
          x5c: [Base.encode64(der)]
        )

      assert {:error, :missing_iss} = SdJwtVc.verify(credential, public)

      assert {:ok, %{iss: nil, vct: "identity"}} =
               SdJwtVc.verify(credential, public, issuer_identity: :certificate)

      assert {:error, :invalid_issuer_identity} =
               SdJwtVc.verify(credential, public, issuer_identity: :unknown)

      {_type, other} = JOSE.JWK.generate_key({:ec, "P-256"}) |> JOSE.JWK.to_public_map()

      assert {:error, _reason} =
               SdJwtVc.verify(credential, other, issuer_identity: :certificate)
    end

    test "certificate identity does not permit a missing header or malformed issuer" do
      {pem, jwk} = keypair()
      %{cert: der} = :public_key.pkix_test_root_cert(~c"wallet-issuer", [])

      without_header = SdJwt.issue(%{"vct" => "identity"}, pem: pem, typ: "dc+sd-jwt")

      assert {:error, :missing_iss} =
               SdJwtVc.verify(without_header, jwk, issuer_identity: :certificate)

      for issuer <- [nil, "", 123] do
        credential =
          SdJwt.issue(%{"vct" => "identity", "iss" => issuer},
            pem: pem,
            typ: "dc+sd-jwt",
            x5c: [Base.encode64(der)]
          )

        assert {:error, :missing_iss} =
                 SdJwtVc.verify(credential, jwk, issuer_identity: :certificate)
      end
    end

    test "rejects a plain SD-JWT or legacy vc+sd-jwt typ" do
      {pem, jwk} = keypair()
      # A base SD-JWT with no dc+sd-jwt typ.
      sd_jwt = SdJwt.issue(%{"iss" => "iss", "vct" => "t", "x" => 1}, pem: pem, disclosable: ["x"])
      assert {:error, :invalid_typ} = SdJwtVc.verify(sd_jwt, jwk)

      # Legacy vc+sd-jwt is rejected on both issuance and verification per draft-28.
      legacy = SdJwt.issue(%{"iss" => "iss", "vct" => "t", "x" => 1}, pem: pem, typ: "vc+sd-jwt")
      assert {:error, :invalid_typ} = SdJwtVc.verify(legacy, jwk)

      assert_raise ArgumentError, ~r/dc\+sd-jwt/, fn ->
        SdJwtVc.issue([iss: "iss", vct: "t", pem: pem], typ: "vc+sd-jwt")
      end
    end

    test "rejects a credential missing vct" do
      {pem, jwk} = keypair()
      # Typed dc+sd-jwt but no vct claim.
      no_vct = SdJwt.issue(%{"iss" => "iss", "x" => 1}, pem: pem, disclosable: ["x"], typ: "dc+sd-jwt")

      assert {:error, :missing_vct} = SdJwtVc.verify(no_vct, jwk)
    end

    test "rejects invalid aka_vcts at issuance and verification" do
      {pem, jwk} = keypair()

      for aliases <- [nil, [], "other", [1], [""], ["other", "type"]] do
        assert_raise ArgumentError, ~r/aka_vcts must be a non-empty list/, fn ->
          SdJwtVc.issue([iss: "iss", vct: "type", pem: pem], claims: %{"aka_vcts" => aliases})
        end

        token =
          SdJwt.issue(%{"iss" => "iss", "vct" => "type", "aka_vcts" => aliases}, pem: pem, typ: "dc+sd-jwt")

        assert {:error, :invalid_aka_vcts} = SdJwtVc.verify(token, jwk)
      end
    end

    test "rejects registered claims reconstructed from disclosures" do
      {pem, jwk} = keypair()
      now = System.system_time(:second)

      for claim <- ~w(iss nbf exp cnf vct vct#integrity aka_vcts status) do
        value =
          case claim do
            name when name in ["iat", "exp", "nbf"] -> now + 300
            "cnf" -> %{"jwk" => jwk}
            "status" -> %{"status_list" => %{"idx" => 1, "uri" => "https://issuer.example/status/1"}}
            "vct#integrity" -> "sha256-47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
            "aka_vcts" -> ["urn:example:general"]
            _ -> "registered-value"
          end

        claims = %{"iss" => "iss", "vct" => "type", claim => value}

        presentation =
          SdJwt.issue(claims,
            pem: pem,
            typ: "dc+sd-jwt",
            disclosable: [claim]
          )

        assert {:error, :disclosed_registered_claim} = SdJwtVc.verify(presentation, jwk, now: now)
      end
    end

    test "rejects selectively disclosed subclaims under never-disclosable registered claims" do
      {pem, jwk} = keypair()
      now = System.system_time(:second)

      # Array-element disclosure inside `aka_vcts` and object-property disclosure inside `cnf`
      for {claim, value, disclosure} <- [
            {"aka_vcts", :array, ["salt-1", "urn:example:general"]},
            {"cnf", :object, ["salt-2", "jwk", jwk]}
          ] do
        encoded = disclosure |> JSON.encode!() |> Base.url_encode64(padding: false)
        digest = :crypto.hash(:sha256, encoded) |> Base.url_encode64(padding: false)

        nested =
          case value do
            :array -> [%{"..." => digest}]
            :object -> %{"_sd" => [digest]}
          end

        jwt =
          Attesto.JWS.sign_compact(pem, %{"alg" => "ES256", "typ" => "dc+sd-jwt"}, %{
            "iss" => "https://issuer.example",
            "vct" => "urn:example:id",
            "_sd_alg" => "sha-256",
            claim => nested
          })

        presentation = jwt <> "~" <> encoded <> "~"
        assert {:error, :disclosed_registered_claim} = SdJwtVc.verify(presentation, jwk, now: now)
      end
    end

    test "issue/2 keeps vct#integrity and aka_vcts visible in the issuer JWT even when listed in :disclosable" do
      {pem, jwk} = keypair()
      now = System.system_time(:second)
      integrity = "sha256-47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
      aka_vcts = ["urn:example:general"]

      credential =
        SdJwtVc.issue(
          [iss: "https://issuer.example", vct: "urn:example:id", pem: pem],
          claims: %{
            "vct#integrity" => integrity,
            "aka_vcts" => aka_vcts,
            "given_name" => "Ada"
          },
          disclosable: ["vct#integrity", "aka_vcts", "given_name"],
          now: now
        )

      [issuer_jwt | disclosures] = credential |> String.split("~") |> Enum.reject(&(&1 == ""))
      assert {:ok, signed_payload} = Attesto.JWS.peek_json(issuer_jwt, :payload)
      assert signed_payload["vct#integrity"] == integrity
      assert signed_payload["aka_vcts"] == aka_vcts

      disclosed_names =
        Enum.map(disclosures, fn d ->
          [_salt, name, _value] = d |> Base.url_decode64!(padding: false) |> JSON.decode!()
          name
        end)

      assert disclosed_names == ["given_name"]

      assert {:ok,
              %{
                claims: %{
                  "vct#integrity" => ^integrity,
                  "aka_vcts" => ^aka_vcts,
                  "given_name" => "Ada"
                }
              }} =
               SdJwtVc.verify(credential, jwk, now: now)
    end

    test "rejects a present null cnf instead of returning an unbound credential" do
      {pem, jwk} = keypair()
      now = System.system_time(:second)

      null_cnf = SdJwt.issue(%{"iss" => "iss", "vct" => "type", "cnf" => nil}, pem: pem, typ: "dc+sd-jwt")
      no_cnf = SdJwt.issue(%{"iss" => "iss", "vct" => "type"}, pem: pem, typ: "dc+sd-jwt")

      assert {:error, :invalid_cnf} = SdJwtVc.verify(null_cnf, jwk, now: now)
      assert {:ok, %{cnf: nil}} = SdJwtVc.verify(no_cnf, jwk, now: now)
    end

    test "accepts sub and iat reconstructed from disclosures" do
      {pem, jwk} = keypair()
      now = System.system_time(:second)

      presentation =
        SdJwt.issue(
          %{"iss" => "https://issuer.example", "vct" => "type", "sub" => "holder", "iat" => now},
          pem: pem,
          typ: "dc+sd-jwt",
          disclosable: ["sub", "iat"]
        )

      assert {:ok, %{claims: %{"sub" => "holder", "iat" => ^now}}} =
               SdJwtVc.verify(presentation, jwk, now: now)
    end

    test "rejects an expired credential and one not yet valid" do
      {pem, jwk} = keypair()
      now = System.system_time(:second)

      expired = SdJwtVc.issue([iss: "i", vct: "t", pem: pem], exp: now - 3600)
      assert {:error, :expired} = SdJwtVc.verify(expired, jwk, now: now)

      future = SdJwtVc.issue([iss: "i", vct: "t", pem: pem], nbf: now + 3600)
      assert {:error, :not_yet_valid} = SdJwtVc.verify(future, jwk, now: now)
    end

    test "keeps the 60-second expiry and not-before leeway boundaries" do
      {pem, jwk} = keypair()
      now = 1_700_000_000

      accepted_exp = SdJwtVc.issue([iss: "i", vct: "t", pem: pem], exp: now - 30, iat: now)
      assert {:ok, _} = SdJwtVc.verify(accepted_exp, jwk, now: now)

      rejected_exp = SdJwtVc.issue([iss: "i", vct: "t", pem: pem], exp: now - 61, iat: now)
      assert {:error, :expired} = SdJwtVc.verify(rejected_exp, jwk, now: now)

      accepted_nbf = SdJwtVc.issue([iss: "i", vct: "t", pem: pem], nbf: now + 60, iat: now)
      assert {:ok, _} = SdJwtVc.verify(accepted_nbf, jwk, now: now)

      rejected_nbf = SdJwtVc.issue([iss: "i", vct: "t", pem: pem], nbf: now + 61, iat: now)
      assert {:error, :not_yet_valid} = SdJwtVc.verify(rejected_nbf, jwk, now: now)
    end
  end

  test "holder key binding verifies against the credential's cnf key" do
    {issuer_pem, issuer_jwk} = keypair()
    {holder_pem, holder_jwk} = keypair()
    now = System.system_time(:second)

    vc =
      SdJwtVc.issue([iss: "i", vct: "t", pem: issuer_pem],
        claims: %{"given_name" => "Alice"},
        cnf: %{"jwk" => holder_jwk}
      )

    # Holder presents (no disclosures selected here) with a KB-JWT.
    [jwt | _] = String.split(vc, "~")
    sd_hash = :crypto.hash(:sha256, jwt <> "~") |> Base.url_encode64(padding: false)

    kb =
      Attesto.JWS.sign_compact(holder_pem, %{"alg" => "ES256", "typ" => "kb+jwt"}, %{
        "nonce" => "n-1",
        "aud" => "https://verifier.example",
        "iat" => now,
        "sd_hash" => sd_hash
      })

    presentation = jwt <> "~" <> kb

    assert {:ok, verified} = SdJwtVc.verify(presentation, issuer_jwk, now: now)
    assert %{"jwk" => ^holder_jwk} = verified.cnf

    assert :ok =
             SdJwt.verify_key_binding(verified, verified.cnf["jwk"],
               nonce: "n-1",
               audience: "https://verifier.example",
               now: now
             )
  end

  test "verify/3 enforces status_list revocation when :resolve_status is supplied" do
    {issuer_pem, issuer_jwk} = keypair()
    now = System.system_time(:second)
    uri = "https://issuer.example/status/1"

    status_jwt =
      Attesto.JWS.sign_compact(issuer_pem, %{"alg" => "ES256", "typ" => "statuslist+jwt"}, %{
        "sub" => uri,
        "iat" => now,
        "status_list" => Attesto.StatusList.build([0, 1])
      })

    valid_vc =
      SdJwtVc.issue([iss: "https://issuer.example", vct: "urn:example:pid", pem: issuer_pem],
        status: Attesto.StatusList.reference(uri, 0),
        iat: now
      )

    revoked_vc =
      SdJwtVc.issue([iss: "https://issuer.example", vct: "urn:example:pid", pem: issuer_pem],
        status: Attesto.StatusList.reference(uri, 1),
        iat: now
      )

    no_status_vc =
      SdJwtVc.issue([iss: "https://issuer.example", vct: "urn:example:pid", pem: issuer_pem],
        iat: now
      )

    assert {:ok, _} =
             SdJwtVc.verify(valid_vc, issuer_jwk,
               now: now,
               resolve_status: fn ^uri, "application/statuslist+jwt" -> {:ok, status_jwt} end
             )

    assert {:error, :credential_revoked} =
             SdJwtVc.verify(revoked_vc, issuer_jwk,
               now: now,
               resolve_status: fn ^uri, "application/statuslist+jwt" -> {:ok, status_jwt} end
             )

    assert {:error, :unreachable} =
             SdJwtVc.verify(valid_vc, issuer_jwk,
               now: now,
               resolve_status: fn _uri, _accept -> {:error, :unreachable} end
             )

    assert {:ok, _} =
             SdJwtVc.verify(no_status_vc, issuer_jwk,
               now: now,
               resolve_status: fn _uri, _accept -> {:error, :should_not_be_called} end
             )
  end

  test "status references are enforced by default and offline inspection is explicit" do
    {pem, jwk} = keypair()

    credential =
      SdJwtVc.issue([iss: "https://issuer.example", vct: "identity", pem: pem],
        status: StatusList.reference("https://127.0.0.1/list", 0)
      )

    assert {:error, {:blocked_ip, _}} = SdJwtVc.verify(credential, jwk)
    assert {:ok, _} = SdJwtVc.verify(credential, jwk, resolve_status: false)
  end
end
