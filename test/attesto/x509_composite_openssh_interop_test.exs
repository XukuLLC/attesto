defmodule Attesto.X509CompositeOpenSSHInteropTest do
  use ExUnit.Case, async: false

  alias Attesto.Test.MldsaFixtures
  alias Attesto.X509.CompositeMLDSA

  @fixture_dir Path.expand("../fixtures/x509_composite_openssh", __DIR__)
  @manifest @fixture_dir |> Path.join("manifest.json") |> File.read!() |> JSON.decode!()
  @oid49 {1, 3, 6, 1, 5, 5, 7, 6, 49}
  @message "This is a test, this is only a test"
  @namespace "unittest"
  @openssl MldsaFixtures.openssl_mldsa_executable()
  @openssl_skip_reason if(is_nil(@openssl) and not MldsaFixtures.require_mldsa?(),
                         do: "requires an OpenSSL CLI with ML-DSA and context-string support",
                         else: false
                       )

  setup_all do
    MldsaFixtures.assert_runtime_capability!()
  end

  test "pins the upstream OpenSSH fixtures" do
    assert @manifest["source_commit"] == "ad8bbb13034a59bc04c2f68c4717ca782dbc7cc0"
    assert @manifest["inputs"] == %{"message" => @message, "namespace" => @namespace}

    for {filename, expected} <- @manifest["files"] do
      actual = @fixture_dir |> Path.join(filename) |> File.read!() |> digest()
      assert actual == expected, filename
    end
  end

  @tag skip: @openssl_skip_reason
  test "verifies an OpenSSH ssh-mldsa87-p384 signature after translating only its wire encoding" do
    ["ssh-mldsa87-p384", encoded_public, _comment] =
      "mldsa87-p384.pub"
      |> read_fixture!()
      |> String.split(~r/\s+/, parts: 3, trim: true)

    public_blob = Base.decode64!(encoded_public)
    {"ssh-mldsa87-p384", public_payload} = take_ssh_string!(public_blob)
    {composite_public, ""} = take_ssh_string!(public_payload)
    <<mldsa_public::binary-size(2592), encoded_ec_public::binary>> = composite_public
    {ec_public, ""} = take_ssh_string!(encoded_ec_public)
    public_key = mldsa_public <> ec_public

    <<"SSHSIG", 1::unsigned-big-32, signature_blob::binary>> =
      "mldsa87-p384.sig"
      |> read_fixture!()
      |> dearmor_signature!()

    {^public_blob, signature_blob} = take_ssh_string!(signature_blob)
    {namespace, signature_blob} = take_ssh_string!(signature_blob)
    {reserved, signature_blob} = take_ssh_string!(signature_blob)
    {hash_algorithm, signature_blob} = take_ssh_string!(signature_blob)
    {ssh_signature, ""} = take_ssh_string!(signature_blob)

    assert namespace == @namespace
    assert reserved == ""
    assert hash_algorithm in ["sha256", "sha512"]

    {"ssh-mldsa87-p384", composite_signature_payload} = take_ssh_string!(ssh_signature)
    {composite_signature, ""} = take_ssh_string!(composite_signature_payload)
    <<mldsa_signature::binary-size(4627), encoded_ecdsa_signature::binary>> = composite_signature
    {r, encoded_ecdsa_signature} = take_ssh_string!(encoded_ecdsa_signature)
    {s, ""} = take_ssh_string!(encoded_ecdsa_signature)

    ecdsa_signature =
      :public_key.der_encode(
        :"ECDSA-Sig-Value",
        {:"ECDSA-Sig-Value", positive_mpint!(r), positive_mpint!(s)}
      )

    signature = mldsa_signature <> ecdsa_signature
    digest_algorithm = if hash_algorithm == "sha256", do: :sha256, else: :sha512

    signed_data =
      "SSHSIG" <>
        ssh_string(namespace) <>
        ssh_string(reserved) <>
        ssh_string(hash_algorithm) <>
        ssh_string(:crypto.hash(digest_algorithm, @message))

    assert CompositeMLDSA.verify(@oid49, signed_data, signature, public_key, "", @openssl)
    refute CompositeMLDSA.verify(@oid49, signed_data <> <<0>>, signature, public_key, "", @openssl)
    refute CompositeMLDSA.verify(@oid49, signed_data, flip(signature, 0), public_key, "", @openssl)
  end

  defp read_fixture!(filename), do: @fixture_dir |> Path.join(filename) |> File.read!()

  defp dearmor_signature!(armored) do
    armored
    |> String.replace("-----BEGIN SSH SIGNATURE-----", "")
    |> String.replace("-----END SSH SIGNATURE-----", "")
    |> String.replace(~r/\s+/, "")
    |> Base.decode64!()
  end

  defp take_ssh_string!(<<length::unsigned-big-32, value::binary-size(length), rest::binary>>), do: {value, rest}

  defp positive_mpint!(encoded) do
    value = :binary.decode_unsigned(encoded)
    if value > 0, do: value, else: raise("expected a positive SSH mpint")
  end

  defp ssh_string(value), do: <<byte_size(value)::unsigned-big-32, value::binary>>

  defp digest(value), do: :crypto.hash(:sha256, value) |> Base.encode16(case: :lower)

  defp flip(binary, offset) do
    <<prefix::binary-size(^offset), byte, suffix::binary>> = binary
    prefix <> <<Bitwise.bxor(byte, 1)>> <> suffix
  end
end
