defmodule Attesto.CryptoAuditTest do
  use ExUnit.Case, async: false

  alias Attesto.CryptoAudit
  alias Attesto.Test.PS256Keystore

  test "reports runtime and advertised Attesto capabilities without changing configuration" do
    report = CryptoAudit.report()

    assert is_binary(report.runtime.otp_release)
    assert is_list(report.runtime.crypto_library)
    assert is_list(report.capabilities.mldsa)
    assert is_list(report.capabilities.mlkem)
    assert is_list(report.capabilities.tls_default_groups)
    assert report.capabilities.tls_default_groups == :ssl.groups(:default)
    assert report.attesto.default_signing_algorithms == Attesto.SigningAlg.allowed()

    assert report.attesto.opt_in_post_quantum_algorithms ==
             Attesto.SigningAlg.post_quantum_algs()

    assert report.attesto.default_dpop_algorithms == Attesto.DPoP.allowed_algs()
    assert report.attesto.opt_in_post_quantum_dpop_algorithms == Attesto.DPoP.post_quantum_algs()
    assert report.keystore == nil
    assert is_list(report.warnings)
  end

  test "reports only public metadata and strength for a configured keystore" do
    report = CryptoAudit.report(keystore: PS256Keystore)

    assert report.keystore.module == PS256Keystore
    assert report.keystore.rotation.signing_alg == "PS256"

    assert [%{alg: "PS256", key_type: "RSA", rsa_bits: bits, post_quantum?: false}] =
             report.keystore.keys

    assert bits >= 2048
    assert :classical_signing_key_present in report.warnings
    assert :no_post_quantum_signing_key in report.warnings
  end

  test "rejects malformed options" do
    assert_raise ArgumentError, fn -> CryptoAudit.report(%{}) end
    assert_raise ArgumentError, fn -> CryptoAudit.report(keystore: "not a module") end
  end
end
