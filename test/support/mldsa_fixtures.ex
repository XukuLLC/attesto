defmodule Attesto.Test.MldsaFixtures do
  @moduledoc false

  import ExUnit.Assertions

  alias Attesto.{Key, MLDSA}

  # RFC 9964 Appendix A.1, ML-DSA-44 key generated from the all-zero 32-byte seed.
  @rfc_public_key """
                  unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ
                  """
                  |> String.replace(~r/\s+/, "")

  # FIPS 204 expanded key corresponding to the public RFC 9964 Appendix A.1
  # all-zero 32-byte seed (test vector only, never production secret material).
  @rfc_expanded_key """
                    unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBPFwWEKQHdPDrozNPi1vlboeHGzw6dywHIPo3Zmrhc1_ea8OKHDX4zwjkQJJMkDcZe7h_3EZGuG2loFiaMmzAwNlQ_4tanqQTXquKk_gPCSfhJARuJbI2auolptHQ_vmCEEuAnaEkjhQEwRA4WZsE1hBArANCgjFoAIEkURSQyglg3CqAFaqGULMCXUlESLOIwQJEEiQGmKBAQMJpDjNGniJGjSRAALhJDZQjAhkY0JmWQgOWCCNiGQuEwCEm4kuXCEIgHhqGREJg4BFw6CQGybOG0Kk1BSIiXSuCwaJXCQEiLRsoAiRlIBNIBANCFBBmBBMoIJRZBSMimDuESTEiEKwYlgsnGckGmQgpCJEklAQIpcEEgBh5EDsEDYRAXksCkKJ5AcyVBYAowMSXJJhG0Zp4XjADDLsiHiCBBMpmQRQ2hSlGkJOTKRom3KFISjkhHblCwBxmQUJIwaFTEKIw7YFCCkJo1DQJDBQoakEIUMMi3QKGAbtQxSRGEhFSQhxgTYNDHZEnGiNFIDMIlUMhCDlAiipHDSRI6EAo2RRmILAA6ggHAitQ0LyQEAJk3iRICTIGXJlo3apExCqAAaJ2zDlE2gMCzaqAQjo4xjBA5ZyAAgqWzEBlCCAC5cskRhRlEMGIAYOIICJZCismAhoEAgSSpSKIaTpiiblHECuW1JoCwJJSgYkwkQSUwTyZGjiC1QEjFjtACkAE4EtmgSFCYAFwCbkgxRqGURRI1EQmkApW0EqWlDlGlMuGBSJi2hMhHKsBEbgZASEWRChomcElHcwEETR2ibIJLRJpEjllATs0wSRWkhoQUMRmWZODCZJi4ZFXIROY2JEJJQKBFIpklSti3JME3ZMpGRpkQUNA4TOUGYBgwiJWwUR3Aht2AjmCXkJG7RtkRRRCxBQoXgREKJQkLCJCzMxmgTEmmYMEkjKGoUyBFgkjARJlKSsABchCxKFCkKlUDjxAUMyImhJmJEEASayHAMk2CQtjASF3EjGE7UEIWEIIJcFEiQslGgGJKTlIAaSXLAAgbhpoyhgE1KJggYB2JCEkAQQWREQk6UhkCahEEhxXEBlikZQE6UNiIkwyAiiHGEIExkIGnbhCQkJUYhxHGKFGQBIGVMhCREJDCKInDThjALtGwhIwqLuE1c99fmiTAr7bHFhn59Jpsc2wf4JWQQguGajaL5MHfosfw9TmstMlgza0-cZFUVOsBAqEf7ZH-7a1UqQABx_hdySFt6nR8NFHvzOIxWVHHk5izDzg0MD8Ng35KJ7ZkYN2uLi5MUUEf4_qKYYAfCqomSL2nrR1tZeyu6I3uchC4_8dMl6CofI-lJidAGvHzklG8ui3fhCEhGPEf-eyCeKmF93UF5auYUXnCc2pQG8iYSV8ITtLMNowrCWw0Gz3moEsX8sO8R2f7f4JlK_jtpsGopFs9pK52nYCjl86BIeeaW0h9zXDeDFTZNsKTgq2tT0x768w1l43obancEbwTGS6EHKpeA4MVmyUM5pNGdAGjFfW5vC1EttxNKlQ6vT3sBpf3QZbkb-inkQjZ5zedLxqjxyExN94OHIx3IXOMmcERZA8S-vuP1DEPlBElJaRGqk-fjlXh0FNMXaNmRJSD4PAL_ARJNzw4SX6_Vudfn3aT1tQxwrruFmaLkR2oN5TGwQCZy33V1FC2GAWBclAF5I_ZKxXfEvtjY6Jp0yp84GcvxQqct6-d8TvtxJ-LYwbe_tkKGwL1SIz9Dxn1XF_l62ChUhz3cf3HWVqqm73BwYK8oC59FS0_ttHdug7L9uiCkWu_rVJoe0DggIYk8qabnTMwwolU5N8zvNDiZtQLPRt243R2V_vtgybIEaaFQOypodYeDDTPO6acteY_PSptFLIVJ9VnF2fxr_gg_RGwtkDmB2fJkkkg6tFLqW7EAj_6sl12gJ1lZPn4GY2EHOoOye1MaPQ3aUXypkOoyNdHXteCdpfAtwVJbHaaFlltU_Co6c6F5Dg77aecKePpVA0TqjHU9vxhjm6qMsSWap09o-Sq6gAfGGMy29Qaf9GuXUbv_833zITYPD1wOf1Ym3RKa464qfFbNthHtpMmP7IMWPNURaHjBqT66om20Ber0p6uid4N96aUVBHB2JO8uG7vKKSQRFn8uPTkMDlH4Si8Tg5DjP4WDXTipTbvnHmyCHoaxH_2J7_S_4gjWAF0o9wS66tHyXeDrJBsY_H-g3dkNwTm-f8vrlzD65LXRcnDOTGcMQlcKnPJbxPrlzTHl1VrQImqUvlKUjGcCqYagrb_NOsSCuxKru3mi9mAoQhU7L4Kjs80WiOdNNlNL_4xI08RR6yxfmP6554ZNYK-W6DshYkZ0gvBYY5yGp4WpodS2m8MOd6ZMO7zX3rTj0w8aZyEgPYeoirheAnqXQvxojwrfFXKOWX6RDP5d8zxWoTbvOcfKXWUMK5-QHJuJ4eCTVJNh8wO-iDnRRUzOtfvEQ1-g2rWKj8KFNg7qSRygd5YcSqo-lt6ZcblP36UgfM8NnassSJbwfrZ3Gjg8ZRL0HqKN7uQH_a48V09dQWqJeifvfPWW8EMtYkosTqzlLzy_LGMxuAyckWW_EzQkaTICTsC-RLMhNrTkNCeRNYUDZMdX8dz6Y4XiVjMSxfVT8MhE6rt5Ec7nYMrrPhk786nDgRSHI5rS4BR49G5Bil3la38XVbpo-aN0YTtd4u0mxYDHctvb-rH34_V9lPhOMN6ynXCpHfKI_EOidt_tWOKw21OD5TK27t-zkuQ9w9pyAaBo9SMe5SIJjWhZstVkY6iRezwlYWV5ZtvEeFa2_8grzDef_QiyWfPZ14c7qPy-TJQTtgEVkWBwHfAEcLFJvfMvTTz8-53rx3JBcX0TBnqu0jx6JlEYUWnxJnBh-2sw5P6nP2b0-SdWrCYjQYr4sqOYcRt8aAe0NCXh2Zv9zV31MZUoeQajMvWZcaDDQ5dfwyCtE3yeNM586FUgsmyhl6H6LfLs1OP6gzs70sJEgoBCUs8d9q3GOY816YqxhxBAdoDJwdusjH7chka5cILi4SH6p_rCHkozg4TLkiAsYb0SbF3dRYsyehi9cW8ULKXNs-SdfrjZYrW4Woj3mbaaambHvWKfVrQ8ApBim14nTN7HoHIp55Oad9Mujvcw_M6tnE4Gd6g6AzCrdl0zbdKqFV3NKsfzFSl3T0k2sF0LFLSPqh6M1FBW5WwTmxf4kHFa1j1sSp8tl2yLY1vf5YYCgW9hLG5LIlNny5p7t5wBjxuMUxUYCq2-Ordaw1Ygb-J8Et87VpeE46U4-wUkGCZucttADW8yxCl_NPnxrxhsN2VlXxGz5aPIBJt98UAR_yFfvxe_ie6XbPDbq2JwEE5-MZ0fZMWeIJ41gg
                    """
                    |> String.replace(~r/\s+/, "")

  @zero_seed_bytes :binary.copy(<<0>>, 32)
  @zero_seed_b64url Base.url_encode64(@zero_seed_bytes, padding: false)
  @rfc_thumbprint "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o"

  def rfc_private_jwk do
    %{"kty" => "AKP", "alg" => "ML-DSA-44", "pub" => @rfc_public_key, "priv" => @zero_seed_b64url}
  end

  def rfc_public_jwk, do: Key.public_map(rfc_private_jwk())
  def rfc_thumbprint, do: @rfc_thumbprint
  def rfc_seed_bytes, do: @zero_seed_bytes
  def rfc_public_bytes, do: Base.url_decode64!(@rfc_public_key, padding: false)
  def rfc_expanded_bytes, do: Base.url_decode64!(@rfc_expanded_key, padding: false)

  @doc """
  True when this Erlang/OTP + OpenSSL runtime is expected to support ML-DSA
  (OTP 28.5+ linked with OpenSSL 3.5+). On such runtimes, tests must assert
  ML-DSA capabilities rather than silently skipping.
  """
  def runtime_expected_to_support_mldsa? do
    otp_supports_mldsa?() and openssl_lib_supports_mldsa?()
  end

  @doc """
  Fails loudly if a capable OTP 28.5+ + OpenSSL 3.5+ runtime fails to report all
  three RFC 9964 ML-DSA parameter sets.
  """
  def assert_runtime_capability! do
    if runtime_expected_to_support_mldsa?() or require_mldsa?() do
      assert MLDSA.supported_algorithms() == ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
             "this lane requires all ML-DSA algorithms; OTP #{System.otp_release()} with " <>
               "#{inspect(:crypto.info_lib())} reported #{inspect(MLDSA.supported_algorithms())}"
    end

    if require_mldsa?() do
      assert is_binary(openssl_mldsa_executable()),
             "this lane requires an OpenSSL CLI with ML-DSA-44/65/87 support on PATH"
    end

    :ok
  end

  def require_mldsa?, do: System.get_env("ATTESTO_REQUIRE_MLDSA") == "1"

  def openssl_mldsa_executable do
    with path when is_binary(path) <- System.find_executable("openssl"),
         {output, 0} <- System.cmd(path, ["list", "-public-key-algorithms"], stderr_to_stdout: true),
         true <-
           Enum.all?(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"], &String.contains?(output, &1)) do
      path
    else
      _ -> nil
    end
  end

  def go_mldsa_executable do
    case System.find_executable("go") do
      nil ->
        nil

      path ->
        case System.cmd(path, ["list", "crypto/mldsa"], stderr_to_stdout: true) do
          {_output, 0} -> path
          _ -> nil
        end
    end
  end

  defp otp_supports_mldsa? do
    case otp_version_tuple() do
      {major, _minor} when major >= 29 -> true
      {28, minor} when minor >= 5 -> true
      _ -> false
    end
  end

  defp otp_version_tuple do
    release = System.otp_release()
    version_path = Path.join([:code.root_dir(), "releases", release, "OTP_VERSION"])

    with {:ok, raw} <- File.read(version_path),
         [_, major_str, minor_str] <- Regex.run(~r/^(\d+)\.(\d+)/, String.trim(raw)) do
      {String.to_integer(major_str), String.to_integer(minor_str)}
    else
      _ ->
        case Integer.parse(release) do
          {major, _rest} -> {major, 0}
          :error -> {0, 0}
        end
    end
  end

  defp openssl_lib_supports_mldsa? do
    case :crypto.info_lib() do
      [{"OpenSSL", _num, version} | _] when is_binary(version) ->
        case Regex.run(~r/OpenSSL\s+(\d+)\.(\d+)/, version) do
          [_, major_str, minor_str] ->
            major = String.to_integer(major_str)
            minor = String.to_integer(minor_str)
            major > 3 or (major == 3 and minor >= 5)

          _ ->
            false
        end

      _ ->
        false
    end
  end
end
