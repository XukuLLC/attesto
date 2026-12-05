defmodule Mix.Tasks.Attesto.Mldsa.GenerateTest do
  use ExUnit.Case, async: false

  alias Attesto.{Key, MLDSA}
  alias Attesto.Test.MldsaFixtures
  alias Mix.Tasks.Attesto.Mldsa.Generate

  @openssl MldsaFixtures.openssl_mldsa_executable()

  setup do
    previous_shell = Mix.shell()
    Mix.shell(Mix.Shell.Process)

    suffix = 8 |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false)
    root = Path.join(System.tmp_dir!(), "attesto-mldsa-task-#{suffix}")
    private_dir = Path.join(root, "private")
    public_dir = Path.join(root, "public")
    File.mkdir_p!(private_dir)
    File.mkdir_p!(public_dir)

    on_exit(fn ->
      Mix.shell(previous_shell)
      File.chmod(private_dir, 0o700)
      File.chmod(public_dir, 0o700)
      File.rm_rf!(root)
    end)

    {:ok, root: root, private_dir: private_dir, public_dir: public_dir}
  end

  defp run_task(args) do
    Mix.Task.reenable("attesto.mldsa.generate")
    Generate.run(args)
  end

  defp file_mode(path) do
    %{mode: mode} = File.lstat!(path)
    Bitwise.band(mode, 0o777)
  end

  test "validates arguments, missing directories, and existing output files before key generation", %{
    root: root,
    private_dir: private_dir,
    public_dir: public_dir
  } do
    private_out = Path.join(private_dir, "priv.jwk.json")
    public_out = Path.join(public_dir, "pub.jwk.json")

    assert_raise Mix.Error, ~r/usage:/, fn -> run_task([]) end

    assert_raise Mix.Error, ~r/unsupported --alg/, fn ->
      run_task(["--alg", "SLH-DSA-SHA2-128s", "--private-out", private_out, "--public-out", public_out])
    end

    assert_raise Mix.Error, ~r/must be different files/, fn ->
      run_task(["--private-out", private_out, "--public-out", private_out])
    end

    missing_out = Path.join([root, "does-not-exist", "pub.jwk.json"])

    assert_raise Mix.Error, ~r/output directory does not exist/, fn ->
      run_task(["--private-out", private_out, "--public-out", missing_out])
    end

    File.write!(private_out, "original-private")

    assert_raise Mix.Error, ~r/refusing to overwrite existing file/, fn ->
      run_task(["--private-out", private_out, "--public-out", public_out])
    end

    assert File.read!(private_out) == "original-private"
    assert File.ls!(public_dir) == []

    File.rm!(private_out)
    broken_symlink = Path.join(public_dir, "dangling.jwk.json")
    :ok = File.ln_s(Path.join(public_dir, "missing-target"), broken_symlink)

    assert_raise Mix.Error, ~r/refusing to overwrite existing file/, fn ->
      run_task(["--private-out", private_out, "--public-out", broken_symlink])
    end

    assert {:ok, %{type: :symlink}} = File.lstat(broken_symlink)
    assert File.ls!(private_dir) == []
  end

  if MLDSA.supported?("ML-DSA-44") and is_nil(@openssl) and not MldsaFixtures.require_mldsa?() do
    @tag skip: "OpenSSL 3.5+ CLI is not available on PATH"
  end

  test "creates 0600 private and 0644 public RFC 9964 key files and cleans up staging directories", %{
    private_dir: private_dir,
    public_dir: public_dir
  } do
    MldsaFixtures.assert_runtime_capability!()
    private_out = Path.join(private_dir, "mldsa-private.jwk.json")
    public_out = Path.join(public_dir, "mldsa-public.jwk.json")

    if MLDSA.supported?("ML-DSA-44") do
      run_task([
        "--alg",
        "ML-DSA-44",
        "--private-out",
        private_out,
        "--public-out",
        public_out,
        "--openssl",
        @openssl
      ])

      assert file_mode(private_out) == 0o600
      assert file_mode(public_out) == 0o644

      private_jwk = private_out |> File.read!() |> JSON.decode!()
      public_jwk = public_out |> File.read!() |> JSON.decode!()

      assert {:ok, ^private_jwk} = MLDSA.private_jwk(private_jwk)
      assert {:ok, ^public_jwk} = MLDSA.public_jwk(public_jwk)
      assert public_jwk == Key.public_map(private_jwk)
      refute Map.has_key?(public_jwk, "priv")

      # No leftover staging directories or temp files in either output directory.
      assert File.ls!(private_dir) == ["mldsa-private.jwk.json"]
      assert File.ls!(public_dir) == ["mldsa-public.jwk.json"]
    else
      assert_raise Mix.Error, ~r/cannot validate/, fn ->
        run_task([
          "--alg",
          "ML-DSA-44",
          "--private-out",
          private_out,
          "--public-out",
          public_out
        ])
      end

      assert File.ls!(private_dir) == []
      assert File.ls!(public_dir) == []
    end
  end

  cond do
    not MLDSA.supported?("ML-DSA-44") and not MldsaFixtures.require_mldsa?() ->
      @tag skip: "OTP/OpenSSL runtime does not support ML-DSA"

    is_nil(@openssl) and not MldsaFixtures.require_mldsa?() ->
      @tag skip: "OpenSSL 3.5+ CLI is not available on PATH"

    true ->
      :ok
  end

  test "removes private output and staging artifacts if writing the public output fails", %{
    root: root,
    private_dir: private_dir,
    public_dir: public_dir
  } do
    MldsaFixtures.assert_runtime_capability!()
    private_out = Path.join(private_dir, "mldsa-private.jwk.json")
    public_out = Path.join(public_dir, "mldsa-public.jwk.json")

    # Case 1: public_dir is unwritable (0500), so private_out is written and
    # staging for public_out fails with :eacces.
    File.chmod!(public_dir, 0o500)

    assert_raise Mix.Error, ~r/could not create/, fn ->
      run_task([
        "--alg",
        "ML-DSA-44",
        "--private-out",
        private_out,
        "--public-out",
        public_out,
        "--openssl",
        @openssl
      ])
    end

    File.chmod!(public_dir, 0o700)
    assert File.ls!(private_dir) == []
    assert File.ls!(public_dir) == []

    # Case 2: TOCTOU race where public_out appears after ensure_absent! passes
    # and before File.ln links the staged public file. Existing file must not
    # be overwritten, private_out must be rolled back, and no staging dir remains.
    wrapper = Path.join(root, "racy-openssl.sh")

    File.write!(wrapper, """
    #!/bin/sh
    printf 'preexisting-public' > "#{public_out}"
    exec "#{@openssl}" "$@"
    """)

    File.chmod!(wrapper, 0o700)

    assert_raise Mix.Error, ~r/refusing to overwrite existing file/, fn ->
      run_task([
        "--alg",
        "ML-DSA-44",
        "--private-out",
        private_out,
        "--public-out",
        public_out,
        "--openssl",
        wrapper
      ])
    end

    assert File.read!(public_out) == "preexisting-public"
    assert File.ls!(private_dir) == []
    assert File.ls!(public_dir) == ["mldsa-public.jwk.json"]
  end
end
