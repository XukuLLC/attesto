defmodule Mix.Tasks.Attesto.Mldsa.Generate do
  @shortdoc "Generate RFC 9964 ML-DSA private and public JWK files"

  @moduledoc """
  Generates an ML-DSA key with OpenSSL and writes RFC 9964 AKP JWK files.

      mix attesto.mldsa.generate \
        --alg ML-DSA-65 \
        --private-out config/mldsa-private.jwk.json \
        --public-out config/mldsa-public.jwk.json

  OpenSSL 3.5 or later is required. The private output contains the 32-byte
  FIPS 204 seed required by RFC 9964 and is created with mode `0600`; the
  public output is created with mode `0644`. Existing files are never
  overwritten. Use `--openssl /path/to/openssl` to select a specific binary.
  """

  use Mix.Task

  @switches [alg: :string, private_out: :string, public_out: :string, openssl: :string]
  @aliases [a: :alg]

  @impl true
  def run(args) do
    {opts, positional, invalid} = OptionParser.parse(args, strict: @switches, aliases: @aliases)

    if positional != [] or invalid != [], do: usage_error!()

    alg = Keyword.get(opts, :alg, "ML-DSA-65")
    private_out = required!(opts, :private_out)
    public_out = required!(opts, :public_out)
    openssl = Keyword.get(opts, :openssl, "openssl")

    if alg not in Attesto.MLDSA.algorithms(),
      do: Mix.raise("unsupported --alg #{inspect(alg)}; expected #{Enum.join(Attesto.MLDSA.algorithms(), ", ")}")

    private_out = Path.expand(private_out)
    public_out = Path.expand(public_out)

    if private_out == public_out, do: Mix.raise("--private-out and --public-out must be different files")
    ensure_parent_dir!(private_out)
    ensure_parent_dir!(public_out)
    ensure_absent!(private_out)
    ensure_absent!(public_out)

    {:ok, _apps} = Application.ensure_all_started(:public_key)

    jwk =
      case Attesto.MLDSA.generate_key(alg, openssl: openssl) do
        {:ok, jwk} -> jwk
        {:error, :unsupported} -> Mix.raise("this OTP/OpenSSL runtime cannot validate the generated ML-DSA key")
        {:error, reason} -> Mix.raise("OpenSSL could not generate a usable ML-DSA key pair: #{reason}")
      end

    public = Attesto.Key.public_map(jwk)
    write_exclusive!(private_out, JSON.encode!(jwk) <> "\n", 0o600)

    try do
      write_exclusive!(public_out, JSON.encode!(public) <> "\n", 0o644)
    rescue
      error ->
        File.rm(private_out)
        reraise error, __STACKTRACE__
    end

    Mix.shell().info("Generated #{alg} RFC 9964 key files")
    Mix.shell().info("private: #{private_out} (0600)")
    Mix.shell().info("public:  #{public_out} (0644)")
  end

  # Stage the file inside a mode-0700 directory in the target parent and set its
  # final mode while the file is still empty, before writing any secret bytes.
  # Linking it into place is atomic, refuses to overwrite an existing file, and
  # never exposes private key contents with default umask permissions.
  defp write_exclusive!(path, contents, mode) do
    parent = Path.dirname(path)
    ensure_parent_dir!(path)

    suffix = 8 |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false)
    staging_dir = Path.join(parent, ".attesto-mldsa-#{suffix}")
    temporary = Path.join(staging_dir, "payload")

    case File.mkdir(staging_dir) do
      :ok ->
        try do
          File.chmod!(staging_dir, 0o700)
          write_staged_file!(temporary, contents, mode)

          case File.ln(temporary, path) do
            :ok -> :ok
            {:error, :eexist} -> Mix.raise("refusing to overwrite existing file: #{path}")
            {:error, reason} -> Mix.raise("could not create #{path}: #{:file.format_error(reason)}")
          end
        after
          File.rm(temporary)
          File.rmdir(staging_dir)
        end

      {:error, reason} ->
        Mix.raise("could not create #{path}: #{:file.format_error(reason)}")
    end
  end

  defp write_staged_file!(temporary, contents, mode) do
    case File.open(temporary, [:write, :binary, :exclusive]) do
      {:ok, device} ->
        try do
          File.chmod!(temporary, mode)
          :ok = IO.binwrite(device, contents)

          case :file.sync(device) do
            :ok -> :ok
            {:error, reason} -> Mix.raise("could not sync staged output: #{:file.format_error(reason)}")
          end
        after
          File.close(device)
        end

      {:error, reason} ->
        Mix.raise("could not create temporary file: #{:file.format_error(reason)}")
    end
  end

  defp ensure_parent_dir!(path) do
    parent = Path.dirname(path)
    if not File.dir?(parent), do: Mix.raise("output directory does not exist: #{parent}")
  end

  defp ensure_absent!(path) do
    case File.lstat(path) do
      {:ok, _stat} -> Mix.raise("refusing to overwrite existing file: #{path}")
      {:error, :enoent} -> :ok
      {:error, reason} -> Mix.raise("cannot access #{path}: #{:file.format_error(reason)}")
    end
  end

  defp required!(opts, key) do
    case Keyword.get(opts, key) do
      value when is_binary(value) and value != "" -> value
      _other -> usage_error!()
    end
  end

  @spec usage_error!() :: no_return()
  defp usage_error! do
    Mix.raise(
      "usage: mix attesto.mldsa.generate --alg ML-DSA-65 " <>
        "--private-out PATH --public-out PATH [--openssl PATH]"
    )
  end
end
