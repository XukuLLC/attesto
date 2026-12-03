defmodule Mix.Tasks.Attesto.Crypto.Audit do
  @shortdoc "Inventories runtime and Attesto cryptographic capabilities"
  @moduledoc """
  Inventories the cryptographic runtime used by Attesto.

      mix attesto.crypto.audit
      mix attesto.crypto.audit --keystore MyApp.AttestoKeystore

  The optional keystore is loaded and checked with
  `Attesto.Keystore.rotation_health/2`; no keys or secrets are printed. The
  command is observational and does not alter TLS or crypto configuration.
  """

  use Mix.Task

  @switches [keystore: :string]

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("app.start")

    {opts, positional, invalid} = OptionParser.parse(args, strict: @switches)

    if positional != [] or invalid != [] do
      Mix.raise("usage: mix attesto.crypto.audit [--keystore Elixir.MyApp.Keystore]")
    end

    report_opts =
      case Keyword.get(opts, :keystore) do
        nil -> []
        name -> [keystore: module_name!(name)]
      end

    report = Attesto.CryptoAudit.report(report_opts)
    Mix.shell().info(inspect(report, pretty: true, limit: :infinity, printable_limit: :infinity))
  end

  defp module_name!(name) do
    segments =
      name
      |> String.trim_leading("Elixir.")
      |> String.split(".", trim: true)

    if segments == [] or Enum.any?(segments, &(not Regex.match?(~r/^[A-Z][A-Za-z0-9_]*$/, &1))) do
      Mix.raise("--keystore must be an Elixir module name")
    end

    Module.safe_concat(segments)
  rescue
    ArgumentError -> Mix.raise("--keystore module is not available")
  end
end
