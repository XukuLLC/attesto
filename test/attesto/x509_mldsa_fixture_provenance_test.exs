defmodule Attesto.X509MlDsaFixtureProvenanceTest do
  use ExUnit.Case, async: true

  @fixture_dir Path.expand("../fixtures/x509_mldsa", __DIR__)

  test "manifest filenames and pinned DER checksums describe the same corpus" do
    manifest = @fixture_dir |> Path.join("manifest.json") |> File.read!() |> JSON.decode!()
    checksums = read_checksums!()

    manifest_files =
      manifest
      |> Map.values()
      |> Enum.flat_map(&Map.fetch!(&1, "files"))
      |> Enum.map(fn {_kind, filename} -> filename end)

    disk_files =
      @fixture_dir
      |> Path.join("*.der")
      |> Path.wildcard()
      |> Enum.map(&Path.basename/1)

    assert length(manifest_files) == MapSet.size(MapSet.new(manifest_files))
    assert MapSet.new(manifest_files) == MapSet.new(Map.keys(checksums))
    assert MapSet.new(manifest_files) == MapSet.new(disk_files)

    for {filename, expected_digest} <- checksums do
      actual_digest =
        @fixture_dir
        |> Path.join(filename)
        |> File.read!()
        |> then(&:crypto.hash(:sha256, &1))
        |> Base.encode16(case: :lower)

      assert actual_digest == expected_digest, "checksum mismatch for #{filename}"
    end
  end

  test "the provenance documentation and regeneration script stay with the corpus" do
    assert File.regular?(Path.join(@fixture_dir, "README.md"))
    assert File.regular?(Path.expand("../support/generate_x509_mldsa_fixtures.exs", __DIR__))
  end

  defp read_checksums! do
    @fixture_dir
    |> Path.join("SHA256SUMS")
    |> File.read!()
    |> String.split("\n", trim: true)
    |> Map.new(fn line ->
      [digest, filename] = String.split(line, ~r/\s+/, parts: 2, trim: true)
      {filename, digest}
    end)
  end
end
