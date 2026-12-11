defmodule Attesto.OpenSSLPort do
  @moduledoc false

  @default_timeout 5_000
  @default_max_output 16_384

  @spec resolve_executable(term()) :: String.t() | nil
  def resolve_executable(openssl) when is_binary(openssl) and openssl != "" do
    case Path.type(openssl) do
      :absolute -> if File.regular?(openssl), do: openssl
      _relative -> System.find_executable(openssl)
    end
  end

  def resolve_executable(_openssl), do: nil

  @spec executable?(term()) :: boolean()
  def executable?(openssl), do: not is_nil(resolve_executable(openssl))

  @spec run(String.t(), [String.t()], keyword()) ::
          {:ok, non_neg_integer()} | {:error, :unsupported | :output_limit | :timeout}
  def run(openssl, arguments, opts \\ []) when is_binary(openssl) and is_list(arguments) and is_list(opts) do
    timeout = Keyword.get(opts, :timeout, @default_timeout)
    max_output = Keyword.get(opts, :max_output, @default_max_output)
    per_process_deadline = System.monotonic_time(:millisecond) + timeout
    deadline = min(Keyword.get(opts, :deadline, per_process_deadline), per_process_deadline)

    case {resolve_executable(openssl), System.monotonic_time(:millisecond) < deadline} do
      {executable, true} when is_binary(executable) ->
        port =
          Port.open({:spawn_executable, String.to_charlist(executable)}, [
            :binary,
            :exit_status,
            :use_stdio,
            :stderr_to_stdout,
            args: Enum.map(arguments, &String.to_charlist/1)
          ])

        ref = Port.monitor(port)

        try do
          collect_port(port, deadline, 0, max_output)
        after
          close_and_flush(port, ref)
        end

      _ ->
        {:error, :unsupported}
    end
  rescue
    _ -> {:error, :unsupported}
  catch
    _, _ -> {:error, :unsupported}
  end

  defp collect_port(port, deadline, output_bytes, max_output) do
    remaining = max(deadline - System.monotonic_time(:millisecond), 0)

    receive do
      {^port, {:data, output}} when output_bytes + byte_size(output) <= max_output ->
        collect_port(port, deadline, output_bytes + byte_size(output), max_output)

      {^port, {:data, _oversized}} ->
        {:error, :output_limit}

      {^port, {:exit_status, status}} ->
        {:ok, status}
    after
      remaining ->
        {:error, :timeout}
    end
  end

  defp close_and_flush(port, ref) do
    if not is_nil(Port.info(port)) do
      try do
        Port.close(port)
      rescue
        ArgumentError -> :ok
      end
    end

    receive do
      {:DOWN, ^ref, :port, ^port, _reason} -> :ok
    after
      1_000 -> Port.demonitor(ref, [:flush])
    end

    flush_port(port)
  end

  defp flush_port(port) do
    receive do
      {^port, _message} -> flush_port(port)
      {:EXIT, ^port, _reason} -> flush_port(port)
    after
      0 -> :ok
    end
  end
end
