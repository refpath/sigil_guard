defmodule Mix.Tasks.SigilGuard.LivebookCheck do
  @shortdoc "Validate Livebook Elixir cells offline"

  @moduledoc """
  Executes Elixir code cells from repository Livebooks in child `elixir`
  processes with Hex and Rebar offline mode enabled.

      mix sigil_guard.livebook_check
      mix sigil_guard.livebook_check notebooks/quick-start.livemd

  With no arguments, the task checks all `notebooks/*.livemd` files. It fails
  if no notebooks are found or a selected notebook has no Elixir code.
  """

  use Mix.Task

  @type check_result :: :ok | {:error, [String.t()]}
  @type check_opts :: [root: Path.t(), env: [{String.t(), String.t()}]]

  @impl Mix.Task
  @doc """
  Run Livebook validation and raise when any notebook fails.
  """
  @spec run([String.t()]) :: :ok
  def run(args) do
    case check(args, root: File.cwd!()) do
      :ok ->
        Mix.shell().info("Livebook check passed")

      {:error, failures} ->
        failures
        |> Enum.join("\n\n")
        |> Mix.raise()
    end
  end

  @doc """
  Validate the selected Livebooks.

  Passing an empty path list validates every `notebooks/*.livemd` file under
  `:root`. Each notebook is converted into a temporary `.exs` file beside the
  notebook so `__DIR__` keeps the same value as it has in Livebook.
  An empty selection or a notebook without Elixir code returns `{:error, failures}`.
  """
  @spec check([String.t()], check_opts()) :: check_result()
  def check(paths \\ [], opts \\ []) when is_list(paths) and is_list(opts) do
    root = opts |> Keyword.get(:root, File.cwd!())
    root = Path.expand(root)
    env = Keyword.get(opts, :env, offline_env(root))
    failures = check_failures(root, paths, env)

    case failures do
      [] -> :ok
      failures -> {:error, failures}
    end
  end

  defp check_failures(root, paths, env) do
    case selected_notebooks(root, paths) do
      [] ->
        ["No Livebooks found in notebooks/"]

      notebooks ->
        for path <- notebooks, {:error, failure} <- [run_notebook(path, root, env)], do: failure
    end
  end

  @doc """
  Extract Elixir fenced-code cells from Livebook markdown.
  """
  @spec elixir_cells(String.t()) :: [String.t()]
  def elixir_cells(markdown) when is_binary(markdown) do
    ~r/```elixir\s*\n(.*?)\n```/s
    |> Regex.scan(markdown, capture: :all_but_first)
    |> Enum.map(fn [cell] -> cell end)
  end

  defp selected_notebooks(root, []) do
    root
    |> Path.join("notebooks/*.livemd")
    |> Path.wildcard()
    |> Enum.sort()
  end

  defp selected_notebooks(root, paths) do
    Enum.map(paths, fn path ->
      path
      |> Path.expand(root)
      |> require_livebook!()
    end)
  end

  defp require_livebook!(path) do
    if File.regular?(path) do
      path
    else
      Mix.raise("Livebook not found: #{path}")
    end
  end

  defp run_notebook(path, root, env) do
    cells = elixir_cells(File.read!(path))

    if Enum.all?(cells, &(String.trim(&1) == "")) do
      {:error, "#{Path.relative_to(path, root)} has no Elixir code"}
    else
      run_script(path, root, env, script_for(cells, path))
    end
  end

  defp run_script(path, root, env, script) do
    script_path = temp_script_path(path)

    try do
      File.write!(script_path, script)

      case System.cmd("elixir", [script_path], cd: root, env: env, stderr_to_stdout: true) do
        {_, 0} ->
          :ok

        {output, status} ->
          failed_notebook(path, root, status, output)
      end
    after
      File.rm(script_path)
    end
  end

  defp script_for(cells, path) do
    cells
    |> Enum.with_index(1)
    |> Enum.map_join("\n\n", fn {cell, index} ->
      "# -- #{Path.basename(path)} cell #{index} --\n" <> cell
    end)
  end

  defp temp_script_path(path) do
    suffix = System.unique_integer([:positive])
    Path.join(Path.dirname(path), ".sigil_livebook_check_#{suffix}.exs")
  end

  defp failed_notebook(path, root, status, output) do
    relative = Path.relative_to(path, root)
    trimmed = String.trim(output)

    {:error,
     [
       "#{relative} failed with exit #{status}",
       if(trimmed == "", do: "(no output)", else: trimmed)
     ]
     |> Enum.join("\n")}
  end

  defp offline_env(root) do
    [
      {"HEX_OFFLINE", "1"},
      {"REBAR_OFFLINE", "1"},
      {"MIX_DEPS_PATH", Path.join(root, "deps")},
      {"SIGILGUARD_AI_MODE", "scripted"},
      {"LB_OPENAI_API_KEY", ""},
      {"LB_SIGILGUARD_MODEL", ""}
    ]
  end
end
