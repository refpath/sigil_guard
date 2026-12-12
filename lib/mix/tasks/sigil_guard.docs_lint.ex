defmodule Mix.Tasks.SigilGuard.DocsLint do
  @shortdoc "Validate SigilGuard docs catalogue rules"

  @moduledoc """
  Consolidates the documentation checks required before release work.

      mix sigil_guard.docs_lint

  The task checks spec/task drift, test modules that a spec table cites but
  `test/` does not define, stale three-digit research/spec identifiers, local
  filesystem links, and old public wire/config vocabulary in public
  documentation. Forbidden terms and known-dead URLs are checked
  only when a caller passes them to `lint/1`; the built-in lists are empty.
  """

  use Mix.Task

  alias Mix.SigilGuard.Findings

  @type finding :: %{
          required(:check) => atom(),
          required(:path) => String.t(),
          required(:line) => pos_integer() | nil,
          required(:message) => String.t()
        }

  @type lint_opts :: [
          root: Path.t(),
          forbidden_terms: [String.t()],
          dead_urls: [String.t()],
          old_vocabulary: [String.t()]
        ]

  @doc """
  Run the docs lint checks and raise on any finding.
  """
  @spec run([String.t()]) :: :ok
  def run(args) do
    if args != [] do
      Mix.raise("sigil_guard.docs_lint does not accept options")
    end

    case lint() do
      :ok ->
        Mix.shell().info("Docs lint passed")

      {:error, findings} ->
        Mix.raise(Findings.format("docs lint failed", findings))
    end
  end

  @doc """
  Run the docs lint checks.
  """
  @spec lint(lint_opts()) :: :ok | {:error, [finding()]}
  def lint(opts \\ []) do
    root =
      opts
      |> Keyword.get(:root, File.cwd!())
      |> Path.expand()

    task_file = Path.join(root, "docs/tasks/sigil-tasks.md")
    spec_files = Path.wildcard(Path.join(root, "docs/specs/SP.*.md"))

    findings =
      [
        spec_drift_findings(root, task_file, spec_files),
        cited_test_findings(root, spec_files),
        markdown_findings(root, opts)
      ]
      |> List.flatten()

    Findings.result(findings)
  end

  defp spec_drift_findings(root, task_file, spec_files) do
    spec_ids =
      spec_files
      |> Enum.map(&Path.basename/1)
      |> Enum.flat_map(&scan_ids(&1, ~r/^SP\.(\d{2})-/))
      |> MapSet.new()

    task_ids =
      task_file
      |> task_body()
      |> scan_ids(~r/\bSP\.(\d{2})\b/)
      |> MapSet.new()

    missing_task_findings =
      spec_ids
      |> MapSet.difference(task_ids)
      |> Enum.map(fn id ->
        Findings.new(
          :spec_drift,
          Path.relative_to(task_file, root),
          nil,
          "SP.#{id} has no task reference"
        )
      end)

    unknown_spec_findings =
      task_ids
      |> MapSet.difference(spec_ids)
      |> Enum.map(fn id ->
        Findings.new(
          :spec_drift,
          Path.relative_to(task_file, root),
          nil,
          "SP.#{id} has no spec file"
        )
      end)

    missing_task_findings ++ unknown_spec_findings
  end

  # A table row is evidence; prose may name a module that was deleted.
  defp cited_test_findings(root, spec_files) do
    defined = defined_test_modules(root)

    for file <- spec_files,
        {"|" <> _ = line, line_no} <- lines(file),
        [_, module] <- Regex.scan(~r/`([A-Z][A-Za-z0-9.]*Test)`/, line),
        not MapSet.member?(defined, module) do
      Findings.new(
        :missing_test_module,
        Path.relative_to(file, root),
        line_no,
        "cited test module #{module} is not defined under test/"
      )
    end
  end

  # Every dotted suffix of each test module, so `Audit.ProofTest` matches
  # `SigilGuard.Audit.ProofTest`.
  defp defined_test_modules(root) do
    for file <- Path.wildcard(Path.join(root, "test/**/*.{ex,exs}")),
        {:ok, body} <- [File.read(file)],
        [_, module] <- Regex.scan(~r/^\s*defmodule\s+([A-Za-z0-9_.]+Test)\s+do/m, body),
        suffix <- module_suffixes(String.split(module, ".")),
        into: MapSet.new(),
        do: suffix
  end

  defp module_suffixes([]), do: []
  defp module_suffixes([_ | rest] = parts), do: [Enum.join(parts, ".") | module_suffixes(rest)]

  defp markdown_findings(root, opts) do
    public = MapSet.new(public_doc_files(root))
    forbidden = Keyword.get(opts, :forbidden_terms, [])
    dead = Keyword.get(opts, :dead_urls, [])
    vocabulary = old_vocabulary(opts)

    for file <- Path.wildcard(Path.join(root, "**/*.md")),
        path = Path.relative_to(file, root),
        "deps" not in Path.split(path) do
      content = lines(file)
      old = if MapSet.member?(public, file), do: vocabulary, else: []

      [
        pattern_findings(path, content, :forbidden_term, forbidden),
        pattern_findings(path, content, :dead_url, dead),
        stale_id_findings(path, content),
        local_filesystem_link_findings(path, content),
        pattern_findings(path, content, :old_vocabulary, old)
      ]
    end
  end

  defp pattern_findings(_, _, _, []), do: []

  defp pattern_findings(path, content, check, patterns) do
    for {line, line_no} <- content,
        pattern <- patterns,
        String.contains?(line, pattern) do
      Findings.new(check, path, line_no, message_for(check))
    end
  end

  defp stale_id_findings(path, content) do
    for {line, line_no} <- content,
        [id] <- Regex.scan(~r/\b(?:SP|R)\.\d{3,}\b/, line) do
      Findings.new(:stale_id, path, line_no, "stale three-digit id #{id}")
    end
  end

  defp local_filesystem_link_findings(path, content) do
    for {line, line_no} <- content,
        Regex.match?(~r/(?:file:\/\/|\/Users\/|\/home\/|[A-Za-z]:\\)/, line) do
      Findings.new(:local_filesystem_link, path, line_no, "local filesystem link")
    end
  end

  defp public_doc_files(root) do
    [
      Path.join(root, "README.md"),
      Path.join(root, "CONTRIBUTING.md"),
      Path.join(root, "docs/architecture.md"),
      Path.join(root, "docs/specs/README.md")
      | Path.wildcard(Path.join(root, "docs/templates/*.md"))
    ]
    |> Enum.reject(&(Path.basename(&1) in ["MIGRATING-1.0.md", "CHANGELOG.md"]))
  end

  defp scan_ids(text, regex) do
    regex
    |> Regex.scan(text)
    |> Enum.map(fn [_, id] -> id end)
  end

  defp lines(path) do
    case File.read(path) do
      {:ok, body} ->
        body
        |> String.split("\n")
        |> Enum.with_index(1)

      {:error, _} ->
        []
    end
  end

  defp task_body(path) do
    case File.read(path) do
      {:ok, body} -> body
      {:error, _} -> ""
    end
  end

  defp message_for(:forbidden_term), do: "forbidden inspiration-project term"
  defp message_for(:dead_url), do: "dead public protocol/registry URL"
  defp message_for(:old_vocabulary), do: "old public wire/config vocabulary"

  defp old_vocabulary(opts) do
    Keyword.get(opts, :old_vocabulary, [
      "_sigil",
      "_sigil_confirmation",
      "protocol_profile",
      "registry_url",
      "registry_enabled",
      "registry_*",
      "scanner_patterns: :registry"
    ])
  end
end
