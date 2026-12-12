defmodule Mix.Tasks.SigilGuard.DocsLintTest do
  @moduledoc false

  # File.cd!/2 changes the working directory of the whole VM.
  use ExUnit.Case, async: false

  import ExUnit.CaptureIO
  import SigilGuard.CaseFixtures.Tmp, only: [fixture_root: 1]

  alias Mix.Tasks.SigilGuard.DocsLint

  describe "run/1" do
    test "prints success for a clean docs tree" do
      root =
        fixture_root(%{
          "README.md" => "Public docs\n",
          "docs/specs/SP.01-example.md" => front_matter("SP.01"),
          "docs/tasks/sigil-tasks.md" => "- [ ] M1.01 Uses `SP.01`.\n"
        })

      output =
        capture_io(fn ->
          File.cd!(root, fn ->
            assert :ok = DocsLint.run([])
          end)
        end)

      assert output =~ "Docs lint passed"
    end

    test "rejects command line arguments" do
      assert_raise Mix.Error, ~r/does not accept options/, fn ->
        DocsLint.run(["--bad"])
      end
    end

    test "raises with formatted findings" do
      root =
        fixture_root(%{
          "README.md" => "Do not publish _sigil examples here.\n",
          "docs/specs/SP.01-example.md" => front_matter("SP.01"),
          "docs/tasks/sigil-tasks.md" => "- [ ] M1.01 Uses `SP.01`.\n"
        })

      assert_raise Mix.Error, ~r/README\.md:1: old_vocabulary/, fn ->
        File.cd!(root, fn -> DocsLint.run([]) end)
      end
    end

    test "a finding without a line number prints as path: kind: message" do
      root =
        fixture_root(%{
          "README.md" => "Public docs\n",
          "docs/specs/SP.07-example.md" => front_matter("SP.07"),
          "docs/tasks/sigil-tasks.md" => "# Tasks\n"
        })

      error =
        assert_raise Mix.Error, fn ->
          File.cd!(root, fn -> DocsLint.run([]) end)
        end

      assert error.message ==
               "docs lint failed:\ndocs/tasks/sigil-tasks.md: spec_drift: SP.07 has no task reference"
    end
  end

  describe "lint/1" do
    test "accepts a clean docs tree" do
      root =
        fixture_root(%{
          "README.md" => "Public docs\n",
          "CONTRIBUTING.md" => "Contributing\n",
          "docs/architecture.md" => "Architecture\n",
          "docs/specs/README.md" => "[`SP.01`](SP.01-example.md)\n",
          "docs/specs/SP.01-example.md" => front_matter("SP.01"),
          "docs/tasks/sigil-tasks.md" => "- [ ] M1.01 Uses `SP.01`.\n"
        })

      assert :ok = DocsLint.lint(root: root)
    end

    test "reports spec ids missing task references" do
      root =
        fixture_root(%{
          "docs/specs/SP.01-example.md" => front_matter("SP.01"),
          "docs/tasks/sigil-tasks.md" => "# Tasks\n"
        })

      assert {:error, [finding]} = DocsLint.lint(root: root)
      assert finding.check == :spec_drift
      assert finding.message == "SP.01 has no task reference"
    end

    test "reports spec ids when the task file is missing" do
      root =
        fixture_root(%{
          "docs/specs/SP.01-example.md" => front_matter("SP.01")
        })

      assert {:error, [finding]} = DocsLint.lint(root: root)
      assert finding.check == :spec_drift
      assert finding.message == "SP.01 has no task reference"
    end

    test "reports task ids missing spec files" do
      root =
        fixture_root(%{
          "docs/tasks/sigil-tasks.md" => "- [ ] M1.01 Uses `SP.99`.\n"
        })

      assert {:error, [finding]} = DocsLint.lint(root: root)
      assert finding.check == :spec_drift
      assert finding.message == "SP.99 has no spec file"
    end

    test "reports a test module that a spec table cites and test/ does not define" do
      spec = """
      #{front_matter("SP.01")}
      | Test | Module | What It Verifies |
      |------|--------|------------------|
      | replay | `ReplayStoreTest` | Duplicate nonce rejects. |
      | proofs | `Audit.ProofTest`, `Audit.MissingTest` | Inclusion verifies. |
      | full name | `SigilGuard.Audit.ProofTest` | Same module. |

      The deleted `RemovedAdapterTest` is prose, not evidence.
      """

      root =
        fixture_root(%{
          "docs/specs/SP.01-example.md" => spec,
          "docs/tasks/sigil-tasks.md" => "- [ ] M1.01 Uses `SP.01`.\n",
          "test/sigil_guard/replay_store_test.exs" =>
            "defmodule SigilGuard.ReplayStoreTest do\nend\n",
          "test/sigil_guard/audit/proof_test.exs" =>
            "defmodule SigilGuard.Audit.ProofTest do\nend\n"
        })

      assert {:error, [finding]} = DocsLint.lint(root: root)
      assert finding.check == :missing_test_module
      assert finding.path == "docs/specs/SP.01-example.md"
      assert finding.message =~ "Audit.MissingTest"
      assert Enum.at(String.split(spec, "\n"), finding.line - 1) =~ "Audit.MissingTest"
    end

    test "reports forbidden inspiration-project terms from the private list" do
      root =
        fixture_root(%{
          "docs/specs/SP.01-example.md" => front_matter("SP.01") <> "blocked-marker\n",
          "docs/tasks/sigil-tasks.md" => "- [ ] M1.01 Uses `SP.01`.\n"
        })

      assert {:error, [finding]} = DocsLint.lint(root: root, forbidden_terms: ["blocked-marker"])
      assert finding.check == :forbidden_term
      assert finding.path == "docs/specs/SP.01-example.md"
    end

    test "reports known-dead public protocol or registry URLs from the private list" do
      root =
        fixture_root(%{
          "docs/specs/SP.01-example.md" => front_matter("SP.01") <> "https://dead.example/path\n",
          "docs/tasks/sigil-tasks.md" => "- [ ] M1.01 Uses `SP.01`.\n"
        })

      assert {:error, [finding]} =
               DocsLint.lint(root: root, dead_urls: ["https://dead.example/path"])

      assert finding.check == :dead_url
    end

    test "checks the project under deps but skips its own dependencies" do
      root =
        fixture_root(%{
          "deps/project/docs/guide.md" => "Title\nmarker SP.123 file:///tmp/example\n",
          "deps/project/deps/other/README.md" => "marker SP.456\n"
        })
        |> Path.join("deps/project")

      assert {:error, findings} = DocsLint.lint(root: root, forbidden_terms: ["marker"])

      assert Enum.map(findings, &{&1.path, &1.line, &1.check}) == [
               {"docs/guide.md", 2, :forbidden_term},
               {"docs/guide.md", 2, :local_filesystem_link},
               {"docs/guide.md", 2, :stale_id}
             ]
    end

    test "reports stale three-digit research and spec ids" do
      root =
        fixture_root(%{
          "docs/specs/SP.01-example.md" => front_matter("SP.01") <> "See SP.001 and R.002.\n",
          "docs/tasks/sigil-tasks.md" => "- [ ] M1.01 Uses `SP.01`.\n"
        })

      assert {:error, findings} = DocsLint.lint(root: root)
      assert Enum.map(findings, & &1.check) == [:stale_id, :stale_id]

      assert Enum.map(findings, & &1.message) == [
               "stale three-digit id SP.001",
               "stale three-digit id R.002"
             ]
    end

    test "reports local filesystem links" do
      root =
        fixture_root(%{
          "docs/specs/SP.01-example.md" =>
            front_matter("SP.01") <> "[local](file:///tmp/example)\n",
          "docs/tasks/sigil-tasks.md" => "- [ ] M1.01 Uses `SP.01`.\n"
        })

      assert {:error, [finding]} = DocsLint.lint(root: root)
      assert finding.check == :local_filesystem_link
    end

    test "reports old wire and config vocabulary in public docs" do
      root =
        fixture_root(%{
          "README.md" => "Do not publish _sigil examples here.\n",
          "docs/specs/SP.01-example.md" => front_matter("SP.01"),
          "docs/tasks/sigil-tasks.md" => "- [ ] M1.01 Uses `SP.01`.\n"
        })

      assert {:error, [finding]} = DocsLint.lint(root: root)
      assert finding.check == :old_vocabulary
      assert finding.path == "README.md"
    end

    test "exempts migration docs and historical fixtures from old vocabulary checks" do
      root =
        fixture_root(%{
          "README.md" => "Public docs\n",
          "MIGRATING-1.0.md" => "_sigil migration note\n",
          "test/fixtures/historical/example.md" => "_sigil fixture note\n",
          "docs/specs/SP.01-example.md" => front_matter("SP.01"),
          "docs/tasks/sigil-tasks.md" => "- [ ] M1.01 Uses `SP.01`.\n"
        })

      assert :ok = DocsLint.lint(root: root)
    end

    test "a directory whose name ends in .md is skipped" do
      root =
        fixture_root(%{
          "README.md" => "Public docs\n",
          "docs/specs/SP.01-example.md" => front_matter("SP.01"),
          "docs/tasks/sigil-tasks.md" => "- [ ] M1.01 Uses `SP.01`.\n",
          "docs/archive.md/note.txt" => "not markdown\n"
        })

      assert DocsLint.lint(root: root) == :ok
    end
  end

  defp front_matter(id) do
    """
    ---
    id: "#{id}"
    ---

    # #{id}
    """
  end
end
