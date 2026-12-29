defmodule SigilGuard.MixProject do
  use Mix.Project

  @version "1.1.1"
  @source_url "https://github.com/refpath/sigil_guard"

  @spec project() :: keyword()
  def project do
    if Mix.env() == :verify do
      verification_project()
    else
      [
        app: :sigil_guard,
        version: @version,
        elixir: "~> 1.18",
        start_permanent: Mix.env() == :prod,
        deps: deps(),
        elixirc_paths: elixirc_paths(Mix.env()),
        description: description(),
        package: package(),
        source_url: @source_url,
        homepage_url: @source_url,
        docs: docs(),
        dialyzer: dialyzer(),
        test_coverage: [tool: ExCoveralls],
        aliases: aliases(),
        name: "SigilGuard"
      ]
    end
  end

  defp verification_project do
    claims = "a8b4894fd95d138752c9e2395d2cb3814d4ce981ebdf52f06543fc2efa91721a"

    [
      app: :sigil_guard_verification,
      version: "0.1.0",
      elixir: "~> 1.20",
      config_path: "verification/config.exs",
      lockfile: "verification/mix.lock",
      deps_path: "verification/deps",
      elixirc_paths: [
        "verification/lib",
        "lib/sigil_guard/level.ex",
        "lib/sigil_guard/verdict.ex"
      ],
      aliases: [
        verify: [
          "deps.get --check-locked",
          "compile --warnings-as-errors",
          "sequent.setup",
          "run --no-start verification/check_types.exs",
          "sequent --all --strict --jobs 1 --expect-claims #{claims}"
        ]
      ],
      deps: [
        {:sequent,
         github: "futhr/sequent", ref: "2d22f817ed63a9c7828baf3f1086114c3fbfdb1a", runtime: false}
      ]
    ]
  end

  @spec application() :: keyword()
  def application do
    [
      extra_applications: [:logger, :crypto],
      mod: {SigilGuard.Application, []}
    ]
  end

  @spec cli() :: keyword()
  def cli do
    [
      preferred_envs: [
        verify: :verify,
        coveralls: :test,
        "coveralls.detail": :test,
        "coveralls.html": :test,
        "coveralls.lcov": :test
      ]
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp deps do
    [
      {:jason, "~> 1.4"},
      {:nimble_options, "~> 1.1"},
      {:telemetry, "~> 1.0"},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false},
      {:sobelow, "~> 0.13", only: [:dev, :test], runtime: false},
      {:mix_audit, "~> 2.1", only: [:dev, :test], runtime: false},
      {:ex_check, "~> 0.17", only: [:dev, :test], runtime: false},
      {:ex_doc, "~> 0.35", only: [:dev, :test], runtime: false},
      {:doctor, "~> 0.22", only: [:dev, :test], runtime: false},
      {:doctest_formatter, "~> 0.4", only: [:dev, :test], runtime: false},
      {:excoveralls, "~> 0.18", only: :test},
      {:bypass, "~> 2.1", only: :test},
      {:muex, "~> 0.11.3", only: [:dev, :test], runtime: false},
      {:stream_data, "~> 1.4", only: :test},
      {:benchee, "~> 1.3", only: :dev, runtime: false},
      {:benchee_markdown, "~> 0.3", only: :dev, runtime: false},
      {:git_ops, "~> 2.6", only: :dev, runtime: false}
    ]
  end

  defp description do
    "In-process, OTP-supervised security runtime for MCP and agent-tool " <>
      "boundaries with deterministic policy, Agent Trust attestations, and signed evidence."
  end

  defp package do
    [
      name: "sigil_guard",
      licenses: ["MIT"],
      links: %{
        "GitHub" => @source_url,
        "Documentation" => "https://hexdocs.pm/sigil_guard",
        "Migration Guide" => @source_url <> "/blob/main/MIGRATING-1.0.md"
      },
      files: ~w[
        lib
        guides
        notebooks
        docs/architecture.md
        bench/output/*.md
        .formatter.exs
        mix.exs
        README.md
        LICENSE
        SECURITY.md
        CONTRIBUTING.md
        CHANGELOG.md
        MIGRATING-1.0.md
      ],
      maintainers: ["Tobias Bohwalli <hi@futhr.io>"]
    ]
  end

  defp docs do
    [
      main: "readme",
      extras: [
        "README.md": [title: "Overview"],
        "docs/architecture.md": [title: "Architecture"],
        "notebooks/tutorials.md": [title: "Livebook Tutorials"],
        "notebooks/quick-start.livemd": [title: "Tutorial 1: Quick Start"],
        "notebooks/policy-and-lethal-trifecta.livemd": [
          title: "Tutorial 2: Policy And The Lethal Trifecta"
        ],
        "notebooks/ai-agent-under-attack.livemd": [
          title: "Tutorial 3: An AI Agent Under Attack"
        ],
        "notebooks/agent-trust-gateway.livemd": [
          title: "Tutorial 4: The Agent Trust Gateway"
        ],
        "notebooks/threat-scenarios.livemd": [title: "Tutorial 5: Threat Scenarios"],
        "notebooks/mcp-v2-and-apps.livemd": [title: "Tutorial 6: MCP v2 And MCP Apps"],
        "notebooks/runtime-streaming-and-telemetry.livemd": [
          title: "Tutorial 7: Runtime, Streaming, And Telemetry"
        ],
        "notebooks/trust-bundles-identity-and-vault.livemd": [
          title: "Tutorial 8: Trust Bundles, Identity, And Vault"
        ],
        "notebooks/agent-to-agent-trust.livemd": [
          title: "Tutorial 9: Agent-To-Agent Trust"
        ],
        "notebooks/audit-export-and-proofs.livemd": [
          title: "Tutorial 10: Audit Export And Proofs"
        ],
        "notebooks/hermes-integration.livemd": [
          title: "Tutorial 11: Hermes Integration Stub"
        ],
        "notebooks/physical-effect-requests.livemd": [
          title: "Tutorial 12: Physical-Effect Requests"
        ],
        "guides/cheatsheet.cheatmd": [title: "Cheatsheet"],
        "guides/threat-model.md": [title: "Threat Model"],
        "guides/integrations/hermes-mcp.md": [title: "Hermes MCP Integration"],
        "guides/integrations/jido.md": [title: "Jido Integration"],
        "guides/integrations/langchain-reqllm.md": [title: "LangChain And ReqLLM Integration"],
        "guides/integrations/tidewave.md": [title: "Tidewave Integration"],
        "guides/release-and-anchoring.md": [title: "Release Verification And WORM Anchoring"],
        "bench/output/benchmarks.md": [title: "Benchmarks"],
        "bench/output/scanner.md": [title: "Scanner Benchmarks"],
        "bench/output/gate.md": [title: "Runtime Gate And Policy Benchmarks"],
        "bench/output/stream.md": [title: "Streaming Benchmarks"],
        "bench/output/gateway.md": [title: "Tool Gateway Benchmarks"],
        "bench/output/confirmation.md": [title: "Confirmation Token Benchmarks"],
        "bench/output/attestation.md": [title: "Attestation Benchmarks"],
        "bench/output/trust_bundle.md": [title: "Trust Bundle Benchmarks"],
        "bench/output/agent_trust.md": [title: "Agent-To-Agent Trust Benchmarks"],
        "bench/output/audit.md": [title: "Audit Evidence Benchmarks"],
        "bench/output/primitives.md": [title: "Primitive Benchmarks"],
        "MIGRATING-1.0.md": [title: "Migrating To 1.0"],
        "CHANGELOG.md": [title: "Changelog"],
        "SECURITY.md": [title: "Security"],
        "CONTRIBUTING.md": [title: "Contributing"],
        "guides/strict-deployment.md": [title: "Strict Embedded Deployment"],
        "guides/physical-effects.md": [title: "Physical-Effect Requests"],
        "guides/library-maintenance.md": [title: "Library Maintenance"],
        LICENSE: [title: "License"]
      ],
      groups_for_extras: [
        Tutorials: ~r/notebooks/,
        "Getting Started": ~r{README|docs/architecture},
        Guides: ~r/guides/,
        Performance: ~r{bench/output/},
        Reference: ~r/MIGRATING|CHANGELOG|SECURITY|CONTRIBUTING|LICENSE/
      ],
      groups_for_modules: [
        "Mix Tasks": [
          Mix.Tasks.SigilGuard.DocsLint,
          Mix.Tasks.SigilGuard.LivebookCheck,
          Mix.Tasks.SigilGuard.MigrationGate,
          Mix.Tasks.SigilGuard.ReleaseStatement,
          Mix.Tasks.SigilGuard.Sbom,
          Mix.Tasks.SigilGuard.VerifyReleaseRef
        ],
        "Core API": [
          SigilGuard,
          SigilGuard.AdaptiveDetector,
          SigilGuard.AgentCard,
          SigilGuard.AgentTrust,
          SigilGuard.Scanner,
          SigilGuard.Scanner.Pipeline,
          SigilGuard.Policy,
          SigilGuard.Confirmation,
          SigilGuard.Attestation,
          SigilGuard.Attestation.AgentPredicate,
          SigilGuard.Attestation.Digest,
          SigilGuard.Attestation.Envelope,
          SigilGuard.Attestation.Statement,
          SigilGuard.Canonical.JCS,
          SigilGuard.CapabilityManifest,
          SigilGuard.Context,
          SigilGuard.Decision,
          SigilGuard.EffectAuthority,
          SigilGuard.Hooks,
          SigilGuard.HTTPClient,
          SigilGuard.Identity,
          SigilGuard.Identity.Binding,
          SigilGuard.Identity.Static,
          SigilGuard.Lifecycle,
          SigilGuard.Limits,
          SigilGuard.PatternSets,
          SigilGuard.Patterns,
          SigilGuard.Quarantine,
          SigilGuard.RepoPolicy,
          SigilGuard.RepoPolicy.Decision,
          SigilGuard.TrustProfile,
          SigilGuard.Verdict
        ],
        "Boundary Policy": [
          SigilGuard.Boundary,
          SigilGuard.BoundaryPolicy,
          SigilGuard.BoundaryPolicy.Contract,
          SigilGuard.BoundaryPolicy.File,
          SigilGuard.BoundaryPolicy.Match
        ],
        "Runtime Gate": [
          SigilGuard.Runtime.Gate,
          SigilGuard.Runtime.Stream
        ],
        "MCP Gateway": [
          SigilGuard.MCP.AppResource,
          SigilGuard.MCP.Gateway,
          SigilGuard.MCP.Protocol,
          SigilGuard.MCP.SecurityPayload,
          SigilGuard.ToolGateway,
          SigilGuard.ToolGateway.Base,
          SigilGuard.TransportExamples
        ],
        Audit: [
          SigilGuard.Audit,
          SigilGuard.Audit.Action,
          SigilGuard.Audit.Anchor,
          SigilGuard.Audit.Anchor.Receipt,
          SigilGuard.Audit.Anchor.Store,
          SigilGuard.Audit.Anchor.Store.HTTP,
          SigilGuard.Audit.Anchor.Store.LocalFile,
          SigilGuard.Audit.Actor,
          SigilGuard.Audit.Checkpoint,
          SigilGuard.Audit.CloudEvents,
          SigilGuard.Audit.EventType,
          SigilGuard.Audit.Evidence,
          SigilGuard.Audit.ExecutionResult,
          SigilGuard.Audit.Export,
          SigilGuard.Audit.Logger,
          SigilGuard.Audit.Proof,
          SigilGuard.Audit.Witness
        ],
        Assessment: [
          SigilGuard.Assessment.OSCAL
        ],
        "Signing & Vault": [
          SigilGuard.Signer,
          SigilGuard.Signer.Ed25519,
          SigilGuard.Vault,
          SigilGuard.Vault.Entry,
          SigilGuard.Vault.InMemory
        ],
        Backend: [
          SigilGuard.Backend,
          SigilGuard.Backend.Elixir
        ],
        Runtime: [
          SigilGuard.Application,
          SigilGuard.Runtime,
          SigilGuard.Config,
          SigilGuard.ConfigError,
          SigilGuard.ReplayStore,
          SigilGuard.Telemetry
        ],
        "Trust Bundles": [
          SigilGuard.TrustBundle,
          SigilGuard.TrustBundle.Cache,
          SigilGuard.TrustBundle.Quarantine,
          SigilGuard.TrustBundle.Schema,
          SigilGuard.TrustBundle.Verify
        ]
      ],
      skip_undefined_reference_warnings_on: [
        "CHANGELOG.md",
        "MIGRATING-1.0.md"
      ],
      source_ref: "v#{@version}",
      source_url: @source_url,
      formatters: ["html"]
    ]
  end

  defp dialyzer do
    [
      plt_file: {:no_warn, "priv/plts/dialyxir.plt"},
      plt_add_apps: [:mix, :ex_unit, :xmerl],
      flags: [:error_handling, :missing_return, :underspecs]
    ]
  end

  defp aliases do
    [
      "deps.get": ["deps.get", &patch_quality_tools/1],
      "deps.update": ["deps.update", &patch_quality_tools/1],
      setup: ["deps.get", "deps.compile"],
      lint: ["format --check-formatted", "credo --strict", "dialyzer"],
      "test.cover": ["coveralls"],
      ci: ["setup", "lint", "test.cover"],

      # Benchmarks: `bench` runs every suite and writes the summary; a
      # `bench.<suite>` alias runs one and writes its page.
      bench: ["run bench/run.exs"],
      "bench.scanner": ["run bench/scanner.exs"],
      "bench.gate": ["run bench/gate.exs"],
      "bench.stream": ["run bench/stream.exs"],
      "bench.gateway": ["run bench/gateway.exs"],
      "bench.confirmation": ["run bench/confirmation.exs"],
      "bench.attestation": ["run bench/attestation.exs"],
      "bench.trust_bundle": ["run bench/trust_bundle.exs"],
      "bench.agent_trust": ["run bench/agent_trust.exs"],
      "bench.audit": ["run bench/audit.exs"],
      "bench.primitives": ["run bench/primitives.exs"],
      "bench.corpus": ["run bench/corpus.exs"],
      release: ["git_ops.release"]
    ]
  end

  defp patch_quality_tools(_) do
    build_root = Mix.Project.build_path() |> Path.dirname()

    patched =
      for patch <- Path.wildcard(Path.join(__DIR__, "bin/dependency-patches/*.patch")),
          dependency = Path.basename(patch, ".patch"),
          path = Path.join(Mix.Project.deps_path(), dependency),
          File.dir?(path) and apply_quality_patch(patch, path),
          Path.wildcard(Path.join([build_root, "*", "lib", dependency])) != [],
          do: dependency

    if patched != [], do: Mix.Task.run("deps.clean", ["--build" | patched])
  end

  defp apply_quality_patch(patch, path) do
    args = ["--fuzz=0", "-p1", "-i", patch]
    opts = [cd: path, stderr_to_stdout: true]

    case System.cmd("patch", ["--dry-run", "--reverse", "--force" | args], opts) do
      {_, 0} ->
        false

      _ ->
        forward = ["--forward", "--batch" | args]

        with {_, 0} <- System.cmd("patch", ["--dry-run" | forward], opts),
             {_, 0} <- System.cmd("patch", forward, opts) do
          Mix.shell().info("Applied #{Path.basename(patch)}")
          true
        else
          {output, _} -> Mix.raise("Could not apply #{Path.basename(patch)}\n#{output}")
        end
    end
  end
end
