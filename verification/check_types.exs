alias Sequent.{Program, Sweep}

modules = [SigilGuard.Level, SigilGuard.Verdict]
program = Program.new(own: modules)
functions = Sweep.functions(program, modules)

expected =
  for module <- modules,
      {name, arity} <- module.__info__(:functions),
      kind <- [:keeps_spec, :never_raises],
      do: {kind, {module, name, arity}}

{:ok, answers} = Sweep.run(program, functions, jobs: 1, runs: 0)

proved =
  for %{verdict: :proved, assumptions: [], except: [], up_to: nil, claim: claim} <- answers,
      do: claim

case expected -- proved do
  [] -> Mix.shell().info("Proved #{length(expected)} level and verdict contracts")
  missing -> Mix.raise("Missing or unproved contracts: #{inspect(missing)}")
end
