# Verdict and signal precedence

A block must survive a list of weaker decisions. The pairwise check names
the expected winner for all 25 pairs independently of the rank table.
Reversing the comparison picks confirmation over a block.

The comparison must agree with the winning verdict and report a tie only
for equal inputs. Other laws cover argument order, the confirmation threshold,
a leading block and the empty list. The leading-block check relies on the
return contract of `Verdict.strongest/1`.

A risk signal can be absent, low, medium or high. The [level laws](lib/level_laws.ex)
give the expected result for all 16 pairs. A missing signal leaves its
partner unchanged. These checks cover how signals combine. They do not
establish which rules the host selected or enforced.

## Run the check

From the repository root run `mix verify`. The `:verify` environment in
`mix.exs` compiles [`Verdict`](../lib/sigil_guard/verdict.ex),
[`Level`](../lib/sigil_guard/level.ex) and the laws directly. Only this build depends on Sequent. It uses
`verification/mix.lock` and does not start application services.

CI runs the same command with Elixir 1.20.5 and OTP 29.1.2.

The first run installs the pinned cvc5 and Ethos executables in the user
cache. A refutation, an unresolved law or a change to the reviewed claims
fails the check. Review both files in `verification/lib` before changing `claims`
in `mix.exs`. Run `MIX_ENV=verify mix sequent --all --fresh --format json` to inspect the
individual answers and the new `claims_digest` after an intentional edit.
