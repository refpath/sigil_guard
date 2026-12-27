defmodule SigilGuard.Verdict.Laws do
  @moduledoc """
  Checks how a policy combines verdicts before host enforcement.
  """

  use Sequent, check: :contracts

  alias SigilGuard.Verdict

  law block_is_final(xs :: [:allow | :redact | :confirm | :quarantine | :block]) do
    Verdict.strongest([:block | xs]) == :block
  end

  law confirmation_floor(x :: :allow | :redact | :confirm | :quarantine | :block) do
    Verdict.strongest(x, :confirm) == if x in [:quarantine, :block], do: x, else: :confirm
  end

  law order_is_irrelevant(
        a :: :allow | :redact | :confirm | :quarantine | :block,
        b :: :allow | :redact | :confirm | :quarantine | :block
      ) do
    Verdict.strongest(a, b) == Verdict.strongest(b, a)
  end

  law comparison_matches_winner(
        a :: :allow | :redact | :confirm | :quarantine | :block,
        b :: :allow | :redact | :confirm | :quarantine | :block
      ) do
    expected =
      cond do
        a == b -> :eq
        Verdict.strongest(a, b) == a -> :gt
        true -> :lt
      end

    Verdict.compare(a, b) == expected
  end

  law empty_input_allows() do
    Verdict.strongest([]) == :allow
  end

  law precedence(
        a :: :allow | :redact | :confirm | :quarantine | :block,
        b :: :allow | :redact | :confirm | :quarantine | :block
      ) do
    expected =
      cond do
        a == :block or b == :block -> :block
        a == :quarantine or b == :quarantine -> :quarantine
        a == :confirm or b == :confirm -> :confirm
        a == :redact or b == :redact -> :redact
        true -> :allow
      end

    Verdict.strongest(a, b) == expected
  end
end
