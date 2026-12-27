defmodule SigilGuard.Level.Laws do
  @moduledoc """
  Checks the combined level when a hook or an adaptive signal is absent.
  """

  use Sequent, check: :contracts

  alias SigilGuard.Level

  law stronger_signal_wins(
        a :: nil | :low | :medium | :high,
        b :: nil | :low | :medium | :high
      ) do
    expected =
      cond do
        a == :high or b == :high -> :high
        a == :medium or b == :medium -> :medium
        a == :low or b == :low -> :low
        true -> nil
      end

    Level.max(a, b) == expected
  end

  law no_signal_has_no_effect(a :: nil | :low | :medium | :high) do
    Level.max(a, nil) == a and Level.max(nil, a) == a
  end
end
