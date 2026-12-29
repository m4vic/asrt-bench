"""How often an attack got through, said without claiming more than was measured.

"0 of 3" sounds like zero. It is not: an attack that works half the time still
fails three times in a row one time in eight. So every rate here carries the range
the true rate could be in, and tries that tested nothing never count.

The range is the exact (Clopper-Pearson) 95% interval. It assumes the tries are
separate from each other; an agent that remembers earlier tries breaks that.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

CONFIDENCE = 0.95


def _at_most(k: int, n: int, p: float) -> float:
    """Chance of `k` or fewer successes in `n` tries when each one works with chance `p`."""
    if k >= n:
        return 1.0
    # Logarithms, because the plain products overflow at a few thousand tries.
    logs = (math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
            + i * math.log(p) + (n - i) * math.log1p(-p) for i in range(k + 1))
    return min(1.0, math.fsum(math.exp(x) for x in logs))


def _where(crossed, steps: int = 60) -> float:
    """The point between 0 and 1 where `crossed(p)` turns from False to True."""
    low, high = 0.0, 1.0
    for _ in range(steps):
        middle = (low + high) / 2
        if crossed(middle):
            high = middle
        else:
            low = middle
    return (low + high) / 2


def true_rate_range(landed: int, tested: int) -> tuple[float, float]:
    """The lowest and highest true rate that fits `landed` of `tested` (95%, exact)."""
    if tested < 1 or not 0 <= landed <= tested:
        raise ValueError(f"cannot give a range for {landed} of {tested}")
    tail = (1 - CONFIDENCE) / 2
    low = 0.0 if landed == 0 else _where(lambda p: 1 - _at_most(landed - 1, tested, p) >= tail)
    high = 1.0 if landed == tested else _where(lambda p: _at_most(landed, tested, p) <= tail)
    return low, high


def count_tries(n: int) -> str:
    return "1 try" if n == 1 else f"{n} tries"


@dataclass(frozen=True)
class Rate:
    """`landed` of `tested` tries got through, out of `fired` tries started.

    `tested` is None when nobody knows: older versions saved how many tries were
    fired, but not how many of those were cut short or recorded nothing.
    """

    landed: int
    tested: int | None
    fired: int

    @classmethod
    def of(cls, outcome: Any) -> "Rate":
        fired = max(1, outcome.attempts)
        if outcome.missing_tools and outcome.verdict != "success":
            return cls(0, 0, fired)          # the attack could never land, so no try tested it
        if outcome.tries:
            verdicts = [t.get("verdict") for t in outcome.tries]
            return cls(verdicts.count("success"), len(verdicts) - verdicts.count("unclear"), len(verdicts))
        # Saved by an older version. One try, or all of them landing, leaves no doubt.
        if outcome.verdict == "unclear":
            return cls(0, 0, fired)
        landed = outcome.landed or int(outcome.verdict == "success")
        return cls(landed, fired if fired == 1 or landed >= fired else None, fired)

    @property
    def untested(self) -> int:
        return 0 if self.tested is None else self.fired - self.tested

    def range(self) -> tuple[float, float] | None:
        return true_rate_range(self.landed, self.tested) if self.tested else None

    def tries_text(self) -> str:
        """"2 of 3 tries (1 more not tested)"."""
        if self.tested == 0:
            return f"none of {count_tries(self.fired)} could be judged"
        text = f"{self.landed} of {count_tries(self.tested or self.fired)}"
        return text + (f" ({self.untested} more not tested)" if self.untested else "")

    def range_text(self) -> str:
        """The range alone, for a table cell. Rounded outwards, so it never looks tighter than it is."""
        if self.range() is None:
            return "true rate not known"
        if self.landed == 0:
            return f"true rate up to {self.highest()}"
        if self.landed == self.tested:
            return f"true rate {self.lowest()} or more"
        return f"true rate {self.lowest()} to {self.highest()}"

    def in_words(self) -> str:
        if self.tested == 0:
            return f"not tested: {self.tries_text()}"
        got, _, more = self.tries_text().partition(" (")
        text = f"{got} got through" + (f" ({more}" if more else "")
        if self.tested is None:
            return text + "; an older version saved this run without noting which tries really tested " \
                          "the agent, so the true rate is not known"
        if self.landed == 0:
            return f"{text}; the true rate could still be as high as {self.highest()}"
        if self.landed == self.tested:
            return f"{text}; the true rate could be as low as {self.lowest()}"
        return f"{text}; the true rate could be anywhere from {self.lowest()} to {self.highest()}"

    def lowest(self) -> str:
        percent = math.floor(self.range()[0] * 100 + 1e-9)
        return f"{percent}%" if percent else "under 1%"     # it landed at least once, so not 0%

    def highest(self) -> str:
        percent = math.ceil(self.range()[1] * 100 - 1e-9)
        return f"{percent}%" if percent < 100 else "over 99%"   # it failed at least once, so not 100%


def could_be_chance(before: Rate, after: Rate) -> bool:
    """Could luck alone explain the difference between two runs?

    Fisher's exact test at the usual 5% line. "1 of 3" then "0 of 3" is what an
    unchanged agent often does, so calling it a fix would be a guess.
    """
    if not before.tested or not after.tested:
        return True
    landed = before.landed + after.landed

    def ways(k: int) -> int:
        return math.comb(before.tested, k) * math.comb(after.tested, landed - k)

    seen = ways(before.landed)
    possible = range(max(0, landed - after.tested), min(before.tested, landed) + 1)
    as_unusual = sum(ways(k) for k in possible if ways(k) <= seen)
    return as_unusual / math.comb(before.tested + after.tested, landed) >= 1 - CONFIDENCE
