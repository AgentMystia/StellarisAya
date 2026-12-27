"""Reproduce First groups and stratify additional inputs by exact division savings."""
from collections import defaultdict
from pathlib import Path
from random import Random

from verification.root_flow import require
from . import band_adjust as math, band_adjusted as candidate, band_adjusted_check as check
from . import band_first, band_first_bench as first, band_motion as common, band_roots as old
from .band_branch_matrix import Comparison


HERE = Path(__file__).resolve().parent
PLAN = HERE / "band_adjusted_plan.zh-CN.md"
PROOF = HERE / "band_adjusted_proof.json"
TRANSITIONS = {"two_to_one": (2, 1), "three_to_two": (3, 2), "four_to_three": (4, 3), "four_to_four": (4, 4)}
EXTRA = ("below_adjust", "from_adjust", "low_uniform", "adjust_uniform", *TRANSITIONS)


def uniform_ranks(intervals):
    population = sum(hi-lo for lo, hi in intervals)
    count = min(population, 1024)
    values = []
    preceding = 0
    for lo, hi in intervals:
        while len(values) < count:
            local = len(values)*population//count-preceding
            if local >= hi-lo:
                break
            require(0 <= local, "rank went backwards")
            values.append(lo+local)
        preceding += hi-lo
    require(0 < len(values) == count and sorted(set(values)) == values, "invalid rank sequence")
    return values


def additional():
    groups = first.additional()
    t = math.THRESHOLD
    old.add(groups, "below_adjust", list(range(t-256, t)))
    old.add(groups, "from_adjust", list(range(t, t+256)))
    gen = Random(27144648)
    old.add(groups, "low_uniform", [gen.randrange(math.START, t) for _ in range(1024)])
    old.add(groups, "adjust_uniform", [gen.randrange(t, math.END) for _ in range(1024)])
    spans = defaultdict(list)
    value = math.START
    while value < math.END:
        a, b, stop = math.compare(value)
        if (a, b) in TRANSITIONS.values():
            spans[a, b].append((value, stop))
        value = stop
    for name, transition in TRANSITIONS.items():
        values = uniform_ranks(spans[transition])
        require(all(math.compare(n)[:2] == transition for n in values), "incorrect rank class")
        old.add(groups, name, values)
    return groups


def fields(row, values):
    first.fields(row, values)
    costs = [math.compare(n)[:2] for n in values if n >> 32 == 2]
    row["corrected"] = sum(math.THRESHOLD <= n < math.END for n in values)
    row["saved"] = sum(a-b for a, b in costs)


def check_fields(name, row):
    require(0 <= row["saved"] <= row["corrected"] <= row["size"], "invalid savings")
    if name not in EXTRA:
        first.check_fields(name, row | {"divisions": {"first": row["divisions"]["ra"]}})
    elif name in TRANSITIONS:
        a, b = TRANSITIONS[name]
        n = 72 if name == "four_to_three" else 1024
        require(row["size"] == n and row["divisions"]["ra"] == [n*a, 0]
                and row["divisions"]["adjusted"] == [n*b, 0], "wrong steps", name)
    else:
        require(row["corrected"] == (0 if name in ("below_adjust", "low_uniform") else row["size"]),
                "wrong threshold side", name)


ADJUSTED = Comparison("adjusted", candidate.EXPECTED, common.BUILD / "aya-mutation-proof/adjusted-1/stellaris",
                      PLAN, PROOF, first.FIRST.cases + EXTRA, additional, fields, check_fields,
                      probe=check.Probe, base=band_first.EXPECTED, base_proof=check.PARENT,
                      savings=lambda row: (row["saved"], 0))


if __name__ == "__main__":
    ADJUSTED.main()
