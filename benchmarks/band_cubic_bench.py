"""A-only arithmetic experiment. Keep full controls and separate counts at each site."""
from collections import defaultdict
from functools import lru_cache
import json
from pathlib import Path
from random import Random

from verification.root_flow import require
from . import band_adjusted_bench as previous, band_cubic as candidate
from . import band_cubic_check as check, band_cubic_math as math
from . import band_motion as common, band_roots as old
from .band_branch_matrix import Comparison


HERE = Path(__file__).resolve().parent
PLAN = HERE / "band_cubic_plan.zh-CN.md"
PROOF = HERE / "band_cubic_proof.json"
NEW = ("replicate_3", "ordered_3", "shuffled_3", "same_3", "saved_3", "unsafe_3",
       "alternating_3", "random_3")
WORD = 1 << 32


def additional():
    groups = previous.additional()
    rng = Random(27144649)
    sample = [rng.randrange(3*WORD, 4*WORD) for _ in range(4096)]
    ordered = [3*WORD + i*(1 << 22) for i in range(1024)]
    shuffled = list(ordered)
    Random(27144650).shuffle(shuffled)
    intervals = defaultdict(list)
    value = 3*WORD
    while value < 4*WORD:
        before, after, stop = math.compare(value)
        intervals[before-after].append((value, stop))
        value = stop
    require(set(intervals) == {0, 1}, "unexpected high-word-three costs")
    unchanged = previous.uniform_ranks(intervals[0])
    reduced = previous.uniform_ranks(intervals[1])
    witness = json.loads(check.MATH.read_bytes())["first_bad_without_slack"]["n"]
    boundary = list(range(witness-128, witness+128))
    windows = common.recorded_windows(common.registered("live"))
    heat = [e["n"] for _, (_, visits) in windows for e in visits if e["site"] == "a"][:1024]
    require(all(n >> 32 == 2 for n in heat), "different heat class")
    mixed = [n for pair in zip(heat, sample[:1024], strict=True) for n in pair]
    permuted = list(mixed)
    Random(27144651).shuffle(permuted)
    values = (sample, ordered, shuffled, unchanged, reduced, boundary, mixed, permuted)
    for key, seq in zip(NEW, values, strict=True):
        old.add(groups, key, seq)
    return groups


def fields(row, values):
    affected = [v for v in values if v >> 32 in math.HIGH]
    row["affected"] = len(affected)
    row["saved"] = sum(a-b for a, b, _ in (math.compare(n) for n in affected))


@lru_cache(maxsize=1)
def prior_cases():
    receipt = json.loads((HERE / "band_adjusted_roots.json").read_bytes())
    previous.ADJUSTED.summary(receipt)
    return receipt["setup"]["cases"]


def check_fields(name, row):
    require(0 <= row["saved"] <= row["affected"] <= row["size"], "incorrect case weights")
    if name not in NEW:
        before = prior_cases()[name]
        require(all(row[k] == before[k] for k in ("size", "repeats", "values", "answers",
                                                  "checksum", "excluded")), "changed previous group", name)
        return
    sizes = {"replicate_3": 4096, "unsafe_3": 256, "alternating_3": 2048, "random_3": 2048}
    require(row["size"] == sizes.get(name, 1024) and
            row["affected"] == (1024 if name in NEW[-2:] else row["size"]), "different high-word-three group")
    if name in ("same_3", "saved_3"):
        require(row["saved"] == (0 if name == "same_3" else 1024), "unexpected reduction")


CUBIC = Comparison("cubic", candidate.EXPECTED, common.BUILD / "aya-mutation-proof/cubic-1/stellaris",
                   PLAN, PROOF, previous.ADJUSTED.cases + NEW, additional, fields, check_fields,
                   probe=check.Probe, per_site=True,
                   savings=lambda row, site: (row["saved"] if site == check.SITE else 0, 0))


if __name__ == "__main__":
    CUBIC.main()
