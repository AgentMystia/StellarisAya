"""Carry forward all Cubic controls. Exercise the H=3 guard, its neighbors, and cap."""
from functools import lru_cache
import json
from math import isqrt
from pathlib import Path
from random import Random

from verification.root_flow import require
from verification.signed_all import Arithmetic
from . import band_cubic_bench as prior, band_exact3 as candidate
from . import band_exact3_check as check, band_exact3_math as math
from . import band_motion as common, band_roots as old, compact_roots as roots
from .band_branch_matrix import Comparison


HERE = Path(__file__).resolve().parent
PLAN = HERE / "band_exact3_plan.zh-CN.md"
PROOF = HERE / "band_exact3_proof.json"
NEW = ("gate_3", "bins_3", "squares_3", "lower_3", "upper_3", "replicate_6", "alternating_36",
       "shuffled_36", "upper_mixture", "cap_boundary", "before_cap", "after_cap")
WORD = 1 << 32
CAP = 0x5a82799a << 32


def corrected(n):
    p = math.estimate((n >> math.SHIFT)-math.CENTER)
    return n < p*p


@lru_cache(maxsize=1)
def designed():
    gates = [edge+d for edge in (math.FIRST, math.END) for d in range(-128, 128)]
    bins = [math.FIRST+(i << 22)+d for i in range(1024) for d in (0, 4095)]
    squares = [r*r+k for r in range(113512, 131072, 17) for k in (0, 1, r-1, r, r+1, 2*r-1, 2*r)]
    rng = Random(27144652)
    classes = ([], [])
    while min(map(len, classes)) < 1024:
        n = rng.randrange(math.FIRST, math.END)
        selected = classes[int(corrected(n))]
        if len(selected) < 1024:
            selected.append(n)
    rng = Random(27144653)
    six = [rng.randrange(6*WORD, 7*WORD) for _ in range(4096)]
    three = [rng.randrange(math.FIRST, math.END) for _ in range(1024)]
    alternated = [n for pair in zip(three, six[:1024], strict=True) for n in pair]
    shuffled = list(alternated)
    Random(27144654).shuffle(shuffled)
    rng = Random(27144655)
    middle = [(h << 32)+rng.getrandbits(32) for h in (1, 3, 4, 5, 6, 7) for _ in range(256)]
    rng.shuffle(middle)
    cap = list(range(CAP-256, CAP+256))
    before = [rng.randrange(1 << 61, CAP) for _ in range(1024)]
    after = [rng.randrange(CAP, 1 << 63) for _ in range(1024)]
    values = (gates, bins, squares, *classes, six, alternated, shuffled, middle, cap, before, after)
    return dict(zip(NEW, values, strict=True))


def additional():
    groups = prior.additional()
    for name, seq in designed().items():
        old.add(groups, name, seq)
    return groups


def fields(row, seq):
    selected = [n for n in seq if n >> 32 == 3]
    row.update(selected=len(selected), corrected=sum(map(corrected, selected)),
               extra_test=sum(n >> 32 in (1, 4, 5, 6, 7) for n in seq),
               upper_linear=sum(1 << 61 <= n < CAP for n in seq),
               upper_cap=sum(CAP <= n < 1 << 63 for n in seq),
               saved=sum(Arithmetic.divisions(check.SITE, n)[0] for n in selected))


@lru_cache(maxsize=1)
def previous_cases():
    archived = json.loads((HERE / "band_cubic_roots.json").read_bytes())
    prior.CUBIC.summary(archived)
    return archived["setup"]["cases"]


def check_fields(name, row):
    require(0 <= row["corrected"] <= row["selected"] <= row["saved"], "invalid class proportions")
    if name not in NEW:
        last = previous_cases()[name]
        require(all(row[k] == last[k] for k in ("size", "repeats", "values", "answers", "checksum", "excluded"))
                and all(row["divisions"][k] == last["divisions"][k] for k in ("stock", "v9", "ra")),
                "changed Cubic controls", name)
        return
    seq = designed()[name]
    expected = list(map(isqrt, seq))
    info = dict(size=len(seq), values=roots.digest(roots.packed(seq)),
                answers=roots.digest(roots.packed(expected)), checksum=sum(expected) % (1 << 64))
    fields(info, seq)
    require(all(row[k] == v for k, v in info.items()), "changed new inputs", name)


EXACT3 = Comparison("exact3", candidate.EXPECTED, common.BUILD / "aya-mutation-proof/exact3-1/stellaris",
                    PLAN, PROOF, prior.CUBIC.cases + NEW, additional, fields, check_fields,
                    probe=check.Probe, per_site=True,
                    savings=lambda row, site: (row["saved"] if site == check.SITE else 0, 0))


if __name__ == "__main__":
    EXACT3.main()
