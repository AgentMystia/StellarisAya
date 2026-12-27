"""Post-hoc arithmetic diagnostics. These are not hardware branch events."""
from collections import Counter
from fractions import Fraction
from itertools import pairwise
import json
from random import Random

from verification.root_flow import require
from . import band_cubic_bench as k, band_cubic_math as math, band_summary, compact_roots as roots


def rates(transitions):
    """Uniform independent draws on one fixed high word, using exact counts."""
    marginal = (Counter(), Counter())
    for label, count in transitions.items():
        old, new = map(int, label.split("_to_"))
        marginal[0][old] += count
        marginal[1][new] += count
    require(all(sum(c.values()) == k.WORD for c in marginal), "domain size")
    return tuple(1-Fraction(sum(v*v for v in c.values()), k.WORD**2) for c in marginal)


def switches(values, case):
    require(roots.digest(roots.packed(values)) == case["values"], "input order")
    old, new = zip(*(math.compare(n)[:2] for n in values))
    costs = case["divisions"]
    require(costs["ra"] == [sum(old), 0] and costs["cubic"]["root_a"] == [sum(new), 0],
            "observed divider mismatch")
    return tuple(sum(x != y for x, y in pairwise(seq+seq[:1])) for seq in (old, new))


def main():
    report = band_summary.collect("cubic")["cubic"]["roots"]
    cases = json.loads((k.HERE / report["file"]).read_bytes())["setup"]["cases"]
    proof = json.loads(k.PROOF.read_bytes())
    require(k.common.native.sha_file(k.check.MATH) == proof["arithmetic"], "different certificate")
    counts = json.loads(k.check.MATH.read_bytes())["high_words"]
    gen = Random(roots.SEED+1)
    for h in math.HIGH:
        name = f"high_{h}"
        values = [h*k.WORD + gen.randrange(k.WORD) for _ in range(1024)]
        change = report["groups"]["root_a/"+name]["registered"]["ra"]
        probabilities = rates(counts[str(h)]["transitions"])
        print(name, *switches(values, cases[name]), *(f"{float(r*100):.2f}%" for r in probabilities),
              f'{change["pct"]:+.3f}%')
    ordered = [3*k.WORD+(i << 22) for i in range(1024)]
    shuffled = list(ordered)
    Random(27144650).shuffle(shuffled)
    for name, seq in (("ordered_3", ordered), ("shuffled_3", shuffled)):
        print(name, *switches(seq, cases[name]))


if __name__ == "__main__":
    main()
