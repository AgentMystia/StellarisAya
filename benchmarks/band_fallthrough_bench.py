"""Native comparison for the two inverted branch pairs, including the cold direction."""
from pathlib import Path
from random import Random

from verification.root_flow import require
from . import band_fallthrough as candidate, band_motion as common, band_roots as old
from . import compact_roots as root
from .band_branch_matrix import Comparison


HERE = Path(__file__).resolve().parent
PLAN = HERE / "band_fallthrough_plan.zh-CN.md"
PROOF = HERE / "band_fallthrough_proof.json"
CASES = ("before_power", "first_power", "last_power", "after_power",
         "uniform_power", "width_power", "mixed_power", "shuffled_power")
A, B = 1 << 35, 1 << 61


def additional():
    groups = {}
    for key, start in zip(CASES[:4], (A-256, A, B-256, B), strict=True):
        old.add(groups, key, list(range(start, start+256)))
    rng = Random(root.SEED)
    uniform = [rng.randrange(A, B) for _ in range(1024)]
    widths = [rng.randrange(1 << (k-1), 1 << k) for k in range(36, 62) for _ in range(40)]
    windows = common.recorded_windows(common.registered("live"))
    heat = [row["n"] for _, (_, roots) in windows for row in roots if row["site"] == "a"][:1024]
    require(all(n >> 32 == 2 for n in heat), "unexpected heat class")
    mixed = [n for pair in zip(heat, uniform, strict=True) for n in pair]
    shuffled = list(mixed)
    Random(root.SEED+1).shuffle(shuffled)
    for key, group in zip(CASES[4:], (uniform, widths, mixed, shuffled), strict=True):
        old.add(groups, key, group)
    require(len(widths) == 1040 and all(A <= n < B for n in widths), "power width domain")
    return groups


def fields(row, values):
    row["added_taken"] = sum(A <= n < B for n in values)
    row["removed_taken"] = 2*sum(n >> 32 == 2 for n in values)


def check_fields(name, row):
    expected = {"before_power": (0, 0), "after_power": (0, 0),
                "mixed_power": (1024, 2048), "shuffled_power": (1024, 2048)}
    require((row["added_taken"], row["removed_taken"]) == expected.get(name, (row["size"], 0)),
            "different cold branch", name)


FLOW = Comparison("flow", candidate.EXPECTED, common.BUILD / "aya-mutation-proof/flow-1/stellaris",
                  PLAN, PROOF, CASES, additional, fields, check_fields)
LABELS, ORDERS, FILES, IMAGES = FLOW.labels, FLOW.orders, FLOW.files, FLOW.images
counts, roots, calls, binding = FLOW.counts, FLOW.roots, FLOW.calls, FLOW.binding
validate, prepare, measure, summary, report = FLOW.validate, FLOW.prepare, FLOW.measure, FLOW.summary, FLOW.report


if __name__ == "__main__":
    FLOW.main()
