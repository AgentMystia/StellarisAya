"""First vs O, V and Ra on all prior branch cases and the relocated high words."""
from pathlib import Path
from random import Random

from verification.root_flow import require
from verification.signed_all import Arithmetic
from . import band_fallthrough_bench as flow, band_first, band_first_check
from . import band_motion as common, band_roots as roots, compact_roots
from .band_branch_matrix import Comparison


HERE = Path(__file__).resolve().parent
PLAN = HERE / "band_first_plan.zh-CN.md"
PROOF = HERE / "band_first_proof.json"
HIGH = (1, 3, 4, 5, 6, 7)
FIXED = tuple(f"high_{h}" for h in HIGH)
WINDOWS = tuple(f"{mode}_{tick}" for tick in (31, 1801, 3451) for mode in ("first", "retry"))


def additional():
    groups = flow.additional()
    rng = Random(compact_roots.SEED+1)
    for name, h in zip(FIXED, HIGH, strict=True):
        seq = [(h << 32) + rng.randrange(1 << 32) for _ in range(1024)]
        roots.add(groups, name, seq)
    for _, (header, events) in common.recorded_windows(common.registered("live")):
        for name in ("first", "retry"):
            values = [x["n"] for x in events if
                      (sum(Arithmetic.divisions("root_"+x["site"], x["n"])) == 1) == (name == "first")]
            roots.add(groups, f'{name}_{header["first"]}', values)
    require(tuple(groups) == flow.CASES + FIXED + WINDOWS, "different new distributions")
    return groups


def fields(row, values):
    targets = [n for n in values if n >> 32 == 2]
    once = sum(Arithmetic.divisions("root_a", n) == (1, 0) for n in targets)
    row["hot_first"] = once
    row["hot_retry"] = len(targets) - once
    row["other_high"] = {str(h): sum(n >> 32 == h for n in values) for h in HIGH}
    row["old_power"] = sum(flow.A <= n < flow.B for n in values)


def check_fields(name, row):
    hot = row["hot_first"] + row["hot_retry"]
    if name in flow.CASES:
        flow.check_fields(name, row | {"added_taken": row["old_power"], "removed_taken": 2*hot})
    elif name in FIXED:
        require(row["other_high"][name.split("_")[1]] == row["size"] == 1024, "other high word", name)
    else:
        mode = "hot_first" if name.startswith("first_") else "hot_retry"
        require(name in WINDOWS and row[mode] == row["size"] and
                sum(row["divisions"]["first"]) >= row["size"]*(1 if mode == "hot_first" else 2),
                "wrong conditional replay", name)


FIRST = Comparison("first", band_first.EXPECTED, common.BUILD / "aya-mutation-proof/first-1/stellaris",
                   PLAN, PROOF, flow.CASES + FIXED + WINDOWS, additional, fields, check_fields,
                   probe=band_first_check.Probe)


if __name__ == "__main__":
    FIRST.main()
