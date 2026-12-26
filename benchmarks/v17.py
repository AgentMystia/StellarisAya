"""Recompute the published v17 observations. Run python -m benchmarks.v17.

Each row is one fresh process. Pairing is fixed by the original run IDs.
We never substitute a nearby run or turn these small samples into approval.
"""
import json
import math
from pathlib import Path
import re
from statistics import mean, median

from patcher import ORIGINAL, V13, V17

DATA = Path(__file__).with_name("v17-runs.json")
IMAGES = {
    "stock": ORIGINAL, "v13": V13, "v17": V17,
    "v17p": "56802d9fa6d4e48a694aae33f5cd9df8786b6c68c3e6d3ef19e8bc1112861e70",
}
SAVES = {
    "2307.03.17": "f1731c2d5b9835339638521c5e901471dd86e36762d6afca18965690dd41964b",
    "2311.01.01": "0cf6bfd5e3b31df9e3be0be6f7019f9968d888ea872a35f6a6ed26595c9eeaa3",
}
# Suffix order is the recorded launch order, including the unbalanced st17tt.
EXPERIMENTS = {
    "st17q": ("serialtime", "2307.03.17", "A1 B1 C1 C2 B2 A2"),
    "st17tt": ("tasktime", "2307.03.17", "A1 A2 C1 D1 C2 D2"),
    "st21": ("serialtime", "2311.01.01", "a1 c1 c2 a2"),
    "st22": ("tasktime", "2311.01.01", "a1 c1 c2 a2"),
}
LABELS = {"A": "stock", "B": "v13", "C": "v17", "D": "v17p"}
OBSERVATIONS = ("initial_digest", "final_digest", "decisions_digest", "effects_digest")
COMPARISONS = [
    ("st17q", "stock", "v17"), ("st17q", "v13", "v17"),
    ("st17tt", "stock", "v17"), ("st17tt", "v17", "v17p"),
    ("st21", "stock", "v17"), ("st22", "stock", "v17"),
]


def valid_time(t):
    return type(t) in (int, float) and math.isfinite(t) and t > 0


def validate(rows):
    expected = [(exp, mode, date, suffix)
                for exp, (mode, date, order) in EXPERIMENTS.items()
                for suffix in order.split()]
    result = {}
    for row, (exp, mode, date, suffix) in zip(rows, expected, strict=True):
        key = exp + suffix
        build = LABELS[suffix[0].upper()]
        if (row["id"], row["experiment"], row["date"], row["mode"], row["build"],
            row["save"], row["image"]) != (key, exp, date, mode, build, SAVES[date], IMAGES[build]):
            raise ValueError(f"{key}: unexpected identity or launch order")
        if not valid_time(row["seconds"]) or type(row["final_count"]) is not int:
            raise ValueError(f"{key}: invalid observation")
        if not all(re.fullmatch(r"[0-9a-f]{64}", row[field]) for field in OBSERVATIONS):
            raise ValueError(f"{key}: invalid observation digest")
        result[exp, build, suffix[-1]] = row
    return result


def spread(values):
    return 100 * (max(values) - min(values)) / median(values)


def compare(runs, experiment, control, candidate):
    """Compare the two fixed rounds for this contrast, without pooling contrasts."""
    if control == candidate:
        raise ValueError("expected distinct builds")
    bases, trials = [], []
    for number in ("1", "2"):
        a, b = (runs[experiment, build, number] for build in (control, candidate))
        for field in ("date", "mode", "save", "final_count", *OBSERVATIONS):
            if a[field] != b[field]:
                raise ValueError(f"{a['id']}/{b['id']}: unmatched {field}")
        bases.append(a["seconds"])
        trials.append(b["seconds"])
    changes = [100 * (b / a - 1) for a, b in zip(bases, trials, strict=True)]
    return changes, spread(bases), spread(trials)


def ui_results(rows):
    """Mean of per-process full-selection frame means. Only one v13 process."""
    by_build = {}
    for row, suffix in zip(rows, ("A", "C", "A2", "C2", "B"), strict=True):
        build = LABELS[suffix[0]]
        if (row["id"], row["build"], row["selected_count"], row["passes"]) != (
                "st17ui" + suffix, build, 65, 3) or not valid_time(row["full_mean_ms"]):
            raise ValueError(f"unexpected UI run: {suffix}")
        by_build.setdefault(build, []).append(row["full_mean_ms"])
    return {k: mean(v) for k, v in by_build.items()}


def main():
    data = json.loads(DATA.read_text(encoding="utf-8"))
    runs = validate(data["runs"])
    for contrast in COMPARISONS:
        exp, a, b = contrast
        values, sa, sb = compare(runs, *contrast)
        print(f"{exp:6} {b} vs {a}: {values[0]:+.3f}% {values[1]:+.3f}%, "
              f"median {median(values):+.3f}%, spread {a} {sa:.3f}% {b} {sb:.3f}%")
    print("Full selection (ms)", {k: round(v, 3) for k, v in ui_results(data["ui"]).items()})


if __name__ == "__main__":
    main()
