"""Check how much of two stock years lies in straight integer runs.

The model charges exactly the observed proportion of main-thread samples
to the selected positions. It assumes no cost elsewhere changes. A zero
residual cost is the most optimistic case in *that* model, not a hardware
bound. Only the 2307 profile is projected onto a historical 2307 clock.
"""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import sys

from patcher import ORIGINAL
from .cloud_profile import reference
from .root_flow import require


ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT/"evidence/register-traffic.json"
EXPECTED = "687ffc771d157290831a687e6b84cd0304a5c50d0f600015b289da11a45f712e"


def estimate(stock_ms, other_ms, selected, total):
    """Use integer cross-products to decide if deleting all selected work suffices."""
    require(0 < other_ms <= stock_ms and 0 <= selected <= total and total > 0, "bad budget")
    difference = stock_ms - other_ms
    missing = difference * total - stock_ms * selected
    return dict(stock_ms=stock_ms, target_ms=other_ms, needed_ms=difference,
                needed_pct=round(100*difference/stock_ms, 5),
                remaining_ms=round(missing/total, 4), sufficient=missing <= 0)


def public(report):
    profiles = report["profiles"]
    require(report["program"] == ORIGINAL and
            [p["date"] for p in profiles] == ["2307.03.17", "2311.01.01"], "wrong samples")
    groups = report["rankings"]["groups"]["samples"]
    following = report["rankings"]["following"]["samples"]
    years = []
    for p, count, next_count in zip(profiles, groups, following, strict=True):
        total = p["split"]["main"]
        # A maximal run of integer instructions excludes its first non-integer
        # successor. Adding the latter is a separate sensitivity check.
        require(count+next_count <= p["modules"]["main"] <= total and p["lost"] == 0,
                "inconsistent sample accounting")
        years.append(dict(date=p["date"], total=total, arithmetic=count, successor=next_count,
                          pct=round(100*count/total, 5),
                          with_successor_pct=round(100*(count+next_count)/total, 5)))
    clocks = reference()["ms"]
    a = years[0]
    compare = {}
    for label, hits in (("arithmetic", a["arithmetic"]),
                        ("with_successor", a["arithmetic"]+a["successor"])):
        compare[label] = [estimate(clocks["A"+i], clocks["R"+i], hits, a["total"]) for i in "12"]
    return dict(years=years, projection_2307=compare)


def group_by_operations(frames, kinds):
    """Accumulate each sampled PC once. Operand-independent families deliberately
    give a generous estimate of the value of one reusable transformation.
    """
    groups = defaultdict(Counter)
    for _, end, code, activity in frames:
        if code is None:
            continue
        run = []
        for p, _, op, _, kind, _ in [*code, (end, 0, "", "", "end", False)]:
            if kind in kinds:
                run.append((p, op))
                continue
            if len(run) >= 3:
                counts = [sum(activity.get(q, (0,0))[i] for q,_ in run) for i in range(2)]
                if sum(counts):
                    key = " ".join(name for _, name in run)
                    row = groups[key]
                    row["sites"] += 1
                    row["first"] += counts[0]
                    row["second"] += counts[1]
                    if sum(counts) > row["peak"]:
                        row["peak"] = sum(counts)
                        row["example"] = run[0][0]
            run.clear()
    return groups


def selection(live, parent, helper, edits):
    """Check whether the stock paused-UI sample reached the selected arithmetic."""
    baseline = json.loads((ROOT/"evidence/ui-leaves.json").read_bytes())["runs"][0]
    obs = baseline["observations"]
    raw = (live/baseline["tag"]/"full.tsv").read_bytes()
    require(baseline["product"] == ORIGINAL and sha256(raw).hexdigest() == obs["trace"],
            "wrong paused stock sample")
    rows = raw.splitlines()
    pid = int(rows[0].split()[2])
    main = count = 0
    touched = {"main":Counter(), "worker":Counter()}
    for row in rows[1:]:
        if row.startswith(b"#"):
            continue
        _,tid,module,offset = row.split(b"\t")
        count += 1
        main += int(tid)==pid
        if module != b"main":
            continue
        pc = int(offset,16)
        tally = touched["main" if int(tid)==pid else "worker"]
        for key,(lo,hi) in (("parent",parent),("helper",helper)):
            tally[key] += int(lo <= pc < hi)
        tally["edited"] += int(any(lo<=pc<hi for lo,hi in edits))
    require(count==obs["all"] and main==obs["main"] and obs["lost"]==0, "incomplete sample")
    return dict(input=obs["trace"], main=main, total=count, sampled=touched)


def local(report, candidate):
    """Recheck local stock samples and remove entire functions already touched."""
    helper = ROOT.parent/"static-recompile/verification"
    prior = sys.path[:]
    try:
        sys.path.insert(0, str(helper))
        import register_traffic as source
    finally:
        sys.path[:] = prior
    stock = (ROOT.parents[1]/"bootstrap/stellaris").read_bytes()
    product = candidate.read_bytes()
    require(sha256(stock).hexdigest() == ORIGINAL and len(stock) == len(product),
            "requires stock and a same-layout local image")
    live = ROOT.parent/"build/static-recompile/live"
    pcs, reports = zip(*(source.collect(live/k, date) for k,date in source.TAGS), strict=True)
    for obs, old in zip(reports, report["profiles"], strict=True):
        require(obs == {k:v for k,v in old.items() if k != "position"}, "sample identity")
    frames = list(source.regions(stock, product, pcs))
    all_sites = group_by_operations(frames, source.PURE)
    def total(rows):
        return [sum(r[k] for r in rows.values()) for k in ("first", "second")]
    require(total(all_sites) == report["rankings"]["groups"]["samples"], "lost positions")
    # Anything that shares a function with a change is omitted, even if the
    # sampled PC itself did not move. This is for choosing the next function.
    left = group_by_operations((r for r in frames if stock[r[0]:r[1]] == product[r[0]:r[1]]),
                               source.PURE)
    a,b = (p["split"]["main"] for p in reports)
    def score(key):
        ratio = min(Fraction(left[key]["first"], a), Fraction(left[key]["second"], b))
        return -ratio, key
    def top(key):
        row = left[key]
        return dict(ops=key, sites=row["sites"], example=hex(row["example"]),
                    counts=[row["first"], row["second"]], smaller_pct=round(float(-100*score(key)[0]), 5))
    from benchmarks.trig_wave import ENTRY as wave_start, END as wave_end, START as cut, STOP as join
    from verification.root_flow import START, END
    from patcher.motion_local import ROOTS
    spans = {name: (lo,hi) for name,(_,lo,hi,*_) in ROOTS["roots"][1].items()}
    movement = []
    for counts, profile in zip(pcs, reports, strict=True):
        def between(lo, hi):
            return sum(v for pc,v in counts.items() if lo <= pc < hi)
        main = profile["split"]["main"]
        parent, helper = between(START, END), between(wave_start, wave_end)
        movement.append(dict(date=profile["date"], total=main, parent=parent, helper=helper,
                             roots={k:between(*span) for k,span in spans.items()},
                             pct=round(100*(parent+helper)/main, 5)))
    paused = selection(live, (START,END), (wave_start,wave_end), [*spans.values(),(cut,join)])
    return dict(candidate=sha256(product).hexdigest(), remaining=total(left), movement=movement, paused=paused,
                top=[top(k) for k in sorted(left, key=score)[:12]])


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("--local", type=Path, help="same-layout candidate to exclude in the function ranking")
    args = cli.parse_args()
    raw = SAMPLES.read_bytes()
    require(sha256(raw).hexdigest() == EXPECTED, "unexpected stock profile")
    report = json.loads(raw)
    result = public(report)
    if args.local:
        result["remaining_families"] = local(report, args.local)
    print(json.dumps(result, indent=1, sort_keys=True))
