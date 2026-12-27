"""Audit the fixed, bounded windows in the cloud's two late-game histories."""
from collections import Counter
from hashlib import sha256
import json

from . import observed_country as flag, observed_motion as motion
from .root_flow import require
from .stock_closure import canonical

FIRST = {"2320.03.25": (31, 1801, 3451), "2311.01.01": (431, 1801, 3451)}


def windows(date):
    for s in FIRST[date]:
        yield s, s+60, "flag", 512
        yield s+60, s+140, "motion", 256


def partition(data, date):
    require(data.endswith(b"\n"), "truncated record")
    it = iter(map(json.loads, data.splitlines()))
    result = {}
    for start, end, kind, cap in windows(date):
        rows = []
        for row in it:
            if row["kind"] == "boundary":
                require(row == dict(kind="boundary", phase=kind, first=start, end=end,
                                    count=len(rows), cap=cap), "changed window")
                break
            require(row["kind"] == kind and row["ordinal"] == len(rows) < cap and
                    row["first"] == start and start <= row["tick"] < end and
                    (not rows or rows[-1]["tick"] <= row["tick"]), "out of order")
            rows.append(row)
        else:
            raise ValueError("missing window")
        result[start] = rows
    require(next(it, None) is None, "unregistered window")
    return result


def exclusion(row):
    if "error" in row:
        return row["error"]
    if row["kind"] == "motion":
        if row["overlap"]:
            return "alias"
        if row["before"] != row["after"]:
            return "movement_rng"
    else:
        if not flag.source(row):
            return "other_dispatch"
        if not (row["unchanged"] and row["table_stable"] and row["key_stable"]):
            return "unstable"
        if not row["before"] == row["current"] == row["after"]:
            return "getter_rng"


def replay(arms, raw, other):
    movements = motion.Replay(raw, other)
    by_run, groups = {}, {}
    with flag.Call(raw) as left, flag.Call(other) as right:
        for tag, date, data in arms:
            require(tag not in by_run, "reused launch")
            split = partition(data, date)
            result = []
            for start, end, kind, cap in windows(date):
                rows = split[start]
                history = sha256()
                omitted, counts = Counter(), Counter()
                selected = []
                classifications = []
                for r in rows:
                    reason = exclusion(r)
                    if reason:
                        classifications.append([r["ordinal"], reason])
                        omitted[reason] += 1
                        continue
                    if kind == "flag":
                        item = flag.question(r)
                        checked = flag.pair((left, right), r)
                        history.update(repr(checked).encode("ascii"))
                        selected.append(r)
                        role = flag.source(r)
                        counts[f"vtable_{r['vtable']:x}_{r['getter']:x}"] += 1
                        counts.update(literal=int(role=="country" and r["literal"]),
                                      suffix=int(role=="country" and not r["literal"]), scan_only=int(role=="scan"),
                                      global_literal=int(role=="global" and r["literal"]),
                                      global_suffix=int(role=="global" and not r["literal"]),
                                      reads=item.reads, hits=int(item.index >= 0),
                                      events=len(checked[1]), beyond_byte=int(item.index >= 256),
                                      long=int(item.count >= 256), cross=int(item.offset+item.reads*2 > 4096))
                    else:
                        projection, roots, events = movements.check(r, history)
                        selected.append(projection)
                        counts.update(roots)
                        counts.update(events=events, system=int(projection["input"]["db"] is not None))
                if kind == "motion" and selected:
                    groups[f"{tag}/{start}"] = selected
                result.append(dict(start=start, end=end, kind=kind, observed=len(rows), cap=cap,
                                   first=rows[0]["tick"] if rows else None,
                                   last=rows[-1]["tick"] if rows else None, replayed=len(selected),
                                   details=counts, exclusions=omitted, missing=classifications,
                                   records=sha256(canonical(rows)).hexdigest(),
                                   ordered=sha256(canonical(selected)).hexdigest(),
                                   histories=history.hexdigest()))
            by_run[tag] = dict(date=date, source=sha256(data).hexdigest(), windows=result)
    return by_run, groups


def check(report, annual):
    from .stock_closure import PRODUCT
    from patcher import ORIGINAL
    seen = {arm["id"]: (arm["saves"]["ayastart"]["date"], arm["image"], arm["raw"]["root"])
            for sample in annual for arm in sample["arms"] if arm["saves"]["ayastart"]["date"] in FIRST}
    require(len(seen) == 4 and set(report["runs"]) == set(seen), "wrong set of launches")
    total = Counter()
    batches = {}
    for key, arm in report["runs"].items():
        date, image, root = seen[key]
        require((arm["date"], arm["image"], arm["ledger"]) == (date, image, root), "wrong start")
        for row, spec in zip(arm["windows"], windows(date), strict=True):
            require(tuple(row[k] for k in ("start", "end", "kind", "cap")) == spec, "window spec")
            n, k = row["observed"], row["replayed"]
            missing = row["missing"]
            require(0 <= k <= n <= row["cap"] and len(missing) == n-k and
                    len(set(i for i, why in missing)) == len(missing) and
                    all(0 <= i < n for i, why in missing) and
                    Counter(why for i, why in missing) == row["exclusions"], "unknown exclusions")
            require(row["start"] <= row["first"] <= row["last"] < row["end"] if n
                    else row["first"] is row["last"] is None, "window lifetime")
            total[row["kind"]+"_observed"] += n
            total[row["kind"]+"_replayed"] += k
            total["excluded"] += n-k
            d = row["details"]
            if row["kind"] == "flag":
                require(sum(d.get(label,0) for label in ("literal","suffix","scan_only","global_literal","global_suffix")) == k
                        and sum(v for name,v in d.items() if name.startswith("vtable_")) == k and
                        0 <= d.get("beyond_byte", 0) <= min(d.get("hits", 0), d.get("long", 0)) <= k
                        and d.get("events", 0) >= d.get("reads", 0) >= 0, "query coverage")
                total.update({"flag_"+name: value for name, value in d.items()})
            else:
                total.update({"motion_"+name: value for name, value in d.items()})
                if k:
                    batches[f"{key}/{row['start']}"] = k
    host = report["native"]
    require(host["calls"] == total["motion_replayed"] == sum(batches.values()), "native coverage")
    for key, identity in [("A", ORIGINAL), ("J", PRODUCT)]:
        program = host["programs"][key]
        require(program["elf"] == identity and
                {k: v["calls"] for k, v in program["checks"].items()} == batches and
                all(q["ns"] == 0 for q in program["checks"].values()), "wrong native program")
    require(host["programs"]["A"]["checks"] == host["programs"]["J"]["checks"], "native comparisons")
    return dict(total)
