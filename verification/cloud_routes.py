"""Test previously recorded route predictions against *one* naturally loaded pair per date."""
from collections import Counter
from itertools import zip_longest

from .cloud_history import load, require

WATCH = {"2320.03.25": (2394, 2402, 2398), "2311.01.01": (0, 360, 603)}
FOLLOW = {"2320.03.25": (972239057, 972219193), "2311.01.01": (50475419, 50390925)}


def anticipated(date, negative):
    """Return a prediction without looking at this process's paths, RNG or saves."""
    if date == "2320.03.25":
        old = load("v11-routes")["runs"]["path24original"]["fleet_3407"]
        require(old[0] == dict(source=135, target=29, count=961365334) and
                old[1]["result"] == [29, 26, 382, 229, 457, 285, 186, 268, 138, 474, 367, 135],
                "changed historical route")
        event = dict(fleet=3407, systems=[135, 29], count=961365334, low=7, power=43295744,
                     country=16777224, positive=not negative)
        shape = dict(result=[] if negative else old[1]["result"])
        other = dict(count=961365363 if negative else 961365365)
    else:
        prior, = [x for x in load("route2311")["pairs"] if x["tags"] == ["RA2", "O2"]]
        pair = prior["routes"]["result"]
        side, = [x for x in pair["details"] if x["query"]["positive"] is not negative]
        q = side["query"]
        require(pair["index"] == 2 and q["step"] == 42 and q["fleet"] == 50332335, "old chronology")
        event = {k:q[k] for k in ("fleet", "count", "low", "power", "country", "positive")}
        event.update(systems=[q["source"], q["target"]], index=q["step"]-1)
        shape = dict(length=side["result_count"], system_at_12=58 if negative else 305)
        other = dict(count=26287619 if negative else 26287618, plans=242, queries=120, linked=112,
                     controllers=250882 if negative else 250762, july=[2, 35865320 if negative else 35856466])
    return dict(call=event, response=shape, annual=FOLLOW[date][int(negative)], **other)


def route_trial(arm, sample):
    date = arm["saves"]["ayastart"]["date"]
    sign = arm["negative"]
    first, stop, idx = WATCH[date]
    data = arm["path"]
    rows = data["pairs"]
    require(data["complete"] and data["interval"] == [first, stop] and
            data["queries"] == len(rows) and
            data["entry_matches"] == sum(q["call"]["entry_match"] is True for q in rows) and
            data["nonempty"] == sum(bool(q["length"]) for q in rows) and
            data["unknown_source"]+data["entry_matches"] == len(rows), "route summary")
    last = first
    for row in rows:
        call = row["call"]
        require(last <= call["index"] < stop and len(call["systems"]) == 2
                and row["length"] == len(row["result"]) and
                all(type(x) is int and 0 <= x < 2**32 for x in row["result"]),
                "partial or scrambled route")
        last = call["index"]
        require(not call["entry_match"] or call["high_match"], "unknown source")
        require(not call["high_match"] or call["positive"] is not sign, "different sign")
    require(sample["index"] == idx and sample["image"] == arm["image"] and
            sample["raw"] == arm["raw"]["root"], "misaligned snapshot")
    want = anticipated(date, sign)
    wanted = [k for k,r in enumerate(rows) if r["call"]["fleet"] == want["call"]["fleet"]]
    pos = 2 if date == "2311.01.01" else (wanted[0] if len(wanted)==1 else None)
    found = rows[pos] if pos is not None and pos < len(rows) else None
    call = found["call"] if found else {}
    result = found["result"] if found else None
    observed = dict(annual=arm["saves"]["ayaend"]["count"], count=sample["count"],
                    call={k:call.get(k) for k in want["call"]})
    if date == "2311.01.01":
        july = arm["saves"]["autosave_2311.07.01"]
        observed.update(response=dict(length=found["length"] if found else None,
                                      system_at_12=result[12] if result and len(result)>12 else None),
                        plans=data["plans"], queries=data["queries"], linked=data["entry_matches"],
                        controllers=arm["calendar"]["controllers"], july=[july["tick"], july["count"]])
    else:
        observed.update(response=dict(result=result))
    return dict(sign="negative" if sign else "positive", predicted=want, observed=observed,
                matching={k:want[k] == observed[k] for k in want}, index=pos,
                unchanged_during_call=bool(found and call["count"] == found["after"]),
                attested=bool(call.get("entry_match")))


def compare(a, j):
    changes = Counter()
    first = None
    for k, (l, r) in enumerate(zip_longest(a, j)):
        if l is None or r is None:
            changes["unpaired"] += 1
            continue
        for field in set(l["call"]) | set(r["call"]):
            if l["call"].get(field) != r["call"].get(field):
                changes[field] += 1
        if l["after"] != r["after"]:
            changes["after"] += 1
        if l["result"] != r["result"]:
            changes["result"] += 1
            if first is None:
                pos = next(i for i, (x,y) in enumerate(zip_longest(l["result"],r["result"])) if x != y)
                first = dict(query=k, ticks=[l["call"]["index"],r["call"]["index"]], position=pos,
                             fleet=[l["call"]["fleet"],r["call"]["fleet"]],
                             keys=[q["result"][pos] if pos < len(q["result"]) else None for q in (l,r)],
                             lengths=[l["length"],r["length"]])
    return dict(first=first, changes=dict(changes))


def analyze(pairs, snapshots):
    out = {}
    for pair in pairs:
        date = pair["arms"][0]["saves"]["ayastart"]["date"]
        if date not in WATCH:
            continue
        require(date not in out, "reused route pair")
        result = [route_trial(arm,snapshots[arm["id"]]) for arm in pair["arms"]]
        delta = compare(*(x["path"]["pairs"] for x in pair["arms"]))
        out[date] = dict(A=result[0],J=result[1],differences=delta)
    return out
