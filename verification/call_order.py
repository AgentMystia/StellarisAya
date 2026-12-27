"""Compare observed calls by ordinal without realigning the two histories."""
from collections import Counter
from itertools import zip_longest

from .observed_calls import partition, windows, exclusion
from .stock_closure import canonical, sha
from .change_scope import require

FIELDS = {
    "flag": {
        "position": ("kind","first","ordinal","tick"),
        "layout": ("offset",),
        "counter": ("before","current","after"),
        "input": ("vtable","getter","trigger","literal","key","key_ok","mask","cached",
                  "country","resolved","key_stable","items","size","capacity","unchanged","table_stable"),
        "output": ("observed","eax"),
    },
    "motion": {
        "position": ("kind","first","ordinal","tick"),
        "layout": (),
        "counter": ("before","after"),
        "input": ("input","overlap"),
        "output": ("output",),
    },
}


def separate(entry):
    fields = FIELDS[entry["kind"]]
    require(not set(entry).difference(*fields.values()) and not exclusion(entry), "unsupported call")
    return {label:sha(canonical({k:entry[k] for k in keys if k in entry})) for label,keys in fields.items()}


def disclose(row):
    """Report shape, never publish the table, key, or motion fields."""
    if row is None:
        return None
    brief = dict(index=row["tick"],count=row["before"],ordinal=row["ordinal"])
    if row["kind"]=="flag":
        brief.update(literal=row["literal"],length=row["size"],match=row["observed"])
    return brief


def compare(rows, spec):
    start,end,kind,cap = spec
    left,right = rows
    changes,first = Counter(),{}
    part = [list(map(separate,side)) for side in rows]
    counts = Counter()
    observed = {}
    contradictory = []
    for n,side in enumerate(part):
        for i,c in enumerate(side):
            k = c["input"]
            if observed.setdefault(k,c["output"])!=c["output"]:
                contradictory.append([n,i])
    for i,(a,b) in enumerate(zip_longest(*part)):
        if a is None or b is None:
            fields = ["unpaired"]
        else:
            fields = [k for k in FIELDS[kind] if a[k]!=b[k]]
            counts['same_arguments'] += int(a["input"]==b["input"])
            counts['same_arguments_changed_result'] += int(a["input"]==b["input"] and a["output"]!=b["output"])
            counts['same_arguments_and_tick'] += int(a["input"]==b["input"] and a["position"]==b["position"])
            counts['same_except_layout'] += int(not set(fields)-{"layout"})
            counts['identical'] += int(not fields)
        for k in fields:
            changes[k] += 1
            if k not in first:
                first[k] = [disclose(side[i]) if i<len(side) else None for side in rows]
    # The last tick of a capped prefix may be incomplete. It stays in the
    # ordinal comparison above and is never included in this secondary count.
    eligible = min(side[-1]["tick"] if len(side)==cap else end for side in rows)
    series = []
    for t in range(start,eligible):
        streams = [[(row["input"],row["output"]) for event,row in zip(side,answers,strict=True)
                    if event["tick"]==t] for side,answers in zip(rows,part,strict=True)]
        if not any(streams):
            continue
        a,b = streams
        series.append(dict(index=t,calls=[len(a),len(b)],equal=a==b,
                           same_bag=Counter(a)==Counter(b),unmatched=[sum((Counter(x)-Counter(y)).values())
                                                                   for x,y in ((a,b),(b,a))]))
    return dict(kind=kind,start=start,end=end,counts=[len(left),len(right)],cap=cap,
                ordered_changes=dict(changes),first=first,comparisons=dict(counts),
                distinct_observed_arguments=len(observed),contradictory=contradictory,
                complete_before=eligible,nonempty_complete_ticks=series,
                sources=[sha(canonical(x)) for x in rows])


def analyze(date,data):
    parts = [partition(raw,date) for raw in data]
    return dict(sources=[sha(raw) for raw in data],
                windows=[compare([p[w[0]] for p in parts],w) for w in windows(date)])


def audit(data,observations):
    records = observations["runs"]
    require(set(data)=={r["date"] for r in records.values()}, "unreported date")
    for date,entry in data.items():
        group = [records[key] for key in entry["runs"]]
        require(len(group)==2 and entry["runs"][0].startswith("offline-stock.") and
                entry["runs"][1].startswith("offline-v29cb.") and
                all(x["date"]==date for x in group) and entry["sources"]==[x["source"] for x in group],
                "unmatched order report")
        for p,step,a,j in zip(entry["windows"],windows(date),*(r["windows"] for r in group),strict=True):
            start,stop,kind,cap = step
            # Compare complete observations. "ordered" hashes the selected
            # native replay projections, which omit unused motion inputs.
            require(all([row[t] for t in ("start","end","kind","cap")]==list(step) for row in (p,a,j)) and
                    p["sources"]==[a["records"],j["records"]] and
                    p["counts"]==[a["observed"],j["observed"]]==[a["replayed"],j["replayed"]],
                    "inconsistent windows")
            n = min(p["counts"])
            c = p["comparisons"]
            d = p["ordered_changes"]
            require(c["same_arguments"]==n-d.get("input",0) and
                    c["same_arguments_changed_result"]<=d.get("output",0) and
                    0<=c["identical"]<=c["same_except_layout"]<=c["same_arguments_and_tick"]<=c["same_arguments"]<=n
                    and d.get("unpaired",0)==max(p["counts"])-n, "incorrect accounting")
            require(set(p["first"])==set(d) and all(0<k<=max(p["counts"]) for k in d.values()),
                    "missing first difference")
            last = start-1
            for row in p["nonempty_complete_ticks"]:
                require(last < row["index"] < p["complete_before"] <= stop and
                        row["same_bag"]==(not any(row["unmatched"])) and
                        (not row["equal"] or row["same_bag"]) and
                        row["calls"][0]-row["unmatched"][0]==row["calls"][1]-row["unmatched"][1]>=0,
                        "invalid secondary check")
                last = row["index"]
    return sum(len(r["windows"]) for r in data.values())
