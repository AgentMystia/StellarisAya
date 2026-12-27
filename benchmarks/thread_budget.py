"""Keep the whole-process ticks separate from main-thread and wall occupancy."""
from .controlled_history import require


def summary(rows,start,stop,polls):
    require(0 < start < stop and len(rows)==len(polls)+2, "missing processor records")
    first,last = rows[0],rows[-1]
    key = ("main","ready","slices","user","system")
    require(0 < first["lo"] <= first["hi"] <= start < stop <= last["lo"] <= last["hi"] and
            first["phase"]=="start" and last["phase"]=="stop", "missing CPU boundary")
    prior = 0
    for row in rows:
        require(prior < row["lo"] <= row["hi"] and row["hz"]==first["hz"]>0
                and all(type(row[k]) is int and row[k]>=0 for k in key), "invalid records")
        prior = row["hi"]
    for row,state in zip(rows[1:-1],polls,strict=True):
        require(row["phase"]=="poll" and start <= state["begin"] <= state["end"] <= row["lo"]
                and row["hi"] <= stop, "unattached poll")
    backwards = {k:sum(b[k]<a[k] for a,b in zip(rows,rows[1:])) for k in key}
    diff = {k:last[k]-first[k] for k in key}
    require(diff["main"]>0 and diff["slices"]>0 and all(x>=0 for x in diff.values()),
            "invalid endpoint counter")
    return dict(records=len(rows),span_ns=stop-start,hz=first["hz"],
                start_gap_ns=start-first["lo"],end_gap_ns=last["hi"]-stop,
                max_read_ns=max(row["hi"]-row["lo"] for row in rows),
                backwards=backwards,deltas=diff)


def quota(start,end):
    def fields(raw):
        return {k:int(v) for k,v in (row.split() for row in raw.decode().splitlines())}
    first,last = map(fields,(start,end))
    require(set(first)==set(last) and all(last[k]>=first[k] for k in first), "changed cgroup counters")
    return {k:last[k]-v for k,v in first.items()}
