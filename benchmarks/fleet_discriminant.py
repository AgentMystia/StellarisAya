"""Keep actual route inputs, result coverage and numbered writes distinct."""
from .controlled_history import digest, require
from . import calendar_stream as calendar


def route_events(rows, start, stop, negative, *, system_ids):
    plans = []
    pairs = []
    active = None
    last = start
    for row in rows:
        kind = row["point"]
        if kind in ("slot", "before", "after"):
            continue
        ix = row["index"]
        require(last <= ix < stop, "route window")
        last = ix
        if kind == "plan":
            require(active is None, "unclosed route at next plan")
            plans.append(row)
        elif kind == "call":
            require(active is None and len(row["systems"]) == 2 and
                    type(row["positive"]) is bool and type(row["low"]) is int
                    and 0 <= row["low"] < 256, "route input")
            if row["entry_match"]:
                require(plans and plans[-1]["entry"] and plans[-1]["fleet"] == row["fleet"]
                        and plans[-1]["index"] == ix and row["high_match"], "source accounting")
            if row["high_match"]:
                require(row["positive"] is not negative, "signed route discriminator")
            active = row
        else:
            require(kind == "return" and active is not None and
                    all(active[k] == row[k] for k in ("fleet","index")), "unpaired query")
            require(row.get("system_ids",False) is system_ids, "unverified result encoding")
            # Earlier probes read only a fraction of the bytes in the pointer
            # array. Preserve its element count and never expose those words as IDs.
            path = row["path"]
            require(len(path) <= 65536, "impossible length")
            if system_ids:
                require(all(type(x) is int and 0 <= x < (1<<32) for x in path), "system id")
            pairs.append(dict(call=active, after=row["count"], length=len(path),
                              result=path if system_ids else None))
            active = None
    require(active is None, "route without return")
    return dict(plans=len(plans), plan_sha256=digest(plans), queries=len(pairs),
                entry_matches=sum(p["call"]["entry_match"] is True for p in pairs),
                complete=system_ids, pairs=pairs)


def assignments(rows, ticks, expected_id, saves):
    """Link all successive snapshots of one generation to the individual writes."""
    from verification.fleet_sequence import at
    last = active = None
    seen = []
    requests = []
    for row in rows:
        ix = row["index"]
        kind = row["point"]
        if kind == "slot":
            require(active is None and ix == len(seen) and ticks[ix] == row["count"], "tick alignment")
            require(row["fleet"] is None or row["fleet"] & 0xffffff == expected_id & 0xffffff,
                    "wrong fleet slot")
            if row["fleet"] == expected_id:
                if last is not None:
                    require(last == row["order"], "unexplained order edit")
                last = row["order"]
            else:
                last = None
            seen.append(row)
        elif kind in ("before","after"):
            require(len(seen)-1 == ix and row["fleet"] == seen[-1]["fleet"] == expected_id,
                    "unbound assignment")
            if kind == "before":
                require(active is None and last == row["order"], "wrong initial next order")
                active = row
            else:
                require(active is not None and active["count"] == row["count"] and
                        at(active["order"],0) == (row["assigned"],row["order"]), "retained order")
                requests.append(dict(before=active, after=row))
                last = row["order"]
                active = None
    require(active is None and len(ticks) == len(seen), "incomplete slot history")
    for index,value in saves:
        require(seen[index]["fleet"] == expected_id and seen[index]["order"] == value,
                "save order does not match fleet")
    return dict(records=len(seen), slot_sha256=digest(seen),
                first=next(i for i,row in enumerate(seen) if row["fleet"]==expected_id),
                allocation_count=len(requests), final=last, assignments=requests)


def calendar_delta(left, right):
    """Count the complete difference, including convergence and controller-only edits."""
    differences = []
    ai = 0
    global_count = 0
    first_controller = None
    for i,(a,b) in enumerate(zip(calendar.frames(left),calendar.frames(right),strict=True)):
        if a == b:
            continue
        require(a[0][:3]+a[0][4:] == b[0][:3]+b[0][4:], "not the same calendar")
        if a[1:] != b[1:]:
            ai += 1
            if first_controller is None:
                first_controller = i
        if a[0][3] != b[0][3]:
            global_count += 1
        differences.append([i,a[0][3],b[0][3],a[1:] == b[1:]])
    return dict(total=len(differences), controller=ai, global_count=global_count,
                first_controller=first_controller, digest=digest(differences),
                first=differences[0] if differences else None,
                last=differences[-1] if differences else None)
