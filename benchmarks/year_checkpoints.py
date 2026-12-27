"""Join saves and paused inputs to the actual trace. Do not interpolate a tick."""
import json
import re

from .controlled_history import check_save, day_number, digest, require, validate


def date_key(day):
    year, residual = divmod(day, 360)
    month, date = divmod(residual, 30)
    return f"{year:04d}.{month + 1:02d}.{date + 1:02d}"


def join(saves, responses, lines, year, at_return):
    """Require complete tick coverage elsewhere. Keep every edit between observations."""
    first = year["before"]
    last = year["after"]
    start = validate(first)
    finish = validate(last)
    check_save(first, saves["ayastart"])
    check_save(last, saves["ayaend"])
    require(finish["day"] == start["day"]+360 and finish["tick"] == 0,
            "wrong duration")
    require(validate(at_return)["day"] == finish["day"] and
            at_return["state"]["tick"] == 0, "return boundary")
    origin = start["day"]*10 + start["tick"]
    end = finish["day"]*10
    indices = {}
    for name, data in saves.items():
        pos = day_number(data["date"])*10 + data["tick"]
        require(origin <= pos <= end and 0 <= data["tick"] < 10, "out of bounds save")
        if name not in ("ayastart", "ayaend"):
            require(name == "autosave_" + data["date"], "unexpected autosave key")
        indices.setdefault(pos-origin, []).append(name)
    prompts = {}
    prev = origin
    for (day, tick, action), snap in responses:
        stamp = validate(snap)
        require(stamp["day"] == day and stamp["tick"] == tick and
                prev <= day*10 + tick <= end and
                re.fullmatch(r"Return|\(\d+, \d+\)", action) is not None, "prompt order")
        prev = day*10 + tick
        prompts.setdefault(prev-origin, []).append((action, snap))
    hits = {}
    decisions = []
    def visit(index, point):
        for name in indices.pop(index, []):
            saved = saves[name]
            try:
                check_save(point, saved)
                error = None
            except ValueError as exc:
                error = str(exc)
            hits[name] = dict(index=index, error=error)
        for key, snap in prompts.pop(index, []):
            decisions.append(dict(index=index, key=key, when_paused=digest(snap),
                                  same_at_entry=snap == point))
    total = 0
    for index, line in enumerate(lines):
        if index in indices or index in prompts:
            point = json.loads(line)
            require(divmod(index+origin, 10) == (point["state"]["day"],point["state"]["tick"]),
                    "wrong anchor")
            visit(index,point)
        total += 1
    require(total == end-origin, "incomplete trace")
    visit(total, at_return)
    require(not indices and not prompts, "missing anchors")
    return dict(saves=hits, responses=decisions, stable_after_return=at_return == last)


def responses(record, operations, snapshots, interval):
    """Pair each physical input with the independent paused-state snapshot and date label."""
    found = []
    last = interval[0]
    active = None
    for row in record:
        action = row["action"]
        require(last <= row["ns"] <= interval[1], "observation time")
        last = row["ns"]
        if action == "inspect":
            require(active is None or active < row["i"], "prompt numbering")
            active = row["i"]
        elif action == "respond":
            require(active == row["i"] and active in snapshots, "prompt identity")
            d,t = row["stamp"]
            require("paused" in row["label"].lower() and date_key(d) in row["label"],
                    "prompt date")
            found.append(([d, t, row["key"]], snapshots[active]))
            active = None
        else:
            require(action in ("end","unconfirmed","close console"), "unexpected event driver action")
    require([x[0] for x in found] == operations and len(found) == len(snapshots),
            "response list differs from input log")
    return found
