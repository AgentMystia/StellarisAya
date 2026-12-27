"""Audit Linux 4.6.2 observations without launching the game or trusting a pass flag.

JSON lines describe the entry to a tick, in simulation order. A controller row
contains country id, private count and seed, synchronized count and seed. The
check deliberately does not equate a checkpoint with the preceding history.
"""
from hashlib import sha256
from itertools import zip_longest
import json
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return sha256(raw).hexdigest()


def day_number(date):
    year, month, day = map(int, date.split("."))
    require(1 <= month <= 12 and 1 <= day <= 30, "invalid game date")
    return 360 * year + 30 * (month - 1) + day - 1


def validate(row):
    require(set(row) == {"state", "controllers"}, "incomplete observation")
    state = row["state"]
    require(set(state) == {"day", "tick", "seed", "count", "ai", "workers"}
            and all(type(x) is int and 0 <= x < 2**32 for x in state.values())
            and 0 <= state["tick"] < 10, "invalid state")
    require(state["ai"] == 1 and state["workers"] in (0, 1), "invalid options")
    ids = []
    for ctrl in row["controllers"]:
        require(len(ctrl) == 5 and type(ctrl[0]) is int and 0 <= ctrl[0] < 2**32, "invalid identity")
        require(ctrl[1:] == [None] * 4 or
                all(type(x) is int and 0 <= x < 2**32 for x in ctrl[1:]), "invalid stream")
        ids.append(ctrl[0] & 0xffffff)
    require(ids and ids == sorted(set(ids)), "missing, duplicate or unordered country slots")
    return state


def check_save(row, save):
    """Compare both ordered sets of serialized (seed, count) against live values."""
    state = validate(row)
    saved = dict(day=day_number(save["date"]), **{k: save[k] for k in ("tick", "seed", "count")})
    require(all(state[k] == v for k, v in saved.items()), "global checkpoint mismatch")
    attached = [x for x in row["controllers"] if x[1] is not None]
    require(len(attached) == save["controllers"] == save["private"], "controller count mismatch")
    for key, offset in (("private_sha256", 1), ("synced_sha256", 3)):
        require(digest([[x[offset+1], x[offset]] for x in attached]) == save[key],
                "controller mismatch at " + key)


def audit(lines, initial, final):
    state = validate(initial)
    end = validate(final)
    for key in ("seed", "ai", "workers"):
        require(state[key] == end[key], "inconsistent " + key)
    require(state["workers"] == 0, "task threads running")
    require(end["day"] == state["day"] + 360 and end["tick"] == 0, "wrong anniversary")
    expected = 3600 - state["tick"]
    h = sha256()
    ticks = controllers = detached = 0
    for index, raw in enumerate(lines):
        h.update(raw)
        snap = json.loads(raw)
        current = validate(snap)
        when = divmod(state["day"] * 10 + state["tick"] + index, 10)
        require((current["day"], current["tick"]) == when, f"missing or reordered tick {index}")
        require(all(current[k] == state[k] for k in ("seed", "ai", "workers")),
                f"option or seed drift at tick {index}")
        if not index:
            require(snap == initial, "first snapshot differs from the paused state")
        for ctrl in snap["controllers"]:
            if ctrl[1] is None:
                detached += 1
            else:
                controllers += 1
        ticks += 1
    require(ticks == expected, f"incomplete year, observed {ticks}, expected {expected}")
    return dict(ticks=ticks, controllers=controllers, unattached=detached, sha256=h.hexdigest())


def first_difference(left, right):
    """Report the first mismatch, even if the last tick later converges."""
    for index, (a, b) in enumerate(zip_longest(left, right)):
        if a == b:
            continue
        if a is None or b is None:
            return dict(index=index, field="length")
        a, b = json.loads(a), json.loads(b)
        stamp = dict(index=index, day=a["state"]["day"], tick=a["state"]["tick"])
        for key in ("day", "tick", "seed", "count", "ai", "workers"):
            if a["state"][key] != b["state"][key]:
                return dict(**stamp, field=key, observed=[a["state"][key], b["state"][key]])
        for j, (x, y) in enumerate(zip_longest(a["controllers"], b["controllers"])):
            if x != y:
                return dict(**stamp, field="controller", position=j, observed=[x, y])
        if a != b:
            return dict(**stamp, field="other")
    return None


def audit_decisions(lines):
    from verification.trade_decision import calculate
    pending = None
    choices = []
    for index, raw in enumerate(lines):
        row = json.loads(raw)
        if pending is None:
            require(row["point"] == "time", f"unexpected gate at {index}")
            pending = row
        else:
            require(row["point"] == "gate" and all(row[k] == pending[k] for k in ("day", "tick")),
                    f"unmatched clock at {index}")
            expected = calculate(pending["seconds"], pending["source"], pending["target"],
                                 row["modulus"], row["threshold"])
            require(row["remainder"] == expected["remainder"] and row["passed"] is expected["passed"],
                    f"incorrect comparison at {index}")
            choices.append([pending["day"], pending["tick"], pending["source"], pending["target"],
                            row["modulus"], row["threshold"], row["passed"]])
            pending = None
    require(pending is None, "missing clock consumer")
    return choices


def receipt(folder: Path, start, finish):
    report = json.loads((folder / "sync.json").read_bytes())
    observed = json.loads((folder / "annual.json").read_bytes())
    check_save(observed["before"], start)
    check_save(observed["after"], finish)
    with (folder / "ticks.jsonl").open("rb") as rows:
        verified = audit(rows, observed["before"], report["final"])
    require(verified["sha256"] == report["sha256"] and verified["ticks"] == report["ticks"] and
            verified["controllers"] + verified["unattached"] == report["controllers"],
            "different trace or coverage")
    expected = [d for d in range(day_number(start["date"]), day_number(finish["date"]))
                if d % 30 == 0 and (d != day_number(start["date"]) or start["tick"] <= 1)]
    require([x[0] for x in report["delays"]] == expected and
            all(t == 1 and ns >= 125_000_000 for _, t, ns in report["delays"]), "observer phase")
    trade = (folder / "trade.jsonl").read_bytes()
    require(sha256(trade).hexdigest() == report["trade_sha256"], "different clock trace")
    choices = audit_decisions(trade.splitlines())
    require(len(choices) == report["wall_reads"] == report["decisions"], "decision coverage")
    return dict(**verified, monthly_waits=len(expected), clock_sha256=report["trade_sha256"],
                choice_sha256=digest(choices),
                time_calls=report["wall_reads"], decisions=report["decisions"],
                final_at_return=digest(report["final"]), after_save=digest(observed["after"]))
