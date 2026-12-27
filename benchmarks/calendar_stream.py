"""Read the old eight-word AI stream and bind it to the independent tick log."""
from hashlib import sha256
import json
from struct import Struct

from .controlled_history import validate, require, digest, day_number

HEADER = Struct("<iIIIBBHH")
COUNTRY = Struct("<8I")
UNTRACKED = Struct("<I")
FIELDS = ("country", "count", "seed", "week", "month", "year", "sync_count", "sync_seed")


def encode(snap, observed):
    """Use only the same stop's three extra words. Keep the native database order."""
    state = snap["state"]
    side = []
    live = []
    for cid, count, seed, synced, sync_seed in snap["controllers"]:
        if count is None:
            side.append(UNTRACKED.pack(cid))
        else:
            live.append(COUNTRY.pack(cid, count, seed, *observed[cid], synced, sync_seed))
    require(len(live) == len(observed), "unknown update counters")
    return HEADER.pack(*(state[k] for k in ("day", "tick", "seed", "count", "ai", "workers")),
                       len(live), len(side)) + b"".join(live+side)


def frames(raw):
    pos = 0
    while pos < len(raw):
        require(pos + HEADER.size <= len(raw), "incomplete header")
        day, tick, seed, count, ai, workers, n, k = HEADER.unpack_from(raw, pos)
        pos += HEADER.size
        end = pos + n*COUNTRY.size
        stop = end + k*UNTRACKED.size
        require(n and stop <= len(raw), "empty or incomplete controller payload")
        live = list(COUNTRY.iter_unpack(raw[pos:end]))
        others = [x for x, in UNTRACKED.iter_unpack(raw[end:stop])]
        pos = stop
        yield (day, tick, seed, count, ai, workers), live, others


def audit(raw, lines, initial):
    """Every ID, counter and seed in the JSON must agree with the binary payload."""
    first = day_number(initial["date"])*10 + initial["tick"]
    ticks = individuals = untracked = 0
    low, high = [2**32]*3, [-1]*3
    opening = None
    for (header, live, others), line in zip(frames(raw), lines, strict=True):
        point = json.loads(line)
        state = validate(point)
        require(header == tuple(state[key] for key in ("day","tick","seed","count","ai","workers"))
                and header[:2] == divmod(first+ticks, 10)
                and header[2] == initial["seed"] and header[4:6] == (1, 0)
                and (ticks or header[3] == initial["count"]), "different tick")
        require([row[:3]+row[6:] for row in live] ==
                [tuple(row) for row in point["controllers"] if row[1] is not None]
                and others == [row[0] for row in point["controllers"] if row[1] is None],
                "different country order, RNG or unattached country")
        for row in live:
            for j,x in enumerate(row[3:6]):
                low[j] = min(low[j], x)
                high[j] = max(high[j], x)
        if not ticks:
            opening = digest({str(row[0]): dict(zip(FIELDS[1:],row[1:],strict=True)) for row in live})
        individuals += len(live)
        untracked += len(others)
        ticks += 1
    require(ticks == 3600-initial["tick"], "different coverage")
    return dict(ticks=ticks, controllers=individuals, unattached=untracked,
                opening=opening, sha256=sha256(raw).hexdigest(), low=low, high=high)


def first_difference(left, right):
    from itertools import zip_longest
    for i, (x,y) in enumerate(zip_longest(frames(left), frames(right))):
        if x == y:
            continue
        if x is None or y is None:
            return dict(index=i, field="length")
        phase = dict(index=i, day=x[0][0], tick=x[0][1])
        if x[0] != y[0]:
            return dict(**phase, field="header", observed=[list(x[0]),list(y[0])])
        for position, (a,b) in enumerate(zip_longest(x[1], y[1])):
            if a == b:
                continue
            if a is None or b is None:
                return dict(**phase, field="length", position=position)
            j = next(k for k in range(len(a)) if a[k] != b[k])
            return dict(**phase, field=FIELDS[j], country=a[0], position=position, observed=[a[j],b[j]])
        return dict(**phase, field="unattached", observed=[x[2],y[2]])
    return None
