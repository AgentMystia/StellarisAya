"""Separate recorded player requests, engine choices and ordered effects."""
from hashlib import sha256
import json
import re

from .controlled_history import day_number, require

CHOICE = re.compile(r"Event ([\w.]+) added info about event selection\. "
                    r"selectedOption (\d+), human (-?\d+), playerEventId (\d+)")
WHEN = re.compile(r"^\[\d\d:\d\d:\d\d\]")


def identity(value):
    return sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                             separators=(",",":")).encode()).hexdigest()


def operations(text, start, end):
    rows = []
    last = (day_number(start["date"]),start["tick"])
    stop = (day_number(end["date"]),end["tick"])
    for line in text.splitlines():
        d,t,key = line.split(maxsplit=2)
        when = (int(d),int(t))
        require(last <= when <= stop and 0 <= when[1] <= 9
                and re.fullmatch(r"Return|\(\d+, \d+\)",key), "invalid player operation")
        last = when
        rows.append([*when,key])
    return rows


def inspect(before, after, keys, start, end):
    require(after.startswith(before), "game log rewrite")
    lines = after[len(before):].decode("utf-8", errors="strict").splitlines()
    inputs = operations(keys,start,end)
    choices, decisions, effects, ordered, visible = [], [], [], [], []
    completed = 0
    for line in lines:
        text = WHEN.sub("",line)
        if "Performance run took" in text:
            require(re.search(r"Performance run took [0-9]+(?:\.[0-9]+)?s$",text),
                    "unparsed engine timing")
            completed += 1
            continue
        visible.append(text)
        if "eventcommands.cpp:" in text:
            body = text.partition("]: ")[2]
            match = CHOICE.fullmatch(body)
            require(match and not completed, "unrecognized or late decision")
            choices.append([match[1], int(match[2]), int(match[3]), int(match[4])])
            decisions.append(body)
            ordered.append(["decision",identity(body)])
        if "effect_impl.cpp:" in text:
            body = text.partition("]: ")[2]
            require(body and not completed, "unrecognized or late effect")
            effects.append(body)
            ordered.append(["effect",identity(body)])
    require(completed == 1, "missing or repeated completion")
    return dict(inputs=inputs, decisions=choices, effects=len(effects),
                input_sha256=identity(keys.splitlines()), decision_sha256=identity(decisions),
                effect_sha256=identity(effects), ordered=ordered, game_sha256=identity(visible))
