"""Preserve the ordered error-log comparison and distinguish the three original boundaries."""
from collections import Counter
from hashlib import sha256
from itertools import zip_longest
import re

from .controlled_history import require
from .paired import STAMP

AUDIO = b"[pdx_audio_util.cpp:169]"
SOURCE = re.compile(rb"^\[([a-zA-Z0-9_./-]+:\d+)\]")


def normalize(raw):
    return [STAMP.sub(b"", x) for x in raw.splitlines() if b"Performance run took" not in x]


def fingerprint(lines):
    return dict(lines=len(lines),sha256=sha256(b"\n".join(lines)).hexdigest())


def split(before, after, complete):
    require(complete.startswith(after) and after.startswith(before),"not append-only")
    parts = [normalize(before),normalize(after[len(before):]),normalize(complete[len(after):])]
    require(sum(parts,[]) == normalize(complete), "split inside an error record")
    return parts


def source(line):
    if line is None:
        return "missing"
    m = SOURCE.match(line)
    return "other" if not m else m[1].decode("ascii")


def compare(left,right):
    differences = [(i+1,a,b) for i,(a,b) in enumerate(zip_longest(left,right)) if a!=b]
    def without(records):
        return [line for line in records if not line.startswith(AUDIO)]
    return dict(A=fingerprint(left),J=fingerprint(right), first=differences[0][0] if differences else None,
                last=differences[-1][0] if differences else None, changed=len(differences),
                positions=Counter(source(x)+" / "+source(y) for i,x,y in differences),
                same_contents=Counter(left)==Counter(right), same_non_audio_order=without(left)==without(right),
                audio=[sum(r.startswith(AUDIO) for r in rows) for rows in (left,right)])


def review(histories):
    return {name:compare(a,j) for name,a,j in zip(("setup","annual","closing"),*histories,strict=True)}
