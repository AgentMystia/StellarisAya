"""Stream complete parent results for full periods, including the signed wrap interval."""
from argparse import ArgumentParser
from collections import Counter
from contextlib import ExitStack
from functools import lru_cache
from hashlib import sha256
import json
from math import isqrt
from pathlib import Path
from struct import pack, unpack
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch

from benchmarks import band_trig, motion_parent as native
from patcher import ORIGINAL, motion_local
from . import motion_parent, motion_replay as values
from .root_flow import require


DRIVER = Path(__file__).resolve().with_suffix(".cpp")
BOUND = 314200


def ranges():
    yield "D", 0, 9, -BOUND, 2*BOUND+1
    yield "A", 5, 17, -BOUND, 2*BOUND+1
    for index in (1,6,14,19):
        yield f"B{index}", index, 8, 0, band_trig.PERIOD
        yield f"wrap{index}", index, 8, band_trig.FIRST_WRAP, band_trig.QUARTER


def stable_divisions():
    """Exact division counts for *all* 64-bit angles when the two reads agree.

    Only the folded trigonometric arguments are periodic. Do not use this
    reduction to infer periodicity of the entire parent or of an external input.
    """
    from .motion_exact import signed_count
    from .motion_local import M,D,H,LOW,HIGH

    def steps(n, y):
        for k in range(1,65):
            s = y + n//y
            if s//2 >= y:
                require(y == isqrt(n), "wrong terminal integer root", n)
                return k
            y = s//2
        raise ValueError("failed to terminate", n)

    @lru_cache(maxsize=65536)
    def pair(n):
        require(LOW <= n <= HIGH, "unexpected fallback for a stable angle", n)
        return steps(n,n//2), steps(n,M*n//D + H)

    p,q,split = band_trig.PERIOD,band_trig.QUARTER,band_trig.FIRST_WRAP
    squares = [band_trig.first(i)**2 for i in range(p)]
    counts = Counter()
    witnesses = {}
    for base, length in ((0,p),(split,q)):
        for angle in range(base,base+length):
            n = squares[angle%p]+squares[band_trig.signed(angle+q)%p]
            old,new = pair(n)
            weight = 1 if base else signed_count(angle,p,-(1<<63),split)
            require(weight>0 and new<old, "iteration count",angle,n)
            key = f"{old}/{new}"
            counts[key] += weight
            if key not in witnesses:
                require(n == band_trig.pair(angle,angle), "period mismatch")
                witnesses[key] = dict(angle=angle,n=n)
    require(sum(counts.values())==1<<64, "uncovered stable word")
    return dict(words=dict(counts),witnesses=witnesses)


def compare(programs, case, field, first, count):
    spec = values.INPUT.pack(*values.decode(case))+pack("<3Q",field,first & values.MASK,count)
    result = sha256()
    width = values.OUTPUT.size
    with ExitStack() as stack:
        children = [stack.enter_context(subprocess.Popen([p], stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE)) for p in programs]
        try:
            for child in children:
                child.stdin.write(spec)
                child.stdin.close()
            for i in range(0,count,1024):
                length = width*min(1024,count-i)
                a, b = (p.stdout.read(length) for p in children)
                require(len(a)==len(b)==length, "missing parent results", first+i)
                if a != b:
                    row = next(j for j,(x,y) in enumerate(zip(a,b,strict=True)) if x!=y)//width
                    raise ValueError("parent difference", first+i+row,
                                     values.OUTPUT.unpack_from(a,row*width), values.OUTPUT.unpack_from(b,row*width))
                result.update(a)
            for child in children:
                require(not child.stdout.read(1) and child.wait(timeout=10)==0, "parent failed")
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
    return dict(field=field, first=first, count=count, stimulus=native.sha(spec), outputs=result.hexdigest())


def audit(stock, trial):
    cases = motion_parent.legacy(stock.read_bytes(), 20, 9281)
    require([cases[i]["route"] for i in (0,5,1,6,14,19)] == ["other","a","bc","bc","bc","bc"],
            "different parent templates")
    with TemporaryDirectory() as tmp, patch.object(native,"NATIVE",DRIVER):
        work = Path(tmp)
        programs = {}
        for k,path,identity in (("stock",stock,ORIGINAL), ("trial",trial,motion_local.PRODUCT)):
            info = native.compile_fixture(work/k, path, {})
            require(info["image_sha256"] == identity, "different ELF", k)
            programs[k] = info
        require(programs["stock"]["runner_sha256"] == programs["trial"]["runner_sha256"],
                "different runner")
        paths = [work/k/"motion" for k in programs]
        checked = [subprocess.run([p,"callers"],check=True,stdout=subprocess.PIPE).stdout for p in paths]
        require(checked[0]==checked[1], "different tangent branch")
        zero,positive,negative = unpack("<3Q",checked[0])
        require(min(zero,positive,negative)>0 and zero+positive+negative==4*band_trig.PERIOD,
                "incomplete helper calls")
        rows = {label:compare(paths,cases[index],field,first,count)
                for label,index,field,first,count in ranges()}
    return dict(programs=programs, cases=rows, total=sum(r["count"] for r in rows.values()),
                callers=dict(sites=6,inputs=4*band_trig.PERIOD,quarter=band_trig.QUARTER+1,
                             zero=zero,positive=positive,negative=negative),
                stable=stable_divisions())


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("stock", type=Path)
    p.add_argument("trial", type=Path)
    args = p.parse_args()
    print(json.dumps(audit(args.stock, args.trial), indent=1, sort_keys=True))
