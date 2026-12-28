"""Bound the work of each completed Motion group with independent angle reads.

Units are executed instructions, their lengths, jumps, divisions, multiplies,
two-result multiplies, XCHG, signed wide divisions and unsigned wide divisions.
No price in nanoseconds is assumed for any of them.
"""
from argparse import ArgumentParser
from hashlib import sha256
import json
from math import isqrt
from pathlib import Path

from benchmarks import band_trig as trig, band_trig_check as fold, trig_routes_check as routes
from patcher import motion_local as product
from . import motion_cost, motion_linked, motion_local as local, motion_review as parent
from .motion_total import add, diff
from .root_flow import require


SITES = "ABCD"
TOP = 2*100453**2
PAIR = (-42, -146, -8, 0, 0, 6, 2, 0, 0)
UNITS = motion_cost.METRICS


def counts(n):
    if n < 2:
        return 0, 0
    old = motion_cost.rounds(n)
    if n < local.LOW:
        return old, old
    y = local.M*n//local.D + local.H
    for j in range(1,old+1):
        z = (y + n//y)//2
        if z >= y:
            require(y == isqrt(n), "wrong terminal point")
            return old,j
        y = z
    raise ValueError("increased iterations", n)


def change(site, wide, active, k, t):
    """Difference per pair of Wave calls plus the optional root."""
    require(site in SITES and 0 <= t <= k and (t == k or active), "iteration inputs")
    if k == 0:
        return PAIR
    # For unmodified nonnegative loops, the choice DIV vs IDIV is fixed
    # by n, since every divisor is <= n. The new loops always take JNS.
    setup = (3,11,3) if site == "D" else (2,9,2)
    ai,ab,aj = setup if active else (0,0,1)
    length = 48 if site == "B" else 44
    return add(PAIR, (ai+13*t-(16-wide)*k, ab+(length-8)*t-length*k,
                      aj+3*t-(3-wide)*k, t-k, 1, 0, 0, t-wide*k, 0))


def bound():
    require(4 < local.LOW < trig.WORD <= TOP < local.HIGH, "seed domains")
    # While d=y-r>0, the next excess e satisfies e<=d//2 and
    # e<=1+d*d//(2*r). For n>=2**32 the second bound tightens quickly.
    lo = isqrt(trig.WORD)
    hi = isqrt(TOP)
    seed = local.M*TOP//local.D + local.H
    errors = [seed-lo]
    while errors[-1]:
        d = errors[-1]
        errors.append(min(d//2,1+d*d//(2*lo)))
    # Before the first comparison that can exit, the old divisor after
    # j updates is at least floor(n/2**(j+1)).
    require(trig.WORD >> 14 > hi and local.LOW >> 1 > isqrt(local.LOW), "round floor")
    maximum = (TOP >> 1).bit_length() + 1
    narrow = max((local.LOW-1)//2, (trig.WORD-1)*local.M//local.D+local.H).bit_length()+1
    cells = {"skip": [(False,False,0,0)],
             "small": [(False,False,k,k) for k in range(1,narrow+1)],
             "narrow": [(False,True,k,t) for k in range(2,maximum+1) for t in range(1,min(k,narrow)+1)],
             "wide": [(True,True,k,t) for k in range(15,maximum+1) for t in range(1,len(errors)+1)]}
    limits = {}
    for name, choices in cells.items():
        rows = [change(site,*p) for site in SITES for p in choices]
        limits[name] = dict(zip(UNITS,map(max,zip(*rows,strict=True)),strict=True))
        r = limits[name]
        require(r["I"] <= -42 and r["B"] <= -146 and r["J"] <= -5 and r["D"] <= 0,
                "work increased",name,r)
    return dict(max_n=TOP, max_root=hi, max_seed=seed, wide_errors=errors,
                max_steps=maximum, narrow_steps=narrow, upper=limits)


def linked(stock, image):
    local.shape(stock,image)
    require(sha256(image).hexdigest()==product.PRODUCT, "wrong product")
    for raw in (stock,image):
        for cosine in (False,True):
            fold.fold(raw,cosine)
        fold.sites(raw)
        routes.inputs_d(raw)
    require(max(abs(trig.quarter(i)) for i in range(trig.QUARTER+1))==100453, "component bound")
    direct = motion_linked.components(stock,image)["direct"]
    before,after = (direct[k]+tuple(direct[k+"_extra"]) for k in ("stock","candidate"))
    require(diff(add(before,before),add(after,after))==PAIR, "wrong helper costs")
    readers = parent.Reader(stock),parent.Reader(image)
    counters = motion_linked.Recorder(stock),motion_linked.Recorder(image)
    for actor,observer in zip(readers,counters,strict=True):
        observer.bind(actor.vm)
    templates = parent.motion_parent.legacy(stock,6,9281)
    results = {}
    for sites,i in (("A",5), ("D",0), ("BC",1)):
        checks = []
        for label,vector in parent.ANGLES.items():
            for observer in counters:
                observer.visits.clear()
            path = parent.compare(*readers,templates[i],vector*len(sites))
            require("".join(k for k in path if k in SITES)==sites, "caller path",path)
            n = trig.pair(*vector)
            k,t = counts(n)
            values = diff(*(observer.counts() for observer in counters))
            expected = add(*(change(site,n>=trig.WORD,n>=local.LOW,k,t) for site in sites))
            require(values==expected, "inconsistent group counts", sites,label,values,expected)
            checks.append((label,n,k,t,values))
        results[sites] = dict(calls=len(checks), trace=sha256(json.dumps(checks).encode()).hexdigest())
    return dict(stock=sha256(stock).hexdigest(), trial=product.PRODUCT, checked=results,
                bounds=bound(), wave_pair=PAIR)


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("stock", type=Path)
    cli.add_argument("trial", type=Path)
    args = cli.parse_args()
    print(json.dumps(linked(args.stock.read_bytes(),args.trial.read_bytes()),indent=1,sort_keys=True))
