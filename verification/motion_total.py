"""Composition relative to the original using only archived paths and integer arithmetic."""
from hashlib import sha256
import json
from math import isqrt
from pathlib import Path

from benchmarks.band_trig import pair
from verification.cost_dominance import Machine, compare, verify
from verification import motion_cost as prior


ROOT = Path(__file__).resolve().parents[1]
FILE = ROOT/"evidence/motion-total.json"
FILES = ("evidence/proof-v25ra.json","evidence/proof-v24k.json",
         "evidence/motion-cost.json","benchmarks/trig_routes_proof.json",
         "verification/signed_all_evidence.json","verification/root_flow.py",
         "patches/inline_small_roots.S","patches/guarded_roots.S",
         "patcher/quadratic_roots.py","patcher/signed_all.py","patcher/direct_root.py",
         "patcher/root_dispatch.py","patcher/root_dispatch_cb.py","patcher/signed_retry.py")
WORD,SIGN,TOP = 1<<32,1<<63,1<<61
SWITCH = (1<<31)*3037000500
UNIT = ("I","B","J","D","M")
ZERO = (0,)*5
SITES = "ABC"


def check(truth,why):
    if not truth:
        raise ValueError(why)


def add(*rows):
    return tuple(map(sum,zip(*rows,strict=True)))


def diff(old,new):
    return tuple(b-a for a,b in zip(old,new,strict=True))


def line(n):
    """name, multiplier, denominator, additive constant before final floor."""
    if n<WORD or (1<<35)<=n<TOP:
        p = 1<<(n.bit_length()//2)
        return ("near" if n<WORD else "power"),1,2*p,p//2
    if n<TOP:
        if n>>32==2:
            return "tangent",175921861,1<<45,50000
        return "linear",1,1<<18,65536
    if n<SWITCH:
        return "upper",1,WORD,1<<30
    return "cap",3037000500,1<<64,1518500250


def counts(n):
    """Nonnegative word. Return class and actual original / Ra division counts."""
    check(0<=n<SIGN,"nonnegative domain")
    if n<2:
        return "skip",0,0
    old = prior.rounds(n)
    if n<32:
        return ("tiny" if n<8 else "exact"),old,0
    kind,m,d,c = line(n)
    y = m*n//d+c
    steps = 0
    while True:
        z = (y+n//y)>>1
        steps += 1
        if z>=y:
            check(y==isqrt(n),"invalid exit")
            return kind,old,steps
        y = z


def stock(site,wide,k):
    j = SITES.index(site)
    return (6+(j==2)+(15 if wide else 16)*k,(19,24,27)[j]+(48 if j==1 else 44)*k,
            2+(2 if wide else 3)*k,k,0)


def trial(site,kind,t):
    """Setup and per-iteration costs from the archived block distances."""
    j = SITES.index(site)
    setup = {
        "tiny":((15,18,20),(46,69,65),(3,7,7),0),
        "exact":((26,24,27),(87,87,94),(8,7,8),1),
        "near":((24,22,25),(82,82,89),(6,5,6),0),
        "linear":((24,21,24),(86,82,89),(9,8,9),0),
        "tangent":((22,19,22),(86,82,89),(7,6,7),1),
        "power":((25,23,26),(87,87,94),(6,5,6),0),
        "upper":((23,21,24),(82,82,89),(10,9,10),0),
        "cap":((25,23,26),(90,90,97),(10,9,10),1)
    }
    ins,size,jumps,mul = setup[kind]
    per = (23 if j==0 else 24) if kind in ("linear","tangent") else 23 if kind=="near" else 25
    return ins[j]+9*t,size[j]+per*t,jumps[j]+t,t,mul


def delta(site,n):
    kind,old,new = counts(n)
    return ZERO if kind=="skip" else diff(stock(site,n>=WORD,old),trial(site,kind,new))


def seed_bound():
    # The same affine support applies on a closed interval. The squared
    # upper error inequality is convex, so its maximum occurs at an endpoint.
    cuts = sorted({1<<k for k in range(5,64)}|{3*WORD,SWITCH})
    lines = []
    for low,end in zip(cuts,cuts[1:]):
        name,m,d,c = line(low)
        check(line(end-1)==line(low) and 4*m*c>=d,"seed support")
        check(all(16*(m*n+c*d)**2<=25*n*d*d for n in (low,end-1)),"seed ratio")
        lines.append([low,end,name,m,d,c])
    scale = 1<<62
    b = (scale+2)//3
    trace = [b]
    while b*3037000499>=scale:
        b = -((-b*b)//(2*(scale+b)))
        trace.append(b)
    check(len(trace)+1==6 and len(prior.lower(256))==10,"uniform rounds")
    return lines,trace


def majorant(deltas):
    """Keep only attainable vectors not dominated by another attainable vector."""
    return {n:d for d,n in deltas.items() if not any(
        e!=d and all(x<=y for x,y in zip(d,e,strict=True)) for e in deltas)}


def local(site):
    # 0..65535 is split into singleton inputs. Bigger n use the global
    # counts and differ only by a possible additional seed multiply.
    values = {}
    for n in range(65536):
        values.setdefault(delta(site,n),n)
    small = majorant(values)
    high = {}
    for n in (65536,WORD,2*WORD,1<<35,TOP,SWITCH):
        kind = line(n)[0]
        bound = diff(stock(site,n>=WORD,10),trial(site,kind,6))
        check(all(x<=y for x,y in zip(bound,delta(site,9),strict=True)),"large-input cover")
        high[kind] = bound
    return dict(maximal={str(n):d for n,d in small.items()},upper=high)


def crosscheck(ra,original):
    paths = ra["paths"]
    check(paths["traces"]==original["traces"] and ra["parent"]==original["candidate"],
          "wrong Ra ancestry")
    for key,row in paths["traces"].items():
        n = int(key)
        if n>=SIGN:
            continue
        kind,k,t = counts(n)
        actual = [trial(s,kind,t)[0] if n>=2 else 4+(s=="C") for s in SITES]
        check(actual==row,f"archived instruction disagreement for {n}: {actual}")
    for site,root in paths["roots"].items():
        a = site=="root_a"
        p = {k:v-root["start"] for k,v in root["positions"].items()}
        sizes = [p["power"],p["wide"]-p["power"],p["other"]-p["wide"],
                 p["cap"]-p["other"],p["linear"]-p["cap"],p["tangent"]-p["linear"],
                 p["middle"]-p["tangent"],p["cached"]-p["middle"],p["low"]-p["cached"],
                 p["near"]-p["low"],p["narrow"]-p["near"],p["terminal"]-p["narrow"],
                 p["exact"]-p["terminal"],p["cold"]-p["exact"]]
        check(sizes==[23,30,30 if a else 36,25,16,12,17,2 if a else 3,33 if a else 35,
                      5,30,12,16 if a else 22,24],"Ra path offsets")
    check(paths["proof"]["parent"]["minimum"]["minimum_divisions"]==33,"signed lower bound")


def kernel(ra,kernel):
    stock_paths = kernel["registers"]["proofs"]["stock"]
    changed = kernel["registers"]["proofs"]["final"]
    check(ra["kernel"]["regions"]==changed,"inherited K paths")
    result = {}
    for site,paths in kernel["registers"]["kernel_saving"].items():
        for address,save in paths.items():
            old,new = stock_paths[site]["cost"][address],changed[site]["cost"][address]
            check(all(old[key]-new[key]==save[key]>=0 for key in save),"K path cost")
            result[site+"/"+address] = (-save["instructions"],-save["bytes"],-save["jumps"],
                                        0,-save["multiplies"])
    return result


def groups(routes,previous):
    results = {}
    for name in ("tick31","tick1801","tick3451","legacy"):
        data = routes["groups"][name]["costs"]
        costs = []
        helpers = 0
        for site in SITES:
            x,y = (data[k][site.lower()] for k in ("stock","v25ra"))
            count = x["calls"]
            check(x["calls"]==y["calls"]==x["high_2"]==y["high_2"] and
                  x["narrow"]==y["wide"]==0,"unexpected sampled path")
            helpers += 2*count
            base = diff(stock(site,True,0),trial(site,"tangent",0))
            steps = diff(stock(site,True,x["wide"]),trial(site,"tangent",y["narrow"]))
            costs.append(tuple(a+(count-1)*b for a,b in zip(steps,base,strict=True)))
        visits = previous["ledger"][name]
        check(helpers+2*data["stock"]["d"].get("calls",0)==visits["wave_visits"],"helper count")
        costs.append(tuple(visits["d_delta"][:5]))
        costs.append(tuple(v*visits["wave_visits"] for v in (-21,-56,-4,0,0)))
        results[name] = dict(calls=visits["calls"],delta_upper=add(*costs))
    return results


def frontier(values):
    return {name:vector for name,vector in values.items() if not any(
        other!=vector and all(x<=y for x,y in zip(vector,other,strict=True))
        for other in values.values())}


def price_certificate(domains):
    # Compare each omitted vector against a nonnegative multiple of a
    # retained real corner (or zero). Componentwise slack proves validity
    # for every nonnegative linear pricing of this five-dimensional model.
    proof = {}
    for name,rows in domains.items():
        tests = ["A/9"] if name=="paired" else ["A/9","B/2","C/2"]
        reductions = {}
        for key,row in rows.items():
            if key in tests:
                continue
            for base,factor in [(None,0)]+[(v,x) for v in tests for x in (1,2)]:
                slack = [factor*x-y for x,y in zip(rows.get(base,ZERO),row,strict=True)]
                if min(slack)>=0:
                    reductions[key] = dict(base=base,factor=factor,slack=slack)
                    break
            else:
                raise ArithmeticError("missing price inequality",name,key)
        proof[name] = dict(tests=tests,implications=reductions)
    return proof


def compose(sites,kernels,previous):
    # The old Wave template has at least 51,80,151 executed bytes past the
    # common prefix. The new cuts consume at most 25,62,95 respectively.
    savings = {"unchanged":0,"large_square":26,"general":18,"direct":56}
    local_rows = {"K/"+k:v for k,v in kernels.items()}
    parent_rows = local_rows.copy()
    waves = {}
    for key,v in previous["deltas"].items():
        name = key.split("/")[1]
        if key.startswith("Wave/"):
            waves[name] = (v[0],-savings[name],*v[2:5])
            local_rows[key] = waves[name]
        elif key.startswith("D/"):
            local_rows[key] = tuple(v[:5])
        else:
            parent_rows[key] = (v[0],v[1]-112,*v[2:5])
    hot = add(waves["direct"],waves["direct"])
    for s,info in sites.items():
        for n,v in info["maximal"].items():
            local_rows[s+"/"+n] = v
            # n=0 in the local model represents both bypass and n=1.
            parent_rows[s+"/"+n] = add(hot,v)
    for n,u,v in ((0,0,-157080),(1,0,-157079),(2,1,-157079),(9,3,-157080)):
        check(pair(u,v)==n,"infeasible folded corner")
    return {"independent":local_rows,"paired":parent_rows}


def machines(rows,prices=None):
    def make(sign):
        events = {}
        for key,vector in rows.items():
            amounts = tuple(max(0,sign*x) for x in vector)
            if prices is not None:
                amounts = (sum(x*y for x,y in zip(amounts,prices,strict=True)),)
            events[key] = ("ready",key,amounts)
        return Machine("ready",UNIT if prices is None else ("weighted",),{"ready":events},
                       checkpoints={"ready":"unit"})
    return make(-1),make(1)


def negative(d):
    """Conservative Ra upper minus stock lower, including fault truncation."""
    check(d>=33,"invalid signed lower bound")
    return diff((15*d-1,44*d-6,2*d+1,d,0),(8*d+28,22*d+116,d+13,d,0))


def build():
    raw = [(ROOT/p).read_bytes() for p in FILES]
    ra,base,previous,routes,original = map(json.loads,raw[:5])
    prior.validate(previous)
    check(ra["candidate"]==routes["images"]["v25ra"] and
          ra["original"]==routes["images"]["stock"]==base["original"],"different base")
    crosscheck(ra,original)
    lines,trace = seed_bound()
    small = {site:local(site) for site in SITES}
    kernels = kernel(ra,base)
    domains = compose(small,kernels,previous)
    prices_proof = price_certificate(domains)
    signed = negative(33)
    check(all(y<=x<=0 for x,y in zip(signed,negative(34),strict=True)),"signed regression")
    proofs = {}
    for name,rows in domains.items():
        prices = {"counts":None,"instruction_only":(1,0,0,0,0),
                  "jump_exception":(1,0,2,0,0),"multiply_13":(1,0,0,0,13),
                  "multiply_54":(1,0,0,0,54),"multiply_55":(1,0,0,0,55)}
        proof = {}
        for label,weights in prices.items():
            a,b = machines(rows,weights)
            certificate = compare(a,b)
            verify(a,b,certificate)
            proof[label] = dict(prices=weights,certificate=certificate)
        proofs[name] = dict(rows=rows,frontier=frontier(rows),examples=proof)
    return dict(sources={f:sha256(x).hexdigest() for f,x in zip(FILES,raw,strict=True)},
                metrics=UNIT,seed_lines=lines,normalized_bound=trace,small=small,
                signed_upper=signed,groups=groups(routes,previous),domains=proofs,
                price_certificate=prices_proof)


if __name__=="__main__":
    import argparse
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--check",action="store_true")
    text = json.dumps(build(),sort_keys=True,indent=1)+"\n"
    if cli.parse_args().check:
        check(FILE.read_text()==text,"changed composition receipt")
    else:
        print(text,end="")
