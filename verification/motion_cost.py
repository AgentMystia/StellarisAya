"""Offline cost composition of D2 and Wave relative to their unchanged baselines.

The inputs are repository receipts, published Python instruction templates
and the isolated Wave source. No executable, native run, or elapsed-time fit.
"""
import ast
from fractions import Fraction as Q
from hashlib import sha256
import json
from math import isqrt
from pathlib import Path

from benchmarks.band_trig import pair, quarter
from verification.cost_dominance import Machine, compare, verify


ROOT = Path(__file__).resolve().parents[1]
FILE = ROOT/"evidence/motion-cost.json"
LO, HI = 99950**2,100550**2
K = 3037000499
WORD, SIGN, MOD = 1<<32,1<<63,1<<64
# D bytes only. H is a surcharge for a multiply writing both halves.
# S and U are surcharges for signed/unsigned wide divisions.
METRICS = ("I","B","J","D","M","H","X","S","U")
ZERO = (0,)*len(METRICS)
FILES = ("evidence/proof-v27dc.json","evidence/fourth-controls.json",
         "benchmarks/trig_wave_proof.json","benchmarks/trig_fourth2_proof.json",
         "benchmarks/band_trig_check.py","benchmarks/trig_wave.S",
         "benchmarks/band_trig_math.json","patches/fourth_cost.S","benchmarks/band_trig.py")


def check(ok,why):
    if not ok:
        raise ValueError(why)


def rounds(n):
    check(2<=n<SIGN,"positive loop domain")
    y = n>>1
    steps = 0
    while True:
        z = (y+n//y)>>1
        steps += 1
        if z>=y:
            check(y*y<=n<(y+1)**2,"invalid terminal root")
            return steps
        y = z


def lower(root):
    """Conservative lower bound on y_j/r, represented in units of 1/root."""
    a = root*root//2-1
    trace = [a]
    while a>root:
        a = ((a+root*root//a)>>1)-1
        trace.append(a)
    return trace


def upper(root):
    """Bound max(y_j-r-1,0)/r, rounding outwards at every iteration."""
    scale = 1<<62
    b = root*scale//2
    trace = [b]
    while b*root>=scale:
        b = -((-b*b)//(2*(scale+b)))
        trace.append(b)
    return trace


def partition(n):
    check(0<=n<MOD,"D input width")
    if n<2:
        return "tiny",0
    if n>=SIGN:
        return "signed",0
    path = "narrow" if n<WORD else "direct" if LO<=n<HI else "wide"
    return path,rounds(n)


def d_cost(models,path,k):
    obj = models[path]
    def side(name):
        base,step = obj[name]
        v = tuple(a+k*b for a,b in zip(base,step,strict=True))
        old = name=="stock"
        return v+(2*int(path=="direct" and not old),0,0,
                  k if old and path in ("wide","direct") else 0,
                  k if not old and path=="wide" else 0)
    return side("stock"),side("trial")


def _census(tokens):
    op = [s.split()[0] for s in tokens]
    mul = [s for s in tokens if s.split()[0] in ("mul","imul")]
    return (len(tokens),0,sum(k.startswith("j") for k in op),0,len(mul),
            sum("," not in s for s in mul),op.count("xchg"),0,0)


def wave_costs(template,source,wave):
    """Count only the changed prefixes up to their respective common successors."""
    fn = next(f for f in ast.parse(template).body if getattr(f,"name","")=="wave")
    calls = sorted((x for x in ast.walk(fn) if isinstance(x,ast.Call)
                    and isinstance(x.func,ast.Name) and x.func.id=="take"),key=lambda x:x.lineno)
    def text(node):
        return node.values[0].value if isinstance(node,ast.JoinedStr) else node.value
    parts = [[text(x) for x in c.args[3:]] for c in calls]
    check([len(p) for p in parts]==[22,6,2,2,5,2,5,1,20],"stock Wave template")
    large,scale,cube,select,fourth,gate,fifth,jump,_ = parts
    general = large+cube+scale+select
    direct = general+fourth+scale+gate+fifth+scale+jump
    body = source.split("wave:",1)[1].split(".section",1)[0]
    trial = large[:9]+[x.strip() for x in body.splitlines() if x.strip()]
    stops = [i+1 for i,x in enumerate(trial) if x.startswith("ja ")]
    check(stops==[16,25] and len(trial)==36,"Wave path cuts")
    result = {"unchanged":(ZERO,ZERO)}
    for kind,old,end in (("large_square",large,16),("general",general,25),("direct",direct,36)):
        receipt = wave["costs"]["costs"][kind]
        check((len(old),end)==(receipt["stock"],receipt["wave"]),"Wave cost receipt")
        result[kind] = _census(old),_census(trial[:end])
    inner = isqrt((K+1)*100000-1)
    paths = dict(unchanged=MOD-2*K-1,large_square=2*(K-inner),
                 general=2*inner-157080,direct=157081)
    check(paths==wave["arithmetic"]["paths"] and sum(paths.values())==MOD,"Wave partition")
    return result


def _combine(*pairs):
    return tuple(tuple(sum(row) for row in zip(*side,strict=True))
                 for side in zip(*pairs,strict=True))


def delta(pair):
    return tuple(b-a for a,b in zip(*pair,strict=True))


def _ledger(models,wave,parent):
    """Recompute aggregate D costs from visits and iteration totals."""
    visits = dict(wave["parent"],**wave["synthetic"])
    result = {}
    for name,group in parent["groups"].items():
        items = []
        for kind,counts in group["costs"].items():
            if not counts:
                continue
            path = {"small":"tiny","bounded":"direct"}.get(kind,kind)
            times,steps = counts["calls"],counts["steps"]
            base = d_cost(models,path,0)
            total = d_cost(models,path,steps)
            combined = tuple(tuple(x+(times-1)*b for x,b in zip(vec,fix,strict=True))
                             for vec,fix in zip(total,base,strict=True))
            check((combined[0][0],combined[1][0])==(counts["original"],counts["second"]),
                  "D aggregate disagrees with receipt")
            items.append(combined)
        d = _combine(*items) if items else (ZERO,ZERO)
        line = dict(calls=group["calls"],d_instructions=[s[0] for s in d],d_delta=delta(d))
        if name in visits:
            v = visits[name]
            check(v["calls"]==group["calls"] and v["instructions_saved"]==21*v["helpers"],
                  "Wave parent totals")
            line.update(wave_visits=v["helpers"],combined_instruction_delta=delta(d)[0]-v["instructions_saved"])
        result[name] = line
    return result


def inputs():
    data = [(ROOT/f).read_bytes() for f in FILES]
    d,controls,wave,parent = map(json.loads,data[:4])
    band = json.loads(data[6])
    check(d["version"]=="v27dc" and d["stock"]==parent["images"]["stock"]
          and d["product"]==controls["images"][-1]==parent["images"]["v27dc"]
          and wave["original"]=={k:parent["images"][k] for k in ("stock","v25ra")}
          and wave["block"]==parent["wave"] and sha256(data[5]).hexdigest()==wave["source"],
          "inconsistent product identities")
    check(d["changed"]["queries"]==controls["baseline"],"D control baseline")
    for item,count in ((d["changed"],9),(d["arithmetic"],4),(wave["symbolic"],6)):
        check(len(item["queries"])==count and
              all(q["status"]=="unsat" for q in item["queries"].values()),"uncertified path")
    check(len(parent["negative"])==4 and all(pair(*item["inputs"])==item["n"]
          for item in parent["negative"].values()),"parent angle controls")
    check(all(c["check"]["status"]=="sat" for c in controls["controls"].values())
          and len(controls["controls"])==7,"D controls")
    check(all(x["solver"]["status"]=="sat" for x in wave["controls"].values())
          and len(wave["controls"])==7,"Wave controls")
    check((d["interval"]["bound"]["low"],d["interval"]["bound"]["stop"])==(LO,HI)
          and d["costs"]["dimensions"]==["instructions","bytes","branches","divisions"]
          and d["costs"]["extra_multiply_by_path"]=={"direct":2},"D cost fields")
    multiply = [x.strip() for x in data[7].decode().splitlines() if x.strip().startswith("imul ")]
    check(len(multiply)==2 and all("," in x for x in multiply),"D product classes")
    models = d["costs"]["models"]
    for key,record in d["costs"]["examples"].items():
        path,k = partition(int(key))
        values = d_cost(models,path,k)
        check(delta(values)[:4]==tuple(b-a for a,b in zip(record["stock"],record["trial"],strict=True)),
              "D example delta")
    w = wave_costs(data[4],data[5].decode(),wave)
    limit = max(abs(quarter(x)) for x in range(157081))
    check(limit==band["independent"]["component_max"]==100453,"component maximum")
    bounds = dict(low={str(r):lower(r) for r in (65536,99950)},
                  high={str(r):upper(r) for r in (65535,100549,isqrt(2*limit**2),K)})
    check([len(x) for x in bounds["low"].values()]==[19,20]
          and [len(x)+1 for x in bounds["high"].values()]==[20,21,21,36],"round bounds")
    points = dict(tiny=1,narrow_low=2,narrow_high=WORD-1,wide_low=WORD,
                  wide_high=SIGN-1,direct_low=LO,direct_high=HI-2,signed=SIGN)
    endpoints = {}
    cases = {}
    for name,n in points.items():
        path,k = partition(n)
        cases["D/"+name] = d_cost(models,path,k)
        endpoints[name] = dict(n=n,path=path,k=k)
    check([x["k"] for x in endpoints.values()]==[0,1,20,19,36,20,21,0],"D endpoints")
    for name,values in w.items():
        cases["Wave/"+name] = values
    # All physically folded Wave arguments are in [0,157080].
    two = _combine(w["direct"],w["direct"])
    angles = dict(bypass=(0,-157080),tiny=(0,-157079),narrow_low=(1,-157079),
                  narrow_high=(69424,-142845),
                  direct_low=(0,0),direct_high=(5726,-2157),
                  wide_low=(71463,-157080),wide_high=(157080,0))
    parent_inputs = {}
    for name,(u,v) in angles.items():
        n = pair(u,v)
        path,k = partition(n)
        parent_inputs[name] = dict(inputs=[u,v],n=n,path=path if n else "bypass",k=k)
        cases["Motion/"+name] = _combine(two,d_cost(models,path,k)) if n else two
    check([x["k"] for x in parent_inputs.values()]==[0,0,1,20,20,21,19,21],"Motion endpoints")
    facts = dict(sources={f:sha256(raw).hexdigest() for f,raw in zip(FILES,data,strict=True)},
                 bounds=bounds,d_inputs=endpoints,motion_inputs=parent_inputs,
                 wave_inputs=dict(direct=0,general=-1,large_square=17426992,unchanged=K+1),
                 ledger=_ledger(models,wave,parent),metrics=METRICS,
                 deltas={name:delta(value) for name,value in cases.items()})
    return cases,facts


def select(cases,scope):
    names = {"D2":("D/",),"Wave":("Wave/",),"mixed":("D/","Wave/"),"Motion":("Motion/",)}
    check(scope in names,"invalid invocation scope")
    return {k:v for k,v in cases.items() if k.startswith(names[scope])}


def weights(values):
    check(set(values)<=set(METRICS) and all(type(v) in (int,Q,str) for v in values.values()),
          "exact named prices required")
    prices = tuple(Q(values.get(k,0)) for k in METRICS)
    check(min(prices)>=0,"negative price")
    return prices


def _price(row,prices):
    return sum((x*q for x,q in zip(row,prices,strict=True)),Q())


def machines(cases,scope,prices=None):
    """Every edge is one completed cost class. Identical code cancels."""
    chosen = select(cases,scope)
    metric = METRICS if prices is None else ("cost",)
    def machine(side):
        actions = {}
        for key,values in chosen.items():
            row = values[side]
            costs = row if prices is None else (_price(row,weights(prices)),)
            actions[key] = ("ready",("completed",key),costs)
        return Machine("ready",metric,{"ready":actions},checkpoints={"ready":"call"})
    return machine(0),machine(1)


def margins(scope,prices):
    """Per-generator savings. Sign and scale correspond to actual invocations."""
    i,b,j,d,m,h,x,s,u = weights(prices)
    hot = 21*i+4*j-3*h-x
    cold = 6*i+j-h
    band = 275*i+788*b+37*j+20*(d+s)-2*m
    def wide(k):
        return (6*k-8)*i+(19*k-38)*b+(k-4)*j-k*(u-s)
    return select({"D/direct_low":band,"D/wide_low":wide(19),
                   "Wave/direct":hot,"Wave/large_square":cold,
                   "Motion/bypass":2*hot,"Motion/direct_low":band+2*hot,
                   "Motion/wide_low":wide(19)+2*hot,"Motion/wide_high":wide(21)+2*hot},scope)


def permitted(scope,prices):
    """Necessary and sufficient half-spaces for arbitrary mixtures, including ties."""
    return min(margins(scope,prices).values())>=0


def reduce_prices(cases,scope):
    """Exact integer implications for every omitted endpoint, for all prices >= 0."""
    rows = {key:delta(value) for key,value in select(cases,scope).items()}
    tests = {"D/direct_low","D/wide_low","Wave/direct","Wave/large_square",
             "Motion/bypass","Motion/direct_low","Motion/wide_low","Motion/wide_high"} & rows.keys()
    for i,metric in enumerate(METRICS):
        check(margins(scope,{metric:1})=={key:-rows[key][i] for key in tests},
              "price formula differs on a basis vector")
    weaker = {
        "D/wide_high":("D/wide_low",36,19),
        "D/direct_high":("D/direct_low",1,1),
        "Wave/general":("Wave/large_square",1,1),
        "Motion/direct_high":("Motion/direct_low",1,1),
        "Motion/narrow_low":("Motion/bypass",1,1),
        "Motion/narrow_high":("Motion/bypass",1,1),
        "Motion/tiny":("Motion/bypass",1,1)
    }
    proofs = {}
    for name,d in rows.items():
        if name in tests:
            continue
        base,num,den = weaker.get(name,(None,0,1))
        check(base is None or base in tests,"missing price constraint")
        slack = [num*x-den*y for x,y in zip(rows.get(base,ZERO),d,strict=True)]
        check(min(slack)>=0,"price inequality not implied")
        proofs[name] = dict(base=base,numerator=num,denominator=den,slack=slack)
    return dict(tests=sorted(tests),implications=proofs)


def examples():
    return {
        "D2":("D2",None),"Wave":("Wave",None),"mixed":("mixed",None),"Motion":("Motion",None),
        "band_tie":("mixed",dict(I=2,M=275)),
        "band_over":("mixed",dict(I=2,M=276)),
        "cold_over":("Wave",dict(I=1,H=7)),
        "folded_safe":("Motion",dict(I=1,H=7)),
        "parent_tie":("Motion",dict(I=2,M=317)),
        "parent_over":("Motion",dict(I=2,M=318)),
        "last_wide":("Motion",dict(I=1,U="77/10")),
        "first_wide":("Motion",dict(I=1,X=21,U="28/5"))
    }


def build():
    cases,facts = inputs()
    certificates = {}
    for name,(scope,prices) in examples().items():
        a,b = machines(cases,scope,prices)
        proof = compare(a,b)
        verify(a,b,proof)
        if prices is not None:
            check(permitted(scope,prices)==(proof["verdict"]!="regression"),"price condition")
        certificates[name] = dict(scope=scope,prices=prices,proof=proof)
    reductions = {scope:reduce_prices(cases,scope) for scope in ("D2","Wave","mixed","Motion")}
    return dict(facts,price_constraints=reductions,certificates=certificates)


def validate(receipt):
    """Check a supplied receipt without searching for potentials or generating implications."""
    cases,facts = inputs()
    check(receipt.keys()==facts.keys()|{"price_constraints","certificates"} and
          json.loads(json.dumps({k:receipt[k] for k in facts}))==json.loads(json.dumps(facts)),
          "changed motion facts")
    constraints = receipt["price_constraints"]
    check(set(constraints)=={"D2","Wave","mixed","Motion"},"incomplete scopes")
    for scope,certificate in constraints.items():
        rows = {key:delta(value) for key,value in select(cases,scope).items()}
        tests = certificate["tests"]
        check(tests==sorted(margins(scope,{})),"incorrect set of retained tests")
        for i,key in enumerate(METRICS):
            check(margins(scope,{key:1})=={t:-rows[t][i] for t in tests},"wrong price coefficient")
        implications = certificate["implications"]
        check(implications.keys()==rows.keys()-set(tests),"missing endpoint")
        for key,data in implications.items():
            base,n,d = data["base"],data["numerator"],data["denominator"]
            check(type(n) is int and type(d) is int and d>0 and n>=0 and
                  ((base is None and n==0) or base in tests),"invalid implication")
            slack = data["slack"]
            check(len(slack)==len(METRICS) and all(type(x) is int and x>=0 for x in slack),
                  "invalid price slack")
            check(all(d*y+s==n*x for x,y,s in zip(rows.get(base,ZERO),rows[key],slack,strict=True)),
                  "wrong price implication")
    proofs = receipt["certificates"]
    check(proofs.keys()==examples().keys(),"incomplete cost certificates")
    for key,(scope,prices) in examples().items():
        saved = proofs[key]
        check((saved["scope"],saved["prices"])==(scope,prices),"wrong price example")
        verify(*machines(cases,scope,prices),saved["proof"])
    return True


if __name__=="__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    args = parser.parse_args()
    if args.check:
        validate(json.loads(FILE.read_bytes()))
    else:
        print(json.dumps(build(),sort_keys=True,ensure_ascii=False,indent=1))
