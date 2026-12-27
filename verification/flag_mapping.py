"""Look for a single consistent renaming in the already bounded, ordered windows."""
from collections import Counter, defaultdict
from itertools import zip_longest

from .call_order import FIELDS
from .change_scope import require
from .observed_calls import FIRST, partition
from .stock_closure import canonical, sha

SENTINEL = 65535
DATE = "2311.01.01"


def equivalent(a,b):
    if a is None or b is None:
        return "missing"
    if any(a[k]!=b[k] for k in FIELDS["flag"]["position"]):
        return "position"
    if any((k in a)!=(k in b) or a.get(k)!=b.get(k)
           for k in FIELDS["flag"]["input"] if k not in ("items","key")):
        return "context"
    return "identical" if a["items"]==b["items"] and a["key"]==b["key"] else "words"


def pairs(a,b):
    require(a["size"]==len(a["items"]) and b["size"]==len(b["items"]),"incomplete flag table")
    yield (-1,a["key"],b["key"])
    for i,(x,y) in enumerate(zip(a["items"],b["items"],strict=True)):
        yield i,x,y


def fit(groups):
    """Check both directions. Conflicts render the entire relation unusable."""
    forward,back = {SENTINEL:SENTINEL},{SENTINEL:SENTINEL}
    first = None
    stats, scope = Counter(),defaultdict(Counter)
    keys = [set(),set()]
    for index,rows in groups:
        for n,(a,b) in enumerate(rows):
            category = equivalent(a,b)
            stats[category] += 1
            if category not in ("identical","words"):
                continue
            keys[0].add(a["key"])
            keys[1].add(b["key"])
            for i,x,y in pairs(a,b):
                require(type(x) is type(y) is int and 0<=min(x,y)<=max(x,y)<=SENTINEL,"non-word")
                stats["constraints"] += 1
                ok = (forward.setdefault(x,y)==y,back.setdefault(y,x)==x)
                if not all(ok):
                    stats["conflicts"] += 1
                    if first is None:
                        first = dict(start=index,ordinal=n,position=i,forward=ok[0],reverse=ok[1])
                if x!=y:
                    stats["keys" if i<0 else "cells"] += 1
                    scope[(x,y)][(a.get("country"),i)] += 1
    total = sum(stats[k] for k in ("missing","position","context","words","identical"))
    covered = stats["words"]+stats["identical"]
    valid = first is None
    info = dict(total=total,covered=covered,full=valid and total==covered and total>0,compatible=valid,
                stats=dict(stats),first=first,edges=len(scope),
                changed_query_values=[len(keys[z]&{p[z] for p in scope}) for z in (0,1)],
                changed_contexts=sum(len(items) for items in scope.values()),
                repeated_across_contexts=sum(len(items)>1 for items in scope.values()),
                fixed=sum(x==y for x,y in forward.items()) if valid else None,
                partial_sha256=sha(canonical(sorted(forward.items()))) if valid else None)
    return info,forward if valid else None


def validate(groups,trained):
    """Keep first two segments fixed, even if unseen words cause a collision."""
    if trained is None:
        return None
    stats = Counter()
    seen = dict((v,k) for k,v in trained.items())
    first = None
    for start,rows in groups:
        for n,(a,b) in enumerate(rows):
            cat = equivalent(a,b)
            if cat not in ("identical","words"):
                stats[cat] += 1
                continue
            ok = True
            for i,x,y in pairs(a,b):
                value = trained.get(x,x)
                good = value==y and seen.setdefault(value,x)==x
                if not good and first is None:
                    first = dict(start=start,ordinal=n,position=i)
                ok = ok and good
            stats["accepted" if ok else "failed"] += 1
    return dict(stats=dict(stats),first=first,full=bool(stats) and set(stats)=={"accepted"})


def extract(date,raw):
    left,right = [partition(buf,date) for buf in raw]
    return [(w,list(zip_longest(left[w],right[w]))) for w in FIRST[date]]


def analyze(date,raw):
    groups = extract(date,raw)
    prefix,train = fit(groups[:2])
    total,_ = fit(groups)
    return dict(sources=[sha(v) for v in raw],segments=[fit([g])[0] for g in groups],
                prefix=prefix,test=validate(groups[2:],train if prefix["full"] else None),
                combined=total)


def proof():
    """One step for an arbitrary index. The base case has cursor zero and no hit."""
    from .fixed_predicates import Solver,extract
    # Use two fresh images of the 16-bit operands. Equal inputs have the
    # same image. A single noncollision covers the two operands of this step.
    a,b,x,y = [extract("x",16,i*16) for i in range(4)]
    n,i = extract("y",32),extract("y",32,32)
    eq,renamed = f"(= {a} {b})",f"(= {x} {y})"
    def step(cond):
        return f"(ite {cond} {i} (bvadd {i} #x00000001))"
    delta = f"(or (distinct {eq} {renamed}) (distinct {step(eq)} {step(renamed)}))"
    valid = f"(and (bvult {i} {n}) (=> {eq} {renamed}))"
    tests = {
        "single":(f"(and {valid} (=> {renamed} {eq}) {delta})","unsat"),
        "collision":(f"(and {valid} {renamed} (not {eq}) {delta})","sat"),
        "only_table":(f"(and {valid} {eq} {renamed} (distinct {a} {y}))","sat")
    }
    solver = Solver()
    try:
        results = {}
        for label,(expr,expected) in tests.items():
            result = solver.result(expr)
            require(result==expected,"unexpected renaming proof")
            results[label] = [result,sha(expr.encode())]
        return results
    finally:
        solver.close()


def distinguish(stock,product,groups):
    """Change only the query. Record each exact scan once per table per image."""
    from . import country_regression as quick
    tested = [set(row[z]["key"] for row in groups[0][1]) for z in (0,1)]
    for n,(a,b) in enumerate(groups[0][1]):
        if equivalent(a,b)!="words" or not a["literal"]:
            continue
        for i,x,y in pairs(a,b):
            if i<0 or x==y or {x,y} & (tested[0]|tested[1]):
                continue
            rows = []
            cases = []
            for key in (x,y):
                expected = []
                for table in (a,b):
                    words = tuple(table["items"])
                    idx = words.index(key) if key in words else -1
                    expected.append(idx)
                    cases.append(quick.Case(str(len(cases)),len(words),words,table["offset"],key,expected=idx))
                rows.append(expected)
            if not all(u!=v for u,v in rows):
                continue
            references = quick.oracle(stock,cases)
            result = quick.evaluate(product,product,references)
            require(not result["counterexamples"] and result["evaluated"]["stable"]==4,
                    "different result on the same input")
            return dict(start=groups[0][0],ordinal=n,cell=i,length=a["size"],observed=[a["observed"],b["observed"]],
                        lookup=rows,executions=2*len(cases),same_input=True)
    raise ValueError("no distinguishing pair")
