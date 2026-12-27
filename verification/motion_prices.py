"""Irredundant nonnegative price tests for M's reachable component-pair classes."""
from argparse import ArgumentParser
from itertools import combinations_with_replacement
import json

from . import motion_cost as prior,motion_total as total,motion_exact as exact
from .root_flow import require


READ=exact.read
OUT=exact.HERE/"motion-prices.json"
METRICS=prior.METRICS
ZERO=(0,)*9
ONE="Wave"
TWO="A/0"
B,C,A="B/2","C/2","A/9"
SHORT,LONG="Motion/wide_low","Motion/wide_high"
D="D/20/2/direct"
D20,D21="D/20/2/wide","D/21/2/wide"
STABLE="A/20/2/direct"
WRAPPED="A/20/3/wide"


def fee(**terms):
    require(terms.keys()<=set(METRICS),"price name")
    return tuple(terms.get(k,0) for k in METRICS)


def value(vector,prices):
    require(len(prices)==9 and all(type(x) is int and x>=0 for x in prices),"nonnegative integer prices")
    return sum(x*y for x,y in zip(vector,prices,strict=True))


def weighted(rows,counts):
    return tuple(sum(rows[k][i]*v for k,v in counts.items()) for i in range(9))


def imply(rows,basis):
    """Find certificates with half-integer coefficients, check with integers."""
    terms=[(None,0)]+[(k,n) for k in basis for n in (1,2,4)]
    combinations=[]
    for (x,i),(y,j) in combinations_with_replacement(terms,2):
        if x==y and i and j:
            continue
        coeff={k:v for k,v in ((x,i),(y,j)) if v}
        combinations.append((coeff,weighted(rows,coeff)))
    reductions={}
    for name,prices in rows.items():
        if name in basis:
            continue
        for coeff,vec in combinations:
            slack=[v-2*p for p,v in zip(prices,vec,strict=True)]
            if min(slack)>=0:
                reductions[name]=dict(twice=coeff,slack=slack)
                break
        else:
            raise ValueError("no implication",name,prices,basis)
    return reductions


def verify(rows,proof):
    """All inequalities use candidate minus stock. A positive price difference violates one."""
    tests=proof["tests"]
    others=proof["implications"]
    require(set(tests).isdisjoint(others) and tests.keys()|others.keys()==rows.keys(),"price cover")
    require(all(len(v)==len(METRICS) and all(type(c) is int for c in v) for v in rows.values()),"cost width")
    for name,item in tests.items():
        charges={k:value(rows[k],item["prices"]) for k in tests}
        require(charges[name]==item["excess"]>0 and {k for k,v in charges.items() if v>0}=={name},
                "redundant or false counterexample",name,charges)
    for name,item in others.items():
        coefficients=item["twice"]
        require(coefficients.keys()<=tests.keys() and all(type(x) is int and x>0 for x in coefficients.values()),
                "inadmissible coefficient")
        actual=weighted(rows,coefficients)
        require(all(type(n) is int and n>=0 for n in item["slack"]) and
                all(2*x+s==y for x,y,s in zip(rows[name],actual,item["slack"],strict=True)),
                "failed domination",name)


def stage(rows,tests):
    answer=dict(tests={k:dict(prices=v,excess=value(rows[k],v)) for k,v in tests.items()},
                implications=imply(rows,tests))
    verify(rows,answer)
    return answer


def price_box(rows):
    """Fix I=1. Each other surcharge may vary in [0,1] at each component."""
    end={}
    for name,vector in rows.items():
        high=(1,)+tuple(int(x>0) for x in vector[1:])
        end[name]=value(vector,high)
    ceiling=max(end.values())
    return dict(maximum=ceiling,attained=sorted(k for k,v in end.items() if v==ceiling))


def detail(name,abbrev,values,motion):
    # The entire physically folded domain is below 2^35. On ABC the old
    # wide path runs k signed IDIVs. Ra uses only DIV ESI at these sizes.
    if name=="independent":
        if abbrev.startswith("Motion/"):
            r=motion[abbrev.split("/")[1]]
            k=r["k"]
            wide=r["path"]=="wide"
            original=-k if r["n"]>=total.WORD else 0
            return tuple(values)+(6,2,original,k if wide else 0)
        require(abbrev[0] in "ABC" and int(abbrev.split("/")[1]) in (0,2,9),"unexpected low corner")
        return tuple(values)+(6,2,0,0)
    site,old,trial,path=abbrev.split("/")
    require(path in ("direct","wide") and int(trial) in (1,2,3) and int(old) in (20,21),"wrong band")
    return tuple(values)+(6,2,-int(old),int(old) if site=="D" and path=="wide" else 0)


def basis(name):
    if name=="independent":
        return {TWO:fee(I=1,X=22),B:fee(B=2,J=4,X=162),C:fee(I=4,J=7,X=112),A:fee(I=1,M=55),
                SHORT:fee(I=20,X=420,U=112),LONG:fee(I=20,U=154)}
    if name=="same_all":
        return {D:fee(I=1,M=159),D20:fee(I=100,X=2100,U=561),D21:fee(I=20,U=154)}
    if name in ("same_abc","folded_abc"):
        return {WRAPPED if name=="same_abc" else STABLE:fee(I=1,M=309)}
    require(name in ("folded_all","normal_D"),"unknown case")
    return {STABLE if name=="folded_all" else WRAPPED:fee(I=2,X=309),D:fee(I=1,M=159)}


def collection(analysis,linked):
    motion=READ(prior.FILE)["motion_inputs"]
    ch=analysis["wave"]["direct"]
    pair=tuple(ch)+(3,1,0,0)
    require(pair==(-21,-73,-4,0,0,3,1,0,0),"Wave unit")
    cases={}
    for name,entries in analysis["scope"].items():
        rows={k:detail(name,k,v,motion) for k,v in entries["rows"].items() if not k.startswith("K/")}
        label="folded_all" if name=="normal_D" else name
        require(list(rows[entries["certificate"]["test"]])==linked["parents"][label]["detail"],
                "not a full parent example",name)
        cases[name]=rows
    require(cases["normal_D"]==cases["same_abc"]|
            {k:v for k,v in cases["folded_all"].items() if k[0]=="D"},"different D restriction")
    for row,expected in (("wide19",SHORT),("wide21",LONG),("zero",TWO),("wrap20",D20),("wrap21",D21)):
        domain="same_all" if expected in (D20,D21) else "independent"
        require(tuple(linked["parents"][row]["detail"])==cases[domain][expected],"D endpoint",row)
    result={}
    for name,rows in cases.items():
        needed=basis(name)
        end=stage(rows,needed)
        cuts=dict(needed)
        if name!="independent":
            cuts[ONE]=fee(I=1,X=22)
        if name in ("folded_all","normal_D"):
            del cuts[STABLE if name=="folded_all" else WRAPPED]
        together=rows|{ONE:pair}
        partial=stage(together,cuts)
        result[name]=dict(rows=together,complete=end,interruptible=partial,
                          closed_box=price_box(rows),prefix_box=price_box(together))
    return result


def build():
    info=READ(exact.FILE)
    linked=READ(exact.LINK)
    require(info["link"]==exact.build_hash(exact.LINK) and
            linked["cost"]==exact.build_hash(prior.FILE),"wrong instruction source")
    cases=collection(info,linked)
    extra={}
    for k in ("B2","C2"):
        parent=linked["parents"][k]
        key=B if k=="B2" else C
        row=cases["independent"]
        unit=row["rows"][key]
        rates=row["complete"]["tests"][key]["prices"]
        require([k.lower()[0],2] in parent["actual"],"missing small root")
        extra[k]=dict(orders=parent["actual"],component=value(unit,rates),
                      full=value(parent["detail"],rates),prices=rates)
    return dict(link=info["link"],exact=exact.build_hash(exact.FILE),axes=METRICS,
                domains=cases,small_inputs=extra)


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    options=parser.parse_args()
    data=json.dumps(build(),sort_keys=True,indent=1)+"\n"
    if options.check:
        require(OUT.read_text()==data,"different price report")
    else:
        print(data,end="")
