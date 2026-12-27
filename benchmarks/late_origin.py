"""Full-history distance and its signed-route projection for two independent launch cohorts."""
from collections import Counter
from fractions import Fraction
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path

from . import guarded_release as release,guarded_years as years
from .guarded_years import check

ROOT=Path(__file__).resolve().parents[1]/"evidence"


def digest(value):
    return sha256(json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()).hexdigest()


def exact(left,right):
    """Total variation on (observed sign, history) for arbitrary finite rational laws."""
    def law(weights):
        check(weights and all(isinstance(k,tuple) and len(k)==2 and type(k[0]) is bool and
                              type(v) in (int,Fraction) and v>=0 for k,v in weights.items()),"invalid weights")
        total=sum(weights.values())
        check(total>0,"zero measure")
        return {k:Fraction(v,total) for k,v in weights.items() if v}
    a,b=law(left),law(right)
    lost={s:[Fraction(0),Fraction(0)] for s in (False,True)}
    for k in a.keys()|b.keys():
        gap=a.get(k,0)-b.get(k,0)
        lost[k[0]][int(gap<0)]+=abs(gap)
    joint=sum(sum(v) for v in lost.values())/2
    sign=abs(lost[True][0]-lost[True][1])
    hidden=sum(min(v) for v in lost.values())
    check(joint==sign+hidden,"invalid decomposition")
    def frac(q):
        return [q.numerator,q.denominator]
    return dict(joint=frac(joint),sign=frac(sign),extra=frac(hidden))


def inputs():
    combined={}
    for cohort in (years.G,years.M):
        d=json.loads((ROOT/(cohort.version+"-late.json")).read_bytes())
        fixed=json.loads((ROOT/(cohort.version+"-control.json")).read_bytes())
        release.natural(d,fixed,cohort=cohort)
        for row in d["runs"]:
            if row["role"] in ("A","M"):
                combined[row["tag"]]=row
    return combined


def audit(observation,history):
    names=observation["labels"]
    check(observation["inputs"]==digest(history) and names.keys()==history.keys() and
          len(history)==16 and Counter(r["role"] for r in history.values())==dict(A=10,M=6),"roster")
    classes={True:set(),False:set()}
    result={True:set(),False:set()}
    for name,r in history.items():
        k=names[name]
        s=k["positive"]
        check(type(s) is bool and s==r["predicted_positive"]==r["route"]["positive"] and
              k["role"]==r["role"] and k["history"]==r["history"] and
              k["route"]==r["route"]["raw_sha256"] and k["controllers"]>0,"wrong label")
        check(r["before"]==961356022 and r["after"]==961365363+2*s and
              r["final_count"]==972219193+19864*s,"different observed consequence")
        result[s].add(tuple(r["route"]["result"]))
        classes[s].add((k["history"],k["observations"],k["controllers"],
                        *(r[key] for key in release.RUN_KEYS)))
    check(result[False]=={()} and result[True]=={(29,26,382,229,457,285,186,268,138,474,367,135)}
          and all(len(v)==1 for v in classes.values()),"wrong path or joint history")
    remaining={frozenset(pair) for pair in combinations(history,2)}
    tally=Counter()
    seen=set()
    for i,j,label in observation["pairs"]:
        key=frozenset((i,j))
        check(key in remaining,"repeated pair")
        remaining.remove(key)
        entry=observation["table"][label]
        seen.add(label)
        left,right=names[i],names[j]
        same=left["positive"]==right["positive"]
        check(left["positive"]<=right["positive"] and same==(left["history"]==right["history"])
              and label==digest(entry) and bool(entry["different"])!=same,"unverified match")
        sync=entry["synchronous"]
        check(sync["ticks"]==3594,"incomplete")
        if same:
            check(sync==dict(first=None,ai_changes=0,global_changes=0,ticks=3594),"trace mismatch")
        else:
            check(sync["first"]==dict(day=835524,tick=4,index=2398,counts=[961365363,961365365],
                  same_controllers=True) and sync["previous_global"]==961356022 and
                  sync["global_changes"]==1196 and sync["ai_changes"]==786 and
                  sync["first_controller"]["index"]==2738 and sync["first_controller"]["lag"]==340,
                  "different divergence")
        tally["".join(sorted(left["role"]+right["role"]))+("/same" if same else "/other")]+=1
    check(not remaining and seen==observation["table"].keys(),"missing comparison")
    def weights(role,prefix):
        return Counter((k["positive"],k["history"]) for t,k in names.items()
                       if k["role"]==role and t.startswith(prefix))
    candidate=weights("M","eq25r")
    stock={k:weights("A",k) for k in ("eq11r","eq25r","")}
    return dict(counts=dict(tally),distances={k or "pooled":exact(x,candidate) for k,x in stock.items()},
                same_observed_support={k or "pooled":x.keys()==candidate.keys() for k,x in stock.items()})


if __name__=="__main__":
    print(json.dumps(audit(json.loads((ROOT/"late-origin.json").read_bytes()),inputs()),indent=1,sort_keys=True))
