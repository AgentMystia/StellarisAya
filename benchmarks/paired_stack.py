"""Compare guarded and private stack reuse only in the isolated full copy parent."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from patcher import build
from verification import paired_stack as stacks
from verification.root_flow import require
from . import copy_parent as base


NAMES="OMLSGR"
ORDERS=[v for i in range(len(NAMES)) for s in (NAMES[i:]+NAMES[:i],) for v in (s,s[::-1])]
LABELS="LSG"
PAIRS=tuple((old,new) for old in "OMR" for new in LABELS)
PLAN=Path(__file__).with_name("paired-stack-time-plan.zh-CN.md")
PROOF=PLAN.parents[1]/"evidence/paired-stack.json"
PREVIOUS=PLAN.with_name("copy-parent.json")


def materials():
    return {p.name:build.digest(p.read_bytes()) for p in (PLAN,PROOF,PREVIOUS,Path(__file__),Path(stacks.__file__))}


def prepare(folder,stock,products):
    roots=dict(O=stock,M=products/"v28m/stellaris",R=products/"v9/stellaris")
    m=roots["M"].read_bytes()
    evidence=json.loads(PROOF.read_bytes())
    require(evidence["proof"]==stacks.check_shape() and evidence["motion"]==build.digest(m) and
            evidence["inputs"]["copy_calls"]==2 and evidence["inputs"]["merge_calls"]==16,
            "incorrect prologue evidence")
    sources=materials()
    control=json.loads(PREVIOUS.read_bytes())["inputs"]
    with TemporaryDirectory(dir=folder.parent) as tmp:
        paths=dict(roots)
        images=dict(base.LABELS)
        for t in LABELS:
            raw=stacks.local(m,t)
            # Only the local parent is linked. These transient assembly inputs
            # are non-executable and are never installed as game executables.
            source=Path(tmp)/(t+".input")
            source.write_bytes(raw)
            source.chmod(0o400)
            paths[t]=source
            images[t]=build.digest(raw)
        with patch.object(base,"END",stacks.GUARD+len(stacks.guard())):
            data=base.prepare(folder,{k:paths[k] for k in NAMES},images)
    require(data["spec"]==control["spec"] and all(data["programs"][k]["ordered"]==
            control["programs"]["O"]["ordered"] for k in NAMES),"wrong workload")
    require(len({i["program"] for i in data["programs"].values()})==6,"collapsed variants")
    base.save(folder/"provenance.json",dict(sources=sources,images=images))


def summary(data):
    provenance=data["provenance"]
    identities=provenance["images"]
    require(provenance["sources"]==materials() and set(identities)==set(NAMES) and
            all(identities[k]==v for k,v in base.LABELS.items()) and len(set(identities.values()))==6,
            "different program or receipt")
    result=base.summary(data,ORDERS,PAIRS,identities)
    selected=("100000/all/203","100000/mixed/203")
    report={}
    for k in LABELS:
        rows={}
        for b in "OMR":
            rates={name:r["compare"][k+"/"+b] for name,r in result.items()}
            rows[b]=dict(counts=dict(Counter(v["direction"] for v in rates.values())),
                         warnings=sum(v["slower"]>=11 for v in rates.values()),
                         principal={n:rates[n] for n in selected})
        good=all(not rows[b]["counts"].get("slower") and
                 all(v["direction"]=="faster" for v in rows[b]["principal"].values()) for b in "OM")
        report[k]=dict(summary=rows,performance=good,
                       controlled_interventions=all(not v["changed"] for v in
                         json.loads(PROOF.read_bytes())["variants"][k]["overwrites"].values()))
    return result,report


def display(data):
    results,summary_rows=summary(data)
    for k,r in summary_rows.items():
        print(k,"speed",r["performance"],"all slot controls",r["controlled_interventions"])
        for b,v in r["summary"].items():
            print(b,v["counts"],"warnings",v["warnings"],
                  *(round(c["median_pct"],2) for c in v["principal"].values()))
    for n,k in ((1,"all"),(47,"all"),(203,"all"),(203,"mixed"),(337,"all"),(337,"flag_zero")):
        for factor in (100000,200000):
            name=f"{factor}/{k}/{n}"
            print(name,*(round(results[name]["typical"][key],3) for key in NAMES))


def time(folder,other):
    a,b=[(f/"provenance.json").read_bytes() for f in (folder,other)]
    require(a==b and json.loads(a)["sources"]==materials(),"different preparations")
    data=base.run(folder,other,ORDERS)
    data["provenance"]=json.loads(a)
    with (folder/"result.json").open("x") as dest:
        print(json.dumps(data,separators=(",",":"),sort_keys=True),file=dest)
    display(data)


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("prepare","time","report"))
    parser.add_argument("path",type=Path)
    parser.add_argument("--other",type=Path)
    parser.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    parser.add_argument("--products",type=Path,default=Path("../build/static-recompile/candidates"))
    args=parser.parse_args()
    if args.action=="prepare":
        prepare(args.path.resolve(),args.stock,args.products)
    elif args.action=="time":
        time(args.path.resolve(),args.other.resolve())
    else:
        display(json.loads(args.path.read_bytes()))
