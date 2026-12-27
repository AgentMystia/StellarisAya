"""Measure prefix dispatch under an explicit first-fault PC translation."""
from argparse import ArgumentParser
from collections import Counter
from pathlib import Path
from unittest.mock import patch
import json

from patcher import build
from verification import economy_dual as d,economy_dual_map as proof,economy_dual_map_native as native
from verification import economy_dual_zero as z
from verification.root_flow import require
from . import economy_dual_parity as parity,economy_dual_zero as old


PLAN=old.PLAN.with_name("economy-dual-map-plan.zh-CN.md")
KEYS=("O","R",*proof.LIMITS)
RENAME=str.maketrans("ZP","ML")
ORDER=tuple(s.translate(RENAME) for s in old.ORDER)
HISTORY=parity.PLAN.with_name("economy-dual-parity.json")
PRIOR=proof.parity.PRIOR.with_name("economy-dual-parity.json")
previous_sources=parity.sources


def sources():
    files=(Path(__file__),Path(parity.__file__),Path(proof.__file__),Path(native.__file__),
           proof.SOURCE,HISTORY,PRIOR,PLAN)
    return previous_sources()|{str(p.relative_to(PLAN.parents[1])):build.digest(p.read_bytes()) for p in files}


def names():
    return patch.multiple(parity,KEYS=KEYS,ORDER=ORDER,RENAME=RENAME,sources=sources)


def validate(plan):
    with names():
        parity.validate(plan)
    earlier=json.loads(HISTORY.read_bytes())["plan"]
    require(earlier["proof"]==build.digest(PRIOR.read_bytes()) and
            all(plan[m]["answers"]==earlier[m]["answers"] for m in old.BATCHES),"different F/T workloads")


def prepare(folder):
    folder.mkdir(mode=0o700,parents=True)
    raw=d.stock()
    reference=z.baseline(folder,raw)
    parts={k:proof.assemble(folder/k,raw,reference,k) for k in proof.LIMITS}
    evidence=proof.verify(folder,raw,reference,parts)
    old.old.save(folder/"proof.json",evidence)
    plan=dict(sources=sources(),proof=build.digest((folder/"proof.json").read_bytes()),
              cpu=old.old.CPU,work=old.old.WORK,order=list(ORDER),batches=list(old.BATCHES),cases=old.CASES)
    with names(),parity.workload():
        for mode in old.BATCHES:
            dry,answers=old.fixtures(folder/("dry-"+mode),raw,parts,mode,True)
            timed,_=old.fixtures(folder/("timed-"+mode),raw,parts,mode,False)
            plan[mode]=dict(dry=dry,timed=timed,answers=answers)
    validate(plan)
    old.old.save(folder/"plan.json",plan)
    print(build.digest((folder/"plan.json").read_bytes()),flush=True)
    return plan


def measure(folder):
    validate(json.loads((folder/"plan.json").read_bytes()))
    with names():
        parity.measure(folder)


def summarize(data):
    validate(data["plan"])
    with names():
        return parity.summarize(data)


def display(data):
    for mode,report in summarize(data).items():
        for name in ("category","resource"):
            for comparison in ("M/O","L/O","M/R","L/R"):
                rows={k:r["pairs"][comparison] for k,r in report.items() if k.startswith(name+"/")}
                print(mode,name,comparison,dict(Counter(v["direction"] for v in rows.values())),
                      "warnings",sum(v["slower"]>=7 for v in rows.values()))
                if comparison.endswith("/O"):
                    print("slow",[k for k,v in rows.items() if v["direction"]=="slower"])
                    if mode=="ordinary":
                        for n in (0,1,2,3,4,8,31,32,33,108,211,337):
                            v=rows[f"{name}/miss/{n}"]
                            print(n,round(v["pct"],3),v["direction"],v["slower"])


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("path",type=Path)
    cli.add_argument("--receipt",type=Path)
    args=cli.parse_args()
    path=args.path.resolve()
    if args.action=="prepare":
        prepared=prepare(path)
        if args.receipt:
            saved=json.loads(args.receipt.read_bytes())
            summarize(saved)
            require(prepared==saved["plan"],"different non-timed build")
    elif args.action=="time":
        measure(path)
    else:
        display(json.loads(path.read_bytes()))
