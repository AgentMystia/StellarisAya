"""Same two full-parent workloads as Z/P, with F (PF) and T (direct)."""
from argparse import ArgumentParser
from collections import Counter
from pathlib import Path
from unittest.mock import patch
import json

from patcher import build
from verification import economy_dual as d, economy_dual_parity as proof, economy_dual_zero as z
from verification.root_flow import require
from . import economy_dual_zero as old


PLAN=old.PLAN.with_name("economy-dual-parity-plan.zh-CN.md")
KEYS=("O","R",*proof.KEYS)
RENAME=str.maketrans("ZP","FT")
ORDER=tuple(s.translate(RENAME) for s in old.ORDER)
files=old.sources


def sources():
    extra=(Path(__file__),Path(proof.__file__),proof.HISTORY,proof.PRIOR,PLAN)
    return files()|{str(p.relative_to(PLAN.parents[1])):build.digest(p.read_bytes()) for p in extra}


def workload():
    return patch.multiple(old,KEYS=KEYS,ORDER=ORDER,sources=sources)


def validate(plan):
    with workload():
        old.validate(plan)
    history=json.loads(proof.HISTORY.read_bytes())["plan"]
    for kind in old.BATCHES:
        require(plan[kind]["answers"]==history[kind]["answers"] and
                all(plan[kind][stage][k]==history[kind][stage][k]
                    for k in ("O","R") for stage in ("dry","timed")),"different Z/P baselines")


def prepare(folder):
    folder.mkdir(mode=0o700,parents=True)
    raw=d.stock()
    reference=z.baseline(folder,raw)
    parts={k:proof.assemble(raw,reference,k) for k in proof.KEYS}
    evidence=proof.verify(folder,raw,reference,parts)
    old.old.save(folder/"proof.json",evidence)
    plan=dict(sources=sources(),proof=build.digest((folder/"proof.json").read_bytes()),
              cpu=old.old.CPU,work=old.old.WORK,order=list(ORDER),batches=list(old.BATCHES),cases=old.CASES)
    with workload():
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
    with workload():
        old.measure(folder)


def summarize(data):
    # Validate the actual role names, then pass an independent renamed
    # projection to the archived Z/P reducer. No measurements are reordered.
    plan=data["plan"]
    validate(plan)
    roles=dict(zip(KEYS,old.KEYS,strict=True))
    projection=plan|dict(order=list(old.ORDER))
    for mode in old.BATCHES:
        projection[mode]=plan[mode]|{
            stage:{roles[k]:v for k,v in plan[mode][stage].items()} for stage in ("dry","timed")}
    mapped=[row|dict(key=roles[row["key"]]) for row in data["runs"]]
    with patch.object(old,"sources",sources):
        reports=old.summarize(dict(plan=projection,runs=mapped))
    return {mode:{name:{field:{key.translate(RENAME):v for key,v in entries.items()}
                              for field,entries in row.items()} for name,row in cases.items()}
            for mode,cases in reports.items()}


def display(data):
    for mode,report in summarize(data).items():
        for name in ("category","resource"):
            for comparison in ("F/O","T/O","F/R","T/R"):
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
