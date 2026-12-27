"""Build and exercise the scalar-prefix variants on the registered modifier workloads."""
from argparse import ArgumentParser
import json
import os
from pathlib import Path

from patcher import ORIGINAL, RELEASE, angle_product, build
from patcher.year_hot_prefix import construct
from verification.root_flow import require
from verification.year_hot_prefix import check
from . import year_hot as base


ROLES = ("O","M","R","P8","P16")


def cohort(folder):
    stock = Path("../../bootstrap/stellaris").resolve()
    candidates = Path("../build/static-recompile/candidates").resolve()
    path,v9 = (candidates/v/"stellaris" for v in ("v28m","v9"))
    raw,m = stock.read_bytes(),path.read_bytes()
    require(build.digest(raw)==ORIGINAL and build.digest(m)==angle_product.PRODUCT and
            build.digest(v9.read_bytes())==RELEASE,"wrong image identities")
    folder.mkdir(mode=0o700,parents=True)
    variants = {"O":(stock,ORIGINAL),"M":(path,angle_product.PRODUCT),"R":(v9,RELEASE)}
    for n in (8,16):
        here = folder/f"P{n}"
        trial = construct(raw,m,here,n)
        row = check(raw,m,trial,n)
        with (here/"year_hot_prefix.json").open("x") as file:
            print(json.dumps(row,sort_keys=True,indent=1),file=file)
        variants[here.name] = here/"stellaris",row["candidate"]
        print(here.name,row["candidate"],row["ships"],row["merge"],flush=True)
        del trial
    del raw,m
    base.validate(folder/"native",variants)


def measure(folder,cpu):
    roles = json.loads((folder/"year_hot_native.json").read_bytes())
    require(set(roles)==set(ROLES) and cpu==31,"wrong experiment")
    previous = json.loads(Path("benchmarks/year-hot.json").read_bytes())
    for k in ROLES[:3]:
        require(roles[k]==previous["roles"][k],"different comparison program",k)
    programs = {k:folder/k/"parent" for k in ROLES}
    expected = base.outputs(programs["O"])
    require(all(roles[k]["outputs"]==build.digest(expected) for k in ROLES),"wrong input set")
    os.sched_setaffinity(0,{cpu})
    with (folder/"year_hot_prefix_times.json").open("x") as dest:
        records = []
        for j in range(4):
            sequence = list(ROLES[j:]+ROLES[:j])
            for order in (sequence,sequence[::-1]):
                rows = {}
                for k in order:
                    require(build.digest(programs[k].read_bytes())==roles[k]["program"],"changed test product")
                    rows[k] = base.timed(programs[k],expected)
                records.append(dict(order=order,ns=rows))
                print(len(records),order,flush=True)
        result = {}
        for key in records[0]["ns"]["O"]:
            values = {k:[r["ns"][k][key] for r in records] for k in ROLES}
            result[key] = {k:{b:base.paired(values[k],values[b]) for b in ROLES[:3]} for k in ROLES[3:]}
        print(json.dumps(dict(roles=roles,cpu=cpu,work=131072,records=records,summary=result),
                         sort_keys=True,indent=1),file=dest)
    for k in ROLES[3:]:
        for control in ROLES[:3]:
            print(k,control,{s:sum(row[k][control]["direction"]==s for row in result.values())
                             for s in ("faster","slower","mixed")})


if __name__=="__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("mode",choices=("cohort","time"))
    cli.add_argument("folder",type=Path)
    cli.add_argument("--cpu",type=int,default=31)
    args = cli.parse_args()
    if args.mode=="cohort":
        cohort(args.folder.resolve())
    else:
        measure(args.folder.resolve(),args.cpu)
