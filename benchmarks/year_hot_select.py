"""Independent U and V experiments, including the corrected sample length classes."""
from argparse import ArgumentParser
import json
import os
from pathlib import Path
import subprocess
from unittest.mock import patch

from patcher import ORIGINAL,RELEASE,angle_product,build
from patcher.year_hot_low import construct
from verification import year_hot_select as candidate
from verification.root_flow import require
from . import year_hot as base


ROLES = ("O","M","R","U","V")
PRIOR = (0,1,4,8,16,17,20,31,32,47,80,118,206,337)
NEW = (13,21,55,60,107,108,114,125,126,214,247,249,252)
LENGTHS = sorted((*PRIOR,*NEW))


def expected_keys():
    return {f"{name}/{n}/{mix}" for name in ("merge/100000","merge/200000","ship/0")
            for n in LENGTHS for mix in range(4 if n else 1)}


def outputs(path):
    data = subprocess.check_output([path],timeout=30)
    rows = set()
    for line in data.decode().splitlines():
        family,scale,n,mode,count,total,elapsed = line.split()
        k = "/".join((family,scale,n,mode))
        require(k not in rows and int(count)==32 and int(total)>=0 and int(elapsed)==0,
                "invalid input verification",k)
        rows.add(k)
    require(rows==expected_keys(),"missing table sizes")
    return data


def cohort(folder):
    stock = Path("../../bootstrap/stellaris").resolve()
    versions = Path("../build/static-recompile/candidates").resolve()
    path,v9 = (versions/v/"stellaris" for v in ("v28m","v9"))
    raw,m = stock.read_bytes(),path.read_bytes()
    require(build.digest(raw)==ORIGINAL and build.digest(m)==angle_product.PRODUCT and
            build.digest(v9.read_bytes())==RELEASE,"unrecognized source")
    folder.mkdir(mode=0o700,parents=True)
    d8 = construct(raw,m,folder/"D8","D8")
    specs = candidate.verify_parent(raw,m,d8)
    variants = {"O":(stock,ORIGINAL),"M":(path,angle_product.PRODUCT),"R":(v9,RELEASE)}
    for k in ROLES[3:]:
        here = folder/k
        receipt = candidate.emit(raw,m,d8,here,k,specs)
        variants[k] = here/"stellaris",receipt["candidate"]
        print(k,receipt["candidate"],receipt["edges"],receipt["ship"],flush=True)
    del raw,m,d8
    source = folder/"year_hot_selected.cpp"
    prior = base.SOURCE.read_text()
    def sizes(values):
        return "static constexpr U sizes[]={"+",".join(map(str,values))+"};"
    require(prior.count(sizes(PRIOR))==1,"different fixture")
    source.write_text(prior.replace(sizes(PRIOR),sizes(LENGTHS)))
    with patch.object(base,"SOURCE",source),patch.object(base,"outputs",outputs):
        reports = base.validate(folder/"native",variants)
    for k in ROLES[:3]:
        ref = json.loads(Path("benchmarks/year-hot.json").read_bytes())["roles"][k]
        require(reports[k]["regions"]==ref["regions"] and reports[k]["image"]==ref["image"],
                "different extracted functions",k)


def measure(folder,cpu):
    roles = json.loads((folder/"year_hot_native.json").read_bytes())
    require(set(roles)==set(ROLES) and cpu==31,"wrong run")
    programs = {k:folder/k/"parent" for k in ROLES}
    expected = outputs(programs["O"])
    require(all(roles[k]["outputs"]==build.digest(expected) for k in ROLES),"wrong inputs")
    os.sched_setaffinity(0,{cpu})
    with (folder/"year_hot_select_times.json").open("x") as file:
        records = []
        for i in range(4):
            seq = list(ROLES[i:]+ROLES[:i])
            for order in (seq,seq[::-1]):
                values = {}
                for k in order:
                    require(build.digest(programs[k].read_bytes())==roles[k]["program"],"different fixture")
                    values[k] = base.timed(programs[k],expected)
                records.append(dict(order=order,ns=values))
                print(len(records),order,flush=True)
        summary = {}
        for key in sorted(expected_keys()):
            values = {k:[r["ns"][k][key] for r in records] for k in ROLES}
            summary[key] = {k:{b:base.paired(values[k],values[b]) for b in ROLES[:3]} for k in ROLES[3:]}
        print(json.dumps(dict(roles=roles,cpu=cpu,work=131072,records=records,summary=summary),
                         sort_keys=True,indent=1),file=file)
    for k in ROLES[3:]:
        for control in ROLES[:3]:
            print(k,control,{s:sum(row[k][control]["direction"]==s for row in summary.values())
                             for s in ("faster","slower","mixed")})


if __name__=="__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("stage",choices=("cohort","time"))
    parser.add_argument("folder",type=Path)
    parser.add_argument("--cpu",type=int,default=31)
    args = parser.parse_args()
    if args.stage=="cohort":
        cohort(args.folder.resolve())
    else:
        measure(args.folder.resolve(),args.cpu)
