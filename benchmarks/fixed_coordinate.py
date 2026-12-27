"""Measure complete throughput and dependent invocations of 0x3492820."""
from argparse import ArgumentParser
import json
import os
from pathlib import Path
import subprocess

from patcher import ORIGINAL,RELEASE,angle_product,build
from verification import fixed_coordinate as proof,fixed_coordinate_native as native
from verification.root_flow import require
from .resource_signed import compare


HERE=Path(__file__).resolve().parent
CERT=native.CERTIFICATE
NATIVE=CERT.with_name("fixed-coordinate-native.json")
PLAN=HERE/"fixed-coordinate-time-plan.zh-CN.md"
SOURCE=HERE/"fixed_coordinate.cpp"
NAMES=[a+"/"+b for a in ("zero","small","multiple","extreme","full") for b in ("separate","feed")]
KEYS=proof.KEYS
ORDER=tuple(seq for i in range(3) for s in (KEYS[i:]+KEYS[:i],) for seq in (s,s[::-1]))*2
IMAGES=dict(O=ORIGINAL,R=RELEASE,M=angle_product.PRODUCT)


def files():
    paths=(PLAN,SOURCE,CERT,NATIVE,Path(__file__),Path(proof.__file__),
           Path(native.__file__),Path(proof.fixed_terms.__file__),HERE/"resource_signed.py")
    return {str(p.relative_to(HERE.parent)):build.digest(p.read_bytes()) for p in paths}


def read(path,program,verify):
    require(build.digest(path.read_bytes())==program,"different binary")
    output=subprocess.check_output(["./trial"]+(["check"] if verify else []),cwd=path.parent)
    rows=[list(map(int,s.split())) for s in output.splitlines()]
    require(len(rows)==len(NAMES) and all(n==2**21 and (elapsed==0 if verify else elapsed>0)
                                        for n,a,b,elapsed in rows),"wrong workload")
    return [r[:3] for r in rows],[r[-1] for r in rows]


def validate(data):
    receipt=json.loads(CERT.read_bytes())
    hardware=json.loads(NATIVE.read_bytes())
    require(data["sources"]==files() and data["cpu"]==31 and data["images"]==IMAGES and
            data["identity"]==receipt["programs"]["O"]["digest"] and
            hardware["proof"]==build.digest(CERT.read_bytes()),"plan mismatch")
    require(set(data["programs"])==set(KEYS) and len(set(data["programs"].values()))==3 and
            all(x["terms"]["gpr"]==16 for x in receipt["programs"].values()) and
            hardware["checks"]["faults"]==2688 and hardware["checks"]["normal"]==1811616,"programme")
    records=data["records"]
    require(len(records)==len(NAMES) and all(n==2**21 for n,a,b in records) and
            len({a for n,a,b in records})==5 and all(records[i][1]==records[i+1][1] for i in range(0,10,2)),
            "different workload")
    return records


def prepare(stock,candidates,folder):
    folder.mkdir(mode=0o700)
    raw=stock.read_bytes()
    require(build.digest(raw)==ORIGINAL,"stock image")
    old=proof.segment(raw,"O")
    for key,sub in (("R","v9"),("M","v28m")):
        blob=(candidates/sub/"stellaris").read_bytes()
        require(build.digest(blob)==IMAGES[key] and proof.segment(blob,"O")==old,"different reference",key)
    report=dict(images=IMAGES,identity=build.digest(old),cpu=31,sources=files(),programs={})
    cert=json.loads(CERT.read_bytes())
    for k in KEYS:
        code=proof.segment(raw,k)
        require(proof.validate(code,k).items()<=cert["programs"][k].items(),"unchecked function")
        dst=folder/k
        meta=native.assemble(dst,code,SOURCE.read_bytes(),wrapper=".intel_syntax noprefix",name="trial")
        records,_=read(dst/"trial",meta["program"],True)
        if k=="O":
            report.update(records=records,outside=meta["outside"])
        require(records==report["records"] and meta["outside"]==report["outside"],"different driver or results")
        report["programs"][k]=meta["program"]
    validate(report)
    with (folder/"inputs.json").open("x") as f:
        print(json.dumps(report,sort_keys=True,indent=1),file=f)
    print(build.digest((folder/"inputs.json").read_bytes()),report["outside"])


def analyze(data):
    records=validate(data)
    table={k:[] for k in KEYS}
    for run,(group,k) in zip(data["runs"],((i,k) for i,row in enumerate(ORDER) for k in row),strict=True):
        require(run["group"]==group and run["key"]==k and len(run["times"])==len(NAMES) and
                all(type(t) is int and t>0 for t in run["times"]),"incomplete run")
        table[k].append(run["times"])
    rows={}
    for j,name in enumerate(NAMES):
        times={k:[v[j] for v in grid] for k,grid in table.items()}
        rows[name]={k:compare(v,times["O"],records[j][0]) for k,v in times.items()}
    eligible=[]
    for k in KEYS[1:]:
        if all(v[k]["direction"]=="faster" if name.endswith("/feed") else v[k]["slow"]<11
               for name,v in rows.items()):
            eligible.append(k)
    def rank(k):
        return max(r[k]["median_pct"] for n,r in rows.items() if n.endswith("/feed")),k!="Y"
    return dict(rows=rows,eligible=eligible,next=min(eligible,key=rank,default=None))


def time(first,second):
    content=(first/"inputs.json").read_bytes()
    require(first.resolve()!=second.resolve() and content==(second/"inputs.json").read_bytes(),"different builds")
    data=json.loads(content)
    records=validate(data)
    for k in KEYS:
        a,b=[p/k/"trial" for p in (first,second)]
        require(not a.samefile(b) and a.read_bytes()==b.read_bytes() and
                build.digest(a.read_bytes())==data["programs"][k],"different binaries")
    os.sched_setaffinity(0,{data["cpu"]})
    require(os.sched_getaffinity(0)=={data["cpu"]},"CPU")
    data["runs"]=[]
    with (first/"processes.jsonl").open("x") as log:
        for i,seq in enumerate(ORDER):
            for k in seq:
                answers,times=read(first/k/"trial",data["programs"][k],False)
                require(answers==records,"different results")
                run=dict(group=i,key=k,times=times)
                data["runs"].append(run)
                print(json.dumps(run,separators=(",",":")),file=log,flush=True)
            print(i,len(data["runs"]),flush=True)
    report=analyze(data)
    with (first/"times.json").open("x") as dst:
        print(json.dumps(data,indent=1,sort_keys=True),file=dst)
    print(report["eligible"],report["next"])


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("prepare","time","report"))
    parser.add_argument("path",type=Path)
    parser.add_argument("--other",type=Path)
    parser.add_argument("--stock",type=Path)
    parser.add_argument("--candidates",type=Path)
    args=parser.parse_args()
    if args.action=="prepare":
        prepare(args.stock,args.candidates,args.path)
    elif args.action=="time":
        time(args.path,args.other)
    else:
        print(json.dumps(analyze(json.loads(args.path.read_bytes())),indent=1))
