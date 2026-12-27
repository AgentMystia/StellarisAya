"""Independent complete-parent trials of J8/J16 with the precise page-end return."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median

from elftools.elf.elffile import ELFFile

from patcher import build
from verification import resource_signed as proof
from verification.root_flow import require
from . import resource_gate as prior


ROOT=prior.PLAN.parents[1]
PLAN=ROOT/"benchmarks/resource-signed-plan.zh-CN.md"
CERT=ROOT/"evidence/resource-signed.json"
ORACLE=ROOT/"benchmarks/resource-gate.json"
TRIALS=("J8","J16")
KEYS=prior.BASES+TRIALS
ORDERS=tuple(r for i in range(len(KEYS)) for row in (KEYS[i:]+KEYS[:i],) for r in (row,row[::-1]))


def hashes():
    files=(Path(__file__),Path(prior.__file__),Path(proof.__file__),Path(proof.proof.__file__),
           Path(proof.__file__).with_suffix(".cpp"),CERT,PLAN,ORACLE)
    return {str(p.relative_to(ROOT)):build.digest(p.read_bytes()) for p in files}


def oracle():
    data=json.loads(ORACLE.read_bytes())
    prior.validate(data)
    require(len(data["runs"])==338 and len(data["answers"])==208,"incomplete parent corpus")
    return data


def build_one(raw,k,folder):
    if k in TRIALS:
        raw=proof.fixture(raw,int(k[1:]))
    path=folder/k
    with path.open("xb") as file:
        file.write(raw)
    path.chmod(0o500)
    image=ELFFile(BytesIO(raw))
    record=dict(runner=build.digest(image.get_section_by_name(".runner").data()),
                executable=build.digest(raw))
    if k in TRIALS:
        width=int(k[1:])
        for name,pc,size in (("gate",proof.PAD,proof.END-proof.PAD),
                             ("tail",proof.TAIL,len(proof.finish()))):
            pos,=image.address_offsets(pc,size)
            record[name]=build.digest(raw[pos:pos+size])
        start=proof.RECOVER[width]
        pos,=image.address_offsets(start,6)
        require(raw[pos:pos+6]==proof.edge(b"\x0f\x85",start,proof.TAIL),"wrong return")
    return record


def prepare(folder,source):
    old=oracle()
    inputs=json.loads((source/"inputs.json").read_bytes())
    require(inputs=={k:v for k,v in old.items() if k!="runs"},"unknown parents")
    folder.mkdir(mode=0o700)
    data=dict(hashes=hashes(),cpu=old["cpu"],cases=old["cases"],answers=old["answers"],
              work=old["work"],order=ORDERS)
    for mode,part in (("dry","dry"),("real","programs")):
        where=folder/mode
        where.mkdir()
        outputs=data[part]={}
        for k in KEYS:
            previous="W"+k[1:] if k in TRIALS else k
            raw=(source/mode/previous/"parent").read_bytes()
            require(build.digest(raw)==old[part][previous]["executable"],"different program")
            outputs[k]=build_one(raw,k,where)
            if mode=="dry":
                work,_=prior.observe(where/k,outputs[k]["executable"],dry=True)
                require(work==old["answers"],"different returns or callbacks",k)
    with (folder/"inputs.json").open("x") as stream:
        print(json.dumps(data,indent=1),file=stream)
    validate(json.loads((folder/"inputs.json").read_bytes()))
    print(len(KEYS),len(data["cases"]),build.digest((folder/"inputs.json").read_bytes()))


def validate(data):
    old=oracle()
    cert=json.loads(CERT.read_bytes())
    require(data["hashes"]==hashes() and data["cpu"]==prior.CPU and
            data["order"]==[list(row) for row in ORDERS] and
            all(data[k]==old[k] for k in ("answers","cases","work")),"unknown inputs")
    for part in ("dry","programs"):
        rows=data[part]
        require(tuple(rows)==KEYS and len(set(v["executable"] for v in rows.values()))==len(KEYS)
                and len(set(v["runner"] for v in rows.values()))==1,"inconsistent preparation")
        for k in prior.BASES:
            require(rows[k]=={v:old[part][k][v] for v in ("runner","executable")},"different reference")
        for k in TRIALS:
            signal=cert["native"]["tests"][k]
            require(signal["corrected"]["data"]==cert["native"]["original"]["output"]
                    and signal["naive"]["changed"]>0 and cert["native"]["cases"]==10800,
                    "missing failure check")
            require(rows[k]["gate"]==cert["gate"] and rows[k]["tail"]==cert["tail"]
                    and cert["checks"][k]["mutation"]["status"]=="sat","unproved loop")
    return data["answers"]


def measure(folder,other):
    inputs=(folder/"inputs.json").read_bytes()
    require(folder.resolve()!=other.resolve() and inputs==(other/"inputs.json").read_bytes(),
            "need equal independent preparations")
    data=json.loads(inputs)
    answers=validate(data)
    for mode,part in (("dry","dry"),("real","programs")):
        for k in KEYS:
            a,b=[p/mode/k for p in (folder,other)]
            require(not a.samefile(b) and a.read_bytes()==b.read_bytes() and
                    build.digest(a.read_bytes())==data[part][k]["executable"],"different programs")
    os.sched_setaffinity(0,{prior.CPU})
    require(os.sched_getaffinity(0)=={prior.CPU},"unbound runner")
    data["runs"]=[]
    with (folder/"processes.jsonl").open("x") as log:
        for i,order in enumerate(ORDERS):
            for k in order:
                result,ns=prior.observe(folder/"real"/k,data["programs"][k]["executable"],dry=False)
                require(answers==result,"changed execution",i,k)
                record=dict(group=i,key=k,times=ns)
                print(json.dumps(record,separators=(",",":")),file=log,flush=True)
                data["runs"].append(record)
            print(i+1,len(data["runs"]),flush=True)
    summary(data)
    with (folder/"result.json").open("x") as dst:
        print(json.dumps(data,separators=(",",":")),file=dst)
    return data


def compare(trial,control,count):
    def spread(xs):
        return (max(xs)-min(xs))/median(xs)
    delta=[x/y-1 for x,y in zip(trial,control,strict=True)]
    trend=median(delta)
    margin=max(spread(trial),spread(control))
    direction="mixed"
    if abs(trend)>margin and all(x*trend>0 for x in delta):
        direction="faster" if trend<0 else "slower"
    return dict(direction=direction,median_pct=100*trend,slow=sum(x>0 for x in delta),
                ns=median(trial)/count,maximum=max(trial)/count,spread=spread(trial),
                control_spread=spread(control),max_pct=100*max(delta))


def results(data):
    answers=validate(data)
    samples={k:[] for k in KEYS}
    for row,(i,k) in zip(data["runs"],((i,k) for i,r in enumerate(ORDERS) for k in r),strict=True):
        require((row["group"],row["key"])==(i,k) and len(row["times"])==len(answers) and
                all(type(t) is int and t>1 for t in row["times"]),"invalid process")
        samples[k].append(row["times"])
    rows={}
    for i,name in enumerate(prior.CASES):
        s={k:[v[i] for v in runs] for k,runs in samples.items()}
        rows[name]={k:{b:compare(v,s[b],answers[i][0]) for b in prior.BASES} for k,v in s.items()}
    return rows


def summary(data):
    table=results(data)
    report={}
    for name,sizes in (("all",prior.LENGTHS),("short",range(34)),("seen",prior.HOT)):
        group=report[name]={}
        for k in TRIALS:
            for b in prior.BASES:
                rows=[v[k][b] for n,v in table.items() if int(n.split("/")[-1]) in sizes]
                counts=Counter(v["direction"] for v in rows)
                stats=group[k+"/"+b]={d:counts[d] for d in ("faster","slower","mixed")}
                stats["warnings"]=sum(v["slow"]>=11 for v in rows)
    report["eligible"]={k:(not report["all"][k+"/O"]["warnings"] and
                           all(table[f"resource/miss/{n}"][k]["O"]["direction"]=="faster"
                               for n in prior.HOT)) for k in TRIALS}
    return report


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("path",type=Path)
    cli.add_argument("--from-gate",type=Path)
    cli.add_argument("--other",type=Path)
    args=cli.parse_args()
    if args.action=="prepare":
        if not args.from_gate:
            cli.error("specify --from-gate")
        prepare(args.path,args.from_gate)
    elif args.action=="time":
        if not args.other:
            cli.error("specify --other")
        print(summary(measure(args.path,args.other)))
    else:
        print(json.dumps(summary(json.loads(args.path.read_bytes())),indent=1))
