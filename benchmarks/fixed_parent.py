"""Independent reconstruction and paired process times for five signed-scale users."""
from argparse import ArgumentParser
import json
import os
from pathlib import Path
import subprocess

from verification import fixed_parent as native
from verification.fixed_parent import ROOT,SOURCE,build,require
from .resource_signed import compare


HERE=ROOT/"benchmarks"
USAGE=ROOT/"evidence/fixed-usage.json"
PLAN=HERE/"fixed-parent-plan.zh-CN.md"
LEAF=HERE/"fixed-coordinate.json"
ORDER=("OX","XO")*6


def cases():
    # Rows and expected conversions among 64 different argument positions.
    result={"filter/empty":(0,0),"filter/skip":(7,0),"filter/bypass":(7,0),
            "filter/first":(7,64),"filter/one":(1,64),"filter/last":(7,7*64),
            "filter/miss":(32,32*64),"filter/mixed":(32,13*64)}
    for mode,n in (("clamp/direct",0),("clamp/flag",64),("clamp/nonpositive",64),
                   ("clamp/max",64),("clamp/absent",64),("clamp/mixed",51),
                   ("threshold/negative",64),("threshold/positive",64),
                   ("threshold/mixed",64),("threshold/limits",64)):
        result[mode]=1,n
    for kind in ("init","each"):
        for mode,n in (("empty",0),("one",1),("seven",7),("mixed",64),("invalid",64),
                       ("absent",64),("large",64)):
            result[kind+"/"+mode]=n,(1 if kind=="init" else n)*64
    result.update({"each/zero":(64,4096),"each/nonzero":(64,4096)})
    return result


def references():
    paths=(Path(__file__),Path(native.__file__),native.CERTIFICATE,
           HERE/"resource_signed.py",PLAN,SOURCE,USAGE,LEAF)
    return {str(p.relative_to(ROOT)):build.digest(p.read_bytes()) for p in paths}


def validate(data):
    from . import fixed_coordinate as leaf
    require(leaf.analyze(json.loads(LEAF.read_bytes()))["next"]=="X","not admitted")
    cert=json.loads(native.CERTIFICATE.read_bytes())
    report=json.loads(USAGE.read_bytes())
    require(data["inputs"]==references() and data["cpu"]==31 and len(report["calls"])==109 and
            report["ranking"][:2]==["0x1769ae0","0x1c40c70"],"different source")
    programs=data["programs"]
    require(set(programs)==set("OX") and
            all(programs[k]["function"]==cert["programs"][k]["digest"] for k in "OX")
            and all(programs["O"][key]==programs["X"][key] for key in ("outside","other"))
            and len({prog[mode] for prog in programs.values() for mode in ("trial","watch")})==4,
            "driver identity")
    require(set(programs["X"]["controls"])=={"constant","stale","sign"} and
            all(v.endswith("source or site" if k!="sign" else "conversion result")
                for k,v in programs["X"]["controls"].items()),"missing negative control")
    for (key,(size,hits)),record in zip(cases().items(),data["records"],strict=True):
        n=(1<<21)//max(1,size)
        require(record[:4]==[key,size,n-n%64,hits] and len(record)==6 and
                (hits>0 or record[4]==0),"case coverage",key)
    return data["records"]


def run(folder,program,watch):
    name="watch" if watch else "trial"
    require(build.digest((folder/name).read_bytes())==program[name],"program changed")
    proc=subprocess.run(["./"+name]+(["check"] if watch else []),cwd=folder,capture_output=True,timeout=120)
    require(proc.returncode==0 and not proc.stderr,"execution",proc.returncode,proc.stderr[:200])
    samples=[]
    for row in proc.stdout.decode().splitlines():
        key,*fields=row.split()
        vals=list(map(int,fields))
        require(len(vals)==6 and (vals[-1]==0 if watch else vals[-1]>0 and vals[3]==0),"bad result",key)
        samples.append([key]+vals)
    return [row[:-1] for row in samples],[row[-1] for row in samples]


def prepare(stock,folder):
    raw=stock.read_bytes()
    usage=json.loads(USAGE.read_bytes())
    require(native.ranges(raw)==usage["segments"],"wrong frames")
    folder.mkdir(mode=0o700)
    data=dict(inputs=references(),cpu=31,programs={})
    for k in "OX":
        dst=folder/k
        meta=data["programs"][k]=native.stitch(dst,raw,k)
        records,_=run(dst,meta,True)
        require(records==data.setdefault("records",records),"different parent results")
    validate(data)
    with (folder/"inputs.json").open("x") as f:
        print(json.dumps(data,sort_keys=True,indent=1),file=f)
    print(len(data["records"]),data["programs"]["X"]["controls"],
          build.digest((folder/"inputs.json").read_bytes()))


def analyze(data):
    records=validate(data)
    samples={k:[] for k in "OX"}
    for (group,k),row in zip(((i,k) for i,order in enumerate(ORDER) for k in order),data["runs"],strict=True):
        require((row["group"],row["key"])==(group,k) and len(row["times"])==len(records) and
                all(type(t) is int and t>0 for t in row["times"]),"missing measurements")
        samples[k].append(row["times"])
    table={}
    for j,(name,size,count,visits,seq,digest) in enumerate(records):
        x,o=[[t[j] for t in samples[k]] for k in "XO"]
        table[name]=compare(x,o,count)|dict(control=compare(o,o,count)["ns"],visits=visits)
    warnings=[k for k,v in table.items() if v["slow"]>=11]
    faster=[k for k,v in table.items() if v["direction"]=="faster"]
    slower=[k for k,v in table.items() if v["direction"]=="slower"]
    useful={k:any(v.startswith(k+"/") and table[v]["visits"] for v in faster)
            for k in ("filter","clamp","each")}
    return dict(rows=table,warnings=warnings,faster=faster,slower=slower,useful=useful,
                advance=not warnings and all(useful.values()))


def measure(first,second):
    content=(first/"inputs.json").read_bytes()
    require(first.resolve()!=second.resolve() and content==(second/"inputs.json").read_bytes(),
            "two equal preparations required")
    data=json.loads(content)
    records=validate(data)
    for k in "OX":
        for mode in ("trial","watch"):
            a,b=[p/k/mode for p in (first,second)]
            require(not a.samefile(b) and a.read_bytes()==b.read_bytes() and
                    build.digest(a.read_bytes())==data["programs"][k][mode],"inconsistent preparations")
    os.sched_setaffinity(0,{31})
    require(os.sched_getaffinity(0)=={31},"affinity")
    data["runs"]=[]
    with (first/"processes.jsonl").open("x") as log:
        for i,order in enumerate(ORDER):
            for k in order:
                values,times=run(first/k,data["programs"][k],False)
                require(values==[r[:4]+[0,r[-1]] for r in records],"parent mismatch")
                entry=dict(key=k,group=i,times=times)
                data["runs"].append(entry)
                print(json.dumps(entry,separators=(",",":")),file=log,flush=True)
            print(i,len(data["runs"]),flush=True)
    decision=analyze(data)
    with (first/"times.json").open("x") as f:
        print(json.dumps(data,indent=1,sort_keys=True),file=f)
    print(decision["useful"],decision["warnings"],decision["advance"])


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("folder",type=Path)
    cli.add_argument("--other",type=Path)
    cli.add_argument("--stock",type=Path)
    args=cli.parse_args()
    if args.action=="prepare":
        prepare(args.stock,args.folder)
    elif args.action=="time":
        measure(args.folder,args.other)
    else:
        print(json.dumps(analyze(json.loads(args.folder.read_bytes())),indent=1))
