"""Keep the original 78 country workloads and both stack-pop addresses."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path

from elftools.elf.elffile import ELFFile

from patcher import build
from verification import flag_remainder as proof
from verification.root_flow import require
from . import flag_signed as old
from .flag_signed import BASE,stats,driver


KEYS=(*BASE,*proof.LIMITS)
ORDERS=tuple(order for i in range(6) for seq in (KEYS[i:]+KEYS[:i],) for order in (seq,seq[::-1]))
CERT=old.CERT.with_name("flag-remainder.json")
PLAN=old.PLAN.with_name("flag-remainder-plan.zh-CN.md")
REFERENCE=old.PLAN.with_name("flag-signed.json")


def materials():
    data=json.loads(REFERENCE.read_bytes())
    old.validate(data)
    report=json.loads(CERT.read_bytes())
    sources={str(p.relative_to(PLAN.parents[1])):build.digest(p.read_bytes()) for p in
             (PLAN,CERT,Path(__file__),REFERENCE,Path(old.__file__),Path(proof.__file__),proof.SOURCE)}
    return data,report,sources


def compose(original,program,parts):
    elf=ELFFile(BytesIO(original))
    result=bytearray(original)
    for name,lo,hi in (("predicate",proof.START,proof.END),("scan",proof.HELPER,proof.HELPER+proof.WIDTH)):
        off,=elf.address_offsets(lo,hi-lo)
        require(build.digest(original[off:off+hi-lo])==parts[name],"wrong template")
        result[off:off+hi-lo]=program[lo:hi]
    return bytes(result)


def prepare(folder,source,z8):
    old_data,report,inputs=materials()
    require(json.loads((source/"inputs.json").read_bytes())=={k:v for k,v in old_data.items() if k!="runs"},
            "old programs")
    folder.mkdir(mode=0o700)
    programs={}
    raw=z8.read_bytes()
    for k in KEYS:
        (folder/k).mkdir()
        base=k if k in BASE else "Z8"
        item=old_data["programs"][base]
        variant=proof.fixture(raw,k) if k not in BASE else None
        entry=programs[k]=dict(item)
        if variant is not None:
            audit=report["variants"][k]
            entry["pieces"]=item["pieces"]|dict(predicate=audit["predicate"],scan=audit["helper"])
        for mode in ("test","trial"):
            data=(source/base/mode).read_bytes()
            require(build.digest(data)==item[mode],"unknown reference")
            if variant is not None:
                data=compose(data,variant,item["pieces"])
                parts=old.parent.slices(raw,"Z8")
                parts["get_table"]=(old.parent.GET,variant[old.parent.GET:proof.END],5)
                parts["scan"]=(proof.HELPER,variant[proof.HELPER:proof.HELPER+proof.WIDTH],5)
                require(old.parent.linked(data,parts,k)==entry["pieces"],"incorrect build")
            dest=folder/k/mode
            dest.write_bytes(data)
            dest.chmod(0o500)
            entry[mode]=build.digest(data)
        driver.collect(folder/k/"test",entry["test"],old_data["records"],True)
    data=dict(inputs=inputs,programs=programs,cpu=old_data["cpu"],records=old_data["records"])
    validate(data)
    with (folder/"inputs.json").open("x") as file:
        print(json.dumps(data,indent=1),file=file)
    print(len(programs),len(data["records"]),build.digest((folder/"inputs.json").read_bytes()))


def validate(data):
    before,cert,sources=materials()
    programs=data["programs"]
    require(data["inputs"]==sources and data["records"]==before["records"] and data["cpu"]==31 and
            tuple(programs)==KEYS and all(programs[k]==before["programs"][k] for k in BASE),"wrong comparison")
    for mode in ("trial","test"):
        require(len({r[mode] for r in programs.values()})==6 and
                all(len({r[mode+part] for r in programs.values()})==1 for part in ("_code","_data")),
                "duplicate or different workloads")
    for k in proof.LIMITS:
        r=cert["variants"][k]
        require(programs[k]["parent"]==programs["Z8"]["parent"]==cert["parent"] and
                programs[k]["pieces"]==programs["Z8"]["pieces"]|dict(predicate=r["predicate"],scan=r["helper"])
                and cert["faults"]["output"]==r["signals"]["output"] and cert["faults"]["count"]==10720
                and r["exits"]["cases"]==cert["exits"]["cases"]==20510 and
                r["proof"]["queries"]["visible"]["status"]=="unsat","unverified dispatcher")
    return data["records"]


def results(data):
    inputs=validate(data)
    samples={k:[] for k in KEYS}
    for row,(group,key) in zip(data["runs"],((i,k) for i,seq in enumerate(ORDERS) for k in seq),strict=True):
        require((row["group"],row["key"])==(group,key) and len(row["times"])==len(inputs)
                and all(type(t) is int and t>0 for t in row["times"]),"incomplete group")
        samples[key].append(row["times"])
    output={}
    for j,item in enumerate(inputs):
        times={k:[r[j] for r in rows] for k,rows in samples.items()}
        output[item["name"]]={k:{b:stats.compare(t,times[b],item["total"]) for b in BASE} for k,t in times.items()}
    return output


def summary(data):
    table=results(data)
    live={k:v for k,v in table.items() if k.startswith("live/")}
    controls=[v for k,v in table.items() if k.startswith("control/")]
    require(len(live)==6 and len(controls)==72,"wrong cases")
    counts={}
    for k in proof.LIMITS:
        for b in BASE:
            dist=Counter(row[k][b]["direction"] for row in controls)
            item=counts[k+"/"+b]={key:dist[key] for key in ("faster","slower","mixed")}
            item["warnings"]=sum(row[k][b]["slow"]>=11 for row in controls)
    eligible={k:not counts[k+"/O"]["warnings"] and all(r[k]["O"]["direction"]=="faster"
              for r in live.values()) for k in proof.LIMITS}
    return dict(controls=counts,live=live,eligible=eligible)


def measure(folder,other):
    payload=(folder/"inputs.json").read_bytes()
    require(folder.resolve()!=other.resolve() and payload==(other/"inputs.json").read_bytes(),
            "different preparations")
    data=json.loads(payload)
    items=validate(data)
    for k in KEYS:
        for mode in ("test","trial"):
            a,b=folder/k/mode,other/k/mode
            require(not a.samefile(b) and a.read_bytes()==b.read_bytes() and
                    build.digest(a.read_bytes())==data["programs"][k][mode],"different programs")
    os.sched_setaffinity(0,{31})
    require(os.sched_getaffinity(0)=={31},"CPU")
    data["runs"]=[]
    with (folder/"processes.jsonl").open("x") as log:
        for i,seq in enumerate(ORDERS):
            for k in seq:
                times=driver.collect(folder/k/"trial",data["programs"][k]["trial"],items,False)
                row=dict(group=i,key=k,times=times)
                data["runs"].append(row)
                print(json.dumps(row,separators=(",",":")),file=log,flush=True)
            print(i+1,len(data["runs"]),flush=True)
    summary(data)
    with (folder/"result.json").open("x") as f:
        print(json.dumps(data,separators=(",",":")),file=f)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("folder",type=Path)
    cli.add_argument("--source",type=Path)
    cli.add_argument("--z8",type=Path)
    cli.add_argument("--other",type=Path)
    args=cli.parse_args()
    if args.action=="prepare":
        prepare(args.folder,args.source,args.z8)
    elif args.action=="time":
        measure(args.folder,args.other)
    else:
        print(json.dumps(summary(json.loads(args.folder.read_bytes())),indent=1))
