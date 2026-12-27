"""Time the country predicate using a natural signed prefix and a bounded page-tail loop."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

from patcher import build
from verification import flag_signed as proof
from verification.root_flow import require
from . import flag_country as parent,flag_trace as driver,resource_signed as stats


BASE=("O","R","I","Z8")
KEYS=BASE+tuple(proof.BYTE)
ORDERS=tuple(order for i in range(len(KEYS)) for row in (KEYS[i:]+KEYS[:i],)
             for order in (row,row[::-1]))
PARENT=parent.old.HERE/"flag-country.json"
CERT=parent.EVIDENCE/"flag-signed.json"
PLAN=parent.old.HERE/"flag-signed-plan.zh-CN.md"


def sources():
    return {str(p.relative_to(PLAN.parents[1])):build.digest(p.read_bytes()) for p in (
             Path(__file__),Path(parent.__file__),Path(proof.__file__),proof.SOURCE,Path(stats.__file__),
             PARENT,CERT,PLAN)}


def baseline():
    old=json.loads(PARENT.read_bytes())
    parent.validate(old)
    require(len(old["runs"])==98 and old["cpu"]==31,"original timing")
    return old


def link(temp,folder,source,label,records):
    areas=parent.slices(source,"Z8")
    fixture=proof.fixture(source,label)
    areas["get_table"]=(parent.GET,fixture[parent.GET:proof.END],5)
    areas["scan"]=(proof.HELPER,fixture[proof.HELPER:proof.HELPER+proof.SIZE],5)
    parent.compile_sections(temp,areas)
    result=dict(parent=proof.PARENT)
    folder.mkdir()
    for mode in ("test","trial"):
        subprocess.run(["ld","--build-id=none","-T","layout.ld","units.o",mode+".o","-o","assembled"],
                       cwd=temp,check=True)
        raw=(temp/"assembled").read_bytes()
        parts=parent.linked(raw,areas,label)
        require(result.setdefault("pieces",parts)==parts,"changed code")
        path=folder/mode
        with path.open("xb") as dst:
            dst.write(raw)
        path.chmod(0o500)
        elf=ELFFile(BytesIO(raw))
        result[mode]=build.digest(raw)
        result[mode+"_code"]=build.digest(elf.get_section_by_name(".task").data())
        result[mode+"_data"]=build.digest(elf.get_section_by_name(".observations").data())
        if mode=="test":
            driver.collect(path,result[mode],records,True)
    return result


def prepare(folder,stock,z8):
    old=baseline()
    data,records=parent.source.header(parent.select(parent.old.PRIVATE.parent/"live"))
    require(build.digest(data)==old["header"] and records==old["records"],"changed observations")
    folder.mkdir(mode=0o700)
    with TemporaryDirectory(dir=folder) as tmp:
        temp=Path(tmp)
        earlier=parent.programs(temp,folder,stock,z8,data,records)
        require(earlier==old["programs"],"different parent compilation")
        programs={k:earlier[k] for k in BASE}
        raw=z8.read_bytes()
        for label in proof.BYTE:
            programs[label]=link(temp,folder/label,raw,label,records)
    document=dict(sources=sources(),cpu=old["cpu"],records=records,header=old["header"],programs=programs)
    validate(document)
    with (folder/"inputs.json").open("x") as dst:
        print(json.dumps(document,indent=1),file=dst)
    print(len(programs),len(records),build.digest((folder/"inputs.json").read_bytes()))


def validate(data):
    old=baseline()
    cert=json.loads(CERT.read_bytes())
    require(data["sources"]==sources() and data["records"]==old["records"] and
            data["cpu"]==old["cpu"] and data["header"]==old["header"],"unexpected inputs")
    images=data["programs"]
    require(tuple(images)==KEYS and all(images[k]==old["programs"][k] for k in BASE),"baseline")
    for mode in ("test","trial"):
        require(len({p[mode] for p in images.values()})==len(KEYS) and
                all(len({p[mode+part] for p in images.values()})==1 for part in ("_code","_data")),
                "inconsistent trial program")
    for k in proof.BYTE:
        row=cert["variants"][k]
        require(images[k]["parent"]==cert["parent"]==images["Z8"]["parent"] and
                images[k]["pieces"]==images["Z8"]["pieces"]|dict(predicate=row["predicate"],scan=row["helper"]),
                "unverified getter or loop")
        require({name for name,answer in row["queries"].items() if answer["status"]=="sat"}==
                {"byte_equal_before_end","carry_witness"} and
                cert["signals"][k]["output"]==cert["signals"]["original"]["output"] and
                cert["signals"]["naive"]["changes"]>0,"missing verification")
    return data["records"]


def results(data):
    inputs=validate(data)
    samples={k:[] for k in KEYS}
    for row,(i,key) in zip(data["runs"],((i,k) for i,r in enumerate(ORDERS) for k in r),strict=True):
        require(row["group"]==i and row["key"]==key and len(row["times"])==len(inputs)
                and all(type(t) is int and t>0 for t in row["times"]),"incomplete group")
        samples[key].append(row["times"])
    table={}
    for j,test in enumerate(inputs):
        series={k:[values[j] for values in rows] for k,rows in samples.items()}
        table[test["name"]]={k:{b:stats.compare(v,series[b],test["total"]) for b in BASE}
                             for k,v in series.items()}
    return table


def summary(data):
    table=results(data)
    live={name:v for name,v in table.items() if name.startswith("live/")}
    controls=[v for name,v in table.items() if name.startswith("control/")]
    require(len(controls)==72 and len(live)==6,"missing workloads")
    status={}
    for k in proof.BYTE:
        for b in BASE:
            rows=[v[k][b] for v in controls]
            count=Counter(x["direction"] for x in rows)
            group=status[k+"/"+b]={d:count[d] for d in ("faster","slower","mixed")}
            group["warnings"]=sum(row["slow"]>=11 for row in rows)
    eligible={k:all(row[k]["O"]["direction"]=="faster" for row in live.values())
              and not status[k+"/O"]["warnings"] for k in proof.BYTE}
    return dict(eligible=eligible,controls=status,live=live)


def measure(folder,second):
    contents=(folder/"inputs.json").read_bytes()
    require(folder.resolve()!=second.resolve() and contents==(second/"inputs.json").read_bytes(),
            "need two preparations")
    data=json.loads(contents)
    items=validate(data)
    for k in KEYS:
        for mode in ("test","trial"):
            a,b=folder/k/mode,second/k/mode
            require(not a.samefile(b) and a.read_bytes()==b.read_bytes()
                    and build.digest(a.read_bytes())==data["programs"][k][mode],"independent binaries")
    os.sched_setaffinity(0,{data["cpu"]})
    require(os.sched_getaffinity(0)=={data["cpu"]},"affinity")
    data["runs"]=[]
    with (folder/"processes.jsonl").open("x") as log:
        for i,order in enumerate(ORDERS):
            for k in order:
                raw=driver.collect(folder/k/"trial",data["programs"][k]["trial"],items,False)
                row=dict(group=i,key=k,times=raw)
                print(json.dumps(row,separators=(",",":")),file=log,flush=True)
                data["runs"].append(row)
            print(i+1,len(data["runs"]),flush=True)
    summary(data)
    with (folder/"result.json").open("x") as out:
        print(json.dumps(data,separators=(",",":")),file=out)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("path",type=Path)
    cli.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    cli.add_argument("--z8",type=Path)
    cli.add_argument("--other",type=Path)
    args=cli.parse_args()
    if args.action=="prepare":
        if not args.z8:
            cli.error("supply --z8")
        prepare(args.path,args.stock,args.z8)
    elif args.action=="time":
        if not args.other:
            cli.error("supply --other")
        measure(args.path,args.other)
    else:
        print(json.dumps(summary(json.loads(args.path.read_bytes())),indent=1))
