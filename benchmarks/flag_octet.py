"""Run the exact country workloads with a delayed low-byte decision."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path

from elftools.elf.elffile import ELFFile

from patcher import build
from verification import flag_octet as proof
from verification.root_flow import require
from . import flag_country as country,flag_trace as driver


BASE=("O","R","I","Z8")
CHANGES=dict(ADD="plus",INC="step",SUB="minus")
KEYS=(*BASE,*CHANGES)
ORDERS=tuple(row for i in range(len(KEYS)) for direct in (KEYS[i:]+KEYS[:i],)
             for row in (direct,direct[::-1]))
PARENT=country.old.HERE/"flag-country.json"
PLAN=country.old.HERE/"flag-octet-plan.zh-CN.md"
CERT=country.EVIDENCE/"flag-octet.json"


def references():
    return {p.name:build.digest(p.read_bytes()) for p in (Path(__file__),Path(proof.__file__),PLAN,PARENT,CERT)}


def prior():
    old=json.loads(PARENT.read_bytes())
    country.validate(old)
    require(len(old["runs"])==98,"incomplete previous trial")
    report=json.loads(CERT.read_bytes())
    require(report["parent"]==proof.PARENT==old["programs"]["Z8"]["parent"] and
            report["helper"]==old["programs"]["Z8"]["pieces"]["scan"],"unproved grouped body")
    return old,report


def build_one(path,programs,label,source,verified):
    name=label if label in BASE else "Z8"
    path.mkdir()
    entry={}
    for mode in ("test","trial"):
        raw=(source/name/mode).read_bytes()
        require(build.digest(raw)==programs[name][mode],"different existing fixture")
        if label in CHANGES:
            code=bytearray(raw)
            elf=ELFFile(BytesIO(raw))
            pc,=elf.address_offsets(proof.START,proof.END-proof.START)
            start=pc+proof.SHORT-proof.START
            tail=pc+proof.TAIL-proof.START
            end=pc+proof.END-proof.START
            require(build.digest(raw[pc:end])==programs[name]["pieces"]["predicate"],"different predicate")
            code[start:start+9]=proof.OPS[CHANGES[label]]+bytes.fromhex("7e19 4839c1 75f1")
            code[tail:end]=proof.RELAY
            record=verified["variants"][CHANGES[label]]
            require(build.digest(code[pc:end])==record["predicate"] and len(code)==len(raw) and
                    raw[:start]==code[:start] and raw[start+9:tail]==code[start+9:tail] and
                    raw[end:]==code[end:],"wrong change")
            current=bytes(code)
        else:
            current=raw
        elf=ELFFile(BytesIO(current))
        for section,part in ((".observations","_data"),(".task","_code")):
            require(build.digest(elf.get_section_by_name(section).data())==programs[name][mode+part],
                    "different task")
        product=path/mode
        with product.open("xb") as dst:
            dst.write(current)
        product.chmod(0o500)
        entry[mode]=build.digest(current)
    return entry


def prepare(folder,source):
    old,certificate=prior()
    inputs=json.loads((source/"inputs.json").read_bytes())
    require(inputs=={k:v for k,v in old.items() if k!="runs"},"reference inputs")
    folder.mkdir(mode=0o700)
    programs={}
    for label in KEYS:
        path=folder/label
        programs[label]=build_one(path,old["programs"],label,source,certificate)
        driver.collect(path/"test",programs[label]["test"],old["records"],True)
    data=dict(references=references(),programs=programs,cpu=old["cpu"],records=old["records"])
    validate(data)
    with (folder/"inputs.json").open("x") as out:
        print(json.dumps(data,indent=1),file=out)
    print(len(programs),len(data["records"]),build.digest((folder/"inputs.json").read_bytes()))


def validate(data):
    old,certificate=prior()
    require(data["references"]==references() and data["records"]==old["records"] and
            data["cpu"]==old["cpu"] and tuple(data["programs"])==KEYS,"unknown inputs")
    for mode in ("test","trial"):
        require(len({p[mode] for p in data["programs"].values()})==len(KEYS),"duplicates")
        for key in BASE:
            require(data["programs"][key][mode]==old["programs"][key][mode],"different reference")
    for key in CHANGES.values():
        stats=certificate["variants"][key]
        require(stats["signals"]["output"]==certificate["stock_faults"]["output"] and
                all(x["status"]=="unsat" for x in stats["proof"]["queries"].values()) and
                stats["changed"]["status"]=="sat","no path certificate")
    return data["records"]


def results(data):
    records=validate(data)
    sample={k:[] for k in KEYS}
    order=((i,key) for i,series in enumerate(ORDERS) for key in series)
    for row,(i,key) in zip(data["runs"],order,strict=True):
        require((row["group"],row["key"])==(i,key) and len(row["times"])==len(records)
                and all(type(t) is int and t>0 for t in row["times"]),"invalid process")
        sample[key].append(row["times"])
    table={}
    for j,row in enumerate(records):
        table[row["name"]]={k:{ref:driver.compare([v[j] for v in sample[k]],[v[j] for v in sample[ref]],
                                                   row["total"]) for ref in BASE} for k in KEYS}
    return table


def summary(data):
    table=results(data)
    trials={k:v for k,v in table.items() if k.startswith("live/")}
    synthetic=[v for k,v in table.items() if k.startswith("control/")]
    statuses={}
    for k in CHANGES:
        scores=statuses[k]={}
        for b in BASE:
            counts=Counter(r[k][b]["direction"] for r in synthetic)
            scores[b]={v:counts[v] for v in ("faster","slower","mixed")}
            scores[b]["warnings"]=sum(r[k][b]["slow"]>=13 for r in synthetic)
        scores["passed"]=not scores["O"]["warnings"] and all(r[k]["O"]["direction"]=="faster"
                                                             for r in trials.values())
    return dict(status=statuses,live=trials)


def measure(folder):
    data=json.loads((folder/"inputs.json").read_bytes())
    records=validate(data)
    os.sched_setaffinity(0,{data["cpu"]})
    data["runs"]=[]
    with (folder/"processes.jsonl").open("x") as log:
        for group,sequence in enumerate(ORDERS):
            for key in sequence:
                values=driver.collect(folder/key/"trial",data["programs"][key]["trial"],records,False)
                row=dict(group=group,key=key,times=values)
                print(json.dumps(row,separators=(",",":")),file=log,flush=True)
                data["runs"].append(row)
            print(group+1,len(data["runs"]),flush=True)
    summary(data)
    with (folder/"result.json").open("x") as out:
        print(json.dumps(data,separators=(",",":")),file=out)


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("prepare","time","report"))
    parser.add_argument("path",type=Path)
    parser.add_argument("--from-country",type=Path)
    args=parser.parse_args()
    if args.action=="prepare":
        if not args.from_country:
            parser.error("--from-country is required")
        prepare(args.path,args.from_country)
    elif args.action=="time":
        measure(args.path)
    else:
        print(json.dumps(summary(json.loads(args.path.read_bytes())),indent=1))
