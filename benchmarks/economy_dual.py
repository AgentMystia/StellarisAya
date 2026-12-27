"""Full category and resource parents, including both cold and hot inputs."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
import subprocess
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL, RELEASE, build
from verification import economy_dual as d, economy_dual_cases as tests, economy_dual_paths as paths
from verification.root_flow import require
from . import ordered_scan as parent, resource_gate as history


KEYS = ("O", "R", "B8", "B16")
ORDERS = tuple(tuple(KEYS["ORBX".index(c)] for c in order)
               for order in ("ORBX", "RXOB", "XBRO", "BOXR", "RXOB", "ORBX", "BOXR", "XBRO"))
LENGTHS = history.LENGTHS
PLAN = parent.HERE/"economy-dual-plan.zh-CN.md"
CPU, WORK = 31, 512
CASES = [f"{key}/{shape}/{n}" for key in ("category","resource") for n in LENGTHS for shape in parent.CASES]
RUNNER = parent.HERE/"ordered_scan.c"


def sources():
    return {str(p.relative_to(parent.HERE.parent)):build.digest(p.read_bytes()) for p in (
        PLAN, RUNNER, Path(__file__), Path(parent.__file__), Path(history.__file__),
        Path(d.__file__), Path(tests.__file__), Path(paths.__file__), d.SOURCE,
        tests.native.SOURCE, history.HISTORICAL)}


def save(path,data):
    with path.open("x") as f:
        f.write(json.dumps(data,sort_keys=True,indent=1)+"\n")


def check(folder,raw,built):
    result = dict(stock=ORIGINAL, inputs=d.upstream(raw), algebra=paths.arithmetic(), programs={})
    for name, pieces in built.items():
        entries = {}
        for site, piece in pieces.items():
            cert = paths.proof(raw,piece)
            evidence = tests.vectors(raw,pieces,site)
            controls = tests.negatives(raw,pieces,site)
            entries[site] = dict(proof=cert, tests=evidence, controls=controls)
            print(name,site,len(piece.body),"bytes",len(cert["status"]),"obligations",
                  dict(evidence["totals"]),flush=True)
        result["programs"][name] = dict(pieces=d.manifest(pieces), entries=entries)
    result["signals"]={}
    for value in (0,11):
        records = result["signals"][str(value)] = {}
        for key, pieces in ({"O":{}} | built).items():
            observations,record = tests.signals(folder/f"signals-{key}-{value}",raw,pieces,value)
            if key=="O":
                stock=observations
            require(observations==stock,"native fault state",key,value)
            records[key]=record
    return result


def make_trial(folder, original_dir, raw, parts):
    """Relink an intact reference harness, then apply just the two checked loop tails."""
    folder.mkdir(mode=0o700)
    source = (original_dir/"segments.S").read_text()
    extra = d.extra_asm(folder, parts)
    (folder/"segments.S").write_text(source+"\n"+extra)
    script = (original_dir/"layout.ld").read_text()
    require(script.count("runner PT_LOAD")==1 and script.count(".ord_zero ")==1, "changed harness layout")
    base = d.AT["econ_category"] & -4096
    script = script.replace("runner PT_LOAD","dual PT_LOAD FLAGS(5); runner PT_LOAD")
    script = script.replace(".ord_zero ",f".dual {base:#x} : {{ *(.dual) }} :dual\n.ord_zero ")
    (folder/"layout.ld").write_text(script)
    subprocess.run(["gcc","-c","segments.S","-o","segments.o"],cwd=folder,check=True)
    subprocess.run(["ld","--build-id=none","-T","layout.ld","segments.o",original_dir/"runner.o",
                    "-o","parent"],cwd=folder,check=True)
    program = folder/"parent"
    binary = bytearray(program.read_bytes())
    require(len(binary)<1 << 20, "not an isolated test executable")
    elf = ELFFile(BytesIO(binary))
    for name, piece in parts.items():
        for address, change in piece.changes.items():
            at, = elf.address_offsets(address,len(change))
            require(binary[at:at+len(change)] == raw[address:address+len(change)],"different parent")
            binary[at:at+len(change)] = change
    program.write_bytes(binary)
    program.chmod(0o500)
    elf = ELFFile(BytesIO(binary))
    for name, piece in parts.items():
        section=elf.get_section_by_name(".ord_"+name.removeprefix("econ_"))
        start=section["sh_addr"]
        require(section.data() == piece.projection(raw,start,start+section.data_size),"other parent change")
    return d.verify_fixture(program,parts,raw)


def run(program, digest, *, dry):
    require(build.digest(program.read_bytes())==digest, "changed test harness")
    output = subprocess.check_output([program], timeout=120)
    values,times=[],[]
    for label,(p,i,n,calls,answer,events,ns) in zip(CASES,parent.RECORD.iter_unpack(output),strict=True):
        require(label==f"{parent.PARENTS[p]}/{parent.CASES[i]}/{n}" and
                (ns==1 if dry else ns>1) and calls>0,"unexpected trial",label)
        values.append([calls,answer,events])
        times.append(ns)
    return values, times


def link(folder, raw, built, *, dry):
    folder.mkdir(mode=0o700)
    driver=history.driver(dry)
    line="for (int p = 1; p < 2; ++p)"
    require(driver.count(line)==1, "changed resource fixture")
    (folder/RUNNER.name).write_text(driver.replace(line,"for (int p = 0; p < 2; ++p)"))
    records = {}
    expected = None
    for key in KEYS:
        trial=folder/key
        if key in ("O","R"):
            path=d.STOCK if key=="O" else parent.PRIVATE/"v9/stellaris"
            with patch.object(parent,"HERE",folder):
                digest = parent.link_checked(path,trial,LENGTHS,WORK,
                                             raw if key=="O" else path.read_bytes(),
                                             ORIGINAL if key=="O" else RELEASE)["executable"]
        else:
            digest = make_trial(trial,folder/"O",raw,built[key])
        program=trial/"parent"
        elf=ELFFile(BytesIO(program.read_bytes()))
        records[key]=dict(program=digest,runner=build.digest(elf.get_section_by_name(".runner").data()))
        if dry:
            current,_=run(program,digest,dry=True)
            if expected is None:
                expected=current
            require(current==expected,"different output or virtual callback",key)
    return records,expected


def validate(plan):
    require(plan["sources"]==sources() and plan["cpu"]==CPU and plan["work"]==WORK and
            plan["order"]==[list(r) for r in ORDERS] and plan["cases"]==CASES, "changed plan")
    for column in zip(*ORDERS,strict=True):
        require(Counter(column)==dict.fromkeys(KEYS,2),"unbalanced positions")
    require(Counter((a,b) for row in ORDERS for a,b in zip(row,row[1:])) ==
            {(a,b):2 for a in KEYS for b in KEYS if a!=b},"unbalanced predecessors")
    historical=json.loads(history.HISTORICAL.read_bytes())
    known={k:v for k,v in zip(historical["cases"],historical["answers"],strict=True)
           if k.startswith(("category/","resource/"))}
    current=dict(zip(CASES,plan["answers"],strict=True))
    require(len(known)==208 and all(current[k]==v for k,v in known.items()),"different earlier input")
    for stage in ("dry","timed"):
        rows=plan[stage]
        require(set(rows)==set(KEYS) and len({v["runner"] for v in rows.values()})==1 and
                len({v["program"] for v in rows.values()})==len(rows),"changed harness")
    return plan["answers"]


def prepare(folder):
    folder.mkdir(mode=0o700,parents=True)
    raw=d.stock()
    built={k:d.assemble(folder/("fragments-"+k),raw,k) for k in d.WIDTHS}
    evidence=check(folder,raw,built)
    save(folder/"proof.json",evidence)
    dry,expected=link(folder/"dry",raw,built,dry=True)
    candidates,_=link(folder/"timed",raw,built,dry=False)
    plan=dict(sources=sources(),proof=build.digest((folder/"proof.json").read_bytes()),
              work=WORK,cpu=CPU,order=[list(r) for r in ORDERS],dry=dry,timed=candidates,
              cases=CASES,answers=expected)
    validate(plan)
    save(folder/"plan.json",plan)
    print("untimed",len(CASES),"tasks",build.digest((folder/"plan.json").read_bytes()),flush=True)
    return plan


def measure(folder):
    plan=json.loads((folder/"plan.json").read_bytes())
    answers=validate(plan)
    require(plan["proof"]==build.digest((folder/"proof.json").read_bytes()),"changed certificate")
    os.sched_setaffinity(0,{CPU})
    require(os.sched_getaffinity(0)=={CPU},"incorrect CPU")
    series=[]
    with (folder/"runs.jsonl").open("x") as out:
        for i,order in enumerate(ORDERS):
            for slot,key in enumerate(order):
                values,times=run(folder/"timed"/key/"parent",plan["timed"][key]["program"],dry=False)
                require(values==answers,"answer or callback count",i,key)
                row=dict(round=i,slot=slot,key=key,ns=times)
                print(json.dumps(row,separators=(",",":")),file=out,flush=True)
                series.append(row)
    with (folder/"result.json").open("x") as out:
        print(json.dumps(dict(plan=plan,runs=series),separators=(",",":")),file=out)


def summarize(data):
    answers=validate(data["plan"])
    values={k:[] for k in KEYS}
    for p,row in enumerate(data["runs"]):
        i,j=divmod(p,len(KEYS))
        require(i<len(ORDERS) and (row["round"],row["slot"],row["key"])==(i,j,ORDERS[i][j]) and
                len(row["ns"])==len(CASES) and all(type(t) is int and t>1 for t in row["ns"]),
                "wrong timing row",p)
        values[row["key"]].append(row["ns"])
    require(len(data["runs"])==32,"missing process")
    result={}
    for i,label in enumerate(CASES):
        samples={k:[r[i] for r in rows] for k,rows in values.items()}
        comparisons={}
        for candidate in d.WIDTHS:
            for reference in ("O","R"):
                a,b=samples[candidate],samples[reference]
                changes=[100*(x/y-1) for x,y in zip(a,b,strict=True)]
                direction="mixed"
                if abs(median(changes)) > 100*max((max(x)-min(x))/median(x) for x in (a,b)):
                    if max(changes)<0:
                        direction="faster"
                    if min(changes)>0:
                        direction="slower"
                comparisons[candidate+"/"+reference]=dict(pct=median(changes),direction=direction,
                                                           slower=sum(t>0 for t in changes),changes=changes)
        result[label]=dict(ns={k:median(v)/answers[i][0] for k,v in samples.items()},
                           worst={k:max(v)/answers[i][0] for k,v in samples.items()},pairs=comparisons)
    return result


def display(data):
    result=summarize(data)
    for key in ("category","resource"):
        for lengths,label in ((range(34),"short"),(history.HOT,"live_lengths"),(LENGTHS,"all")):
            rows={k:v for k,v in result.items() if k.startswith(key+"/") and int(k.split("/")[-1]) in lengths}
            for pair in ("B8/O","B16/O","B8/R","B16/R"):
                items=[v["pairs"][pair] for v in rows.values()]
                print(key,label,pair,dict(Counter(x["direction"] for x in items)),
                      "warnings",sum(x["slower"]>=7 for x in items))
        for n in (1,2,3,8,16,31,32,33,108,211,337):
            print(key,"miss",n,*[f'{result[f"{key}/miss/{n}"]["ns"][k]:.3f}' for k in KEYS])


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("path",type=Path)
    cli.add_argument("--receipt",type=Path)
    args=cli.parse_args()
    output=args.path.resolve()
    if args.action=="prepare":
        current=prepare(output)
        if args.receipt:
            saved=json.loads(args.receipt.read_bytes())
            summarize(saved)
            require(current==saved["plan"],"different non-timed rebuild")
    elif args.action=="time":
        measure(output)
    else:
        display(json.loads(output.read_bytes()))
