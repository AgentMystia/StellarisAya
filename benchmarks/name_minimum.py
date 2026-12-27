"""Compare only the condition code in the same name lookup and its same helpers."""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
import subprocess

from elftools.elf.elffile import ELFFile

from verification import name_minimum as proof,name_exact
from verification.root_flow import require
from . import name_parent as parent


KEYS="SCHT"
PAIRS=("SC","HT")
ORDER=[order for letters in (KEYS,"SHTC") for i in range(4)
       for row in (letters[i:]+letters[:i],) for order in (row,row[::-1])]
PLAN=parent.HERE/"name-min-plan.zh-CN.md"
CERT=parent.ROOT/"evidence/name-minimum.json"
HOST=0x600000
CPU=31


def sources():
    inputs=[Path(__file__),Path(proof.__file__),Path(parent.__file__),
            parent.HERE/"name_parent.cpp",PLAN,CERT,parent.META]
    return {p.name:parent.digest(p) for p in inputs}


def body():
    verified=name_exact.implementations()["system_copy"]
    lib,pc,_=name_exact.LIBS["system_copy"]
    data=lib.read_bytes()[pc:pc+name_exact.SIZE]
    require(sha256(data).hexdigest()==verified["body"] and len(data)==62,"host fragment")
    # JA in this short routine targets offset 64. Any out-of-domain
    # request terminates the trial instead of silently using another path.
    return data+b"\xcc\xcc\x0f\x0b"


def checked(folder,version):
    data=subprocess.run([folder/version,"check"],text=True,check=True,capture_output=True)
    expected=[(i,*x) for i,x in enumerate(parent.EXPECTED)]
    require([tuple(map(int,row.split())) for row in data.stdout.splitlines()]==expected,
            "parent check",version)


def pair(folder,letters):
    old,new=[(folder/k).read_bytes() for k in letters]
    pos,=ELFFile(BytesIO(old)).address_offsets(proof.POS,1)
    require(old[pos]==0x47 and new==old[:pos]+b"\x43"+old[pos+1:],
            "more than one byte changed",letters)
    return pos


def files(folder):
    return {k:parent.digest(folder/k) for k in (*KEYS,"shapes.inc")}


def build(folder,raw):
    require(__debug__ and sha256(raw).hexdigest()==parent.ORIGINAL,"wrong original")
    cert=json.loads(CERT.read_bytes())
    require(cert["queries"]["same_"+hex(proof.AFTER)]["status"]=="unsat" and
            cert["parent"]==sha256(raw[proof.length.START:proof.length.END_PC]).hexdigest(),
            "missing proof")
    name_exact.shape()
    folder.mkdir(mode=0o700,parents=True)
    parent.inputs(folder)
    changed=proof.trial(raw)
    piece=body()
    positions={}
    for letters in PAIRS:
        comparison=(HOST,piece) if letters=="HT" else None
        elements=[]
        for k,data in zip(letters,(raw,changed),strict=True):
            elements.append(parent.native(data,folder,k,stable_object=True,comparison=comparison))
            checked(folder,k)
        require(elements[0]==elements[1],"different helpers")
        positions[letters]=pair(folder,letters)
    inputs=dict(sources=sources(),files=files(folder),cpu=CPU,positions=positions,
                host=sha256(piece).hexdigest(),original=parent.ORIGINAL)
    (folder/"inputs.json").write_bytes(parent.blob(inputs))
    print(inputs["files"],positions)


def tasks(idx):
    row=[(j+idx//2*5)%12 for j in range(12)]
    return row[::-1] if idx&1 else row


def summarize(data):
    meta=data["inputs"]
    require(meta["sources"]==sources() and meta["cpu"]==CPU and meta["original"]==parent.ORIGINAL
            and set(meta["files"])==set(KEYS)|{"shapes.inc"} and
            len(set(meta["files"].values()))==5 and set(meta["positions"])==set(PAIRS) and
            data["order"]==ORDER and len(data["runs"])==64,"incomplete trial")
    samples={name:{k:[] for k in KEYS} for name in parent.TASKS}
    for n,run in enumerate(data["runs"]):
        i=n//4
        k=ORDER[i][n%4]
        require((run["round"],run["key"])==(i,k),"unexpected process")
        for j,values in zip(tasks(i),run["results"],strict=True):
            task,reps,result,visited,ns=values
            require(task==j and reps==(8192 if 5<=j<=10 and j!=7 else 512)
                    and (result,visited)==parent.EXPECTED[j] and type(ns) is int and ns>0,
                    "unexpected task",k,j)
            samples[parent.TASKS[j]][k].append(ns/reps)
    output={}
    for name,sample in samples.items():
        row=output[name]={}
        for k,times in sample.items():
            require(len(times)==16,"samples")
            row[k]=dict(median=median(times),worst=max(times),
                        spread=100*(max(times)-min(times))/median(times))
        for control,trial in PAIRS:
            changes=[100*(y/x-1) for x,y in zip(sample[control],sample[trial],strict=True)]
            typical=median(changes)
            margin=max(row[control]["spread"],row[trial]["spread"])
            slower=sum(c>0 for c in changes)
            verdict="mixed"
            if abs(typical)>margin and all(c*typical>0 for c in changes):
                verdict="faster" if typical<0 else "slower"
            row[control+trial]=dict(changes=changes,change=typical,slower=slower,
                                    direction=verdict,warning=slower>=15)
    eligible=all(output["none"][p]["direction"]=="faster" and
                 not any(r[p]["warning"] for r in output.values()) for p in PAIRS)
    return dict(cases=output,eligible=eligible)


def measure(folder,other):
    require(folder.resolve()!=other.resolve(),"need independent preparations")
    manifest=(folder/"inputs.json").read_bytes()
    meta=json.loads(manifest)
    require(manifest==(other/"inputs.json").read_bytes() and files(folder)==files(other)==meta["files"]
            and sources()==meta["sources"] and meta["cpu"]==CPU,"different preparations")
    for directory in (folder,other):
        for p in PAIRS:
            require(pair(directory,p)==meta["positions"][p],"changed location")
    os.sched_setaffinity(0,{CPU})
    require(os.sched_getaffinity(0)=={CPU},"affinity")
    data=dict(inputs=meta,order=ORDER,runs=[])
    with (folder/"runs.jsonl").open("x") as log:
        for i,order in enumerate(ORDER):
            for k in order:
                cmd=subprocess.run([folder/k,str(i)],check=True,capture_output=True,text=True)
                rows=[list(map(int,line.split())) for line in cmd.stdout.splitlines()]
                trial=dict(round=i,key=k,results=rows)
                print(json.dumps(trial,separators=(",",":")),file=log,flush=True)
                data["runs"].append(trial)
            print(i+1,order,flush=True)
    require(files(folder)==files(other)==meta["files"],"inputs changed")
    summarize(data)
    with (folder/"result.json").open("xb") as out:
        out.write(parent.blob(data))
    return data


def display(data):
    stats=summarize(data)
    for name,row in stats["cases"].items():
        print(name,*(f"{row[k]['median']:.2f}" for k in KEYS),
              *(f"{p} {row[p]['change']:+.3f}% {row[p]['slower']}/16 {row[p]['direction']}" for p in PAIRS))
    print("eligible",stats["eligible"])


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("build","time","report"))
    cli.add_argument("folder",type=Path)
    cli.add_argument("--other",type=Path)
    cli.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    args=cli.parse_args()
    if args.action=="build":
        build(args.folder.resolve(),args.stock.read_bytes())
    elif args.action=="time":
        if not args.other:
            cli.error("specify --other with the second preparation")
        display(measure(args.folder.resolve(),args.other.resolve()))
    else:
        display(json.loads(args.folder.read_bytes()))
