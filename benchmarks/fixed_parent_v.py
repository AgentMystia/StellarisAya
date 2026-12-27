"""Run only the preselected V in the five unchanged parent fixtures."""
from argparse import ArgumentParser
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess

from elftools.elf.elffile import ELFFile

from verification import fixed_literal as proof
from . import fixed_parent as parent,fixed_literal as local
from .fixed_parent import HERE,ROOT,build,require,compare


LEAF=HERE/"fixed-literal.json"
PREVIOUS=HERE/"fixed-parent.json"
ORDER=("OV","VO")*6


def inputs():
    baseline=json.loads(PREVIOUS.read_bytes())
    result=parent.analyze(baseline)
    require(not result["advance"] and result["useful"]==dict(filter=False,clamp=False,each=True),
            "wrong first comparison")
    study=json.loads(LEAF.read_bytes())
    require(local.analyze(study)["next"]=="V","not selected")
    refs={str(path.relative_to(ROOT)):build.digest(path.read_bytes()) for path in
          (PREVIOUS,LEAF,Path(__file__),Path(local.__file__),Path(parent.__file__))}
    return baseline,study["functions"]["V"],refs


def validate(data):
    base,identity,refs=inputs()
    require(data["records"]==base["records"] and data["sources"]==refs and
            data["cpu"]==base["cpu"]==31 and set(data["programs"])==set("OV"),"study change")
    o,v=[data["programs"][k] for k in "OV"]
    require(o==base["programs"]["O"] and v["function"]==identity and
            v["outside"]==o["outside"] and v["other"]==o["other"] and
            len({p[m] for p in (o,v) for m in ("watch","trial")})==4 and
            data["negative"].endswith("conversion result"),"different driver")
    return data["records"]


def prepare(folder,source,stock):
    base,identity,refs=inputs()
    require(json.loads((source/"inputs.json").read_bytes())=={k:v for k,v in base.items() if k!="runs"},
            "wrong template")
    raw=stock.read_bytes()
    require(build.digest(raw)==proof.ORIGINAL,"wrong stock image")
    good=proof.segment(raw,"V")
    require(proof.prove(good,"V")["digest"]==identity,"wrong arithmetic")
    _,_,wrong=proof.mutants(good,"V")[0]
    first=base["programs"]["O"]
    second=dict(function=identity)
    folder.mkdir(mode=0o700)
    for k in "OV":
        dst=folder/k
        dst.mkdir()
        for mode,external in (("trial","outside"),("watch","other")):
            image=(source/"O"/mode).read_bytes()
            require(build.digest(image)==first[mode],"template program")
            elf=ELFFile(BytesIO(image))
            at,=elf.address_offsets(proof.START,len(good))
            head,tail=image[:at],image[at+len(good):]
            require(image[at:at+len(good)]==raw[proof.START:proof.END] and
                    build.digest(head+tail)==first[external],"template position")
            if k=="V":
                image=head+good+tail
                second[mode]=build.digest(image)
                second[external]=build.digest(head+tail)
                if mode=="watch":
                    bad=dst/"wrong"
                    bad.write_bytes(head+wrong+tail)
                    bad.chmod(0o500)
                    proc=subprocess.run(["./wrong","check"],cwd=dst,capture_output=True,timeout=30)
                    negative=proc.stderr.decode().strip()
                    require(proc.returncode==9 and negative.endswith("conversion result"),"missed sign")
            (dst/mode).write_bytes(image)
            (dst/mode).chmod(0o500)
        answers,_=parent.run(dst,first if k=="O" else second,True)
        require(answers==base["records"],"call or parent results")
    data=dict(sources=refs,cpu=31,records=base["records"],programs=dict(O=first,V=second),negative=negative)
    validate(data)
    with (folder/"inputs.json").open("x") as f:
        print(json.dumps(data,sort_keys=True,indent=1),file=f)
    print(negative,build.digest((folder/"inputs.json").read_bytes()))


def analyze(data):
    records=validate(data)
    times={k:[] for k in "OV"}
    for (i,k),r in zip(((i,k) for i,seq in enumerate(ORDER) for k in seq),data["runs"],strict=True):
        require((r["group"],r["key"])==(i,k) and len(r["times"])==len(records) and
                all(type(t) is int and t>0 for t in r["times"]),"group")
        times[k].append(r["times"])
    table={}
    for j,(name,n,total,hits,_,_) in enumerate(records):
        v,o=[[r[j] for r in times[k]] for k in "VO"]
        table[name]=compare(v,o,total)|dict(control=compare(o,o,total)["ns"],visits=hits)
    faster=[n for n,v in table.items() if v["direction"]=="faster"]
    slower=[n for n,v in table.items() if v["direction"]=="slower"]
    warnings=[n for n,v in table.items() if v["slow"]>=11]
    useful={k:any(n.startswith(k+"/") and table[n]["visits"] for n in faster) for k in ("filter","clamp","each")}
    return dict(rows=table,warnings=warnings,faster=faster,slower=slower,useful=useful,
                advance=not warnings and all(useful.values()))


def measure(folder,second):
    content=(folder/"inputs.json").read_bytes()
    require(folder.resolve()!=second.resolve() and content==(second/"inputs.json").read_bytes(),"independence")
    data=json.loads(content)
    records=validate(data)
    for k in "OV":
        for mode in ("watch","trial"):
            a,b=[root/k/mode for root in (folder,second)]
            require(not a.samefile(b) and a.read_bytes()==b.read_bytes() and
                    build.digest(a.read_bytes())==data["programs"][k][mode],"different builds")
    os.sched_setaffinity(0,{31})
    require(os.sched_getaffinity(0)=={31},"CPU")
    data["runs"]=[]
    with (folder/"processes.jsonl").open("x") as log:
        for i,seq in enumerate(ORDER):
            for k in seq:
                answers,times=parent.run(folder/k,data["programs"][k],False)
                require(answers==[r[:4]+[0,r[-1]] for r in records],"changed outcome")
                row=dict(key=k,group=i,times=times)
                data["runs"].append(row)
                print(json.dumps(row,separators=(",",":")),file=log,flush=True)
            print(i+1,len(data["runs"]),flush=True)
    selection=analyze(data)
    with (folder/"times.json").open("x") as f:
        print(json.dumps(data,sort_keys=True,indent=1),file=f)
    print(selection["useful"],selection["warnings"],selection["advance"])


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("folder",type=Path)
    cli.add_argument("--source",type=Path)
    cli.add_argument("--stock",type=Path)
    cli.add_argument("--other",type=Path)
    args=cli.parse_args()
    if args.action=="prepare":
        prepare(args.folder,args.source,args.stock)
    elif args.action=="time":
        measure(args.folder,args.other)
    else:
        print(json.dumps(analyze(json.loads(args.folder.read_bytes())),indent=1))
