"""Run the delayed-entry designs only as isolated full-call fixtures."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

from patcher import build
from verification import flag_prefix as verify,flag_page_paths as paths
from verification.flag_prefix import ALL,PFX,reference
from verification.root_flow import require
from . import flag_page as prior


PLAN=prior.HERE/"flag-prefix-plan.zh-CN.md"
BASE=prior.HERE/"flag-page.json"
ORDERS=tuple(order for i in range(len(ALL)) for direct in (ALL[i:]+ALL[:i],)
             for order in (direct,direct[::-1]))
CONTROLS=("O","Z8")


def sources():
    return prior.ingredients()|{p.name:build.digest(p.read_bytes()) for p in
           (Path(__file__),PLAN,BASE,Path(verify.__file__),Path(paths.__file__))}


def build_program(source,folder,old,data,k):
    folder.mkdir()
    result={}
    for label in ("trial","test"):
        binary=(source/reference(k)/label).read_bytes()
        require(build.digest(binary)==old["programs"][reference(k)][label],"unknown runner")
        elf=ELFFile(BytesIO(binary))
        fixed=bytearray(binary)
        for a,payload in verify.sections(data,k).items():
            s=elf.get_section_by_name(".guest_predicate" if a==verify.START else ".guest_scan")
            require(s["sh_addr"]==a and len(payload)==s.data_size and s["sh_flags"]==6,"invalid section")
            pos,=elf.address_offsets(a,len(payload))
            require(pos==s["sh_offset"],"file mapping")
            fixed[pos:pos+len(payload)]=payload
        updated=ELFFile(BytesIO(fixed))
        for a,payload in verify.sections(data,k).items():
            addr,=updated.address_offsets(a,len(payload))
            require(fixed[addr:addr+len(payload)]==payload,"wrong address or bytes")
        require(elf.header==updated.header and len(binary)==len(fixed) and
                all(a.header==b.header for a,b in zip(elf.iter_segments(),updated.iter_segments(),strict=True)),
                "changed runner layout")
        path=folder/label
        path.write_bytes(fixed)
        path.chmod(0o500)
        result[label]=build.digest(fixed)
    prior.collect(folder/"test",result["test"],old["answers"],True)
    return result


def prepare(folder,stock,z8,runners):
    old=json.loads(BASE.read_bytes())
    prior.check_profile(old)
    raw,z=stock.read_bytes(),z8.read_bytes()
    folder.mkdir(mode=0o700)
    programs={}
    with TemporaryDirectory() as tmp:
        for k in ALL:
            data=verify.fixture(raw if reference(k)=="O" else z,k)
            check=verify.verify(raw,data,k)
            width=verify.WIDTH if reference(k)=="Z8" else 0
            faults,shared=verify.flag_page_native.process(Path(tmp)/k,data,width)
            f=json.loads(prior.PROOF.read_bytes())["faults"]
            require(len(faults)==f["per_image"] and f["records"]["original"]["output"]==shared["output"],
                    "different native word fault")
            item=build_program(runners,folder/k,old,data,k)
            programs[k]=item|dict(verify=check,native=shared)
            print(k,item["trial"][:12],len(check["queries"]),len(faults),flush=True)
    inputs=dict(sources=sources(),programs=programs,answers=old["answers"],cpu=prior.CPU,queries=prior.N*prior.WORK)
    profile(inputs)
    with (folder/"inputs.json").open("x") as file:
        print(json.dumps(inputs,indent=1),file=file)


def profile(data):
    old=json.loads(BASE.read_bytes())
    answers=prior.check_profile(old)
    require(data["sources"]==sources() and data["cpu"]==prior.CPU and data["queries"]==prior.N*prior.WORK and
            answers==data["answers"] and tuple(data["programs"])==ALL,"profile")
    faults=json.loads(prior.PROOF.read_bytes())["faults"]
    require(len(set(p["trial"] for p in data["programs"].values()))==len(ALL),"repeated program")
    for k,record in data["programs"].items():
        if k in CONTROLS:
            for label in ("trial","test"):
                require(record[label]==old["programs"][k][label],"different parent")
        v=record["verify"]
        require(v["scope"]=="fixture" and v["returned"]==472 and v["fault"]==246 and
                len(v["queries"])==(1 if k in ("O","I") else 13) and
                all(r["status"]=="unsat" for r in v["queries"].values()),"insufficient check",k)
        require(record["native"]["output"]==faults["records"]["original"]["output"],"signal coverage")
        if k in PFX:
            require(v["control"]["symbolic"]["status"]=="sat" and v["control"]["changed"]==["eflags"],
                    "missing flag counterexample")
    return answers


def compare(times,controls):
    require(len(times)==len(controls)==len(ORDERS),"pairs")
    def spread(numbers):
        return (max(numbers)-min(numbers))/median(numbers)
    changes=[t/c-1 for t,c in zip(times,controls,strict=True)]
    ratio=median(changes)
    state="mixed"
    if abs(ratio)>max(spread(times),spread(controls)):
        if max(changes)<0:
            state="faster"
        if min(changes)>0:
            state="slower"
    return dict(direction=state,slow=sum(v>0 for v in changes),change=ratio,
                maximum=max(changes),median_ns=median(times)/(prior.N*prior.WORK),
                max_ns=max(times)/(prior.N*prior.WORK),spread=spread(times))


def summarize(data):
    profile(data)
    columns={k:[] for k in ALL}
    order=((n,key) for n,row in enumerate(ORDERS) for key in row)
    for sample,(n,key) in zip(data["runs"],order,strict=True):
        times=sample["times"]
        require((sample["group"],sample["key"])==(n,key) and len(times)==len(prior.CASES)
                and all(type(t) is int and t>0 for t in times),"invalid group")
        columns[key].append(times)
    return {label:{k:{b:compare([r[i] for r in columns[k]],[r[i] for r in columns[b]]) for b in CONTROLS}
                   for k in ALL if k not in CONTROLS} for i,label in enumerate(prior.LABELS)}


def timing(folder):
    data=json.loads((folder/"inputs.json").read_bytes())
    answers=profile(data)
    os.sched_setaffinity(0,{prior.CPU})
    log=data["runs"]=[]
    with (folder/"processes.jsonl").open("x") as out:
        for n,row in enumerate(ORDERS):
            for key in row:
                times=prior.collect(folder/key/"trial",data["programs"][key]["trial"],answers,False)
                record=dict(group=n,key=key,times=times)
                print(json.dumps(record,separators=(",",":")),file=out,flush=True)
                log.append(record)
            print(n+1,len(log),flush=True)
    summarize(data)
    with (folder/"result.json").open("x") as out:
        print(json.dumps(data,separators=(",",":")),file=out)


def summary(data):
    recorded=prior.summarize(json.loads(BASE.read_bytes()))
    original={k for k,v in recorded.items() if v["Z8"]["O"]["direction"]=="slower"}
    require(len(original)==53,"wrong previous cases")
    rows=summarize(data)
    selections={"all":set(prior.LABELS),"earlier":original}
    for name,selector in (("short",lambda a,n:2<=n<=17),("other",lambda a,n:n<2 or n>17),
                          ("inside",lambda a,n:a!=4094 or n<2),("edge",lambda a,n:a==4094 and n>=2)):
        selections[name]={k for k,(a,n,_) in zip(prior.LABELS,prior.CASES,strict=True) if selector(a,n)}
    result={}
    for name,selection in selections.items():
        reports=result[name]={}
        for k in ("I",*PFX):
            for b in CONTROLS:
                group=[rows[tag][k][b] for tag in selection]
                tally=Counter(s["direction"] for s in group)
                reports[k+"/"+b]=dict(faster=tally["faster"],slower=tally["slower"],mixed=tally["mixed"],
                                       warnings=sum(s["slow"]>=13 for s in group),
                                       median_pct=100*median(s["change"] for s in group))
    return result


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=("prepare","time","report"))
    parser.add_argument("folder",type=Path)
    parser.add_argument("--original",type=Path)
    parser.add_argument("--z8",type=Path)
    parser.add_argument("--runners",type=Path)
    args=parser.parse_args()
    if args.mode=="prepare":
        prepare(args.folder,args.original,args.z8,args.runners)
    elif args.mode=="time":
        timing(args.folder)
    else:
        print(json.dumps(summary(json.loads((args.folder/"result.json").read_bytes())),indent=1,sort_keys=True))
