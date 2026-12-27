"""Independent audits of two threshold placements in the linked original parent."""
from argparse import ArgumentParser
from concurrent.futures import ProcessPoolExecutor,as_completed
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from patcher import name_entry as rewrite,name_guard as gate,build,ORIGINAL
from . import name_entry_native as fixture,name_entry_path as check
from . import name_frames as frames,name_guard as prior,flag_carry_product as old
from . import native_samples,piecewise_native,metadata_reads,inplace_closure as cfg
from .root_flow import require


VERSIONS=rewrite.VERSIONS
NAMES="OJHD"
PLAN=prior.PLAN.with_name("name-entry-plan.zh-CN.md")
ROOT=prior.ROOT
PROOF=ROOT/"evidence/proof-name-entry.json"
STAGES=("instructions","access","frames","readelf","native","earlier","references")


def evidence():
    return {k.name:build.digest(k.read_bytes()) for k in (
        PLAN,rewrite.SOURCE,prior.CONTROL,fixture.SOURCE,fixture.first.CPP,Path(__file__),
        *(Path(m.__file__) for m in (check,fixture,fixture.first,rewrite,gate,frames)))}


def load(folder,k):
    path=folder/VERSIONS[k]
    code=(path/"stellaris").read_bytes()
    d=json.loads((path/"manifest.json").read_bytes())
    require(d["version"]==VERSIONS[k] and k==d["key"] and d["original"]==ORIGINAL and
            d["sha256"]==build.digest(code) and d["parent"]==gate.PREVIOUS and d["size"]==len(code)
            and d["start"]==rewrite.START and d["source"]==build.digest(rewrite.SOURCE.read_bytes()) and
            d["code"]==build.digest(code[rewrite.START:d["stop"]]) and
            d["site"]==build.digest(code[rewrite.SITE:rewrite.END]) and
            d["comparison"]==build.digest(gate.reference()),"entry manifest")
    return path,code,d


def ranges(image,d):
    s=d["symbols"]
    require(image[s["again"]-1]==0x50 and s["released"]-s["unstack"]==10,"stack transition")
    return [(frames.BEFORE,rewrite.START,"country"),(rewrite.START,s["again"],"caller"),
            (s["again"],s["released"],"leaf"),(s["released"],d["stop"],"caller")]


def native(path,image,info):
    forms={"leaf":((),0),"caller":(("rbp","r15","r14","r13","r12","rbx"),104),
           "country":(("r15","r14","rbx"),0)}
    rows=[(rewrite.SITE,rewrite.END,"caller"),*info["ranges"]]
    samples=[[native_samples.Range("shared",x,y,*forms[tags])] for x,y,tags in rows]
    tasks=dict(new_frames=info["entries"],roots={"shared":dict(size=sum(b-a for a,b,k in rows))})
    return piecewise_native.sample_frames(path,image,tasks,samples,info["counts"]["gaps"],shared=True)


def part(stage,k,args):
    path,image,d=load(args.folder,k)
    stock=args.stock.read_bytes()
    previous=args.base.read_bytes()
    require(build.digest(stock)==ORIGINAL and build.digest(previous)==gate.PREVIOUS,"input products")
    if stage=="instructions":
        result=check.inspect(stock,image,d)
        negatives=[]
        for pc in (rewrite.SITE+2,d["symbols"]["clamp"]+3,d["symbols"]["selection"]+2,
                   d["symbols"]["gate"]+3,d["symbols"]["sig"]+2,d["symbols"]["reload_text"],
                   d["symbols"]["released"]):
            damaged=image[:pc]+bytes([image[pc]^1])+image[pc+1:]
            try:
                check.inspect(stock,damaged,d)
            except ValueError:
                negatives.append(hex(pc))
            else:
                raise ValueError("surviving mutation",hex(pc))
        return dict(induction=result,negative=negatives,edges=check.edges(image,d))
    if stage=="access":
        return check.replay(stock,image,d)
    if stage=="readelf":
        f=frames.reader.extract(args.base,gate.PREVIOUS)
        f.pop(frames.BEFORE)
        return frames.interpreted(path/"stellaris",d,f,ranges(image,d))
    if stage=="references":
        sites=dict(main=("name",rewrite.SITE,rewrite.END,0,0),route=("name",rewrite.START-1,d["stop"],0,0))
        metadata=metadata_reads.audit(image)
        require(metadata["overlaps"]==0,"metadata reads")
        # Stable external code is checked against the entire replacement
        # footprint. The new code forms the old return PC intentionally.
        # Decode its two RIP operands starting at the real entry, as the
        # country FDE also contains padding between the two functions.
        return dict(caller=cfg.frames(image,{"main":sites["main"]}),
                    unchanged=cfg.data_references(previous,sites),added=check.added_references(image,d),
                    metadata=metadata)
    with TemporaryDirectory(dir=args.folder) as work:
        root=Path(work)
        if stage=="frames":
            # Account separately for the changed loop, then check all other
            # bytes, section attributes, frame coverage and program headers.
            prefix=previous[rewrite.SITE:rewrite.END]
            body=image[rewrite.SITE:rewrite.END]
            require(prefix==stock[rewrite.SITE:rewrite.END] and image[gate.CALL:gate.CALL+5]==
                    stock[gate.CALL:gate.CALL+5],"moved original call")
            neutral=image[:rewrite.SITE]+prefix+image[rewrite.END:]
            layout=frames.layout(previous,neutral,d)
            layout["loop"]=sum(a!=b for a,b in zip(prefix,body,strict=True))
            with patch.object(frames,"ranges",ranges):
                info=frames.directory(previous,image,d)
            return dict(layout=layout,info=info,native=native(root/"native",image,info))
        if stage=="earlier":
            receipt=json.loads(prior.CONTROL.read_bytes())
            motion=json.loads(old.M_PROOF.read_bytes())
            a=old.calls.linked(root,stock,image,args.live)
            b=old.calls.movement(root/"motion",path/"stellaris",stock,motion)
            require(json.loads(json.dumps(a))==receipt["calls"]["country"] and b==receipt["calls"]["motion"],
                    "earlier checks")
            return dict(country=a,motion=b)
        require(stage=="native","unknown section")
        return dict(events=fixture.signals(root/"cases",stock,image,d),
                    program=fixture.full(args.folder/"fixtures"/k,stock,image,d,k))


def audit(args):
    folder=args.folder=args.folder.resolve(strict=True)
    if args.only:
        print(json.dumps(part(args.only,args.key,args),indent=1,sort_keys=True))
        return
    trials=folder/"fixtures"
    trials.mkdir(mode=0o700)
    driver=fixture.runner()
    (trials/"name_parent.cpp").write_text(driver)
    report=dict(original=ORIGINAL,parent=gate.PREVIOUS,programs={},variants={},sources=evidence(),
                runner=build.digest(driver.encode()))
    stock=args.stock.read_bytes()
    for k in VERSIONS:
        _,image,d=load(folder,k)
        report["variants"][k]=dict(manifest=d)
        if k=="H":
            for label,base in (("O",stock),("J",args.base.read_bytes())):
                report["programs"][label]=fixture.full(trials/label,stock,base,d,label)
    with ProcessPoolExecutor(max_workers=args.jobs) as pool:
        checks={pool.submit(part,s,k,args):(k,s) for k in VERSIONS for s in STAGES}
        failures=[]
        for item in as_completed(checks):
            k,s=checks[item]
            try:
                values=item.result()
            except Exception as exc:
                print("failed",k,s,exc,flush=True)
                failures.append(exc)
                continue
            if s=="native":
                report["programs"][k]=values.pop("program")
            report["variants"][k][s]=values
            print("checked",k,s,flush=True)
    if failures:
        raise failures[0]
    progs=report["programs"]
    require(progs["J"]==progs["O"]|dict(image=gate.PREVIOUS) and
            all(a["common"]==progs["O"]["common"] and a["input"]==progs["O"]["input"]
                for a in progs.values()) and len({p["executable"] for p in progs.values()})==3 and
            evidence()==report["sources"],"fixtures or code changed")
    payload=(json.dumps(report,indent=1,sort_keys=True)+"\n").encode()
    with (folder/"proof.json").open("xb") as f:
        f.write(payload)
    print(build.digest(payload))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    cli.add_argument("--base",type=Path,default=Path("../build/static-recompile/candidates/v29cb/stellaris"))
    cli.add_argument("--live",type=Path,default=Path("../build/static-recompile/live"))
    cli.add_argument("--jobs",type=int,choices=range(1,7),default=4)
    cli.add_argument("--key",choices=VERSIONS,default="H")
    cli.add_argument("--only",choices=STAGES)
    audit(cli.parse_args())
