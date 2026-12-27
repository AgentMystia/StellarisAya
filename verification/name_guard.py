"""Verify both guarded name products, measured parent programs and all incoming frame rules."""
from argparse import ArgumentParser
from concurrent.futures import ProcessPoolExecutor,as_completed
from pathlib import Path
from tempfile import TemporaryDirectory
import json

from patcher import build,name_guard as product,ORIGINAL
from . import flag_carry_product as prev,frame_interpretation as reader,inplace_closure as cfg
from . import metadata_reads,name_binding as binding,name_frames as frames,name_guard_native as native
from . import name_chain_step
from .root_flow import require


PLAN=product.PROOF.with_name("name-guard-plan.zh-CN.md")
ROOT=PLAN.parents[1]
CONTROL=ROOT/"evidence/proof-v29cb.json"
NAMES="OJPL"
STAGES=("walk","harness","directory","readelf","entry","references","original")


def evidence():
    return {p.name:build.digest(p.read_bytes()) for p in (PLAN,CONTROL,product.PROOF,product.ASM,native.CPP,
            *(Path(m.__file__) for m in (product,binding,frames,native,name_chain_step)),Path(__file__))}


def key_product(args,key):
    folder=args.folder/product.VERSIONS[key]
    image=(folder/"stellaris").read_bytes()
    data=json.loads((folder/"manifest.json").read_bytes())
    require(data["version"]==product.VERSIONS[key] and data["key"]==key and
            build.digest(image)==data["sha256"] and data["parent"]==product.PREVIOUS and
            data["original"]==ORIGINAL and data["assembly"]==build.digest(product.ASM.read_bytes()) and
            data["comparison"]==build.digest(product.reference()) and data["threshold"]==32 and
            data["prior"]==build.digest(product.PROOF.read_bytes()),"changed product or manifest")
    return folder,image,data


def part(station,key,args):
    stock=args.stock.read_bytes()
    parent=args.base.read_bytes()
    require(build.digest(stock)==ORIGINAL and build.digest(parent)==product.PREVIOUS,"inputs")
    folder,image,d=key_product(args,key)
    old=json.loads(CONTROL.read_bytes())
    if station=="walk":
        return dict(mask=binding.check(image,d),induction=name_chain_step.proof(),dispatch=binding.machine(stock,image),
                    faults=binding.negatives(image,d),slot=binding.name_exact.binding(stock))
    if station=="directory":
        layout=frames.layout(parent,image,d)
        info=frames.directory(parent,image,d)
        with TemporaryDirectory(dir=args.folder) as tmp:
            probes=frames.native(Path(tmp)/"frames",image,info)
        return dict(layout=layout,info=info,native=probes)
    if station=="entry":
        return binding.entries(image,d)
    if station=="readelf":
        table=reader.extract(args.base,product.PREVIOUS)
        table.pop(frames.BEFORE)
        return frames.interpreted(folder/"stellaris",d,table,frames.ranges(image,d))
    if station=="references":
        sites=dict(name=("name",binding.LOAD,binding.CALL+5,0,0),
                   compare=("name",product.ENTRY-1,d["stop"],0,0))
        meta=metadata_reads.audit(image)
        require(meta["overlaps"]==0,"metadata reference")
        return dict(table=cfg.data_references(image,sites),metadata=meta)
    if station=="original":
        # Compare the complete program, including country and motion helpers,
        # with the checks run on their previous measured versions.
        with TemporaryDirectory(dir=args.folder) as tmp:
            path=Path(tmp).resolve()
            prior=json.loads(prev.M_PROOF.read_bytes())
            linked=prev.calls.linked(path,stock,image,args.live)
            moved=prev.calls.movement(path/"motion",folder/"stellaris",stock,prior)
            require(json.loads(json.dumps(linked))==old["calls"]["country"] and
                    moved==old["calls"]["motion"],"legacy fixture change")
            require(image[prev.START:prev.END]==parent[prev.START:prev.END] and
                    image[frames.BEFORE:product.STOP]==parent[frames.BEFORE:product.STOP],
                    "country helper changed")
            return dict(country=linked,motion=moved)
    require(station=="harness","stage")
    with TemporaryDirectory(dir=args.folder) as tmp:
        signals={k:native.fixture(Path(tmp)/k,stock,image,d,k=="rows") for k in ("small","rows")}
    return dict(signals=signals,program=native.full(args.folder/"fixtures"/key,stock,image,d,key))


def audit(args):
    args.folder=args.folder.resolve(strict=True)
    args.base=args.base.resolve(strict=True)
    if args.only:
        print(json.dumps(part(args.only,args.key,args),sort_keys=True,indent=1))
        return
    report=dict(sources=evidence(),original=ORIGINAL,parent=product.PREVIOUS,variants={},programs={})
    base=args.base.read_bytes()
    raw=args.stock.read_bytes()
    fixtures=args.folder/"fixtures"
    fixtures.mkdir(mode=0o700)
    for key in product.VERSIONS:
        folder,img,d=key_product(args,key)
        report["variants"][key]=dict(manifest=d)
        if key=="P":
            for tag,data in (("O",raw),("J",base)):
                report["programs"][tag]=native.full(fixtures/tag,raw,data,d,tag)
    with ProcessPoolExecutor(max_workers=args.jobs) as pool:
        work={pool.submit(part,stage,k,args):(k,stage) for k in product.VERSIONS for stage in STAGES}
        for future in as_completed(work):
            k,stage=work[future]
            value=future.result()
            if stage=="harness":
                report["programs"][k]=value.pop("program")
            report["variants"][k][stage]=value
            print("checked",k,stage,flush=True)
    programs=report["programs"]
    old=programs["O"]
    require(all(p["common"]==old["common"] and p["input"]==old["input"] for p in programs.values()) and
            programs["J"]==old|dict(image=product.PREVIOUS) and
            len({v["executable"] for v in programs.values()})==3,"native parent programs")
    require(report["sources"]==evidence() and all(key_product(args,key)[2]==data["manifest"]
            for key,data in report["variants"].items()),"late change")
    payload=(json.dumps(report,sort_keys=True,indent=1)+"\n").encode()
    with (args.folder/"proof.json").open("xb") as f:
        f.write(payload)
    print(build.digest(payload))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    cli.add_argument("--base",type=Path,default=Path("../build/static-recompile/candidates/v29cb/stellaris"))
    cli.add_argument("--live",type=Path,default=Path("../build/static-recompile/live"))
    cli.add_argument("--jobs",type=int,choices=range(1,7),default=3)
    cli.add_argument("--only",choices=STAGES)
    cli.add_argument("--key",choices=product.VERSIONS,default="P")
    audit(cli.parse_args())
