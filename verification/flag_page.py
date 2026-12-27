"""Joint structural, inductive, native and application tests for literal flag queries."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile

from benchmarks.snapshots import read_save
from patcher import ORIGINAL,V25RA,build,unwind
from . import (flag_cut,flag_page_cases as tests,flag_page_layout as layout,
               flag_page_native as native,flag_page_paths as symbolic,
               inplace_closure,metadata_reads,save_flags)
from .flag_page_layout import HEAD,HELPER,REDIRECT,START,TAIL,TARGETS
from .root_flow import require


def digest(x):
    return build.digest(json.dumps(x,separators=(",",":"),sort_keys=True).encode())


def saved(labs):
    years=("2200","2274","2307","2310","2311","2320")
    rows=[]
    for year in years:
        run=labs/("eq11y"+year+"A1" if year in ("2307","2311") else "eq03s"+year+"A")
        path,=run.glob("home/**/"+year+".??.??.sav")
        identity=json.loads((run/"identity.json").read_bytes())
        row=read_save(path)
        require(identity["image"]==ORIGINAL and row.image==identity["save"] and row.date==identity["date"],
                "changed fixture",year)
        rows.append(row)
    require([len(x.flags) for x in rows]==[14,38,54,60,60,60] and
            all(s.dlcs==rows[0].dlcs for s in rows),"full DLC and key sequences")
    return rows


def live_cases(raw,image,rows):
    tables,queries=save_flags.encode(rows)
    output=save_flags.run(raw,image,tables,queries)
    branches=flag_cut.outcomes(image,raw)
    scores=[dict(save=row.image,date=row.date,length=len(row.flags),answers=digest(calls),calls=len(calls),
                 hits=sum(v for _,v in calls)) for row,calls in zip(rows,output,strict=True)]
    return dict(saves=scores,keys=len(queries),total=sum(r["calls"] for r in scores),updates=branches)


def data_references(image,size):
    # Include each first changed byte also in the interior-table check.
    sites={x:("flag",a-1,b,0,0) for x,a,b in (("edge",REDIRECT,REDIRECT+2),("tail",TAIL,TAIL+10),
                                             ("aux",HELPER,HELPER+size))}
    return inplace_closure.data_references(image,sites)


def controls(p,image,size):
    elf=ELFFile(BytesIO(image))
    index=dict(unwind.index(elf))
    start=index[START]
    aux=index[HELPER]
    changed=bytearray(image)
    checks={}
    for name,at,fn,reason in (
        ("permissions",64+3*56+4,layout.regions,"loaded pages"),
        ("original_code",HEAD,layout.regions,"extra changes"),
        ("redirect",REDIRECT+1,layout.regions,"word transfer"),
        ("relay_extent",start+12,layout.compare_frames,"old range"),
        ("relay_cfa",start+56,layout.compare_frames,"relay rule"),
        ("auxiliary_cfa",aux+18,layout.compare_frames,"helper rule"),
        ("auxiliary_extent",aux+12,layout.compare_frames,"helper range")):
        changed[at]^=1
        try:
            fn(p,changed,size)
        except ValueError as exc:
            require(exc.args[0]==reason,"wrong diagnostic",name,exc.args)
            checks[name]=dict(offset=hex(at),diagnostic=reason)
        else:
            raise ValueError("missing structural diagnostic",name)
        changed[at]^=1
    require(changed==image,"mutation leaked")
    return checks


def check_image(stock,parent,folder,key,rows,stationary):
    p=parent.read_bytes()
    raw=stock.read_bytes()
    file=folder/key/"stellaris"
    image=file.read_bytes()
    size,expected=TARGETS[key]
    lanes=int(key[1:])
    require(build.digest(image)==expected,"unregistered product")
    report=json.loads((folder/key/"manifest.json").read_bytes())
    require(report==dict(parent=V25RA,image=expected,key=key,width=size,
                         helper=build.digest(image[HELPER:HELPER+size]),entry=hex(HELPER)),"manifest")
    result=dict(target=report,regions=layout.regions(p,image,size),frames=layout.compare_frames(p,image,size),
                edges=layout.incoming(image,size),metadata=metadata_reads.audit(image),
                data=data_references(image,size),signals=layout.native(image,size),
                independent=layout.interpreted(stock,file,expected,size))
    result["path"]=symbolic.prove(image,size,lanes)
    result["observations"]=tests.cases(raw,image)
    result["negative"]=tests.mutations(raw,image,size,lanes)
    result["controls"]=controls(p,image,size)
    result["parent_calls"]=live_cases(raw,image,rows)
    require(result["parent_calls"]==stationary,"original parent or update mismatch")
    return result


def audit(stock,parent,folder,labs):
    raw=stock.read_bytes()
    p=parent.read_bytes()
    require(__debug__ and build.digest(raw)==ORIGINAL and build.digest(p)==V25RA,"wrong source")
    require(raw[START:TAIL+13]==p[START:TAIL+13] and
            raw[0x2d95140:0x2d95150]==p[0x2d95140:0x2d95150],"different inherited reader")
    require(raw[HEAD:0x2d7f2ff]==bytes.fromhex("66391c4274114883c0014839c175f1"),
            "stock word scan")
    parent_receipt=Path(__file__).resolve().parents[1]/"evidence/proof-v25ra.json"
    require(json.loads(parent_receipt.read_bytes())["candidate"]==V25RA,"different Ra proof")
    rows=saved(labs)
    answers=live_cases(raw,raw,rows)
    result=dict(original=ORIGINAL,parent=V25RA,inherited=build.digest(parent_receipt.read_bytes()),
                reference=answers,edges=layout.incoming(raw,0,patched=False),
                data=data_references(raw,536),faults=native.audit(raw,folder),products={})
    for key in TARGETS:
        record=check_image(stock,parent,folder,key,rows,answers)
        require(record["edges"]["inputs"]==result["edges"]["inputs"],"different caller facts")
        result["products"][key]=record
        print(key,record["independent"]["rows"],record["observations"],flush=True)
    return result


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    for arg in ("original","parent","folder","live","out"):
        parser.add_argument(arg,type=Path)
    args=parser.parse_args()
    data=audit(args.original,args.parent,args.folder,args.live)
    with args.out.open("x") as out:
        print(json.dumps(data,sort_keys=True,indent=1),file=out)
