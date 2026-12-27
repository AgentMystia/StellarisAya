"""Audit a fixed-size candidate from its original, independent of the manifest.

The register-only build is checked separately from the name loop. All
machine observations in the report come from a new run on the requested
files. The scalar memory proof is not imported from a different build.
"""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import tempfile

from capstone import CS_GRP_CALL
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL, V22P, V22Q, inplace, unwind
from . import compact_roots, inplace_closure, insert_exact, name_walk, serial_vectors, trigger_refinement
from .root_flow import require


def identity(raw, product, sites):
    require(len(raw)==len(product),"length change")
    previous=0
    intervals={}
    for name, (_,start,end,*_) in sorted(sites.items(),key=lambda e:e[1][1]):
        require(previous<=start<end<=len(raw) and raw[previous:start]==product[previous:start],
                "outside interval",name)
        original, new=raw[start:end],product[start:end]
        require(original!=new, "missing change", name)
        calls=[]
        for chunk in (original,new):
            decoded=list(name_walk.DIS.disasm(chunk,start))
            require(sum(i.size for i in decoded)==len(chunk),"nonintegral interval",name)
            calls.append([(hex(i.address),i.op_str) for i in decoded if i.group(CS_GRP_CALL)])
        require(calls[0]==calls[1],"changed call",name)
        intervals[name]=dict(start=hex(start), stop=hex(end),
                             changed=sum(a!=b for a,b in zip(original,new,strict=True)),
                             old=sha256(original).hexdigest(), new=sha256(new).hexdigest(),
                             calls=calls[0])
        previous=end
    require(raw[previous:]==product[previous:],"outside last interval")
    return intervals


def structure(raw,product,sites):
    require(sha256(raw).hexdigest()==ORIGINAL and __debug__, "original or disabled checks")
    rows=identity(raw,product,sites)
    stock,new=(ELFFile(BytesIO(x)) for x in (raw,product))
    require(stock.header==new.header and
            [s.header for s in stock.iter_segments()]==[s.header for s in new.iter_segments()] and
            [s.header for s in stock.iter_sections()]==[s.header for s in new.iter_sections()],
            "layout changed")
    text = stock.get_section_by_name(".text")
    lo,hi=text["sh_addr"],text["sh_addr"]+text.data_size
    require(text["sh_offset"]==lo and text["sh_flags"]==6,"text mapping")
    for name,(_,start,end,*_) in sites.items():
        require(lo<=start<end<=hi,"unexpected edit",name)
    index=unwind.index(stock)
    require(index==unwind.index(new) and len(index)==147531,"unwind index")
    incoming={}
    for tag,image in (("original",raw),("candidate",product)):
        incoming[tag]=serial_vectors.incoming(image,{},other=inplace_closure.guarded(sites))
    return dict(fde_count=len(index), file_length=len(raw), intervals=rows,
                changed_bytes=sum(r["changed"] for r in rows.values()), incoming=incoming,
                closure=inplace_closure.verify(raw,product,sites))


def verify(raw,product,include_names):
    sites=inplace.ROOTS|inplace.INSERT|{"trigger_context":inplace.CONTEXT}
    require(inplace.INSERT==insert_exact.SITES,"insertion map")
    if include_names:
        sites["name_walk"]=inplace.WALK
    layout=structure(raw,product,sites)
    expected=V22Q if include_names else V22P
    require(sha256(product).hexdigest()==expected,"unexpected combined image")
    roots=compact_roots.verify(raw,product)
    trigger=trigger_refinement.verify(raw,product)
    inserts=insert_exact.verify(raw,product)
    require(all(r["candidate"]==expected for r in (trigger,inserts)),"verification on other image")
    return dict(build=27144646, original=ORIGINAL, candidate=expected, layout=layout, roots=roots,
                context=trigger, insert=inserts, names=name_walk.verify(raw,product) if include_names else None)


def checked_build(raw, folder, variant):
    expected, groups = inplace.VARIANTS[variant]
    image = inplace.make(folder, raw, groups)
    require(image == (folder/"stellaris").read_bytes() and sha256(image).hexdigest() == expected,
            "inconsistent output")
    report = verify(raw, image, "names" in groups)
    return report, (json.dumps(report, indent=1, sort_keys=True)+"\n").encode()


def write_report(source, destination, names):
    with tempfile.TemporaryDirectory(prefix="aya-fixed-") as tmp:
        report, data = checked_build(source.read_bytes(), Path(tmp), "v22q" if names else "v22p")
    with destination.open("xb") as stream:
        stream.write(data)
    print("Checked",len(report["layout"]["intervals"]),"edits",report["layout"]["changed_bytes"],
          "changed bytes, receipt",sha256(data).hexdigest())


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("destination",type=Path)
    cli.add_argument("--names",action="store_true",help="v22q, with an extra pure comparison assumption")
    args=cli.parse_args()
    write_report(args.original,args.destination,args.names)
