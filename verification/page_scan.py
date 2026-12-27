"""Check the three first-touch scan variants and the unguarded control."""
from argparse import ArgumentParser
from bisect import bisect_right
from io import BytesIO
import json
from pathlib import Path
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,build,unwind
from patcher.page_scan import BRANCHES,ENTRIES,SITES,VARIANTS,construct
from . import countdown,page_scan_cases as cases,page_scan_paths as proof,scan_refinement as scans
from .root_flow import require


def incoming(raw,product,elv,enclosing,helpers,rows):
    """Protect all admitted entrances, including the unaltered first read."""
    checks={}
    for label,data,elf in zip(("stock","trial"),(raw,product),elv,strict=True):
        code,protected,allowed={},set(),set()
        if label=="trial":
            for body in helpers:
                require(body[-1].mnemonic=="jmp","helper falls through")
                for i in body:
                    require(i.address not in code,"duplicate helper instruction")
                    code[i.address]=i
                    protected.add(i.address)
                    allowed.add(i.address)
        for (start,stop),sites in enclosing.items():
            require(scans.covered(elf,start,stop),"caller permissions")
            body=scans.instructions(data,start,stop)
            code.update({op.address:op for op in body})
            for pc,(_,end,_,_) in sites.items():
                name=next(key for key,site in SITES.items() if site[1]==pc)
                path,facts=scans.entry(body,sites,pc)
                require(rows[name].setdefault("upstream",facts)==facts,"entry facts")
                protected.update(path)
                for addr in path-sites.keys():
                    op=code[addr]
                    require(bytes(op.bytes)==raw[addr:addr+op.size],"different caller load")
                for op in body:
                    if pc<=op.address<end:
                        protected.add(op.address)
                        allowed.add(op.address)
                    elif op.mnemonic.startswith("j") and scans.immediate(op) in path:
                        allowed.add(op.address)
        checks[label]=scans.direct(data,elf,code,protected,allowed)
    return checks


def verify(raw,image,label,*,controls=True):
    require(__debug__ and build.digest(raw)==ORIGINAL and label in VARIANTS,"unknown source")
    width=int(label[1:])
    stock,product=(ELFFile(BytesIO(blob)) for blob in (raw,image))
    frames=unwind.index(stock)
    low,cfi=unwind._info(stock)
    extensions=scans.extensions(product)
    require(set(extensions)==set(ENTRIES.values()),"unsupported auxiliary code")
    cursor=build.RX_START
    specs,rows,by_caller,edits={}, {}, {}, {}
    helpers=[]
    pages=proof.pages(width)
    for name,(_,first,_,hit,miss) in SITES.items():
        _,pc,stop,_,_=BRANCHES[name]
        before,spec,after=countdown.original(raw,name)
        require(before[3].address==pc and before[4].address+before[4].size==stop and
                before[2].mnemonic=="add" and before[3].mnemonic=="cmp" and
                before[4].mnemonic=="jne" and scans.immediate(before[4])==first,
                "expected compare and backedge")
        require(cursor<=pc and raw[cursor:pc]==image[cursor:pc],"changed original read or setup")
        cursor=stop
        head=scans.instructions(image,first,stop)
        target=ENTRIES[name]
        require(len(head)==4 and head[-1].address==pc and head[-1].mnemonic=="jmp" and
                scans.immediate(head[-1])==target,"redirect after scalar increment")
        fde=extensions[target]
        last=target+fde["address_range"]
        require(fde["initial_location"]==target and scans.covered(product,target,last),"helper mapping")
        body=scans.instructions(image,target,last)
        helpers.append(body)
        a,start=frames[bisect_right(frames,(first,1<<64))-1]
        parent=cfi._parse_entry_at(start-low)
        b=a+parent["address_range"]
        by_caller.setdefault((a,b),{})[first]=(spec,after,hit,miss)
        rule=unwind._state(parent,pc)
        require(all(unwind._state(parent,i.address)==rule for i in before)
                and all(unwind._state(fde,address)==rule for address in range(target,last)),
                "different unwind state")
        specs[name]=spec
        rows[name]=dict(lanes=width,bytes=last-target,body=hex(target),entry=hex(first),
                        patched=hex(pc),arbitrary_cursor=True,
                        stock=countdown.proof(before,spec,hit,miss,"O"),
                        candidate=proof.prove(head,body,spec,hit,miss,label))
        if controls:
            edits[name]=cases.edits(raw,image,head,body,spec,name,label)
    require(raw[cursor:build.RX_END]==image[cursor:build.RX_END],"changed remaining executable")
    edges=incoming(raw,image,(stock,product),by_caller,helpers,rows)
    with patch.object(build,"PRECISE_SCANS",SITES):
        boundary=scans.boundary_runs(raw,image,specs,rows)
    require(not boundary["first_fault_context"],"different first read")
    return dict(key=label,original=ORIGINAL,candidate=build.digest(image),guarded=label!="F16",
                sites=rows,edges=edges,pages=pages,controls=edits,boundaries=boundary,
                publications=countdown.publications(raw,image,specs,width),
                faults=cases.unavailable(raw,image,specs,label))


def make(original,folder,key):
    raw=original.read_bytes()
    product=construct(raw,folder,key)
    data=verify(raw,product,key)
    with (folder/"page_scan.json").open("x") as file:
        file.write(json.dumps(data,sort_keys=True,indent=1)+"\n")
    return data


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("output",type=Path)
    cli.add_argument("labels",nargs="+",choices=VARIANTS)
    args=cli.parse_args()
    for name in args.labels:
        result=make(args.original,args.output/name,name)
        print(name,result["candidate"],[x["totals"] for x in result["faults"].values()],flush=True)
