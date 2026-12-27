"""Independently compare every original FDE and the executable page layout."""
from collections import Counter
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import unpack_from
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile
from patcher import ORIGINAL,bridge_roots,build,inplace,page_roots as page,unwind
from . import (bridge_layout,bridge_paths,bridge_roots as math,insert_exact,
               native_samples,piecewise_native,register_paths,tangent_faults,word_update)
from .root_flow import require,START,LOOPS

CODE=0x3829680
STOP=0x38297ec
INDEX=0x3b55cb8
BASE=0x3c75f20
OTHER=0x3c76b24


def page_sets(elf):
    """The initial Linux 4 KiB mapping from each loadable file segment."""
    align=-4096
    return [(p["p_offset"]&align,p["p_vaddr"]&align,
             (p["p_vaddr"]+p["p_filesz"]+4095)&align,
             (p["p_vaddr"]+p["p_memsz"]+4095)&align,p["p_flags"])
            for p in elf.iter_segments() if p["p_type"]=="PT_LOAD"]


def image_layout(raw,image,bridge,placement=page.ORIGINAL_I):
    end_pc=CODE+placement.width
    require(__debug__ and sha256(raw).hexdigest()==ORIGINAL and
            sha256(bridge).hexdigest()==placement.parent,"untrusted source")
    parent_rx,=[p for p in ELFFile(BytesIO(bridge)).iter_segments()
                if p["p_type"]=="PT_LOAD" and p["p_flags"]&1]
    require(parent_rx["p_offset"]==parent_rx["p_vaddr"]==build.RX_START and
            parent_rx["p_filesz"]==parent_rx["p_memsz"]==end_pc-build.RX_START and
            build.RX_END<CODE<end_pc<build.LIMIT,"parent executable range")
    require(len(image)==len(raw) and image[build.RX_START:end_pc]==bridge[build.RX_START:end_pc],
            "different code or file size")
    left,right=[ELFFile(BytesIO(v)) for v in (raw,image)]
    require(left.header==right.header and page_sets(left)==page_sets(right),"load ranges")
    # Only the two p_filesz / p_memsz pairs, the two section headers,
    # the complete unwind area and the explicitly checked code may differ.
    regions=[(build.RX_START,end_pc)]
    edits=[]
    for j,(before,after) in enumerate(zip(left.iter_segments(),right.iter_segments(),strict=True)):
        fields=dict(before.header)
        if before["p_type"]=="PT_GNU_EH_FRAME" or j==3:
            delta=8 if j!=3 else end_pc-build.RX_END
            fields["p_filesz"]+=delta
            fields["p_memsz"]+=delta
            p=left["e_phoff"]+j*left["e_phentsize"]+32
            regions.append((p,p+16))
            edits.append(j)
        require(fields==dict(after.header),"program header",j)
    require(len(edits)==2,"changed segment set")
    end=None
    for j,(before,after) in enumerate(zip(left.iter_sections(),right.iter_sections(),strict=True)):
        fields=dict(before.header)
        pos=left["e_shoff"]+j*left["e_shentsize"]
        if before.name==".eh_frame":
            fields["sh_size"]-=8
            fields["sh_addr"]+=8
            fields["sh_offset"]+=8
            end=before["sh_addr"]+before.data_size
            regions.append((pos+16,pos+40))
        elif before.name==".eh_frame_hdr":
            fields["sh_size"]+=8
            regions.append((pos+32,pos+40))
        require(fields==dict(after.header) and before.name==after.name,"section",j)
    require(end and end==left.get_section_by_name(".gcc_except_table")["sh_addr"],"frame end")
    regions.append((INDEX,end))
    cursor=0
    differences={}
    for lo,hi in sorted(regions):
        require(cursor<=lo<hi<=len(raw) and raw[cursor:lo]==image[cursor:lo],"outside permission",hex(lo))
        differences[hex(lo)]=sum(a!=b for a,b in zip(raw[lo:hi],image[lo:hi],strict=True))
        cursor=hi
    require(raw[cursor:]==image[cursor:],"changed suffix")
    return dict(pages=page_sets(right),size=len(image),different=differences,program_headers=edits)


def cie(data,at):
    length,ident=unpack_from("<II",data,at)
    require(16<=length<128 and ident==0,"not a common information entry",hex(at))
    return data[at:at+4+length]


def decode(data,pc,location):
    n,rel,delta,span=unpack_from("<IIiI",data,location)
    require(16<=n<=65536 and location+8+delta==pc and span>0,"frame target",hex(pc))
    return location+4-rel,span,location+n+4


def frames(raw,image,placement=page.ORIGINAL_I):
    original,product=[ELFFile(BytesIO(v)) for v in (raw,image)]
    a,tables=unwind._info(original)
    b,new=unwind._info(product)
    require((a,b)==(BASE,BASE+8) and image[b-4:b]==bytes(4),"unwind start")
    old_index=unwind.index(original)
    new_index=unwind.index(product)
    require(len(old_index)==147531 and len(new_index)==147532,"unwind count")
    names={a:b,OTHER:OTHER}
    regions=[]
    for p,t in names.items():
        common=cie(raw,p)
        require(cie(image,t)==common,"different common instructions",hex(p))
        regions.append((t,t+len(common)))
    require(cie(raw,a)[9:12]==b"zR\0","unexpected CIE augmentation")
    totals=Counter()
    previous=0
    for (pc,old),(address,fresh) in zip(old_index,new_index[:-1],strict=True):
        require(pc==address and previous<=pc,"changed region start",hex(pc))
        origin,span,hi=decode(raw,pc,old)
        target,count,end=decode(image,pc,fresh)
        require(target==names[origin] and span==count,"different CIE or span",hex(pc))
        previous=pc+span
        regions.append((fresh,end))
        delta=hi-old-(end-fresh)
        require(delta in (0,4) and raw[old+12:hi-delta]==image[fresh+12:end],"changed recovery rules",hex(pc))
        if origin==OTHER:
            require(old==fresh and raw[old:hi]==image[fresh:end],"personality or LSDA movement")
            totals["other"]+=1
        else:
            # zR has no personality/LSDA pointer. Initial locations are
            # PC-relative and were checked independently above.
            require(raw[old+16]==0,"unexpected FDE augmentation")
            totals["plain"]+=1
        if old!=fresh:
            totals["moved"]+=1
        if delta:
            f=tables._parse_entry_at(old-a)
            ops=f.instructions
            require(len(ops)>=4 and all(i.opcode==0 for i in ops[-4:]) and raw[hi-4:hi]==bytes(4),
                    "removed meaningful unwind opcode",hex(pc))
            totals["shortened"]+=1
    require(totals["shortened"]==10 and previous<=CODE,"missing savings or code overlap")
    (target,record)=new_index[-1]
    parent,width,limit=decode(image,target,record)
    require(target==CODE and parent==b and width==placement.width,"incorrect new coordinates")
    regions.append((record,limit))
    cursor=b
    for lo,hi in sorted(regions):
        require(lo==cursor and hi>lo,"hole or overlap in frame series",hex(lo),hex(cursor))
        cursor=hi
    stop=product.get_section_by_name(".gcc_except_table")["sh_addr"]
    require(cursor+4==stop and image[cursor:stop]==bytes(4),"end marker",hex(cursor))
    expected=tables._parse_entry_at(dict(old_index)[START]-a)
    f=new._parse_entry_at(record-b)
    target_rules=unwind._state(expected,LOOPS["root_a"][1])
    require(not f.lsda_pointer and all(unwind._state(expected,loop[1])==target_rules for loop in LOOPS.values())
            and all(unwind._state(f,pc)==target_rules for pc in range(CODE,CODE+width)),"bridge recovery")
    return dict(counts=dict(totals),old_entries=len(old_index),entries=len(new_index),shared=hex(record),
                cfa=target_rules[0],slots=target_rules[1],code=hex(CODE),width=width)


def native(folder,image,receipt):
    slots=receipt["slots"]
    saved=sorted(slots,key=slots.get,reverse=True)
    require(saved[0]==16 and all(slots[r]==-8*(i+1) for i,r in enumerate(saved)),"native CFA")
    pushes=tuple(native_samples.REGISTERS[r] for r in saved[1:])
    padding=receipt["cfa"]-8*len(saved)
    require(padding>=0 and padding%8==0,"stack residue")
    width=receipt["width"]
    require(receipt["code"]==hex(CODE) and 0<width<build.LIMIT-CODE,"frame range")
    region=native_samples.Range("shared",CODE,CODE+width,pushes,padding)
    layout=dict(new_frames=receipt["entries"],roots=dict(shared=dict(size=width)))
    return piecewise_native.sample_frames(folder,image,layout,[[region]],141627,shared=True)


def controls(raw,image,bridge,placement=page.ORIGINAL_I):
    """Reject changes even when the global SHA guard is not in the test."""
    mutant=bytearray(image)
    results={}
    cases=(
        ("permission",64+56*3+4,1,"load ranges"),
        ("code",CODE+7,1,"different code or file size"),
        ("data",build.LIMIT,1,"outside permission"),
        ("cie",BASE+8+21,1,"different common instructions"),
        ("bounds",BASE+32+12,1,"different CIE or span"),
        ("rule",BASE+32+18,1,"changed recovery rules"),
        ("width",page.ADDED+12,1,"incorrect new coordinates"),
        ("cfa",page.ADDED+18,8,"bridge recovery"),
    )
    for name,pc,delta,reason in cases:
        mutant[pc]^=delta
        try:
            if name in ("permission","code","data"):
                image_layout(raw,mutant,bridge,placement)
            else:
                frames(raw,mutant,placement)
        except ValueError as error:
            require(error.args[0]==reason,"unexpected structural failure",name,error.args)
            results[name]=dict(pc=hex(pc),check=reason)
        else:
            raise ValueError("missing diagnostic",name)
        mutant[pc]^=delta
    require(mutant==image,"uncleared layout change")
    return results


def verify(raw,image,h):
    require(sha256(image).hexdigest()==page.EXPECTED,"page identity")
    layout=image_layout(raw,image,h)
    index=frames(raw,image)
    reference=math.linear_image(raw)
    shape=bridge_layout.shape(raw,reference,h,full=True)
    specs=shape["roots"]
    require(CODE+shape["size"]==STOP and all(CODE<=spec["start"] and
            spec["start"]+spec["size"]<=STOP for spec in specs.values()),"coverage")
    # Every byte of the executable segment matches H, which has separate
    # FDEs for these three ranges. Re-run path and caller checks on I.
    paths=bridge_paths.verify(raw,image,specs)
    values=sorted(set(math.previous.samples())|set(tangent_faults.witnesses()))
    vectors,_=math.compare(raw,image,specs,values)
    insert_exact.local_contract(raw,image)
    recovery=insert_exact.frame_rules(image,inplace.INSERT)
    require(recovery==insert_exact.frame_rules(raw,inplace.INSERT),"insertion unwind semantics")
    common={k:register_paths.insert(image,k) for k in inplace.INSERT}
    common["word_update"]=register_paths.update(image)
    require(common=={k:register_paths.insert(h,k) for k in inplace.INSERT}|
            {"word_update":register_paths.update(h)},"different register proof")
    return dict(original=ORIGINAL,parent=bridge_roots.EXPECTED,candidate=page.EXPECTED,
                build=27144646,version="v25i",layout=layout,index=index,registers=paths,
                roots=math.proof(),vectors=vectors,trace=math.trace(raw,image),
                kernel=common,words=word_update.verify(raw,image,"R",combined=True),
                controls=controls(raw,image,h))


def checked_build(source,folder):
    raw=source.read_bytes()
    with TemporaryDirectory() as tmp:
        work=Path(tmp)
        h,_=bridge_roots.build_from_stock(raw,work/"intermediate")
        image=page.write(raw,h,folder)
        product=folder/"stellaris"
        require(product.read_bytes()==image,"different product")
        report=verify(raw,image,h)
        report["native"]=native(work/"frames",image,report["index"])
        report["faults"]=tangent_faults.audit(work,{"stock":source.resolve(),"bridge":product.resolve()})
        require(product.read_bytes()==image,"changed product")
        data=(json.dumps(report,sort_keys=True,indent=1)+"\n").encode()
        with (folder/"proof.json").open("xb") as f:
            f.write(data)
    return report,data


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("output",type=Path)
    args=cli.parse_args()
    report,data=checked_build(args.original,args.output)
    print(report["candidate"],report["native"],sha256(data).hexdigest())
