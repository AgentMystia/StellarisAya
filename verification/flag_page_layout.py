"""Compare Ra with a word scan independently of its encoder's record offsets."""
from collections import Counter
from hashlib import sha256
from io import BytesIO
from struct import iter_unpack,pack
from tempfile import TemporaryDirectory
from pathlib import Path

from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,V25RA,build,unwind
from . import (frame_interpretation as reader,inplace_closure,native_samples,page_roots as pages,
               piecewise_native,scan_refinement as scans)
from .root_flow import require


START,HEAD,REDIRECT,TAIL=0x2d7f290,0x2d7f2f0,0x2d7f2fd,0x2d7f313
HELPER=0x3829c00
SLOTS=(32,{3:-32,14:-24,15:-16,16:-8})
ROOT_SIZE=1051
TARGETS={
  "Z4":(203,"cfa84d502a21dd2bc7c393493e8f49a0c0bf0c85c5fdc2eb709fb6cd7c70e89c"),
  "Z8":(303,"e093b6e5b2af47ea1e2a84d134f2b520172f451403efe1612df85a768c1e65a2"),
  "Z16":(536,"7c122c6144ccad2af1cb59dc5df8b10466cc1314cccd7aa04ee95a77faf3fa6e")}


def regions(parent,image,size):
    require(build.digest(parent)==V25RA and len(image)==len(parent),"bad input or file length")
    a,b=[ELFFile(BytesIO(v)) for v in (parent,image)]
    require(a.header==b.header and pages.page_sets(a)==pages.page_sets(b),"loaded pages")
    require(image[REDIRECT:REDIRECT+2]==bytes.fromhex("7514") and
            image[TAIL:TAIL+10]==b"\xe9"+pack("<i",HELPER-TAIL-5)+bytes.fromhex("0f1f440000"),
            "word transfer")
    zones=[(REDIRECT+1,REDIRECT+2),(TAIL,TAIL+10),(HELPER,HELPER+size)]
    for j,(before,after) in enumerate(zip(a.iter_segments(),b.iter_segments(),strict=True)):
        h=dict(before.header)
        if h["p_type"]=="PT_GNU_EH_FRAME" or j==3:
            delta=8 if j!=3 else HELPER+size-pages.CODE-ROOT_SIZE
            h["p_memsz"]+=delta
            h["p_filesz"]+=delta
            start=a["e_phoff"]+j*a["e_phentsize"]+32
            zones.append((start,start+16))
        require(h==dict(after.header),"segment",j)
    for j,(before,after) in enumerate(zip(a.iter_sections(),b.iter_sections(),strict=True)):
        h=dict(before.header)
        at=a["e_shoff"]+j*a["e_shentsize"]
        if before.name==".eh_frame":
            h["sh_addr"]+=8
            h["sh_offset"]+=8
            h["sh_size"]-=8
            zones.append((at+16,at+40))
        if before.name==".eh_frame_hdr":
            h["sh_size"]+=8
            zones.append((at+32,at+40))
        require(before.name==after.name and h==dict(after.header),"section",j)
    zones.append((pages.INDEX,a.get_section_by_name(".gcc_except_table")["sh_addr"]))
    last=0
    diffs={}
    for x,y in sorted(zones):
        require(last<=x<y<=len(image) and parent[last:x]==image[last:x],"extra changes",hex(x))
        diffs[hex(x)]=sum(i!=j for i,j in zip(parent[x:y],image[x:y],strict=True))
        last=y
    require(image[last:]==parent[last:] and len(zones)==8,"unexpected remaining data")
    return dict(pages=pages.page_sets(b),size=len(image),changed=diffs)


def compare_frames(parent,image,size):
    a,b=[ELFFile(BytesIO(v)) for v in (parent,image)]
    x,old=unwind._info(a)
    y,new=unwind._info(b)
    left,right=unwind.index(a),unwind.index(b)
    require((x,y)==(pages.BASE+8,pages.BASE+16) and image[y-4:y]==bytes(4) and
            len(left)==147532 and len(right)==147533,"index shape")
    mapping={x:y,pages.OTHER:pages.OTHER}
    series=[]
    for u,v in mapping.items():
        c=pages.cie(parent,u)
        require(c==pages.cie(image,v),"common frame")
        series.append((v,v+len(c)))
    count=Counter()
    end=0
    for (pc,at),(target,there) in zip(left,right[:-1],strict=True):
        require(pc==target and pc>=end,"old PC range")
        origin,span,stop=pages.decode(parent,pc,at)
        dest,extent,limit=pages.decode(image,pc,there)
        require(dest==mapping[origin] and extent==span+(5 if pc==START else 0),"old range")
        end=pc+extent
        count["moved"]+=int(at!=there)
        count["changed_back"]+=int(parent[at+4:at+8]!=image[there+4:there+8])
        series.append((there,limit))
        if origin==pages.OTHER:
            require(at==there and parent[at:stop]==image[there:limit],"personality")
            count["other"]+=1
        elif pc==START:
            require(span==TAIL-START,"original epilogue")
            u,v=old._parse_entry_at(at-x),new._parse_entry_at(there-y)
            require(not u.lsda_pointer and not v.lsda_pointer and
                    all(unwind._state(u,p)==unwind._state(v,p) for p in range(pc,TAIL)) and
                    all(unwind._state(v,p)==SLOTS for p in range(TAIL,end)),"relay rule")
            require(v.augmentation_bytes==u.augmentation_bytes==b"" and
                    stop-at+4==limit-there,"relay augmentation")
            count["extended"]+=1
        else:
            shrink=stop-at-(limit-there)
            require(shrink in (0,4) and not parent[at+16] and
                    parent[at+12:stop-shrink]==image[there+12:limit],"original instruction")
            if shrink:
                ins=old._parse_entry_at(at-x).instructions
                require(len(ins)>=4 and all(not k.opcode for k in ins[-4:]) and
                        parent[stop-4:stop]==bytes(4),"removed CFA instructions")
                count["shortened"]+=1
            count["plain"]+=1
    require(count["extended"]==1 and count["shortened"]==10 and
            end==pages.CODE+ROOT_SIZE and end<HELPER,"frame balance")
    pc,at=right[-1]
    dest,extent,limit=pages.decode(image,pc,at)
    require(pc==HELPER and dest==y and extent==size,"helper range")
    v=new._parse_entry_at(at-y)
    require(not v.lsda_pointer and v.augmentation_bytes==b"" and
            all(unwind._state(v,p)==SLOTS for p in range(pc,pc+extent)),"helper rule")
    series.append((at,limit))
    cursor=y
    for lo,hi in sorted(series):
        require(cursor==lo<hi,"frame overlap",hex(lo))
        cursor=hi
    require(cursor+4==b.get_section_by_name(".gcc_except_table")["sh_addr"] and
            image[cursor:cursor+4]==bytes(4),"frame ending")
    return dict(counts=dict(count),entries=len(series)-2,final=hex(at),cfa=SLOTS[0],
                saved={str(k):v for k,v in SLOTS[1].items()})


def native(image,size):
    """Inject a diagnostic signal at each possible saved-PC byte, including the relay."""
    with TemporaryDirectory() as tmp:
        groups=[[native_samples.Range("shared",start,start+width,("r15","r14","rbx"))]
                for start,width in ((TAIL,5),(HELPER,size))]
        spec=dict(new_frames=147533,roots=dict(shared=dict(size=size+5)))
        counts=piecewise_native.sample_frames(Path(tmp)/"frames",image,spec,groups,141628,shared=True)
    return dict(entries=counts["index_entries"],gaps=counts["gaps"],positions=counts["signal_positions"],
                ranges=len(groups))


def interpreted(original,product,digest,size):
    before=reader.extract(original,ORIGINAL)
    after=reader.extract(product,digest)
    require(len(before)==147531 and len(after)==147533,"reader entries")
    flag=after[START]
    old=before[START]
    require(old[0]==pack("<QQ",START,TAIL) and flag[0]==pack("<QQ",START,TAIL+5) and
            flag[1:-1]==old[1:],"different inherited flag rows")
    after[START]=old
    def check_row(pc,extent,cfa,regs):
        rows=after.pop(pc)
        require(rows[0]==pack("<QQ",pc,pc+extent) and rows[-2].startswith(b"LOC "),"reader coverage")
        columns=dict(zip(rows[-2].decode().split(),rows[-1].decode().split(),strict=True))
        require(columns==dict(LOC=f"{pc:016x}",CFA=f"rsp+{cfa}",ra="c-8",**regs),"reader slots")
        return rows[-1].split()[1:]
    check_row(pages.CODE,ROOT_SIZE,128,dict(rbp="c-16",r15="c-24",r14="c-32",r13="c-40",
                                            r12="c-48",rbx="c-56"))
    added=check_row(HELPER,size,32,dict(r15="c-16",r14="c-24",rbx="c-32"))
    require(flag[-1].split()==[f"{TAIL:016x}".encode(),*added] and before==after,
            "different normalised frame rows")
    h=sha256()
    n=0
    for pc in sorted(before):
        for row in before[pc]:
            h.update(pack("<I",len(row)))
            h.update(row)
            n+=bool(reader.re.match(rb"[0-9a-f]{16} ",row))
    return dict(normalized=h.hexdigest(),rows=n,existing=len(before))


def incoming(data,size,*,patched=True):
    """Normal predecessors and all potential direct transfers, checked against the final bytes."""
    elf=ELFFile(BytesIO(data))
    caller=scans.instructions(data,START,TAIL)
    body=scans.instructions(data,HEAD,0x2d7f2ff)
    spec=scans.inputs(body)
    require(spec==scans.Inputs("rdx","rax","rcx","bx",2,2),"flag inputs")
    sites={HEAD:(spec,0x2d7f2ff,0x2d7f307,0x2d7f2ff)}
    used,facts=scans.entry(caller,sites,HEAD)
    protected=used|{op.address for op in body}
    allowed={op.address for op in body}
    code={op.address:op for op in caller}
    padding=scans.instructions(data,TAIL,TAIL+13)
    for op in padding:
        code[op.address]=op
        protected.add(op.address)
    if patched:
        helper=scans.instructions(data,HELPER,HELPER+size)
        require(helper[-1].mnemonic=="jmp" and padding[0].mnemonic=="jmp" and
                all(i.mnemonic=="nop" for i in padding[1:]),"fall through")
        allowed.add(TAIL)
        for i in helper:
            code[i.address]=i
            protected.add(i.address)
            allowed.add(i.address)
    else:
        require(all(i.mnemonic=="nop" for i in padding),"not inert")
    record=scans.direct(data,elf,code,protected,allowed)
    targets={p for pc in protected for p in range(pc,pc+code[pc].size)}
    symbols=[s["st_value"] for s in elf.get_section_by_name(".dynsym").iter_symbols()]
    require(targets.isdisjoint(symbols) and elf["e_entry"] not in targets,"interior entry")
    for sec in (".rela.plt",".rela.dyn"):
        for p,kind,value in iter_unpack("<QQq",elf.get_section_by_name(sec).data()):
            require(p not in targets and symbols[kind>>32]+value not in targets,"interior relocation")
    return dict(direct=record,inputs=facts,symbols=len(symbols))
