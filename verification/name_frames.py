"""Validate the two stack depths, including all original frame rows and the final section sizes."""
from collections import Counter
from hashlib import sha256
from io import BytesIO
from struct import pack,unpack_from

from elftools.elf.elffile import ELFFile

from patcher import build,name_guard as guard,unwind
from . import frame_interpretation as reader, native_samples,page_roots as pages,piecewise_native
from .register_machine import DIS
from .root_flow import require


CALLER=(160,{16:-8,3:-56,12:-48,13:-40,14:-32,15:-24,6:-16})
LEAF=(8,{16:-8})
COUNTRY=(32,{3:-32,14:-24,15:-16,16:-8})
BEFORE=guard.country.HELPER


def layout(parent,image,d):
    old,new=(ELFFile(BytesIO(s)) for s in (parent,image))
    require(len(image)==len(parent)==d["size"] and old.header==new.header and
            pages.page_sets(old)==pages.page_sets(new),"different pages")
    for a,b in zip(old.iter_sections(),new.iter_sections(),strict=True):
        require(a.name==b.name and a.header==b.header,"section changed")
    for n,(a,b) in enumerate(zip(old.iter_segments(),new.iter_segments(),strict=True)):
        expected=dict(a.header)
        if n==3:
            require(a["p_flags"]==5 and a["p_type"]=="PT_LOAD" and
                    a["p_filesz"]==a["p_memsz"]==guard.STOP-build.RX_START,"country end")
            expected["p_filesz"]=expected["p_memsz"]=d["stop"]-build.RX_START
        require(dict(b.header)==expected,"unexpected segment")
    slot=old["e_phoff"]+3*old["e_phentsize"]+32
    cuts=[(slot,slot+16),(guard.CALL+1,guard.CALL+5),(guard.ENTRY,d["stop"])]
    for name in (".eh_frame_hdr",".eh_frame"):
        sec=new.get_section_by_name(name)
        cuts.append((sec["sh_offset"],sec["sh_offset"]+sec.data_size))
    cursor=0
    diff={}
    for start,end in sorted(cuts):
        require(cursor<=start<end and parent[cursor:start]==image[cursor:start],"changed other bytes",hex(start))
        diff[hex(start)]=sum(x!=y for x,y in zip(parent[start:end],image[start:end],strict=True))
        cursor=end
    require(parent[cursor:]==image[cursor:] and build.digest(image[guard.ENTRY:d["stop"]])==d["code"],
            "helper or suffix")
    return dict(differences=diff,segments=pages.page_sets(new))


def ranges(image,d):
    """Derive the expected transitions from the actual linked operations."""
    pos=guard.ENTRY
    result=[(BEFORE,pos,"country")]
    kind="leaf"
    start=pos
    for i in DIS.disasm(image[guard.ENTRY:d["stop"]],guard.ENTRY):
        require(i.address==pos,"instruction coverage")
        pos+=i.size
        state=None
        if i.address in (d["symbols"]["empty"],d["symbols"]["exhausted"]):
            # These blocks are reached with the comparison frame released.
            require(kind=="leaf","overlapping path")
            result.append((start,i.address,kind))
            start=i.address
            kind="caller"
        if (i.mnemonic,i.op_str)==("lea","rsp, [rsp + 8]"):
            state="caller"
        elif (i.mnemonic,i.op_str) in (("lea","rsp, [rsp - 8]"),("push","rax")):
            state="leaf"
        elif i.mnemonic=="ret":
            require(kind=="leaf","missing return slot")
        else:
            require(i.mnemonic!="pop","stack write")
            require("rsp" not in {i.reg_name(r) for r in i.regs_access()[1]},"other SP change",i.mnemonic)
        if state:
            require(kind!=state and start<pos,"unexpected depth")
            result.append((start,pos,kind))
            start=pos
            kind=state
    require(pos==d["stop"] and kind=="leaf" and len(result)==7,"depth transitions",result)
    result.append((start,pos,kind))
    return result


EXPECTED={"country":COUNTRY,"caller":CALLER,"leaf":LEAF}


def directory(parent,image,d):
    old,new=[ELFFile(BytesIO(b)) for b in (parent,image)]
    a,src=unwind._info(old)
    b,dest=unwind._info(new)
    left,right=unwind.index(old),unwind.index(new)
    require(a==b and len(left)==len(right)==147533 and left[-1][0]==BEFORE and
            tuple(p for p,_ in left)==tuple(p for p,_ in right),"index")
    caller=0x1076110
    prev=src._parse_entry_at(dict(left)[caller]-a)
    require(unwind._state(prev,guard.CALL)==unwind._state(prev,guard.CALL+5)==CALLER,"caller rule")
    pointers=[]
    for pc in (a,pages.OTHER):
        x=pages.cie(parent,pc)
        require(x==pages.cie(image,pc),"changed CIE")
        pointers.append((pc,pc+len(x)))
    prev=0
    count=Counter()
    for (pc,x),(k,y) in zip(left,right,strict=True):
        require(pc==k and pc>=prev,"frame order")
        common,span,stop=pages.decode(parent,pc,x)
        actual,width,end=pages.decode(image,pc,y)
        pointers.append((y,end))
        require(actual==common,"wrong common entry")
        count["gaps"]+=int(0<prev<pc)
        count["moved"]+=int(x!=y)
        prev=pc+width
        if pc==BEFORE:
            require(pc+span==guard.STOP and pc+width==d["stop"] and common==a and
                    not image[y+16],"new extent")
            continue
        require(span==width,"changed original extent")
        if common==pages.OTHER:
            require(x==y and parent[x:stop]==image[y:end],"personality movement")
            count["personality"]+=1
            continue
        require(common==a and not parent[x+16] and not image[y+16],"plain augmentation")
        diff=(end-y)-(stop-x)
        require(diff in (0,-4,28),"unexpected change in record length")
        require(parent[x+12:stop+min(diff,0)]==image[y+12:end-max(diff,0)],"changed original rules",hex(pc))
        if diff<0:
            ops=src._parse_entry_at(x-a).instructions
            require(len(ops)>=4 and all(not op.opcode for op in ops[-4:]),"trimmed useful operation")
            count["cut"]+=1
        if diff>0:
            require(image[end-diff:end]==bytes(diff),"new padding is not empty")
            count["filled"]+=1
    cursor=b
    for x,y in sorted(pointers):
        require(cursor==x and x<y,"hole or overlap")
        cursor=y
    require(cursor+4==new.get_section_by_name(".gcc_except_table")["sh_offset"] and
            image[cursor:cursor+4]==bytes(4),"end marker")
    require(count["cut"]*4==d["unwind"]["width"] and count["filled"]==1,"unbalanced packing")
    table=dest._parse_entry_at(dict(right)[BEFORE]-b)
    seq=ranges(image,d)
    for lo,hi,kind in seq:
        require(all(unwind._state(table,p)==EXPECTED[kind] for p in range(lo,hi)),
                "changed recovery state",hex(lo),kind)
    return dict(entries=len(right),counts=count,ranges=seq)


def interpreted(path,d,reference,seq):
    frames=reader.extract(path,d["sha256"])
    extra=frames.pop(BEFORE)
    require(extra[0]==pack("<QQ",BEFORE,d["stop"]) and len(frames)==len(reference)==147532
            and frames==reference,"unchanged frame interpretations")
    # extract() includes the inherited CIE's column header and row first.
    index=max(j for j,r in enumerate(extra) if r.startswith(b"LOC"))
    cols=extra[index].split()
    names={16:b"ra",3:b"rbx",6:b"rbp",12:b"r12",13:b"r13",14:b"r14",15:b"r15"}
    rows=[dict(zip(cols,r.split(),strict=True)) for r in extra[index+1:]
          if reader.re.match(rb"[0-9a-f]{16} ",r)]
    require(len(rows)==len(seq),"readelf transitions",rows)
    for row,(lo,hi,k) in zip(rows,seq,strict=True):
        offset,reg=EXPECTED[k]
        require(int(row[b"LOC"],16)==lo and row[b"CFA"]==f"rsp+{offset}".encode(),"readelf offset")
        for index,name in names.items():
            require(row[name]==(f"c{reg[index]}".encode() if index in reg else b"u"),"readelf register",k,name)
    return dict(common=len(frames),extra=len(rows),transitions=sha256(b"\n".join(extra)).hexdigest())


def native(tmp,image,info):
    forms={"leaf":((),0),"country":(("r15","r14","rbx"),0),
           "caller":(("rbp","r15","r14","r13","r12","rbx"),104)}
    parts=[(guard.CALL-5,guard.CALL+5,"caller"),*info["ranges"]]
    batches=[[native_samples.Range("shared",start,end,*forms[k])] for start,end,k in parts]
    n=sum(last-first for first,last,_ in parts)
    return piecewise_native.sample_frames(tmp,image,dict(new_frames=info["entries"],roots={"shared":dict(size=n)}),
                                          batches,info["counts"]["gaps"],shared=True)
