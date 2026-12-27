"""Compare one local continuation with direct page transfers. No shortened CMP."""
from collections import Counter
from dataclasses import replace
from io import BytesIO
import json
from random import Random
from struct import pack

import unicorn as uc
from elftools.elf.elffile import ELFFile

from patcher import build, unwind
from . import economy_dual as d, economy_dual_cases as cases, economy_dual_zero as z
from . import economy_dual_zero_check as checks, inplace_closure, scan_refinement as scans
from . import blocks,scan_interference,serial_vectors
from .root_flow import require,take


HISTORY=z.HISTORY.with_name("economy-dual-zero.json")
PRIOR=z.PRIOR.with_name("economy-dual-zero.json")
KEYS=("F","T")


def short(op,at,dest):
    return bytes((op,))+pack("b",dest-at-2)


def assemble(raw,base,role):
    """F uses parity on resource. T directly dispatches both positive tails."""
    require(role in KEYS,"unknown role")
    pieces={}
    for name,p in base.items():
        h=p.head
        active=p.start+6
        if name=="econ_category":
            # Empty compares the exact same two words, then joins the stock
            # JE. The five bytes after it are exclusively for the scan tail.
            where=h+28
            relay=where+2
            target=d.SITES[name][-1]+10
            code=short(0xeb,where,target)+b"\xe9"+pack("i",active-relay-5)
        else:
            where=h-12
            extra=2 if role=="F" else 0
            relay=h-6-extra
            pad=bytes.fromhex("0f1f4000" if extra else "660f1f440000")
            code=pad+(short(0x7b,relay,h) if extra else b"")+b"\x0f\x85"+pack("i",active-h)
        changes={h+12:short(0x75,h+12,relay),where:code}
        pieces[name]=replace(p,relay=relay,changes=changes)
    return pieces


def parity():
    # Byte difference is a multiple of four. Its low byte alone supplies
    # PF. The full-width hardware ZF always decides exhaustion.
    resident=[]
    for n in range(64):
        k=0
        while ((n-k)%64).bit_count()%2:
            k+=1
        resident.append(k)
    require(max(resident)==2 and resident[:4]==[0,1,2,0],"PF run bound")
    return dict(local_before_transfer=resident,longest=max(resident))


def upstream(raw):
    data=d.upstream(raw)
    elf=ELFFile(BytesIO(raw))
    base,parser=unwind._info(elf)
    index=dict(unwind.index(elf))
    code,protected={},set()
    for name,(_,head,_,_,miss) in d.SITES.items():
        entry=int(data["sites"][name]["caller"],16)
        frame=parser._parse_entry_at(index[entry]-base)
        active=unwind._state(frame,head)
        body=scans.instructions(raw,entry,entry+frame["address_range"])
        code.update({op.address:op for op in body})
        a,b=(head+28,head+35) if name=="econ_category" else (head-12,head)
        require(all(unwind._state(frame,i)==active for i in range(a,b)) and
                unwind._state(frame,miss+10)==active,"different frame")
        require(not any(a<=i<b for i,_ in inplace_closure.landings(raw,frame)),"additional entry")
        protected.update(op.address for op in body if a<=op.address<b)
    data["relays"]=scans.direct(raw,elf,code,protected,set())
    return data


def front(raw,p,old,role):
    name,h=p.name,p.head
    miss=d.SITES[name][-1]
    first=d.BRANCH[name]-2
    prior=raw[first:miss+16]
    candidate=p.projection(raw,first,miss+16)
    op={i.address:i for i in d.decode(candidate,first)}
    def check(pc,ops):
        for item in ops:
            ins=op[pc]
            require((ins.mnemonic,ins.op_str)==item,"bad edge",hex(pc),item)
            pc+=ins.size
        return pc
    require(p.body==old.body and z.instructions(d.decode(p.body,p.start)[:2])[1]==("test","rax, rax"),
            "different page code")
    require(check(h+9,[("cmp","rcx, "+d.CUR[name]),("jne",hex(p.relay)),("jmp",hex(miss))])==h+16,
            "tail")
    require(candidate[h+35-first:]==prior[h+35-first:] and
            candidate[h-first:h+12-first]==prior[h-first:h+12-first],"key or amount changed")
    if name=="econ_category":
        require(candidate[:h+12-first]==prior[:h+12-first] and
                candidate[h+16-first:h+28-first]==prior[h+16-first:h+28-first],"empty prefix")
        require(take(d.DIS,raw,h+28,"jne 0xde0aff","jmp 0xde0da2")==h+35 and
                check(miss+10,[("je","0xde0da2")])==0xde0aff,"shared decision")
        require(check(h+28,[("jmp",hex(miss+10)),("jmp",hex(p.start+6))])==h+35 and p.relay==h+30,
                "category relay")
    else:
        require(candidate[:h-12-first]==prior[:h-12-first] and
                candidate[h+16-first:]==prior[h+16-first:] and
                all(x.mnemonic=="nop" for x in d.decode(raw[h-12:h],h-12)),
                "ordinary caller")
        require(check(h-14,[("xor","edi, edi")])==h-12 and op[h-12].mnemonic=="nop" and
                h-12+op[h-12].size==p.relay,"PF=ZF=1")
        branch=[("jnp",hex(h))] if role=="F" else []
        require(check(p.relay,branch+[("jne",hex(p.start+6))])==h,"resource relay")
    return dict(head=hex(h),active=hex(p.start+6),amount=hex(miss+7),
                parent=build.digest(candidate),body=build.digest(p.body))


def empty(raw,parts):
    """No assumption about the loaded ZERO: test both successful successors."""
    totals=Counter()
    old,new=cases.machine(raw),cases.machine(raw,parts)
    def run(g,value):
        g.enter=blocks.B+0xde0aa0
        g.exits=[blocks.B+pc for pc in (0xde0aff,0xde0da2)]
        g.uc.ctl_set_exits(g.exits)
        return serial_vectors.run(g,blocks.registers(Random(9281)),blocks.B+d.ZERO,pack("Q",value))
    for g in (old,new):
        g.uc.mem_map(blocks.B+(d.ZERO&-4096),4096,uc.UC_PROT_READ)
    for value in (0,1,2,0xffffffff,1<<32,1<<63,(1<<64)-1):
        x,y=[run(g,value) for g in (old,new)]
        require(x==y and x[0]==(0xde0aff if value else 0xde0da2) and
                x[1]==[(uc.UC_MEM_READ,blocks.B+d.ZERO,8)],"changed empty decision")
        totals[hex(x[0])]+=1
    new.uc.mem_write(blocks.B+0xde0aac,short(0xeb,0xde0aac,0xde0aff))
    new.uc.ctl_remove_cache(blocks.B+0xde0aa0,blocks.B+0xde0aae)
    require(run(old,0)!=run(new,0),"undetected callback mutant")
    return totals


def vectors(raw,parts,name):
    """Retain the older sub-register counterexample as a required equality."""
    old,new=cases.machine(raw),cases.machine(raw,parts)
    hit,miss=d.SITES[name][3:]
    key,match,other=cases.cases.values(cases.countdown.original(raw,name)[1])
    totals=Counter()
    def pair(start,data,q,e,rax,stop,kind):
        x,y=[cases.observe(g,name,start,data,q,e,rax) for g in (old,new)]
        require(x==y and x[0]==stop,"scan state or order",name,start,q,e,kind)
        totals[kind]+=1
    pair(blocks.END-4,other,128,276,0,None,"old_witness")
    for n in cases.LENGTHS:
        for j in sorted({-1,0,1,2,n//2,n-1,n-2}):
            if not -1<=j<n:
                continue
            values=[other]*n
            if j>=0:
                values[j]=values[-1]=match
            for pos,q,rax in ((blocks.HEAP+8192,0,0),(blocks.HEAP+4093,0,0),
                             (blocks.HEAP+3455,cases.MASK-11,0),(blocks.END-4*n,1<<32,11)):
                pair(pos,b"".join(values),q,(q+4*n)&cases.MASK,rax,hit if j>=0 else miss,"ordinary")
        for tail in range(4):
            pos=blocks.END-4*n-tail
            for e in (n+1,n+17,n+64,0x7fffffff):
                for trigger in (False,True):
                    data=other*(n-1)+(match if trigger else other)+other[:tail]
                    pair(pos,data,0,4*e,0,hit if trigger else None,"late_hit" if trigger else "fault")
    for n in range(1,66):
        for q in (128,1<<32,cases.MASK-3):
            pair(blocks.END-4,other,q,(q+4+4*n)&cases.MASK,0,None,"all_residues")
    state=blocks.registers(Random(9281))
    state.update(rax=0,rbp=key)
    for n in (4,31,32,33,64,108,211,337):
        for j in sorted({i for i in (*range(1,min(n-1,35)),n//2,n-2,*range(47,n,16)) if 0<i<n-1}):
            address=blocks.HEAP+256+4*(j%2)
            state.update(rcx=4*n,rsi=address,**{d.CUR[name]:0})
            values=other*(j+1)+match+other*(n-j-2)
            for cut,pos in ((j-1,j),(j,n),(j+1,j+1)):
                outputs=[]
                for g in (old,new):
                    stop,regs,data=scan_interference.observe(g,d.SITES[name],state,address,values,
                                                            cut*4,match+other,destination=j*4)
                    require(stop==(hit if pos<n else miss) and regs[d.CUR[name]]==pos*4 and
                            len(g.trace)==min(pos+1,n),"published key")
                    outputs.append((data,g.trace.copy(),[g.uc.reg_read(r) for r in blocks.REG.values()]))
                require(outputs[0]==outputs[1],"published state")
                totals["publication"]+=1
    return dict(totals=totals,entry=cases.dispatch(raw,parts,name))


def verify(folder,raw,base,variants):
    require(build.digest(HISTORY.read_bytes())=="ff59c34dfd062129fbeeb3cc4b0f75cc14618dbdcdc4e88f8c467908b1ee89fc"
            and build.digest(PRIOR.read_bytes())==json.loads(HISTORY.read_bytes())["plan"]["proof"],
            "changed rejected trial")
    result=dict(original=build.digest(raw),upstream=upstream(raw),proof=build.digest(z.PRIOR.read_bytes()),
                prior=build.digest(HISTORY.read_bytes()),parity=parity(),entries={},signals={})
    for key,parts in variants.items():
        out=result["entries"][key]=dict(layout=d.manifest(parts),checks={},empty=empty(raw,parts))
        for name,piece in parts.items():
            item=out["checks"][name]=dict(front=front(raw,piece,base[name],key),
                                            scans=vectors(raw,parts,name))
            print(key,name,len(piece.body),dict(item["scans"]["totals"]),flush=True)
    for mode in (0,11,None):
        group=result["signals"][str(mode)]={}
        for key,parts in ({"O":{}}|variants).items():
            data,group[key]=checks.probes(folder/f"signals-{key}-{mode}",raw,parts,mode)
            if key=="O":
                expected=data
            require(data==expected,"changed guard-page state",key,mode)
    return result
