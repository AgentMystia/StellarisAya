"""Concrete first-touch exceptions, full registers and interleaved publication tests."""
from collections import Counter
from random import Random

import unicorn as uc

from patcher.page_scan import BRANCHES,SITES
from . import blocks,countdown,scan_refinement as scans,serial_vectors
from .register_machine import DIS
from .root_flow import require
from . import page_scan_paths as symbolic


MASK=(1<<64)-1


def values(spec):
    key=spec.key if isinstance(spec.key,int) else 0xb471fad3
    return key,key.to_bytes(4,"little"),(key^7).to_bytes(4,"little")


def observation(g,name,spec,address,content,cursor,limit,*,skip=False):
    g.configure(name)
    if skip:
        g.enter=blocks.B+BRANCHES[name][1]
    state=blocks.registers(Random(27144646+len(content)))
    state["eflags"]|=0xcd5
    state.update({spec.base:(address-cursor)&MASK,spec.cursor:cursor,spec.limit:limit})
    if not isinstance(spec.key,int):
        state["rbp"]=values(spec)[0]
    pc,trace,_=serial_vectors.run(g,state,address,content)
    registers={key:g.uc.reg_read(value) for key,value in blocks.REG.items()}
    require(trace and all(k in (uc.UC_MEM_READ,uc.UC_MEM_READ_UNMAPPED)
                          for k,where,width in trace),"no read or unplanned store")
    return pc,trace,registers


def unavailable(raw,image,specs,label):
    machines=[serial_vectors.guest(blob,SITES) for blob in (raw,image)]
    out={}
    lanes=int(label[1:])
    for name,spec in specs.items():
        _,match,other=values(spec)
        totals=Counter()
        for readable in (*range(0,4*lanes+4),108,210,337,1025):
            for tail in range(4):
                size=4*readable+tail
                a=blocks.END-size
                # End always requires at least one more DWORD, including
                # positions where the DWORD itself spans the page edge.
                data=(other*(readable+1))[:size]
                for q in (0,1<<32,MASK-3):
                    e=(q+4*(readable+lanes+2))&MASK
                    x,y=[observation(g,name,spec,a,data,q,e) for g in machines]
                    require(x[0] is y[0] is None and x[1]==y[1] and
                            x[2]["rip"]==blocks.B+SITES[name][1],"wrong failing prefix",name,readable,tail)
                    if x==y:
                        totals["same"]+=1
                    else:
                        require(label=="F16" and readable>0,"different fault state",name,readable,tail,q)
                        totals["different"]+=1
                # A match in the last initialized word must forestall
                # any attempt to fetch the failing word.
                if readable:
                    data=other*(readable-1)+match+data[4*readable:]
                    x,y=[observation(g,name,spec,a,data,0,4*(readable+lanes+2)) for g in machines]
                    require(x==y and x[0]==SITES[name][3],"late short-circuit mismatch",name,readable,tail)
                    totals["before_fault"]+=1
        require(bool(totals["different"])==(label=="F16"),"missing unguarded counterexample")
        # Direct entry at the original CMP/JNE without a successful
        # prior read has the same limitation as revoking a page between reads.
        q=4
        x,y=[observation(g,name,spec,blocks.END+128,b"",q,4*(lanes+1),skip=True) for g in machines]
        require(x[0] is y[0] is None and x[1]==y[1] and x[2]["rip"]!=y[2]["rip"],
                "missing page premise witness")
        out[name]=dict(totals=totals,without_prior_read=dict(
            different=[k for k in x[2] if x[2][k]!=y[2][k]],
            positions=[hex(v[2]["rip"]-blocks.B) for v in (x,y)]))
    return out


def edits(raw,image,head,body,spec,name,key):
    _,_,_,hit,miss=SITES[name]
    width=int(key[1:])
    n=width+1
    idx=[j for j,op in enumerate(body) if countdown.memory(op)]
    equal=body[idx[0]+1]
    lane=body[idx[1]]
    require(equal.mnemonic=="je" and lane.disp_offset>0,"unexpected group")
    _,match,other=values(spec)
    ordinary=blocks.HEAP+1024
    items=[("early",equal,equal.imm_offset-1,1,ordinary,other*n),
           ("read",lane,lane.disp_offset,4,ordinary,other*2+match+other*(n-3))]
    if key!="F16":
        test,=[op for op in body if op.mnemonic=="test" and op.op_str.split(",")[0] in ("edx","edi")]
        items.append(("page",test,test.imm_offset,2*width,blocks.END-4,other))
    evidence={}
    start=body[0].address
    end=body[-1].address+body[-1].size
    for label,op,offset,delta,base,content in items:
        at=op.address+offset
        payload=bytearray(image[start:end])
        payload[at-start]^=delta
        text=list(DIS.disasm(bytes(payload),start))
        require([(i.address,i.size) for i in text]==[(i.address,i.size) for i in body],
                "different instruction boundaries")
        proof=symbolic.prove(head,text,spec,hit,miss,key,reject=True)
        original=serial_vectors.guest(raw,SITES)
        mutant=serial_vectors.guest(image,SITES)
        mutant.uc.mem_write(blocks.B+at,bytes([payload[at-start]]))
        x,y=[observation(g,name,spec,base,content,0,4*n) for g in (original,mutant)]
        require(x!=y,"control did not change observation",label)
        if label=="page":
            require(x[0]==y[0] is None and x[1]==y[1] and x[2]["rip"]!=y[2]["rip"],"wrong page witness")
        evidence[label]=dict(pc=hex(at),condition=proof["answers"]["wrong"],
                             positions=[hex(v[2]["rip"]-blocks.B) for v in (x,y)],
                             reads_changed=x[1]!=y[1],exit_changed=x[0]!=y[0])
    return evidence
