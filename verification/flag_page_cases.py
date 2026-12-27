"""Exact register state and new read order for word scans, including failed accesses."""
from collections import Counter
from random import Random

import unicorn as uc

from patcher import build
from patcher.flag_page import HEAD,MISS,HIT,HELPER
from . import blocks,serial_vectors,flag_page_paths as paths
from .countdown import memory
from .root_flow import require

MASK=(1<<64)-1
SITE={"flag":build.SITES["flag"]}
NEEDLE=0x9867
EQUAL=NEEDLE.to_bytes(2,"little")
OTHER=(NEEDLE^5).to_bytes(2,"little")
BASE=blocks.HEAP+0x5000


def guest(image):
    g=serial_vectors.guest(image,SITE)
    g.configure("flag")
    return g


def hooks(address,reads):
    """This Unicorn build also reports both aligned halves of a split word."""
    for k in range(reads):
        at=address+2*k
        yield uc.UC_MEM_READ,at,2
        if at%4096==4095:
            yield uc.UC_MEM_READ,at-1,2
            yield uc.UC_MEM_READ,at+1,2


def observe(g,address,content,q,n,*,publish=None):
    state=blocks.registers(Random(27144646+len(content)))
    state.update(eflags=0xed7,rax=q,rcx=(q+n)&MASK,rdx=(address-2*q)&MASK,
                 rbx=(state["rbx"]&~65535)|NEEDLE)
    writes=[]
    if publish:
        # The hook runs before the following instruction, never inside the
        # implementation-specific aligned halves of a single memory read.
        events={len(list(hooks(address,count))):count for count in publish}
        def send(vm,pc,size,_):
            count=events.get(len(g.trace))
            if count is not None and count not in writes:
                require(g.trace==list(hooks(address,count)),"unexpected publication prefix")
                for slot,value in publish[count]:
                    vm.mem_write(address+slot*2,value)
                writes.append(count)
        token=g.uc.hook_add(uc.UC_HOOK_CODE,send)
    try:
        stop,trace,_=serial_vectors.run(g,state,address,content)
        reg={key:g.uc.reg_read(value) for key,value in blocks.REG.items()}
    finally:
        if publish:
            g.uc.hook_del(token)
    require(trace and all(k in (uc.UC_MEM_READ,uc.UC_MEM_READ_UNMAPPED) for k,_,_ in trace),
            "unexpected memory operation")
    return stop,trace,reg,writes


def cases(raw,image):
    machines=[guest(i) for i in (raw,image)]
    totals=Counter()
    def check(label,start,data,q,n,hit=None,*,publish=None,failed=False):
        a,b=[observe(g,start,data,q,n,publish=publish) for g in machines]
        stop,trace,regs,writes=a
        require(a==b,"observation",label,start,q,n,hit)
        require(regs["rdx"]==(start-2*q)&MASK and regs["rcx"]==(q+n)&MASK,"original base or end")
        if failed:
            require(stop is None and regs["rip"]==blocks.B+HEAD and
                    regs["rax"]==(q+len(data)//2)&MASK,"failed word")
        else:
            read=n if hit is None else hit+1
            require(stop==(MISS if hit is None else HIT) and regs["rax"]==(q+(n if hit is None else hit))&MASK and
                    regs["eflags"]&0x8d5==0x44 and
                    trace==list(hooks(start,read)),"original read order")
        require(writes==list(publish or {}),"unobserved publication")
        totals[label]+=1

    for n in (*range(1,36),38,54,60,64,65):
        for k in range(-1,n):
            table=[OTHER]*n
            if k>=0:
                table[k]=table[-1]=EQUAL
            for address,q in ((BASE,0),(BASE+4095,(1<<63)-1),(blocks.END-2*n,MASK-3)):
                check("normal",address,b"".join(table),q,n,None if k<0 else k)
    for readable in (*range(70),128,337,1025,2049):
        for tail in range(2):
            room=2*readable+tail
            start=blocks.END-room
            for q in (0,1<<32,1<<63,MASK-3):
                data=(OTHER*(readable+1))[:room]
                check("fault",start,data,q,readable+17,failed=True)
                if readable:
                    data=OTHER*(readable-1)+EQUAL+OTHER[:tail]
                    check("last",start,data,q,0x7fffffff,readable-1)
    for n in (9,17,38,54,60):
        for start in (BASE+14,BASE+4094,BASE+4095):
            for i in range(1,n):
                check("publish",start,OTHER*n,0,n,i,publish={i:[(i,EQUAL)]})
                check("remove",start,OTHER*i+EQUAL+OTHER*(n-i-1),0,n,
                      publish={i:[(i,OTHER),(i-1,EQUAL)]})
                check("after",start,OTHER*(i-1)+EQUAL+OTHER*(n-i),0,n,i-1,
                      publish={i:[(i-1,OTHER)]})
    return dict(totals)


def mutations(raw,image,width,lanes):
    code=paths.instructions(image,width)
    ops=list(code.values())
    reads=[op for op in ops if memory(op)]
    first=code[reads[1].address+reads[1].size]
    lane=reads[2]
    page,=[op for op in ops if op.mnemonic=="test"]
    finish,=[op for op in ops if op.mnemonic=="cmp" and op.op_str=="rax, rax"]
    advance=next(op for op in ops if op.address>HELPER and op.mnemonic=="add" and op.op_str.startswith("rax,"))
    count=next(op for op in ops if op.mnemonic=="sub" and op.imm_size)
    data=OTHER*(lanes+1)
    hit=OTHER+EQUAL+OTHER*(lanes-1)
    plans=(("early",first,first.imm_offset-1,1,BASE,data),
           ("address",lane,lane.disp_offset,2,BASE,OTHER+OTHER+EQUAL+OTHER*(lanes-2)),
           ("page",page,page.imm_offset,lanes,blocks.END-2,OTHER),
           ("flags",finish,2,8,BASE,hit),
           ("cursor",advance,advance.imm_offset,1,BASE,data),
           ("count",count,count.imm_offset,1,BASE,hit))
    result={}
    changed=bytearray(image)
    ref=guest(raw)
    for label,op,offset,flip,base,table in plans:
        at=op.address+offset
        changed[at]^=flip
        require(paths.instructions(changed,width).keys()==code.keys(),"boundaries",label)
        proof=paths.prove(changed,width,lanes,reject=True)
        candidate=guest(bytes(changed))
        a,b=[observe(g,base,table,0,lanes+1) for g in (ref,candidate)]
        require(a!=b,"mutation did not change behavior",label)
        if label=="page":
            require(a[0] is b[0] is None and a[1]==b[1] and a[2]["rip"]!=b[2]["rip"],"page control")
        result[label]=dict(check=proof["queries"]["wrong"],pc=hex(at),flip=flip,
                           reads=a[1]!=b[1],stop=a[0]!=b[0],
                           registers=[k for k in a[2] if a[2][k]!=b[2][k]])
        changed[at]^=flip
    return result
