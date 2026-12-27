"""Independent function fixtures for delaying the first group, without a game ELF output."""
from pathlib import Path
from struct import pack,pack_into
from random import Random

import unicorn as uc

from patcher import ORIGINAL,build
from . import blocks,flag_page_cases as cases,flag_page_paths as paths,flag_page_native,serial_vectors
from .flag_page_layout import TARGETS,HEAD,HELPER,START,TAIL
from .register_machine import (Arena,State,code_at,compare,conjunction,inv,mismatches,smt,walk,word)
from .countdown import add
from .root_flow import require


EMPTY=0x2d7f2e5
SHORT=0x2d7f2f6
HIT=0x2d7f307
MISS=0x2d7f2ff
BYPASS=0x2d7f302
WIDTH=TARGETS["Z8"][0]
PFX=("P4","P8","P16","P24")
ALL=("O","I","Z8",*PFX)
RETURN=START
MASK=(1<<64)-1


def reference(k):
    return "O" if k in ("O","I") else "Z8"


def fixture(blob,key):
    """Only a local test buffer. A shared epilogue needs a different CFA map for game use."""
    digest=ORIGINAL if reference(key)=="O" else TARGETS["Z8"][1]
    require(key in ALL and build.digest(blob)==digest,"reference")
    if key in ("O","Z8"):
        return blob
    data=bytearray(blob)
    if key=="I":
        data[SHORT:MISS]=bytes.fromhex("48ffc0 4839c1 75f2 90")
    else:
        threshold=int(key[1:])
        # Preserve the first read and its hit. The short branch to
        # the relay is reachable even on exact exhaustion.
        require(blob[EMPTY:EMPTY+2]==bytes.fromhex("7e18"),"no-data branch")
        data[EMPTY+1]=BYPASS-(EMPTY+2)
        data[SHORT:HIT]=bytes.fromhex(f"48ffc0 3c{threshold:02x} 7316 4839c1 75ee 31c0 eb07 90")
        rejoin=0
        for op in code_at(blob,(HELPER,HELPER+WIDTH)).values():
            if op.mnemonic.startswith("j") and op.operands[0].imm==MISS:
                require(op.imm_size==4,"branch size")
                pack_into("<i",data,op.address+op.imm_offset,BYPASS-op.address-op.size)
                rejoin+=1
        require(rejoin==3 and len(data)==len(blob),"miss coverage",rejoin)
    return bytes(data)


def sections(data,key):
    ranges=[(START,TAIL+13)]
    if reference(key)=="Z8":
        ranges.append((HELPER,HELPER+WIDTH))
    return {lo:data[lo:hi] for lo,hi in ranges}


def scalar(data):
    code=code_at(data,(HEAD,MISS))
    cmp0=code[HEAD]
    require(bytes(cmp0.bytes)==bytes.fromhex("66391c42"),"read")
    with Arena() as a:
        a.defs.append("(declare-const fetched (_ BitVec 16))")
        state=State.entry()
        key=smt.extract("rbx",16)
        state.flags=compare("fetched",key,16)
        match=state.flags["zf"]
        q=add("rax",word(1))
        done=f"(= {q} rcx)"
        def model(p,flags):
            return State(State.entry().gpr|dict(rax=p),flags)
        eq=compare(word(0),word(0))
        cases={HIT:(match,model("rax",eq)),
               HEAD:(conjunction(inv(match),inv(done)),model(q,compare("rcx",q))),
               MISS:(conjunction(inv(match),done),model(q,eq))}
        traces=walk(a,code,HEAD+cmp0.size,set(cases),state)
        a.check("scalar",mismatches(traces,cases))
        return a.answers


def exits(raw,data,k):
    """Compare from no-data guard, both epilogues and main return, not just AL."""
    require(raw[START:EMPTY]==data[START:EMPTY] and raw[EMPTY+2:SHORT]==data[EMPTY+2:SHORT] and
            raw[HIT:TAIL]==data[HIT:TAIL],"different original prefix or hit")
    destination=BYPASS if k in PFX else MISS
    branch=code_at(data,(EMPTY,EMPTY+2))[EMPTY]
    require(branch.mnemonic=="jle" and branch.operands[0].imm==destination,"empty branch")
    original=bytes.fromhex("31c05b415e415fc3")
    require(raw[MISS:HIT]==original and data[HIT:TAIL]==bytes.fromhex("83f8ff0f95c05b415e415fc3"),
            "pop order")
    if k in PFX:
        # XOR, jump to precisely the common POP RBX. No flag update en route.
        ops=list(code_at(data,(BYPASS,HIT)).values())
        require([op.mnemonic for op in ops]==["xor","jmp","nop"] and bytes(ops[0].bytes)==original[:2]
                and ops[1].operands[0].imm==HIT+6 and data[HIT+6:TAIL]==original[2:],"merge")
    else:
        require(data[MISS:HIT]==original,"miss exit")


def cpu(g,base,q,count,content,*,empty=False):
    g.enter=blocks.B+(EMPTY if empty else HEAD)
    g.uc.ctl_set_exits([blocks.B+RETURN])
    g.exits=[blocks.B+RETURN]
    rng=Random(27144646+len(content))
    regs=blocks.registers(rng)
    regs.update(eflags=0x246 if empty else 0xad7,rax=q,rbx=(regs["rbx"]&~65535)|cases.NEEDLE,
                rdx=(base-2*q)&MASK,rcx=(q+count)&MASK)
    stack=pack("<QQQQ",*(rng.getrandbits(64) for _ in range(3)),blocks.B+RETURN)
    g.uc.mem_write(regs["rsp"],stack)
    stop,events,_=serial_vectors.run(g,regs,base,content)
    after={k:g.uc.reg_read(v) for k,v in blocks.REG.items()}
    require(bytes(g.uc.mem_read(regs["rsp"],32))==stack and all(
        k in (uc.UC_MEM_READ,uc.UC_MEM_READ_UNMAPPED) for k,_,_ in events),"changed stack or memory")
    return stop,events,after


def compare_complete(raw,data):
    a,b=cases.guest(raw),cases.guest(data)
    n=f=0
    def test(base,q,count,content,*,fault=False,empty=False):
        nonlocal n,f
        x,y=[cpu(m,base,q,count,content,empty=empty) for m in (a,b)]
        require(x==y and (x[0] is None)==fault,"different full result",base,q,count,len(content),fault)
        if fault:
            require(x[2]["rip"]==blocks.B+HEAD,"different fault PC")
            f+=1
        else:
            require(x[2]["rsp"]==blocks.SP+32 and x[0]==RETURN,"unbalanced stack")
            n+=1
    test(cases.BASE,0,0,b"",empty=True)
    for count in (*range(1,34),38,54,60,256,257,337,1025):
        for slot in set((-1,0,count//2,count-1)):
            table=[cases.OTHER]*count
            if slot>=0:
                table[slot]=table[-1]=cases.EQUAL
            for base,q in ((cases.BASE,0),(cases.BASE+4095,249),(blocks.END-2*count,MASK-3)):
                test(base,q,count,b"".join(table))
    for count in (*range(36),254,255,256,257,1025):
        for extra in (0,1):
            data=(cases.OTHER*(count+1))[:2*count+extra]
            for q in (0,MASK-1,1<<48):
                test(blocks.END-len(data),q,count+4,data,fault=True)
    return dict(returned=n,fault=f)


def control(raw,data,threshold):
    # Reverse the operands of the short CMP. ZF is unchanged, so the
    # subsequent address still faults, with incorrect saved arithmetic bits.
    at=0x2d7f2fd
    bad=bytearray(data)
    require(bad[at:at+3]==bytes.fromhex("4839c1"),"CMP operands")
    bad[at+2]=0xc8
    mutant=bytes(bad)
    proof=paths.prove(mutant,WIDTH,8,reject=True,threshold=threshold)
    a,b=[cpu(cases.guest(x),blocks.END-2,0,3,cases.OTHER) for x in (raw,mutant)]
    diff=[k for k in a[2] if a[2][k]!=b[2][k]]
    require(a[0] is b[0] is None and a[1]==b[1] and diff==["eflags"],"changed fault flags")
    return dict(symbolic=proof["queries"]["wrong"],changed=diff,pc=hex(at))


def verify(raw,data,k):
    exits(raw,data,k)
    result=dict(scope="fixture",parts={hex(a):build.digest(chunk) for a,chunk in sections(data,k).items()})
    if k in ("I","O"):
        result["queries"]=scalar(data)
    else:
        threshold=int(k[1:]) if k in PFX else None
        proof=paths.prove(data,WIDTH,8,threshold=threshold)
        result["queries"]=proof["queries"]
        if k in PFX:
            result["control"]=control(raw,data,threshold)
    result.update(compare_complete(raw,data))
    return result
