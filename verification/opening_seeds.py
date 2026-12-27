"""Trace the observed country words into the six differing local initializers."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
from struct import pack,unpack

import unicorn as uc

from .blocks import B, REG, STACK
from . import opening_stores, random_contract as contract, random_event_fixture as words
from .trade_decision import STREAM
from .trade_arithmetic import identify
from .root_flow import require


HERE=Path(__file__).resolve().parents[1]
TOP=STACK-0x4000
RETURN=0x6000000
# Second column is the object coordinate relative to our fixture's RSP.
# For the first two the caller already holds the object in RBP or R14.
SITES={
    0x189c57c:(0x189c586,0x900,0x68),
    0x189e7b7:(0x189e7c1,0xc00,0x68),
    0x1877082:(0x1877094,0x2d8,0x68),
    0x18a4154:(0x18a4166,0x278,0x68),
    0x18a043e:(0x18a044a,0x50,0),
    0x18be15b:(0x18be16c,0x900-0x288,0x68),
}


def site_contract(image):
    """Each return value goes to the next initializer without alteration."""
    moves=["mov rdi, rbp","mov rdi, r14","lea rbp, [rsp + 0x2d8]",
           "lea rbx, [rsp + 0x278]","lea rdi, [rsp + 0x50]","lea rbx, [rbp - 0x288]"]
    for (ret,(end,_,offset)),start in zip(SITES.items(),moves,strict=True):
        ops=[start]
        if start.startswith(("lea rbp","lea rbx")):
            ops.append("mov rdi, "+start[4:7])
        ops+=["mov esi, eax","call 0x16c38c0" if offset else "call 0x348d110"]
        require(contract.expect(image,ret,*ops)==end,"changed seed consumer",hex(ret))
    require(identify(image),"initializer")
    for pc,ops in [
        (0x16c38c8,("mov r14d, esi","mov rbx, rdi")),
        (0x16c38f6,("lea r12, [rdi + 0x68]","movups xmmword ptr [rdi + 0x48], xmm0",
                    "movups xmmword ptr [rdi + 0x58], xmm0","mov rdi, r12","mov esi, 1","call 0x348d110")),
        (0x16c39c2,("mov rdi, r12","mov esi, r14d","call 0x348d140"))]:
        contract.expect(image,pc,*ops)


class Context:
    def __init__(self,image):
        site_contract(image)
        vm=self.vm=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_64)
        pages={p&-4096 for p in (*SITES,0x16c38c0,0x348d110,0x3497a10,RETURN)}
        for pc in pages:
            vm.mem_map(B+pc,4096,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
            if pc!=RETURN:
                vm.mem_write(B+pc,image[pc:pc+4096])
        vm.mem_map(TOP-4096,8192)
        self.clean=vm.context_save()

    def run(self,pc,value):
        end,base,offset=SITES[pc]
        vm=self.vm
        vm.context_restore(self.clean)
        vm.mem_write(TOP-4096,b"\xa5"*8192)
        for reg,n in (("rax",value),("rsp",TOP),("rbp",TOP+0x900),("r14",TOP+0xc00)):
            vm.reg_write(REG[reg],n)
        vm.emu_start(B+pc,B+end,count=512)
        require(vm.reg_read(REG["rip"])==B+end and vm.reg_read(REG["rsp"])==TOP,
                "constructor did not rejoin")
        state=TOP+base+offset
        first,stream=unpack("<II",vm.mem_read(state,8))
        require(first==words.word(value,STREAM) and stream==0,"initialized stream",hex(pc))
        # A separate query checks this state's next word, whether or not
        # the actual caller ends up drawing it.
        vm.mem_write(TOP-8,pack("<Q",B+RETURN))
        vm.reg_write(REG["rsp"],TOP-8)
        vm.reg_write(REG["rdi"],state)
        vm.emu_start(B+opening_stores.BEGIN,B+RETURN,count=64)
        drawn=vm.reg_read(REG["rax"])
        require(vm.reg_read(REG["rip"])==B+RETURN and drawn==words.word(first,0)&0x7fffffff and
                unpack("<II",vm.mem_read(state,8))==((first+1)&0xffffffff,0),"local next")
        return first,drawn


def subtract(a,b):
    """Count the replacements needed for one equal-sized multiset to become another."""
    left,right=Counter(a),Counter(b)
    require(left.total()==right.total(),"different calls")
    return (left-right).total()


def project(samples,states):
    records={}
    result=[]
    for row in samples:
        entries=row["counter"]["rows"]
        shape=Counter(site for _,site,*_ in entries)
        require(shape==Counter(samples[0]["counter"]["sites"]),"different call counts")
        records[row["tag"]]=[(s,v) for _,s,_,_,v in entries]
    for a,b in combinations(records,2):
        x,y=records[a],records[b]
        changed=Counter(x)-Counter(y)
        reverse=Counter(y)-Counter(x)
        affected={s for s,_ in changed}|{s for s,_ in reverse}
        require(all(int(s,16) in SITES for s in affected),"more consumers required")
        outputs={}
        for k in sorted(affected):
            def field(records,where):
                return [states[value][where] for site,value in records if site==k]
            outputs[k]=dict(values=sum(n for (s,_),n in changed.items() if s==k),
                            initial=subtract(field(x,0),field(y,0)),next=subtract(field(x,1),field(y,1)))
        result.append(dict(tags=[a,b],values=subtract((v for _,v in x),(v for _,v in y)),
                           assigned=subtract(x,y),sites=outputs))
    return result


def audit(raw,other,logs):
    runs=logs["runs"]
    require(opening_stores.functions(raw,other,SITES)["position"]==hex(opening_stores.POSITION),
            "incompatible game sites")
    for start,stop in ((0x16c38c0,0x16c39dd),(0x348d110,0x348d166),(0x3497a10,0x3497a50)):
        require(raw[start:stop]==other[start:stop],"different constructor")
    machines=[Context(v) for v in (raw,other)]
    states={}
    counts=Counter()
    for row in runs:
        for _,site,_,_,value in row["counter"]["rows"]:
            pc=int(site,16)
            if pc not in SITES:
                continue
            left,right=(model.run(pc,value) for model in machines)
            require(left==right==states.setdefault(value,left),"different initialized local object")
            counts[site]+=1
    return dict(original=sha256(raw).hexdigest(),candidate=sha256(other).hexdigest(),calls=dict(counts),
                initialized=[[value,*pair] for value,pair in sorted(states.items())],
                comparisons=project(runs,states))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("product",type=Path)
    args=cli.parse_args()
    sample=json.loads((HERE/"evidence/opening-stores.json").read_bytes())
    print(json.dumps(audit(args.original.read_bytes(),args.product.read_bytes(),sample),sort_keys=True,indent=1))
