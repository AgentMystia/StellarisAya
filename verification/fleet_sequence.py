"""The finite sequence of assigned and retained 32-bit order numbers in 27144646."""
from argparse import ArgumentParser
import json
from pathlib import Path
from random import Random

import unicorn as uc

from patcher import ORIGINAL,V25RA,build
from . import blocks,serial_vectors
from .register_machine import Arena,code_at,compare,conjunction,disjunction,inv,smt,word
from .root_flow import require


LIMIT=(1<<32)-1
BEGIN,END=0x1a8ad35,0x1a8ad4f
SPEC=("mov eax, dword ptr [rbx + 0x1254]","xor ecx, ecx","cmp eax, -1","cmovne ecx, eax",
      "lea eax, [rcx + 1]","mov dword ptr [rbx + 0x1254], eax","mov dword ptr [rbp + 0x12], ecx")


def valid(old,n):
    require(type(old) is int and 0<=old<=LIMIT and type(n) is int and n>=0,"invalid counter or ordinal")


def at(old,n):
    """ID assigned by zero-based allocation n, and retained value immediately afterwards."""
    valid(old,n)
    selected=(old+n)%LIMIT
    return selected,selected+1


def advance(old,n):
    valid(old,n)
    return at(old,n-1)[1] if n else old


def aligned(left,right,left_count,right_count):
    valid(left,left_count)
    valid(right,right_count)
    return (left+left_count-right-right_count)%LIMIT==0


def formula():
    with Arena() as a:
        old=smt.extract("rax",32)
        a.defs.append("(declare-const y (_ BitVec 32))")
        z,end,one=(word(n,32) for n in (0,LIMIT,1))
        def assign(x):
            flags=compare(x,end,32)
            return f"(ite {flags['zf']} {z} {x})"
        selected=assign(old)
        retained=f"(bvadd {selected} {one})"
        def unequal(x,y):
            return f"(distinct {x} {y})"
        a.check("range",disjunction(f"(= {selected} {end})",f"(= {retained} {z})"))
        a.check("at_zero",unequal(selected,f"(ite (= {old} {end}) {z} {old})"))
        a.check("next",unequal(assign(retained),f"(ite (= {selected} {word(LIMIT-1,32)}) {z} {retained})"))
        other=assign("y")
        saved_y=f"(bvadd {other} {one})"
        a.check("different_residue",conjunction(unequal(selected,other),
                    f"(= {assign(retained)} {assign(saved_y)})"))
        a.check("alias",conjunction(unequal(old,"y"),f"(= {selected} {assign('y')})",
                                  inv(disjunction(f"(= {old} {end})",f"(= y {end})"))))
        a.check("naive_wrap",unequal(retained,f"(bvadd {old} {one})"),"sat")
        return a.answers


def check_code(blob):
    ops=list(code_at(blob,(BEGIN,END)).values())
    require(tuple(op.mnemonic+" "+op.op_str for op in ops)==SPEC and
            all(not any(op.prefix) and op.addr_size==8 for op in ops),"unexpected order code")
    return build.digest(blob[BEGIN:END])


def run(blob,values):
    code=check_code(blob)
    sites={"allocation":("id",BEGIN,END,END,END)}
    g=serial_vectors.guest(blob,sites)
    g.enter=blocks.B+BEGIN
    g.exits=[blocks.B+END]
    g.uc.ctl_set_exits(g.exits)
    rng=Random(27144646)
    history=[]
    for old in values:
        for shift in (0,1,3):
            state=blocks.registers(rng)
            state["rbx"]=blocks.STACK-0x3500+shift
            state["rbp"]=blocks.STACK-0x1300+shift
            counter=state["rbx"]+0x1254
            number=state["rbp"]+0x12
            g.uc.mem_write(number,bytes(4))
            pc,events,_=serial_vectors.run(g,state,counter,old.to_bytes(4,"little"))
            index,saved=at(old,0)
            require(pc==END and events==[(uc.UC_MEM_READ,counter,4),(uc.UC_MEM_WRITE,counter,4),
                                         (uc.UC_MEM_WRITE,number,4)],"access order")
            after={r:g.uc.reg_read(i) for r,i in blocks.REG.items()}
            require(bytes(g.uc.mem_read(number,4))==index.to_bytes(4,"little") and
                    bytes(g.uc.mem_read(counter,4))==saved.to_bytes(4,"little"),"retained fields")
            for k,v in (state|{"rcx":index,"rax":saved}).items():
                if k!="eflags":
                    require(after[k]==v,"register",k)
            history.append([old,shift,after["rcx"],after["rax"],after["eflags"]])
    raw=json.dumps(history,separators=(",",":")).encode()
    return dict(code=code,log=build.digest(raw),calls=len(history))


def verify(stock,trial):
    require(build.digest(stock)==ORIGINAL and build.digest(trial)==V25RA,"unknown image")
    values=sorted({*(1<<k for k in range(32)),*(LIMIT-(1<<k) for k in range(32)),
                   *range(512),*range(LIMIT-511,LIMIT+1)})
    left,right=[run(image,values) for image in (stock,trial)]
    require(left==right,"observed assignment difference")
    return dict(original=ORIGINAL,product=V25RA,checks=formula(),inputs=len(values),both=left)


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("original",type=Path)
    p.add_argument("product",type=Path)
    args=p.parse_args()
    print(json.dumps(verify(args.original.read_bytes(),args.product.read_bytes()),sort_keys=True,indent=1))
