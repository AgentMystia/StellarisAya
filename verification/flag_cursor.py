"""Prove the scalar query back edge using the loaded fixture bytes.

The intermediate flag tests intentionally distinguish weaker variants from
the same-instruction CMP encoding. The observation at every memory access
is proved separately, without assuming the table is stable.
"""
from argparse import ArgumentParser
from pathlib import Path
import json
from tempfile import TemporaryDirectory

import unicorn as uc
from patcher import ORIGINAL,build
from . import flag_prefix as prior,flag_page_cases as cases,flag_page_native as native
from .flag_prefix import SHORT,HEAD,HIT,MISS,START,TAIL
from .register_machine import (Arena, State, code_at, word, compare, smt, mismatches,
                               inv, conjunction, walk)
from .root_flow import require


# Each replacement begins immediately after the JE out of the scan.
SEQUENCES={
    "O":"4883c001 4839c1 75f1",
    "D":"4883c001 483bc8 75f1",
    "I":"48ffc0 4839c1 75f2 90",
    "L":"488d4001 4839c1 75f1",
    "S":"4883e8ff 4839c1 75f1",
}
CODE={k:bytes.fromhex(v) for k,v in SEQUENCES.items()}


def fixture(raw,key):
    require(build.digest(raw)==ORIGINAL and raw[SHORT:MISS]==CODE["O"],"unknown stock")
    if key=="O":
        return raw
    part=CODE[key]
    require(len(part)==MISS-SHORT,"invalid replacement length")
    return raw[:SHORT]+part+raw[MISS:]


def after(op):
    """RFLAGS following the first register instruction along the failure path."""
    a="rax"
    result=f"(bvadd {a} {word(1)})"
    old=compare("fetched",smt.extract("rbx",16),16)
    if op=="lea":
        return old
    if op=="sub":
        return compare(a,word(-1))
    require(op in ("inc","add"),"unexpected instruction")
    # Addition and subtraction by minus one have the same result and
    # signed overflow. Carry/auxiliary carry for ADD come from the low
    # 64 and four bits wrapping. INC preserves the preceding CF.
    values=compare(result,word(0))
    return values|dict(cf=old["cf"] if op=="inc" else f"(= {a} {word(-1)})",
                       af=f"(= {smt.extract(a,4)} #xf)",of=f"(= {a} {word(2**63-1)})")


def prove(data,k,*,bad=False):
    prog=code_at(data,(HEAD,MISS))
    ins=prog[SHORT]
    require(bytes(prog[HEAD].bytes)==bytes.fromhex("66391c42") and
            data[HEAD+4:SHORT]==bytes.fromhex("7411"),"word read or handler")
    require(data[SHORT:SHORT+ins.size]==CODE[k][:ins.size],"unknown cursor instruction")
    with Arena() as a:
        a.defs.append("(declare-const fetched (_ BitVec 16))")
        entry=State.entry()
        entry.flags=compare("fetched",smt.extract("rbx",16),16)
        hit=entry.flags["zf"]
        q=f"(bvadd rax {word(1)})"
        end=f"(= {q} rcx)"
        eq=compare(word(0),word(0))
        def goal(cur,flags):
            return State(State.entry().gpr|dict(rax=cur),flags)
        want={HIT:(hit,goal("rax",eq)),
              MISS:(conjunction(inv(hit),end),goal(q,eq)),
              HEAD:(conjunction(inv(hit),inv(end)),goal(q,compare("rcx",q)))}
        paths=walk(a,prog,HEAD+4,set(want),entry)
        a.check("reads_and_exits",mismatches(paths,want),"sat" if bad else "unsat")
        if bad:
            return a.answers
        intermediate=entry.copy()
        intermediate.execute(a,ins)
        actual=after(ins.mnemonic)
        intermediate.flags=actual
        target=goal(q,after("add"))
        a.check("intermediate_values",conjunction(inv(hit),inv(intermediate.equals(goal(q,{})))))
        a.check("intermediate_flags_differ",conjunction(inv(hit),inv(intermediate.equals(target))),
                "unsat" if k in ("D","O") else "sat")
        # Include fresh scans beginning at zero in the separation result.
        a.check("first_increment_differs",conjunction(inv(hit),"(= rax #x0000000000000000)",
                inv(intermediate.equals(target))),"unsat" if k in ("D","O") else "sat")
        return a.answers


def control(raw,data,k):
    """Equality alone accepts the swapped comparison. A later fault does not."""
    code=code_at(data,(SHORT,MISS))
    pc=SHORT+code[SHORT].size
    require(code[pc].op_str=="rcx, rax","comparison")
    wrong=data[:pc]+bytes.fromhex("4839c8")+data[pc+3:]
    symbolic=prove(wrong,k,bad=True)
    a,b=[prior.cpu(cases.guest(x),cases.blocks.END-2,0,3,cases.OTHER) for x in (raw,wrong)]
    diff=[name for name in a[2] if a[2][name]!=b[2][name]]
    require(a[0] is b[0] is None and a[1]==b[1] and diff==["eflags"],"fault control")
    return dict(symbolic=symbolic,pc=hex(pc),changed=diff)


def witness(data,k):
    """Observe one nonmatch and exhaustion. Keep the flag differences at the instruction cut."""
    program=code_at(data,(HEAD,MISS))
    pc=SHORT+program[SHORT].size
    jump=pc+program[pc].size
    require(program[pc].op_str=="rcx, rax" and program[jump].mnemonic=="jne","missing cut")
    machine=cases.guest(data)
    rows=[]
    current={}
    def pause(vm,at,size,_):
        at-=cases.blocks.B
        if at in (SHORT,pc,jump):
            current[at]=(vm.reg_read(cases.blocks.REG["rax"]),
                         vm.reg_read(cases.blocks.REG["eflags"])&0x8d5)
    handle=machine.uc.hook_add(uc.UC_HOOK_CODE,pause)
    try:
        for x in (0,1,15,16,0xffffffff,(1<<63)-1,1<<63,cases.MASK):
            for value in (cases.NEEDLE-1,cases.NEEDLE+1):
                current.clear()
                result=cases.observe(machine,cases.BASE,value.to_bytes(2,"little"),x,1)
                y=(x+1)&cases.MASK
                require(result[0]==MISS and list(current)==[SHORT,pc,jump] and
                        current[SHORT][0]==x and current[pc][0]==y and current[jump]==(y,0x44),
                        "missing temporary observation")
                prev=current[SHORT][1]
                require(bool(prev&1)==(value<cases.NEEDLE),"input carry")
                add=(int(y==0)+4*int((y&255).bit_count()%2==0)+16*int(y%16==0)+
                     64*int(y==0)+128*int(y>=1<<63)+2048*int(y==1<<63))
                want={"O":add,"D":add,"I":(add&~1)|(prev&1),"L":prev,"S":add^17}[k]
                require(current[pc][1]==want,"intermediate flags",k,x,current[pc][1],want)
                rows.append(dict(x=x,less=value<cases.NEEDLE,before=prev,intermediate=want,
                                 original=add,after=current[jump][1]))
    finally:
        machine.uc.hook_del(handle)
    return rows


def audit(raw):
    outputs={}
    with TemporaryDirectory() as temp:
        for k in CODE:
            data=fixture(raw,k)
            require(data[:SHORT]==raw[:SHORT] and data[MISS:]==raw[MISS:],"extra change")
            prior.exits(raw,data,k)
            steps=code_at(data,(HEAD,MISS))
            queries=prove(data,k)
            control_case=control(raw,data,k)
            compare=prior.compare_complete(raw,data)
            samples=cases.cases(raw,data)
            failures,record=native.process(Path(temp)/k,data,0)
            if k=="O":
                baseline=failures
            require(len(failures)==1232 and failures==baseline,"different native fault")
            outputs[k]=dict(same_pcs=list(steps)==list(code_at(raw,(HEAD,MISS))),
                            witness=witness(data,k),
                            steps={hex(i.address):[i.mnemonic,i.op_str] for i in steps.values()},
                            scope="fixture",predicate=build.digest(data[START:TAIL+13]),
                            queries=queries,control=control_case,complete=compare,
                            steps_tested=samples,faults=len(failures),native=record)
    return dict(stock=ORIGINAL,variants=outputs)


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("stock",type=Path)
    print(json.dumps(audit(p.parse_args().stock.read_bytes()),sort_keys=True,indent=1))
