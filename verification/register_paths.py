"""Independently lift the final arithmetic edits to their common game states.

The division instructions are explicit boundaries.  Their mathematical
semantics, progress and matching exceptional outcomes are discharged by
linear_roots and mutation_refinement_roots.  All paths to/from division
are checked here against the very same transition, with arbitrary input,
quotient, remainder, initial registers, status bits and load bias.
"""
from hashlib import sha256

from patcher import ORIGINAL, inplace
from . import (fixed_predicates as smt, insert_exact, linear_roots, root_flow,
               word_update)
from .register_machine import (Arena, State, code_at, compare, conjunction,
                               disjunction, extend, inv, mismatches, shifted,
                               sign, summary, walk, word)
from .root_flow import require

KERNEL=inplace.INSERT | word_update.SITES
GROUPS=KERNEL | inplace.ROOTS
K=0xb504f333
TABLE=0x3af7618


def checked(arena,name,paths,cases,*,negative=False):
    arena.check(name,mismatches(paths,cases),"sat" if negative else "unsat")
    return summary(paths)


def costs(code,paths):
    result={}
    for p in paths:
        require(hex(p.stop) not in result,"cost joins require one path per destination")
        trace=[code[pc] for pc in p.trace]
        result[hex(p.stop)]=dict(instructions=len(trace),bytes=sum(i.size for i in trace),
                                 jumps=sum(i.mnemonic.startswith("j") for i in trace),
                                 multiplies=sum(i.mnemonic=="imul" for i in trace))
    return result


def insert(image,name,negative=False):
    _,pc,end,hit,_=inplace.INSERT[name]
    entry=State.entry()
    with Arena() as arena:
        if name=="insert_key":
            start=0xa2b2da
            code=code_at(image,(start,end),(0xa2b396,hit))
            result=entry.copy()
            result.gpr.update(rax=f"(bvadd rbx (bvshl r8 {word(2)}))",
                              rcx=f"(bvadd rbx (bvshl r15 {word(2)}))")
            result.flags=compare(result.gpr["rax"],result.gpr["rcx"])
            eq=result.flags["zf"]
            cases={hit:(eq,result),end:(inv(eq),result)}
        else:
            start=pc
            stop=end+3  # Include the common CMP, before the first consumer.
            code=code_at(image,(start,stop))
            require(code[end].mnemonic=="cmp","address join")
            result=entry.copy()
            if name=="insert_link":
                x,y,dst,a,b,size="r12","rax","rbx","r14","rbx",32
            else:
                x,y,dst,a,b,size="rdx","r9","rbp","rax","rbp",16
            result.gpr[dst]=f"(bvsub (bvadd {x} {y}) {word(size)})"
            result.flags=compare(result.gpr[a],result.gpr[b])
            cases={stop:("true",result)}
        paths=walk(arena,code,start,cases,entry)
        result=checked(arena,"address",paths,cases,negative=negative)
        return dict(checks=arena.answers,paths=result,cost=costs(code,paths))


def update(image,negative=False):
    read,next_pc=word_update.LOOP,word_update.NEXT
    start=read+2
    code=code_at(image,(start,next_pc))
    # The cut is before IMUL EAX,EBX,C. This instruction overwrites
    # EAX and its flags. It cannot read its own old destination.
    split,=[i.address for i in code.values()
            if i.mnemonic=="imul" and i.op_str=="eax, ebx, 0x1b873593"]
    with Arena() as arena:
        init=State.entry()
        first=walk(arena,code,start,{split},init)
        prod=f"(bvmul {smt.extract('rax',32)} #xcc9e2d51)"
        mid=init.copy()
        mid.gpr["rbx"]=extend(f"((_ rotate_left 15) {prod})",32)
        require(len(first)==1,"unexpected early word branch")
        mid.gpr["rax"]=first[0].state.gpr["rax"]
        mid.flags={}
        left=checked(arena,"rotate",first,{split:("true",mid)},negative=negative)

        # Use a fresh, arbitrary value for the overwritten EAX. Checking
        # the suffix for every such input proves the cut is sound.
        start_state=State.entry()
        start_state.flags={}
        q=f"(bvmul {smt.extract('rbx',32)} #x1b873593)"
        t=arena.bind(f"((_ rotate_left 13) (bvxor {q} {smt.extract('r11',32)}))",32)
        u=f"(bvadd (bvmul {t} #x00000005) #xe6546b64)"
        result=start_state.copy()
        result.gpr.update(rax=extend(t,32),r11=extend(u,32),rdx=f"(bvadd rdx {word(4)})")
        result.flags=compare(result.gpr["rdx"],"r10")
        loop=result.flags["cf"]
        cases={read:(loop,result),next_pc:(inv(loop),result)}
        tail=walk(arena,code,split,cases,start_state)
        right=checked(arena,"successor",tail,cases)
        a,=costs(code,first).values()
        combined=costs(code,tail)
        for c in combined.values():
            for k in a:
                c[k]+=a[k]
        return dict(checks=arena.answers,product=left,successor=right,cost=combined)


def root_code(image,site):
    _,start,small,wide,_,end=root_flow.LOOPS[site]
    stop=inplace.ROOTS[site][2]
    ranges=[(start,stop)]
    if site!="root_a":
        ranges.append((small,end))
    code=code_at(image,*ranges)
    divisions={pc:i for pc,i in code.items() if i.mnemonic in ("div","idiv")}
    require(divisions[wide+5].mnemonic=="idiv" and divisions[wide+5].op_str=="rsi",
            "signed division identity",site)
    for pc,i in divisions.items():
        require(pc==wide+5 or (i.mnemonic=="div" and i.op_str=="esi"),"division width",site)
    return code,divisions


def initial_registers(site,delayed):
    state=State.entry()
    if site=="root_a":
        state.gpr["rbx"]=word(K)
    elif not delayed:
        state.gpr["r10"]=word(K)
    if site=="root_c":
        state.gpr["r11"]=f"(bvadd base {word(TABLE)})"
    return state


def estimate(n,stock):
    half=f"(bvlshr {n} {word(1)})"
    if stock:
        return half
    small=f"(bvadd (bvlshr {n} {word(2)}) {word(1)})"
    large=f"(bvadd (bvlshr {n} {word(18)}) {word(65536)})"
    positive=f"(ite (bvult {n} {word(1<<18)}) {small} {large})"
    return f"(ite {sign(n)} {half} {positive})"


def divisor_cases(site,divisions,stock,guard,y,*,first):
    n=root_flow.LOOPS[site][0]
    both=f"(bvor {n} {y})"
    narrow=f"(bvult {both} {word(1<<32)})"
    expected={}
    for pc,i in divisions.items():
        wide=i.mnemonic=="idiv"
        correct=inv(narrow) if wide else narrow
        # Only the first non-faulting B/C division can precede the MOV.
        state=initial_registers(site,delayed=first and not stock)
        state.gpr.update(rsi=y,rax=n,rdx=f"(bvashr {n} {word(63)})" if wide else word(0))
        if first or not wide:
            # First or narrow division cannot trap. DIV and IDIV both
            # leave the arithmetic flags undefined on success.
            state.flags={}
        else:
            _,state.flags=shifted(both,64,32,True)
            state.shift=("shr",64,32,both)
        expected[pc]=(conjunction(guard,correct if stock else "true"),state)
    return expected


def root(image,site,stock,negative=False):
    code,divisions=root_code(image,site)
    n,start,_,_,_,end=root_flow.LOOPS[site]
    require(len(divisions)==(2 if stock else 1),"division coverage")
    with Arena() as arena:
        small=initial_registers(site,delayed=False)
        small.gpr["rsi"]=n
        small.flags=compare(n,word(2))
        trivial=f"(bvult {n} {word(2)})"
        y=estimate(n,stock)
        valid=inv(trivial)
        # No signed quotient can overflow except MIN / -1. Check the
        # operands before accepting an unobserved first flag state.
        bad=disjunction(f"(= {y} {word(0)})",
                        conjunction(f"(= {n} {word(1<<63)})",f"(= {y} {word(-1)})"))
        arena.check("first_safe",conjunction(valid,bad))
        cases=divisor_cases(site,divisions,stock,valid,y,first=True)
        cases[end]=(trivial,small)
        pre=walk(arena,code,start,cases,State.entry())
        proof=dict(first=checked(arena,"initial",pre,cases,negative=negative))

        # At the division/step cut, RAX denotes an arbitrary quotient,
        # RSI the divisor, RDX an arbitrary remainder.  Include even the
        # impossible combinations so no constructed sample is needed.
        amount=arena.bind("(bvadd rax rsi)")
        correction=f"(bvlshr {amount} {word(63)})"
        z=arena.bind(f"(bvashr (bvadd {amount} {correction}) {word(1)})")
        exit_cond=f"(bvsge {z} rsi)"
        result=initial_registers(site,delayed=False)
        result.gpr.update(rax=amount,rdx=z)
        result.flags=compare(z,"rsi")
        cases=divisor_cases(site,divisions,stock,inv(exit_cond),z,first=False)
        cases[end]=(exit_cond,result)
        entry=initial_registers(site,delayed=not stock)
        entry.flags={}
        for pc,d in divisions.items():
            paths=walk(arena,code,pc+d.size,cases,entry)
            proof[d.mnemonic]=checked(arena,d.mnemonic,paths,cases)
        return dict(checks=arena.answers,paths=proof)


def changed(image,groups):
    """One independently observable, decodable error for each interval."""
    buf=bytearray(image)
    failures={}
    for name,(_,a,b,*_) in groups.items():
        if name=="insert_key":
            require(buf[a:a+2]==b"\x0f\x84","JE encoding")
            pc,delta=a+1,1  # JE -> JNE
        elif name in inplace.INSERT:
            pc,delta=b-4,1  # the low byte of the signed displacement
        else:
            code=code_at(buf,(a,b))
            if name=="word_update":
                op,=[i for i in code.values() if i.mnemonic=="rol" and i.op_str.startswith("ebx,")]
                pc,delta=op.address+op.imm_offset,1
            else:
                op,=[i for i in code.values() if i.mnemonic=="shr" and i.op_str=="rsi, 1"]
                pc,delta=op.address+op.modrm_offset,0x10  # SHR -> SAR
        require(a<=pc<b,"mutant outside interval",name)
        buf[pc]^=delta
        if name in inplace.ROOTS:
            c=root(buf,name,stock=False,negative=True)
        elif name in inplace.INSERT:
            c=insert(buf,name,negative=True)
        else:
            c=update(buf,negative=True)
        failure,=[dict(check=k,**v) for k,v in c["checks"].items() if v["status"]=="sat"]
        failures[name]=dict(pc=hex(pc),delta=delta,**failure)
        buf[pc]^=delta
    require(buf==image,"uncleared negative")
    return failures


def saving(records):
    """Every completed path in K. The word read preceding the edit is common."""
    result={}
    for name in KERNEL:
        before,after=[records[side][name]["cost"] for side in ("stock","final")]
        require(before.keys()==after.keys(),"inconsistent cuts",name)
        table={}
        for pc,row in before.items():
            saved={k:v-after[pc][k] for k,v in row.items()}
            expected=1
            if name=="insert_key":
                expected=int(int(pc,16)==inplace.INSERT[name][3])
            elif name=="word_update":
                expected=2 if int(pc,16)==word_update.LOOP else 1
            require(min(saved.values())>=0 and saved["jumps"]==0 and
                    saved["instructions"]==expected and
                    saved["multiplies"]==int(name=="word_update"),"unexpected path cost",name,pc)
            table[pc]=saved
        result[name]=table
    return result


def verify(raw,image,*,roots=True):
    require(__debug__ and sha256(raw).hexdigest()==ORIGINAL,"unrecognized input")
    # Independently require exact opcodes and the unchanged callers. The
    # top-level composition checker further excludes all unrelated edits.
    groups=GROUPS if roots else KERNEL
    if roots:
        linear_roots.shape(raw,image)
    insert_exact.local_contract(raw,image)
    word_update.shape(raw,image,"R",combined=True)
    records={}
    for label,source in (("stock",raw),("final",image)):
        paths={k:insert(source,k) for k in inplace.INSERT}
        if roots:
            paths.update({k:root(source,k,label=="stock") for k in inplace.ROOTS})
        paths["word_update"]=update(source)
        require(set(paths)==set(groups),"incomplete interval set")
        records[label]=paths
    return dict(original=ORIGINAL,candidate=sha256(image).hexdigest(),proofs=records,
                kernel_saving=saving(records),mutants=changed(image,groups))
