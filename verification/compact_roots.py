"""Three in-place integer square roots with no extra mapping or unwind entries."""
from hashlib import sha256
from io import BytesIO
from math import isqrt
from random import Random

from capstone import CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL, inplace, unwind
from . import blocks, fixed_predicates, mutation_refinement_roots as roots, root_flow
from .root_flow import LOOPS, take, require

DIS=roots.cs.Cs(roots.cs.CS_ARCH_X86, roots.cs.CS_MODE_64)
DIS.detail=True


def seed(n):
    if n<2:
        return n
    if n>=roots.SIGN or n<8:
        return n >> 1
    return 1 << ((n.bit_length()-1)//2+1)


def proof():
    # Both original division widths give floor(n/y) on positive n.
    # DIV ESI is used only if n|y fits in 32 bits, so its unsigned
    # quotient cannot overflow. Replacing it by CQO/IDIV on the same
    # positive operands gives the same exact quotient.
    model="""
      (reset) (set-logic QF_BV)
      (declare-const s (_ BitVec 64))
      (define-fun rounds ((i (_ BitVec 64))) (_ BitVec 64)
         (bvashr (bvadd s i) (_ bv1 64)))
      (define-fun high () (_ BitVec 64) (bvlshr s (_ bv63 64)))
      (define-fun cqo () (_ BitVec 64) (bvashr s (_ bv63 64)))
      (define-fun neg_edx () (_ BitVec 64)
         ((_ zero_extend 32) (bvneg ((_ extract 31 0) cqo))))
    """
    clauses={
        "neg_edx": "(distinct neg_edx high)",
        "rounding": "(distinct (rounds high) (rounds neg_edx))",
        "negative_truncate": "(distinct (rounds high) (rounds cqo))",
        "negative_udiv": "(and (bvslt s (_ bv0 64)) (bvult s (_ bv4294967296 64)))",
    }
    solver=fixed_predicates.Solver()
    answers={}
    try:
        for label,p in clauses.items():
            query=model+f"(assert {p})(check-sat)"
            result=solver.run(solver.ctx,query.encode()).decode().strip()
            require(result==("sat" if label=="negative_truncate" else "unsat"),label,result)
            answers[label]=result
    finally:
        solver.close()
    for k in range(3,63):
        first,last=1<<k,(2<<k)-1
        estimate=1<<(k//2+1)
        require(estimate==seed(first)==seed(last) and 0<estimate<=first//2 and
                estimate**2>last and estimate<=2*isqrt(first),"power interval",k)
    for n in range(2,8):
        require(isqrt(n)<=seed(n)==n//2,"small seed",n)
    return dict(compact=answers, bsr_intervals=60, shared=roots.induction(),
                maximum_positive_divisions=roots.bounds()["positive_shifted"]+1)


def shape(raw, candidate):
    require(sha256(raw).hexdigest()==ORIGINAL, "input build")
    lo,hi=root_flow.START,root_flow.END
    original=bytearray(raw[lo:hi])
    for site,(n,guard,small,wide,loop,end) in LOOPS.items():
        _,a,b,yes,no=inplace.ROOTS[site]
        require(guard==a and yes==no==end, "loop endpoints",site)
        original[a-lo:b-lo]=candidate[a:b]
        take(DIS,raw,guard,f"cmp {n}, 2",f"jb {small:#x}",f"mov rdx, {n}","shr rdx, 1")
        init=["mov ebx, 0xb504f333"] if site=="root_a" else ["mov r10d, 0xb504f333"]
        old=["lea r11, [rip + 0x1eca9a4]"] if site=="root_c" else []
        native_small=["lea r11, [rip + 0x1eca954]"] if site=="root_c" else []
        take(DIS,raw,small,f"mov rsi, {n}",*init,*native_small,"test rsi, rsi")
        take(DIS,raw,wide-(7 if site=="root_a" else 25 if site=="root_c" else 18),
             *init,*old,f"jmp {loop:#x}")
        joint=take(DIS,raw,wide,f"mov rax, {n}","cqo","idiv rsi")
        require(take(DIS,raw,joint,"add rax, rsi","mov rdx, rax","shr rdx, 0x3f",
                     "add rdx, rax","sar rdx, 1","cmp rdx, rsi",f"jge {end:#x}")==loop,
                "original descent")
        take(DIS,raw,loop,"mov rsi, rdx",f"mov rax, {n}","or rax, rdx","shr rax, 0x20",
             f"jne {wide:#x}",f"mov eax, e{n[1:]}","xor edx, edx","div esi",f"jmp {joint:#x}")
        seed_pc=wide+(42 if site=="root_b" else 38)
        if site=="root_a":
            prefix=init+["mov rsi, rdi", "cmp rdi, 2",f"jb {end:#x}",
                         "shr rsi, 1", f"jmp {seed_pc:#x}"]
        else:
            prefix=["cmp rcx, 2",f"jb {small:#x}"]+init
            if site=="root_c":
                prefix.append("lea r11, [rip + 0x1eca9aa]")
            prefix+=["mov rsi, rcx", "shr rsi, 1", "cmp rcx, 8", f"jl {wide:#x}",
                     "bsr rax, rcx", f"jmp {seed_pc:#x}"]
        require(take(DIS,candidate,a,*prefix)==wide,"seed encoding",site)
        step=[f"mov rax, {n}","cqo","idiv rsi","add rax, rsi","cqo","neg edx",
              "add rdx, rax","sar rdx, 1","cmp rdx, rsi",f"jge {end:#x}",
              "mov rsi, rdx",f"or rdx, {n}","shr rdx, 0x20",f"jmp {wide:#x}"]
        require(take(DIS,candidate,wide,*step)==seed_pc, "back edge",site)
        extra=["cmp rdi, 8",f"jl {wide:#x}","bsr rax, rdi"] if site=="root_a" else []
        rest=take(DIS,candidate,seed_pc,*extra,"shr eax, 1","inc eax","xor esi, esi",
                  "bts rsi, rax",f"jmp {wide:#x}")
        require(rest<=b and candidate[rest:b]==bytes([144])*(b-rest),"unused space")
    require(original==candidate[lo:hi],"other change in coordinate descent")
    counts=[]
    for image in (raw,candidate):
        elf=ELFFile(BytesIO(image))
        base,frames=unwind._info(elf)
        frame=frames._parse_entry_at(dict(unwind.index(elf))[lo]-base)
        require(frame["initial_location"]+frame["address_range"]==hi,"frame bounds")
        ins=list(DIS.disasm(image[lo:hi],lo))
        require(ins[-1].address+ins[-1].size==hi,"partial coordinate function")
        for name,(_,start,stop,_,_) in inplace.ROOTS.items():
            state=unwind._state(frame,start)
            require(all(unwind._state(frame,i)==state for i in range(start,stop)),"frame change",name)
            for i in ins:
                if not i.group(CS_GRP_CALL) and not i.group(CS_GRP_JUMP):
                    continue
                dest=i.operands[0]
                if dest.type==X86_OP_IMM:
                    require(not start<dest.imm<stop or start<=i.address<stop,"other edge",hex(i.address))
                else:
                    require(i.group(CS_GRP_CALL),"unknown coordinate branch")
        counts.append(len(ins))
    return counts


def verify(raw, candidate):
    shape_counts=shape(raw,candidate)
    pcs={key:row[3]+5 for key,row in LOOPS.items()}
    counts=roots.vectors(raw,candidate,iteration_pcs=pcs)
    negative={}
    for site,(register,guard,_,wide,*_) in LOOPS.items():
        # Corrupt signed rounding only in this emulator and require a
        # different final machine state without any change to its inputs.
        state=blocks.registers(Random(27144646))|{register:roots.SIGN}
        bad=roots.Run(candidate,site,iteration_pc=pcs[site])
        bad.vm.mem_write(blocks.B+wide+13,bytes([144])*2)
        a=roots.Run(raw,site).run(state)
        b=bad.run(state)
        negative[site]=[k for k in a if a[k]!=b[k]]
        require(negative[site],"unobserved rounding mutation",site)
    return dict(proof=proof(),instructions=shape_counts,counts=counts,negative=negative)
