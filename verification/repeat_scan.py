"""A positive-count, direction-dependent ordered scan for the resource parent."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack
import tempfile

import unicorn as uc
from patcher import ORIGINAL, inplace
from . import blocks, inplace_scan as old, serial_vectors, scan_interference
from .fixed_predicates import Solver
from .root_flow import require, take

KEY=0x87654321
FIRST=old.LO+14
SCAN=dict(repeat_resource=("repeat",old.LO,old.HIT,old.HIT,old.MISS))
GROUPS={"repeat":("repeat_scan.S",SCAN)}
PTR=blocks.HEAP+256
ENTRY=("repeat",old.COUNT,old.HIT,old.HIT,old.MISS)


def make(raw):
    require(sha256(raw).hexdigest()==ORIGINAL,"unexpected input")
    with tempfile.TemporaryDirectory() as tmp:
        chunks=inplace.compile_blocks(Path(tmp),["repeat"],definitions=GROUPS)
    return inplace.replace(raw,chunks)[0]


def decode(raw, product):
    # A transfer to the old compare keeps all old scan instructions.
    require(raw[old.ENTRY:old.ENTRY+16]==product[old.ENTRY:old.ENTRY+16],"scalar re-entry")
    require(take(old.DIS,raw,old.COUNT,"mov ecx, dword ptr [rdx + 0x1c]","test ecx, ecx",
                 "jle 0xde1af0","movsxd r8, ebp","mov rsi, qword ptr [rdx + 0x10]",
                 "shl rcx, 2","xor eax, eax","xor edi, edi")==old.PARITY,"old entry")
    require(take(old.DIS,product,old.LO,"jle 0xde1af0","movsxd r8, ebp",
                 "mov rsi, qword ptr [rdx + 0x10]","mov eax, ebp","mov rdi, rsi")==FIRST,
            "repeat setup")
    require(product[FIRST:FIRST+2]==b"\xf2\xaf","expected forward SCASD in 64-bit address mode")
    require(take(old.DIS,product,FIRST+2,"je 0xde1af4","sub rdi, rsi","mov rcx, rdi",
                 "sub eax, eax","jmp 0xde1b3c","nop")==old.ENTRY,"exhaustion")
    require(take(old.DIS,product,old.ENTRY,"cmp dword ptr [rsi + rdi], ebp","je 0xde1b03",
                 "add rdi, 4","cmp rcx, rdi","jne 0xde1ae0","jmp 0xde1b3c","xor eax, eax",
                 "jmp 0xde1b3c","sub rdi, rsi","lea rcx, [rdi + rcx*4]","sub rdi, 4",
                 "sub eax, eax","nop","nop")==old.HIT,"scalar, empty or hit")
    take(old.DIS,product,old.MISS,"lea rcx, [rip + 0x2d15a9d]","cmp rax, qword ptr [rcx]")


def induction():
    # A successful string iteration updates the count and address even on
    # a hit. CMP equality and SUB EAX,EAX give all six flags identically.
    common="""
    (reset)(set-logic QF_BV)
    (define-sort U () (_ BitVec 64))
    (declare-const p U) (declare-const i U) (declare-const n U)
    (declare-const value (_ BitVec 32)) (declare-const key (_ BitVec 32))
    (define-fun z () U (_ bv0 64)) (define-fun one () U (_ bv1 64))
    (define-fun w () U (_ bv4 64))
    (define-fun cursor () U (bvmul i w))
    (define-fun limit () U (bvmul n w))
    (define-fun a () U (bvadd p cursor))
    (define-fun next () U (bvadd a w))
    (define-fun left () U (bvsub n i))
    (define-fun remaining () U (bvsub left one))
    (define-fun consumed () U (bvsub next p))
    (assert (and (bvugt n z) (bvule n (_ bv2147483647 64)) (bvult i n)))
    """
    claims={
        "access":"(or (= left z) (bvuge cursor limit))",
        "step":"(distinct next (bvadd p (bvmul (bvadd i one) w)))",
        "shrink":"(bvuge remaining left)",
        "reverse_sub":"(xor (= (bvsub value key) (_ bv0 32)) (= (bvsub key value) (_ bv0 32)))",
        "exit":"(xor (= remaining z) (= consumed limit))",
        "hit_cursor":"(distinct (bvsub consumed w) cursor)",
        "hit_count":"(distinct (bvadd consumed (bvmul remaining w)) limit)",
        "negative_direction":"(and (bvugt left one) (distinct (bvsub a w) next))",
        "negative_last":"(and (= remaining z) (= value key) (distinct consumed cursor))",
        "negative_short_register":"(and (= remaining z) (distinct ((_ zero_extend 32) ((_ extract 31 0) consumed)) limit))",
    }
    solver=Solver()
    results={}
    try:
        for name,term in claims.items():
            query=common+f"(assert {term})(check-sat)"
            ans=solver.run(solver.ctx,query.encode()).decode().strip()
            require(ans==("sat" if name.startswith("negative_") else "unsat"),name,ans)
            results[name]=ans
    finally:
        solver.close()
    return results


def prepare(pair,base,count):
    require(0<count<=0x7fffffff,"positive count")
    for g in pair:
        g.uc.mem_write(PTR+0x10,pack("<QII",base,count,count))


def positive(stock,candidate):
    pair=[old.machine(image,old.COUNT) for image in (stock,candidate)]
    rand=Random(27144646)
    faults=normal=0
    first_fault=None
    visits=0
    for n,readable,hit,pad in serial_vectors.cases():
        base=blocks.END-4*readable-pad
        state=blocks.registers(rand)|dict(rdx=PTR,rbp=(1<<62)|KEY)
        state["eflags"]|=rand.getrandbits(16)&0x8d5
        prepare(pair,base,n)
        values=[KEY^1]*readable
        if hit>=0:
            values[hit]=values[-1]=KEY
        raw=pack(f"<{readable}I",*values)
        a,b=[serial_vectors.run(g,state,base,raw) for g in pair]
        require(a==b,"ordered trace",n,readable,hit,pad,a[0],b[0])
        requested=hit+1 if hit>=0 else readable
        calls=[(uc.UC_MEM_READ,PTR+0x1c,4),(uc.UC_MEM_READ,PTR+0x10,8)]
        calls.extend((uc.UC_MEM_READ,base+4*j,4) for j in range(requested))
        if hit<0 and readable<n:
            calls.append((uc.UC_MEM_READ_UNMAPPED,blocks.END,4))
            require(a==(None,calls,{}),"wrong first fault")
            faults+=1
            if first_fault is None:
                observed=[]
                for g in pair:
                    observed.append({k:g.uc.reg_read(blocks.REG[k]) for k in ("rax","rcx","rdi","rip","eflags")})
                first_fault=dict(n=n,readable=readable,states=observed)
        else:
            stop=old.HIT if hit>=0 else old.MISS
            final=state | dict(rax=0,r8=KEY|0xffffffff00000000,rsi=base,rcx=n*4,
                               rdi=4*(n if hit<0 else hit),rip=blocks.B+stop,
                               eflags=state["eflags"]&~0x8d5|0x44)
            require(a==(stop,calls,final),"wrong scan state",hit,n)
            normal+=1
        visits+=requested
    return dict(normal=normal,faults=faults,accesses=visits,first_fault=first_fault)


def changing(stock,candidate):
    pair=[old.machine(image,old.COUNT) for image in (stock,candidate)]
    key=pack("<I",KEY)
    other=pack("<I",KEY^1)
    base=blocks.END-4096
    state=blocks.registers(Random(27144646)) | dict(rdx=PTR,rbp=KEY)
    groups=0
    for n in (3,7,8,16,31,337):
        prepare(pair,base,n)
        initial=other*2+key+other*(n-3)
        for after,position in enumerate((1,n,2)):
            for machine in pair:
                stop,_,updated=scan_interference.observe(machine,ENTRY,state,base,initial,after*4,
                                                        key+other,destination=4)
                require(stop==(old.MISS if position==n else old.HIT) and
                        machine.uc.reg_read(blocks.REG["rdi"])==4*position and
                        updated[4:12]==key+other,"inter-read update",n,after,stop)
            require(pair[0].trace==pair[1].trace and all(pair[0].uc.reg_read(k)==pair[1].uc.reg_read(k)
                    for k in blocks.REG.values()),"update register mismatch")
            groups+=1
    prepare(pair,base,2)
    for g in pair:
        g.uc.mem_write(base-4,key)
    a,b=[serial_vectors.run(g,state|dict(eflags=0x602),base,other*2) for g in pair]
    require(a[0]==old.MISS and b[0]==old.HIT and a[1][-1][1]==base+4 and b[1][-1][1]==base-4,
            "missing DF counterexample")
    return dict(updates=groups, direction_one=dict(second_read_offset=[4,-4],
                exits=[hex(a[0]),hex(b[0])]))


def verify(raw, image):
    return dict(original=ORIGINAL,candidate=sha256(image).hexdigest(),
                assembly=old.shape(raw,image,isolated=True,global_edges=True,check_code=decode),
                claims=induction(), direct_entry=old.vectors(raw,image),
                positive=positive(raw,image),changes=changing(raw,image))


def build(stock,path):
    raw=stock.read_bytes()
    image=make(raw)
    result=verify(raw,image)
    path.mkdir(mode=0o700,parents=True)
    (path/"stellaris").write_bytes(image)
    (path/"repeat.json").write_text(json.dumps(result,sort_keys=True,indent=1)+"\n")
    return result


if __name__=="__main__":
    arg=ArgumentParser(description=__doc__)
    arg.add_argument("stock",type=Path)
    arg.add_argument("path",type=Path)
    options=arg.parse_args()
    report=build(options.stock,options.path)
    print(report["candidate"],report["positive"],report["changes"])
