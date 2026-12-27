"""Ordered four-row name loop, in the original frame with the original bcmp PC."""
from collections import Counter
from functools import lru_cache
from hashlib import sha256
from io import BytesIO
import random

from capstone import CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile
import unicorn as uc

from patcher import ORIGINAL, inplace, unwind
from . import (blocks, contracts, fixed_predicates, length_refinement as length, ordered_flow,
               postcall, residual_cases, serial_vectors)
from .blocks import B, DUMMY, END, HEAP, REG, SP, q
from .root_flow import require, take

DIS, START, END_PC = length.DIS, length.START, length.END_PC
SITE, HIT, MISS = 0x10761B7, 0x1076230, 0x1076240


def induction(lanes=4):
    """Relate one observed pointer/length pair to one original step."""
    require(lanes in (3,4), "unsupported name group")
    domain = f"""
    (reset) (set-logic QF_BV)
    (define-sort U () (_ BitVec 64))
    (declare-const n U) (declare-const p U) (declare-const i U)
    (define-fun z () U (_ bv0 64)) (define-fun one () U (_ bv1 64))
    (define-fun width () U (_ bv{lanes} 64)) (define-fun m4 () U (bvneg width))
    (define-fun p8 () U (_ bv8 64))
    (assert (and (bvugt n z) (bvule n #x000000007fffffff) (bvult i n)))
    (define-fun r () U (bvsub i n))
    (define-fun full () Bool (not (bvsgt r m4)))
    (define-fun base () U (bvadd p (bvmul n p8)))
    """
    claims = {
        "first": "(distinct (bvadd (bvnot n) one) (bvneg n))",
        "signed": "(not (bvslt r z))",
        "width": "(xor full (bvule (bvadd i width) n))",
        "short": f"(and (not full) (bvugt (bvsub n i) (_ bv{lanes-1} 64)))",
        "negative_cursor_unsigned_order": "(xor full (not (bvugt r m4)))",
        "negative_three" if lanes==4 else "negative_two":
            f"(and (= (bvsub n i) (_ bv{lanes-1} 64)) (not full))",
    }
    # The final lane shares the scalar loop with short tails.
    for j in range(lanes):
        d = f"(_ bv{j} 64)"
        offset = f"(bvadd i {d})"
        adjusted = f"(bvadd r {d})"
        remaining = f"(bvadd {adjusted} one)"
        next_index = f"(bvadd {offset} one)"
        # Reconstruct the address exactly as assembled, including wrap.
        disp = f"(_ bv{8*j} 64)"
        addr = f"(bvadd base (bvadd (bvmul r p8) {disp}))" if j<lanes-1 else (
            f"(bvadd base (bvmul {adjusted} p8))")
        valid = "true" if not j else "full"
        checks = {
            "in_bounds": f"(bvult {offset} n)",
            "address": f"(= {addr} (bvadd p (bvmul {offset} p8)))",
            "bcmp_miss_resume": f"(= {remaining} (bvsub {next_index} n))",
            "stop": f"(= (= {remaining} z) (= {next_index} n))",
            "decrease": f"(bvult (bvsub n {next_index}) (bvsub n i))",
        }
        if j<lanes-1:
            checks["fallthrough"] = f"(=> full (bvult {next_index} n))"
        for key, prop in checks.items():
            claims[f"lane_{j}_{key}"] = f"(and {valid} (not {prop}))"
        if j:
            claims[f"negative_lost_lane_{j}"] = f"(and full (distinct (bvadd r one) (bvsub {next_index} n)))"
    results = {}
    solver = fixed_predicates.Solver()
    try:
        for label, term in claims.items():
            query = domain+f"(assert {term})(check-sat)"
            answer = solver.run(solver.ctx,query.encode()).decode().strip()
            expected = "sat" if label.startswith(("negative_lost", "negative_three", "negative_two")) else "unsat"
            require(answer==expected, "name induction",label,answer)
            results[label] = answer
    finally:
        solver.close()
    return results


def prefix_eight():
    """Two stable strings of the same length. No suffix assumption is needed."""
    bytes_equal = " ".join(
        f"(= ((_ extract {8*i+7} {8*i}) a) ((_ extract {8*i+7} {8*i}) b))"
        for i in range(8))
    domain=f"""(reset)(set-logic QF_BV)
    (declare-const n (_ BitVec 64))
    (declare-const a (_ BitVec 64))
    (declare-const b (_ BitVec 64))
    (declare-const tail Bool)
    (declare-const short_equal Bool)
    (define-fun wide () Bool (bvuge n (_ bv8 64)))
    (define-fun bytes () Bool (and {bytes_equal}))
    (define-fun same () Bool (ite wide (and bytes tail) short_equal))
    (define-fun fast () Bool (ite (and wide (distinct a b)) false same))
    (assert (=> (= n (_ bv8 64)) tail))
    """
    terms={
        "all_bytes":"(xor (= a b) bytes)",
        "eight_readable":"(and wide (bvuge (_ bv7 64) n))",
        "same_result":"(xor same fast)",
        "negative_short_load":"(and (bvuge n (_ bv7 64)) (not wide))",
        "negative_no_suffix":"(and wide bytes (not same))",
    }
    results={}
    solver=fixed_predicates.Solver()
    try:
        for name,term in terms.items():
            query=domain+f"(assert {term})(check-sat)"
            result=solver.run(solver.ctx,query.encode()).decode().strip()
            require(result==("sat" if name.startswith("negative_") else "unsat"),name,result)
            results[name]=result
    finally:
        solver.close()
    return results


def decode(data, *, prefix=False):
    # Pin the actual offsets of every control transfer including the
    # chain of cursor corrections and the fallthrough into the native test.
    require(take(DIS,data,SITE,
            "mov r12, qword ptr [rax + 0x40]", "mov r13, qword ptr [rsp + 0x30]",
            "mov qword ptr [rsp + 0x60], r13", "mov rbp, qword ptr [rsp + 0x38]",
            "lea r12, [r12 + rbx*8]", "not rbx")==0x10761D1, "entry")
    width,tail,hit=(3,0x10761f5,0x1076204) if prefix else (4,0x1076200,0x1076212)
    require(take(DIS,data,0x10761D1,"inc rbx","je 0x1076240",f"cmp rbx, -{width}",
            f"jg {tail:#x}")==0x10761DC, "group guard")
    pc=0x10761DC
    for j in range(width-1):
        target=hit-3*j
        disp=("", " + 8", " + 0x10")[j]
        pc=take(DIS,data,pc,f"mov r14, qword ptr [r12 + rbx*8{disp}]",
                "cmp qword ptr [r14 + 0x28], rbp",f"je {target:#x}")
    require(take(DIS,data,pc,f"add rbx, {width-1}")==tail,"group advance")
    require(take(DIS,data,tail,"mov r14, qword ptr [r12 + rbx*8]",
                 "cmp qword ptr [r14 + 0x28], rbp","jne 0x10761d1",f"jmp {hit:#x}")
            ==hit-3*(width-2),"tail")
    for i in range(1,width-1):
        require(take(DIS,data,hit-3*i,"inc rbx")==hit-3*(i-1),"cursor correction")
    first_word=("cmp rbp, 8","jb 0x1076221","mov rax, qword ptr [rdi]",
                "cmp rax, qword ptr [rsi]","jne 0x10761d1") if prefix else ()
    require(take(DIS,data,hit,"test rbp, rbp","je 0x1076230",
            "mov rdi, qword ptr [r14 + 0x20]","mov rsi, r13","mov rdx, rbp",*first_word)==0x1076221,
            "empty string and call arguments")
    require(take(DIS,data,0x1076221,"call 0x8023e0","test eax, eax","jne 0x10761d1",
                 *["nop"]*6)==HIT,"native comparison and match")


def check_flow(raw, candidate, *, prefix=False):
    length.original_loop(raw)
    decode(candidate, prefix=prefix)
    require(raw[START:SITE]==candidate[START:SITE] and raw[HIT:END_PC]==candidate[HIT:END_PC],
            "unexpected producer or consumer")
    frames=[]
    for im in (raw, candidate):
        ordered_flow.consumer(DIS,im)
        residual_cases.entry(im)
        elf=ELFFile(BytesIO(im))
        addr,info=unwind._info(elf)
        fde=info._parse_entry_at(dict(unwind.index(elf))[START]-addr)
        frame=unwind._state(fde,SITE)
        require(all(unwind._state(fde,pc)==frame for pc in range(SITE,HIT+1)),"changed frame")
        frames.append((frame,fde.lsda_pointer))
        for i in DIS.disasm(im[START:END_PC],START):
            if (i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP)) and not SITE<=i.address<HIT:
                op=i.operands[0]
                require(op.type!=X86_OP_IMM or not SITE<=op.imm<HIT, "other path into name walk")
    require(frames[0]==frames[1],"changed frame metadata")
    @lru_cache(maxsize=None)
    def read(pc):
        require(START<=pc<END_PC,"outside parent",pc)
        return next(DIS.disasm(candidate[pc:pc+15],pc,count=1))
    # Mov BL kills the low part before any observation. The pop at the
    # epilogue restores all callee saves. Only R14 must agree after a hit.
    unknown = postcall.VOLATILE | contracts.expand("rbx r12 r13 r15")
    paths,calls,_,returns=postcall.walk(read,[(HIT,unknown),(MISS,unknown|contracts.units("r14"))],
                                       "arbitrary")
    require(set(returns)=={0x10762D2} and not any(returns.values()), "uncovered return")
    return dict(frame=frame[0],lsda=fde.lsda_pointer, pcs=len(paths),calls=sorted(map(hex,calls)))


class Events(length.Publication):
    """Check descriptor reads, not accesses hidden within the pure bcmp ABI."""
    def __init__(self,image):
        super().__init__(image)
        self.uc.hook_add(uc.UC_HOOK_MEM_READ,self.observe_row,begin=HEAP+0x2000,end=END-1)
        self.uc.hook_add(uc.UC_HOOK_MEM_READ_UNMAPPED,self.fault)
        self.uc.hook_add(uc.UC_HOOK_CODE,self.found,begin=B+HIT,end=B+HIT)

    def observe_row(self,vm,kind,addr,width,*_):
        if self.vector<=addr<END:
            self.record.append(("row", addr-self.vector,width))
        elif addr<HEAP+0x20000 and addr%128==0x28:
            self.record.append(("length",addr-HEAP,width))

    def fault(self,vm,kind,addr,width,*_):
        self.record.append(("fault",addr-END,width))
        return False

    def found(self,vm,*_):
        self.record.append(("winner",(vm.reg_read(REG["r14"])-HEAP-0x2000)//128))

    def execute(self,n,case,hit,*,limit=None,disable=False):
        readable=n if limit is None else limit
        self.vector=END-8*readable
        self.events,self.calls,self.count,self.record=[],[],0,[]
        m=self.uc.mem_write
        m(HEAP+0x40,q(self.vector))
        m(self.REAL+16,q(B+0x118E730))
        m(self.NULL+16,q(B+0xA34FE0))
        m(DUMMY,q(self.NULL))
        m(SP+0x18,q(self.OWNER))
        key=HEAP+0x500
        m(key,b"hello\0")
        m(SP+0x30,q(key)+q(5))
        m(SP+15,bytes([2,13,0,0,0]))
        m(SP-8,q(0x108))
        for j in range(readable):
            obj=HEAP+0x2000+j*128
            m(self.vector+j*8,q(obj))
            # Past the first success, include a duplicate or an object
            # on an unreadable page. A speculative row must be detected.
            if hit is not None and j==hit+1 and case==2:
                m(self.vector+j*8,q(END))
                continue
            word=b"hello" if hit is not None and j in (hit,hit+1) else (b"",b"hello!",b"hellO")[case]
            m(obj,q(self.REAL))
            m(obj+32,q(obj+64)+q(len(word)))
            m(obj+64,word+b"\0")
            m(obj+0x71,bytes([int(j==hit and disable)]))
        args=blocks.registers(random.Random(462202612))
        args.update(rax=HEAP, rbx=n)
        try:
            self.run(args)
        except RuntimeError as exc:
            if not isinstance(exc.__cause__, uc.UcError) or exc.__cause__.errno!=uc.UC_ERR_READ_UNMAPPED:
                raise
            require(self.record[-1][0]=="fault","unexpected fault")
            self.context={key:self.uc.reg_read(reg) for key,reg in REG.items()}
            self.context["below_rsp"]=int.from_bytes(self.uc.mem_read(SP-8,8),"little")
            return self.record
        self.record.append(("cleanup",self.uc.reg_read(REG["rbx"]) & 255,
                            self.uc.mem_read(SP+16,4).hex(), self.uc.mem_read(SP-8,8).hex()))
        return self.record


def vectors(raw,candidate):
    pair=Events(raw),Events(candidate)
    totals=Counter()
    for n in (*range(1,18),31,32,33,65):
        for pos in (*range(min(n,8)), n-1, None):
            for kind in range(3):
                a,b=(g.execute(n,kind,pos,disable=kind==1) for g in pair)
                require(a==b and a[-1][0]=="cleanup","outcome",n,pos,kind)
                expected=n if pos is None else pos+1
                require(sum(x[0]=="row" for x in a)==expected,"past first match")
                totals["normal"]+=1
        for count in sorted({0, n//2, n-1}):
            for kind in range(3):
                a,b=(g.execute(n,kind,None,limit=count) for g in pair)
                require(a==b and a[-1]==("fault",0,8),"first unavailable pointer",n,count)
                totals["faults"]+=1
                x,y=(g.context for g in pair)
                totals["different_register_context"] += any(x[k]!=y[k] for k in REG if k!="rip")
                totals["different_return_word"] += x["below_rsp"]!=y["below_rsp"]
    for vm in pair:
        vm.execute(2,1,None,limit=1)
    x,y=(g.context for g in pair)
    require(x["below_rsp"]==B+0x1076226 and y["below_rsp"]==0x108,"missing stack witness")
    return dict(**totals,witness=dict(length=2,readable=1,first="unequal lengths",
                differences={k:[hex(x[k]),hex(y[k])] for k in x if x[k]!=y[k]}))


def verify(raw,candidate,*,count=8192,prefix=False):
    require(sha256(raw).hexdigest()==ORIGINAL and __debug__, "unverified input")
    structure=check_flow(raw,candidate,prefix=prefix)
    entrants={k:serial_vectors.incoming(image,{},other={"name_walk":inplace.WALK})
              for k,image in (("original",raw),("candidate",candidate))}
    controls={}
    extra=(0x1076201,0x1076213,0x1076217,0x107621F) if prefix else (0x107620F,0x1076215)
    for pc in (0x10761CE,0x10761DA,0x10761EF,*extra,0x1076221):
        wrong=bytearray(candidate[:HIT])
        wrong[pc:pc+1]=b"\x90"
        try:
            decode(wrong,prefix=prefix)
        except ValueError:
            controls[hex(pc)]=True
        else:
            raise ValueError("unnoticed name mutation",hex(pc))
    return dict(candidate=sha256(candidate).hexdigest(),structure=structure,entries=entrants,
                controls=controls,obligations=induction(3 if prefix else 4),lengths=length.prove(),
                paths=length.publications(raw,candidate),vectors=vectors(raw,candidate),
                original_calls=postcall.analyze(raw, {"rarity":blocks.patch.SITES["rarity"]}),
                differential=blocks.test_names([blocks.Guest(x) for x in (raw,candidate)],count,462202612),
                **({"first_eight":prefix_eight()} if prefix else {}))
