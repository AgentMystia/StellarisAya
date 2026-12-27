"""Symbolic, register-only paths from linked 27144646 instructions.

Every path ends at an explicit cut.  Branches are expanded in both
directions.  Unmodelled flag reads, loops without a cut, memory operations
and indirect control transfers are errors, even on infeasible paths.
"""
from dataclasses import dataclass
from hashlib import sha256

from capstone.x86_const import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

from . import fixed_predicates as smt
from .compact_roots import DIS
from .root_flow import require


GPRS = "rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15".split()
SHORT = {("e"+r[1:] if i<8 else r+"d"):r for i,r in enumerate(GPRS)}
FLAGS = "cf pf af zf sf of".split()


def word(x, width=64):
    return f"(_ bv{x % (1 << width)} {width})"


def extend(x, width):
    return x if width==64 else f"((_ zero_extend {64-width}) {x})"


def sign(x, width=64):
    return f"(= {smt.extract(x,1,width-1)} #b1)"


def inv(term):
    return f"(not {term})"


def conjunction(*items):
    return "(and "+" ".join(items)+")" if items else "true"


def disjunction(*items):
    return "(or "+" ".join(items)+")" if items else "false"


def compare(a,b,width=64):
    return smt.cmp_flags(a,b,width)


def shifted(value,width,count,logical):
    """The two unspecified bits are paired by the operand of the same shift."""
    op="bvlshr" if logical else "bvashr"
    result=f"({op} {value} {word(count,width)})"
    flags=compare(result,word(0,width),width)
    del flags["af"]
    flags["cf"]=f"(= {smt.extract(value,1,count-1)} #b1)"
    if count==1:
        flags["of"]=sign(value,width) if logical else "false"
    else:
        del flags["of"]
    return result,flags


class Arena:
    """Give each intermediate value a single name within one SMT script."""
    def __init__(self):
        self.defs=[]
        self.cache={}
        self.solver=smt.Solver()
        self.answers={}
        for name in GPRS+["base"]:
            self.defs.append(f"(declare-const {name} (_ BitVec 64))")
        for flag in FLAGS:
            self.defs.append(f"(declare-const {flag} Bool)")

    def __enter__(self):
        return self

    def __exit__(self,*exc):
        self.solver.close()

    def bind(self,term,width=64):
        key=term,width
        if key not in self.cache:
            kind=f"(_ BitVec {width})" if width else "Bool"
            symbol="e"+str(len(self.cache))
            self.cache[key]=symbol
            self.defs.append(f"(define-fun {symbol} () {kind} {term})")
        return self.cache[key]

    def check(self,name,expr,goal="unsat"):
        require(name not in self.answers,"repeated proof",name)
        body="\n".join(["(reset)(set-option :timeout 10000)(set-logic QF_BV)",
                        *self.defs,f"(assert {expr})(check-sat)"]).encode()
        result=self.solver.run(self.solver.ctx,body).decode().strip()
        require(result==goal,"path check",name,result,goal)
        self.answers[name]=dict(status=result,query=sha256(body).hexdigest())


@dataclass
class State:
    gpr:dict
    flags:dict
    shift:tuple|None=None

    @staticmethod
    def entry():
        return State({k:k for k in GPRS},{f:f for f in FLAGS})

    def copy(self):
        return State(dict(self.gpr),dict(self.flags),self.shift)

    def equals(self,target):
        """All registers plus exactly the flags demanded at this cut."""
        require(self.gpr.keys()==target.gpr.keys()==set(GPRS),"register coverage")
        same=[]
        for left,right in ((self.gpr,target.gpr),(self.flags,target.flags)):
            for k,v in right.items():
                require(k in left,"unknown flag at cut",k)
                if left[k]!=v:
                    same.append(f"(= {left[k]} {v})")
        if target.shift is not None:
            require(self.shift and self.shift[:3]==target.shift[:3],"different shift")
            same.append(f"(= {self.shift[3]} {target.shift[3]})")
        return conjunction(*same)

    def reg(self,name):
        if name=="bpl":
            return smt.extract(self.gpr["rbp"],8)
        if name in SHORT:
            return smt.extract(self.gpr[SHORT[name]],32)
        require(name in GPRS,"unknown register",name)
        return self.gpr[name]

    def put(self,arena,name,value):
        full=SHORT.get(name,name)
        require(full in GPRS,"unknown destination",name)
        self.gpr[full]=arena.bind(extend(value,32 if name in SHORT else 64))

    def condition(self,op):
        f=self.flags
        if op=="jbe":
            require("cf" in f and "zf" in f,"undefined unsigned comparison")
            return f"(or {f['cf']} {f['zf']})"
        if op=="jge":
            require("sf" in f and "of" in f,"undefined signed comparison")
            return f"(= {f['sf']} {f['of']})"
        if op=="jmp":
            return "true"
        bit=dict(jb="cf",je="zf",jne="zf",jns="sf",jo="of",jno="of").get(op)
        require(bit in f,"unknown condition or unmodelled flag",op)
        value=f[bit]
        return inv(value) if op in ("jne","jns","jno") else value

    def execute(self,arena,i):
        op,ops=i.mnemonic,i.operands
        if op=="nop":
            return
        if op=="cqo":
            self.put(arena,"rdx",f"(bvashr {self.gpr['rax']} {word(63)})")
            return
        if op=="test" and i.op_str=="bpl, bpl":
            self.flags=compare(self.reg("bpl"),word(0,8),8)
            del self.flags["af"]
            self.shift=None
            return
        require(ops and ops[0].type==X86_OP_REG and ops[0].size in (4,8),"destination",hex(i.address))
        dst=i.reg_name(ops[0].reg)
        width=8*ops[0].size
        require((dst in SHORT)==(width==32),"register width",dst)

        def value(operand):
            if operand.type==X86_OP_IMM:
                return word(operand.imm,width)
            require(operand.type==X86_OP_REG and operand.size*8==width,"non-register",hex(i.address))
            return self.reg(i.reg_name(operand.reg))

        if op=="lea":
            require(len(ops)==2 and ops[1].type==X86_OP_MEM and i.addr_size==8,"address size")
            mem=ops[1].mem
            require(mem.base and not mem.segment,"unmodelled address")
            reg=i.reg_name(mem.base)
            p=f"(bvadd base {word(i.address+i.size)})" if reg=="rip" else self.gpr[reg]
            if mem.index:
                index=self.gpr[i.reg_name(mem.index)]
                p=f"(bvadd {p} (bvmul {index} {word(mem.scale)}))"
            p=f"(bvadd {p} {word(mem.disp)})"
            self.put(arena,dst,smt.extract(p,width) if width==32 else p)
            return
        if op in ("mov","movabs"):
            self.put(arena,dst,value(ops[1]))
            return
        if op in ("cmove","cmovne"):
            require(width==64 and "zf" in self.flags,"CMOVE inputs")
            hit=self.flags["zf"] if op=="cmove" else inv(self.flags["zf"])
            self.put(arena,dst,f"(ite {hit} {value(ops[1])} {self.reg(dst)})")
            return
        if op=="imul":
            require(len(ops) in (2,3),"implicit multiply")
            result=f"(bvmul {value(ops[-2])} {value(ops[-1])})"
            self.put(arena,dst,result)
            self.flags={}
            self.shift=None
            return
        require(op in ("cmp","test","add","inc","xor","or","shr","sar","rol","and","sub","shl")
                and len(ops)==(1 if op=="inc" else 2),"unsupported calculation",hex(i.address),op)
        a=self.reg(dst)
        b=word(1,width) if op=="inc" else value(ops[1])
        self.shift=None
        if op=="test":
            self.flags=compare(f"(bvand {a} {b})",word(0,width),width)
            del self.flags["af"]
            return
        if op=="cmp":
            self.flags=compare(a,b,width)
            return
        if op in ("add","inc","xor","or","and","sub"):
            fn={"add":"bvadd","inc":"bvadd","xor":"bvxor","or":"bvor","and":"bvand","sub":"bvsub"}[op]
            result=arena.bind(f"({fn} {a} {b})",width)
            # ADD and INC need only their sign before CMP kills all flags.
            # Refuse any later use of another bit we have not computed.
            if op in ("add","inc"):
                flags=dict(sf=sign(result,width))
            elif op=="sub":
                flags=compare(a,b,width)
            else:
                flags=compare(result,word(0,width),width)
                del flags["af"]
        elif op in ("shr","sar","rol","shl"):
            require(ops[1].type==X86_OP_IMM and 0<ops[1].imm<width,"shift")
            count=ops[1].imm
            if op=="rol":
                result=f"((_ rotate_left {count}) {a})"
                flags={}
            elif op=="shl":
                result=f"(bvshl {a} {b})"
                flags={}
            else:
                result,flags=shifted(a,width,count,op=="shr")
                self.shift=(op,width,count,a)
        self.flags=flags
        self.put(arena,dst,result)


@dataclass
class Path:
    stop:int
    state:State
    condition:str
    trace:tuple


def walk(arena,code,entry,stops,initial):
    """Enumerate every path to a cut, including both outcomes of every Jcc."""
    results=[]
    stack=[(entry,initial.copy(),(),())]
    while stack:
        pc,data,guards,trace=stack.pop()
        if pc in stops:
            require(trace,"empty step",hex(entry))
            results.append(Path(pc,data,conjunction(*guards),trace))
            continue
        require(pc in code and pc not in trace and len(trace)<80,"unexpected edge",hex(pc),trace)
        ins=code[pc]
        require(ins.address==pc and (not any(ins.prefix) or
                (ins.mnemonic=="nop" and bytes(ins.bytes) in (b"\x66\x90",b"\x66\x0f\x1f\x44\x00\x00"))),
                "instruction prefix",hex(pc))
        following=pc+ins.size
        trace=trace+(pc,)
        if ins.mnemonic.startswith("j"):
            require(len(ins.operands)==1 and ins.operands[0].type==X86_OP_IMM,"indirect edge")
            target=ins.operands[0].imm
            test=data.condition(ins.mnemonic)
            if ins.mnemonic!="jmp":
                stack.append((following,data.copy(),guards+(inv(test),),trace))
            stack.append((target,data,guards+(test,),trace))
        else:
            data.execute(arena,ins)
            stack.append((following,data,guards,trace))
    require(bool(results),"no return",hex(entry))
    return results


def code_at(image,*ranges):
    program={}
    for start,end in ranges:
        pc=start
        for i in DIS.disasm(image[start:end],start):
            require(i.address==pc and pc not in program,"inconsistent stream",hex(pc))
            program[pc]=i
            pc+=i.size
        require(start<pc==end,"short register block",hex(start),hex(pc),hex(end))
    return program


def mismatches(paths,cases):
    """cases maps each exit to the exact condition and demanded state."""
    wrong=[]
    for path in paths:
        require(path.stop in cases,"unaccepted exit",hex(path.stop))
        guard,expected=cases[path.stop]
        same=path.state.equals(expected)
        wrong.append(conjunction(path.condition,inv(conjunction(guard,same))))
    uncovered=inv(disjunction(*(p.condition for p in paths)))
    return disjunction(uncovered,*wrong)


def summary(paths):
    return dict(branches=len(paths),cuts=sorted({hex(p.stop) for p in paths}),
                instructions=len({pc for p in paths for pc in p.trace}),
                path_lengths=sorted(len(p.trace) for p in paths))
