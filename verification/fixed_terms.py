"""Recover signed 64-bit expressions at the actual store, without instruction addresses."""
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_OP_REG
from .register_machine import DIS,GPRS
from .root_flow import require


def extract(block):
    # Entries are evaluated modulo 2^64 except high, the signed upper half.
    initial={r:r for r in GPRS}
    registers=initial|dict(rcx="x")
    status=None
    seen=0
    for ins in DIS.disasm(block,0):
        require(ins.address==seen and not any(ins.prefix),"unsupported prefix or gap")
        seen+=ins.size
        opcode=ins.mnemonic
        args=ins.operands
        def name(reg):
            k=ins.reg_name(reg)
            require(k in registers,"unmodeled register",k)
            return k
        def value(arg):
            if arg.type==X86_OP_IMM:
                return arg.imm
            require(arg.type==X86_OP_REG and arg.size==8,"unexpected operand")
            return registers[name(arg.reg)]
        require(args and args[0].size==8 and args[0].type==X86_OP_REG,"not a 64-bit register")
        dst=name(args[0].reg)
        if opcode=="imul":
            if len(args)==1:
                a,b=registers["rax"],value(args[0])
                registers["rax"]=("low",a,b)
                registers["rdx"]=("high",a,b)
            else:
                require(len(args)==3 and args[2].type==X86_OP_IMM and ins.imm_size==4,
                        "unexpected product")
                registers[dst]=("low",value(args[1]),value(args[2]))
            status=None
            continue
        require(len(args)==2,"arity")
        if opcode=="lea":
            require(ins.addr_size==8 and args[1].type==X86_OP_MEM,"address")
            m=args[1].mem
            require(m.base and m.index and not m.segment and m.scale==1 and m.disp==0,"not a sum")
            registers[dst]=("add",registers[name(m.base)],registers[name(m.index)])
        elif opcode in ("mov","movabs"):
            registers[dst]=value(args[1])
        elif opcode in ("shr","shl","sar","add"):
            a,b=value(args[0]),value(args[1])
            if opcode!="add":
                require(type(b) is int and 0<b<64,"shift count")
            registers[dst]=opcode,a,b
            status=(a,b) if opcode=="add" else None
        else:
            raise ValueError("unexpected operation",opcode)
    require(seen==len(block) and status,"missing flag producer")
    return registers,status


def certificate(block,big,small):
    # The arithmetic proof establishes both quotient identities, the signed
    # high-half rule and the bounds used below. Substitutions are only at
    # complete subtrees, so no re-association of a flag-setting ADD is legal.
    actual,last=extract(block)
    x="x"
    high=("high",x,big)
    sign=("shr",x,63)
    qlo=("sar",high,14)
    scaled=("shl","q",15)
    residue=("add",("low","q",-100000),x)
    lifted=("high",("shl","r",30),big)
    direct=("low","r",small)
    negative=("shr","r",63)
    applied=set()
    def simplify(term):
        if not isinstance(term,tuple):
            return term
        op,a,b=term
        term=op,simplify(a),simplify(b)
        if term==("shr",high,63):
            applied.add("whole_sign")
            return sign
        if term in (("add",qlo,sign),("add",sign,qlo)):
            applied.add("whole_trunc")
            return "q"
        if term==residue:
            applied.add("residual")
            return "r"
        if term in (("shr",lifted,63),("shr",direct,63)):
            applied.add("residual_sign")
            return negative
        if term==("add",("sar",lifted,29),negative):
            applied.add("high_half")
            return "fraction"
        if term==("add",("sar",direct,30),negative):
            applied.add("low_half")
            return "fraction"
        # A control puts the compensation last. Modulo addition gives the
        # same stored bits. Its two actual flag operands remain distinct.
        if term==("add",("add",("sar",direct,30),scaled),negative):
            applied.add("compensation_last")
            return ("add","fraction",scaled)
        return term
    expected={k:k for k in GPRS}
    expected.update(rax=negative,rcx=x,rdx=("add","fraction",scaled),rsi=scaled,r8=big)
    final={k:simplify(t) for k,t in actual.items()}
    operands=tuple(map(simplify,last))
    require(final==expected,"store register mismatch",[k for k in final if final[k]!=expected[k]])
    require(operands==("fraction",scaled),"different final flags",operands)
    return dict(gpr=len(final),rules=sorted(applied),add=operands)
