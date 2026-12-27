"""Full signed fixed-point conversion, including the state before the store."""
from argparse import ArgumentParser
from bisect import bisect_right
from io import BytesIO
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile
import unicorn as uc

from patcher import ORIGINAL,build,unwind
from . import blocks,flag_consumers,inplace_closure as closure,serial_vectors,fixed_terms
from .root_flow import require,take
from .weight_arithmetic import trunc,MIN,MAX

START=0x3492820
EDIT=START+3
STORE=0x349286a
END=STORE+7
FACTOR=0x29f16b11c6d1e109
SMALL=0x14f8b589
SCALE=100000
UNIT=32768
DEN=3125
LIMIT=(1<<63)//SCALE
SITES=dict(coordinate=("fixed",EDIT,STORE,0,0))
MASK=(1<<64)-1
KEYS="OXY"
DIS=closure.DIS


def segment(raw,key):
    """Only build the local test function. Y has three zero-displacement LEAs."""
    require(key in tuple(KEYS),"unknown experiment")
    if key=="O":
        return raw[START:END]
    multiply=bytes.fromhex("4869d0")+SMALL.to_bytes(4,"little")
    if key=="X":
        region=raw[EDIT:0x3492852]+multiply+raw[0x3492859:0x3492859+7]+bytes.fromhex("48c1fa1e 4801c2")
    else:
        region=raw[EDIT:0x349282d]+bytes.fromhex(
            "4889c8 4889ce 49f7e8 48c1ee3f 48c1fa0e 488d741600 "
            "4869c66079feff 48c1e60f 488d440800")+multiply+bytes.fromhex(
            "48c1e83f 48c1fa1e 488d540200")
    require(len(region)==STORE-EDIT-3,"length",key,len(region))
    return raw[START:EDIT]+region+raw[STORE-3:END]


def validate(code,key):
    """Pin every operand, flag producer and load/store in the native block."""
    before=["mov rcx, qword ptr [rsi]",f"movabs r8, {FACTOR:#x}","mov rax, rcx"]
    if key=="Y":
        before+=["mov rsi, rcx","imul r8","shr rsi, 0x3f","sar rdx, 0xe","lea rsi, [rsi + rdx]"]
    else:
        before+=["imul r8","mov rsi, rdx","mov rax, rdx","shr rax, 0x3f",
                 "sar rsi, 0xe","add rsi, rax"]
    before+=["imul rax, rsi, -0x186a0","shl rsi, 0xf",
             "lea rax, [rax + rcx]" if key=="Y" else "add rax, rcx"]
    if key=="O":
        before+=["shl rax, 0x1e","imul r8"]
    else:
        before+=[f"imul rdx, rax, {SMALL:#x}"]
    if key!="Y":
        before+=["mov rax, rdx"]
    before+=["shr rax, 0x3f","sar rdx, 0x1d" if key=="O" else "sar rdx, 0x1e",
             "lea rdx, [rdx + rax]" if key=="Y" else "add rdx, rax","add rdx, rsi"]
    require(key in tuple(KEYS) and len(code)==END-START and
            take(DIS,code,0,*before)==STORE-START and
            take(DIS,code,STORE-START,"mov qword ptr [rdi], rdx","mov rax, rdi","ret")==len(code),
            "changed function")
    ops=list(DIS.disasm(code,START))
    require(not any(any(i.prefix) for i in ops),"unexpected prefix")
    return dict(digest=build.digest(code),length=len(code),instructions=len(ops),
                high=sum(i.mnemonic=="imul" and len(i.operands)==1 for i in ops),
                low=sum(i.mnemonic=="imul" and len(i.operands)==3 for i in ops))


def reciprocal(multiply,shift,factor,divisor,bound):
    # If 0<delta*|x|<2**shift the product approximation falls strictly
    # between consecutive numerator units on the same side of zero.
    delta=multiply*divisor-(factor<<shift)
    require(0<delta and delta*bound<1<<shift,"insufficient precision",delta)
    return dict(delta=delta,limit=bound,slack=(1<<shift)-delta*bound,bits=shift)


def theorem():
    # For x<0 a strict negative error means floor plus one is correct
    # even when x*factor/divisor would be an exact integer.
    h=SCALE-1
    rows=dict(whole=reciprocal(FACTOR,78,1,SCALE,1<<63),
              tail=reciprocal(FACTOR,63,1024,DEN,h),
              replacement=reciprocal(SMALL,30,1024,DEN,h))
    require(SCALE==DEN*32 and UNIT==1024*32 and 64+14==78 and 64+29-30==63,
            "shift composition")
    require(0<SMALL<1<<31 and 0<FACTOR<=MAX and
            FACTOR*(1<<63)<1<<127 and FACTOR*(h<<30)<1<<127 and
            max(LIMIT*SCALE,LIMIT*UNIT+(UNIT-1),h<<30,h*SMALL)<=MAX,"signed bounds")
    # The first high half has the sign of x, including -2**63.
    # A quotient and its remainder have the same weak sign, so the two
    # truncations compose. The final ADD sees the identical ordered pair
    # (trunc(r*UNIT/SCALE), q*UNIT) and therefore overwrites all six flags.
    count=0
    for r in range(-h,h+1):
        expected=trunc(r*UNIT,SCALE)
        high=((r<<30)*FACTOR)>>64
        low=r*SMALL
        require((high<0)==(low<0)==(r<0) and (high>>29)+(high<0)==expected==
                (low>>30)+(low<0) and abs(expected)<UNIT,"residue",r)
        count+=1
    return dict(reciprocals=rows,remainders=count,max_quotient=LIMIT,
                max_remainder_at_limit=(1<<63)-LIMIT*SCALE)


def values(x):
    require(MIN<=x<=MAX,"source range")
    q=trunc(x,SCALE)
    r=x-q*SCALE
    a=trunc(r*UNIT,SCALE)
    b=q*UNIT
    require(a+b==trunc(x*UNIT,SCALE),"split")
    total=(a+b)&MASK
    flags=((a&MASK)+(b&MASK)>MASK) | (((total&255).bit_count()%2==0)<<2)
    flags|=(a^b^total)&16 | ((total==0)<<6) | ((total>>63)<<7)
    flags|=((~(a^b)&(a^total))>>63&1)<<11
    return dict(rsi=b&MASK,rdx=total,rax=int(r<0),rcx=x&MASK,r8=FACTOR,eflags=flags)


def view(code,x):
    machine=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_64)
    machine.mem_map(START&-4096,4096)
    machine.mem_write(START,code)
    machine.mem_map(blocks.HEAP,4096)
    machine.mem_write(blocks.HEAP,blocks.q(x&MASK))
    machine.reg_write(blocks.REG["rsi"],blocks.HEAP)
    machine.emu_start(START,STORE,count=32)
    require(machine.reg_read(blocks.REG["rip"])==STORE,"failed to reach store")
    return {r:machine.reg_read(blocks.REG[r])&(0x8d5 if r=="eflags" else MASK)
            for r in ("rsi","rdx","rax","rcx","r8","eflags")}


def mutants(code,key):
    ops=list(DIS.disasm(code,START))
    def modify(op,relative,value):
        at=op.address-START+relative
        return code[:at]+bytes([value])+code[at+1:]
    mul,=[op for op in ops if op.mnemonic=="imul" and len(op.operands)==3 and op.operands[-1].imm==SMALL]
    first=modify(mul,mul.imm_offset,SMALL%256-1)
    sign=modify(ops[-7],ops[-7].imm_offset,62)
    require(ops[-7].mnemonic=="shr" and ops[-5].mnemonic in ("lea","add"),"marker")
    order=modify(ops[-5],3 if key=="Y" else 2,0x32 if key=="Y" else 0xf2)
    order=order[:-8]+b"\xc2"+order[-7:]
    return (("reciprocal",3125,first),("negative",-1,sign),("order",-1,order))


def counterexamples(old,code,key):
    result={}
    for name,x,wrong in mutants(code,key):
        try:
            validate(wrong,key)
        except ValueError:
            pass
        else:
            raise AssertionError("unrecognized change")
        try:
            fixed_terms.certificate(wrong[EDIT-START:STORE-START],FACTOR,SMALL)
        except ValueError as error:
            reason=error.args[0]
        else:
            raise AssertionError("wrong expression accepted")
        require(reason==("different final flags" if name=="order" else "store register mismatch"),
                "unexpected mutation",reason)
        a,b=view(old,x),view(wrong,x)
        require(a==values(x)==view(code,x),"boundary")
        changes={r:[a[r],b[r]] for r in a if a[r]!=b[r]}
        require(set(changes)=={"eflags"} if name=="order" else "rdx" in changes,"missed control",name)
        result[name]=dict(x=x,difference=changes,reason=reason)
    return result


def callers(raw):
    elf=ELFFile(BytesIO(raw))
    index=unwind.index(elf)
    base,reader=unwind._info(elf)
    rows=[]
    for part in elf.iter_segments():
        if part["p_type"]!="PT_LOAD" or not part["p_flags"]&1:
            continue
        for pc,_,op in flag_consumers.transfers(part.data(),part["p_vaddr"],{START}):
            lo,slot=index[bisect_right(index,(pc,1<<50))-1]
            hi=lo+reader._parse_entry_at(slot-base)["address_range"]
            require(lo<=pc<hi,"no frame",hex(pc))
            dec=next((ins for ins in DIS.disasm(raw[lo:hi],lo)
                      if ins.address<=pc<ins.address+ins.size),None)
            require(dec is not None,"missing instruction",hex(pc))
            if dec.address!=pc:
                continue
            require(op=="e8" and dec.mnemonic=="call" and dec.op_str==hex(START),"transfer",hex(pc),op)
            rows.append([hex(lo),hex(pc)])
    require(rows and len({v[1] for v in rows})==len(rows),"direct calls")
    return dict(count=len(rows),parents=len(set(p for p,_ in rows)),edges=rows)


def proof(raw):
    require(__debug__ and build.digest(raw)==ORIGINAL,"different stock image")
    result=dict(original=ORIGINAL,arithmetic=theorem(),calls=callers(raw),programs={})
    old=segment(raw,"O")
    for key in KEYS:
        code=segment(raw,key)
        body=validate(code,key)
        body["terms"]=fixed_terms.certificate(code[EDIT-START:STORE-START],FACTOR,SMALL)
        require(code[:3]==old[:3] and code[-7:]==old[-7:],"changed visible instructions")
        image=raw[:START]+code+raw[END:]
        guard=dict(coordinate=("fixed",START,STORE,0,0))
        body["frame"]=closure.frames(image,SITES)
        body["incoming"]=serial_vectors.incoming(image,{},other=guard)
        body["references"]=closure.data_references(image,guard)
        if key!="O":
            body["controls"]=counterexamples(old,code,key)
        result["programs"][key]=body
        print(key,body["instructions"],body["high"],body.get("controls"),flush=True)
    return result


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("stock",type=Path)
    parser.add_argument("out",type=Path)
    args=parser.parse_args()
    report=proof(args.stock.read_bytes())
    with args.out.open("x") as f:
        print(json.dumps(report,sort_keys=True,indent=1),file=f)
