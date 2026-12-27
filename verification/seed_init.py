"""Isolated initialization experiment. No input game image is modified on disk."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack,unpack_from

from capstone import CS_GRP_JUMP,CS_GRP_CALL
from capstone.x86_const import X86_OP_MEM
import unicorn as uc

from patcher import ORIGINAL, build
from . import inplace_closure,random_contract as rc,random_event_fixture as formula,serial_vectors
from .blocks import B,HEAP,REG,SP
from .root_flow import require
from .trade_arithmetic import identify
from .trade_decision import MASK,STREAM


BEGIN=0x3497a10
F=0x3497a1b
D=0x3497a28
EXIT=0x3497a49
END=0x3497a4f
CTOR=0x348d110
RESET=0x348d140
STOP=0x6000000
SIDE=0x3829ac0
MULT=0xb5297a4d
FLAGS=0x8d5
BLOCKS={"ctor":(CTOR,0x348d166),"word":(BEGIN,END),"side":(SIDE,SIDE+64)}
KEYS="OFD"


def digest(raw):
    return sha256(raw).hexdigest()


def constants():
    first=(MULT+STREAM)&MASK
    late=((first^(first>>8))+0x68e31da4)&MASK
    second=((late^(late<<8))*0x1b56c4e9)&MASK
    residue=((second^(second>>8))*0x92d68ca2)&MASK
    result=residue^(residue>>8)
    require(result==formula.word(1,STREAM),"constant calculation")
    return dict(first=first,late=late,residue=residue,result=result)


def jump(pc,dest,op=b"\xe9"):
    return op+pack("<i",dest-pc-len(op)-4)


def chunks(raw,key):
    code={name:raw[a:b] for name,(a,b) in BLOCKS.items()}
    require(not any(code["side"]) and SIDE+64<build.LIMIT,"existing tail in use")
    if key=="O":
        return code
    c=constants()
    if key=="C":
        # A copy on the constructor path is tested as a structural control.
        # It relocates the first load, even before any arithmetic is optimized.
        pc=0x348d130
        code["ctor"]=raw[CTOR:pc]+jump(pc,SIDE,b"\xe8")+raw[pc+5:0x348d166]
        code["side"]=code["word"].ljust(64,b"\x90")
        return code
    at={"F":F,"D":D}[key]
    compare=b"\x3d"+pack("<I",c["first"]) if key=="F" else b"\x81\xfa"+pack("<I",c["late"])
    front=compare+jump(at+len(compare),SIDE,b"\x0f\x85")
    front+=b"\xba"+pack("<I",c["residue"])+b"\xb8"+pack("<I",c["result"])
    front+=b"\xeb"+pack("b",EXIT-at-len(front)-2)
    require(len(front)<=EXIT-at,"fast path length")
    code["word"]=raw[BEGIN:at]+front.ljust(EXIT-at,b"\x90")+raw[EXIT:END]
    slow=raw[at:EXIT]+jump(SIDE+EXIT-at,EXIT)
    code["side"]=slow.ljust(64,b"\x90")
    return code


def verify_code(raw,parts,key):
    require(identify(raw),"constructor")
    for name,(lo,hi) in BLOCKS.items():
        require(len(parts[name])==hi-lo,"region size",name)
    require(parts["ctor"]==raw[CTOR:0x348d166],"changed constructor")
    rc.derive_word(raw,BEGIN,True,False)
    require(rc.expect(raw,BEGIN,"mov ecx, dword ptr [rdi]","imul eax, ecx, 0xb5297a4d",
                      "add eax, dword ptr [rdi + 4]")==F,"guard inputs")
    require(rc.expect(raw,F,"mov edx, eax","shr edx, 8","xor edx, eax","add edx, 0x68e31da4")==D,
            "later guard source")
    require(rc.expect(raw,EXIT,"add ecx, 1","mov dword ptr [rdi], ecx","ret")==END,"write and flags")
    if key=="O":
        require(parts["word"]==raw[BEGIN:END],"reference")
        return dict(original=True)
    at=F if key=="F" else D
    prefix,tail=at-BEGIN,EXIT-BEGIN
    main=parts["word"]
    require(main[:prefix]==raw[BEGIN:at] and main[tail:]==raw[EXIT:END],"changed data accesses")
    fast=list(rc.DIS.disasm(main[prefix:tail],at))
    cold=list(rc.DIS.disasm(parts["side"],SIDE))
    require(sum(i.size for i in fast)==EXIT-at and sum(i.size for i in cold)==64,"decode")
    check,branch,hi,lo,done=fast[:5]
    require([i.mnemonic for i in fast[:5]]==["cmp","jne","mov","mov","jmp"] and
            branch.operands[0].imm==SIDE and done.operands[0].imm==EXIT,"branch")
    require(check.op_str.split(",")[0]==("eax" if key=="F" else "edx") and
            hi.op_str.startswith("edx, ") and lo.op_str.startswith("eax, "),"word registers")
    def imm(op):
        return op.operands[-1].imm&MASK
    signature=imm(check)
    # An equality fixes the entire input to the remaining straight-line suffix.
    # Start at the decoded comparison operand, not the constructor argument.
    z=signature
    if key=="F":
        z=((z^(z>>8))+0x68e31da4)&MASK
    z=((z^(z<<8))*0x1b56c4e9)&MASK
    z=((z^(z>>8))*0x92d68ca2)&MASK
    require(imm(hi)==z and imm(lo)==z^(z>>8),"wrong residue or result")
    require(signature==constants()["first" if key=="F" else "late"],"unintended fast input")
    ops=list(rc.DIS.disasm(raw[at:EXIT],at))
    back=cold[len(ops)]
    require(parts["side"][:EXIT-at]==raw[at:EXIT] and back.address==SIDE+EXIT-at and
            back.mnemonic=="jmp" and back.operands[0].imm==EXIT,"wrong ordinary suffix")
    require(all(i.mnemonic=="nop" for i in fast[5:]+cold[len(ops)+1:]),"padding")
    for instruction in ops:
        require(instruction.mnemonic in ("mov","add","xor","shr","shl","imul") and
                all(op.type!=X86_OP_MEM for op in instruction.operands) and
                not instruction.group(CS_GRP_CALL) and not instruction.group(CS_GRP_JUMP),
                "not pure arithmetic")
    return dict(entry=hex(at),match=signature,fast=5,ordinary=len(ops)+3,original=len(ops),
                restored=[imm(lo),imm(hi)])


class Guest:
    def __init__(self,parts):
        vm=self.vm=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_64)
        for key,(a,_) in BLOCKS.items():
            vm.mem_map(B+(a&-4096),4096,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
            vm.mem_write(B+a,parts[key])
        vm.mem_map(B+STOP,4096)
        vm.mem_map(SP&-4096,4096)
        vm.mem_map(HEAP,4096)
        self.ctx=vm.context_save()
        vm.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self.access)
        vm.hook_add(uc.UC_HOOK_MEM_INVALID,self.access)
        vm.hook_add(uc.UC_HOOK_CODE,self.publish,begin=B+BEGIN+2,end=B+BEGIN+2)

    def access(self,vm,kind,addr,size,value,_):
        self.trace.append((vm.reg_read(REG["rip"])-B,kind,addr,size,value if kind==uc.UC_MEM_WRITE else 0))
        return False

    def publish(self,vm,pc,size,_):
        if self.change is not None:
            vm.mem_write(self.addr,pack("<II",*self.change))

    def run(self,entry,number,stream,*,change=None,offset=32,readonly=False):
        self.trace=[]
        self.addr=addr=HEAP+offset
        self.change=change
        vm=self.vm
        vm.context_restore(self.ctx)
        vm.mem_write(SP-128,b"\xa5"*160)
        vm.mem_write(SP-8,pack("<Q",B+STOP))
        vm.mem_write(HEAP+4096-16,b"\xa5"*16)
        if offset<4096:
            vm.mem_write(addr,pack("<II",number,stream)[:4096-offset])
        for i,reg in enumerate(REG.values()):
            vm.reg_write(reg,0x123456789abcdef0+i)
        vm.reg_write(REG["eflags"],0x8d7)
        vm.reg_write(REG["rdi"],addr)
        vm.reg_write(REG["rsi"],number)
        vm.reg_write(REG["rsp"],SP-8)
        if readonly:
            vm.mem_protect(HEAP,4096,uc.UC_PROT_READ)
        reason=0
        try:
            vm.emu_start(B+entry,B+STOP,count=256)
        except uc.UcError as error:
            reason=error.errno
        finally:
            if readonly:
                vm.mem_protect(HEAP,4096,uc.UC_PROT_ALL)
        regs={k:vm.reg_read(v) for k,v in REG.items()}
        regs["eflags"]&=FLAGS
        require(reason or regs["rip"]==B+STOP,"failed to return")
        payload=bytes(vm.mem_read(addr,min(8,4096-offset))) if offset<4096 else b""
        return reason,regs,self.trace,payload,bytes(vm.mem_read(SP-128,160))


def compare(raw):
    require(__debug__ and digest(raw)==ORIGINAL,"source")
    parts={k:chunks(raw,k) for k in KEYS+"C"}
    structure={k:verify_code(raw,parts[k],k) for k in KEYS}
    machines={k:Guest(p) for k,p in parts.items()}
    rng=Random(27144646)
    cases=[]
    for i in (0,1,2,3,1<<31,MASK-1,MASK):
        for stream in (0,STREAM,1,MASK,(constants()["first"]-i*MULT)&MASK):
            for start in (CTOR,RESET,BEGIN):
                cases.append(("boundary",start,i,stream,{}))
            cases.append(("published",BEGIN,i,rng.getrandbits(32),dict(change=(i^17,stream))))
            cases.append(("read_only",BEGIN,i,stream,dict(readonly=True)))
    for offset in range(4088,4097):
        for start in (BEGIN,CTOR,RESET):
            cases.append(("page",start,1,STREAM,dict(offset=offset)))
    for _ in range(256):
        for start in (BEGIN,CTOR,RESET):
            cases.append(("independent",start,rng.getrandbits(32),rng.getrandbits(32),{}))
    outcomes=Counter()
    failed=Counter()
    signature=sha256()
    for name,start,n,stream,options in cases:
        expected=machines["O"].run(start,n,stream,**options)
        error,registers,trace,payload,stack=expected
        if error:
            failed[hex(registers["rip"]-B)]+=1
        else:
            require(len(payload)==8 or start==RESET and len(payload)>=4,"missing live data")
            x,y=unpack_from("<II",payload.ljust(8,b"\x00"))
            if start==BEGIN:
                other=options.get("change",(n,stream))[1]
                require(x==(n+1)&MASK and y==other and registers["rax"]==formula.word(n,other),
                        "reference projection")
            else:
                require(x==formula.word(n,STREAM) and
                        payload[4:]==pack("<I",stream if start==RESET else 0)[:len(payload)-4],
                        "parent result",name,start,n,stream,options,payload.hex())
        for k in KEYS[1:]:
            actual=machines[k].run(start,n,stream,**options)
            require(actual==expected,"mismatching observation",k,name,n,options,error,
                    [j for j,x in enumerate(actual) if x!=expected[j]])
        signature.update(repr((error,registers,trace,payload,stack)).encode("ascii"))
        outcomes[name]+=1
    require(failed[hex(BEGIN)] and failed[hex(BEGIN+8)] and failed[hex(EXIT+3)],"fault coverage")
    # Same receiver fault, different instruction. C can only be used under
    # a stronger private-stack premise. It cannot meet the raw helper check.
    old=machines["O"].run(BEGIN,1,STREAM,offset=4092)
    moved=machines["C"].run(SIDE,1,STREAM,offset=4092)
    require(old[0]==moved[0]==uc.UC_ERR_READ_UNMAPPED and old[1]["rip"]==B+BEGIN+8 and
            moved[1]["rip"]==B+SIDE+8 and old[1]|{"rip":moved[1]["rip"]}==moved[1],
            "lost control")
    old_parent=machines["O"].run(CTOR,1,STREAM)
    new_parent=machines["C"].run(CTOR,1,STREAM)
    require(old_parent[0:2]==new_parent[0:2] and old_parent[3:]==new_parent[3:],"C valid parent")
    bad={}
    for key,pc in (("F",F),("D",D)):
        edits={}
        data=parts[key]
        ops=list(rc.DIS.disasm(data["word"][pc-BEGIN:],pc))
        for reason,j,delta,n in (("condition",1,1,0),("residue",2,1,1),("answer",3,1,1),
                                 ("increment",-3,1,1)):
            ins=ops[j]
            position=ins.address-BEGIN+(1 if reason=="condition" else ins.imm_offset)
            changed=bytearray(data["word"])
            changed[position]^=delta
            altered=data|dict(word=bytes(changed))
            try:
                verify_code(raw,altered,key)
            except ValueError:
                pass
            else:
                raise ValueError("undetected mutation",key,reason)
            a=machines["O"].run(BEGIN,n,STREAM)
            b=Guest(altered).run(BEGIN,n,STREAM)
            diff=[k for k in REG if a[1][k]!=b[1][k]]
            require(not b[0] and diff,"ineffective control",reason)
            edits[reason]=dict(at=hex(BEGIN+position),input=n,different=diff)
        bad[key]=edits
    sites={"word":("seed",F,EXIT,EXIT,EXIT)}
    return dict(original=ORIGINAL,constants=constants(),paths=structure,tests=dict(outcomes),
                failure_pcs=dict(failed),mutants=bad,observations=signature.hexdigest(),
                excluded=dict(key="C",first=hex(BEGIN+8),actual=hex(SIDE+8),valid_constructor=True),
                incoming=serial_vectors.incoming(raw,{},other=sites),frame=inplace_closure.frames(raw,sites),
                bytes={k:{s:digest(b) for s,b in p.items()} for k,p in parts.items()})


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    args=cli.parse_args()
    print(json.dumps(compare(args.original.read_bytes()),sort_keys=True,indent=1))
