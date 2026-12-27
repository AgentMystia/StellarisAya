"""Verify both scope splits, including the first common flag-producing instruction."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack,unpack_from

from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
import unicorn as uc

from patcher import ORIGINAL, build, scope_guard as plan
from patcher.scope_guard import EMPTY,END,GUARD,HIGH,INVALID,KEYS,LOW,MIDDLE,RANK,START
from . import blocks, fixed_predicates as smt, inplace_closure, serial_vectors
from .blocks import B,HEAP,REG,SP
from .register_machine import (Arena,DIS,State,compare,conjunction,disjunction,extend,
                               inv,mismatches,summary,walk,word)
from .root_flow import require,take


CUTS={EMPTY:0x200000,LOW+4:0x7f,MIDDLE+7:0x7fff,HIGH+7:0x7fffffff}
ID=(1<<32)-1
MASK=(1<<64)-1
TABLE=0x390fed8
TABLE_JUMP=0x16c1adf
STATUS=0x8d5


class Registers(State):
    def copy(self):
        return Registers(dict(self.gpr),dict(self.flags))

    def condition(self,mnemonic):
        if mnemonic=="ja":
            return inv(super().condition("jbe"))
        if mnemonic in ("jg","jle"):
            f=self.flags
            take=disjunction(f["zf"],f"(distinct {f['sf']} {f['of']})")
            return take if mnemonic=="jle" else inv(take)
        return super().condition(mnemonic)

    def execute(self,arena,i):
        key=i.mnemonic,i.op_str
        if key in (("sete","al"),("setne","al"),("setne","r9b")):
            name="rax" if i.op_str=="al" else "r9"
            bit=self.condition("je" if i.mnemonic=="sete" else "jne")
            old=smt.extract(self.gpr[name],56,8)
            self.put(arena,name,f"(concat {old} (ite {bit} #x01 #x00))")
        elif key==("cmp","al, r9b"):
            self.flags=compare(smt.extract(self.gpr["rax"],8),smt.extract(self.gpr["r9"],8),8)
        elif key==("nop","dword ptr [rax]"):
            require(i.size==3,"unexpected padding")
        else:
            require(i.mnemonic!="nop","unapproved nop")
            super().execute(arena,i)


def expected():
    # At the normal cut the last field load wrote R8D. The second query
    # also considers direct entry without zero-extension of the id.
    sentinel=f"(= {smt.extract('r8',32)} {word(ID,32)})"
    full=f"(= r8 {word(ID)})"
    empty=f"(= rdi {word(0)})"
    special=conjunction(sentinel,empty)
    reject=conjunction(special,f"(distinct rsi {word(1<<32)})",f"(distinct rsi {word(1<<21)})")
    small=f"(bvsle rsi {word(1023)})"
    large=f"(bvsgt rsi {word(2097151)})"
    guards={EMPTY:reject, LOW+4:conjunction(inv(reject),small),
            MIDDLE+7:conjunction(inv(reject),inv(large),inv(small)),
            HIGH+7:conjunction(inv(reject),large)}
    result={}
    for pc,constant in CUTS.items():
        s=State.entry()
        s.gpr.update(rax=f"(ite {full} {word(0xffffff01)} {word(0xffffff00)})",
                     r9=f"(concat {smt.extract('r9',56,8)} (ite {empty} #x00 #x01))",
                     rdx=f"(ite {special} {word(1<<32)} rdx)")
        s.flags=compare("rsi",word(constant))
        result[pc]=(guards[pc],s)
    return result


def paths(body,key,mutant=False):
    code={i.address:i for i in DIS.disasm(body,START)}
    require(max(code)+code[max(code)].size==END,"disassembly extent")
    state=State.entry()
    entry=Registers(state.gpr,state.flags)
    with Arena() as a:
        transitions=walk(a,code,GUARD,CUTS,entry)
        violation=mismatches(transitions,expected())
        domain=f"(= r8 {extend(smt.extract('r8',32),32)})"
        a.check("field",conjunction(domain,violation),"sat" if mutant else "unsat")
        if not mutant:
            guard=key[0] in "IM"
            a.check("unrestricted",violation,"sat" if guard else "unsat")
            if guard:
                # A reject always takes a different exit. At either exceptional
                # tag the skipped MOVABS matters unless RDX already had its value.
                witness=conjunction(inv(domain),f"(= rdi {word(0)})",
                                    f"(= {smt.extract('r8',32)} {word(ID,32)})")
                allowed=disjunction(f"(= rsi {word(1<<21)})",f"(= rsi {word(1<<32)})")
                different=conjunction(witness,inv(conjunction(allowed,f"(= rdx {word(1<<32)})")))
                a.check("all_direct",f"(xor {violation} {different})")
        costs=Counter((hex(p.stop),len(p.trace),
                       sum(code[pc].mnemonic.startswith("j") for pc in p.trace)) for p in transitions)
        return dict(queries=a.answers,counts=summary(transitions),
                    costs=[list(row)+[n] for row,n in sorted(costs.items())])


def topology(raw):
    require(build.digest(raw)==ORIGINAL and __debug__,"input identity")
    require(take(DIS,raw,START,"push rax","mov rcx, rdi","mov rsi, qword ptr [rdi + 8]",
                 "mov rdi, qword ptr [rdi + 0x1c]","mov r8d, dword ptr [rcx + 0x10]")==GUARD,
            "input order")
    require(take(DIS,raw,LOW+4,"jg 0x16c1d2c","lea rax, [rsi - 1]","cmp rax, 0x3f",
                 "ja 0x16c1b8a","lea rcx, [rip + 0x224e402]","movsxd rdx, dword ptr [rcx + rax*4]",
                 "add rdx, rcx","xor eax, eax","jmp rdx")==TABLE_JUMP+2,"table access")
    require(0x16c1ad6+0x224e402==TABLE,"table base")
    targets=[TABLE+k for k in unpack_from("<64i",raw,TABLE)]
    ins={i.address:i for i in DIS.disasm(raw[START:END],START)}
    require(all(k in ins and k>=TABLE_JUMP+2 for k in targets),"table target")
    for i in ins.values():
        if not i.group(CS_GRP_JUMP) or GUARD<=i.address<MIDDLE:
            continue
        if i.operands[0].type==X86_OP_IMM:
            require(not GUARD<=i.operands[0].imm<MIDDLE,"branch bypassing field load")
        else:
            require(i.address==TABLE_JUMP or i.op_str.startswith("qword ptr [rax +"),"unknown transfer")
    virtual={}
    def inspect_jump(i,code,interior):
        if i.mnemonic!="jmp":
            return False
        if i.address==TABLE_JUMP:
            return i.op_str=="rdx" and interior.isdisjoint(targets) and set(targets)<=code.keys()
        # The other computed exits are tail calls through a method slot.
        # As for CALL, the method must be entered at its ABI entry point.
        pop=code[i.address-1]
        if (pop.mnemonic,pop.op_str)!=("pop","rcx") or not i.op_str.startswith("qword ptr [rax +"):
            return False
        virtual[hex(i.address)]=i.op_str
        return True
    interval={"scope":("scope",START+1,MIDDLE,LOW,HIGH)}
    frames=inplace_closure.frames(raw,interval,inspect_jump=inspect_jump)
    tails={0x16c1d29:0x78,0x16c20c1:0x58,0x16c2106:0x20,0x16c214b:0x60,
           0x16c2367:0x48,0x16c25cb:0x40,0x16c26e3:0x10,0x16c2735:0x10}
    require(virtual=={hex(k):f"qword ptr [rax + {v:#x}]" for k,v in tails.items()} and
            list(frames["frames"])==[hex(START)],"scope frame")
    return dict(table=hex(TABLE),destinations={hex(d):n for d,n in sorted(Counter(targets).items())},
                edges=serial_vectors.incoming(raw,{},other=interval),frames=frames,virtual=virtual)


class Probe:
    def __init__(self,body):
        u=self.u=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_64)
        u.mem_map(B+(START&-4096),8192,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
        u.mem_write(B+START,body)
        u.mem_map(HEAP,4096)
        u.mem_map(SP&-4096,4096)
        u.ctl_exits_enabled(True)
        u.ctl_set_exits([B+p for p in CUTS])
        self.state=u.context_save()
        u.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self.event)
        u.hook_add(uc.UC_HOOK_MEM_INVALID,self.event)
        u.hook_add(uc.UC_HOOK_CODE,self.replace,begin=B+START+8,end=B+START+12)

    def event(self,u,kind,address,width,value,_):
        self.events.append((u.reg_read(REG["rip"])-B,kind,address,width,
                            value if kind==uc.UC_MEM_WRITE else 0))
        return False

    def replace(self,u,pc,size,_):
        if self.withdraw and pc==B+START+12:
            u.mem_protect(HEAP,4096,uc.UC_PROT_NONE)
        if self.between and pc==B+START+8:
            u.mem_write(self.addr+8,pack("<Q",self.mask^MASK))
            u.mem_write(self.addr+28,pack("<Q",self.ptr))
        if self.between and pc==B+START+12:
            u.mem_write(self.addr+28,pack("<Q",self.ptr^MASK))
            u.mem_write(self.addr+16,pack("<I",self.number))

    def run(self,state,mask,ptr,number,*,between=False,offset=48,direct=False,bad_stack=False,withdraw=False):
        self.mask,self.ptr,self.number,self.between=mask,ptr,number,between
        self.withdraw=withdraw
        self.events=[]
        self.addr=HEAP+offset
        u=self.u
        u.context_restore(self.state)
        u.mem_write(SP-64,b"\xa5"*128)
        u.mem_write(HEAP+4096-64,b"\x00"*64)
        if not direct:
            initial=pack("<QI8xQ",mask,number^(ID if between else 0),ptr^(MASK if between else 0))
            if offset+8<4096:
                u.mem_write(self.addr+8,initial[:4096-8-offset])
            state=state|dict(rdi=self.addr)
        else:
            state=state|dict(rsi=mask,rdi=ptr,r8=number)
        for k,v in state.items():
            u.reg_write(REG[k],v)
        if bad_stack:
            u.reg_write(REG["rsp"],SP&-4096)
        reason=0
        try:
            u.emu_start(B+(GUARD if direct else START),0,count=40)
        except uc.UcError as exc:
            reason=exc.errno
        finally:
            if withdraw:
                u.mem_protect(HEAP,4096,uc.UC_PROT_ALL)
        regs={k:u.reg_read(v) for k,v in REG.items()}
        regs["rip"]-=B
        require(reason or regs["rip"] in CUTS,"missed dispatch exit")
        return reason,regs,self.events,bytes(u.mem_read(SP-64,128))


def predict(t,p,i):
    if not p and i==ID and t not in (1<<21,1<<32):
        return EMPTY
    if t>=1<<63 or t<=1023:
        return LOW+4
    if t<1<<21:
        return MIDDLE+7
    return HIGH+7


def vectors(bodies):
    machines={k:Probe(x) for k,x in bodies.items()}
    rng=Random(27144646)
    records=[]
    boundary=sorted(set(range(66))|{127,128,255,256,511,512,1023,1024,1025,
                    (1<<21)-1,1<<21,(1<<21)+1,ID,1<<32,(1<<32)+1,
                    (1<<63)-1,1<<63,(1<<63)+1,MASK-1,MASK})
    for t in boundary:
        for i in (0,7,ID-1,ID):
            for p in (0,1,1<<32,1<<63,MASK):
                records.append(("edge",t,p,i,{}))
    for _ in range(512):
        i=rng.choice((rng.getrandbits(32),ID))
        p=rng.choice((rng.getrandbits(64),0))
        t=rng.choice((rng.getrandbits(64),rng.choice(boundary)))
        records.append(("publish",t,p,i,dict(between=True)))
    for size in range(37):
        records.append(("page",4,0,7,dict(offset=4096-size)))
    for k in ("withdraw","bad_stack"):
        records.append((k,4,0,7,{k:True}))
    coverage=Counter()
    cases=Counter()
    events=sha256()
    for label,t,p,i,kw in records:
        state=blocks.registers(rng)
        state["eflags"]|=rng.getrandbits(12)&(STATUS|0x400)
        expected=machines["O"].run(state,t,p,i,**kw)
        reason,regs,access,stack=expected
        if not reason:
            target=predict(t,p,i)
            require(regs["rip"]==target and regs["rdi"]==p and regs["rsi"]==t and regs["r8"]==i,
                    "input projection",label,t,p,i)
            require([pc for pc,*_ in access]==[START,START+4,START+8,START+12],"read order")
            require(regs["rax"]==0xffffff00+int(i==ID) and
                    regs["r9"]==(state["r9"]&~255)+int(p!=0),"partial registers")
            require(regs["rdx"]==(1<<32 if not p and i==ID else state["rdx"]),"exceptional tag check")
        coverage[hex(regs["rip"])]+=1
        cases[label]+=1
        for key in KEYS[1:]:
            observed=machines[key].run(state,t,p,i,**kw)
            require(observed==expected,"scope difference",label,key,t,p,i)
        events.update(repr((reason,regs,access,stack)).encode())
    require(set(coverage)=={hex(p) for p in (*CUTS,START,START+4,START+8,START+12)},"coverage")
    state=blocks.registers(rng)
    sample={k:hex(vm.run(state,4,0,(1<<33)-1,direct=True)[1]["rip"]) for k,vm in machines.items()}
    require(all(int(v,16)==(LOW+4 if k[0] in "IM" else EMPTY) for k,v in sample.items()),"high id")
    return dict(total=len(records),cases=dict(cases),exits=dict(coverage),direct=sample,
                states=events.hexdigest())


def controls(bodies):
    output={}
    tests=[("I","sete",0,1,4,0,1), ("M","jbe",0,1,1,1,ID),
           ("L","cmp",0,1,1023,1,7),("L","cmp",1,1,2097151,1,7),
           ("L","jle",0,1,1024,1,7),("I","mov",0,1,1,0,ID)]
    for key,op,index,bit,t,p,n in tests:
        body=bodies[key]
        start,stop=(RANK,MIDDLE) if key=="L" else (GUARD,INVALID)
        i=[i for i in DIS.disasm(body[start-START:stop-START],start) if i.mnemonic==op][index]
        pos=i.address-START+(i.imm_offset if op in ("cmp","mov") else
                             i.size-1 if op=="sete" else i.imm_offset-1)
        if op=="sete":
            pos-=1
        altered=bytearray(body)
        altered[pos]^=bit
        altered=bytes(altered)
        proof=paths(altered,key,mutant=True)
        state=blocks.registers(Random(27144646))
        before=Probe(bodies["O"]).run(state,t,p,n)
        after=Probe(altered).run(state,t,p,n)
        require(not before[0] and not after[0] and before!=after,"ineffective control",key,op)
        output[f"{key}.{op}.{index}"]=dict(changed=hex(START+pos),inputs=[t,p,n],
                                          query=proof["queries"]["field"],
                                          different=[r for r in REG if before[1][r]!=after[1][r]])
    return output


def verify(raw):
    all_paths=plan.compile_paths(raw)
    bodies={k:plan.routine(raw,c) for k,c in all_paths.items()}
    require(list(bodies)==list(KEYS) and len(set(bodies.values()))==len(KEYS),"scope variants")
    for name,base in (("IL","I"),("ML","M")):
        require(all_paths[name]==all_paths[base]|all_paths["L"],"different composition")
    proofs={k:paths(b,k) for k,b in bodies.items()}
    result=dict(original=ORIGINAL,scope={k:build.digest(body) for k,body in bodies.items()},
                branches=proofs,topology=topology(raw),execution=vectors(bodies),
                controls=controls(bodies))
    return result,bodies


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("original",type=Path)
    args=parser.parse_args()
    print(json.dumps(verify(args.original.read_bytes())[0],indent=1,sort_keys=True))
