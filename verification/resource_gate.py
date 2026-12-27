"""A local first-touch resource scan with a proved, disjoint short path.

Only the resource parent's original instruction range and the already
checked W helpers are used by these fixtures. No game output is written.
"""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from random import Random
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

import unicorn as uc
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,build,page_scan
from . import countdown,page_scan_cases as cases,page_scan_native as native,serial_vectors,blocks
from . import scan_interference
from .register_machine import (Arena,State,compare,conjunction,inv,mismatches,walk,word,smt,
                               code_at,summary)
from .root_flow import require


NAME="econ_resource"
SITE=page_scan.SITES[NAME]
_,HEAD,_,HIT,MISS=SITE
TARGET=page_scan.ENTRIES[NAME]
PAD,RELAY,CHECK,SPLIT,END=HEAD-12,HEAD-10,HEAD-5,HEAD+9,HEAD+16
MASK=(1<<64)-1
BASES=("O","W8","W16")
SAME=("D","A","H")
GROUPED=tuple(f"{k}{n}" for n in (8,16) for k in "PLT")
NEW=(*SAME,*GROUPED)
EVIDENCE=Path(__file__).resolve().parents[1]/"evidence"
STOCK=bytes.fromhex("662e0f1f8400000000006690 392c3e741e4883c7044839f975f2eb4c")


def source(key):
    require(key in NEW or key in BASES,"unknown experiment")
    return key if key in BASES else "O" if key in SAME else "W"+key[1:]


def expected(k):
    base=source(k)
    if base=="O":
        return ORIGINAL
    return json.loads((EVIDENCE/f"page-scan-{base}.json").read_bytes())["candidate"]


def near(pc):
    return b"\xe9"+pack("<i",TARGET-(pc+5))


def block(key):
    """Return only the 28-byte fixture fragment, exactly at the registered PCs."""
    if key in SAME or key=="O":
        body=bytearray(STOCK)
        if key in ("A","H"):
            body[HEAD+2-PAD]=0x37
        if key in ("D","H"):
            body[SPLIT-PAD:SPLIT-PAD+3]=bytes.fromhex("483bcf")
        return bytes(body)
    require(key in GROUPED,"invalid gate")
    # The original 12-byte padding is unreachable after this initial jump.
    # An incoming first lookup still enters HEAD with all original flags.
    p=key.startswith("P")
    prefix=b"\xeb\x0a"+(bytes.fromhex("0f1f440000") if p else near(RELAY))
    prefix+=bytes.fromhex("4839f9745c")
    if p:
        tail=bytes.fromhex("7bf0")+near(SPLIT+2)
    else:
        tail=bytes.fromhex(("83f97c 76ed" if key.startswith("L") else "83ff40 72ed")+" ebe6")
    require(len(prefix)==12 and len(tail)==7,"fragment size")
    return prefix+STOCK[12:21]+tail


def local(data,key):
    require(build.digest(data)==expected(key) and data[PAD:SPLIT]==STOCK[:21],"wrong source")
    if key in GROUPED:
        require(data[SPLIT:END]==near(SPLIT)+STOCK[-2:],"wrong helper")
    return data[:PAD]+block(key)+data[END:]


class Gate(State):
    def copy(self):
        return Gate(dict(self.gpr),dict(self.flags),self.shift)

    def execute(self,arena,i):
        super().execute(arena,i)
        if i.mnemonic=="add":
            require(i.op_str=="rdi, 4","increment")
            self.flags["pf"]=compare(self.gpr["rdi"],word(0))["pf"]

    def condition(self,op):
        if op=="jnp":
            return inv(self.flags["pf"])
        return super().condition(op)


def guard(key):
    q="(bvadd rdi (_ bv4 64))"
    if key.startswith("P"):
        # Parity from the actual 8-bit sum, independent of the previous iteration.
        lo="(bvadd ((_ extract 7 0) rdi) #x04)"
        return inv("(xor "+" ".join(f"(= {smt.extract(lo,1,j)} #b1)" for j in range(8))+")")
    if key.startswith("L"):
        return f"(bvugt {smt.extract('rcx',32)} {word(124,32)})"
    if key.startswith("T"):
        return f"(bvuge {smt.extract(q,32)} {word(64,32)})"
    return "false"


def symbolic(data,key,*,negative=False):
    """Every path ends at the first or next request, an exit, or the certified W entrance."""
    same=key in (*SAME,"O")
    program=code_at(data,(HEAD if same else PAD,END))
    reader=program[HEAD]
    expect="ebp"
    mem=reader.operands[0].mem
    base,index=[reader.reg_name(v) for v in (mem.base,mem.index)]
    require(reader.mnemonic=="cmp" and reader.operands[0].size==4 and
            reader.reg_name(reader.operands[1].reg)==expect and reader.addr_size==8 and
            not mem.segment and mem.scale==1 and not mem.disp and
            sorted((base,index))==["rdi","rsi"],"changed read")
    if same:
        require(data[PAD:HEAD]==STOCK[:12] and
                [(i.address,i.size) for i in program.values()]==[
                    (HEAD,3),(HEAD+3,2),(HEAD+5,4),(SPLIT,3),(HEAD+12,2),(HEAD+14,2)],
                "changed scalar instruction addresses")
    else:
        require(program[PAD].mnemonic=="jmp" and program[PAD].operands[0].imm==HEAD,
                "initial guard")
    with Arena() as arena:
        arena.defs.append("(declare-const observed (_ BitVec 32))")
        arena.check("request",f"(distinct (bvadd {base} {index}) (bvadd rsi rdi))")
        regs=State.entry().gpr
        flags=compare("observed",smt.extract("rbp",32),32)
        hit=flags["zf"]
        plus="(bvadd rdi (_ bv4 64))"
        end=f"(= rcx {plus})"
        cmp=compare("rcx",plus)
        ordinary=inv(guard(key))
        targets={HIT:(hit,Gate(regs,flags)),
                 HEAD:(conjunction(inv(hit),ordinary,inv(end)),Gate(regs|dict(rdi=plus),cmp)),
                 MISS:(conjunction(inv(hit),ordinary,end),Gate(regs|dict(rdi=plus),cmp))}
        if not same:
            targets[TARGET]=(conjunction(inv(hit),guard(key)),Gate(regs|dict(rdi=plus),{}))
        trace=walk(arena,program,HEAD+3,set(targets),Gate(regs,flags))
        arena.check("successors",mismatches(trace,targets),"sat" if negative else "unsat")
        return dict(answers=arena.answers,paths=summary(trace),same_boundaries=same)


def mutations(raw,data,key,spec):
    # Preserve equality but reverse comparison. This must change the
    # flags at the next read even though the same item is requested.
    pc=SPLIT if key in SAME else CHECK
    bad=data[:pc]+bytes.fromhex("4839cf")+data[pc+3:]
    proof=symbolic(bad,key,negative=True)
    _,_,other=cases.values(spec)
    a,b=[cases.observation(serial_vectors.guest(s,{NAME:SITE}),NAME,spec,blocks.END-4,other,0,12)
         for s in (raw,bad)]
    diff=[k for k in a[2] if a[2][k]!=b[2][k]]
    require(a[0] is b[0] is None and a[1]==b[1] and diff==["eflags"],"negative comparison",key)
    return dict(pc=hex(pc),diff=diff,answer=proof["answers"]["successors"])


def examples(raw,data,spec):
    stock,test=[serial_vectors.guest(s,{NAME:SITE}) for s in (raw,data)]
    totals=dict(normal=0,publication=0,late=0,failed=0)
    value,match,other=cases.values(spec)
    for n in (*range(1,35),63,64,65,108,210,211,212,213,337):
        for j in sorted(set((-1,0,1,n//2,n-1))):
            if j==n:
                continue
            keys=[other]*n
            if j>=0:
                keys[j]=keys[-1]=match
            for base,start in ((blocks.HEAP+8192,0),(blocks.HEAP+8191,MASK-11),
                               (blocks.END-4*n,1<<32)):
                a,b=[cases.observation(vm,NAME,spec,base,b"".join(keys),start,(start+4*n)&MASK)
                     for vm in (stock,test)]
                require(a==b and a[0]==(HIT if j>=0 else MISS),"normal",n,j,base,start)
                totals["normal"]+=1
    for n in (1,2,3,4,7,8,9,15,16,17,31,32,33,64,108,211,337):
        for pad in range(4):
            base=blocks.END-4*n-pad
            for start in (0,1<<32,MASK-3):
                for late,expected_stop in ((True,HIT),(False,None)):
                    buf=other*(n-1)+(match if late else other)+other[:pad]
                    limit=(start+4*(n+1))&MASK
                    a,b=[cases.observation(vm,NAME,spec,base,buf,start,limit) for vm in (stock,test)]
                    require(a==b and a[0]==expected_stop,"boundary",n,pad,start,late)
                    totals["late" if late else "failed"]+=1
    state=blocks.registers(Random(9281))
    state["rbp"]=value
    for n in (4,15,31,33,65,213):
        for j in range(1,n-1):
            base=blocks.HEAP+256+(4 if j%2 else 0)
            state.update(rdi=0,rcx=n*4,rsi=base)
            contents=other*(j+1)+match+other*(n-2-j)
            for cut,hit in ((j-1,j),(j,n),(j+1,j+1)):
                outcomes=[]
                for vm in (stock,test):
                    pc,regs,after=scan_interference.observe(vm,SITE,state,base,contents,cut*4,
                                                           match+other,destination=j*4)
                    require(after==other*j+match+other*(n-1-j) and
                            pc==(HIT if hit<n else MISS) and regs["rdi"]==4*hit and
                            len(vm.trace)==min(hit+1,n),"publication",j,cut)
                    outcomes.append((vm.trace.copy(),[vm.uc.reg_read(reg) for reg in blocks.REG.values()]))
                require(outcomes[0]==outcomes[1],"published output")
                totals["publication"]+=1
    return totals


def ordinary(raw,data,spec):
    """Compare the entire original instruction stream and the integer state entering each instruction."""
    saved=[]
    for b in (raw,data):
        vm=serial_vectors.guest(b,{NAME:SITE})
        records=[]
        def capture(cpu,pc,size,_):
            records.append((pc-blocks.B,size,tuple(cpu.reg_read(q) for q in blocks.REG.values())))
        handle=vm.uc.hook_add(uc.UC_HOOK_CODE,capture)
        _,match,other=cases.values(spec)
        try:
            for start in (0,1<<32,1<<63,MASK-3):
                for n in (1,2,3,8,16,33):
                    for pos in sorted(set((-1,0,n-1))):
                        content=[other]*n
                        if pos!=-1:
                            content[pos]=match
                        cases.observation(vm,NAME,spec,blocks.HEAP+4095,b"".join(content),
                                          start,(start+4*n)&MASK)
        finally:
            vm.uc.hook_del(handle)
        saved.append(records)
    require(saved[0] and saved[0]==saved[1],"unequal intermediate state")
    return dict(instructions=len(saved[0]),observed=build.digest(json.dumps(saved[0]).encode()))


def edited(binary,part,*,signal=False):
    elf=ELFFile(BytesIO(binary))
    at,=elf.address_offsets(PAD,END-PAD)
    require(len(part)==END-PAD and binary[at:at+12]==(bytes([0xcc])*12 if signal else STOCK[:12])
            and binary[at+12:at+21]==STOCK[12:21],"unexpected layout")
    change=binary[:at]+part+binary[at+len(part):]
    updated=ELFFile(BytesIO(change))
    offset,=updated.address_offsets(PAD,len(part))
    require(offset==at and elf.header==updated.header and len(change)==len(binary)
            and all(a.header==b.header for a,b in zip(elf.iter_segments(),updated.iter_segments(),strict=True)),
            "changed test layout")
    return change


def signal_trial(directory,base,key,stock):
    data=edited((base/"check").read_bytes(),block(key),signal=True)
    target=directory/("fault-"+key)
    target.write_bytes(data)
    target.chmod(0o500)
    record=subprocess.check_output([target],timeout=30)
    rows=list(native.RECORD.iter_unpack(record))
    require(rows==stock,"different native fault",key)
    coverage=native.compare(rows,stock)["equal"]
    return dict(binary=build.digest(data),all=build.digest(record),resource=coverage[NAME])


def audit(original,parents):
    raw=original.read_bytes()
    require(build.digest(raw)==ORIGINAL and raw[PAD:END]==STOCK,"stock version")
    seq,spec,end=countdown.original(raw,NAME)
    require(end==END and spec.limit=="rcx" and spec.cursor=="rdi" and
            spec.base=="rsi" and spec.key=="ebp","scalar parameters")
    paths={"O":original,"W8":parents/"W8/stellaris","W16":parents/"W16/stellaris"}
    parent={}
    result={}
    ends={k:countdown.original(raw,k)[2] for k in page_scan.SITES}
    oracle=json.loads((EVIDENCE/"page-scan-native.json").read_bytes())
    with TemporaryDirectory() as tmp:
        directory=Path(tmp).resolve()
        for base,path in paths.items():
            expected_hash=expected(base)
            faults,d=native.collect(directory/base,path,expected_hash,ends)
            blob=path.read_bytes()
            if base=="O":
                stock=faults
                parent[base]=dict(image=expected_hash,proof=symbolic(raw,base))
            else:
                receipt=EVIDENCE/f"page-scan-{base}.json"
                item=json.loads(receipt.read_bytes())
                proofs=item["sites"][NAME]["candidate"]["answers"]
                require(item["guarded"] and int(item["sites"][NAME]["body"],16)==TARGET and
                        all(v["status"]=="unsat" for v in proofs.values()) and
                        (path.parent/"page_scan.json").read_bytes()==receipt.read_bytes(),
                        "helper receipt",base)
                parent[base]=dict(image=expected_hash,receipt=build.digest(receipt.read_bytes()),
                                  checks=len(proofs))
            require(faults==stock and d["output"]==oracle["records"]["stock"]["output"],"baseline signal")
            for k in NEW:
                if source(k)!=base:
                    continue
                data=local(blob,k)
                proof=symbolic(data,k)
                checks=examples(raw,data,spec)
                before=ordinary(raw,data,spec) if k in SAME else None
                result[k]=dict(parent=base,scope="fixture",fragment=build.digest(block(k)),
                               symbolic=proof,mutation=mutations(raw,data,k,spec),intermediate=before,
                               cases=checks,native=signal_trial(directory,directory/base,k,stock))
    return dict(stock=ORIGINAL,parents=parent,fixtures=result)


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("stock",type=Path)
    p.add_argument("parents",type=Path)
    args=p.parse_args()
    print(json.dumps(audit(args.stock,args.parents),indent=1,sort_keys=True))
