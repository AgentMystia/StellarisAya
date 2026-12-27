"""Reuse the remaining count at zero and restore the original pop sites."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
from struct import pack_into
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,build
from . import blocks,flag_signed as signed
from .flag_signed import (HEAD,SHORT,MISS,HIT,TAIL,END,HELPER,PARENT,WIDTH,START,cases,native,
                          previous,serial_vectors,inplace_closure,edge)
from .register_machine import (Arena,State,code_at,compare,smt,conjunction as both,inv,disjunction as either,
                               mismatches,summary,walk,word,DIS)
from .countdown import add
from .page_scan_paths import eq,less
from .root_flow import require,take

EMPTY=HEAD-11
RESTORE=HEAD-3
POP=MISS+2
CLEAR=TAIL+9
LIMITS=dict(L8=8,L16=16)


def fixture(z8,key,wrong=None):
    require(build.digest(z8)==PARENT and key in LIMITS,"unverified source")
    require(wrong in (None,"add","restore","swap"),"unplanned change")
    limit=LIMITS[key]
    new=bytearray(z8)
    new[EMPTY+1]=CLEAR-EMPTY-2
    restore={None:"8d0c01","add":"01c190","restore":"0f1f00","swap":"8d0c01"}
    new[RESTORE:HEAD]=bytes.fromhex(restore[wrong])
    new[SHORT:POP]=bytes.fromhex(f"ffc0 3c{limit:02x} 7317 29c1 75ed 91")
    if wrong=="swap":
        new[POP-1]=0x90
    new[TAIL:CLEAR]=bytes.fromhex("39c1 7405")+edge(b"\xe9",TAIL+4,HELPER)
    new[CLEAR:END]=bytes.fromhex("31c0 eb")+bytes([(POP-END)%256])
    count=0
    for op in code_at(z8,(HELPER,HELPER+WIDTH)).values():
        if op.mnemonic.startswith("j") and op.operands[0].imm==MISS:
            require(op.imm_size==4,"unexpected jump")
            pack_into("<i",new,op.address+op.imm_offset,CLEAR-op.address-op.size)
            count+=1
    require(len(new)==len(z8) and count==3 and new[POP:TAIL]==z8[POP:TAIL],"wrong layout")
    return bytes(new)


def guest(code):
    g=cases.guest(code)
    g.exits=[blocks.B+x for x in (POP,HIT)]
    g.uc.ctl_set_exits(g.exits)
    return g


def probe(code,n,readable):
    return cases.observe(guest(code),blocks.END-2*readable,cases.OTHER*readable,0,n)


class Remain(previous.PrefixFrame):
    def copy(self):
        return Remain(dict(self.gpr),dict(self.flags),self.shift)

    def execute(self,a,op):
        if op.mnemonic=="xchg":
            require(bytes(op.bytes)==b"\x91" and set(op.op_str.split(", "))=={"eax","ecx"},"exchange")
            p,n=self.reg("eax"),self.reg("ecx")
            self.put(a,"eax",n)
            self.put(a,"ecx",p)
            return
        if op.mnemonic=="add" and op.op_str=="ecx, eax":
            x,y=self.reg("ecx"),self.reg("eax")
            z=a.bind(add(x,y),32)
            # z-x=y modulo 2^32. The borrow, auxiliary borrow and signed
            # overflow are those of x+y. Other bits belong to the sum z.
            from_sum=compare(z,word(0,32),32)
            minus=compare(z,x,32)
            from_sum.update({k:minus[k] for k in ("af","of","cf")})
            self.flags=from_sum
            self.put(a,"ecx",z)
            self.shift=None
            return
        super().execute(a,op)


def zeros():
    keep=compare(word(0),word(0))
    # XOR does not define AF. The Linux exit probe compares it separately.
    del keep["af"]
    return keep


def prefix(blob,key,bad=False):
    limit=LIMITS[key]
    require(take(DIS,blob,HEAD-16,"mov ecx, dword ptr [rax + 0x1c]","test ecx, ecx",
                 f"jle {CLEAR:#x}","mov rdx, qword ptr [rax + 0x10]","xor eax, eax")==RESTORE,
            "caller range")
    require(take(DIS,blob,HEAD,"cmp word ptr [rdx + rax*2], bx",f"je {HIT:#x}")==SHORT,
            "first word")
    require(take(DIS,blob,TAIL,"cmp ecx, eax",f"je {CLEAR:#x}",f"jmp {HELPER:#x}",
                 "xor eax, eax",f"jmp {POP:#x}")==END,"relay")
    code=code_at(blob,(RESTORE,HEAD),(HEAD+4,POP),(TAIL,END))
    with Arena() as a:
        a.defs.append("(declare-const fetched (_ BitVec 16))")
        p,e="rax","rcx"
        q=add(p,word(1))
        domain=both(less(p,e),less(e,word(1<<31)))
        flags=compare("fetched",smt.extract("rbx",16),16)
        yes=flags["zf"]
        rest=both(inv(yes),inv(eq(q,e)))
        short=less(smt.extract(q,8),word(limit,8))
        def state(cursor,status):
            return Remain(State.entry().gpr|dict(rax=cursor),status)
        exits={HIT:(yes,state(p,compare(word(0),word(0)))),
               POP:(both(inv(yes),eq(q,e)),state(word(0),zeros())),
               HEAD:(both(rest,short),state(q,compare(e,q))),
               HELPER:(both(rest,inv(short)),state(q,compare(e,q)))}
        traces=walk(a,code,HEAD+4,set(exits),state(p,flags))
        require({t for r in traces for t in r.trace}==set(code),"unvisited branch")
        violation=mismatches(traces,exits)
        a.check("visible",both(domain,violation),"sat" if bad else "unsat")
        if not bad:
            a.check("outside",violation,"sat")
            a.check("increasing",both(domain,either(inv(less(p,q)),less(e,q))))
            initial=state(word(0),State.entry().flags)
            first=walk(a,code,RESTORE,{HEAD},initial)
            a.check("preserve_entry",both(less(e,word(1<<31)),mismatches(first,{HEAD:("true",initial)})))
            # The empty input can still have a full 32-bit negative count.
            clear=walk(a,code,CLEAR,{POP},state(p,State.entry().flags))
            a.check("all_clear",mismatches(clear,{POP:("true",state(word(0),zeros()))}))
            for r in traces:
                if r.stop==POP and CLEAR not in r.trace:
                    require(POP-1 in r.trace,"missing exchange")
                    a.check("exchange_no_auxiliary_carry",both(domain,r.condition,r.state.flags["af"]))
        return dict(queries=a.answers,paths=summary(traces))


def connecting(stock,z8,altered):
    # Z8 still sees q, e, and the entire comparison e-q upon entry.
    old=code_at(z8,(HEAD+4,MISS),(TAIL,TAIL+5))
    with Arena() as a:
        inc=add("rax",word(1))
        a.defs.append("(declare-const fetched (_ BitVec 16))")
        flags=compare("fetched",smt.extract("rbx",16),16)
        hit=flags["zf"]
        more=inv(eq("rcx",inc))
        jump={HIT:(hit,Remain(State.entry().gpr,compare(word(0),word(0)))),
              HELPER:(both(inv(hit),more),Remain(State.entry().gpr|dict(rax=inc),compare("rcx",inc))),
              MISS:(both(inv(hit),inv(more)),Remain(State.entry().gpr|dict(rax=inc),compare(word(0),word(0))))}
        rows=walk(a,old,HEAD+4,set(jump),Remain(State.entry().gpr,flags))
        a.check("z8_entry",mismatches(rows,jump))
        proof=a.answers
    require(stock[START:EMPTY]==altered[START:EMPTY] and
            stock[EMPTY+2:RESTORE]==altered[EMPTY+2:RESTORE] and
            stock[HEAD:SHORT]==altered[HEAD:SHORT] and
            stock[POP:TAIL]==altered[POP:TAIL] and stock[MISS:POP]==altered[CLEAR:CLEAR+2]
            and take(DIS,stock,EMPTY,f"jle {MISS:#x}")==EMPTY+2,"boundary")
    before,after=[code_at(b,(HELPER,HELPER+WIDTH)) for b in (z8,altered)]
    require(before.keys()==after.keys(),"different helper layout")
    replacements=[]
    for pos,op in before.items():
        if bytes(op.bytes)==bytes(after[pos].bytes):
            continue
        other=after[pos]
        require(op.mnemonic==other.mnemonic and op.mnemonic.startswith("j") and
                op.operands[0].imm==MISS and other.operands[0].imm==CLEAR and
                bytes(op.bytes[:-4])==bytes(other.bytes[:-4]),"different helper",hex(pos))
        replacements.append(hex(pos))
    require(len(replacements)==3,"not all exits")
    return dict(join=proof,exits=replacements)


def events(stock,trial):
    guests=[guest(x) for x in (stock,trial)]
    counts=Counter()
    def test(label,at,data,n,hit=None,publication=None,fault=False):
        left,right=[cases.observe(g,at,data,0,n,publish=publication) for g in guests]
        require(left==right,"mismatch",label,at,n,hit)
        dest,reads,regs,writes=left
        if fault:
            require(dest is None and regs["rip"]==blocks.B+HEAD and regs["rax"]==len(data)//2,"read")
        else:
            require(dest==(POP if hit is None else HIT) and regs["rax"]==(hit or 0) and
                    regs["rcx"]==n and reads==list(cases.hooks(at,n if hit is None else hit+1))
                    and writes==list(publication or {}),"observer")
        counts[label]+=1
    for n in (*range(1,66),*range(120,132),*range(248,275),297,337,2048,2049,4097):
        for k in sorted({None,0,n//2,n-1},key=lambda x:-1 if x is None else x):
            values=[cases.OTHER]*n
            if k is not None:
                values[k]=values[-1]=cases.EQUAL
            for site in (cases.BASE,cases.BASE+4095,blocks.END-2*n):
                test("normal",site,b"".join(values),n,k)
    for n in (*range(1,19),*range(125,132),207,208,209,255,256,257,337,2048,2049):
        for tail in (0,1):
            site=blocks.END-2*n-tail
            for more in (1,17,167,256):
                test("fault",site,cases.OTHER*n+cases.OTHER[:tail],n+more,fault=True)
            test("last",site,cases.OTHER*(n-1)+cases.EQUAL+cases.OTHER[:tail],0x7fffffff,n-1)
    for n in (17,54,127,128,255,256,297):
        for site in (cases.BASE+3680,cases.BASE+4095):
            for k in sorted({1,2,n//2,n-1,*[j for j in (7,8,9,15,16,17,40,41,42,128,207,208,209,256) if j<n]}):
                test("insert",site,cases.OTHER*n,n,k,{k:[(k,cases.EQUAL)]})
                test("erase",site,cases.OTHER*k+cases.EQUAL+cases.OTHER*(n-k-1),n,None,
                     {k:[(k,cases.OTHER),(k-1,cases.EQUAL)]})
                test("after",site,cases.OTHER*(k-1)+cases.EQUAL+cases.OTHER*(n-k),n,k-1,
                     {k:[(k-1,cases.OTHER)]})
    return dict(counts)


def reject(stock,z8,key):
    results={}
    for kind,n,want in (("restore",10,{"rcx"}),("add",9,{"eflags"}),("swap",1,{"rcx","rax"})):
        bad=fixture(z8,key,kind)
        a,b=[probe(x,n,1) for x in (stock,bad)]
        diff={k:[hex(v),hex(b[2][k])] for k,v in a[2].items() if v!=b[2][k]}
        require(a[:2]==b[:2] and set(diff)==want,"bad example",kind)
        results[kind]=dict(count=n,diff=diff,witness=prefix(bad,key,bad=True)["queries"]["visible"])
    return results



SOURCE=Path(__file__).with_suffix(".cpp")


def exits(folder,blob,size,*,wrong=False):
    folder.mkdir()
    # This test substitutes only the first POP with a jump to a recorder.
    # The actual exit bytes are verified independently in connecting().
    filename="site.bin"
    (folder/filename).write_bytes(blob[HEAD-16:END])
    code=[".intel_syntax noprefix",".text",".globl observe","observe:",
          "push rbx","mov rax,rdi","mov ebx,0x9867","jmp input",
          "snapshot:","pushfq","pop rdx","mov [rsi],rcx","pop rbx","ret",
          '.section .origin,"ax",@progbits',f".org {(HEAD-16)%4096},0xcc","input:",
          f'.incbin "{filename}",0,{POP-HEAD+16}',"jmp snapshot",
          f'.incbin "{filename}",{POP-HEAD+21}']
    flags=[f"-Wl,--section-start=.origin={HEAD&-4096:#x}"]
    if size:
        (folder/"helper.bin").write_bytes(blob[HELPER:HELPER+size])
        code.extend(['.section .helper,"ax",@progbits',f".org {HELPER%4096},0xcc",'.incbin "helper.bin"'])
        flags.append(f"-Wl,--section-start=.helper={HELPER&-4096:#x}")
    code.append('.section .note.GNU-stack,"",@progbits')
    (folder/"probe.S").write_text("\n".join(code)+"\n")
    (folder/"driver.cpp").write_bytes(SOURCE.read_bytes())
    for args in (["gcc","-c","probe.S","-o","probe.o"],
                 ["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-c","driver.cpp","-o","driver.o"],
                 ["g++","-no-pie","-Wl,--build-id=none",*flags,"driver.o","probe.o","-o","check"]):
        subprocess.run(args,cwd=folder,check=True)
    data=(folder/"check").read_bytes()
    elf=ELFFile(BytesIO(data))
    for lo,hi in [(HEAD-16,POP),(POP+5,END)]+([(HELPER,HELPER+size)] if size else []):
        offset,=elf.address_offsets(lo,hi-lo)
        require(data[offset:offset+hi-lo]==blob[lo:hi],"wrong exit binary")
    proc=subprocess.run(["./check"],cwd=folder,capture_output=True,timeout=30)
    if wrong:
        require(proc.returncode==3 and proc.stderr.startswith(b"1 0 1 0 "),"missing exchange example")
        return proc.stderr.decode().strip()
    require(proc.returncode==0 and int(proc.stdout)==20510,"XOR or subtraction flags",proc.stderr)
    return dict(runner=build.digest(data),cases=int(proc.stdout),flags=0x44)


def verify(raw,z8):
    require(__debug__ and build.digest(raw)==ORIGINAL and build.digest(z8)==PARENT,"unknown input")
    prior=json.loads(Path(signed.__file__).resolve().parents[1].joinpath("evidence/flag-parity.json").read_bytes())
    sites={"remainder":("flag",HEAD-16,POP,0,0)}
    result=dict(original=ORIGINAL,parent=PARENT,inherited=previous.prove(z8,WIDTH,8)["queries"],
                frame=inplace_closure.frames(raw,sites),incoming=serial_vectors.incoming(raw,{},other=sites),
                source=build.digest(SOURCE.read_bytes()),variants={})
    require(result["inherited"]==prior["inherited"],"different page proof")
    with TemporaryDirectory() as tmp,patch.object(native,"SOURCE",signed.SOURCE):
        work=Path(tmp)
        stock,base=native.process(work/"O",raw,0)
        require(base["output"]==prior["faults"]["output"] and len(stock)==10720,"wrong signal inputs")
        result.update(faults=base|dict(count=len(stock)),exits=exits(work/"original",raw,0))
        for key in LIMITS:
            trial=fixture(z8,key)
            metadata=prefix(trial,key)
            join=connecting(raw,z8,trial)
            bad=reject(raw,z8,key)
            # Include the new back edge at HEAD-3. All signal cases start
            # with EAX=0, so entry through LEA also preserves the given flags.
            with patch.object(native,"HEAD",RESTORE):
                rows,signals=native.process(work/key,trial,WIDTH)
                wrong,_=native.process(work/(key+"add"),fixture(z8,key,"add"),WIDTH)
            require(rows==stock,"wrong fault context",key)
            differences=[i for i,(x,y) in enumerate(zip(rows,wrong,strict=True)) if x!=y]
            evidence=list(signed.fault_inputs())
            ix=evidence.index((1,0,9,0x202))
            require(ix in differences and all(x[:16]==y[:16] and x[17:]==y[17:]
                    for x,y in zip(rows,wrong,strict=True)),"unexpected effect of adding")
            bad["add"].update(native=len(differences),flags=[hex(data[ix][16]) for data in (stock,wrong)])
            bad["swap"]["native"]=exits(work/(key+"swap"),fixture(z8,key,"swap"),WIDTH,wrong=True)
            out=exits(work/(key+"pop"),trial,WIDTH)
            checks=events(raw,trial)
            result["variants"][key]=dict(proof=metadata,connecting=join,controls=bad,signals=signals,
                exits=out,events=checks,predicate=build.digest(trial[START:END]),
                helper=build.digest(trial[HELPER:HELPER+WIDTH]))
            print(key,checks,bad["add"],flush=True)
    return result


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    for arg in ("stock","z8","out"):
        cli.add_argument(arg,type=Path)
    args=cli.parse_args()
    report=verify(args.stock.read_bytes(),args.z8.read_bytes())
    with args.out.open("x") as f:
        print(json.dumps(report,sort_keys=True,indent=1),file=f)

