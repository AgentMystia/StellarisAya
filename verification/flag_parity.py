"""Choose the unaltered Z8 helper by the low parity of the *full* remaining count."""
from argparse import ArgumentParser
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from patcher import ORIGINAL,build
from . import blocks,flag_signed as signed
from .flag_signed import (HEAD,SHORT,MISS,HIT,TAIL,END,HELPER,PARENT,WIDTH,START,cases,native,
                          previous,serial_vectors,inplace_closure)
from .countdown import Frame,add
from .register_machine import (Arena,State,code_at,compare,smt,conjunction as both,inv,disjunction as either,
                               mismatches,summary,walk,word,DIS)
from .page_scan_paths import eq,less
from .root_flow import require,take


CODE=dict(P=bytes.fromhex("48ffc0 39c1"),Q=bytes.fromhex("ffc0 4839c1"))
BRANCH=bytes.fromhex("7bf3 7514")


def fixture(z8,key,*,wrong=None):
    require(build.digest(z8)==PARENT and key in CODE,"unplanned parent")
    prefix=CODE[key]
    branch=BRANCH
    if wrong=="direction":
        branch=b"\x7a"+branch[1:]
    elif wrong=="low":
        prefix=bytes.fromhex("48ffc0 38c1")
    else:
        require(wrong is None,"unknown control")
    require(len(prefix)+len(branch)==MISS-SHORT,"length")
    return z8[:SHORT]+prefix+branch+z8[MISS:]


class Dispatch(Frame):
    def copy(self):
        return Dispatch(dict(self.gpr),dict(self.flags),self.shift)

    def execute(self,a,op):
        if op.mnemonic=="cmp" and op.op_str=="cl, al":
            self.flags=compare(smt.extract(self.reg("rcx"),8),smt.extract(self.reg("rax"),8),8)
            return
        super().execute(a,op)

    def condition(self,op):
        if op in ("jp","jnp"):
            flag=self.flags["pf"]
            return flag if op=="jp" else inv(flag)
        return super().condition(op)


def prove(blob,negative=False):
    code=code_at(blob,(HEAD,MISS),(TAIL,TAIL+5))
    require(bytes(code[HEAD].bytes)==bytes.fromhex("66391c42") and
            bytes(code[HEAD+4].bytes)==bytes.fromhex("7411") and
            take(DIS,blob,TAIL,"jmp 0x3829c00")==TAIL+5 and
            take(DIS,blob,HEAD-16,"mov ecx, dword ptr [rax + 0x1c]","test ecx, ecx",
                 "jle 0x2d7f2ff","mov rdx, qword ptr [rax + 0x10]","xor eax, eax",
                 "nop dword ptr [rax]")==HEAD,"entry")
    with Arena() as a:
        a.defs.append("(declare-const fetched (_ BitVec 16))")
        initial=Dispatch(State.entry().gpr,compare("fetched",smt.extract("rbx",16),16))
        p,e="rax","rcx"
        q=add(p,word(1))
        reached=initial.flags["zf"]
        normal=both(less(p,e),less(e,word(1<<31)))
        flags=compare(e,q)
        more=inv(flags["zf"])
        unused=both(inv(reached),more)
        done=Dispatch(State.entry().gpr,compare(word(0),word(0)))
        next_state=Dispatch(State.entry().gpr|dict(rax=q),flags)
        targets={HIT:(reached,done),
                 MISS:(both(inv(reached),inv(more)),next_state),
                 HEAD:(both(unused,inv(flags["pf"])),next_state),
                 HELPER:(both(unused,flags["pf"]),next_state)}
        routes=walk(a,code,HEAD+4,set(targets),initial)
        require({p for r in routes for p in r.trace}==code.keys()-{HEAD},"unused instruction")
        wrong=mismatches(routes,targets)
        a.check("full_successors",both(normal,wrong),"sat" if negative else "unsat")
        a.check("domain_needed",wrong,"sat")
        a.check("positive",both(normal,either(less(e,q),inv(less(p,q)))))
        a.check("zero_even",both(eq(e,q),inv(flags["pf"])))
        a.check("low_not_enough",both(normal,eq(p,word(0)),eq(e,word(257)),
                                   eq(smt.extract(e,8),smt.extract(q,8)),more),"sat")
        return dict(queries=a.answers,paths=summary(routes))


def boundary(blob,p,e):
    vm=cases.guest(blob).uc
    vm.ctl_set_exits([blocks.B+pc for pc in (HEAD,MISS,HIT,HELPER)])
    vm.reg_write(blocks.REG["rax"],p)
    vm.reg_write(blocks.REG["rcx"],e)
    vm.emu_start(blocks.B+SHORT,0,count=10)
    return [hex(vm.reg_read(blocks.REG["rip"])-blocks.B),vm.reg_read(blocks.REG["rax"])]


def controls(raw,z8,data,k):
    # The unmodified loop can be entered with data that the real
    # positive-count caller cannot supply. Keep those cases separate.
    p,e=(0,(1<<32)+1) if k=="P" else ((1<<32)-1,1<<32)
    old,new=boundary(raw,p,e),boundary(data,p,e)
    require(old!=new and old[1]==p+1,"missing width-domain example")
    result=dict(boundary=dict(p=p,e=e,before=old,trial=new))
    for reason,n,values in (("direction",1,cases.OTHER),("low",257,cases.OTHER+cases.EQUAL)):
        bad=fixture(z8,k,wrong=reason)
        a,b,c=[cases.observe(cases.guest(s),blocks.END-len(values),values,0,n)
               for s in (raw,data,bad)]
        require(a==b and ((a[0]==MISS and c[0] is None and c[2]["rip"]==blocks.B+HEAD)
                if reason=="direction" else a[0]==HIT and c[0]==MISS),"missed edge change",reason)
        result[reason]=dict(count=n,stock=hex(a[0]),control=hex(c[0]) if c[0] else "fault",
                            wrong=prove(bad,negative=True)["queries"]["full_successors"])
    return result


def verify(raw,z8):
    require(__debug__ and build.digest(raw)==ORIGINAL and build.digest(z8)==PARENT,"unknown source")
    region={"word_natural":("flag",HEAD-16,MISS,0,0)}
    prior=json.loads(Path(signed.__file__).resolve().parents[1].joinpath("evidence/flag-signed.json").read_bytes())
    result=dict(original=ORIGINAL,parent=PARENT,helper=build.digest(z8[HELPER:HELPER+WIDTH]),
                inherited=previous.prove(z8,WIDTH,8)["queries"],frame=inplace_closure.frames(raw,region),
                incoming=serial_vectors.incoming(raw,{},other=region),variants={})
    require(result["inherited"]==prior["inherited"] and result["frame"]==prior["prefix"]
            and result["incoming"]==prior["incoming"],"changed precondition or helper")
    with TemporaryDirectory() as tmp,patch.object(native,"SOURCE",signed.SOURCE):
        path=Path(tmp)
        rows,item=native.process(path/"O",raw,0)
        require(item==prior["signals"]["original"] and len(rows)==10720,"different native signal reference")
        result["faults"]=item|dict(count=len(rows))
        for k in CODE:
            test=fixture(z8,k)
            require(test[START:SHORT]==raw[START:SHORT] and test[MISS:TAIL]==raw[MISS:TAIL] and
                    test[:SHORT]==z8[:SHORT] and test[MISS:]==z8[MISS:],"unrelated edits")
            record=prove(test)
            checked,signals=native.process(path/k,test,WIDTH)
            require(rows==checked,"different signal",k)
            result["variants"][k]=dict(proof=record,signals=signals,predicate=build.digest(test[START:END]),
                    controls=controls(raw,z8,test,k),events=signed.outcomes(raw,test))
            print(k,result["variants"][k]["controls"],flush=True)
    return result


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    for name in ("stock","z8","out"):
        cli.add_argument(name,type=Path)
    args=cli.parse_args()
    report=verify(args.stock.read_bytes(),args.z8.read_bytes())
    with args.out.open("x") as out:
        print(json.dumps(report,indent=1,sort_keys=True),file=out)
