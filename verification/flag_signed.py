"""Test a signed-byte WORD query at natural entry and after the first read on a page."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from patcher import ORIGINAL,build
from . import (blocks,flag_page_native as native,flag_page_cases as cases,flag_page_paths as previous,
               inplace_closure,serial_vectors)
from .flag_octet import START,HEAD,SHORT,MISS,HIT,TAIL,HELPER,WIDTH,PARENT
from .resource_signed import edge
from .root_flow import require,take
from .register_machine import (Arena,State,DIS,code_at,compare,conjunction as both,
                               disjunction as either,inv,mismatches,smt,walk,word)
from .countdown import Frame,add,sub
from .page_scan_paths import eq,less,mask,same_page
from .resource_signed_paths import agrees


END=TAIL+13
RECOVER=HELPER+0x74
MORE=HELPER+320
BYTE={"J":b"\x38\xc1","B":b"\x3a\xc8"}
SOURCE=Path(__file__).with_suffix(".cpp")


def finish(small=False):
    y=bytes.fromhex("488d544201 f7c2")+((4095 if small else 4094).to_bytes(4,"little"))
    reset=bytes.fromhex("4829c2 4829c2 4883ea01")
    cmp=bytes.fromhex("4839c1")
    body=reset+bytes.fromhex("66391c42")
    pc=MORE+len(y)+2
    body+=edge(b"\x0f\x84",pc+len(body),HIT)
    body+=bytes.fromhex("4883c001")+cmp
    body+=bytes((0x75,(MORE-(pc+len(body)+2))%256))
    body+=edge(b"\xe9",pc+len(body),MISS)
    again=reset+cmp
    again+=edge(b"\xe9",pc+len(body)+len(again),HEAD)
    return y+bytes([0x74,len(body)])+body+again


SIZE=MORE-HELPER+len(finish())
READ=MORE+23


def fixture(z8,key,*,naive=False,small=False,flip=False):
    require(build.digest(z8)==PARENT and key in BYTE,"different Z8 or variant")
    short=bytes.fromhex("48ffc0")+BYTE[key]+(b"\x77" if flip else b"\x7f")+bytes.fromhex("f3 eb14")
    relay=bytes.fromhex("4839c1 74e7")+edge(b"\xe9",TAIL+5,HELPER)+bytes.fromhex("0f1f00")
    jump=b"\x0f\x85"
    require(len(short)==MISS-SHORT and len(relay)==END-TAIL and
            z8[RECOVER:RECOVER+6]==edge(jump,RECOVER,HEAD),"fragment location")
    image=bytearray(z8)
    image[SHORT:MISS]=short
    image[TAIL:END]=relay
    if not naive:
        require(not any(z8[HELPER+WIDTH:HELPER+SIZE]),"unknown fixture gap")
        image[RECOVER:RECOVER+6]=edge(jump,RECOVER,MORE)
        image[MORE:HELPER+SIZE]=finish(small)
    require(len(image)==len(z8),"changed fixture size")
    return bytes(image)


def outcomes(raw,modified):
    guests=[cases.guest(x) for x in (raw,modified)]
    totals=Counter()
    def compare(name,address,text,n,where=None,update=None,*,fault=False):
        x,y=[cases.observe(g,address,text,0,n,publish=update) for g in guests]
        require(x==y,"different outcome",name,n,address,where)
        stop,trace,state,writes=x
        if fault:
            require(stop is None and state["rip"]==blocks.B+HEAD and state["rax"]==len(text)//2,
                    "unexpected fault")
        else:
            expected=n if where is None else where
            read=n if where is None else where+1
            require(stop==(MISS if where is None else HIT) and state["rax"]==expected
                    and trace==list(cases.hooks(address,read)) and writes==list(update or {}),
                    "wrong read prefix")
        totals[name]+=1
    for n in (*range(1,66),*range(120,132),*range(248,267),297,337,2048,2049,4097):
        for k in sorted({None,0,n//2,n-1},key=lambda x:-1 if x is None else x):
            values=[cases.OTHER]*n
            if k is not None:
                values[k]=values[-1]=cases.EQUAL
            for b in (cases.BASE,cases.BASE+4095,blocks.END-2*n):
                compare("normal",b,b"".join(values),n,k)
    for n in (*range(1,18),*range(125,132),207,208,209,255,256,257,337,2048,2049):
        for tail in (0,1):
            b=blocks.END-2*n-tail
            for remaining in (1,17,167,256):
                compare("fault",b,cases.OTHER*n+cases.OTHER[:tail],n+remaining,fault=True)
            compare("last",b,cases.OTHER*(n-1)+cases.EQUAL+cases.OTHER[:tail],0x7fffffff,n-1)
    for n in (54,127,128,255,256,297):
        for at in (cases.BASE+3680,cases.BASE+4095):
            for k in sorted({1,2,n//2,n-1,*[j for j in (40,41,42,126,127,128,129,130,207,208,209) if j<n]}):
                compare("insert",at,cases.OTHER*n,n,k,{k:[(k,cases.EQUAL)]})
                compare("erase",at,cases.OTHER*k+cases.EQUAL+cases.OTHER*(n-k-1),n,None,
                        {k:[(k,cases.OTHER),(k-1,cases.EQUAL)]})
                compare("after",at,cases.OTHER*(k-1)+cases.EQUAL+cases.OTHER*(n-k),n,k-1,
                        {k:[(k-1,cases.OTHER)]})
    return dict(totals)


def fault_inputs():
    for n in (*range(261),296,297,337,2047,2048,2049,4095):
        for rem in (0,1):
            for more in (1,2,8,17,127,128,129,167,256,0):
                for flags in (0x202,0xad7):
                    yield n,rem,n+more if more else 0x7fffffff,flags


def signals(raw,z8):
    with TemporaryDirectory() as tmp,patch.object(native,"SOURCE",SOURCE):
        folder=Path(tmp)
        stock,reference=native.process(folder/"stock",raw,0)
        for row,(n,pad,size,flags) in zip(stock,fault_inputs(),strict=True):
            require(row[:16]==(n,0x9867,size,native.END-2*n-pad,12,13,14,*range(19,27),HEAD)
                    and row[18]==14 and row[20:]==(native.END,2)
                    and (n or flags&0x8d5==row[16]&0x8d5),"stock signal")
        report=dict(original=reference,cases=len(stock),source=build.digest(SOURCE.read_bytes()))
        for name,blob,width in (("Z8",z8,WIDTH),("naive",fixture(z8,"J",naive=True),WIDTH),
                                *((k,fixture(z8,k),SIZE) for k in BYTE)):
            rows,info=native.process(folder/name,blob,width)
            changed=[]
            for inputs,a,b in zip(fault_inputs(),stock,rows,strict=True):
                if a!=b:
                    require(name=="naive" and a[:16]+a[17:]==b[:16]+b[17:],"unexpected signal",name,inputs)
                    changed.append([*inputs,hex(a[16]),hex(b[16])])
            example=next((r for r in changed if r[:4]==[130,0,297,0x202]),None)
            if name=="naive":
                require(example and int(example[4],16)^int(example[5],16)==0x881,"no early-return example")
            report[name]=info|dict(changes=len(changed),example=example)
        return report


class Flag(Frame):
    def copy(self):
        return Flag(dict(self.gpr),dict(self.flags),self.shift)

    def condition(self,op):
        f=self.flags
        if op=="jg":
            return both(inv(f["zf"]),eq(f["sf"],f["of"]))
        if op=="ja":
            return both(inv(f["zf"]),inv(f["cf"]))
        return super().condition(op)

    def execute(self,arena,op):
        if op.address==SHORT+3:
            require(op.mnemonic=="cmp" and op.op_str=="cl, al" and bytes(op.bytes) in BYTE.values(),
                    "different byte compare")
            self.flags=compare(smt.extract(self.reg("rcx"),8),smt.extract(self.reg("rax"),8),8)
            return
        return super().execute(arena,op)


def state(p,flags=None):
    return Flag(State.entry().gpr|dict(rax=p),flags or {})


def symbolic(blob,*,negative=None):
    require(take(DIS,blob,HEAD-16,"mov ecx, dword ptr [rax + 0x1c]","test ecx, ecx",
                 "jle 0x2d7f2ff","mov rdx, qword ptr [rax + 0x10]","xor eax, eax",
                 "nop dword ptr [rax]")==HEAD,"caller")
    require(take(DIS,blob,HEAD,"cmp word ptr [rdx + rax*2], bx","je 0x2d7f307","inc rax")==SHORT+3,
            "first load")
    require(take(DIS,blob,READ,"cmp word ptr [rdx + rax*2], bx")==READ+4 and
            take(DIS,blob,RECOVER,"jne 0x3829d40")==RECOVER+6,"word re-entry")
    body=code_at(blob,(HEAD,MISS),(TAIL,TAIL+10),(MORE,HELPER+SIZE))
    p,e,b="rax","rcx","rdx"
    q=add(p,word(1))
    zero,one=word(0),word(1)
    byte=lambda x:smt.extract(x,8)
    with Arena() as a:
        a.defs.append("(declare-const fetched (_ BitVec 16))")
        key=smt.extract("rbx",16)
        hit=eq("fetched",key)
        incoming=state(p,compare("fetched",key,16))
        dests={HEAD,MISS,HIT,HELPER}
        traces=walk(a,body,HEAD+4,dests,incoming)
        jg=f"(bvsgt {byte(e)} {byte(q)})"
        end=eq(q,e)
        choices={HIT:(hit,state(p,compare(zero,zero))),
                 MISS:(both(inv(hit),end),state(q,compare(e,q))),
                 HELPER:(both(inv(hit),inv(jg),inv(end)),state(q,compare(e,q))),
                 HEAD:(both(inv(hit),jg,inv(end)),state(q))}
        a.check("short",mismatches(traces,choices),"sat" if negative=="flip" else "unsat")
        bound=both(less(p,e),less(e,word(1<<31)))
        a.check("progress",both(bound,either(inv(less(p,q)),less(e,q))))
        small=both(bound,less(p,word(127)))
        direct=both(small,jg)
        a.check("preserve_range",both(direct,inv(less(q,word(127)))))
        # Direct paths beginning at the normal caller need *all* flags.
        choices[HEAD]=(both(inv(hit),jg,inv(end)),state(q,compare(e,q)))
        a.check("initial_flags",both(small,mismatches(traces,choices)),
                "sat" if negative=="flip" else "unsat")
        a.check("byte_equal_before_end",both(bound,eq(byte(e),byte(q)),inv(end)),"sat")
        a.check("carry_witness",both(eq(p,word(129)),eq(e,word(297)),jg,
                        inv(agrees(compare(byte(e),byte(q),8),compare(e,q)))),"sat")
        # The last byte of the first word of a new page has offset 0 or 1.
        # At most 255 additional reads can be direct before a mandatory exit.
        stop=add(mask(sub(sub(e,p),one),255),one)
        last=add(add(b,add(p,p)),one)
        a.check("distance",both(bound,either(less(stop,one),less(sub(e,p),stop),
                                 less(word(256),stop),inv(eq(byte(add(p,stop)),byte(e))))))
        k="r8"
        limit=add(sub(stop,one),sub(stop,one))
        a.check("after_first_page_word",both(bound,less(mask(last,4095),word(2)),less(zero,k),
                                 inv(less(limit,k)),inv(same_page(last,add(last,k)))))
        prior=sub(last,word(2))
        within=same_page(prior,last)
        before=walk(a,body,MORE,{HEAD,READ,MISS,HIT},state(p,compare(e,p)))
        a.check("page_tail",mismatches(before,{HEAD:(inv(within),state(p,compare(e,p))),
                                             READ:(within,state(p))}),
                "sat" if negative=="small" else "unsat")
        a.check("last_byte",inv(eq(inv(within),less(mask(last,4095),word(2)))))
        a.check("both_bytes",both(within,inv(same_page(prior,sub(last,one)))))
        after=walk(a,body,READ+4,{MORE,HEAD,MISS,HIT,READ},incoming)
        a.check("tail_advance",mismatches(after,{
            HIT:(hit,state(p,compare(zero,zero))),MISS:(both(inv(hit),end),state(q,compare(e,q))),
            MORE:(both(inv(hit),inv(end)),state(q,compare(e,q)))}))
        reached={step for path in traces+before+after for step in path.trace}
        require(reached==body.keys()-{HEAD,READ},"missing instruction")
        return a.answers


def controls(raw,z8,key):
    tests={}
    for label,n,count,parameters in (("naive",297,130,dict(naive=True)),
                                     ("flip",255,1,dict(flip=True)),
                                     ("small",128,1,dict(small=True))):
        subject=fixture(z8,key,**parameters)
        a,b=[cases.observe(cases.guest(s),blocks.END-2*count,cases.OTHER*count,0,n)
             for s in (raw,subject)]
        different=[k for k,v in a[2].items() if b[2][k]!=v]
        require(a[0] is b[0] is None and a[1]==b[1] and
                ("rip" in different if label=="small" else different==["eflags"]),"lost example",label)
        test=tests[label]=dict(changed=different,length=n,readable=count,
                             flags=[hex(x[2]["eflags"]) for x in (a,b)],
                             failure=[hex(x[2]["rip"]-blocks.B) for x in (a,b)])
        if label!="naive":
            answers=symbolic(subject,negative=label)
            test["wrong"]=answers["page_tail" if label=="small" else "short"]
    return tests


def verify(raw,z8):
    require(__debug__ and build.digest(raw)==ORIGINAL and build.digest(z8)==PARENT,"sources")
    region={"word_natural":("flag",HEAD-16,MISS,0,0)}
    result=dict(stock=ORIGINAL,parent=PARENT,signals=signals(raw,z8),
                prefix=inplace_closure.frames(raw,region),
                incoming=serial_vectors.incoming(raw,{},other=region),
                inherited=previous.prove(z8,WIDTH,8)["queries"],variants={})
    for key in BYTE:
        data=fixture(z8,key)
        require(data[START:SHORT]==raw[START:SHORT] and data[MISS:TAIL]==raw[MISS:TAIL] and
                data[HELPER:RECOVER]==z8[HELPER:RECOVER] and
                data[RECOVER+6:HELPER+WIDTH]==z8[RECOVER+6:HELPER+WIDTH],"unexpected change")
        result["variants"][key]=dict(predicate=build.digest(data[START:END]),
                helper=build.digest(data[HELPER:HELPER+SIZE]),queries=symbolic(data),
                tests=outcomes(raw,data),controls=controls(raw,z8,key))
        print(key,result["variants"][key]["tests"],flush=True)
    return result


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    for name in ("stock","z8","out"):
        cli.add_argument(name,type=Path)
    args=cli.parse_args()
    result=verify(args.stock.read_bytes(),args.z8.read_bytes())
    with args.out.open("x") as file:
        print(json.dumps(result,indent=1,sort_keys=True),file=file)
