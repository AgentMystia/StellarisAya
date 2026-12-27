"""Keep the original 64-bit cursor comparison while dispatching by the prior low byte."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from unittest.mock import patch

from patcher import ORIGINAL,build
from . import blocks,flag_prefix as prior,flag_page_cases as cases,flag_page_native as native
from .countdown import Frame,add
from .flag_prefix import HEAD,SHORT,START,TAIL,WIDTH,HIT,MISS,HELPER
from .register_machine import (Arena,code_at,compare,smt,word,sign,disjunction,inv,
                               conjunction,mismatches,summary,walk)
from .root_flow import require


OPS={"plus":bytes.fromhex("0401"),"step":bytes.fromhex("fec0"),"minus":bytes.fromhex("2cff")}
KEYS=tuple(OPS)
MASK=(1<<64)-1
END=TAIL+13
RELAY=b"\x75\x06\x48\x05\x00\x01\x00\x00\xe9"+pack("<i",HELPER-END)
PARENT=prior.TARGETS["Z8"][1]


def fixture(z8,name):
    require(build.digest(z8)==PARENT and name in OPS,"wrong fixture")
    before=OPS[name]+bytes.fromhex("7e19 4839c1 75f1")
    require(len(before)==MISS-SHORT and len(RELAY)==END-TAIL,"length")
    return z8[:SHORT]+before+z8[MISS:TAIL]+RELAY+z8[END:]


def wrong_size(z8):
    """A small compare that preserves the key sequence on a concrete failing input."""
    raw=prior.fixture(z8,"P4")
    return raw[:SHORT]+bytes.fromhex("48ffc0 38c1 7ff3 4839c1 7511")+raw[prior.BYPASS:]


class Cursor(Frame):
    def copy(self):
        return Cursor(dict(self.gpr),dict(self.flags),self.shift)

    def condition(self,op):
        if op=="jle":
            return disjunction(self.flags["zf"],inv(super().condition("jge")))
        return super().condition(op)

    def execute(self,arena,op):
        if op.address!=SHORT:
            return super().execute(arena,op)
        require(bytes(op.bytes) in OPS.values(),"unexpected low-byte operation")
        p=self.gpr["rax"]
        byte=smt.extract(p,8)
        one=word(1,8)
        # The used predicates are exactly the signed sum's sign, overflow and zero.
        # SUB al,-1 has the same three bits. INC does not update the carry bit.
        q=f"(bvadd {byte} {one})"
        self.gpr["rax"]=arena.bind(f"(concat ((_ extract 63 8) {p}) {q})")
        self.flags=dict(zf=f"(= {q} {word(0,8)})",sf=sign(q,8),of=f"(= {byte} {word(127,8)})")
        self.shift=None


def prove(blob,negative=False):
    """Prove the transfer to the unchanged grouped body or the exact next key PC."""
    ops=code_at(blob,(HEAD,MISS),(TAIL,END))
    require(bytes(ops[HEAD].bytes)==bytes.fromhex("66391c42") and ops[TAIL].mnemonic=="jne" and
            ops[END-5].operands[0].imm==HELPER,"entry or destination")
    with Arena() as a:
        a.defs.append("(declare-const fetched (_ BitVec 16))")
        incoming=Cursor(Frame.entry().gpr,compare("fetched",smt.extract("rbx",16),16))
        hit=incoming.flags["zf"]
        p="rax"
        q=add(p,word(1))
        more=f"(distinct {q} rcx)"
        forward=sign(smt.extract(p,8),8)
        final=Frame.entry().gpr|dict(rax=q)
        direct=Cursor(final,compare("rcx",q))
        equal=Cursor(Frame.entry().gpr,compare(word(0),word(0)))
        targets={HIT:(hit,equal),HEAD:(conjunction(inv(hit),inv(forward),more),direct),
                 MISS:(conjunction(inv(hit),inv(forward),inv(more)),direct),
                 HELPER:(conjunction(inv(hit),forward),Cursor(final,{}))}
        routes=walk(a,ops,HEAD+4,set(targets),incoming)
        require({pc for r in routes for pc in r.trace}==ops.keys()-{HEAD},"coverage")
        a.check("cursor",mismatches(routes,targets),"sat" if negative else "unsat")
        # The prior proof treats exhaustion in the gate itself. Here, entry
        # with p==end is legal and must reach MISS without a data access.
        helper=code_at(blob,(HELPER,HELPER+WIDTH))
        stops={pc for pc,op in helper.items() if prior.paths.memory(op)}|{HEAD,HIT,MISS}
        reached=walk(a,helper,HELPER,stops,Frame(Frame.entry().gpr,{}))
        expected={stop:("false",Frame(Frame.entry().gpr,{})) for stop in stops}
        expected[MISS]=("true",Frame(Frame.entry().gpr,compare("rcx","rax")))
        a.check("exhausted",conjunction("(= rax rcx)",mismatches(reached,expected)))
        return dict(queries=a.answers,gate=summary(routes),empty=summary(reached))


def exercise(raw,candidate):
    left,right=cases.guest(raw),cases.guest(candidate)
    stats=dict(full=0,failed=0,changed=0)
    for n in (1,2,63,126,127,128,129,130,255,256,257,297,298,337,513,1024,2049):
        for p in (0,126,127,128,254,255,256,1<<63,MASK-3):
            for count in (0,n//2,n-1,n):
                content=cases.OTHER*n
                if count<n:
                    content=content[:2*count]+cases.EQUAL+content[2*count+2:]
                a,b=[prior.cpu(g,blocks.END-2*n,p,n,content) for g in (left,right)]
                require(a==b and a[0]==prior.RETURN,"normal outcome",n,p,count)
                stats["full"]+=1
            for tail in (0,1):
                mark=blocks.END-2*n-tail
                content=(cases.OTHER*(n+1))[:2*n+tail]
                a,b=[prior.cpu(g,mark,p,n+17,content) for g in (left,right)]
                require(a==b and a[0] is None,"page fault",n,p,tail)
                stats["failed"]+=1
    for pos in (126,127,128,129,130,254,255,256,257,295):
        for addr in (cases.BASE,cases.BASE+4095,blocks.END-600):
            for erase in (False,True):
                text=cases.OTHER*pos+(cases.EQUAL if erase else cases.OTHER)+cases.OTHER*(296-pos)
                updates={pos:[(pos,cases.OTHER if erase else cases.EQUAL)]}
                a,b=[cases.observe(g,addr,text,0,297,publish=updates) for g in
                     (cases.guest(raw),cases.guest(candidate))]
                require(a==b and a[-1]==[pos],"mid-scan change",pos)
                stats["changed"]+=1
    return stats


def failures(raw,z8):
    wrong=wrong_size(z8)
    # 297 total, 130 accessible. The first grouped prefix ends at index 129.
    # Its last word is still readable. The short comparison at 130 loses flags.
    n=130
    a,b=[prior.cpu(cases.guest(blob),blocks.END-2*n,0,297,cases.OTHER*n) for blob in (raw,wrong)]
    require(a[0] is b[0] is None and a[1]==b[1] and [k for k in a[2] if a[2][k]!=b[2][k]]==["eflags"],
            "expected only saved flags to change")
    result=dict(n=297,readable=n,offset=4096-2*n,flags=[hex(r[2]["eflags"]) for r in (a,b)])
    with TemporaryDirectory() as tmp:
        folder=Path(tmp)
        source=folder/"example.cpp"
        # Only change the test loop and the entry's limit, not signal capture.
        template=native.SOURCE.read_text()
        require(template.count("cursor+count+17")==1,"reference native layout")
        source.write_text(template.replace("cursor+count+17","cursor+297")
                          .replace("count<=4095","count<=130")
                          .replace("if (count>69","if (count!=130) continue;\n        if (count>130"))
        with patch.object(native,"SOURCE",source):
            o,_=native.process(folder/"reference",raw,0)
            q,_=native.process(folder/"wrong",wrong,WIDTH)
        require(len(o)==len(q)==16,"different witness set")
        indices=[]
        for i,(l,r) in enumerate(zip(o,q,strict=True)):
            changed=[j for j,(x,y) in enumerate(zip(l,r,strict=True)) if x!=y]
            if changed:
                indices.append(i)
            require(changed in ([],[16]) and l[15]==HEAD and l[20]==native.END,"unexpected native mismatch")
        require({0,1}<=set(indices) and o[0][16]^q[0][16]==0x881,"missing native counterexample")
        result.update(native_changed=indices,first_native_flags=[hex(s[0][16]) for s in (o,q)],
                      signal_source=build.digest(source.read_bytes()))
    return result


def verify(raw,z8):
    require(build.digest(raw)==ORIGINAL and build.digest(z8)==PARENT,"reference")
    old=prior.paths.prove(z8,WIDTH,8)
    result=dict(stock=ORIGINAL,parent=PARENT,helper=build.digest(z8[HELPER:HELPER+WIDTH]),
                inherited=old["queries"],negative=failures(raw,z8),variants={})
    with TemporaryDirectory() as tmp:
        root=Path(tmp)
        normal,out=native.process(root/"stock",raw,0)
        result.update(stock_faults=out,faults_per_program=len(normal))
        for key in KEYS:
            data=fixture(z8,key)
            require(data[:SHORT]==raw[:SHORT] or data[START:SHORT]==raw[START:SHORT],"prefix")
            require(data[MISS:TAIL]==raw[MISS:TAIL] and data[END:]==z8[END:],"common exits or helper")
            proof=prove(data)
            corrupt=data[:TAIL+4]+bytes([data[TAIL+4]^1])+data[TAIL+5:]
            mistake=prove(corrupt,True)
            rows,actual=native.process(root/key,data,WIDTH)
            require(rows==normal,"native fault context",key)
            print(key,"native",len(rows),flush=True)
            runs=exercise(raw,data)
            result["variants"][key]=dict(predicate=build.digest(data[START:END]),proof=proof,
                changed=mistake["queries"]["cursor"],cases=runs,signals=actual)
    return result


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    for arg in ("stock","z8","receipt"):
        parser.add_argument(arg,type=Path)
    args=parser.parse_args()
    report=verify(args.stock.read_bytes(),args.z8.read_bytes())
    payload=(json.dumps(report,sort_keys=True,indent=1)+"\n").encode()
    with args.receipt.open("xb") as f:
        f.write(payload)
    print(sha256(payload).hexdigest(),report["negative"])
