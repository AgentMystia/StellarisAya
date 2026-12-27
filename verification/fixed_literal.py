"""Verify the zero, exact-multiple and direct-sign alternatives for the 81-byte conversion."""
from argparse import ArgumentParser
import json
from pathlib import Path
from struct import unpack
import subprocess
from tempfile import TemporaryDirectory

from . import fixed_coordinate as fixed,fixed_coordinate_native as native,fixed_terms
from .fixed_coordinate import (START,EDIT,STORE,END,MASK,FACTOR,SMALL,DIS,ORIGINAL,build,require,take,
                               closure,serial_vectors)


KEYS="OXZUV"
NEW="ZUV"
LAST=STORE-3-START
PRE=0x3492852-START
PROOF=native.CERTIFICATE
NATIVE=PROOF.with_name("fixed-coordinate-native.json")
HERE=PROOF.parent
TAIL=bytes.fromhex("4869d0")+SMALL.to_bytes(4,"little")+bytes.fromhex("48c1e83f 48c1fa1e 4801c2 4801f2")
ZERO_BRANCH=19
REM_BRANCH=PRE


def segment(raw,key):
    require(key in tuple(KEYS),"version")
    if key in ("O","X"):
        return fixed.segment(raw,key)
    ref=fixed.segment(raw,"O")
    prefix=ref[:PRE]
    tail=TAIL
    if key=="Z":
        prefix=ref[:16]+bytes.fromhex("4889ce 99 4885c0 74")+bytes([LAST-ZERO_BRANCH-6])
        prefix+=bytes.fromhex("49f7e8 48c1ee3f 48c1fa0e 4801d6")+ref[0x3492844-START:PRE]
    elif key=="U":
        prefix+=bytes.fromhex("99 74")+bytes([LAST-REM_BRANCH-3])
    else:
        prefix+=bytes.fromhex("4889c2")
        tail=bytes.fromhex("4869d2")+tail[3:]
    code=prefix+tail+ref[-7:]
    require(len(code)==END-START and code[-10:]==ref[-10:],"wrong join")
    return code


def prove(code,key):
    """Check the guard, its complete skipped state, and the straight-line continuation."""
    require(key in tuple(NEW) and len(code)==END-START,"length")
    require(take(DIS,code,0,"mov rcx, qword ptr [rsi]",f"movabs r8, {FACTOR:#x}",
                 "mov rax, rcx")==16,"first read")
    require(take(DIS,code,LAST,"add rdx, rsi","mov qword ptr [rdi], rdx",
                 "mov rax, rdi","ret")==len(code),"last operation")
    start=EDIT-START
    stop=STORE-START
    branch=None
    if key=="Z":
        require(take(DIS,code,16,"mov rsi, rcx")==ZERO_BRANCH and
                take(DIS,code,ZERO_BRANCH,"cdq","test rax, rax",f"je {LAST:#x}")==ZERO_BRANCH+6,
                "zero condition")
        require(take(DIS,code,ZERO_BRANCH+6,"imul r8")==ZERO_BRANCH+9,"live EDX")
        # CDQ only writes EDX. On the nonzero path signed MUL defines both
        # halves without reading RDX. On the bypass EAX is zero, so the
        # zero-extended high word and both other ADD inputs are zero.
        branch=dict(test="x",taken=dict(rax=0,rdx=0,rsi=0,rcx=0,r8=FACTOR))
        path=code[start:ZERO_BRANCH]+code[ZERO_BRANCH+6:stop]
    elif key=="U":
        regs,flags=fixed_terms.extract(code[start:REM_BRANCH])
        high=("high","x",FACTOR)
        q=("add",("sar",high,14),("shr",high,63))
        raw=(("low",q,-100000),"x")
        expected={k:k for k in fixed_terms.GPRS}|dict(rax=("add",*raw),rcx="x",rdx=high,
                                                       rsi=("shl",q,15),r8=FACTOR)
        require(regs==expected and flags==raw,"condition does not test the exact remainder")
        require(take(DIS,code,REM_BRANCH,"cdq",f"je {LAST:#x}")==REM_BRANCH+3,"remainder condition")
        require(take(DIS,code,REM_BRANCH+3,f"imul rdx, rax, {SMALL:#x}")==REM_BRANCH+10,"live EDX")
        # CDQ leaves the preceding ADD's ZF intact. r=0 also implies
        # sign(r)=0. All other state above is independent of this shortcut.
        branch=dict(test="r",taken=dict(rax=0,rdx=0,rsi="q<<15",rcx="x",r8=FACTOR))
        path=code[start:REM_BRANCH]+code[REM_BRANCH+3:stop]
    else:
        require(take(DIS,code,PRE,"mov rdx, rax",f"imul rdx, rdx, {SMALL:#x}")==PRE+10,"sign copy")
        path=code[start:stop]
    terms=fixed_terms.certificate(path,FACTOR,SMALL)
    ops=list(DIS.disasm(code,0))
    jump=[o for o in ops if o.mnemonic.startswith("j")]
    require(len(jump)==int(branch is not None) and all(o.operands[0].imm==LAST for o in jump),"guard")
    if jump:
        branch["steps"]=sum(o.address<=jump[0].address or o.address>=LAST for o in ops)
    return dict(digest=build.digest(code),steps=len(ops),guard=branch,terms=terms)


def mutants(code,key):
    if key=="Z":
        # Ignore high input bits. 2^32 unexpectedly bypasses all arithmetic.
        i=ZERO_BRANCH+1
        return [("word",1<<32,code[:i]+bytes.fromhex("90 85c0")+code[i+3:])]
    if key=="U":
        i=REM_BRANCH
        swapped=code[:i-7]+code[i-3:i]+code[i-7:i-3]+code[i:]
        return [("stale",7,swapped),("high",-100000,code[:i]+b"\x90"+code[i+1:])]
    swap=code[:PRE]+bytes.fromhex("4887c2")+code[PRE+3:]
    return [("negative_multiple",-100000,swap),fixed.mutants(code,"X")[-1]]


def single(folder,code,x):
    meta=native.assemble(folder,code,native.SOURCE.read_bytes(),flags=[f"-DOBSERVE_ONE={x}"])
    row=unpack("<26Q",subprocess.check_output(["./probe"],cwd=folder))
    return row,meta["program"]


def controls(work,old,code,key):
    result={}
    for case,x,bad in mutants(code,key):
        try:
            prove(bad,key)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted mutation")
        expected=fixed.values(x)
        faulty=fixed.view(bad,x)
        require(fixed.view(code,x)==fixed.view(old,x)==expected,"normal controls")
        diff={r:[expected[r],v] for r,v in faulty.items() if v!=expected[r]}
        require((set(diff)=={"eflags"} if case=="order" else "rdx" in diff),"missing witness",case)
        before,_=single(work/(case+"O"),old,x)
        value,_=single(work/(case+"good"),code,x)
        actual,program=single(work/(case+"bad"),bad,x)
        native.check(before,(x,0x202,2,5))
        require(value==before and actual[:4]==before[:4],"single-case identity")
        delta={}
        for k,a,b in zip(native.REGS,before[4:],actual[4:],strict=True):
            if a!=b:
                if k=="eflags":
                    require((a^b)&~0x8d5==0,"unrelated flags")
                    a,b=a&0x8d5,b&0x8d5
                delta[k]=[a,b]
        require(delta==diff,"native evidence",case,delta,diff)
        result[case]=dict(x=x,actual=diff,program=program)
    return result


def audit(raw):
    require(__debug__ and build.digest(raw)==ORIGINAL,"wrong target")
    cert=json.loads(PROOF.read_bytes())
    previous=json.loads(NATIVE.read_bytes())
    require(cert["arithmetic"]==fixed.theorem() and previous["proof"]==build.digest(PROOF.read_bytes())
            and previous["source"]==build.digest(native.SOURCE.read_bytes()),"arithmetic receipt")
    stock=segment(raw,"O")
    report=dict(arithmetic=previous["proof"],observations=build.digest(NATIVE.read_bytes()),
                checks=previous["checks"],programs={})
    with TemporaryDirectory() as tmp:
        folder=Path(tmp)
        for k in KEYS:
            code=segment(raw,k)
            require(code[:3]==stock[:3] and code[-7:]==stock[-7:],"moved input or output")
            if k in NEW:
                data=prove(code,k)
                data["mutants"]=controls(folder,stock,code,k)
                image=raw[:START]+code+raw[END:]
                guard=dict(coordinate=("fixed",START,STORE,0,0))
                contacts=dict(frame=closure.frames(image,fixed.SITES),
                              incoming=serial_vectors.incoming(image,{},other=guard),
                              references=closure.data_references(image,guard))
                require(contacts["incoming"]==cert["programs"]["O"]["incoming"] and
                        contacts["references"]["actual_rip_operands"]==0,"new reference")
                data["closure"]=contacts
            else:
                data=fixed.validate(code,k)
                require(data.items()<=cert["programs"][k].items(),"unknown control image")
            dst=folder/k
            binary=native.assemble(dst,code,native.SOURCE.read_bytes())
            require(binary["outside"]==previous["outside"],"different harness")
            if k not in NEW:
                require(binary["program"]==previous["programs"][k],"different baseline")
            output=subprocess.check_output(["./probe"],cwd=dst)
            require(native.analyze(output)==previous["checks"],"native results",k)
            if k=="O":
                reference=output
            require(reference==output,"different signal observation",k)
            report["programs"][k]=data|dict(binary=binary["program"])
            print(k,data.get("guard"),list(data.get("mutants",{})),flush=True)
    return report


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("stock",type=Path)
    parser.add_argument("out",type=Path)
    args=parser.parse_args()
    result=audit(args.stock.read_bytes())
    with args.out.open("x") as f:
        print(json.dumps(result,sort_keys=True,indent=1),file=f)
