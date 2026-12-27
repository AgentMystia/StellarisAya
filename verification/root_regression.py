"""Replay isolated, register-only movement regions on the actual linked code.

This quick check rejects inputs and uncovered edits conservatively. It never
executes the proposed image as a process or turns sample evidence into a proof.
"""
from argparse import ArgumentParser
from collections import Counter
from pathlib import Path
from time import monotonic_ns
import json

import capstone as cs
from capstone import x86_const as xc
import unicorn as uc
from unicorn import x86_const as x

from benchmarks.trig_routes import SITES
from . import blocks,root_examples as examples
from .change_scope import require,sha
from .motion_replay import XMM
from .stock_closure import canonical,ORIGINAL,PRODUCT
from .stock_layout import ROOT,ROOT_ALIGNMENT

LO,HI=ROOT[0],ROOT_ALIGNMENT[0]
SLOTS=tuple(blocks.REG.values())+XMM+(x.UC_X86_REG_MXCSR,)
NAMES=tuple(blocks.REG)+tuple(f"xmm{i}"for i in range(16))+("mxcsr",)
B=blocks.B
KINDS="abce"
ALLOWED=set(("add adc inc sub cmp and or xor mov lea shl shr sar bsr cqo idiv imul mul div "
             "je jne jg jl jge jle jb ja jae jbe jno jmp").split())


def graph(image):
    decoder=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    decoder.detail=True
    decoded={}
    for site in KINDS:
        spec=SITES[site]
        todo=[spec[1]]
        seen=set()
        while todo:
            pc=todo.pop()
            if pc in seen or pc==spec[-1]:
                continue
            require(0x1c2b850<=pc<0x1c2d38c or LO<=pc<HI,"edge outside arithmetic")
            seen.add(pc)
            op=next(decoder.disasm(image[pc:pc+15],pc,count=1),None)
            require(op and op.mnemonic in ALLOWED and not any(op.prefix),"unexpected instruction")
            require(all(arg.type in (xc.X86_OP_REG,xc.X86_OP_IMM)
                        or (arg.type==xc.X86_OP_MEM and op.mnemonic=="lea") for arg in op.operands),
                    "unexpected data access")
            require(not {"spl","sp","esp","rsp"} & {op.reg_name(r)for r in op.regs_access()[1]},
                    "unexpected stack change")
            branch=None
            if op.group(cs.CS_GRP_JUMP):
                require(len(op.operands)==1 and op.operands[0].type==xc.X86_OP_IMM,"indirect transfer")
                branch=op.operands[0].imm
                todo.append(branch)
            if op.mnemonic!="jmp":
                todo.append(pc+op.size)
            row=(op.size,branch,op.mnemonic=="jmp")
            require(decoded.setdefault(pc,row)==row,"changed instruction")
    points=sorted(decoded)
    require(all(a+decoded[a][0]<=b for a,b in zip(points,points[1:])),"split instruction")
    return decoded


def changes(parent,current,original,new):
    require(len(parent)==len(current) and parent[:LO]==current[:LO] and parent[HI:]==current[HI:],
            "outside movement helpers")
    require(original==new,"new instruction layout")
    changed={i for i in range(LO,HI) if parent[i]!=current[i]}
    entries=[]
    for pc,(size,*_) in new.items():
        span=set(range(pc,pc+size))
        if not changed.isdisjoint(span):
            entries.append(pc)
            changed-=span
    require(not changed,"edit in unused bytes")
    return sorted(entries)


def flat(state):
    gpr,simd,csr=state
    require(len(gpr)==18 and len(simd)==16 and 0<=csr<65536,"wrong register set")
    return (*gpr,*simd,csr)


def index(rows):
    unique={}
    order=[]
    for i,row in enumerate(rows):
        w,n,key,r,first,last=row
        spec=SITES[key]
        before,after=flat(first),flat(last)
        require(key in KINDS and before[16]==B+spec[1] and after[16]==B+spec[-1] and
                before[NAMES.index(spec[0])]==r,"invalid entry")
        pos=(key,before)
        slot=unique.setdefault(pos,(i,after,len(unique)))
        require(slot[1]==after,"contradictory stock replay")
        order.append(slot[2])
    return unique,sha(canonical(order))


class Guest:
    """Execute only the decoded CFG. Missing bytes trap. No data pages."""
    def __init__(self,image,code,watched=()):
        u=self.u=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_64)
        pages={a&-4096 for pc,row in code.items()for a in (pc,pc+row[0]-1)}
        for page in pages:
            u.mem_map(B+page,4096,uc.UC_PROT_EXEC|uc.UC_PROT_READ)
            u.mem_write(B+page,b"\xcc"*4096)
        for pc,row in code.items():
            u.mem_write(B+pc,image[pc:pc+row[0]])
        self.hits=Counter()
        u.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self.unexpected)
        for pc in watched:
            u.hook_add(uc.UC_HOOK_CODE,self.at,begin=B+pc,end=B+pc)

    def at(self,u,pc,size,_):
        self.hits[pc-B]+=1

    def unexpected(self,*args):
        raise ValueError("arithmetic accessed memory")

    def run(self,key,before):
        # Mixed GPR and XMM batch writes in the local Unicorn binding lose
        # part of the input. Require round-trip equality *before* execution.
        for slot,value in zip(SLOTS,before,strict=True):
            self.u.reg_write(slot,value)
        require(self.u.reg_read_batch(SLOTS)==before,"guest did not receive stock state")
        end=B+SITES[key][-1]
        self.u.emu_start(before[16],end,count=16384)
        out=self.u.reg_read_batch(SLOTS)
        require(out[16]==end,"missed exit or exceeded step bound")
        return out


def verify(image,code,unique,edits=()):
    guest=Guest(image,code,edits)
    count=Counter()
    first=None
    for (site,entry),(idx,expected,group) in unique.items():
        count[site]+=1
        try:
            result=guest.run(site,entry)
        except (ValueError,uc.UcError) as problem:
            first=dict(site=site,ordinal=idx,error=str(problem))
            break
        if result!=expected:
            first=dict(site=site,ordinal=idx,
                       fields=[reg for reg,a,b in zip(NAMES,result,expected,strict=True) if a!=b])
            break
    missing=[hex(pc)for pc in edits if not guest.hits.get(pc)]
    return dict(image=sha(image),decoded=len(code),ran=dict(count),
                edited={hex(pc):guest.hits.get(pc,0) for pc in edits},unobserved=missing,
                difference=first,complete=first is None and not missing)


def trial(parent,code,image,items):
    new=graph(image)
    edits=changes(parent,image,code,new)
    return verify(image,new,items,edits)


def exercise(product,code,items):
    variants={
        "shift":(0x3829683,"48c1ee1f","48c1ee20"),
        "terminal":(0x3829732,"bb33f304b5","bb32f304b5"),
        "outside":(0,"7f","7e"),
        "load":(LO,"4889fa","488b17"),
        "same":(LO,"4889fa","488bd7"),
        "unseen":(0x3829697,"4889ce","488bf1"),
    }
    tests={}
    for label,(pc,old,new) in variants.items():
        data=bytearray(product)
        stop=pc+len(old)//2
        require(data[pc:stop].hex()==old and len(old)==len(new),"different control location")
        data[pc:stop]=bytes.fromhex(new)
        try:
            tested=trial(product,code,bytes(data),items)
        except ValueError as ex:
            expect={"outside":"outside movement helpers","load":"unexpected data access"}
            require(str(ex)==expect.get(label),"unrelated rejection")
            tests[label]=dict(rejected=str(ex))
            continue
        tests[label]=tested
        if label=="same":
            require(tested["complete"],"equivalent program rejected")
        elif label=="unseen":
            require(tested["unobserved"]==[hex(pc)] and tested["difference"] is None and
                    not tested["complete"],"uncovered edit inherited")
        else:
            require(label in ("shift","terminal") and tested["difference"] and
                    tested["edited"][hex(pc)]>0,"mutant not distinguished")
    return tests


def controls(parent,code,unique,evidence,runs,expected):
    tests=exercise(parent,code,unique)
    (key,input_state),(i,final,j)=next(iter(unique.items()))
    changed=(final[0]^1,*final[1:])
    wrong=verify(parent,code,{(key,input_state):(i,changed,j)})
    require(wrong["difference"]==dict(site=key,ordinal=i,fields=["rax"]),"lost exit field")
    tests["bad_output"]=wrong["difference"]
    swapped=evidence["states"].copy()
    swapped[0],swapped[1]=swapped[1],swapped[0]
    try:
        examples.read(canonical(evidence|dict(states=swapped)),expected,runs)
    except ValueError as e:
        require(str(e)=="untrusted private corpus","unrelated order rejection")
        tests["history"]=str(e)
    else:
        raise ValueError("changed history accepted")
    return tests


def check(stock,product,evidence):
    require(sha(stock)==ORIGINAL and sha(product)==PRODUCT,"wrong images")
    unique,projection=index(evidence["states"])
    baseline=verify(stock,graph(stock),unique)
    require(baseline["complete"],"original state not reproduced")
    code=graph(product)
    run=trial(product,code,product,unique)
    require(run["complete"] and run["ran"]==baseline["ran"],"product state not reproduced")
    return (dict(roots=evidence["counts"],inputs=len(evidence["states"]),distinct=len(unique),
                 ordering=projection,stock=baseline,product=run),code,unique)


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("stock",type=Path)
    p.add_argument("product",type=Path)
    p.add_argument("corpus",type=Path)
    p.add_argument("candidate",type=Path,nargs="*")
    p.add_argument("--runs",required=True,type=Path)
    p.add_argument("--expect",required=True,help="trusted private corpus SHA-256")
    p.add_argument("--exercise",action="store_true")
    args=p.parse_args()
    t0=monotonic_ns()
    stock,product=[path.read_bytes()for path in (args.stock,args.product)]
    evidence=examples.read(args.corpus.read_bytes(),args.expect,args.runs)
    t1=monotonic_ns()
    result,code,unique=check(stock,product,evidence)
    t2=monotonic_ns()
    trials=[]
    for path in args.candidate:
        image=path.read_bytes()
        try:
            trials.append(trial(product,code,image,unique))
        except ValueError as problem:
            trials.append(dict(image=sha(image),complete=False,rejected=str(problem)))
    negatives=controls(product,code,unique,evidence,args.runs,args.expect) if args.exercise else None
    t3=monotonic_ns()
    times=dict(preparation=t1-t0,stock_and_linked=t2-t1,experiments=t3-t2)
    print(json.dumps(dict(summary=result,pin=args.expect,trials=trials,controls=negatives,timings_ns=times,
                          scope="isolated observed entries only"),sort_keys=True,indent=1))
    return 0 if all(item["complete"] for item in trials) else 2


if __name__=="__main__":
    raise SystemExit(main())
