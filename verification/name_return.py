"""Tie two alternate explicit return sequences to the linked v32c transition."""
from argparse import ArgumentParser
from concurrent.futures import ProcessPoolExecutor,as_completed
from contextlib import ExitStack
import json
from pathlib import Path
from unittest.mock import patch

from patcher import build,name_return as product
from benchmarks import name_offset as offsets
from . import name_stream as base
from .name_stream import paths,stream,DIS,take,require,frames


NAMES="OJCBE"
PROOF=base.PROOF.with_name("proof-name-return.json")
PLAN=base.PLAN.with_name("name-return-plan.zh-CN.md")


def sources():
    files=(base.PROOF,product.SOURCE,Path(product.__file__),Path(__file__),PLAN,Path(offsets.__file__),offsets.SOURCE)
    return base.sources()|{f.name:build.digest(f.read_bytes()) for f in files}


def proof():
    # The slot may contain an arbitrary word before each comparison,
    # even when the previous row was a mismatch.
    p=paths.name_chain_step.FORMULAS+"""
    (declare-const ret (_ BitVec 64))
    (declare-const stale (_ BitVec 64))
    (define-fun saved () (_ BitVec 64) (bvsub caller_sp (_ bv8 64)))
    (define-fun stored () (_ BitVec 64) (bvadd caller_sp #xfffffffffffffff8))
    (define-fun contents ((slot (_ BitVec 64))) (_ BitVec 64)
      (ite (= slot stored) ret stale))
    (define-fun released () (_ BitVec 64) (bvadd stored (_ bv8 64)))
    (define-fun taken () Bool (and (not same) (not (= reread_val (_ bv0 32)))))
    """
    tests=dict(address="(distinct stored saved)",value="(distinct (contents saved) ret)",
               restore="(distinct released caller_sp)",
               next_row="(xor taken (distinct stock_ret (_ bv0 32)))",
               repeated_write="(distinct (bvsub released (_ bv8 64)) saved)",
               changed_word="(distinct stale ret)",
               wrong_width="(distinct ((_ zero_extend 32) ((_ extract 31 0) ret)) ret)",
               lost_branch="(xor taken (not same))")
    result={}
    solver=paths.fixed_predicates.Solver()
    try:
        for name,test in tests.items():
            request=p+"(assert "+test+") (check-sat)"
            answer=solver.run(solver.ctx,request.encode()).decode().strip()
            expected="sat" if name in ("changed_word","wrong_width","lost_branch") else "unsat"
            require(answer==expected,"return formula",name,answer)
            result[name]=answer
    finally:
        solver.close()
    return result


def compare(img,d,control):
    """The only new live instructions move RSP or assign the same private word."""
    ref=product.reference()
    a,b=ref["symbols"],d["symbols"]
    explicit=d["key"]=="E"
    require(d["key"] in product.VERSIONS and b.keys()==a.keys() and d["start"]==ref["start"],
            "entry metadata")
    require(img[base.SITE:paths.HIT]==control[base.SITE:paths.HIT] and
            all(pc==b[k] for k,pc in a.items() if pc<=a["consume"]),"different placement")
    j=a["prime_saved"]
    end=take(DIS,img,j,f"jmp {b['again']:#x}")
    require(end==j+2 and img[d["start"]:j]==control[ref["start"]:j] and
            img[end:b["consume"]]==control[end:a["consume"]],"initial push")
    retire=["test qword ptr [rsp], rax","lea rsp, [rsp + 8]" if explicit else "add rsp, 8"]
    for start,stop in (("consume","remaining"),("unstack","released")):
        require(take(DIS,img,b[start],*retire)==b[stop],"release")
    require(take(DIS,img,b["remaining"],"add r12, 1","cmp rbx, r12",f"je {b['missed']:#x}")==b["load_row"],
            "flag overwrite")
    require(take(DIS,img,b["load_row"],paths.ROW[0])==b["load_len"] and
            take(DIS,img,b["load_len"],*paths.ROW[1:],f"je {b['released']:#x}")==b["load_text"] and
            take(DIS,img,b["load_text"],"mov rdi, qword ptr [r14 + 0x20]")==b["compare"],"fetch")
    pc=take(DIS,img,b["compare"],"mov rsi, qword ptr [rsp + 0x60]")
    put=(["mov qword ptr [rsp - 8], rax","lea rsp, [rsp - 8]"] if explicit else ["push rax"])
    require(take(DIS,img,pc,f"lea rax, [rip - {pc+7-paths.RETURN:#x}]",*put)==b["again"],"new word")
    # BSF, the branch for an empty mask and the two loads retain the same
    # lengths. The backwards branch reaches the new consume address.
    for name in ("vector_key","vector_text","reload_key","reload_text","unstack"):
        require(b[name]-b["again"]==a[name]-a["again"],"new read offsets")
    end=b["unstack"]-2
    require(img[b["again"]:end]==control[a["again"]:a["unstack"]-2] and
            take(DIS,img,end,f"jne {b['consume']:#x}")==b["unstack"],"different mismatch")
    require(take(DIS,img,b["released"],f"jmp {b['clamp']:#x}")==b["missed"] and
            take(DIS,img,b["missed"],f"jmp {paths.MISS:#x}")==d["stop"],"exits")
    require(take(DIS,img,b["clamp"],"mov rax, 0xffffffff80000000","cmp r15, rax")<b["low"],
            "clamp overwrites flags")


def instructions(folder,k,image,d):
    control=(folder/"v32c/stellaris").read_bytes()
    require(build.digest(control)==product.reference()["sha256"],"new reference code")
    prior=(folder/"v31h/stellaris").read_bytes()
    require(build.digest(prior)==stream.basis()["sha256"],"new entry")
    base.core(control,prior,product.reference())
    compare(image,d,control)
    bad=[]
    s=d["symbols"]
    offsets={n:s[n] for n in stream.MARKS}
    offsets.update(readjust=s["remaining"]-1,stack=s["again"]-1,condition=s["unstack"]-2,
                   zero=s["released"]-1,slot=s["compare"]+12)
    for name,pc in offsets.items():
        broken=image[:pc]+bytes([image[pc]^1])+image[pc+1:]
        try:
            compare(broken,d,control)
        except ValueError:
            bad.append(name)
        else:
            raise ValueError("surviving corruption",k,name,hex(pc))
    return dict(control=product.reference()["sha256"],queries=proof(),edges=paths.edges(image,d),negative=bad)


def ranges(image,d):
    s=d["symbols"]
    expected=b"\x50" if d["key"]=="B" else bytes.fromhex("488d6424f8")
    require(image[s["again"]-len(expected):s["again"]]==expected and
            image[s["prime_saved"]-1]==0x50,"push boundaries")
    return [(frames.BEFORE,d["start"],"country"),(d["start"],s["prime_saved"],"caller"),
            (s["prime_saved"],s["remaining"],"leaf"),(s["remaining"],s["again"],"caller"),
            (s["again"],s["released"],"leaf"),(s["released"],d["stop"],"caller")]


def references(image,d):
    code=paths.code_at(image,(base.SITE,paths.HIT),(d["start"],d["stop"]))
    actual=[]
    for pc,op in code.items():
        for a in op.operands:
            if a.type==paths.X86_OP_MEM and a.mem.base==paths.X86_REG_RIP:
                actual.append((pc,op.mnemonic,pc+op.size+a.mem.disp,a.size))
    s=d["symbols"]
    expected=[(s["prime_saved"]-8,"lea",paths.RETURN,8),(s["compare"]+5,"lea",paths.RETURN,8)]
    require(actual[0][1:]==("mov",base.GATE.SLOT,8) and actual[1:]==expected,"RIP operands")
    return actual


def stage(what,k,args):
    with ExitStack() as ctx:
        for module,name,value in ((stream,"VERSIONS",product.VERSIONS),(stream,"SOURCE",product.SOURCE),
                                  (base,"ranges",ranges),(base,"references",references)):
            ctx.enter_context(patch.object(module,name,value))
        if what=="instructions":
            _,image,d=base.executable(args.folder,k)
            return instructions(args.folder,k,image,d)
        return base.stage(what,k,args)

def driver():
    change=base.native.simple.replace
    text=offsets.source()
    text=change(text,"round<4","round<10")
    text=change(text,"step[]={1,181,95,253}","step[]={1,181,95,253,77,193,217,63,119,9}")
    text=change(text,"origin[]={0,173,121,41}","origin[]={0,173,121,41,75,3,211,71,196,133}")
    text=change(text,"    constexpr unsigned cases[]={0,3,10};","")
    text=change(text,"group<(check?tests:3)","group<tests")
    text=change(text,"check?group:cases[(round+group)%3]",
                "check?group:((round&1?tests-1-group:group)+round/2*5)%tests")
    text=change(text,"id==10 ? 8192u : 128u",
                "((id>=5 && id<=10 && id!=7) || (id>=12 && id<=17)) ? 256u : 16u")
    return change(text,"origin[round]+i*step[round]","origin[round]+17*id+i*step[round]")


def audit(args):
    folder=args.folder=args.folder.resolve(strict=True)
    fixture=folder/"fixtures"
    fixture.mkdir(mode=0o700)
    body=driver()
    (fixture/"name_parent.cpp").write_text(body)
    original=args.stock.read_bytes()
    control=(folder/"v32c/stellaris").read_bytes()
    meta=product.reference()
    require(build.digest(control)==meta["sha256"] and build.digest(original)==product.ORIGINAL,"input")
    outputs=dict(sources=sources(),programs={},variants={},driver=build.digest(body.encode()))
    programs=outputs["programs"]
    for k,image in (("O",original),("J",args.base.read_bytes()),("C",control)):
        programs[k]=base.initial.full(fixture/k,original,image,meta,k)
    for key,name in product.VERSIONS.items():
        outputs["variants"][key]=dict(manifest=json.loads((folder/name/"manifest.json").read_bytes()))
    with ProcessPoolExecutor(max_workers=args.jobs) as pool:
        work={pool.submit(stage,s,k,args):(k,s) for k in product.VERSIONS for s in base.inherited.STAGES}
        failed=[]
        for task in as_completed(work):
            k,s=work[task]
            try:
                val=task.result()
            except Exception as ex:
                print("error",k,s,ex,flush=True)
                failed.append(ex)
                continue
            if s=="native":
                programs[k]=val.pop("program")
            outputs["variants"][k][s]=val
            print(k,s,flush=True)
    if failed:
        raise failed[0]
    require(programs["J"]==programs["O"]|dict(image=base.GATE.PREVIOUS) and
            all(v["input"]==programs["O"]["input"] and v["common"]==programs["O"]["common"]
                for v in programs.values()) and len(set(v["executable"] for v in programs.values()))==4,
            "adjusted caller mismatch")
    for k in NAMES:
        offsets.adapters(fixture/k/"parent")
    require(sources()==outputs["sources"],"changed source")
    report=(json.dumps(outputs,indent=1,sort_keys=True)+"\n").encode()
    with (folder/"proof.json").open("xb") as out:
        out.write(report)
    print(build.digest(report))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    cli.add_argument("--base",type=Path,default=Path("../build/static-recompile/candidates/v29cb/stellaris"))
    cli.add_argument("--live",type=Path,default=Path("../build/static-recompile/live"))
    cli.add_argument("--jobs",type=int,default=4,choices=range(1,7))
    audit(cli.parse_args())
