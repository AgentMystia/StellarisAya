"""Compose the verified entry and comparison bodies, and check both return paths."""
from argparse import ArgumentParser
from concurrent.futures import ProcessPoolExecutor,as_completed
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from patcher import build,name_stream as stream,ORIGINAL
from . import name_entry as inherited,name_entry_native as initial,name_entry_path as paths
from . import name_frames as frames,name_stream_native as native
from .root_flow import require,take
from .register_machine import DIS


GATE=stream.gate
SITE=stream.early.SITE
ROOT=inherited.ROOT
PLAN=inherited.PLAN.with_name("name-stream-plan.zh-CN.md")
PROOF=ROOT/"evidence/proof-name-stream.json"
NAMES="OJHCU"


def sources():
    files=(PLAN,stream.VERIFY,stream.SOURCE,Path(__file__),Path(native.__file__),Path(stream.__file__))
    return inherited.evidence()|{f.name:build.digest(f.read_bytes()) for f in files}


def executable(folder,k):
    p=folder/stream.VERSIONS[k]
    image=(p/"stellaris").read_bytes()
    d=json.loads((p/"manifest.json").read_bytes())
    original=stream.basis()
    require(d["original"]==ORIGINAL and d["parent"]==GATE.PREVIOUS and d["key"]==k and
            d["first"]==original["sha256"] and d["version"]==p.name and d["sha256"]==build.digest(image) and
            d["source"]==build.digest(stream.SOURCE.read_bytes()) and d["start"]==stream.early.START and
            d["size"]==len(image) and d["comparison"]==original["comparison"] and
            d["code"]==build.digest(image[d["start"]:d["stop"]]) and
            d["site"]==build.digest(image[SITE:paths.HIT])==original["site"],"image identity")
    return p,image,d


def core(image,old,d):
    """Use only the unchanged H prefix. Neither new exit retests the result."""
    s=d["symbols"]
    ref=stream.basis()
    c=d["key"]=="C"
    require(s["entry"]==ref["start"] and d["start"]==s["entry"] and s["clamp"]==ref["symbols"]["clamp"]
            and s["slow"]==ref["symbols"]["slow"] and old[SITE:paths.HIT]==image[SITE:paths.HIT] and
            old[d["start"]:s["slow"]-1]==image[d["start"]:s["slow"]-1],"changed precondition")
    for label in ("first_row","first_len","first_text","gate","sig","selection","low","splice"):
        require(s[label]==ref["symbols"][label],"prefix location")
    require(take(DIS,image,s["slow"]-2,f"jmp {s['prime']:#x}")==s["slow"] and
            take(DIS,image,s["slow"],"test rdx, rdx","jmp 0x107621c")==s["prime"],"first operand")
    def load(pc):
        return take(DIS,image,pc,"mov rsi, qword ptr [rsp + 0x60]")
    def save(pc):
        return take(DIS,image,pc,f"lea rax, [rip - {pc+7-paths.RETURN:#x}]","push rax")
    require(save(load(s["prime"]))==s["prime_saved"],"first return")
    pc=take(DIS,image,s["prime_saved"],f"jmp {s['again']:#x}")
    require(image[pc:s["consume"]]==b"\xcc"*(s["consume"]-pc) and s["consume"]%32==0,"alignment")
    retire=(["test qword ptr [rsp], rax"] if c else [])+["lea rsp, [rsp + 8]"]
    require(take(DIS,image,s["consume"],*retire)==s["remaining"] and
            take(DIS,image,s["remaining"],"add r12, 1","cmp rbx, r12",f"je {s['missed']:#x}")==s["load_row"],
            "loop end")
    require(take(DIS,image,s["load_row"],paths.ROW[0])==s["load_len"] and
            take(DIS,image,s["load_len"],*paths.ROW[1:],f"je {s['released']:#x}")==s["load_text"] and
            take(DIS,image,s["load_text"],"mov rdi, qword ptr [r14 + 0x20]")==s["compare"],"row")
    pc=load(s["compare"])
    require((save(pc) if c else take(DIS,image,pc,"lea rsp, [rsp - 8]"))==s["again"],"later return")
    start=s["again"]
    require(image[start:start+31]==GATE.reference()[10:41] and
            s["vector_key"]==start+14 and s["vector_text"]==start+20,"different short mask")
    require(take(DIS,image,start+31,"test eax, eax",f"je {s['unstack']:#x}","bsf eax, eax")==s["reload_key"] and
            take(DIS,image,s["reload_key"],"movzx ecx, byte ptr [rsi + rax]")==s["reload_text"] and
            take(DIS,image,s["reload_text"],"movzx eax, byte ptr [rdi + rax]","sub eax, ecx",
                 f"jne {s['consume']:#x}")==s["unstack"],"changed comparison")
    require(take(DIS,image,s["unstack"],*retire)==s["released"] and
            take(DIS,image,s["released"],f"jmp {s['clamp']:#x}")==s["missed"] and
            take(DIS,image,s["missed"],f"jmp {paths.MISS:#x}")==d["stop"],"return")
    return (d["stop"]-s["consume"],s["prime"]-d["start"])


def checked(stock,old,image,d):
    s=d["symbols"]
    extent=core(image,old,d)
    negatives=[]
    for label in ("entry","prime","prime_saved","consume","remaining","load_row","load_len","load_text",
                  "compare","again","vector_key","vector_text","reload_key","reload_text","unstack","released",
                  "missed"):
        pc=s[label]
        bad=image[:pc]+bytes([image[pc]^1])+image[pc+1:]
        try:
            core(bad,old,d)
        except ValueError:
            negatives.append(label)
        else:
            raise ValueError("changed stream accepted",label)
    earlier=json.loads(stream.VERIFY.read_bytes())["variants"]["H"]
    lemma=paths.inspect(stock,old,earlier["manifest"])
    require(lemma==earlier["instructions"]["induction"],"different entry baseline")
    return dict(negative=negatives,extent=extent,proof=lemma,transfers=paths.edges(image,d))


def ranges(image,d):
    s=d["symbols"]
    require(image[s["prime_saved"]-1]==0x50 and
            all(image[s[i]-5:s[i]]==bytes.fromhex("488d642408") for i in ("remaining","released")),
            "frame changes")
    return [(frames.BEFORE,d["start"],"country"),(d["start"],s["prime_saved"],"caller"),
            (s["prime_saved"],s["remaining"],"leaf"),(s["remaining"],s["again"],"caller"),
            (s["again"],s["released"],"leaf"),(s["released"],d["stop"],"caller")]


def references(image,d):
    code=paths.code_at(image,(SITE,paths.HIT),(d["start"],d["stop"]))
    actual=[]
    for pc,op in code.items():
        for a in op.operands:
            if a.type==paths.X86_OP_MEM and a.mem.base==paths.X86_REG_RIP:
                actual.append((pc,op.mnemonic,pc+op.size+a.mem.disp,a.size))
    s=d["symbols"]
    expected=[(s["prime_saved"]-8,"lea",paths.RETURN,8)]
    if d["key"]=="C":
        expected.append((s["again"]-8,"lea",paths.RETURN,8))
    require(actual[0][1:]==("mov",GATE.SLOT,8) and actual[1:]==expected,"RIP addresses")
    return actual


def stage(what,k,args):
    path,image,d=executable(args.folder,k)
    prev=(args.folder/"v31h/stellaris").read_bytes()
    stock=args.stock.read_bytes()
    require(build.digest(prev)==stream.basis()["sha256"] and build.digest(stock)==ORIGINAL,"inputs")
    if what=="instructions":
        return checked(stock,prev,image,d)
    if what=="access":
        # Same ordinary input contract as H. Dispatch is at the start, not
        # the missed-sixteenth-row exit. Stop before any repeated action.
        return paths.replay(stock,image,d|dict(key="H"))
    if what=="native":
        with TemporaryDirectory(dir=args.folder) as tmp:
            events=native.signals(Path(tmp)/"cases",stock,image,d)
        program=initial.full(args.folder/"fixtures"/k,stock,image,d,k)
        return dict(events=events,program=program)
    with patch.object(inherited,"load",executable),patch.object(inherited,"ranges",ranges),\
            patch.object(paths,"added_references",references):
        return inherited.part(what,k,args)


def audit(args):
    folder=args.folder=args.folder.resolve(strict=True)
    if args.only:
        print(json.dumps(stage(args.only,args.key,args),indent=1,sort_keys=True))
        return
    here=folder/"fixtures"
    here.mkdir(mode=0o700)
    text=native.driver()
    (here/"name_parent.cpp").write_text(text)
    result=dict(sources=sources(),original=ORIGINAL,parent=GATE.PREVIOUS,programs={},variants={},
                workload=build.digest(text.encode()))
    stock=args.stock.read_bytes()
    prev=(folder/"v31h/stellaris").read_bytes()
    for k in stream.VERSIONS:
        _,_,d=executable(folder,k)
        result["variants"][k]=dict(manifest=d)
        if k=="C":
            for ref,base,m in (("O",stock,d),("J",args.base.read_bytes(),d),("H",prev,stream.basis())):
                result["programs"][ref]=initial.full(here/ref,stock,base,m,ref)
    with ProcessPoolExecutor(max_workers=args.jobs) as pool:
        tasks={pool.submit(stage,j,k,args):(k,j) for k in stream.VERSIONS for j in inherited.STAGES}
        bad=[]
        for job in as_completed(tasks):
            k,j=tasks[job]
            try:
                v=job.result()
            except Exception as exc:
                print("error",k,j,exc,flush=True)
                bad.append(exc)
                continue
            if j=="native":
                result["programs"][k]=v.pop("program")
            result["variants"][k][j]=v
            print(k,j,flush=True)
    if bad:
        raise bad[0]
    p=result["programs"]
    require(p["J"]==p["O"]|dict(image=GATE.PREVIOUS) and
            all(x["common"]==p["O"]["common"] and x["input"]==p["O"]["input"] for x in p.values()) and
            len({q["executable"] for q in p.values()})==4 and result["sources"]==sources(),"fixture change")
    payload=(json.dumps(result,indent=1,sort_keys=True)+"\n").encode()
    with (folder/"proof.json").open("xb") as out:
        out.write(payload)
    print(build.digest(payload))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    cli.add_argument("--base",type=Path,default=Path("../build/static-recompile/candidates/v29cb/stellaris"))
    cli.add_argument("--live",type=Path,default=Path("../build/static-recompile/live"))
    cli.add_argument("--jobs",type=int,choices=range(1,7),default=4)
    cli.add_argument("--key",choices=stream.VERSIONS,default="C")
    cli.add_argument("--only",choices=inherited.STAGES)
    audit(cli.parse_args())
