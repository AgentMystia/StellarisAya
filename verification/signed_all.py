"""Ra. Three proven signed retry targets at a common CFA in the final RX page."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from random import Random
from struct import pack
from tempfile import TemporaryDirectory

from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile
import unicorn as uc

from benchmarks import compact_roots as bench, piecewise_roots as trial
from patcher import ORIGINAL, build, composed, direct_root as baseline, signed_all as candidate, unwind
from . import blocks, bridge_layout as layout, bridge_roots as bridge, direct_root as parent
from . import guarded_layout, guarded_roots as prior, inplace_closure, mutation_refinement_roots as roots
from . import quadratic_roots as q, root_dispatch as both, root_dispatch_cb as base
from . import signed_retry as signed, split_paths, split_roots as shared
from .root_flow import LOOPS, START, END, require, take


NEW=("root_a","root_c")
ORIGIN=dict(root_a=0x1c2c72c,root_b=signed.HOT,root_c=0x1c2cca2)
RETRY=dict(root_a=0x3829a60,root_b=signed.RETRY,root_c=0x3829a80)
COLD=dict(root_a=0x3829793,root_b=signed.COLD,root_c=0x3829a22)
APPEND=signed.RETRY+signed.LENGTH


class Profile(parent.Profile):
    @staticmethod
    def specification(site):
        spec=parent.Profile.specification(site)
        if site=="root_c":
            for key in NEW:
                label=key[-1]
                spec["pad_"+label]=["nop"]*5
                spec["retry_"+label]=["mov rsi, rdx",f"mov rax, {LOOPS[key][0]}","cqo",
                                      "idiv rsi","add rax, rsi","mov rdx, rax","sar rdx, 1",
                                      "jg @retry_"+label,f"jmp {COLD[key]:#x}"]
        return spec

    @staticmethod
    def cuts(body):
        start=body[0].address
        if start==build.CODE+640:
            require(body[-23].address==RETRY["root_a"] and body[-9].address==RETRY["root_c"],
                    "additional retry positions")
            result=parent.Profile.cuts(body[:-28])
            result["signed_retry"]=RETRY["root_c"]
            return result
        result=parent.Profile.cuts(body)
        if start==build.CODE:
            result["signed_retry"]=RETRY["root_a"]
        return result

    @staticmethod
    def gates(image,site,positions):
        if site not in NEW:
            return parent.Profile.gates(image,site,positions)
        require(positions["cold"]==COLD[site],"different nonpositive continuation")
        checker=guarded_layout.gates if site=="root_a" else both.Profile.gates
        edges=checker(image,site,positions,retry=RETRY[site])
        return edges | {ORIGIN[site]:RETRY[site],RETRY[site]+22:COLD[site]}


def projection(raw,previous,image,details):
    """Reconstruct each extra loop from Rd's corresponding register operands."""
    position=build.RX_START
    for site in NEW:
        hot=ORIGIN[site]
        wide=LOOPS[site][3]
        take(layout.DIS,previous,hot,"mov rsi, rdx",f"jmp {wide:#x}")
        require(position<=hot and image[position:hot]==previous[position:hot] and
                image[hot:hot+5]==b"\xe9"+pack("<i",RETRY[site]-hot-5),"in-place change",site)
        position=hot+5
    require(image[position:APPEND]==previous[position:APPEND],"changed old helpers")
    extra=bytearray()
    targets={}
    for site,(_,_,_,wide,*_) in LOOPS.items():
        row=details[site]
        cold=COLD[site]
        hot=ORIGIN[site]
        retry=RETRY[site]
        branch=wide+(17 if site=="root_a" else 23)
        require(row["signed_retry"]==retry and row["positions"]["cold"]==cold and retry%32==0,
                "retry identity",site)
        targets.update({hot:retry,retry+20:retry,branch:cold,retry+22:cold})
        if site in NEW:
            extra.extend(b"\x90"*5)
            require(APPEND+len(extra)==retry,"padding width",site)
            extra.extend(previous[hot:hot+3]+previous[wide:wide+11]+previous[branch-6:branch]+
                         bytes.fromhex("7f ea e9")+pack("<i",cold-retry-27))
    require(len(extra)==64 and image[APPEND:APPEND+64]==extra,"appended operands")
    code=list(layout.DIS.disasm(image[START:END],START))
    for row in details.values():
        h=row["start"]
        code.extend(layout.DIS.disasm(image[h:h+row["size"]],h))
    jumps={}
    for op in code:
        if not (op.group(CS_GRP_JUMP) or op.mnemonic=="call"):
            continue
        target=op.operands[0]
        if target.type!=X86_OP_IMM:
            require(op.mnemonic=="call","indirect jump")
            continue
        if signed.RETRY<=target.imm<APPEND+64 or target.imm in COLD.values():
            jumps[op.address]=target.imm
    require(jumps==targets,"unexpected retry entry",jumps)
    source=ELFFile(BytesIO(raw))
    initial,info=unwind._info(source)
    frame=info._parse_entry_at(dict(unwind.index(source))[START]-initial)
    rule=unwind._state(frame,LOOPS["root_c"][1])
    for site,(_,start,_,wide,_,end) in LOOPS.items():
        require(rule[0]==128 and all(unwind._state(frame,pc)==rule
                for pc in (start,wide,wide+5,ORIGIN[site],end)),"different caller CFA",site)
    return dict(cfa=rule[0],slots={str(k):v for k,v in rule[1].items()},
                jumps={hex(k):hex(v) for k,v in jumps.items()},append=hex(APPEND),size=len(extra))


class Arithmetic(parent.Arithmetic):
    @staticmethod
    def proof():
        old=parent.Arithmetic.proof()
        minimum=old["minimum"]["minimum_divisions"]
        require(minimum==33 and 3*(minimum-3)-1==89 and 4*(minimum-3)==120,"savings")
        return dict(parent=old,at_least=dict(root_a=89,root_b=0,root_c=120))


def observe(raw,previous,image):
    inputs=(set(range(33)) | {(1<<k)+low for k in (32,33,47,62) for low in range(9)}
            | {base.WITNESS,roots.SIGN-1,roots.SIGN,roots.SIGN+1,roots.SIGN+7,roots.SIGN+8,
               roots.MASK-1,roots.MASK,parent.earliest()["first_fault"]})
    result={}
    for site,(reg,_,_,wide,*_) in LOOPS.items():
        stock=roots.Run(raw,site)
        old=roots.Run(previous,site)
        new=roots.Run(image,site)
        before,after=[],[]
        names=("rax","rdx","rsi","rbx","rcx","rdi","r10","r11","eflags")
        def record(vm,pc,size,events):
            address=pc-blocks.B
            state=tuple(vm.reg_read(blocks.REG[k]) for k in names) if address==wide+5 else ()
            events.append((address,state))
        old.vm.hook_add(uc.UC_HOOK_CODE,record,before)
        new.vm.hook_add(uc.UC_HOOK_CODE,record,after)
        unchanged=first=0
        for n in sorted(inputs):
            state=blocks.registers(Random(bench.SEED+n)) | {reg:n}
            before.clear()
            after.clear()
            require(old.run(state)==new.run(state)==stock.run(state) and
                    old.faults==new.faults==stock.faults,"endpoint",site,n)
            if n<roots.SIGN or site=="root_b":
                require(after==before,"other instructions",site,n)
                unchanged+=1
            if n>=roots.SIGN:
                a=next(x for _,x in before if x)
                b=next(x for _,x in after if x)
                require(a==b and a[:3]==(n,roots.MASK,n>>1),"first signed divider",site,n)
                require(a[3]==(roots.ROOT_LIMIT if site=="root_a" else state["rbx"]) and
                        a[6]==state["r10"] and
                        a[7]==(blocks.B+0x3af7618 if site=="root_c" else state["r11"]),
                        "RBX, R10 or R11",site,n)
                first+=1
        result[site]=dict(inputs=len(inputs),unchanged=unchanged,first=first)
    return result


def inspect_signed(raw,previous,image,details):
    return {site:signed.inspect_signed(raw,previous,image,details,site=site,
            prior_retry=site=="root_b",entry_change=0) for site in LOOPS}


def controls(image,details):
    return {site:signed.controls(image,details,site=site) for site in LOOPS}


def native_cuts(folder,sources,details,*,identity=candidate.EXPECTED):
    result={}
    for site in LOOPS:
        work=folder/site
        work.mkdir(mode=0o700)
        result[site]=signed.native_cuts(work,sources,details,identity=identity,site=site)
    return result


def verify(raw,image,*,full=False):
    require(build.digest(image)==candidate.EXPECTED,"Ra digest")
    shape=layout.shape(raw,bridge.linear_image(raw),image,profile=Profile,full=full)
    details=shape["roots"]
    require([details[k]["size"] for k in LOOPS]==[305,320,411] and shape["size"]==1051,"Ra layout")
    with TemporaryDirectory() as tmp:
        previous,_=baseline.build_from_stock(raw,Path(tmp)/"rd")
    require(build.digest(previous)==baseline.EXPECTED,"Rd digest")
    probes=shared.samples() | base.EXTRAS | set(range(32))
    if full:
        norm,history=bench.history(raw)
        rows=trial.datasets(norm)
        probes.update(n for seq,_ in rows.values() for n in seq)
    vectors,counts=shared.compare(raw,image,details,sorted(probes),arithmetic=Arithmetic,guarded=True)
    result=dict(original=ORIGINAL,parent=baseline.EXPECTED,candidate=candidate.EXPECTED,layout=shape,
                dispatch=both.observe(image,details,changed=("root_c",)),
                entry=observe(raw,previous,image),mutations=parent.controls(image,details),
                boundaries=q.boundaries(image,details),projection=projection(raw,previous,image,details),
                proof=Arithmetic.proof(),registers=split_paths.verify(raw,image,details,guarded=True,
                                               full_inputs=base.WHOLE,exact_small=True),
                vectors=vectors,retry=inspect_signed(raw,previous,image,details),damage=controls(image,details),
                controls=prior.controls(raw,image,details,profile=Profile),
                traces=shared.trace(raw,image,arithmetic=Arithmetic))
    if full:
        sites=composed.sites("v24e")|{"tail":("tail",build.RX_END,build.CODE+shape["size"],0,0)}
        result.update(kernel=bridge.kernel(raw,image),references=inplace_closure.data_references(image,sites),
                      history=history,cases=bench.table(rows,counts)[1])
    return result


def check_directory(source,folder):
    result=both.check_directory(source,folder,verifier=verify)
    with TemporaryDirectory(dir=folder) as tmp:
        result["forced_native"]=native_cuts(Path(tmp).resolve(),dict(stock=source.resolve(),
                        retry=(folder/"stellaris").resolve()),result["layout"]["roots"])
    return result


def checked_build(source,folder):
    candidate.build_from_stock(source.read_bytes(),folder)
    result=check_directory(source,folder)
    data=(json.dumps(result,indent=1,sort_keys=True)+"\n").encode()
    with (folder/"proof.json").open("xb") as out:
        out.write(data)
    return result,data


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--replay",action="store_true")
    args=cli.parse_args()
    root=args.folder.resolve()
    if args.replay:
        result=check_directory(args.original,root)
        report=(root/"proof.json").read_bytes()
        require(json.loads(report)==json.loads(json.dumps(result)),"different report")
    else:
        result,report=checked_build(args.original,root)
    print("Ra",result["candidate"],build.digest(report))
