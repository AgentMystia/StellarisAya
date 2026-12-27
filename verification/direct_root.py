"""Rd. Prove B's signed and unsigned dispatch and bound its earliest fault."""
from argparse import ArgumentParser
import json
from pathlib import Path
from random import Random
from struct import pack
from tempfile import TemporaryDirectory

from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
import unicorn as uc

from benchmarks import compact_roots as bench, piecewise_roots as trial
from patcher import ORIGINAL, build, composed, direct_root as candidate, signed_retry as baseline
from . import blocks, bridge_layout as layout, bridge_roots as bridge, guarded_roots as prior
from . import inplace_closure, mutation_refinement_roots as roots, quadratic_roots as q
from . import root_dispatch as both, root_dispatch_cb as base, signed_retry as parent
from . import split_paths, split_roots as shared, tangent_faults
from .root_dispatch_cb import SITE, START_B, GATE, BYPASS, WIDE, TAIL, STOP, EXIT
from .root_flow import LOOPS, START, END, require, take


class Profile(parent.Profile):
    @staticmethod
    def gates(image,site,positions):
        if site!=SITE:
            return parent.Profile.gates(image,site,positions)
        entry=positions["entry"]
        require(take(layout.DIS,image,START_B,"cmp rcx, 2",f"jb {BYPASS:#x}","mov rsi, rcx")==GATE,
                "0/1 bypass")
        require(take(layout.DIS,image,GATE,"cmp rcx, 8",f"jge {entry:#x}",f"jae {WIDE-3:#x}",
                     "lea esi, [rcx + 4]",f"jmp {TAIL:#x}","nop","shr rsi, 1")==WIDE,"B dispatch")
        require(take(layout.DIS,image,WIDE,"mov rax, rcx","cqo")==WIDE+5,"signed PC")
        cold=take(layout.DIS,image,WIDE+5,"idiv rsi","add rax, rsi","mov r10d, 0xb504f333",
                  "mov rdx, rax","sar rdx, 1")
        require(positions["cold"]==parent.COLD and
                take(layout.DIS,image,cold,f"jle {parent.COLD:#x}","cmp rdx, rsi",f"jge {EXIT:#x}",
                     f"jmp {parent.RETRY:#x}")==TAIL,"signed retry")
        require(take(layout.DIS,image,TAIL,"lea eax, [rcx + rcx*2 + 0x18]","shr esi, 2","shr eax, 3",
                     f"jmp {WIDE+11:#x}","nop")==STOP,"2..7 terminal")
        return {GATE+4:entry,cold:parent.COLD,parent.HOT:parent.RETRY,
                parent.RETRY+22:parent.COLD,entry+7:positions["low"]}


def earliest():
    """A smaller negative magnitude or a greater positive y only raises the next y."""
    m=roots.SIGN
    lower=m>>1
    chain=[lower]
    for _ in range(64):
        s=lower-m//lower
        lower=s//2 if s>=0 else -((-s)//2)
        chain.append(lower)
        if lower<=0:
            break
    require(len(chain)==33 and chain[-2:]==[479466903,-9378628086],"minimum descent")
    witness=min(n for n in tangent_faults.witnesses() if bench.calculate(n,"stock")== (None,33))
    require(bench.calculate(roots.SIGN,"stock")[1]==33 and 4*(33-3)-2==118,"minimum savings")
    return dict(chain=chain,first_fault=witness,minimum_divisions=33,minimum_saved=118)


class Arithmetic(parent.Arithmetic):
    @staticmethod
    def instructions(site,n):
        return parent.Arithmetic.instructions(site,n)-2*int(site==SITE and 8<=n<roots.SIGN)

    @staticmethod
    def proof():
        return dict(parent=parent.Arithmetic.proof(),minimum=earliest())


def projection(previous,image,details):
    """Apart from the 21-byte dispatch, the complete ELF must match Rb."""
    target=details[SITE]["start"]
    gate=(bytes.fromhex("48 83 f9 08 0f 8d")+pack("<i",target-GATE-10)+
          bytes.fromhex("73 06 8d 71 04 eb")+pack("b",TAIL-GATE-17)+bytes.fromhex("90 48 d1 ee"))
    require(len(gate)==21 and WIDE-GATE==21 and image[GATE:WIDE]==gate,"encoded B gate")
    require(image[:GATE]==previous[:GATE] and image[WIDE:]==previous[WIDE:],"changed Rb outside B")
    code=list(layout.DIS.disasm(image[START:END],START))
    for item in details.values():
        address=item["start"]
        code.extend(layout.DIS.disasm(image[address:address+item["size"]],address))
    destinations={}
    for op in code:
        if not (op.group(CS_GRP_JUMP) or op.mnemonic=="call"):
            continue
        dst=op.operands[0]
        if dst.type!=X86_OP_IMM:
            require(op.mnemonic=="call","indirect jump")
            continue
        if START_B<dst.imm<STOP or BYPASS<=dst.imm<EXIT or dst.imm in (parent.RETRY,parent.COLD):
            destinations[op.address]=dst.imm
    require(destinations=={START_B+4:BYPASS,GATE+10:WIDE-3,GATE+15:TAIL,TAIL+10:WIDE+11,
                           parent.COLD+25:WIDE,parent.HOT:parent.RETRY,WIDE+23:parent.COLD,
                           parent.RETRY+20:parent.RETRY,parent.RETRY+22:parent.COLD},"entry coverage",
            destinations)
    return {hex(k):hex(v) for k,v in destinations.items()}


def observe(raw,previous,image,details):
    row=details[SITE]
    target=row["start"]
    stock=roots.Run(raw,SITE)
    old=shared.Probe(previous,SITE,row)
    new=shared.Probe(image,SITE,row)
    a,b=[],[]
    def record(vm,pc,size,target):
        target.append((pc-blocks.B,*(vm.reg_read(blocks.REG[k]) for k in ("rsi","r10","eflags","rax"))))
    old.vm.hook_add(uc.UC_HOOK_CODE,record,a)
    new.vm.hook_add(uc.UC_HOOK_CODE,record,b)
    minimal=earliest()["first_fault"]
    values=(set(range(33)) | {(1<<32)+i for i in range(9)} |
            {roots.SIGN+i for i in range(-2,10)} | {roots.MASK,base.WITNESS,minimal})
    table={}
    for n in sorted(values):
        a.clear()
        b.clear()
        state=blocks.registers(Random(bench.SEED+n)) | {"rcx":n}
        final=new.run(state)
        require(final==old.run(state)==stock.run(state) and new.faults==old.faults==stock.faults,
                "observed state",n)
        pcs=[v[0] for v in b]
        delta=2 if n>=roots.SIGN else -2 if n>=8 else 0
        require(len(pcs)==len(a)+delta,"B costs",n)
        entry=dict(before=len(a),after=len(pcs),fault=bool(new.faults))
        if n<2:
            require(pcs[:3]==[START_B,START_B+4,BYPASS] and GATE not in pcs,"early exit",n)
        else:
            require(pcs[:5]==[START_B,START_B+4,START_B+10,GATE,GATE+4] and
                    b[4][1]==n,"comparison entry",n)
            flags=b[4][3]
            signed_ge=((flags>>7 ^ flags>>11)&1)==0
            require(signed_ge==(8<=n<roots.SIGN) and (flags&1)==int(n<8),"two CMP predicates",n)
            entry["cmp8"]=flags&roots.STATUS
            if signed_ge:
                require(pcs[5:8]==[target,target+3,target+7] and b[5][1]==n and b[7][1]==n>>32,
                        "upper half",n)
                entry["upper"]=b[7][1]
            else:
                require(pcs[5]==GATE+10 and b[5][3]==flags,"same CMP flags")
                if n<8:
                    require(pcs[6:9]==[GATE+12,GATE+15,TAIL] and b[7][1]==n+4 and
                            (final["rsi"],final["rax"],final["rdx"])==roots.terminal(n),
                            "small state",n)
                    entry["zero_extended"]=b[7][1]
                else:
                    require(pcs[6:10]==[WIDE-3,WIDE,WIDE+3,WIDE+5] and b[6][1]==n and
                            b[9][1:]==(n>>1,state["r10"],b[7][3],n) and
                            a[5:]==b[7:],"different state after first negative shift",n)
                    entry["first_divisor"]=b[9][1]
                    entry["divisions"]=new.iterations
        table[str(n)]=entry
    require(table[str(minimal)]["fault"] and table[str(minimal)]["divisions"]==33,"first fault")
    return table


def controls(image,details):
    row=details[SITE]
    h=row["start"]
    tests=(
        ("JB changed to JE",START_B+5,b"\x84",0,GATE,0),
        ("unsigned JAE",GATE+5,b"\x83",roots.SIGN,h,roots.SIGN),
        ("ignore OF",GATE+5,b"\x89",roots.SIGN+7,h,roots.SIGN+7),
        ("narrow CMP",GATE,b"\x90",(1<<32)+2,TAIL,6),
        ("small into signed",GATE+10,b"\x72",2,WIDE+5,1),
        ("sign into tiny",GATE+10,b"\x72",roots.SIGN+3,TAIL,7),
        ("small bias",GATE+14,b"\x03",4,TAIL,7),
        ("arithmetic shift",WIDE-1,b"\xfe",roots.SIGN,WIDE+5,3<<62),
        ("truncated negative",WIDE-3,b"\x90",roots.SIGN+9,WIDE+5,4),
        ("upper shift",h+6,b"\x1f",1<<31,h+7,1),
    )
    results={}
    for label,pc,mutation,n,stop,y in tests:
        vm=shared.Probe(image,SITE,row).vm
        vm.mem_write(blocks.B+pc,mutation)
        exits=([GATE,BYPASS] if stop==GATE else [h+7] if stop==h+7 else [h,WIDE+5,TAIL])
        vm.ctl_set_exits([blocks.B+k for k in exits])
        vm.reg_write(blocks.REG["rcx"],n)
        vm.emu_start(blocks.B+START_B,0,count=32)
        require(vm.reg_read(blocks.REG["rip"])==blocks.B+stop and vm.reg_read(blocks.REG["rsi"])==y,
                "B mutant",label)
        results[label]=dict(n=n,pc=hex(pc),destination=hex(stop),rsi=y)
    return results


def verify(raw,image,*,full=False):
    require(build.digest(image)==candidate.EXPECTED,"Rd digest")
    shape=layout.shape(raw,bridge.linear_image(raw),image,profile=Profile,full=full)
    details=shape["roots"]
    require([details[k]["size"] for k in LOOPS]==[305,320,347] and shape["size"]==987,"Rd layout")
    with TemporaryDirectory() as tmp:
        previous,_=baseline.build_from_stock(raw,Path(tmp)/"rb")
    require(build.digest(previous)==baseline.EXPECTED,"Rb digest")
    probes=shared.samples() | base.EXTRAS | set(range(32))
    if full:
        norm,history=bench.history(raw)
        rows=trial.datasets(norm)
        probes.update(n for seq,_ in rows.values() for n in seq)
    vectors,counts=shared.compare(raw,image,details,sorted(probes),arithmetic=Arithmetic,guarded=True)
    result=dict(original=ORIGINAL,parent=baseline.EXPECTED,candidate=candidate.EXPECTED,layout=shape,
                dispatch=both.observe(image,details,changed=("root_c",)),
                entry=observe(raw,previous,image,details),mutations=controls(image,details),
                boundaries=q.boundaries(image,details),projection=projection(previous,image,details),
                proof=Arithmetic.proof(),registers=split_paths.verify(raw,image,details,guarded=True,
                                               full_inputs=base.WHOLE,exact_small=True),
                vectors=vectors,signed=prior.check_signed(raw,image,details,profile=Profile,
                                                           sites=("root_a","root_c")),
                retry=parent.inspect_signed(raw,previous,image,details,prior_retry=True),
                damage=parent.controls(image,details),
                controls=prior.controls(raw,image,details,profile=Profile),
                traces=shared.trace(raw,image,arithmetic=Arithmetic))
    if full:
        sites=composed.sites("v24e")|{"tail":("tail",build.RX_END,build.CODE+shape["size"],0,0)}
        result.update(kernel=bridge.kernel(raw,image),references=inplace_closure.data_references(image,sites),
                      history=history,cases=bench.table(rows,counts)[1])
    return result


def checked_build(source,folder):
    return parent.checked_build(source,folder,assembler=candidate,verifier=verify)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--replay",action="store_true")
    args=cli.parse_args()
    root=args.folder.resolve()
    if args.replay:
        result=parent.check_directory(args.original,root,verifier=verify,identity=candidate.EXPECTED)
        report=(root/"proof.json").read_bytes()
        require(json.loads(report)==json.loads(json.dumps(result)),"different report")
    else:
        result,report=checked_build(args.original,root)
    print("Rd",result["candidate"],build.digest(report))
