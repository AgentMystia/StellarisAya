"""Rt. B's standalone 2..7 terminal, its exact flags and all excluded high words."""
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
from patcher import ORIGINAL, build, composed, direct_root as baseline, tiny_exit as candidate, unwind
from . import blocks, bridge_layout as layout, bridge_roots as bridge, direct_root as parent
from . import guarded_roots as prior, inplace_closure, mutation_refinement_roots as roots
from . import quadratic_roots as q, root_dispatch as both, root_dispatch_cb as base
from . import signed_retry as signed, split_paths, split_roots as shared
from .root_dispatch_cb import SITE, START_B, GATE, BYPASS, WIDE, TAIL, STOP, EXIT
from .root_flow import LOOPS, START, END, require, take


JUMP=GATE+12
TINY=signed.RETRY+signed.LENGTH
LENGTH=30


class Profile(parent.Profile):
    @staticmethod
    def specification(site):
        spec=parent.Profile.specification(site)
        if site=="root_c":
            spec["tiny_b"]=["lea esi, [rcx + 4]","lea eax, [rcx + rcx*2 + 0x18]",
                            "shr esi, 2","shr eax, 3","mov r10d, 0xb504f333",
                            "mov edx, eax","shr edx, 1","cmp edx, esi",f"jmp {EXIT:#x}"]
        return spec

    @staticmethod
    def cuts(body):
        start=body[0].address
        if start==build.CODE+640:
            require(body[-9].address==TINY and body[-1].address+5==TINY+LENGTH,"tiny layout")
            return parent.Profile.cuts(body[:-9])
        cuts=parent.Profile.cuts(body)
        if start==build.CODE+320:
            cuts["direct_tiny"]=TINY
        return cuts

    @staticmethod
    def gates(image,site,positions):
        if site!=SITE:
            return parent.Profile.gates(image,site,positions)
        target=positions["entry"]
        require(take(layout.DIS,image,START_B,"cmp rcx, 2",f"jb {BYPASS:#x}","mov rsi, rcx",
                     "cmp rcx, 8",f"jge {target:#x}",f"jae {WIDE-3:#x}")==JUMP,"Rd prefix")
        require(take(layout.DIS,image,JUMP,f"jmp {TINY:#x}","nop","shr rsi, 1","mov rax, rcx",
                     "cqo")==WIDE+5,"tiny jump and signed PC")
        cold=take(layout.DIS,image,WIDE+5,"idiv rsi","add rax, rsi","mov r10d, 0xb504f333",
                  "mov rdx, rax","sar rdx, 1")
        require(positions["cold"]==signed.COLD and take(layout.DIS,image,cold,f"jle {signed.COLD:#x}",
                "cmp rdx, rsi",f"jge {EXIT:#x}",f"jmp {signed.RETRY:#x}")==TAIL and
                take(layout.DIS,image,TAIL,*(["nop"]*13))==STOP,"unreachable tail")
        return {GATE+4:target,JUMP:TINY,cold:signed.COLD,signed.HOT:signed.RETRY,
                signed.RETRY+22:signed.COLD,target+7:positions["low"]}


class Arithmetic(parent.Arithmetic):
    @staticmethod
    def instructions(site,n):
        return parent.Arithmetic.instructions(site,n)-2*int(site==SITE and 2<=n<8)

    @staticmethod
    def proof():
        values={}
        for n in range(2,8):
            y,s=(n+4)//4,(3*n+24)//8
            z=s//2
            require((y,s,z)==roots.terminal(n) and z-y in (0,1) and
                    0<y<=z<16 and max(n+4,3*n+24)<64,"tiny bounds")
            values[str(n)]=[y,s,z,0x44 if z==y else 0]
        return dict(parent=parent.Arithmetic.proof(),terminal=values)


def projection(raw,previous,image,details):
    """Use Rd's predecessor instructions and A's short comparison as byte witnesses."""
    a_stop=LOOPS["root_a"][-1]
    terminal=(previous[JUMP:JUMP+3]+previous[TAIL:TAIL+10]+previous[WIDE+11:WIDE+17]+
              previous[a_stop-6:a_stop]+b"\xe9"+pack("<i",EXIT-TINY-LENGTH))
    require(TINY==0x3829a5b and len(terminal)==LENGTH and image[TINY:TINY+LENGTH]==terminal,
            "direct terminal reconstruction")
    require(image[JUMP:JUMP+5]==b"\xe9"+pack("<i",TINY-JUMP-5) and
            image[TAIL:STOP]==b"\x90"*13,"local changes")
    for a,b in ((build.RX_START,JUMP),(JUMP+5,TAIL),(STOP,TINY)):
        require(image[a:b]==previous[a:b],"other executable change",a,b)
    code=list(layout.DIS.disasm(image[START:END],START))
    for item in details.values():
        start=item["start"]
        code.extend(layout.DIS.disasm(image[start:start+item["size"]],start))
    edges={}
    for op in code:
        if not (op.group(CS_GRP_JUMP) or op.mnemonic=="call"):
            continue
        dst=op.operands[0]
        if dst.type!=X86_OP_IMM:
            require(op.mnemonic=="call","indirect transfer")
            continue
        if (START_B<dst.imm<STOP or BYPASS<=dst.imm<EXIT or
                dst.imm in (signed.RETRY,signed.COLD) or TINY<=dst.imm<TINY+LENGTH):
            edges[op.address]=dst.imm
    require(edges=={START_B+4:BYPASS,GATE+10:WIDE-3,JUMP:TINY,signed.COLD+25:WIDE,
                    signed.HOT:signed.RETRY,WIDE+23:signed.COLD,signed.RETRY+20:signed.RETRY,
                    signed.RETRY+22:signed.COLD},"unexpected initial or dead edge",edges)
    original=ELFFile(BytesIO(raw))
    base_addr,info=unwind._info(original)
    frame=info._parse_entry_at(dict(unwind.index(original))[START]-base_addr)
    rule=unwind._state(frame,JUMP)
    require(rule[0]==128 and all(unwind._state(frame,k)==rule for k in
            (START_B,EXIT,LOOPS["root_c"][1])),"different recovery")
    return dict(start=hex(TINY),size=LENGTH,from_b=hex(JUMP),cfa=rule[0],
                edges={hex(k):hex(v) for k,v in edges.items()})


def observe(raw,previous,image,details):
    row=details[SITE]
    stock=roots.Run(raw,SITE)
    old=shared.Probe(previous,SITE,row)
    new=shared.Probe(image,SITE,row)
    first,last=[],[]
    def record(vm,pc,size,rows):
        rows.append((pc-blocks.B,*(vm.reg_read(blocks.REG[k]) for k in
                                  ("rsi","rax","rdx","rcx","r10","eflags"))))
    old.vm.hook_add(uc.UC_HOOK_CODE,record,first)
    new.vm.hook_add(uc.UC_HOOK_CODE,record,last)
    high={ (1<<k)+i for k in (32,33,47,62,63) for i in range(9) }
    values=set(range(33)) | high | {roots.MASK,roots.SIGN-1,base.WITNESS,parent.earliest()["first_fault"]}
    results={}
    for n in sorted(values):
        first.clear()
        last.clear()
        state=blocks.registers(Random(bench.SEED+n)) | {"rcx":n}
        final=new.run(state)
        require(final==old.run(state)==stock.run(state) and new.faults==old.faults==stock.faults,
                "observed result",n)
        pcs=[k[0] for k in last]
        result=dict(before=len(first),after=len(last),fault=bool(new.faults))
        require(JUMP+5 not in pcs and not any(TAIL<=pc<STOP for pc in pcs),"dead tail",n)
        if 2<=n<8:
            require(len(last)==16 and len(first)==18 and first[:7]==last[:7] and pcs[6]==JUMP and
                    pcs[7:]==[TINY+k for k in (0,3,7,10,13,19,21,23,25)],"tiny trace",n)
            r,s,z=roots.terminal(n)
            require(last[8][1]==n+4 and last[9][2]==3*n+24 and last[11][1:3]==(r,s)
                    and last[11][5]==state["r10"] and last[14][1:6]==(r,s,z,n,roots.ROOT_LIMIT)
                    and not new.iterations and not any(new.counts.values()),"tiny state",n)
            result["terminal"]=[r,s,z,final["eflags"]&roots.STATUS]
        else:
            require(first==last and TINY not in pcs and JUMP not in pcs,"other trace",n)
            if n<2:
                require(BYPASS in pcs and GATE not in pcs,"0 or 1")
            if n in high:
                require(last[4][1]==n and last[4][4]==n,"truncated high input",n)
                result["input"]=last[4][1]
                result["destination"]=hex(WIDE-3 if n>=roots.SIGN else row["start"])
                require(int(result["destination"],16) in pcs,"high routing")
        results[str(n)]=result
    return results


def controls(raw,image,details):
    row=details[SITE]
    h=row["start"]
    records={}
    for label,pc,opcode,n,target,y in (
            ("lost zero",START_B+5,0x84,0,TINY+3,4),
            ("lost one",START_B+5,0x84,1,TINY+3,5),
            ("bypass two",START_B+5,0x86,2,BYPASS,None),
            ("narrow positive",GATE,0x90,(1<<32)+2,TINY+3,6),
            ("narrow negative",GATE,0x90,roots.SIGN+7,TINY+3,11),
            ("sign to small",GATE+10,0x72,roots.SIGN+3,TINY+3,7),
            ("ignore OF",GATE+5,0x89,roots.SIGN,h,roots.SIGN),
            ("wrong negative width",WIDE-3,0x90,roots.SIGN+9,WIDE+5,4)):
        vm=shared.Probe(image,SITE,row).vm
        vm.mem_write(blocks.B+pc,bytes([opcode]))
        vm.ctl_set_exits([blocks.B+k for k in (BYPASS,TINY+3,h,WIDE+5)])
        vm.reg_write(blocks.REG["rcx"],n)
        vm.emu_start(blocks.B+START_B,0,count=32)
        require(vm.reg_read(blocks.REG["rip"])==blocks.B+target and
                (y is None or vm.reg_read(blocks.REG["rsi"])==y),"unobserved entry mutant",label)
        records[label]=dict(pc=hex(pc),n=n,wrong=hex(target),rsi=y)
    old=roots.Run(raw,SITE)
    for label,at,replacement,keys in (
            ("R10 constant",15,b"\x32",{"r10"}),
            ("source of z",20,b"\xf2",{"rdx","eflags"}),
            ("reverse compare",24,b"\xd6",{"eflags"})):
        guest=shared.Probe(image,SITE,row)
        guest.vm.mem_write(blocks.B+TINY+at,replacement)
        state=blocks.registers(Random(bench.SEED)) | {"rcx":3}
        expected,actual=old.run(state),guest.run(state)
        changed={k for k,v in expected.items() if actual[k]!=v}
        require(changed==keys,"wrong terminal mutant",label,changed)
        records[label]=dict(pc=hex(TINY+at),n=3,changed=sorted(changed))
    return records


def verify(raw,image,*,full=False):
    require(build.digest(image)==candidate.EXPECTED,"Rt digest")
    shape=layout.shape(raw,bridge.linear_image(raw),image,profile=Profile,full=full)
    details=shape["roots"]
    require([details[k]["size"] for k in LOOPS]==[305,320,377] and shape["size"]==1017,"Rt layout")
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
                entry=observe(raw,previous,image,details),mutations=controls(raw,image,details),
                boundaries=q.boundaries(image,details),projection=projection(raw,previous,image,details),
                proof=Arithmetic.proof(),registers=split_paths.verify(raw,image,details,guarded=True,
                                               full_inputs=base.WHOLE,exact_small=True),
                vectors=vectors,signed=prior.check_signed(raw,image,details,profile=Profile,
                                                           sites=("root_a","root_c")),
                retry=signed.inspect_signed(raw,previous,image,details,prior_retry=True,entry_change=0),
                damage=signed.controls(image,details),
                controls=prior.controls(raw,image,details,profile=Profile),
                traces=shared.trace(raw,image,arithmetic=Arithmetic))
    if full:
        sites=composed.sites("v24e")|{"tail":("tail",build.RX_END,build.CODE+shape["size"],0,0)}
        result.update(kernel=bridge.kernel(raw,image),references=inplace_closure.data_references(image,sites),
                      history=history,cases=bench.table(rows,counts)[1])
    return result


def checked_build(source,folder):
    return signed.checked_build(source,folder,assembler=candidate,verifier=verify)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--replay",action="store_true")
    args=cli.parse_args()
    root=args.folder.resolve()
    if args.replay:
        result=signed.check_directory(args.original,root,verifier=verify,identity=candidate.EXPECTED)
        report=(root/"proof.json").read_bytes()
        require(json.loads(report)==json.loads(json.dumps(result)),"different report")
    else:
        result,report=checked_build(args.original,root)
    print("Rt",result["candidate"],build.digest(report))
