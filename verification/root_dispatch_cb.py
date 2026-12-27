"""Jcb. Prove B's whole-word entry and original signed path independently."""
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
from patcher import ORIGINAL, RELEASE, build, composed, root_dispatch_c as baseline, root_dispatch_cb as candidate
from . import blocks, bridge_layout as layout, bridge_roots as bridge, guarded_roots as prior
from . import guarded_seed, inplace_closure, mutation_refinement_roots as roots, piecewise_roots
from . import root_dispatch as both, root_dispatch_c as single, split_paths, split_roots as shared
from .root_flow import LOOPS, START, END, require, take


SITE = "root_b"
WHOLE = (SITE,)
WITNESS = (1<<40)-1
EXTRAS = {3<<34,3<<36,roots.SIGN+3,WITNESS}
_, GATE, STOP, *_ = candidate.SITES[SITE]
_, START_B, BYPASS, WIDE, _, EXIT = LOOPS[SITE]
TAIL = STOP-13


class Profile(single.Profile):
    SITES = candidate.SITES

    @staticmethod
    def specification(site):
        spec = single.Profile.specification(site)
        if site==SITE:
            require(spec["entry"][1]=="shr rsi, 0x1f","parent shift")
            spec["entry"][1] = "shr rsi, 0x20"
        return spec

    @staticmethod
    def gates(image,site,positions,*,retry=None):
        if site!=SITE:
            return single.Profile.gates(image,site,positions)
        d,t = layout.DIS,positions["entry"]
        require(GATE==WIDE-21 and take(d,image,START_B,"cmp rcx, 2",f"jb {BYPASS:#x}",
                                      "mov rsi, rcx")==GATE,"frozen comparison")
        require(take(d,image,GATE,f"jl {WIDE-3:#x}","cmp rcx, 8",f"jb {GATE+13:#x}",
                     f"jmp {t:#x}","lea esi, [rcx + 4]",f"jmp {TAIL:#x}","shr rsi, 1")==WIDE,
                "signed, tiny and full-word entries")
        require(take(d,image,WIDE,"mov rax, rcx","cqo")==WIDE+5,"signed PC")
        cold = take(d,image,WIDE+5,"idiv rsi","add rax, rsi","mov r10d, 0xb504f333",
                    "mov rdx, rax","sar rdx, 1")
        end = ("mov rsi, rdx",f"jmp {WIDE:#x}") if retry is None else (f"jmp {retry:#x}",)
        require(take(d,image,cold,f"jle {positions['cold']:#x}","cmp rdx, rsi",f"jge {EXIT:#x}",
                     *end)==TAIL,"back edge")
        require(take(d,image,TAIL,"lea eax, [rcx + rcx*2 + 0x18]","shr esi, 2",
                     "shr eax, 3",f"jmp {WIDE+11:#x}","nop")==STOP,"small formula")
        redirects = {GATE+8:t,cold:positions["cold"],t+7:positions["low"]}
        if retry is not None:
            redirects[TAIL-5] = retry
        return redirects


class Arithmetic:
    divisions = staticmethod(guarded_seed.divisions)

    @staticmethod
    def instructions(site,n):
        return guarded_seed.instructions(site,n)-int(site==SITE and 2<=n<8)

    @staticmethod
    def proof():
        # All division counts are unchanged. Only B's 2..7 entry is shorter.
        base = guarded_seed.proof()
        tiny = {}
        for n in range(2,8):
            y,s = (n+4)>>2,(n*3+24)>>3
            require((y,s,s>>1)==roots.terminal(n) and s>>1>=y,"tiny terminal",n)
            tiny[str(n)] = [y,s,s>>1]
        require(bench.calculate(WITNESS,"v9")==((1<<20)-1,1),"one-division case")
        actual = Arithmetic.instructions(SITE,WITNESS)
        require(actual==piecewise_roots.instruction_count(WITNESS,"v9")==34,"extra positive branch")
        return dict(guarded=base,tiny=tiny,extra_jump_rejected=dict(input=WITNESS,v9=34,
                    unchanged=actual,rejected=actual+1))


def projection(parent,image,details):
    """Exact byte identity also holds for both repacked files with a common index."""
    entry = details[SITE]["start"]
    expect = bytearray(parent)
    gate = (bytes.fromhex("7c 10 48 83 f9 08 72 05 e9")+pack("<i",entry-GATE-13)+
            bytes.fromhex("8d 71 04 eb")+pack("b",TAIL-GATE-18)+bytes.fromhex("48 d1 ee"))
    tail = (parent[GATE+15:GATE+19]+bytes.fromhex("c1 ee 02 c1 e8 03 eb")+
            pack("b",WIDE+11-TAIL-12)+b"\x90")
    require(len(gate)==21 and len(tail)==13 and parent[entry+6]==31,"parent gate")
    expect[GATE:WIDE],expect[TAIL:STOP],expect[entry+6] = gate,tail,32
    require(image==expect,"change outside the three B intervals")
    code = list(layout.DIS.disasm(image[START:END],START))
    for name,row in details.items():
        h = row["start"]
        helper = list(layout.DIS.disasm(image[h:h+row["size"]],h))
        if name==SITE:
            retry = helper[-1].address
        code.extend(helper)
    edges = {i.address:i.operands[0].imm for i in code
             if (i.group(CS_GRP_JUMP) or i.mnemonic=="call") and i.operands[0].type==X86_OP_IMM}
    seen = {k:v for k,v in edges.items() if START_B<v<STOP or BYPASS<=v<EXIT}
    require(seen=={START_B+4:BYPASS,GATE:WIDE-3,GATE+6:GATE+13,GATE+16:TAIL,
                   TAIL-2:WIDE,TAIL+10:WIDE+11,retry:WIDE},"B entry coverage",seen)
    return {hex(k):hex(v) for k,v in seen.items()}


def observe(raw,image,details,*,arithmetic=Arithmetic):
    row = details[SITE]
    h = row["start"]
    candidate_run = shared.Probe(image,SITE,row)
    stock = roots.Run(raw,SITE)
    traces = []
    def visit(vm,pc,size,_):
        traces.append((pc-blocks.B,*(vm.reg_read(blocks.REG[k]) for k in ("rsi","r10","eflags","rax"))))
    candidate_run.vm.hook_add(uc.UC_HOOK_CODE,visit)
    values = set(range(0,33)) | EXTRAS | {1<<31,(1<<32)-1,1<<32,1<<40,roots.SIGN-1,
                                         roots.SIGN,roots.SIGN+1,roots.MASK-1,roots.MASK}
    info = {}
    for n in sorted(values):
        state = blocks.registers(Random(bench.SEED+n)) | {"rcx":n}
        traces.clear()
        final = candidate_run.run(state)
        require(final==stock.run(state) and candidate_run.faults==stock.faults,"registers",n)
        pcs = [p[0] for p in traces]
        item = dict(instructions=len(pcs))
        if n<roots.SIGN:
            require(len(pcs)==arithmetic.instructions(SITE,n),"B cost",n)
        if n<2:
            require(GATE not in pcs and BYPASS in pcs,"0/1 bypass")
        else:
            require(pcs[:4]==[START_B,START_B+4,START_B+10,GATE] and
                    traces[1][3]==traces[3][3] and traces[3][1]==n,"CMP provenance",n)
            status = traces[3][3]
            require(bool((status>>7 ^ status>>11)&1)==(n>=roots.SIGN),"SF xor OF")
            item["cmp2"] = status & roots.STATUS
            if n>=roots.SIGN:
                require(pcs[4:8]==[WIDE-3,WIDE,WIDE+3,WIDE+5] and
                        traces[4][1]==n and traces[5][1]==traces[7][1]==n>>1 and
                        traces[7][2]==state["r10"] and pcs.count(WIDE-3)==1,"first signed shift",n)
                item["signed_divisor"] = traces[7][1]
            elif n>=8:
                require(pcs[4:10]==[GATE+2,GATE+6,GATE+8,h,h+3,h+7] and
                        traces[7][1]==traces[8][1]==n and traces[9][1]==n>>32 and
                        WIDE-3 not in pcs,"positive shift",n)
                item["upper_word"] = traces[9][1]
            else:
                y,s,z = roots.terminal(n)
                before = traces[pcs.index(WIDE+11)]
                require(before[1:3]==(y,state["r10"]) and before[4]==s and
                        (final["rsi"],final["rax"],final["rdx"])==(y,s,z) and
                        final["r10"]==roots.ROOT_LIMIT and not candidate_run.iterations and
                        WIDE-3 not in pcs and h not in pcs,"small registers",n)
                item["terminal"] = [y,s,z,final["eflags"] & roots.STATUS]
        info[str(n)] = item
    return info


def controls(image,details):
    """Read the first divergent edge or divisor before any invalid continuation."""
    row = details[SITE]
    h = row["start"]
    result = {}
    tests = [
        ("JS drops overflow",GATE,b"\x78",roots.SIGN,h,None),
        ("JO drops sign",GATE,b"\x70",roots.SIGN+3,h,None),
        ("JAE misroutes 2",GATE+6,b"\x73",2,h,None),
        ("signed SAR",WIDE-1,b"\xfe",roots.SIGN,WIDE+5,0xc000000000000000),
        ("old upper shift",h+6,b"\x1f",1<<31,h+7,1),
        ("small bias",GATE+15,b"\x03",4,WIDE+11,1),
    ]
    for label,at,replacement,n,stop,wrong in tests:
        guest = shared.Probe(image,SITE,row)
        vm = guest.vm
        vm.mem_write(blocks.B+at,replacement)
        vm.ctl_set_exits([blocks.B+p for p in ([h,WIDE+5,TAIL] if wrong is None else [stop])])
        vm.reg_write(blocks.REG["rcx"],n)
        vm.emu_start(blocks.B+START_B,0,count=32)
        require(vm.reg_read(blocks.REG["rip"])==blocks.B+stop and
                (wrong is None or vm.reg_read(blocks.REG["rsi"])==wrong),"missed mutant",label)
        result[label] = dict(input=n,location=hex(at),destination=hex(stop),wrong_rsi=wrong)
    return result


def verify(raw,image,*,full=False):
    require(build.digest(image)==candidate.EXPECTED,"Jcb digest")
    shape = layout.shape(raw,bridge.linear_image(raw),image,profile=Profile,full=full)
    details = shape["roots"]
    with TemporaryDirectory() as tmp:
        parent,_ = baseline.build_from_stock(raw,Path(tmp)/"jc")
    require(build.digest(parent)==baseline.EXPECTED,"Jc digest")
    edges = projection(parent,image,details)
    values = shared.samples() | EXTRAS
    if full:
        norm,history = bench.history(raw)
        rows = trial.datasets(norm)
        values.update(n for seq,_ in rows.values() for n in seq)
    vectors,counts = shared.compare(raw,image,details,sorted(values),arithmetic=Arithmetic,guarded=True)
    result = dict(original=ORIGINAL,parent=baseline.EXPECTED,candidate=candidate.EXPECTED,
                  layout=shape,edges=edges,dispatch=both.observe(image,details,changed=("root_c",)),
                  entry=observe(raw,image,details),mutations=controls(image,details),
                  proof=Arithmetic.proof(),registers=split_paths.verify(
                      raw,image,details,guarded=True,full_inputs=WHOLE),
                  vectors=vectors,signed=prior.check_signed(raw,image,details,profile=Profile),
                  controls=prior.controls(raw,image,details,profile=Profile),
                  traces=shared.trace(raw,image,arithmetic=Arithmetic))
    if full:
        sites=composed.sites("v24e")|{"tail":("tail",build.RX_END,build.CODE+shape["size"],0,0)}
        result.update(kernel=bridge.kernel(raw,image),references=inplace_closure.data_references(image,sites),
                      history=history,cases=bench.table(rows,counts)[1])
    return result


def checked_build(source,folder):
    return both.checked_build(source,folder,assembler=candidate,verifier=verify)


def witness(raw,v9,parent,image):
    """Execute a private JO + JB + JMP control whose positive path is too long."""
    inputs = dict(stock=raw,v9=v9,jc=parent,jcb=image)
    require([build.digest(x) for x in inputs.values()]==[ORIGINAL,RELEASE,baseline.EXPECTED,candidate.EXPECTED],
            "unrecognized control image")
    wrong = bytearray(parent)
    a,h = GATE+5,0x38297c0
    # Keep Jc's SHR and JO. Route 2..7 to the same tail formula as C.
    wrong[a:WIDE] = (bytes.fromhex("48 83 f9 08 72")+pack("b",TAIL-a-6)+b"\xe9"+
                     pack("<i",h-a-11)+b"\x90"*5)
    c = candidate.SITES["root_c"][2]-13
    wrong[TAIL:STOP] = parent[c:c+12]+pack("b",WIDE+11-STOP)
    take(layout.DIS,wrong,GATE,"shr rsi, 1",f"jo {WIDE:#x}","cmp rcx, 8",f"jb {TAIL:#x}",f"jmp {h:#x}")
    take(layout.DIS,wrong,TAIL,"lea eax, [rcx + rcx*2 + 0x18]","shr esi, 1","inc esi","shr eax, 3",
         f"jmp {WIDE+11:#x}")
    inputs["rejected"] = bytes(wrong)
    values = sorted(set(range(9)) | {1<<31,1<<32,WITNESS,1<<40,roots.SIGN,roots.SIGN+3,roots.MASK}
                    | {(1<<k)-1 for k in range(36,61,2)})
    expected,rows = {},{}
    for label,data in inputs.items():
        guest = roots.Run(data,SITE)
        visits = []
        guest.vm.hook_add(uc.UC_HOOK_CODE,lambda vm,pc,size,_: visits.append(pc-blocks.B))
        for n in values:
            visits.clear()
            final = guest.run(blocks.registers(Random(bench.SEED+n)) | {"rcx":n})
            require(expected.setdefault(n,final)==final,"different registers",n,label)
            row = rows.setdefault(str(n),dict(first_fault=bool(guest.faults),instructions={}))
            require(row["first_fault"]==bool(guest.faults),"different fault",n,label)
            row["instructions"][label] = len(visits)
    for n in values:
        counts = rows[str(n)]["instructions"]
        require(counts["jcb"]<=min(counts["stock"],counts["v9"]) and
                counts["jcb"]==counts["jc"]-int(2<=n<8) and
                counts["rejected"]==counts["jcb"]+int(8<=n<roots.SIGN),"witness",n)
    require(rows[str(WITNESS)]["instructions"]==dict(stock=366,v9=34,jc=34,jcb=34,rejected=35),
            "missing extra instruction")
    return dict(images={k:build.digest(v) for k,v in inputs.items()},rows=rows)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("folder",type=Path)
    stage=cli.add_mutually_exclusive_group()
    stage.add_argument("--replay",action="store_true")
    stage.add_argument("--witness",type=Path,metavar="JC_IMAGE")
    cli.add_argument("--v9",type=Path,default=bench.SOURCE["v9"])
    args=cli.parse_args()
    root=args.folder.resolve()
    if args.witness:
        evidence=witness(args.original.read_bytes(),args.v9.read_bytes(),args.witness.read_bytes(),
                         (root/"stellaris").read_bytes())
        print(json.dumps(evidence,indent=1,sort_keys=True))
        raise SystemExit(0)
    if args.replay:
        result = both.check_directory(args.original,root,verifier=verify)
        report = (root/"proof.json").read_bytes()
        require(json.loads(report)==json.loads(json.dumps(result)),"different report")
    else:
        result,report = checked_build(args.original,root)
    print("Jcb",result["candidate"],build.digest(report))
