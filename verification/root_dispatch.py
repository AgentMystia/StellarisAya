"""J: signed/CMP partition, complete file equivalence outside B/C and old #DEs."""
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
from patcher import ORIGINAL, build, composed, guarded_roots, root_dispatch as candidate
from . import blocks, bridge_layout as layout, bridge_roots as bridge, guarded_layout as prior
from . import guarded_roots as original, guarded_seed, inplace_closure, piecewise_native
from . import mutation_refinement_roots as roots, split_paths, split_roots as shared
from .root_flow import LOOPS, START, END, take, require


DIS = layout.DIS


class Profile:
    SITES = candidate.SITES
    specification = staticmethod(prior.specification)
    cuts = staticmethod(prior.cuts)
    embedded = staticmethod(prior.embedded)
    incoming = staticmethod(prior.incoming)

    @staticmethod
    def gates(image,site,positions,*,retry=None):
        if site == "root_a":
            return prior.gates(image,site,positions)
        _, a, b, hit, miss = Profile.SITES[site]
        _, start, bypass, wide, _, end = LOOPS[site]
        require(hit==miss==end and a==wide-18, "dispatch extent")
        extra = ["lea r11, [rip + 0x1eca9b0]"] if site=="root_c" else []
        require(take(DIS,image,start,"cmp rcx, 2",f"jb {bypass:#x}",*extra,
                     "mov rsi, rcx","shr rsi, 1")==a,"dispatch prefix")
        require(take(DIS,image,a,"cmp rcx, 8",f"jl {a+11:#x}",f"jmp {positions['entry']:#x}",
                     f"jae {wide:#x}",f"jmp {b-13:#x}","nop","nop","nop")==wide,"two conditions")
        require(take(DIS,image,wide,"mov rax, rcx","cqo")==wide+5,"signed PC")
        cold = take(DIS,image,wide+5,"idiv rsi","add rax, rsi","mov r10d, 0xb504f333",
                    "mov rdx, rax","sar rdx, 1")
        back = ("mov rsi, rdx",f"jmp {wide:#x}") if retry is None else (f"jmp {retry:#x}",)
        tail = take(DIS,image,cold,f"jle {positions['cold']:#x}","cmp rdx, rsi",f"jge {end:#x}",*back)
        require(tail==b-13 and take(DIS,image,tail,"lea eax, [rcx + rcx*2 + 0x18]","shr esi, 1",
                "inc esi","shr eax, 3",f"jmp {wide+11:#x}")==b,"tiny tail")
        return {a+6:positions["entry"],cold:positions["cold"],positions["entry"]+7:positions["low"]}


def projection(raw,image,details,*,changed=("root_b","root_c")):
    with TemporaryDirectory() as tmp:
        g,_ = guarded_roots.build_from_stock(raw,Path(tmp)/"g")
    require(build.digest(g)==guarded_roots.EXPECTED,"baseline")
    expected = bytearray(g)
    body = list(DIS.disasm(image[START:END],START))
    result = {}
    for site in changed:
        _,a,b,*_ = candidate.SITES[site]
        _,start,bypass,wide,_,end = LOOPS[site]
        row = details[site]
        target = row["start"]
        tail = b-13
        expected[a:wide] = (bytes.fromhex("48 83 f9 08 7c 05 e9")+pack("<i",target-a-11)
                            +bytes.fromhex("73 05 eb")+pack("b",tail-a-15)+b"\x90"*3)
        expected[tail:b] = g[a+12:a+16]+g[tail:tail+7]+b"\xeb"+pack("b",wide+11-b)
        helper = list(DIS.disasm(image[target:target+row["size"]],target))
        edges = {i.address:i.operands[0].imm for i in body+helper if
                 (i.group(CS_GRP_JUMP) or i.mnemonic=="call") and i.operands[0].type==X86_OP_IMM}
        selected = {src:dst for src,dst in edges.items()
                    if a<=dst<b or bypass<=dst<end}
        require(selected=={start+4:bypass,a+4:a+11,a+11:wide,a+13:tail,tail-2:wide,
                           tail+11:wide+11,helper[-1].address:wide},"entry coverage",site,selected)
        result[site] = {hex(k):hex(v) for k,v in selected.items()}
    require(image==expected,"another byte changed")
    return result


def observe(image,details,*,changed=("root_b","root_c")):
    result = {}
    for site in changed:
        row = details[site]
        _,a,b,*_ = candidate.SITES[site]
        _,_,_,wide,_,end = LOOPS[site]
        events = []
        runner = shared.Probe(image,site,row)
        def record(vm,address,length,_):
            events.append((address-blocks.B,vm.reg_read(blocks.REG["eflags"]),
                           vm.reg_read(blocks.REG["r10"]),vm.reg_read(blocks.REG["rsi"])))
        extra = [row["signed_retry"]+8] if "signed_retry" in row else []
        for pc in [a+4,a+11,a+6,wide+5,b-13]+extra:
            runner.vm.hook_add(uc.UC_HOOK_CODE,record,begin=blocks.B+pc,end=blocks.B+pc)
        totals = {}
        for n in (0,1,2,3,4,5,6,7,8,9,31,32,3 << 34,roots.SIGN-1,roots.SIGN,roots.SIGN+1,roots.MASK-1):
            state = blocks.registers(Random(bench.SEED+n)) | {"rcx":n}
            events.clear()
            runner.run(state)
            pcs = [p[0] for p in events]
            if n < 2:
                require(not pcs,"tiny bypass")
            elif n < 8 or n >= roots.SIGN:
                require(pcs[:2]==[a+4,a+11] and events[0][1]==events[1][1] and
                        (events[1][1]&1)==int(n<8),"unsigned flag provenance")
                if n < 8:
                    require(pcs[2:]==[b-13],"tiny destination")
                else:
                    expected = ([wide+5]+extra*(runner.iterations-2)+[wide+5] if extra else
                                [wide+5]*runner.iterations)
                    require(pcs[2:]==expected and events[2][2:]==(state["r10"],n>>1)
                            and all(p[2]==roots.ROOT_LIMIT for p in events[3:]),"negative R10")
            else:
                require(pcs==[a+4,a+6],"positive classification")
            totals[str(n)] = len(events)
        for pc, new_op, n in ((a+4,0x72,roots.SIGN),(a+11,0x72,2)):
            # Verify the first incorrect edge alone. Deliberately do not
            # depend on the downstream paths after violating their domains.
            guest = shared.Probe(image,site,row)
            guest.vm.mem_write(blocks.B+pc,bytes([new_op]))
            stops = [wide+5,b-13,row["start"]]
            guest.vm.ctl_set_exits([blocks.B+x for x in stops])
            guest.vm.reg_write(blocks.REG["rcx"],n)
            guest.vm.emu_start(blocks.B+LOOPS[site][1],0,count=64)
            expected = row["start"] if n==roots.SIGN else wide+5
            require(guest.vm.reg_read(blocks.REG["rip"])==blocks.B+expected, "mutated destination")
        result[site] = dict(events=totals, wrong_signed=hex(row["start"]), wrong_unsigned=hex(wide+5))
    return result


def verify(raw,image,*,full=False,profile=Profile,expected=candidate.EXPECTED,changed=("root_b","root_c")):
    require(build.digest(image)==expected,"J digest")
    shape = layout.shape(raw,bridge.linear_image(raw),image,profile=profile,full=full)
    details = shape["roots"]
    values = shared.samples() | {3<<34}
    if full:
        norm,history = bench.history(raw)
        rows = trial.datasets(norm)
        values.update(n for seq,_ in rows.values() for n in seq)
    vectors,counts = shared.compare(raw,image,details,sorted(values),arithmetic=guarded_seed,guarded=True)
    result = dict(original=ORIGINAL,parent=guarded_roots.EXPECTED,candidate=expected,
                  layout=shape,edges=projection(raw,image,details,changed=changed),
                  dispatch=observe(image,details,changed=changed),
                  proof=guarded_seed.proof(),registers=split_paths.verify(raw,image,details,guarded=True),
                  vectors=vectors,signed=original.check_signed(raw,image,details),
                  controls=original.controls(raw,image,details),
                  traces=shared.trace(raw,image,arithmetic=guarded_seed))
    if full:
        sites=composed.sites("v24e")|{"tail":("tail",build.RX_END,build.CODE+shape["size"],0,0)}
        result.update(kernel=bridge.kernel(raw,image),references=inplace_closure.data_references(image,sites),
                      history=history,cases=bench.table(rows,counts)[1])
    return result


def check_directory(source, folder, *,verifier=verify):
    raw = source.read_bytes()
    product = folder/"stellaris"
    image = product.read_bytes()
    result = verifier(raw,image,full=True)
    with TemporaryDirectory(dir=folder) as tmp:
        work = Path(tmp).resolve()
        result["frames"] = layout.native_frames(work/"frames",raw,image,result["layout"])
        result["faults"] = piecewise_native.contexts(work,dict(stock=source.resolve(),dispatch=product.resolve()),
                                                     {"dispatch":result["layout"]["roots"]})
    require(product.read_bytes()==image,"changed product")
    return result


def checked_build(source,folder,*,assembler=candidate,verifier=verify):
    assembler.build_from_stock(source.read_bytes(),folder)
    result = check_directory(source,folder,verifier=verifier)
    data = (json.dumps(result,indent=1,sort_keys=True)+"\n").encode()
    with (folder/"proof.json").open("xb") as out:
        out.write(data)
    return result,data


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original", type=Path)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--replay",action="store_true")
    args=cli.parse_args()
    root=args.folder.resolve()
    if args.replay:
        result = check_directory(args.original,root)
        report = (root/"proof.json").read_bytes()
        require(json.loads(report)==json.loads(json.dumps(result)),"different report")
    else:
        result,report = checked_build(args.original,root)
    print("J",result["candidate"],build.digest(report))
