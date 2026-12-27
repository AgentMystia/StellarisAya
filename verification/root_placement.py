"""A full-byte reconstruction plus independent control-flow checks at C."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from random import Random
from struct import pack, pack_into, unpack_from
from tempfile import TemporaryDirectory

from capstone import CS_GRP_JUMP
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.elf.elffile import ELFFile

from benchmarks import compact_roots as bench, piecewise_roots as trial
from patcher import build, piecewise, root_placement as placement, unwind
from . import blocks, bridge_layout as layout, guarded_layout, guarded_seed
from . import mutation_refinement_roots as roots, piecewise_native, piecewise_roots, split_paths, split_roots
from .root_flow import LOOPS, require, take


RECEIPT = Path(__file__).with_name("guarded_evidence.json")
DIS = layout.DIS
C, WIDTH, GATE = 0x3829900, 315, 0x1c2cc70


def reconstruction(base, gate, shift):
    """Predict every output byte from G, separately from the source assembler."""
    require(build.digest(base) == placement.g.EXPECTED, "unverified G")
    data = bytearray(base)
    if shift:
        require(shift == 32 and not any(base[C+WIDTH:C+WIDTH+shift]), "helper padding")
        data[C:C+WIDTH+shift] = b"\x90"*shift+base[C:C+WIDTH]
        for op in DIS.disasm(base[C:C+WIDTH], C):
            if op.group(CS_GRP_JUMP) and not C <= op.operands[0].imm < C+WIDTH:
                require(op.operands[0].imm in (0x1c2cc80, 0x1c2ccc4) and op.imm_size == 4,
                        "unexpected external branch", op.address)
                pack_into("<i",data,op.address+shift+op.imm_offset,
                          op.operands[0].imm-op.address-op.size-shift)
        # The signed JLE entry moves by the same amount.
        pack_into("<i",data,0x1c2cc99,0x3829a1d+shift-0x1c2cc9d)
        old = ELFFile(BytesIO(base))
        frame = old.get_section_by_name(".eh_frame.sre")
        index = old.get_section_by_name(".eh_frame_hdr")
        last, pointer = unwind.index(old)[-1]
        require(last == C, "unexpected anchor")
        code_len = old["e_shoff"]+64*old.get_section_index(".text.sre")+32
        ph = old["e_phoff"]+3*old["e_phentsize"]
        for fmt, at in (("<i",frame["sh_offset"]+pointer-unwind.META+8),
                        ("<i",index["sh_offset"]+index.data_size-8),
                        ("<Q",code_len), ("<Q",ph+32), ("<Q",ph+40)):
            pack_into(fmt,data,at,unpack_from(fmt,base,at)[0]+shift)
    if gate:
        # The immediate now has four bytes. The former LEA moves to
        # the beginning of the 13-byte tiny block, before the same SHR.
        data[GATE:GATE+16] = bytes.fromhex("48 81 f9 08 00 00 00 0f 83")+pack(
            "<i",C+shift-GATE-13)+bytes.fromhex("eb 28 90")
        tail = 0x1c2cca7
        data[tail:tail+13] = base[GATE+10:GATE+14]+base[tail:tail+7]+bytes.fromhex("eb d7")
    else:
        pack_into("<i",data,GATE+6,C+shift-GATE-10)
    return bytes(data)


def verify_layout(raw, linear, base, image, role, old):
    gate, shift = placement.factors(role)
    require(build.digest(image)==placement.EXPECTED[role] and image==reconstruction(base,gate,shift),
            "unregistered byte change",role)
    original, elf, section, stop, _ = layout.headers(raw,linear,image,sites=placement.g.SITES)
    require(stop==C+WIDTH+shift, "unexpected RX end")
    idx = unwind.index(elf)
    require(idx[:-1] == unwind.index(ELFFile(BytesIO(base)))[:-1] and idx[-1][0] == C+shift,
            "other FDE changed")
    table = CallFrameInfo(BytesIO(section.data()),section.data_size,unwind.META,
                          elf.get_dwarf_info().structs,for_eh_frame=True)
    frame = table._parse_entry_at(idx[-1][1]-unwind.META)
    require(isinstance(frame,FDE) and frame["initial_location"]==C+shift
            and frame["address_range"]==WIDTH and frame.lsda_pointer is None, "C frame")
    addr, parser = unwind._info(original)
    parent = parser._parse_entry_at(dict(idx)[layout.START]-addr)
    rule = unwind._state(parent,GATE)
    require(rule[0]==128 and all(unwind._state(frame,pc)==rule for pc in range(C+shift,stop)),
            "C stack rules")
    details, jumps = {}, {}
    for site, prev in old["roots"].items():
        a = prev["start"]+(shift if site=="root_c" else 0)
        pos, code = piecewise_roots.decode(image,site,None,a,prev["size"],
                                          expected=guarded_layout.specification(site))
        details[site] = dict(start=a,size=prev["size"],positions=pos,
                             instructions=len(code),**guarded_layout.cuts(code))
        if site=="root_c" and gate:
            require(take(DIS,image,GATE,"cmp rcx, 8",f"jae {a:#x}","jmp 0x1c2cca7","nop")==0x1c2cc80,
                    "relocated guard")
            require(take(DIS,image,0x1c2cca7,"lea eax, [rcx + rcx*2 + 0x18]", "shr esi, 1",
                         "inc esi", "shr eax, 3", "jmp 0x1c2cc8b")==0x1c2ccb4, "relocated LEA")
            jumps.update({GATE+7:a,0x1c2cc97:pos["cold"],a+7:pos["low"]})
        else:
            jumps.update(guarded_layout.gates(image,site,pos))
    masked = guarded_layout.embedded(image,stop,details)
    require(jumps.keys().isdisjoint(masked),"real branch misclassified")
    layout.tail_entries(image,stop,jumps | masked)
    layout.linear_roots.frame(image)
    return dict(roots=details,old_frames=147531,new_frames=147534,gate=gate,shift=shift)


def vectors(raw, image, row, values):
    old, new = roots.Run(raw,"root_c"), split_roots.Probe(image,"root_c",row)
    rng = Random(bench.SEED)
    faults = 0
    for n in values:
        state = blocks.registers(rng) | {"rcx":n}
        state["eflags"] |= rng.getrandbits(16) & (roots.STATUS | 0x400)
        require(old.run(state)==new.run(state) and old.faults==new.faults, "C state",n)
        require(guarded_seed.divisions("root_c",n)==
                (new.counts["cached"]+new.counts["narrow"],new.counts["wide"]+new.iterations),
                "C cost",n)
        faults += int(bool(new.faults))
    return dict(inputs=len(values),faults=faults)


def verify(root):
    raw = piecewise.STOCK.read_bytes()
    linear = (piecewise.BASE.parents[1]/"v24e/stellaris").read_bytes()
    base = (root/"base/stellaris").read_bytes()
    old = json.loads(RECEIPT.read_bytes())
    require(old["candidate"] == placement.g.EXPECTED, "G receipt")
    values = sorted(split_roots.samples() | {n for seq,_ in trial.datasets(bench.history(raw)[0]).values()
                                             for n in seq})
    checks = {}
    paths = {"stock":piecewise.STOCK}
    with TemporaryDirectory(dir=root) as tmp:
        work = Path(tmp).resolve()
        for role in placement.EXPECTED:
            path = paths[role] = root/role/"stellaris"
            image = path.read_bytes()
            shape = verify_layout(raw,linear,base,image,role,old["layout"])
            c = shape["roots"]["root_c"]
            smt = split_paths.root(image,"root_c",c,guarded=True)
            require(smt["paths"]==old["registers"]["final"]["root_c"]["paths"] or role in ("move","both"),
                    "changed C paths")
            if role in ("move","both"):
                for label, record in smt["paths"].items():
                    original = old["registers"]["final"]["root_c"]["paths"][label]
                    require(record == original | {"cuts":[hex(int(u,16)+(32 if int(u,16)>=C else 0))
                                                          for u in original["cuts"]]}, "changed paths",label)
            checks[role] = dict(layout=shape,proof=smt,identity=build.digest(image),
                                vectors=vectors(raw,image,c,values),
                                frames=layout.native_frames(work/role,raw,image,shape))
            print("verified",role,checks[role]["vectors"],flush=True)
        faults = piecewise_native.contexts(work,paths,{k:v["layout"]["roots"] for k,v in checks.items()})
    require(faults["native"]==old["faults"]["native"],"fault mismatch")
    result = dict(roles=checks,faults=faults)
    with (root/"proof.json").open("x") as out:
        json.dump(result,out,indent=1,sort_keys=True)
        out.write("\n")
    return result


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    args = cli.parse_args()
    verify(args.folder.resolve())
