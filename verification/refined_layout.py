"""Check the mapping and every redirect, even those disabled in v21b.

The linked game is the source for all byte and frame checks. The manifest
can only narrow the allowed ranges. It cannot authorize another site.
"""
from bisect import bisect_right
from collections import Counter
from io import BytesIO

from capstone.x86_const import X86_OP_IMM
from elftools.dwarf.callframe import CallFrameInfo, FDE

from patcher import build, refined, unwind
from . import frames, layout, serial_vectors
from .root_flow import require

DIS = layout.dis
STORES = {"visibility": [(8, "rsp + 0x10"), (8, "rsp - 8")],
          "release_hint": [(8, "rsp - 8")]}


def extra_exits(name, hit, miss):
    if name == "visibility":
        return {hit, miss, hit - 6}
    if name == "release_hint":
        return {hit + 9, miss}
    return {hit, miss}


def frame_rules(raw, data, original, elf, sites, old, new):
    addr, stock_info = unwind._info(original)
    meta = elf.get_section_by_name(".eh_frame.sre")
    require(meta["sh_addr"] == unwind.META and meta["sh_flags"] == 2, "frame metadata")
    require(meta["sh_addr"] + meta.data_size == elf.get_section_by_name(".eh_frame_hdr")["sh_addr"],
            "frame index placement")
    info = CallFrameInfo(BytesIO(meta.data()), meta.data_size, meta["sh_addr"],
                         elf.get_dwarf_info().structs, for_eh_frame=True)
    ranges = {}
    for name in (".text.sre", ".text.aya"):
        section = elf.get_section_by_name(name)
        start = section["sh_addr"]
        require(section["sh_flags"] == 6 and section["sh_offset"] == start, "bad code section", name)
        segment, = [seg for seg in elf.iter_segments() if seg["p_type"] == "PT_LOAD"
                    and seg["p_vaddr"] <= start < seg["p_vaddr"] + seg["p_memsz"]]
        require(segment["p_flags"] == 5 and segment["p_offset"] == segment["p_vaddr"] and
                segment["p_vaddr"] + segment["p_filesz"] == start + section.data_size,
                "unaccounted mapped code", name)
        ranges[start] = start + section.data_size
    indexed = dict(new[len(old):])
    require(len(new)-len(old) == len(indexed), "duplicate frame")
    next_pc = dict((start,start) for start in ranges)
    result = {}
    redirected = {}
    for name, (_, a, b, hit, miss) in sites.items():
        if name == "rarity":
            continue
        ins = list(DIS.disasm(data[a:b], a))
        require(ins and ins[0].mnemonic == "jmp" and ins[0].operands[0].type == X86_OP_IMM
                and ins[0].size == 5 and data[a+5:b] == bytes([0x90])*(b-a-5),
                "unsupported redirect", name)
        dst = ins[0].operands[0].imm
        require(dst in indexed and dst not in redirected, "missing or duplicate target", name)
        redirected[dst] = name
    require(redirected.keys() == indexed.keys(), "uncovered added frame")
    for dst, frame in sorted(indexed.items()):
        name = redirected[dst]
        _, a, b, hit, miss = sites[name]
        original_pc, original_slot = old[bisect_right(old, (a,1<<40))-1]
        parent = stock_info._parse_entry_at(original_slot - addr)
        require(original_pc <= a < b <= original_pc + parent["address_range"],
                "redirect outside native frame", name)
        first = unwind._state(parent, a)
        item = info._parse_entry_at(frame - meta["sh_addr"])
        require(isinstance(item, FDE) and item["initial_location"] == dst and
                item.lsda_pointer is None and item.cie["return_address_register"] == 16,
                "invalid added frame", name)
        limit = dst + item["address_range"]
        region, = [k for k,v in ranges.items() if k <= dst < limit <= v]
        gap = next_pc[region]
        require(gap <= dst and dst-gap < 32, "frame overlap or unexplained padding", name)
        padding = list(DIS.disasm(data[gap:dst],gap))
        require(sum(i.size for i in padding)==dst-gap and all(i.mnemonic=="nop" for i in padding),
                "executable code between frames", name)
        next_pc[region] = limit
        exits = extra_exits(name, hit, miss)
        for target in exits:
            require(original_pc <= target < original_pc+parent["address_range"] and
                    unwind._state(parent, target) == first, "inconsistent unwind on return", name)
        writes = []
        count = frames.walk(DIS, data[dst:limit], item, unwind._state, first, exits, writes)
        stores = [w for w in writes if w]
        require(Counter(stores) == Counter(STORES.get(name, [])), "write inventory", name, stores)
        result[name] = dict(start=hex(dst), bytes=limit-dst, instructions=count, stores=stores,
                            exits=sorted(map(hex, exits)))
    require(next_pc == ranges, "uncovered executable tail")
    return result


def verify(raw, data, manifest, groups=tuple(refined.GROUPS)):
    if not __debug__:
        raise RuntimeError("the verifier requires Python assertions")
    sites, active, options = refined.selection(groups)
    original, elf, old, new, special, allowed = layout.verify_image(raw, data, manifest, 8192)
    layout.verify_regions(raw, data, manifest, sites, special, allowed)
    require(set(manifest["options"])==options and set(manifest["features"])==active, "unexpected build")
    require(len(old)==147531 and len(new)-len(old)==len(sites)-int("rarity" in sites),
            "unwind coverage")
    require(elf.get_section_by_name(".text.sre")["sh_addr"] == build.CODE, "unexpected tail")
    meta, fast = [s for s in elf.iter_segments() if s["p_type"]=="PT_LOAD"][-2:]
    require(meta["p_memsz"]==meta["p_filesz"] and
            meta.data()==elf.get_section_by_name(".eh_frame.sre").data()+
                         elf.get_section_by_name(".eh_frame_hdr").data(), "unexpected metadata")
    require(fast["p_vaddr"]==unwind.FAST, "unexpected extension")
    other = {k:v for k,v in sites.items() if k not in build.PRECISE_SCANS}
    entries = {label:serial_vectors.incoming(blob, {}, other=other)
               for label,blob in (("original",raw),("candidate",data))}
    rows = frame_rules(raw, data, original, elf, sites, old, new)
    return dict(frames=rows, entries=entries, original_frames=len(old), extra_frames=len(rows),
                instructions=sum(r["instructions"] for r in rows.values()),
                stores=sum(len(r["stores"]) for r in rows.values()), edits=len(sites))
