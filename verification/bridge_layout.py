"""Verify the three gates, RX tail, metadata and all inherited v24k bytes."""
from io import BytesIO
from struct import iter_unpack, unpack_from
import re

from elftools.dwarf.callframe import CallFrameInfo, CIE, FDE, ZERO
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL, V24E, V24K, bridge_roots as bridge, build, composed, inplace, unwind
from . import inplace_closure, inplace_evidence, linear_roots, native_samples
from . import piecewise_native, piecewise_roots as previous, serial_vectors
from .root_flow import START, END, LOOPS, require, take


DIS = linear_roots.DIS
digest = build.digest


def headers(raw, linear, image, *, sites=bridge.SITES):
    """Every original file byte outside the declared edits is fixed."""
    require(__debug__ and digest(raw) == ORIGINAL and digest(linear) == V24E, "wrong original or L")
    linear_roots.shape(raw, linear)
    inplace_evidence.identity(raw, linear, composed.sites("v24e"))
    parent = bytearray(raw)
    for _, a, b, *_ in composed.sites("v24k").values():
        parent[a:b] = image[a:b]
    require(digest(parent) == V24K, "other v24k edits")
    old, new = (ELFFile(BytesIO(x)) for x in (raw, image))
    text = new.get_section_by_name(".text.sre")
    frames = new.get_section_by_name(".eh_frame.sre")
    header = new.get_section_by_name(".eh_frame_hdr")
    names = new.get_section_by_name(".shstrtab")
    stop = build.CODE+text.data_size
    require(text["sh_flags"] == 6 and text["sh_offset"] == text["sh_addr"] == build.CODE
            and build.RX_END < build.CODE < stop < build.LIMIT and not any(raw[build.RX_END:build.LIMIT]),
            "tail placement")
    meta = (len(raw)+4095) & ~4095
    size = frames.data_size+header.data_size
    require(not any(image[len(raw):meta]) and frames["sh_offset"] == meta and
            frames["sh_addr"] == unwind.META and header["sh_offset"] == meta+frames.data_size
            and header["sh_addr"] == unwind.META+frames.data_size
            and frames["sh_flags"] == header["sh_flags"] == 2, "metadata layout")
    require(names["sh_offset"] == meta+size and names.data() ==
            old.get_section_by_name(".shstrtab").data()+b".text.sre\0.eh_frame.sre\0",
            "changed section names")
    end = names["sh_offset"]+names.data_size
    require(new["e_shoff"] == (end+7) & ~7 and not any(image[end:new["e_shoff"]])
            and new["e_shnum"] == old["e_shnum"]+2 and
            new["e_shoff"]+new["e_shnum"]*64 == len(image), "section headers")
    for s in old.iter_sections():
        if s.name not in ("", ".eh_frame_hdr", ".shstrtab"):
            require(new.get_section_by_name(s.name).header == s.header, "changed section", s.name)
    # Exactly one new read-only PT_LOAD. Neither the size of the old PT_PHDR
    # nor the number of executable pages changes.
    x = list(old.iter_segments())
    y = list(new.iter_segments())
    require(len(x) == len(y) == 14 and previous.pages(new)[:-1] == previous.pages(old),
            "load pages")
    require(dict(y[3].header) == dict(x[3].header, p_filesz=stop-build.RX_START, p_memsz=stop-build.RX_START),
            "RX size")
    notes = x[7].data()+x[8].data()
    require(y[7].data() == notes and
            dict(y[7].header) == dict(x[7].header, p_filesz=len(notes), p_memsz=len(notes), p_align=4),
            "NOTE bytes")
    for i, kind, off, va, length, align in (
            (8, "PT_LOAD", meta, unwind.META, size, 4096),
            (11, "PT_GNU_EH_FRAME", header["sh_offset"], header["sh_addr"], header.data_size, 4)):
        require(dict(y[i].header) == dict(p_type=kind, p_flags=4, p_offset=off, p_vaddr=va,
                p_paddr=va, p_memsz=length, p_filesz=length, p_align=align), "metadata segment", i)
    require(y[5]["p_vaddr"]+y[5]["p_memsz"] <= unwind.META, "metadata overlap")
    allowed = [(40, 48), (60, 62), (build.CODE, stop)]
    allowed += [(64+i*56, 64+(i+1)*56) for i in (3, 7, 8, 11)]
    allowed += [(a, b) for _, a, b, *_ in sites.values()]
    last = 0
    for a, b in sorted(allowed):
        require(last <= a < b <= len(raw) and linear[last:a] == image[last:a], "unlisted change", hex(a))
        last = b
    require(linear[last:] == image[last:len(raw)], "changed data or metadata")
    return old, new, frames, stop, size


def specification(site):
    body = previous.specification(site, "divide")
    n = LOOPS[site][0]
    high = "ebx" if site == "root_a" else "r10d"
    body["entry"] = [f"mov rdx, {n}", "shr rsi, 0x1f", f"mov {high}, esi", "jne @large"]
    body["large"] = ["cmp esi, 2", "je @tangent", "cmp esi, 8", "jae @power"]
    body["sum"] = [op for op in body["sum"] if op != "table"]
    return {k: v for k, v in body.items() if k not in ("small", "tiny", "negative")}


def gate(image, site, dst):
    _, a, b, hit, miss = bridge.SITES[site]
    require(hit == miss == LOOPS[site][-1], "wrong join", site)
    if site == "root_a":
        require(a == 0x1c2c737 and b == 0x1c2c744, "A placement")
        pc = take(DIS, image, a, "test rdi, -8", f"jne {dst:#x}")
    else:
        require(a+16 == b == LOOPS[site][3], "B or C placement", site)
        pc = take(DIS, image, a, "cmp rcx, 8", f"jae {dst:#x}", "lea esi, [rcx + 4]", "shr esi, 2")
    require(pc == b, "gate extent", site)
    return list(DIS.disasm(image[a:b], a))[1].address


def tail_entries(image, stop, redirects):
    """Reject all other direct rel32 or short transfers into the tail page padding."""
    rx = image[build.RX_START:stop]
    found = {}
    for op in re.finditer(rb"[\xe8\xe9]|\x0f[\x80-\x8f]", rx):
        if op.end()+4 > len(rx):
            continue
        origin = build.RX_START+op.start()
        target = build.RX_START+op.end()+4+unpack_from("<i", rx, op.end())[0]
        if build.RX_END <= target < stop:
            found[origin] = target
    require(found == redirects, "unaccounted near entry", found)
    for pc in range(build.RX_END-129, build.RX_END):
        if image[pc] == 0xeb or 0x70 <= image[pc] <= 0x7f or 0xe0 <= image[pc] <= 0xe3:
            require(pc+2+unpack_from("b", image, pc+1)[0] < build.RX_END, "short entry", hex(pc))
    elf = ELFFile(BytesIO(image))
    values = [s["st_value"] for s in elf.get_section_by_name(".dynsym").iter_symbols()]
    require(all(not build.RX_END <= p < stop for p in values), "symbol inside tail")
    for key in (".rela.dyn", ".rela.plt"):
        for at, info, addend in iter_unpack("<QQq", elf.get_section_by_name(key).data()):
            require(all(not build.RX_END <= p < stop for p in (at, addend, values[info >> 32]+addend)),
                    "relocation inside tail")


def shape(raw, linear, image, *, full=False, profile=None):
    sites = bridge.SITES if profile is None else profile.SITES
    old, new, section, stop, meta_size = headers(raw, linear, image, sites=sites)
    before, after = unwind.index(old), unwind.index(new)
    require(len(before) == 147531 and after[:-3] == before and sorted(after) == after, "unwind prefix")
    base, old_fdes = unwind._info(old)
    parent = old_fdes._parse_entry_at(dict(before)[START]-base)
    require(parent["initial_location"] == START and START+parent["address_range"] == END, "root function")
    info = CallFrameInfo(BytesIO(section.data()), section.data_size, unwind.META,
                         new.get_dwarf_info().structs, for_eh_frame=True)
    cie, *fdes, zero = info.get_entries()
    require(isinstance(cie, CIE) and cie["augmentation"] == b"zR" and cie["return_address_register"] == 16
            and isinstance(zero, ZERO) and zero.offset+4 == section.data_size and len(fdes) == 3,
            "unsupported new unwind records")
    cursor = build.CODE
    details, redirects = {}, {}
    for site, fde, (dst, slot) in zip(LOOPS, fdes, after[-3:], strict=True):
        require(isinstance(fde, FDE) and fde["initial_location"] == dst == (cursor+31) & ~31
                and slot == unwind.META+fde.offset and fde.lsda_pointer is None, "new FDE", site)
        padding = list(DIS.disasm(image[cursor:dst], cursor))
        require(sum(i.size for i in padding) == dst-cursor and all(i.mnemonic == "nop" for i in padding),
                "non-padding between blocks", site)
        size = fde["address_range"]
        cursor = dst+size
        rule = unwind._state(parent, LOOPS[site][1])
        require(unwind._state(parent, LOOPS[site][-1]) == rule and
                all(unwind._state(fde, p) == rule for p in range(dst, cursor)), "frame mismatch", site)
        spec = specification(site) if profile is None else profile.specification(site)
        positions, body = previous.decode(image, site, None, dst, size, expected=spec)
        if profile is None:
            redirects[gate(image, site, dst)] = dst
            div, = (i.address for i in body if i.mnemonic == "div")
            cuts = dict(short=div)
        else:
            redirects.update(profile.gates(image, site, positions))
            cuts = profile.cuts(body)
        details[site] = dict(start=dst, size=size, positions=positions, instructions=len(body), **cuts)
    require(cursor == stop, "trailing instruction")
    instructions, states = linear_roots.frame(image)
    require(states == linear_roots.frame(raw)[1], "inline frame rule")
    result = dict(roots=details, old_frames=len(before), new_frames=len(after),
                  instructions=instructions, code=build.CODE, size=stop-build.CODE, metadata=meta_size)
    if full:
        embedded = {} if profile is None else profile.embedded(image, stop, details)
        require(redirects.keys().isdisjoint(embedded), "embedded real branch")
        tail_entries(image, stop, redirects | embedded)
        if embedded:
            result["embedded_rel32"] = {hex(pc): hex(dst) for pc, dst in embedded.items()}
        sites = composed.sites("v24e")
        result["edges"] = inplace_closure.frames(image, sites)
        scan = serial_vectors.incoming if profile is None else profile.incoming
        result["incoming"] = {k: scan(blob, {}, other=inplace_closure.guarded(sites))
                              for k, blob in (("stock", raw), ("bridge", image))}
    return result


def native_frames(folder, raw, image, layout):
    """Construct stack probes from the original CFA and saved slots only."""
    elf = ELFFile(BytesIO(raw))
    base, info = unwind._info(elf)
    index = unwind.index(elf)
    parent = info._parse_entry_at(dict(index)[START]-base)
    last = info._parse_entry_at(index[-1][1]-base)
    end = last["initial_location"]+last["address_range"]
    gaps = 141626
    groups = [[]]
    for site, (_, guard, *_) in LOOPS.items():
        entry = layout["roots"][site]
        start = entry["start"]
        require(end <= start, "overlapping frame ranges")
        # Each private INT3 range needs a five-byte return jump after
        # its final sample. Adjacent live FDEs use separate fixtures.
        if groups[-1] and end+5 > start:
            groups.append([])
        gaps += int(end < start)
        end = start+entry["size"]
        depth, slots = unwind._state(parent, guard)
        saved = sorted(slots, key=slots.get, reverse=True)
        padding = depth-8*len(saved)
        require(saved[0] == 16 and all(slots[r] == -8*(i+1) for i, r in enumerate(saved))
                and 0 <= padding <= 4096 and not padding % 8, "noncontiguous stack")
        pushes = tuple(native_samples.REGISTERS[r] for r in saved[1:])
        groups[-1].append(native_samples.Range(site, start, end, pushes, padding))
    return piecewise_native.sample_frames(folder, image, layout, groups, gaps)


def damage(raw, linear, image):
    """Exercise structural checks below the product digest, using private copies."""
    sites = shape(raw, linear, image)["roots"]
    section = ELFFile(BytesIO(image)).get_section_by_name(".eh_frame.sre")
    cfa = section["sh_offset"]+section.data().index(b"\x0e\x80\x01")+1
    experiments = (
        ("base", inplace.INSERT["insert_key"][1]+2, 1, "other v24k edits"),
        ("metadata", 64+8*56+4, 1, "metadata segment"),
        ("cfa", cfa, 8, "frame mismatch"),
        ("unlisted", LOOPS["root_c"][3]+7, 8, "unlisted change"),
        ("threshold", bridge.SITES["root_a"][1]+3, 8, "root instruction"),
        ("divider", sites["root_b"]["short"]+1, 8, "unexpected seed instruction"),
    )
    result = {}
    mutant = bytearray(image)
    for test, pc, mask, expected in experiments:
        mutant[pc] ^= mask
        try:
            shape(raw, linear, bytes(mutant))
        except ValueError as exc:
            require(exc.args[0] == expected, "wrong structural rejection", test, exc.args)
            result[test] = dict(pc=hex(pc), mask=mask, reason=expected)
        else:
            raise ValueError("unobserved structural mutation", test)
        mutant[pc] ^= mask
    require(mutant == image, "uncleared mutation")
    return result
