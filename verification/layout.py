"""Check the actual release file, its modified regions and the surrounding instructions."""

import bisect
import io
import json

from capstone import CS_ARCH_X86, CS_GRP_JUMP, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile

import patcher
from patcher import build, unwind
from . import append_alias, call_equivalence, contracts, frames, observer_flow, ordered_flow
from . import postcall, retain_flow, root_flow, search, trigger_flow

dis = Cs(CS_ARCH_X86, CS_MODE_64)
dis.detail = True


def verify_image(raw, actual, man, fast_limit):
    """Check the loaded program, independently of the selected edit set."""
    assert build.digest(actual) == man["sha256"]
    assert build.digest(raw) == man["original"] == build.SHA
    original, elf = (ELFFile(io.BytesIO(d)) for d in (raw, actual))
    contracts.verify_specializations(dis, raw, original, build.SITES)
    assert original["e_entry"] == elf["e_entry"] and original["e_type"] == elf["e_type"] == "ET_DYN"
    assert original.num_segments() + 1 == elf.num_segments()
    assert elf["e_phoff"] == unwind.PHDR and elf["e_phentsize"] == original["e_phentsize"]
    size = elf.num_segments() * elf["e_phentsize"]
    special = {"phoff": (32, 40), "phnum": (56, 58), "phdr": (unwind.PHDR, unwind.PHDR + size)}
    before, after = list(original.iter_segments()), list(elf.iter_segments())
    allowed = [(40, 48), (60, 62)]
    new_loads = [s for s in after if s["p_type"] == "PT_LOAD"]
    for x, y in zip(new_loads, new_loads[1:]):
        assert x["p_vaddr"] + x["p_memsz"] <= y["p_vaddr"]
    for s in new_loads:
        assert s["p_flags"] in (4, 5, 6)
        assert s["p_filesz"] <= s["p_memsz"] and s["p_offset"] + s["p_filesz"] <= len(actual)
        assert (s["p_vaddr"] - s["p_offset"]) % s["p_align"] == 0
    meta, fast = new_loads[-2:]
    assert meta["p_flags"] == 4 and meta["p_vaddr"] == unwind.META
    assert sum(s["p_flags"] == 5 for s in new_loads) == 2
    assert fast["p_flags"] == 5 and fast["p_align"] == 4096
    assert fast["p_vaddr"] == fast["p_offset"] == unwind.FAST == man["fast"]["address"]
    assert not any(actual[meta["p_offset"] + meta["p_filesz"]:fast["p_offset"]])
    assert fast["p_filesz"] == fast["p_memsz"] == man["fast"]["size"] <= fast_limit
    assert fast.data() == elf.get_section_by_name(".text.aya").data()
    assert build.digest(fast.data()) == man["fast"]["sha256"]
    notes = [s for s in before if s["p_type"] == "PT_NOTE"]
    note, = [s for s in after if s["p_type"] == "PT_NOTE"]
    assert note.data() == b"".join(s.data() for s in notes)
    for i, (x, y) in enumerate(zip(before, after)):
        if i in (0, 2):
            addr = unwind.PHDR if i == 0 else 0
            assert x["p_type"] == y["p_type"] and y["p_flags"] == 4
            assert y["p_vaddr"] == y["p_paddr"] == y["p_offset"] == addr
            assert y["p_memsz"] == y["p_filesz"] == unwind.PHDR + size - addr
            assert x["p_align"] == y["p_align"]
        elif x["p_type"] in ("PT_NOTE", "PT_GNU_EH_FRAME"):
            assert y["p_flags"] == 4
            if x["p_type"] == "PT_GNU_EH_FRAME":
                assert y["p_type"] == x["p_type"]
                assert y.data() == elf.get_section_by_name(".eh_frame_hdr").data()
        elif x["p_type"] == "PT_LOAD" and x["p_flags"] == 5:
            assert x["p_vaddr"] == y["p_vaddr"] and x["p_offset"] == y["p_offset"]
            assert y["p_vaddr"] + y["p_filesz"] <= build.LIMIT
            assert y["p_filesz"] == y["p_memsz"]
        else:
            assert x.header == y.header
    for s in original.iter_sections():
        if s.name in (".eh_frame_hdr", ".shstrtab") or not s.name:
            continue
        assert elf.get_section_by_name(s.name).header == s.header
    old, new = map(unwind.index, (original, elf))
    assert new[: len(old)] == old and new == sorted(new)
    for pc, fde in new[len(old):]:
        assert build.CODE <= pc < build.LIMIT or unwind.FAST <= pc < unwind.FAST + fast["p_memsz"]
        assert unwind.META <= fde < unwind.META + meta["p_filesz"]
    return original, elf, old, new, special, allowed


def verify(folder, raw, *, ordered=False, v11=False):
    actual = (folder / "stellaris").read_bytes()
    man = json.loads((folder / "manifest.json").read_text())
    fast_limit = 16384 if v11 in patcher.SIMD_BUILDS else 8192 if v11 else 4096
    original, elf, old, new, special, allowed = verify_image(raw, actual, man, fast_limit)
    sites = {k:v for k,v in build.SITES.items() if not (ordered or v11) or v[0] != "mark"}
    current = v11 in patcher.CURRENT_BUILDS
    precise = v11 in patcher.PRECISE_BUILDS
    if v11 == "v11s" or current:
        del sites["extract"]
    if current:
        del sites["update_hint"]
    if v11 in patcher.SERIAL_BUILDS:
        sites.update(build.SERIAL_SCANS)
    expected = set(sites)
    frames.verify(dis, original, elf, actual, sites, unwind, old, new,
                 strict=ordered or v11, ordered=ordered, v11=v11)
    if v11:
        options = set(build.V11)
        if v11 == "v11s" or current:
            options.add("stack_guard")
        if current:
            options.add("current_rows")
        if precise:
            options.difference_update(("child_prefetch","direct_merge"))
            options.add("precise_reads")
        if v11 in patcher.SIMD_BUILDS:
            options.add("simd_scans")
        if v11 in patcher.SINGLE_PASS_BUILDS:
            options.add("single_pass")
        if v11 in ("v19", "v20"):
            options.add("ordered_flag")
        if v11 == "v20":
            options.add("quad_scans")
        assert set(man["options"]) == options
    elif ordered:
        assert set(man["options"]) == build.ORDERED
        assert set(build.SITES) - expected == {"mark_merge", "mark_scale"}
        for pc in (0xa37d66, 0xa380f9):
            assert raw[pc:pc+11] == actual[pc:pc+11]
    else:
        contracts.verify_markers(dis, raw, actual, build.SITES)
    ordered_flow.verify(dis, raw, actual, original, base=ordered_flow.first(actual, dis))
    observer_flow.verify(raw, actual, strict=ordered or v11,
                         child=v11 and "child_prefetch" in man["options"], current=current,precise=precise)
    append_alias.static_checks(raw, actual, ordered=ordered, v11=v11)
    retain_flow.verify(raw, actual, current=current)
    postcall.verify(raw, actual)
    print("coordinate descent", root_flow.verify(dis, raw, actual, original, elf, unwind, build.SITES))
    trigger_flow.verify(dis, raw, original, actual, elf, unwind,
                     prefetch=v11 and "trigger_prefetch" in man["options"])
    print("synchronous call sites", call_equivalence.verify(
        raw, actual, prefetch=v11 and "trigger_prefetch" in man["options"])["calls"])
    verify_regions(raw, actual, man, sites, special, allowed)
    print(
        "verified",
        man["sha256"],
        len(expected),
        "sites,",
        len(old),
        "preserved FDEs,",
        len(new) - len(old),
        "additional, no other changes within the original image",
    )
    verify_sites(raw, actual, original, sites, old, v11=v11, precise=precise)


def verify_regions(raw, actual, man, sites, special, allowed):
    expected = set(sites)
    assert set(man["features"]) == {v[0] for v in sites.values()}
    assert sorted(r["name"] for r in man["regions"]) == sorted(expected | set(special) | {"kernels"})
    for r in man["regions"]:
        a, b = r["start"], r["end"]
        if r["name"] in special:
            assert (a, b) == special[r["name"]]
        elif r["name"] == "kernels":
            assert a == build.CODE and b <= build.LIMIT and not any(raw[a:b])
        else:
            assert (a, b) == sites[r["name"]][1:3]
        assert build.digest(raw[a:b]) == r["old_sha"]
        assert build.digest(actual[a:b]) == r["new_sha"]
        allowed.append((a, b))
    # Includes original read-only sections, writable data and all padding.
    prev = 0
    for a, b in sorted(allowed):
        assert prev <= a and raw[prev:a] == actual[prev:a], hex(prev)
        prev = b
    assert raw[prev:] == actual[prev : len(raw)]


def verify_sites(raw, actual, original, sites, old, *, v11, precise):
    # Derive enclosing ranges directly from this input ELF.
    addr, info = unwind._info(original)
    for name in sorted(sites):
        kind, a, b, h, m = sites[name]
        _, entry = old[bisect.bisect_right(old, (a, 1 << 40)) - 1]
        frame = info._parse_entry_at(entry - addr)
        lo = frame["initial_location"]
        hi = lo + frame["address_range"]
        assert lo <= a < b <= hi
        for ins in dis.disasm(raw[lo:hi], lo):
            if ins.group(CS_GRP_JUMP) and ins.operands[0].type == X86_OP_IMM:
                target = ins.operands[0].imm
                assert not (a < target < b and not a <= ins.address < b), (name, hex(ins.address))
        simd = v11 in patcher.SIMD_BUILDS and name in contracts.simd_sites(v11)
        if name not in contracts.PER_SITE and kind not in contracts.SCRATCH:
            loop = search.verify(dis, raw, actual, sites[name], precise=precise)
            assert loop.simd == simd, name
            quad = v11 == "v20" and name in contracts.simd_sites("v19")
            assert loop.lanes == (4 if quad else 8), name
            assert loop.single_pass == (simd and v11 in patcher.SINGLE_PASS_BUILDS), name
            search.verify_entry(dis.disasm(raw[lo:hi], lo), a, loop)
        site = ("serial_scans", *sites[name][1:]) if precise and name in build.PRECISE_SCANS else sites[name]
        contracts.verify(dis, raw, actual, name, site, simd=simd)
