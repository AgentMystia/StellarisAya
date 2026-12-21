"""Check the actual release file, its modified regions and the surrounding instructions."""

import bisect
import io
import json

from capstone import CS_ARCH_X86, CS_GRP_JUMP, CS_GRP_RET, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile

from patcher import build, unwind

dis = Cs(CS_ARCH_X86, CS_MODE_64)
dis.detail = True


def scratch(ins, regs):
    """XMM0..4 and R10 may be overwritten. The audit also uses XMM5."""
    names = {ins.reg_name(reg) for reg in regs}
    return {
        "r10" if n.startswith("r10") else n
        for n in names
        if n.startswith("r10") or n in ("xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5")
    }


def liveness(image, addr, dirty, site):
    # Search functions use scalar / pointer arguments and integer returns.
    # Follow both edges to the next definition or ABI boundary. This tests
    # the surrounding original code, including loop-carried dependencies.
    work = [(addr, frozenset(dirty))]
    seen = set()
    while work:
        pc, regs = work.pop()
        if not regs or (pc, regs) in seen:
            continue
        seen.add((pc, regs))
        ins = next(dis.disasm(image[pc : pc + 15], pc, count=1))
        reads, writes = ins.regs_access()
        read = scratch(ins, reads)
        defined = scratch(ins, writes)
        if (
            ins.mnemonic in ("pxor", "xorps", "xorpd", "xor")
            and len(set(ins.op_str.split(", "))) == 1
        ):
            read = set()
        if ins.mnemonic.startswith("cmov"):
            defined = set()
        if any(ins.reg_name(n) in ("r10b", "r10w") for n in writes):
            defined.discard("r10")
        if read & regs:
            raise ValueError((site, hex(addr), hex(pc), ins.mnemonic, ins.op_str, read & regs))
        if ins.group(CS_GRP_RET) or ins.mnemonic in ("call", "ud2"):
            continue
        remaining = regs - defined
        if ins.group(CS_GRP_JUMP):
            assert ins.operands[0].type == X86_OP_IMM, (site, hex(pc))
            work.append((ins.operands[0].imm, remaining))
        if ins.mnemonic != "jmp":
            work.append((pc + ins.size, remaining))
    return len(seen)


def verify(folder, raw):
    actual = (folder / "stellaris").read_bytes()
    man = json.loads((folder / "manifest.json").read_text())
    assert build.digest(actual) == man["sha256"]
    assert build.digest(raw) == man["original"] == build.SHA
    original, elf = (ELFFile(io.BytesIO(d)) for d in (raw, actual))
    assert original["e_entry"] == elf["e_entry"] and original["e_type"] == elf["e_type"] == "ET_DYN"
    assert original.num_segments() == elf.num_segments()
    before, after = list(original.iter_segments()), list(elf.iter_segments())
    allowed = [(40, 48), (60, 62)]
    new_loads = [s for s in after if s["p_type"] == "PT_LOAD"]
    for x, y in zip(new_loads, new_loads[1:]):
        assert x["p_vaddr"] + x["p_memsz"] <= y["p_vaddr"]
    for s in new_loads:
        assert s["p_flags"] in (4, 5, 6)
        assert s["p_filesz"] <= s["p_memsz"] and s["p_offset"] + s["p_filesz"] <= len(actual)
        assert (s["p_vaddr"] - s["p_offset"]) % s["p_align"] == 0
    assert new_loads[-1]["p_flags"] == 4 and new_loads[-1]["p_vaddr"] == unwind.META
    assert sum(s["p_flags"] == 5 for s in new_loads) == 1
    for i, (x, y) in enumerate(zip(before, after)):
        off = original["e_phoff"] + i * original["e_phentsize"]
        if x["p_type"] in ("PT_NOTE", "PT_GNU_EH_FRAME"):
            assert y["p_flags"] == 4
            allowed.append((off, off + original["e_phentsize"]))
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
    assert all(build.CODE <= x < build.LIMIT and y >= unwind.META for x, y in new[len(old) :])
    expected = {k for k, v in build.SITES.items() if v[0] in man["features"]}
    assert sorted(r["name"] for r in man["regions"]) == sorted(expected | {"RX length", "kernels"})
    for r in man["regions"]:
        a, b = r["start"], r["end"]
        if r["name"] == "RX length":
            assert a == 264 and b == 280
        elif r["name"] == "kernels":
            assert a == build.CODE and b <= build.LIMIT and not any(raw[a:b])
        else:
            assert (a, b) == build.SITES[r["name"]][1:3]
        assert build.digest(raw[a:b]) == r["old_sha"]
        assert build.digest(actual[a:b]) == r["new_sha"]
        allowed.append((a, b))
    # Includes original read-only sections, writable data and all padding.
    prev = 0
    for a, b in sorted(allowed):
        assert prev <= a and raw[prev:a] == actual[prev:a], hex(prev)
        prev = b
    assert raw[prev:] == actual[prev : len(raw)]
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
    # Derive enclosing ranges directly from this input ELF.
    addr, info = unwind._info(original)
    for name in sorted(expected):
        kind, a, b, h, m = build.SITES[name]
        _, entry = old[bisect.bisect_right(old, (a, 1 << 40)) - 1]
        frame = info._parse_entry_at(entry - addr)
        lo = frame["initial_location"]
        hi = lo + frame["address_range"]
        assert lo <= a < b <= hi
        for ins in dis.disasm(raw[lo:hi], lo):
            if ins.group(CS_GRP_JUMP) and ins.operands[0].type == X86_OP_IMM:
                target = ins.operands[0].imm
                assert not (a < target < b and not a <= ins.address < b), (name, hex(ins.address))
        if kind in ("append", "rarity"):
            continue
        regs = ["r10", "xmm0", "xmm1", "xmm5"]
        if kind != "flags":
            regs.append("xmm2")
        if kind == "economy":
            regs.extend(["xmm3", "xmm4"])
        print(
            name,
            hex(a),
            "scratch dead, instructions inspected",
            liveness(raw, h, regs, name),
            liveness(raw, m, regs, name),
        )
