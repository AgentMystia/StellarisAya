"""Preserve the SysV unwinder's original FDEs and describe the new code.

The moved loop bodies execute in the middle of existing stack frames.
Generate their .cfi directives from the precise original entry PCs, then
use the linker's own .eh_frame data for both those and the C++ leaf.
"""

import bisect
import io
import struct

from elftools.dwarf.callframe import FDE, CallFrameInfo
from elftools.elf.elffile import ELFFile

META = 0x57D0000  # R-- only, above the last original PT_LOAD (including bss)
FAST = 0x5910000  # RX only, separate from the read-only unwind table
PHDR = 0x7FF600   # zero padding following .rela.plt


def add_segment(image, original, offset, length):
    """Make room for one more program header without moving any old sections."""
    ph = original["e_phoff"]
    n, stride = original["e_phnum"], original["e_phentsize"]
    assert (ph, n, stride) == (64, 14, 56)
    headers = image[ph : ph + n * stride]
    size = len(headers) + stride
    first = original.get_segment(2)
    assert first["p_type"] == "PT_LOAD" and first["p_flags"] == 4
    assert first["p_offset"] == first["p_vaddr"] == 0
    assert first["p_memsz"] == first["p_filesz"] == 0x7FF5E8
    assert PHDR + size <= 0x800000 and not any(image[first["p_filesz"] : 0x800000])
    assert original.get_segment(0)["p_type"] == "PT_PHDR"
    struct.pack_into("<5Q", headers, 8, PHDR, PHDR, PHDR, size, size)
    struct.pack_into("<QQ", headers, 2 * stride + 32, PHDR + size, PHDR + size)
    headers.extend(struct.pack("<II6Q", 1, 5, offset, FAST, FAST, length, length, 4096))
    image[PHDR : PHDR + size] = headers
    # Only the relocated table is active. The original bytes stay intact.
    image[ph : ph + n * stride] = original.stream.getvalue()[ph : ph + n * stride]
    struct.pack_into("<Q", image, 32, PHDR)
    struct.pack_into("<H", image, 56, n + 1)


def _info(elf):
    sec = elf.get_section_by_name(".eh_frame")
    info = CallFrameInfo(
        io.BytesIO(sec.data()),
        sec.data_size,
        sec["sh_addr"],
        elf.get_dwarf_info().structs,
        for_eh_frame=True,
    )
    return sec["sh_addr"], info


def index(elf):
    hdr = elf.get_section_by_name(".eh_frame_hdr")
    data = hdr.data()
    addr = hdr["sh_addr"]
    assert data[:4] == b"\1\x1b\3\x3b"
    assert (
        addr + 4 + struct.unpack_from("<i", data, 4)[0]
        == elf.get_section_by_name(".eh_frame")["sh_addr"]
    )
    assert len(data) == 12 + 8 * struct.unpack_from("<I", data, 8)[0]
    return [(x + addr, y + addr) for x, y in struct.iter_unpack("<ii", data[12:])]


def _state(frame, ip):
    row = next(r for r in reversed(frame.get_decoded().table) if r["pc"] <= ip)
    if row["cfa"].reg != 7:
        raise ValueError("CFA is not relative to rsp")
    regs = {}
    for num, rule in row.items():
        if isinstance(num, int):
            if rule.type != "OFFSET":
                raise ValueError(f"unexpected register rule {rule}")
            regs[num] = rule.arg
    return row["cfa"].offset, regs


def directives(original, sites, path):
    table = index(original)
    addr, info = _info(original)
    rows = {}
    lines = [".macro original_frame name", "  .cfi_startproc"]
    for name, (_, ip, *_) in sites.items():
        if name in {"rarity", "extract"}:
            continue  # real call or in-place
        _, fde = table[bisect.bisect_right(table, (ip, 1 << 40)) - 1]
        frame = info._parse_entry_at(fde - addr)
        assert frame["initial_location"] <= ip < frame["initial_location"] + frame["address_range"]
        off, regs = rows[name] = _state(frame, ip)
        lines += [f"  .ifc \\name,{name}", f"    .cfi_def_cfa_offset {off}"]
        lines.extend(f"    .cfi_offset {r}, {v}" for r, v in regs.items())
        lines.append("  .endif")
    lines.append(".endm")
    path.write_text("\n".join(lines) + "\n")
    return rows


def add(image, original, linked, rows, code_addr, code_size):
    # Recover the linker's FDE addresses without rebasing a single instruction.
    addr, info = _info(linked)
    assert addr == META
    fast = linked.get_section_by_name(".fast")
    payload = fast.data() if fast else b""
    symbols = {
        sym["st_value"]: sym.name
        for sym in linked.get_section_by_name(".symtab").iter_symbols()
        if sym.name.startswith("lookup_") or sym.name in ("append_pair", "first_named")
    }
    old = index(original)
    new = []
    for fde in info.get_entries():
        if not isinstance(fde, FDE):
            continue
        ip = fde["initial_location"]
        end = ip + fde["address_range"]
        assert (code_addr <= ip < end <= code_addr + code_size
                or FAST <= ip < end <= FAST + len(payload))
        key = symbols[ip]
        if key != "first_named":
            name = key.removeprefix("lookup_") if key != "append_pair" else "append"
            assert _state(fde, ip) == rows[name], (name, rows[name], _state(fde, ip))
        new.append((ip, META + fde.offset))
    assert len(new) == len(symbols) and new
    body = linked.get_section_by_name(".eh_frame").data()
    body += bytes((-len(body)) % 8)
    base = META + len(body)
    frame = original.get_section_by_name(".eh_frame")["sh_addr"]
    table = bytearray(struct.pack("<4siI", b"\1\x1b\3\x3b", frame - base - 4, len(old) + len(new)))
    for x, y in old + sorted(new):
        table.extend(struct.pack("<ii", x - base, y - base))
    image += bytes((-len(image)) % 4096)
    offset = len(image)
    image += body + table
    size = len(image) - offset

    def ph(i):
        return original["e_phoff"] + i * original["e_phentsize"]

    def phs(typ):
        return [i for i, s in enumerate(original.iter_segments()) if s["p_type"] == typ]

    # Both original NOTE ranges are consecutive, with no padding or intervening
    # content. Keep their sections and GNU_PROPERTY. Reuse the freed slot for
    # the read-only index, preserving the original load addresses and RELRO.
    a, b = phs("PT_NOTE")
    s, t = original.get_segment(a), original.get_segment(b)
    assert s["p_offset"] + s["p_filesz"] == t["p_offset"]
    n = s["p_filesz"] + t["p_filesz"]
    struct.pack_into("<QQQ", image, ph(a) + 32, n, n, 4)
    struct.pack_into("<II6Q", image, ph(b), 1, 4, offset, META, META, size, size, 4096)
    (h,) = phs("PT_GNU_EH_FRAME")
    struct.pack_into(
        "<II6Q",
        image,
        ph(h),
        0x6474E550,
        4,
        offset + len(body),
        base,
        base,
        len(table),
        len(table),
        4,
    )
    # Section names make the new ranges visible to objdump and profilers.
    shoff = original["e_shoff"]
    count = original["e_shnum"]
    assert original["e_shentsize"] == 64
    headers = image[shoff : shoff + 64 * count]
    names = bytearray(original.get_section(original["e_shstrndx"]).data())
    idx = original.get_section_index(".eh_frame_hdr")
    struct.pack_into("<QQQ", headers, idx * 64 + 16, base, offset + len(body), len(table))
    sections = [
        (b".text.sre", 6, code_addr, code_addr, code_size),
        (b".eh_frame.sre", 2, META, offset, len(body)),
    ]
    if payload:
        assert fast["sh_addr"] == FAST and META + size <= FAST
        # libunwind-ptrace can derive the load bias from the last RX segment
        # even for frames in the first. Keep p_vaddr-p_offset identical.
        # These zero bytes are outside every PT_LOAD and never mapped.
        assert len(image) <= FAST
        image += bytes(FAST - len(image))
        add_segment(image, original, len(image), len(payload))
        sections.append((b".text.aya", 6, FAST, len(image), len(payload)))
        image += payload
    for name, flags, va, off, sz in sections:
        headers.extend(struct.pack("<II4QIIQQ", len(names), 1, flags, va, off, sz, 0, 0, 8, 0))
        names.extend(name + b"\0")
    struct.pack_into("<QQ", headers, original["e_shstrndx"] * 64 + 24, len(image), len(names))
    image += names
    image += bytes((-len(image)) % 8)
    struct.pack_into("<Q", image, 40, len(image))
    struct.pack_into("<H", image, 60, count + len(sections))
    image += headers
    updated = ELFFile(io.BytesIO(image))
    assert index(updated) == old + sorted(new)
    return dict(original_entries=len(old), new_entries=len(new), address=base, length=len(table))
