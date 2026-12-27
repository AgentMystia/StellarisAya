"""Exact edge and operand contracts for the split candidate."""
from io import BytesIO
from struct import pack_into

from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL, build
from patcher.split_roots import SITES
from . import bridge_layout as layout, piecewise_roots as previous, serial_vectors
from .root_flow import LOOPS, take, require


def specification(site):
    n, _, _, wide, _, end = LOOPS[site]
    low, high = ("edi", "ebx") if site == "root_a" else ("ecx", "r10d")
    def finish(target, cached=False):
        ops = ["add rax, rsi", "mov rdx, rax", "shr rdx, 1", "cmp rdx, rsi", f"jl @{target}"]
        if cached or site != "root_a":
            ops.append(f"mov {high}, 0xb504f333")
        return ops+[f"jmp {end:#x}"]
    blocks = {
        "entry": [f"mov rdx, {n}", "shr rsi, 0x1f", "jne @large"],
        "near": previous.specification(site, "near")["power"],
        "narrow": ["mov rsi, rdx", f"mov eax, {low}", "xor edx, edx", "div esi"]+finish("narrow"),
        "large": ["cmp esi, 2", "je @tangent", "cmp esi, 8", "jb @linear",
                  "cmp esi, 0x20000000", "jae @upper"],
        "power": previous.specification(site, "divide")["power"],
        "wide": ["mov rsi, rdx", f"mov rax, {n}", "cqo", "idiv rsi"]+finish("wide"),
        "linear": ["shr rdx, 0x12", "add edx, 0x10000", "jmp @middle"],
        "tangent": ["imul rdx, rdx, 0xa7c5ac5", "shr rdx, 0x2d", "add edx, 0xc350", "jmp @middle"],
        "upper": ["cmp esi, 0x5a82799a", "jae @cap", "lea edx, [rsi + 0x40000000]", "jmp @middle"],
        "cap": ["mov eax, 0xb504f334", "mul rdx", "add edx, 0x5a82799a"],
        "middle": [f"mov {high}, esi"],
        "cached": ["mov rsi, rdx", f"mov edx, {high}", f"mov eax, {low}", "div esi"]+finish("cached", True),
    }
    if site == "root_a":
        blocks["retry"] = ["mov rsi, rdx", "or rdx, rdi", "shr rdx, 0x20", f"jmp {wide:#x}"]
    return blocks


def gates(image, site, positions):
    dst = positions["entry"]
    if site != "root_a":
        require(SITES[site] == layout.bridge.SITES[site], "gate changed", site)
        return {layout.gate(image, site, dst): dst}
    _, a, b, hit, miss = SITES[site]
    require(a == 0x1c2c70e and b == hit == miss == LOOPS[site][-1], "split A placement")
    d = layout.DIS
    wide = take(d, image, a, "jno 0x1c2c731")
    require(wide == LOOPS[site][3] and take(d, image, wide, "mov rax, rdi", "cqo") == wide+5,
            "signed divide PC")
    branch = take(d, image, wide+5, "idiv rsi", "add rax, rsi", "mov rdx, rax", "jns 0x1c2c723",
                  "inc rdx", "sar rdx, 1", "cmp rdx, rsi")
    gate = take(d, image, branch, f"jl {positions['retry']:#x}", f"jmp {hit:#x}")
    require(gate == 0x1c2c731, "other initial path")
    positive = take(d, image, gate, "cmp rdi, 8")
    require(take(d, image, positive, f"jae {dst:#x}", "lea eax, [rdi + rdi*2 + 0x18]",
                 "shr esi, 1", "inc esi", "shr eax, 3", "mov edx, eax", "shr edx, 1",
                 "cmp edx, esi") == hit, "tiny sum")
    return {branch: positions["retry"], positive: dst}


def cuts(body):
    items = [(i.address, i.mnemonic) for i in body if i.mnemonic in ("idiv", "div")]
    require([op for _, op in items] == ["div", "idiv", "div"], "division sequence")
    return {name: pc for name, (pc, _) in zip(("narrow", "wide", "cached"), items, strict=True)}


def embedded(image, stop, details):
    """A near-jump byte occurs inside the validated SHR ECX,1 encoding."""
    result = {}
    for row in details.values():
        start = row["positions"]["near"]
        shift = take(layout.DIS, image, start, "mov rsi, rcx", "bsr rcx, rdx", "inc ecx")
        take(layout.DIS, image, shift, "shr ecx, 1", "mov eax, 1")
        require(image[shift:shift+7] == bytes.fromhex("d1 e9 b8 01 00 00 00"), "embedded JMP")
        target = shift+6+0x1b8
        if target < stop:
            result[shift+1] = target
    return result


def incoming(image, sites, *, other):
    """Check original-RX transfers separately from the decoded extension.

    The new A retry legitimately jumps back to the middle of the original
    interval. Its exact target is verified by specification(). Restrict
    the generic external-entry scan to the old RX extent. All new code is
    decoded independently up to the exact end of each FDE.
    """
    if build.digest(image) == ORIGINAL:
        return serial_vectors.incoming(image, sites, other=other)
    obj = ELFFile(BytesIO(image))
    require(obj.get_segment(3)["p_vaddr"] == build.RX_START, "original RX")
    projected = bytearray(image)
    size = build.RX_END-build.RX_START
    pack_into("<QQ", projected, obj["e_phoff"]+3*obj["e_phentsize"]+32, size, size)
    return serial_vectors.incoming(bytes(projected), sites, other=other)
