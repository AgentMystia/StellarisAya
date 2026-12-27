"""Bind all fast, exceptional and inline edges of the guarded root trial."""
from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM

from patcher import inplace
from patcher.guarded_roots import SITES
from . import bridge_layout, inline_small_layout as previous, split_layout
from .root_flow import LOOPS, START, END, require, take


DIS = bridge_layout.DIS
incoming = split_layout.incoming
embedded = previous.embedded
cuts = previous.cuts


def specification(site):
    n, _, _, wide, _, done = LOOPS[site]
    old = previous.specification(site)
    return {
        "entry": [f"mov rdx, {n}", "shr rsi, 0x1f", "je @low", "lea eax, [rsi - 8]",
                  "cmp eax, 0x1ffffff8", "jae @other"],
        "power": old["power"],
        "wide": old["wide"],
        "other": ["cmp esi, 2", "je @tangent", "cmp esi, 8", "jb @linear",
                  "cmp esi, 0x5a82799a", "jae @cap", "lea edx, [rsi + 0x40000000]", "jmp @wide"],
        "cap": old["cap"][:-1]+["jmp @wide"],
        "linear": old["linear"],
        "tangent": old["tangent"],
        "middle": old["middle"],
        "cached": old["cached"],
        "low": ["cmp edx, 0x20", "jb @exact"],
        "near": old["near"],
        "narrow": old["narrow"],
        "exact": ["lea eax, [rdx - 0x63]", "imul eax, edx", "mov edx, 0x2d8",
                  "sub edx, eax", "shr edx, 9", "jmp @narrow"],
        "cold": ["je @rounded", "adc rdx, 0"],
        "rounded": ["cmp rdx, rsi", f"jge {done:#x}", "mov rsi, rdx", f"or rdx, {n}",
                    "shr rdx, 0x20", f"jmp {wide:#x}"],
    }


def gates(image, site, positions, *, retry=None):
    n, _, _, wide, _, done = LOOPS[site]
    _, a, b, hit, miss = SITES[site]
    require(done == hit == miss and b == inplace.ROOTS[site][2], "bad gate", site)
    primary = site == "root_a"
    if primary:
        require(take(DIS, image, a, "jno 0x1c2c731") == wide, "A sign dispatch")
    cut = take(DIS, image, wide, f"mov rax, {n}", "cqo")
    require(cut == wide+5, "changed signed PC", site)
    joint = take(DIS, image, cut, "idiv rsi", "add rax, rsi")
    init = [] if primary else ["mov r10d, 0xb504f333"]
    cold = take(DIS, image, joint, *init, "mov rdx, rax", "sar rdx, 1")
    back = ("mov rsi, rdx",f"jmp {wide:#x}") if retry is None else (f"jmp {retry:#x}",)
    after = take(DIS, image, cold, f"jle {positions['cold']:#x}", "cmp rdx, rsi", f"jge {done:#x}",*back)
    gate = after if primary else a
    direct = take(DIS, image, gate, f"cmp {n}, 8")
    tiny = take(DIS, image, direct, f"jae {positions['entry']:#x}", f"lea eax, [{n} + {n}*2 + 0x18]")
    if primary:
        require(after == 0x1c2c731, "A primary entry")
        tail = ["mov edx, eax", "shr edx, 1", "cmp edx, esi"]
    else:
        require(after == b-13 and take(DIS, image, tiny, f"jmp {after:#x}") == wide, "B/C tiny jump")
        tiny = after
        tail = [f"jmp {joint:#x}"]+["nop"]*4
    require(take(DIS, image, tiny, "shr esi, 1", "inc esi", "shr eax, 3", *tail) == b,
            "wrong inline end", site)
    # The low-word JE crosses the 127-byte short-jump limit and is
    # itself an intentional rel32 inside the fully decoded helper.
    dispatch = positions["entry"]+7
    require(take(DIS, image, dispatch, f"je {positions['low']:#x}") == dispatch+6, "inner dispatch")
    return {direct:positions["entry"], cold:positions["cold"], dispatch:positions["low"]}


def edges(image, details):
    """The former F tail entries now lie inside an instruction or unused padding."""
    code = {i.address:i for i in DIS.disasm(image[START:END], START)}
    branches = {}
    for pc, op in code.items():
        if op.group(CS_GRP_JUMP) or op.mnemonic == "call":
            if op.operands[0].type == X86_OP_IMM:
                branches[pc] = op.operands[0].imm
            else:
                require(op.mnemonic == "call", "computed local jump")
    result = {}
    for site, (_, gate, stop, *_) in SITES.items():
        _, start, bypass, wide, _, end = LOOPS[site]
        row = details[site]
        body = list(DIS.disasm(image[row["start"]:row["start"]+row["size"]], row["start"]))
        transitions = branches | {i.address:i.operands[0].imm for i in body if i.group(CS_GRP_JUMP)}
        retry = body[-1].address
        require(transitions[retry] == wide, "cold retry destination")
        local = [src for src, dst in transitions.items() if dst == wide and src != retry]
        if site == "root_a":
            require(local == [0x1c2c72f], "A hot retry")
        else:
            tail = stop-13
            require(set(local) == {gate-2, tail-2}, "B/C initial and retry")
            require({pc:dst for pc,dst in transitions.items() if tail <= dst < stop}
                    == {gate+14:tail}, "other tiny edge")
            require({pc for pc,dst in transitions.items() if dst == wide+11} == {tail+7},
                    "other sum edge")
            require({pc for pc,dst in transitions.items() if bypass <= dst < end} == {start+4},
                    "other zero or one bypass")
        result[site] = dict(local=sorted(map(hex, local)), cold=hex(retry), signed=hex(wide+5))
    return result
