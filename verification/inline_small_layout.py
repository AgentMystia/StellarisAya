"""Check inline-small entry edges and bind the two power paths to machine code."""
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM

from patcher import bridge_roots, build, inplace, split_roots
from patcher.inline_small_roots import SITES
from . import bridge_layout as layout, inplace_closure, linear_roots, register_paths
from . import serial_vectors, split_layout
from .root_flow import START, END, LOOPS, take, require


DIS = layout.DIS
incoming = serial_vectors.incoming


def specification(site):
    old = split_layout.specification(site)
    n = LOOPS[site][0]
    return {
        "entry": [f"mov rdx, {n}", "shr rsi, 0x1f", "cmp esi, 8", "jb @lower",
                  "cmp esi, 0x20000000", "jae @upper"],
        "power": old["near"],
        "wide": old["wide"],
        "upper": old["upper"],
        "cap": old["cap"]+["jmp @middle"],
        "linear": old["linear"],
        "lower": ["test esi, esi", "je @near", "cmp esi, 2", "jne @linear"],
        "tangent": old["tangent"][:-1],
        "middle": old["middle"],
        "cached": old["cached"],
        "near": old["near"],
        "narrow": old["narrow"],
    }


def cuts(body):
    ops = [(i.address, i.mnemonic) for i in body if i.mnemonic in ("div", "idiv")]
    require([v for _, v in ops] == ["idiv", "div", "div"], "unknown divider")
    return {name: pc for name, (pc, _) in zip(("wide", "cached", "narrow"), ops, strict=True)}


def embedded(image, stop, details):
    result = {}
    for kind in ("power", "near"):
        selected = {k:{"positions":{"near":v["positions"][kind]}} for k, v in details.items()}
        result.update(split_layout.embedded(image, stop, selected))
    return result


def gates(image, site, positions):
    n, _, _, wide, _, end = LOOPS[site]
    _, a, b, yes, no = SITES[site]
    require(b == inplace.ROOTS[site][2] and yes == no == end, "gate boundaries")
    target = positions["entry"]
    branch = take(DIS, image, a, f"cmp {n}, 8")
    start = take(DIS, image, branch, f"jae {target:#x}", f"lea eax, [{n} + 0xd]")
    if site == "root_a":
        require(a == 0x1c2c737 and take(DIS, image, start, "shr eax, 2", "mov edx, eax",
                "jmp 0x1c2c723", "nop") == b, "A small exit")
    else:
        tail = b-7
        require(take(DIS, image, start, f"jmp {tail:#x}", "nop") == wide, "small entry")
        require(take(DIS, image, wide, "mov rax, rcx", "cqo") == wide+5, "signed PC")
        joint = take(DIS, image, wide+5, "idiv rsi", "add rax, rsi")
        sign = take(DIS, image, joint, "mov r10d, 0xb504f333", "mov rdx, rax")
        require(take(DIS, image, sign, f"jns {sign+5:#x}", "inc rdx", "sar rdx, 1", "cmp rdx, rsi",
                     f"jge {end:#x}", "mov rsi, rdx", "or rdx, rcx",
                     "shr rdx, 0x20", f"jmp {wide:#x}") == tail, "signed back edge")
        require(take(DIS, image, tail, "shr eax, 2", f"jmp {joint:#x}", "nop", "nop") == b,
                "tiny continuation")
    return {branch: target}


def local_edges(image, current):
    """Compute all static successors from the guard, including infeasible edges."""
    body = list(DIS.disasm(image[START:END], START))
    incoming = defaultdict(list)
    for i in body:
        if i.group(CS_GRP_JUMP) or i.mnemonic == "call":
            if i.operands[0].type == X86_OP_IMM:
                incoming[i.operands[0].imm].append(i.address)
            else:
                require(i.mnemonic == "call", "indirect jump", hex(i.address))
    checks = {}
    for site in ("root_b", "root_c"):
        _, entry, bypass, wide, _, done = LOOPS[site]
        _, gate, stop, *_ = SITES[site]
        tail = stop-7
        code, _ = register_paths.root_code(image, site)
        branch = code[gate+4]
        require(branch.mnemonic == "jae" and build.CODE <= branch.operands[0].imm < build.LIMIT,
                "expected external positive path", site)
        outside = {done, branch.operands[0].imm}
        reached, pending = set(), [entry]
        while pending:
            pc = pending.pop()
            if pc in reached or pc in outside:
                continue
            require(pc in code, "unknown edge", site, hex(pc))
            reached.add(pc)
            op = code[pc]
            if op.group(CS_GRP_JUMP):
                require(op.operands[0].type == X86_OP_IMM, "indirect edge")
                pending.append(op.operands[0].imm)
            if op.mnemonic != "jmp":
                pending.append(pc+op.size)
        require(incoming[bypass] == [entry+4] and all(not incoming[p] for p in range(bypass+1, done)),
                "zero/one bypass", site)
        tail_entries = {p:incoming[p] for p in range(tail, stop) if incoming[p]}
        actual = reached & set(range(tail, stop))
        if current:
            require(tail_entries == {tail:[gate+13]} and actual == {tail, tail+3}
                    and incoming[wide+11] == [tail+3], "unexpected small path", site)
            require(code[wide+8].mnemonic == "add" and code[wide+8].size == 3
                    and code[tail].mnemonic == "shr", "two SF sources", site)
        else:
            require(not tail_entries and not actual, "former padding reachable", site)
        checks[site] = dict(reached=len(reached), tail=hex(tail), live_tail=sorted(map(hex, actual)),
                            edges={hex(k):list(map(hex, v)) for k, v in tail_entries.items()})
    return checks


def history(raw, image):
    """Reconstruct H and S, with no dependence on their saved binaries."""
    checks = {}
    sites = {k:v for k, v in inplace.ROOTS.items() if k != "root_a"}
    with TemporaryDirectory() as tmp:
        for label, module in (("H", bridge_roots), ("S", split_roots)):
            data, _ = module.build_from_stock(raw, Path(tmp)/label)
            require(build.digest(data) == module.EXPECTED, "previous image")
            linear_roots.frame(data)
            checks[label] = dict(sha256=module.EXPECTED, paths=local_edges(data, False),
                                 frames=inplace_closure.frames(data, sites),
                                 incoming=serial_vectors.incoming(data, {}, other=sites))
            del data
    checks["F"] = dict(sha256=build.digest(image), paths=local_edges(image, True))
    return checks
