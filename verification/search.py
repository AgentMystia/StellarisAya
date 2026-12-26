"""Bind the search proofs to the two decoded ELFs.

Only accept the scalar and SSE2 loop shapes modeled below. Infer operands
from the stock comparison, then walk every branch in the linked code.
The caller checks executable identity, frame bounds and live scratch sets.
"""
from collections import deque
from dataclasses import dataclass, replace

from capstone import CS_GRP_JUMP, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG


if __package__:
    from .contracts import register
else:
    from contracts import register


class InvalidSearch(ValueError):
    pass


def require(ok, *detail):
    if not ok:
        raise InvalidSearch(*detail)


class Reader:
    def __init__(self, dis, image, pc):
        self.dis = dis
        self.image = image
        self.pc = pc

    def peek(self):
        ins = next(self.dis.disasm(self.image[self.pc:self.pc+15], self.pc, count=1), None)
        require(ins is not None, hex(self.pc), "undecodable instruction")
        return ins

    def take(self, mnemonic, operands=None):
        ins = self.peek()
        require(ins.mnemonic == mnemonic and (operands is None or ins.op_str == operands),
                hex(self.pc), (mnemonic, operands), (ins.mnemonic, ins.op_str))
        self.pc += ins.size
        return ins

    def target(self, mnemonic, expected=None):
        ins = self.take(mnemonic)
        require(ins.operands[0].type == X86_OP_IMM, hex(ins.address), "indirect branch")
        dest = ins.operands[0].imm
        require(expected is None or dest == expected, hex(ins.address), dest, expected)
        return dest

    def align(self):
        start = self.pc
        while self.peek().mnemonic == "nop":
            self.take("nop")
            require(self.pc - start < 16, hex(start), "unexpected padding")


@dataclass(frozen=True)
class Loop:
    base: str
    offset: str
    limit: str
    key: str
    comparison: str
    step: int
    hit: int
    miss: int
    scale: int = 1
    size: int = 4
    simd: bool = False
    single_pass: bool = False
    lanes: int = 8

    @property
    def word(self):
        return self.size == 2

    def scalar(self, reader):
        start = reader.pc
        reader.take("cmp", self.comparison)
        reader.target("je", self.hit)
        reader.take("add", f"{self.offset}, {self.step}")
        reader.take("cmp", f"{self.limit}, {self.offset}")
        reader.target("jne", start)
        if reader.pc != self.miss:
            reader.target("jmp", self.miss)


def stock_loop(dis, raw, site):
    kind, entry, _, hit, miss = site
    ins = list(dis.disasm(raw[entry:entry+48], entry, count=5))
    cmp, limit = ins[0], ins[3]
    source, needle = cmp.operands
    word = kind == "flags"
    require(source.type == X86_OP_MEM and source.size == (2 if word else 4)
            and source.mem.scale == (2 if word else 1) and not source.mem.disp
            and not source.mem.segment and source.mem.base and source.mem.index,
            hex(entry), "source")
    base = cmp.reg_name(source.mem.base)
    offset = cmp.reg_name(source.mem.index)
    require(needle.type in (X86_OP_IMM, X86_OP_REG), hex(entry), "key")
    if needle.type == X86_OP_REG:
        require(register(cmp.reg_name(needle.reg)) not in (offset, "r10"), "key alias")
    key = hex(needle.imm) if needle.type == X86_OP_IMM else cmp.reg_name(needle.reg)
    end = limit.reg_name(limit.operands[0].reg)
    require(len({offset, base, end, "r10"}) == 4 and
            all(reg.startswith("r") for reg in (offset,base,end)), hex(entry), "aliases")
    loop = Loop(base, offset, end, key, cmp.op_str, 1 if word else 4, hit, miss,
                source.mem.scale, source.size)
    loop.scalar(Reader(dis, raw, entry))
    return loop


def vector(reader, loop, count, packed):
    """Each comparison produces either all ones or all zeroes.

    Track the input lanes contributing to each output byte's sign bit.
    POR unions contributors. Signed packing preserves 0 and -1 in order.
    """
    size = 2 if loop.word else 4
    width = 16 // size
    index = loop.offset + ("*2" if loop.word else "")
    loaded = {}
    for i in range(count // width):
        reg = f"xmm{i+1}"
        disp = f" + {16*i:#x}" if i else ""
        reader.take("movdqu", f"{reg}, xmmword ptr [{loop.base} + {index}{disp}]")
        loaded[reg] = tuple(1 << k for k in range(i*width, (i+1)*width))
    masks = {}
    while reader.peek().mnemonic != "pmovmskb":
        ins = reader.peek()
        reader.take(ins.mnemonic)
        dst, src = ins.op_str.split(", ")
        if ins.mnemonic == ("pcmpeqw" if loop.word else "pcmpeqd"):
            require(src == "xmm0" and dst in loaded, hex(ins.address), "compare operands")
            masks[dst] = (size, loaded.pop(dst))
            continue
        require(dst in masks and src in masks, hex(ins.address), "undefined mask")
        w, a = masks[dst]
        v, b = masks[src]
        require(w == v, hex(ins.address), "different lane widths")
        if ins.mnemonic == "por":
            masks[dst] = (w, tuple(x | y for x,y in zip(a,b,strict=True)))
        else:
            require((ins.mnemonic, w) in (("packssdw",4), ("packsswb",2)),
                    hex(ins.address), "unsupported reduction")
            masks[dst] = (w//2, a+b)
    reader.take("pmovmskb", "r10d, xmm1")
    width, lanes = masks["xmm1"]
    signs = [lane for lane in lanes for _ in range(width)]
    union = 0
    for lane in signs:
        union |= lane
    require(len(signs) == 16 and union == (1 << count)-1, "omitted comparison")
    if packed:
        # BSF uses the lowest set bit. For every subset of matching keys,
        # including duplicates, its scaled index must name the first key.
        scale = count // 4
        require(signs == [1 << (i*scale//4) for i in range(16)], "lane order")
    reader.take("test", "r10d, r10d")
    return reader.target("jne")


def block(reader, loop, count, packed, scalar):
    """After a zero mask advance by exactly the number of tested keys."""
    reader.align()
    again = reader.pc
    match = vector(reader, loop, count, packed)
    off, end = loop.offset, loop.limit
    span = count * loop.step
    size = str(span) if span < 10 else hex(span)
    reader.take("add", f"{off}, {size}")
    reader.take("lea", f"r10, [{off} + {size}]")
    reader.take("cmp", f"r10, {end}")
    reader.target("jbe", again)
    if not packed:
        require(match == scalar, hex(match), "must replay stock order")
        if count == 16:
            # 16-key economy loop may fall through to an 8-key block.
            reader.take("sub", "r10, 0x20")
            reader.take("cmp", f"r10, {end}")
            return reader.target("ja")
        return None
    reader.take("cmp", f"{end}, {off}")
    reader.target("je", loop.miss)
    reader.take("lea", f"{off}, [{end} - {size}]")
    reader.target("jmp", again)
    require(match == reader.pc, hex(match), "wrong nonempty branch")
    reader.take("bsf", "r10d, r10d")
    reader.take("lea", f"{off}, [{off} + r10*{count//4}]")
    reader.take("cmp", f"{off}, {off}")
    reader.target("jmp", loop.hit)
    return None


def serial_loop(dis, raw, image, site):
    """Match the scalar comparisons and every exit to the stock loop.

    verify_entry establishes offset zero and a positive 32-bit element count
    (scaled by four for byte cursors). Subtraction after JB cannot wrap. At
    each block start off <= end - lanes*step, so each comparison
    reads one in-range element. Taken JE edges stop before the next load.
    LEA restores both cursor values without changing CMP flags. The only
    paths out after a block of misses compare the restored limit with the new
    offset or resume the original one-at-a-time suffix.
    """
    _, entry, end_site, hit, miss = site
    first, branch, _, limit = dis.disasm(raw[entry:entry+40], entry, count=4)
    require(end_site in (branch.address, branch.address+branch.size), "serial edit boundary")
    src, key = first.operands
    require(first.mnemonic == "cmp" and src.type == X86_OP_MEM and src.size in (2, 4)
            and src.mem.scale in (1, src.size) and src.mem.index and src.mem.base
            and not src.mem.segment and not src.mem.disp and first.addr_size == 8, "serial load")
    base = first.reg_name(src.mem.base)
    off = first.reg_name(src.mem.index)
    end = limit.reg_name(limit.operands[0].reg)
    require(len({base, off, end}) == 3 and key.type in (X86_OP_IMM, X86_OP_REG)
            and all(r.startswith("r") for r in (base, off, end)), "serial registers")
    if key.type == X86_OP_REG:
        require(register(first.reg_name(key.reg)) not in (off, end), "serial key alias")
    step = src.size // src.mem.scale
    require(step in (1, 4), "serial cursor stride")
    loop = Loop(base, off, end, first.op_str.split(", ")[1], first.op_str, step, hit, miss,
                src.mem.scale, src.size)
    loop.scalar(Reader(dis, raw, entry))
    redirect = Reader(dis, image, entry)
    start = redirect.target("jmp")
    require(redirect.pc <= end_site and image[redirect.pc:end_site] == b"\x90"*(end_site-redirect.pc),
            "serial redirect padding")
    r = Reader(dis, image, start)
    def val(i):
        return str(i) if i < 10 else hex(i)
    lanes = 4 if r.peek().op_str == f"{end}, {val(step * 4)}" else 8
    width = val(step * lanes)
    single_pass = r.peek().op_str == f"{end}, {val(step * 9)}"
    r.take("cmp", f"{end}, {val(step * (9 if single_pass else lanes))}")
    tail = r.target("jb")
    if r.peek().mnemonic == "lea" and r.peek().op_str.split(",")[0].strip() == "r10":
        require(lanes == 8, "unexpected vector width")
        return serial_simd_body(r, replace(loop, single_pass=single_pass), tail, width)
    require(not single_pass, "unexpected scalar threshold")
    r.take("sub", f"{end}, {width}")
    r.align()
    top = r.pc
    found = []
    for lane in range(lanes):
        extra = f" + {val(src.size * lane)}" if lane else ""
        op = r.take("cmp", first.op_str.replace("]", extra + "]"))
        require(op.addr_size == 8 and op.operands[0].size == src.size
                and op.operands[0].mem.disp == lane*src.size, "serial load width or displacement")
        found.append(r.target("je"))
    r.take("add", f"{off}, {width}")
    r.take("cmp", f"{off}, {end}")
    r.target("jbe", top)
    restore = f"{end}, [{end} + {width}]"
    r.take("lea", restore)
    r.take("cmp", f"{end}, {off}")
    r.target("je", miss)
    require(tail == r.pc, "serial tail")
    loop.scalar(r)
    for lane in range(lanes-1, 0, -1):
        require(found[lane] == r.pc, "serial hit", lane)
        r.take("lea", f"{off}, [{off} + {val(lane * step)}]")
        r.target("jmp", found[0])
    require(found[0] == r.pc, "serial first hit")
    r.take("lea", restore)
    r.target("jmp", hit)
    return replace(loop, lanes=lanes)


def serial_simd_body(r, loop, tail, width):
    """Verify the full-block SSE2 composition with the stock scalar tail.

    The wide loads are used only when the first and last declared bytes are
    in one page. The first element is compared with the stock instruction;
    a hit keeps the stock flags and cursors, a miss proves the page is
    readable. A range that crosses a page keeps the stock scalar loop. A
    full block ends at or before the reduced limit, so every wider load
    stays inside the array. A match is resolved by BSF on the packed mask.
    v17 re-reads the matched key. v18 consumes the probe and reconstructs
    equality flags from the cursor. The scalar tail is the stock loop.
    """
    key = loop.key
    require("r10" not in (loop.base, loop.limit, loop.offset, register(key)), "SIMD scratch alias")
    last = f"{loop.limit}*{loop.scale}" if loop.scale != 1 else loop.limit
    r.take("lea", f"r10, [{loop.base} + {last}]")
    r.take("lea", "r10, [r10 - 1]")
    r.take("xor", f"r10, {loop.base}")
    r.take("and", "r10, 0xfffffffffffff000")
    require(r.target("jne") == tail, hex(r.pc), hex(tail), "simd page fallback")
    probe = f"{'word' if loop.word else 'dword'} ptr [{loop.base}], {key}"
    r.take("cmp", probe)
    require(r.target("je") == loop.hit, hex(r.pc), hex(loop.hit), "simd probe hit")
    if loop.single_pass:
        r.take("add", f"{loop.offset}, {loop.step}")
    r.take("sub", f"{loop.limit}, {width}")
    if key.startswith("0x"):
        r.take("mov", f"r10d, {key}")
    elif loop.word:
        r.take("movzx", f"r10d, {key}")
    else:
        r.take("mov", f"r10d, {key}")
    r.take("movd", "xmm0, r10d")
    if loop.word:
        r.take("pshuflw", "xmm0, xmm0, 0")
    r.take("pshufd", "xmm0, xmm0, 0")
    again = r.pc
    index = f"{loop.offset}*{loop.scale}" if loop.scale != 1 else loop.offset
    if loop.word:
        r.take("movdqu", f"xmm1, xmmword ptr [{loop.base} + {index}]")
        r.take("pcmpeqw", "xmm1, xmm0")
    else:
        r.take("movdqu", f"xmm1, xmmword ptr [{loop.base} + {index}]")
        r.take("movdqu", f"xmm2, xmmword ptr [{loop.base} + {index} + 0x10]")
        r.take("pcmpeqd", "xmm1, xmm0")
        r.take("pcmpeqd", "xmm2, xmm0")
        r.take("packssdw", "xmm1, xmm2")
    r.take("pmovmskb", "r10d, xmm1")
    r.take("test", "r10d, r10d")
    found = r.target("jne")
    r.take("add", f"{loop.offset}, {width}")
    r.take("cmp", f"{loop.offset}, {loop.limit}")
    r.target("jbe", again)
    r.take("lea", f"{loop.limit}, [{loop.limit} + {width}]")
    r.take("cmp", f"{loop.limit}, {loop.offset}")
    require(r.target("je") == loop.miss, hex(r.pc), "simd miss edge")
    require(r.pc == tail, hex(r.pc), hex(tail), "simd scalar tail")
    loop.scalar(r)
    require(found == r.pc, hex(found), hex(r.pc), "simd found edge")
    r.take("bsf", "r10d, r10d")
    if loop.word or loop.step == 1:
        r.take("shr", "r10d, 1")
        r.take("add", f"{loop.offset}, r10")
    else:
        r.take("lea", f"{loop.offset}, [{loop.offset} + r10*2]")
    r.take("cmp", f"{loop.offset}, {loop.offset}" if loop.single_pass else loop.comparison)
    r.take("lea", f"{loop.limit}, [{loop.limit} + {width}]")
    r.target("jmp", loop.hit)
    return replace(loop, simd=True)


def verify(dis, raw, image, site, *, precise=False):
    if precise or site[0] == "serial_scans":
        return serial_loop(dis, raw, image, site)
    loop = stock_loop(dis, raw, site)
    logical = loop
    kind, entry, _, _, _ = site
    start = Reader(dis, image, entry).target("jmp")
    if entry == 0xA37DD0 and start == 0x5910180:
        # Require all three exits to have the very same target. Return
        # the original logical exit for the caller's state comparison.
        direct = Reader(dis,image,0x59101ED).target("je")
        if direct != loop.miss:
            merge = Reader(dis,image,0xA37D20).target("jmp")
            require(loop.miss == 0xA37D20 and direct == merge,"bad direct insert")
            Reader(dis,image,loop.miss).target("jmp",direct)
            loop = replace(loop,miss=direct)
    r = Reader(dis, image, start)
    r.take("cmp", "ecx, 8" if loop.word else f"{loop.limit}, 0x20")
    scalar = r.target("jb")
    key = loop.key
    if key.startswith("0x"):
        r.take("mov", f"r10d, {key}")
        key = "r10d"
    if loop.word:
        require((key, loop.limit) == ("bx","rcx"), "word preheader")
        key = "ebx"
    r.take("movd", f"xmm0, {key}")
    if loop.word:
        r.take("pshuflw", "xmm0, xmm0, 0")
    r.take("pshufd", "xmm0, xmm0, 0")
    packed = kind not in ("flags", "economy")
    suffix = None
    if r.peek().mnemonic == "cmp":
        require(not loop.word, "unexpected word block")
        r.take("cmp", f"{loop.limit}, 0x40")
        small = r.target("jb")
        suffix = block(r, loop, 16, packed, scalar)
        require(r.pc == small, hex(small), "wrong short block")
    block(r, loop, 8, packed, scalar)
    if not packed:
        require(suffix is None or suffix == r.pc, "wrong remainder")
        r.take("cmp", f"{loop.limit}, {loop.offset}")
        r.target("je", loop.miss)
    require(r.pc == scalar, hex(scalar), "wrong scalar tail")
    loop.scalar(r)
    return logical


def successors(ins, state):
    """Forward must-facts. Kill unknown definitions, including partial writes."""
    op = ins.mnemonic
    args = ins.operands
    after = ins.address + ins.size
    if op == "call":
        # Callee-saved registers are the only surviving facts.
        keep = {"rbx", "rbp", "r12", "r13", "r14", "r15"}
        yield after, {(k, v) for k, v in state if k in keep}
        return
    if op == "ud2" or ins.group(CS_GRP_RET):
        return
    if ins.group(CS_GRP_JUMP):
        require(args[0].type == X86_OP_IMM, hex(ins.address), "unmodeled indirect jump")
        dest = args[0].imm
        # TEST r32,r32 followed by JG, or the fallthrough of JLE.
        positive = {(reg, "positive") for k, reg in state if k == "test"}
        yield dest, state | positive if op == "jg" else state
        if op != "jmp":
            yield after, state | positive if op == "jle" else state
        return
    writes = {register(ins.reg_name(r)) for r in ins.regs_access()[1]}
    remaining = {(k,v) for k,v in state if k not in writes and
                 (k != "test" or not ({"eflags", "rflags", v} & writes))}
    if op == "nop":
        yield after, state
        return
    if args and args[0].type == X86_OP_REG:
        dst = register(ins.reg_name(args[0].reg))
        bits = args[0].size * 8
        same = len(args)==2 and args[1].type==X86_OP_REG and args[0].reg==args[1].reg
        if op == "mov" and bits==32:
            remaining.add((dst,"u32"))
        if op == "xor" and same and bits in (32,64):
            remaining.add((dst,"zero"))
        if op == "test" and same and bits==32 and (dst,"u32") in state:
            remaining.add(("test",dst))
        if op == "shl" and bits==64 and args[1].type==X86_OP_IMM and args[1].imm==2:
            if (dst,"positive") in state:
                remaining.add((dst,"scaled"))
        if op == "lea" and bits==64 and args[1].type==X86_OP_MEM:
            m = args[1].mem
            if not m.base and m.index and not m.disp and m.scale==4 and ins.addr_size==8:
                if (ins.reg_name(m.index),"positive") in state:
                    remaining.add((dst,"scaled"))
    yield after, remaining


def verify_entry(instructions, entry, loop):
    """Require off=0 and a bounded positive limit at *every* first entry.

    Collapse each invocation of the original scalar search to its exits.
    This removes just the inner back edge. Outer loops remain in the fixed
    point and must re-establish the precondition on each invocation.
    """
    cfg = {ins.address:ins for ins in instructions}
    first = next(iter(cfg))
    states = {first:set()}
    queue = deque([first])
    while queue:
        pc = queue.popleft()
        state = states[pc]
        if pc == entry:
            live = {(k,v) for k,v in state if k not in ("test", loop.offset)}
            edges = ((loop.hit,live),(loop.miss,live))
        else:
            edges = successors(cfg[pc],state)
        for addr, facts in edges:
            if addr not in cfg:
                continue
            merged = states[addr] & facts if addr in states else facts
            if states.get(addr) != merged:
                states[addr] = merged
                queue.append(addr)
    required = {(loop.offset,"zero"),
                (loop.limit,"positive" if loop.scale != 1 else "scaled")}
    require(entry in states and required <= states[entry], hex(entry), required, states.get(entry))
    return len(states)


def negative(dis, raw, image, sites):
    """Independently damage each linked loop in memory. No game process."""
    changed = bytearray(image)
    checks = 0
    for name, site in sites.items():
        entry = site[1]
        start = Reader(dis, image, entry).target("jmp")
        verify(dis, raw, image, site)
        code = list(dis.disasm(image[start:start+240],start))
        branch = next(ins for ins in code if ins.mnemonic == "jbe")
        bump = next(ins for ins in code if ins.mnemonic == "add")
        for at, value in ((branch.address+branch.size-1, 1),
                          (bump.address+bump.imm_offset, 1)):
            changed[at] ^= value
            try:
                verify(dis, raw, changed, site)
            except InvalidSearch:
                checks += 1
            else:
                raise AssertionError((name,hex(at),"changed loop accepted"))
            finally:
                changed[at] ^= value
    return checks
