"""Native UI and trigger dispatches, including schedules outside the ABI proof.

The positive comparison uses live objects, immutable relocated slots, a stable
profiling switch and enough private stack. Stronger observations are reported
separately, including repeat reads, stack residues and finite-stack failures.
No game process or synthesized trigger implementation is used.
"""
from collections import defaultdict
from hashlib import sha256
import io
import json
from pathlib import Path
import struct

from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
import unicorn as U

from patcher import ORIGINAL, trigger_slots, unwind
from . import call_equivalence as calls, observer_flow, trigger_flow as flow
from .blocks import B, REG, q

check, dis = flow.check, calls.dis
UI, VISIBLE, GET, ZERO = 0x36136C0, 0x3613730, 0x1E9BD00, 0x362D190
WRAPPER, AND, OR = 0x1248F30, 0x124AE10, 0x2D753C0
ALWAYS, TYPE, PROFILE = 0x2D83EC0, 0x2E32AC0, 0x551B2C0
GUI, NULL, BOOL, MATCH, DISJUNCTION = 0x47AF830, 0x47B01F8, 0x4731F30, 0x475E598, 0x4730B30
POSITION, COUNTER = 0x460E558, 0x5600A94
SITES = {
    "visibility": (VISIBLE, 0x3613735),
    "validate": (0x1248F82, 0x1248F88),
    "and_child": (0x124AE87, 0x124AE8D),
    "or_head": (0x2D753DA, 0x2D753E1),
    "or_next": (0x2D75408, 0x2D75411),
}
PREFIX = {
    "validate": ("mov rax, qword ptr [rbx]", "mov rdi, rbx"),
    "and_child": ("mov rdi, rbx", "mov rax, qword ptr [rdi]"),
    "or_head": ("mov rax, qword ptr [rdi + 0x78]", "mov rdi, qword ptr [rax]",
                "mov rax, qword ptr [rdi]"),
    "or_next": ("mov rax, qword ptr [r12 + 0x78]", "mov rdi, qword ptr [rax + rbx*8]",
                "mov rax, qword ptr [rdi]"),
}


def graphical_tables(raw, elf):
    """Find every primary CGraphicalObject vtable by RTTI ancestry, not getter."""
    names = {n: s.name for n, s in enumerate(elf.get_section_by_name(".dynsym").iter_symbols())
             if s.name in {"_ZTVN10__cxxabiv1" + kind + "E" for kind in
                           ("17__class_type_info", "20__si_class_type_info", "21__vmi_class_type_info")}}
    relative, classes = {}, {}
    for p, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
        if k == 8 and trigger_slots.FIRST <= p < trigger_slots.LIMIT:
            check(p not in relative, "duplicate RELATIVE", hex(p))
            relative[p] = v
        elif k & 0xffffffff == 1 and k >> 32 in names and v == 16:
            classes[p] = names[k >> 32]
    children = defaultdict(set)
    for p, kind in classes.items():
        if "__si_" in kind:
            children[relative.get(p+16)].add(p)
        if "__vmi_" in kind:
            count, = struct.unpack_from("<I", raw, p+20-4096)
            for j in range(count):
                children[relative.get(p+24+j*16)].add(p)
    roots = [p for p in classes if raw.startswith(b"16CGraphicalObject\0", relative[p+8])]
    check(len(roots) == 1, "graphical root")
    family = set(roots)
    while todo := set().union(*(children[p] for p in family)) - family:
        family.update(todo)
    tables = {p+8: info for p, info in relative.items() if info in family
              and raw[p-4096-8:p-4096] == bytes(8) and p+8 in relative and p+16 in relative}
    check(len(tables) == len(family) == 22 and set(tables.values()) == family, "primary tables")
    result = {t: relative[t+0x80] for t in tables}
    check(result == {t: ZERO if t == NULL else GET for t in tables} and result[GUI] == GET
          and relative[GUI+0x2C0] == relative[POSITION+0x2C0] == 0x1E9BEB0
          and relative[POSITION+0x68] == 0x2003F80,
          "unexpected getter")
    return result, len(classes)


def active_sites(raw, product):
    active = {}
    for name, (p, end) in SITES.items():
        if raw[p:end] == product[p:end]:
            continue
        jump = flow.decode(dis, product, p)
        check(jump.mnemonic == "jmp" and jump.size == 5 and jump.operands[0].type == X86_OP_IMM
              and product[p+5:end] == b"\x90" * (end-p-5), "redirect", name)
        active[name] = jump.operands[0].imm
    return active


def guard(product, name, dest, bucket):
    site, miss = SITES[name]
    code = observer_flow.block(product, dest, *PREFIX[name])
    pc = code[-1].address + code[-1].size
    i = flow.decode(dis, product, pc)
    if name == "validate":
        check((i.mnemonic, i.op_str) == ("test", "r15, r15"), "profile ownership")
    else:
        flag, zero = i.operands
        check(i.mnemonic == "cmp" and flag.type == X86_OP_MEM and flag.size == 1 and
              flag.mem.base == X86_REG_RIP and not flag.mem.segment and not flag.mem.index and
              i.addr_size == 8 and pc+i.size+flag.mem.disp == PROFILE and
              zero.type == X86_OP_IMM and zero.imm == 0, "profile address")
    branch, = observer_flow.block(product, pc+i.size, f"jne {miss:#x}")
    flow.verify_filter(dis, product, branch.address+branch.size, site, miss, trigger_slots, bucket)


def visibility(raw, product, active):
    if "visibility" not in active:
        return "native"
    ins, edges, dest = observer_flow.graph(raw, product, VISIBLE)
    if flow.decode(dis, product, dest+14).mnemonic == "mov":
        observer_flow.visibility(raw, product, ins, edges, dest, strict=True, precise=True)
        return "legacy"
    code = observer_flow.block(
        product, dest, "mov qword ptr [rsp + 0x10], rdi", "test rdi, rdi", "je 0x3613735",
        "and edi, 0xfff", "cmp edi, 0xf46", "mov rdi, qword ptr [rsp + 0x10]",
        "ja 0x3613735", "mov rax, qword ptr [rdi]", ("rdi", GET),
        "cmp qword ptr [rax + 0x80], rdi", f"jne {dest+87:#x}", ("rdi", UI_RESULT),
        "mov qword ptr [rsp - 8], rdi", "mov rdi, qword ptr [rsp + 0x10]",
        "test rdi, rdi", "mov al, byte ptr [rdi + 0xb9]", "jmp 0x3613747",
        "mov rdi, qword ptr [rsp + 0x10]", "test rdi, rdi", "jmp 0x3613741")
    check(code[10].operands[0].imm == code[17].address, "unknown getter fallback")
    observer_flow.block(product, 0x361373E, "mov rax, qword ptr [rdi]",
                        "call qword ptr [rax + 0x80]", "mov ebp, eax")
    check(observer_flow.incoming(edges, 0x3613727, VISIBLE+5) ==
          {(pc, 0x3613727) for pc in (0x3613722, 0x361376B, 0x361377A, 0x3613A03)},
          "sibling entries")
    return "exact"


def layout(raw, product, active):
    """Recheck the linked guards even if any subset of redirects was removed."""
    old, new = (ELFFile(io.BytesIO(data)) for data in (raw, product))
    for section in (".rela.dyn", ".data.rel.ro", ".dynsym", ".dynstr"):
        a, b = (elf.get_section_by_name(section) for elf in (old, new))
        check(a["sh_addr"] == b["sh_addr"] and a["sh_offset"] == b["sh_offset"]
              and a.data() == b.data(), "changed binding", section)
    for elf in (old, new):
        pages, = [s for s in elf.iter_segments() if s["p_type"] == "PT_GNU_RELRO"]
        check(pages["p_vaddr"] <= trigger_slots.FIRST and
              pages["p_vaddr"] + pages["p_memsz"] >= trigger_slots.LIMIT, "RELRO range")
    tables, count = graphical_tables(raw, old)
    calls.native_paths(raw)
    for start, end in ((UI, 0x3613AC4), (0x1DAD3E5, 0x1DAD43F), (GET, GET+7), (ZERO, ZERO+3),
                       (ALWAYS, ALWAYS+7), (TYPE, TYPE+15), (0x1E9BEB0, 0x1E9BEB7),
                       (0x2003F80, 0x2003F83)):
        expected = bytearray(raw[start:end])
        for p, resume in SITES.values():
            if start <= p < end:
                expected[p-start:resume-start] = product[p:resume]
        check(product[start:end] == expected, "changed native code", hex(start))
    kind = visibility(raw, product, active)
    filters = active.keys() & PREFIX.keys()
    if filters:
        bucket = flow.locate_table(raw, product, trigger_slots)
        for name in sorted(filters):
            guard(product, name, active[name], bucket)
    selected = {trigger_slots.FIRST + x for x in trigger_slots.generate(raw)
                if x != trigger_slots.EMPTY}
    check({BOOL, MATCH, DISJUNCTION} <= selected, "example classes")
    bindings, frames = [], []
    # The separate context experiment changes the spelling of one guard,
    # never a CALL. Verify that guard independently before comparing frame
    # boundaries with the expected instruction sequence for each image.
    reference = raw
    if raw[0x124AE7E:0x124AE87] != product[0x124AE7E:0x124AE87]:
        from . import trigger_refinement as context
        context.instructions(raw, product)
        context.proof()
        reference = raw[:context.SITE] + context.PATCH + raw[context.AFTER:]
    for data, elf in ((raw, old), (product, new)):
        bindings.append(calls.bindings(data, elf, selected))
        frames.append(calls.frames(raw if elf is old else reference, data, elf))
        flow.verify_exceptions(dis, data, elf, unwind)
        flow.verify_returns(dis, data)
    check(bindings[0] == bindings[1] and frames[0] == frames[1], "changed targets or cleanup")
    slots = {t+0x80: fn for t, fn in tables.items()}
    slots[GUI+0x2C0] = slots[POSITION+0x2C0] = 0x1E9BEB0
    slots[POSITION+0x68] = 0x2003F80
    for pos, fn in slots.items():
        check(raw[pos-4096:pos-4096+8] == q(fn), "UI binding", hex(pos))
    slots.update({p: fn for p, fn in bindings[0].items() if p != calls.PERSONALITY})
    report = dict(visibility=kind, rtti=count, graphical_classes=len(tables), ordinary_getters=21,
                  triggers=len(selected), bodies=len({slots[t+0x20] for t in selected}),
                  call_sites=sum(len(x["landing_by_call"]) for x in frames[0].values()))
    if reference is not raw:
        report["and_context"] = True
    return report, tables, slots


# The artificial inputs supply object data only. All code, including the
# wrapper, validators, getters, caller loops and nested dispatches, is native.
DATA, STACK = 0x204000000, 0x700000000000
LIMIT = DATA + 0x20000
PARENT, CHILD, PREV, SCOPE, VECTOR = (DATA + j*4096 for j in (0, 1, 5, 3, 4))
END, PROFILE_CALL, DRAW, UI_RESULT = 0x801000, 0x1248F55, 0x361377C, 0x3613747
SAVED = ("rbx", "rbp", "r12", "r13", "r14", "r15")


class Trace:
    def __init__(self, data, slots, active):
        self.uc = u = U.Uc(U.UC_ARCH_X86, U.UC_MODE_64)
        pages = {pc & -4096 for pc in (END, WRAPPER, AND, OR, UI, GET, ZERO, ALWAYS, TYPE,
                 calls.VALIDATOR, calls.SCOPE, *active.values(), 0x3829680, *slots.values())}
        for page in pages:
            u.mem_map(B+page, 4096, U.UC_PROT_READ | U.UC_PROT_EXEC)
            u.mem_write(B+page, bytes(data[page:page+4096]))
        for page in {p & -4096 for p in slots}:
            u.mem_map(B+page, 4096, U.UC_PROT_READ)
        for p, fn in slots.items():
            u.mem_write(B+p, q(B+fn))
        u.mem_map(DATA, 0x20000, U.UC_PROT_READ | U.UC_PROT_WRITE)
        u.mem_map(STACK, 0x4000, U.UC_PROT_READ | U.UC_PROT_WRITE)
        for addr in (PROFILE, COUNTER):
            u.mem_map(B+(addr & -4096), 4096, U.UC_PROT_READ | U.UC_PROT_WRITE)
        u.hook_add(U.UC_HOOK_MEM_READ | U.UC_HOOK_MEM_WRITE, self.memory)
        u.hook_add(U.UC_HOOK_CODE, self.instruction)
        u.hook_add(U.UC_HOOK_MEM_INVALID, self.invalid)

    def memory(self, u, kind, addr, size, value, unused):
        if STACK <= addr < STACK + 0x4000:
            if kind == U.UC_MEM_WRITE:
                self.writes.append((addr-self.sp, size, value & ((1 << (8*size))-1)))
            return
        if kind == U.UC_MEM_WRITE:
            check(self.full and (DATA <= addr <= LIMIT-size or addr == B+COUNTER),
                  "unexpected non-stack write", hex(addr))
            self.effects.append((addr, size, value & ((1 << (8*size))-1)))
            return
        if not (DATA <= addr <= LIMIT-size or addr in (B+PROFILE, B+COUNTER)):
            return
        self.reads.append((addr, size, int.from_bytes(u.mem_read(addr, size), "little")))
        if self.change and addr == self.change[0]:
            self.pending, self.change = self.change[1:], None

    def instruction(self, u, pc, size, unused):
        # A pre-read hook only arms the event. Publish at the following
        # instruction so the triggering load sees the *old* contents.
        if self.pending:
            u.mem_write(*self.pending)
            self.pending = None
        pc -= B
        if pc in (END, PROFILE_CALL) or (pc == DRAW and not self.full):
            self.stop = pc
            u.emu_stop()
        elif pc in (ALWAYS, TYPE, GET, ZERO, UI_RESULT) and u.reg_read(REG["rdi"]) == self.receiver:
            state = {k: u.reg_read(r) for k, r in REG.items() if k != "rip"}
            pos = state["rsp"] - (8 if pc == UI_RESULT else 0)
            state["return_word"] = int.from_bytes(u.mem_read(pos, 8), "little") - B
            self.points[pc] = state

    def invalid(self, u, kind, addr, size, value, unused):
        pc = u.reg_read(REG["rip"]) - B
        if STACK-4096 <= addr < STACK and kind == U.UC_MEM_WRITE_UNMAPPED:
            self.fault = ("stack_fault", hex(pc), addr-STACK, size)
        elif LIMIT <= addr < LIMIT+4096 and kind == U.UC_MEM_READ_UNMAPPED:
            self.fault = ("object_fault", hex(pc), addr-self.receiver, size)
            self.points[pc] = {k: u.reg_read(r) for k, r in REG.items()}
        return False

    def run(self, entry, obj, setup, *, change=None, profile=0, room=0x3F08, full=False):
        u = self.uc
        self.sp = STACK + room
        self.receiver = setup[PREV+0x78] if entry == UI else CHILD
        self.pending, self.change = None, change
        self.stop = self.fault = None
        self.points, self.reads, self.writes = {}, [], []
        self.full, self.effects = full, []
        u.mem_write(DATA, bytes(0x20000))
        u.mem_write(STACK, b"\xa5" * 0x4000)
        for addr, val in setup.items():
            u.mem_write(addr, val if isinstance(val, bytes) else q(val))
        u.mem_write(B+PROFILE, bytes([profile]))
        u.mem_write(B+COUNTER, bytes(4))
        u.mem_write(self.sp, q(B+END)+q(0))
        initial = {name: 0x12340000 + i for i, name in enumerate(REG)}
        initial.update(rdi=obj, rdx=obj, rsi=SCOPE, rsp=self.sp, eflags=0x202)
        if full:
            initial.update(rdi=DATA+0x18000, rcx=0, r8=0, r9=0)
        for name, val in initial.items():
            u.reg_write(REG[name], val)
        try:
            u.emu_start(B+entry, 0, count=50000)
        except U.UcError:
            if not self.fault:
                raise ValueError("unexpected fault", self.fault, self.reads[-6:])
        check(self.stop or self.fault, "incomplete dispatch", hex(entry))
        check(self.change is None and not self.pending, "missed publication", hex(entry))
        if self.stop == END:
            check(u.reg_read(REG["rsp"]) == self.sp+8 and
                  all(u.reg_read(REG[k]) == initial[k] for k in SAVED), "callee-saved state")
        self.residue = bytes(u.mem_read(STACK, room))
        if self.fault:
            return list(self.fault)
        if self.stop == PROFILE_CALL:
            return ["profile", u.reg_read(REG["rdi"])]
        if full:
            return ["visited", int.from_bytes(u.mem_read(B+COUNTER, 4), "little")]
        if entry == UI:
            return ["draw" if self.stop == DRAW else "skip"]
        return ["return", u.reg_read(REG["rax"]) & 255]


def graphical(table, visible, previous_call=False, offset=0):
    # The first node always calls its getter, even in the candidate. An
    # intervening +0x2c0 call leaves a different stale return word.
    child = CHILD + offset
    return UI, PREV, {PREV: B+GUI, PREV+0x78: child, PREV+0x80: PARENT if previous_call else 0,
                      PARENT: B+GUI, child: B+table, child+0xB9: visible}


def truncated(keep):
    child = LIMIT - keep
    setup = {PREV: B+GUI, PREV+0x78: child}
    if keep:
        setup[child] = q(B+GUI)[:keep]
    return UI, PREV, setup


def reentry(pair, kind):
    """Execute the recursive call and both sibling reloads with concrete objects."""
    inner, following, alternate = DATA+0xA000, DATA+0xB000, DATA+0xC000
    old, new = pair
    cases = 0
    for mask in range(8):
        entry, obj, setup = graphical(POSITION, mask & 1)
        setup.update({PREV: B+POSITION, CHILD+0x78: following, CHILD+0x80: inner,
                      CHILD+0x108: 1, inner: B+POSITION, inner+0xB9: (mask >> 1) & 1,
                      following: B+POSITION, following+0xB9: mask >> 2,
                      alternate: B+POSITION, alternate+0xB9: 1 - (mask >> 2)})
        for pos in (inner, CHILD, following, alternate):
            setup[pos+0x60] = struct.pack("<ff", 1.25, -0.5)
        for switch in (False, True):
            change = (inner+0xB9, CHILD+0x78, q(alternate)) if switch else None
            a, b = [m.run(entry, obj, setup, full=True, change=change) for m in pair]
            expected = (mask ^ (4 if switch else 0)).bit_count()
            check(a == b == ["visited", expected] and old.reads == new.reads
                  and old.effects == new.effects and len(old.effects) == 1+2*expected-(mask & 1),
                  "recursive sibling", mask, switch, a, b, old.effects)
            if kind != "legacy":
                check(old.writes == new.writes and old.residue == new.residue,
                      "recursive stack", mask, switch)
            cases += 1
    return cases


def trigger(site, value=1):
    setup = {CHILD: B+BOOL, CHILD+0x210: value, CHILD+0x218: 5, SCOPE+8: 3}
    if site == "validate":
        return WRAPPER, CHILD, setup
    children = [CHILD]
    if site == "or_next":
        # A native OR always evaluates the first child before the second.
        # Use a zero-length OR as the false predicate.
        setup[PREV] = B+DISJUNCTION
        children.insert(0, PREV)
    setup.update({PARENT+0x78: VECTOR, PARENT+0x84: len(children)})
    setup.update({VECTOR+j*8: child for j, child in enumerate(children)})
    return (AND if site == "and_child" else OR), PARENT, setup


def nested(depth):
    setup = {CHILD: B+BOOL, CHILD+0x210: 1}
    addr = CHILD
    for i in range(depth):
        item = DATA + 0x6000 + i*0x300
        setup.update({item: B+DISJUNCTION, item+0x78: item+0x200, item+0x84: 1, item+0x200: addr})
        addr = item
    return OR, addr, setup


def compare_points(a, b, pc):
    left, right = a.points[pc], b.points[pc]
    return {name: [hex(left[name]), hex(right[name])] for name in sorted(left)
            if left[name] != right[name]}


def boundaries(pair, kind):
    old, new = pair
    unmapped = {}
    for keep in range(187):
        a, b = [m.run(*truncated(keep)) for m in pair]
        if not keep and kind != "native":
            # A completely absent, page-aligned receiver passes the offset
            # guard. Report the relocated first load and its scratch state.
            left, right = old.points[0x361373E], new.points[int(b[1], 16)]
            unmapped = {k: [hex(left[k]), hex(right[k])] for k in left if left[k] != right[k]}
            check(unmapped.keys() <= {"rip", "eflags", "rcx"} and a[2:] == b[2:]
                  and a[0] == b[0] == "object_fault" and old.writes == new.writes,
                  "unmapped receiver", unmapped)
            continue
        check(a == b and old.reads == new.reads, "fault prefix", keep, a, b)
        if keep < 186:
            check(a[0] == "object_fault" and a[1] == hex(0x361373E if keep < 8 else GET),
                  "fault at wrong site", keep, a)
            if kind != "legacy":
                check(old.points == new.points and old.writes == new.writes,
                      "fault state", keep)
        else:
            check(a == ["skip"], "unexpected getter result")
    for value in range(256):
        a, b = [m.run(*graphical(GUI, value, True)) for m in pair]
        check(a == b and old.reads == new.reads, "UI byte", value)
        if kind != "legacy":
            check(old.points[UI_RESULT] == new.points[UI_RESULT] and old.writes == new.writes,
                  "UI return", value)
    return dict(prefixes=187, getter_bytes=256, unmapped_receiver=unmapped)


def observations(pair, tables, active, kind):
    old, new = pair
    stable, differences, details = 0, {}, {}
    for t in sorted(tables):
        for offset in (0, 3910, 3911):
            for visible in (0, 1):
                for previous in (False, True):
                    case = graphical(t, visible, previous, offset)
                    a, b = [m.run(*case) for m in pair]
                    check(a == b == (["draw"] if visible and t != NULL else ["skip"]),
                          "UI decision", hex(t))
                    if t != NULL or offset > 3910 or kind != "legacy":
                        check(old.reads == new.reads, "unexpected UI read", hex(t))
                    if kind != "legacy":
                        check(old.writes == new.writes and old.residue == new.residue,
                              "different UI stack", hex(t))
                        for pc in (ZERO, UI_RESULT):
                            check(old.points.get(pc) == new.points.get(pc), "UI state", hex(t))
                    stable += 1
    for name in SITES:
        pc = UI_RESULT if name == "visibility" else ALWAYS
        case = graphical(GUI, 0, True) if name == "visibility" else trigger(name)
        a, b = [m.run(*case) for m in pair]
        check(a == b, "ordinary case", name)
        at = compare_points(old, new, pc)
        details[name] = dict(probe=hex(pc), registers=at,
                             vptr_reads=[sum(p == CHILD for p, _, _ in m.reads) for m in pair],
                             stack_writes=[len(m.writes) for m in pair],
                             residue_bytes=sum(x != y for x, y in zip(old.residue, new.residue)))
        if name == "visibility":
            check(set(at) <= {"rcx", "eflags", "return_word"}, "UI live state", at)
            change = (CHILD, CHILD, q(B+GUI))
            case = graphical(NULL, 1)
        else:
            check(set(at) <= {"rax", "rcx", "rdx", "r8", "rbx", "r14", "r15",
                              "eflags", "rsp", "return_word"}, "trigger live state", at)
            change = (CHILD, CHILD, q(B+MATCH))
        a, b = [m.run(*case, change=change) for m in pair]
        differs = kind == "legacy" if name == "visibility" else name in active
        check((a != b) == differs, "unexpected replacement effect", name, a, b)
        if a != b:
            differences[name + "_type"] = [a, b]
    for name in ("and_child", "or_head"):
        case = trigger(name)
        a, b = [m.run(*case, profile=1) for m in pair]
        check(a == b == ["profile", 0], "profiled entry")
        a, b = [m.run(*case, profile=1, change=(B+PROFILE, B+PROFILE, b"\0")) for m in pair]
        check((a != b) == (name in active), "profile toggle", name, a, b)
        if a != b:
            differences[name+"_profile"] = [a, b]
    for name in PREFIX:
        for value in (0, 1, 2, 255):
            case = trigger(name, value)
            a, b = [m.run(*case) for m in pair]
            check(a == b, "trigger decision", name, value)
            stable += 1
        a, b = [m.run(*trigger(name), room=184) for m in pair]
        if a != b:
            differences[name+"_stack"] = [a, b]
    for depth in (1, 2, 8, 32):
        a, b = [m.run(*nested(depth)) for m in pair]
        check(a == b == ["return", 1], "nested OR", depth)
        stable += 1
    a, b = [m.run(*nested(32), room=2056) for m in pair]
    if a != b:
        differences["nested_stack"] = [a, b]
    return dict(stable_cases=stable, state=details, witnesses=differences,
                recursive_ui=reentry(pair, kind),
                ui_edges=boundaries(pair, kind))


def controls(original, candidate, active, slots, old):
    """Reject each deliberately broken path both by decoding and by execution."""
    dest = active["visibility"]
    code = list(dis.disasm(candidate[dest:dest+128], dest, count=20))
    ordinary = graphical(GUI, 1, True)
    replaced = (CHILD, CHILD, q(B+GUI))
    # Instruction number, byte offset, replacement, scenario and external event.
    cases = {
        "cross_page": (4, 2, b"\x47", truncated(185), None),
        "ignore_slot": (10, 0, b"\x74", graphical(NULL, 1), None),
        "wrong_continuation": (11, 3, bytes([code[11].bytes[3] ^ 1]), ordinary, None),
        "wrong_stack_word": (12, 4, b"\xf0", ordinary, None),
        "stale_flags": (14, 0, b"\x0f\x1f\x00", ordinary, None),
        "wrong_byte": (15, 2, b"\xba", ordinary, None),
        "reread_object": (19, 1, struct.pack("<i", 0x361373E-code[19].address-5),
                          graphical(NULL, 1), replaced),
    }
    modified, rejected = bytearray(candidate), {}
    for name, (n, disp, replacement, case, change) in cases.items():
        pc = code[n].address + disp
        modified[pc:pc+len(replacement)] = replacement
        try:
            visibility(original, modified, active)
        except ValueError:
            pass
        else:
            raise ValueError("accepted bad instructions", name)
        bad = Trace(modified, slots, active)
        a, b = [m.run(*case, change=change) for m in (old, bad)]
        check(a != b or old.writes != bad.writes or old.points.get(UI_RESULT) != bad.points.get(UI_RESULT),
              "missed behavioral change", name)
        rejected[name] = hex(pc)
        modified[pc:pc+len(replacement)] = candidate[pc:pc+len(replacement)]
    return rejected


def verify(original, candidate):
    check(sha256(original).hexdigest() == ORIGINAL, "Linux 4.6.2 baseline")
    active = active_sites(original, candidate)
    report, tables, slots = layout(original, candidate, active)
    pair = (Trace(original, slots, {}), Trace(candidate, slots, active))
    result = observations(pair, tables, active, report["visibility"])
    if report["visibility"] == "exact":
        result["rejected_static_and_dynamic"] = controls(original, candidate, active, slots, pair[0])
    return dict(original=ORIGINAL, candidate=sha256(candidate).hexdigest(),
                active={k: hex(v) for k, v in active.items()}, structure=report, **result)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.original.read_bytes(), args.candidate.read_bytes()), indent=2))
