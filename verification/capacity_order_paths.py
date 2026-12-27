"""Per-read induction on actual capacity dispatcher and helper encodings."""
from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM

from . import capacity_order as cap
from .countdown import Frame, add, sub, memory
from .page_scan_paths import eq, less, mask, same_page
from .register_machine import Arena, State, DIS, compare, conjunction as both, disjunction as either
from .register_machine import inv, mismatches, smt, walk, word
from .root_flow import require


class Prefix(Frame):
    def copy(self):
        return Prefix(dict(self.gpr), dict(self.flags), self.shift)

    def condition(self, op):
        if op == "jg":
            return both(inv(self.flags["zf"]), eq(self.flags["sf"], self.flags["of"]))
        if op == "js":
            return self.flags["sf"]
        return super().condition(op)

    def execute(self, a, op):
        if op.mnemonic == "cmp" and op.op_str in ("cl, dl", "al, dl", "dl, dil"):
            e, p = {"cl, dl": ("rcx", "rdx"), "al, dl": ("rax", "rdx"), "dl, dil": ("rdx", "rdi")}[op.op_str]
            self.flags = compare(smt.extract(self.reg(e), 8), smt.extract(self.reg(p), 8), 8)
            return
        if op.mnemonic == "cmovae":
            require(op.op_str == "rax, rdx", "clamp operands")
            self.put(a, "rax", f"(ite {self.flags['cf']} {self.reg('rax')} {self.reg('rdx')})")
            return
        super().execute(a, op)


def decode(code, data, addr):
    pc = addr
    for op in DIS.disasm(data, addr):
        require(pc == op.address and pc not in code, "overlap")
        code[pc] = op
        pc += op.size
    require(pc == addr+len(data), "partial section")


def bridges(raw, page, edits):
    start, stop = 0x14e72b0, 0x14e7f68
    old = {}
    decode(old, raw[start:stop], start)
    region = {a+i for a,payload in edits.items() for i in range(len(payload))}
    targets = {}
    for pc,op in old.items():
        if op.group(CS_GRP_JUMP) and op.operands[0].type == X86_OP_IMM:
            dest = op.operands[0].imm
            if dest in region:
                targets[pc] = dest
    require(targets == {0x14e7c4f:cap.MISS_DE,0x14e7f2e:0x14e7f61,0x14e7f3b:0x14e7f63}, "unexpected local edge", targets)
    for lo,hi in ((0x14e7ad4,0x14e7ae0),(0x14e7c3a,0x14e7c40),(0x14e7cd2,0x14e7ce0)):
        require(lo in old and hi in old and all(i.mnemonic in ("nop","xchg") for pc,i in old.items()
                if lo<=pc<hi), "unexpected padding", hex(lo))
    checks = {}
    for addr,n in ((0x14e7ad4,2),(0x14e7c3a,6),(0x14e7c4f,2)):
        decode(checks,page[addr-cap.ORIGIN:addr-cap.ORIGIN+n],addr)
    require([i.mnemonic+" "+i.op_str for i in checks.values()] ==
            ["jmp 0x14e7ae0","jmp 0x14e7c40","xor ebp, ebp","jmp 0x14e7c74","jle 0x14e7c3c"]
            and old[cap.MISS_DE].bytes==checks[0x14e7c3c].bytes,"changed zero path")
    return dict(begin=hex(start),end=hex(stop),instructions=len(old),
                internal={hex(a):hex(b) for a,b in targets.items()})


def prove(page, part, site, width):
    h, span = site.head, 4*width
    code = {}
    decode(code, page[h-cap.ORIGIN:h-cap.ORIGIN+20], h)
    decode(code, page[site.relay-cap.ORIGIN:site.relay-cap.ORIGIN+5], site.relay)
    decode(code, part, site.dest)
    reads = [op for op in code.values() if memory(op)]
    require(len(reads) == width+2, "wrong width")
    p, e, b = site.cur, site.end, site.base
    zero, four, n = word(0), word(4), word(span)
    group, tail = reads[1].address, reads[-1].address
    exits = {op.address for op in reads} | {site.hit, site.miss}
    target = word(site.key, 32)
    matched = eq("fetched", target)

    def state(q, limit=e, status=None):
        return Prefix(State.entry().gpr | {p:q, e:limit}, status or {})

    def regular(q):
        return both(less(q, e), inv(less(word(4*((1 << 31)-1)), e)), eq(mask(q, 3), zero), eq(mask(e, 3), zero))

    def resident(q, step):
        return same_page(sub(add(b, q), word(1)), add(add(b, q), word(step-1)))

    def grouped(q):
        return both(regular(q), inv(less(sub(e, q), n)), resident(q, span))

    def scalar(q):
        return both(regular(q), resident(q, 4))

    def packed(q):
        return state(add(add(b, q), word(span-1)), sub(sub(e, q), n))

    def single(q):
        return state(add(add(b, q), word(3)), sub(e, q))

    def next_cases(q, body, short="false", full_flags=True):
        more = both(inv(matched), inv(eq(q, e)))
        need = both(more, inv(short))
        bulk = grouped(q) if body else "false"
        again = both(need, inv(resident(q, 4)))
        pairs = {
            site.miss: (both(inv(matched), eq(q, e)), state(q, e, compare(e, q))),
            h: (either(both(more, short), again), state(q, e, compare(e, q) if full_flags else {})),
            tail: (both(need, inv(bulk), scalar(q)), single(q))}
        if body:
            pairs[group] = (both(need, bulk), packed(q))
        return pairs

    with Arena() as a:
        a.defs.append("(declare-const fetched (_ BitVec 32))")
        touched = {op.address for op in reads}
        for i, op in enumerate(reads):
            head, end = i == 0, i == width+1
            q = p if head or end else add(p, word(4*(i-1)))
            after = add(q, four)
            before = state(p) if head else single(p) if end else packed(p)
            domain = regular(p) if head else scalar(p) if end else grouped(p)
            mem, key = op.operands
            arg = mem.mem
            require(mem.size == 4 and op.addr_size == 8 and not arg.segment and not any(op.prefix)
                    and key.imm == site.key, "unexpected load")
            ptr = add(before.gpr[op.reg_name(arg.base)], word(arg.disp))
            if arg.index:
                require(arg.scale == 1, "unexpected address")
                ptr = add(ptr, before.gpr[op.reg_name(arg.index)])
            failures = [inv(eq(ptr, add(b, q)))]
            if not head:
                prev = sub(add(b, p), word(1))
                failures += [inv(same_page(prev, ptr)), inv(same_page(prev, add(ptr, word(3))))]
            before.flags = compare("fetched", target, 32)
            cases = {site.hit: (matched, state(q, e, compare(zero, zero)))}
            direct = f"(bvsgt {smt.extract(e,8)} {smt.extract(after,8)})" if head else "false"
            if head or end or i == width:
                cases.update(next_cases(after, not end, direct, not head))
            else:
                cases[reads[i+1].address] = (both(inv(matched), inv(eq(after, e))), packed(p))
            routes = walk(a, code, op.address+op.size, exits, before)
            touched.update(pc for path in routes for pc in path.trace)
            a.check(f"read_{i}", both(domain, either(*failures, mismatches(routes, cases))))
            if head:
                cases[h] = cases[h][0], state(after, e, compare(e, after))
                a.check("initial_flags", both(domain, less(p, word(124)), mismatches(routes, cases)))
                a.check("initial_range", both(domain, direct, less(p, word(124)), inv(less(after, word(124)))))
                a.check("page_return", both(domain, inv(direct), mismatches(routes, cases)))
                a.check("first_new_byte", inv(eq(inv(resident(after, 4)), less(mask(add(add(b, after), word(3)),4095),four))))
                # At a real page boundary at most 63 further reads can be direct.
                distance = add(mask(sub(sub(e, p), four), 255), four)
                a.check("bounded_direct", both(domain, either(less(distance, four), less(word(256), distance),
                    less(sub(e, p), distance), inv(eq(mask(distance,3),zero)),
                    inv(eq(smt.extract(add(p, distance),8), smt.extract(e,8))))))
                pos = add(add(b,p),word(3))
                delta = "r10"
                a.check("retry_reads", both(domain,less(mask(pos,4095),four),less(zero,delta),
                    inv(less(sub(distance,four),delta)),inv(same_page(pos,add(pos,delta)))))
                a.check("need_full_width", both(domain,less(after,e),
                    eq(smt.extract(e,8),smt.extract(after,8))), "sat")
        require(all(op.mnemonic == "nop" for pc, op in code.items() if pc not in touched), "unused instruction")
        return dict(queries=a.answers, reads=[hex(i.address) for i in reads], instructions=len(touched))


def clamp(raw, page):
    entry, join = 0x14e7f2b, 0x14e7f68
    with Arena() as a:
        for label, data, offset in (("old", raw, 0), ("new", page, cap.ORIGIN)):
            code = {}
            for lo, hi in ((entry, 0x14e7f3f), (0x14e7f04, 0x14e7f08), (0x14e7f61, join)):
                decode(code, data[lo-offset:hi-offset], lo)
            routes = walk(a, code, entry, {join}, Prefix(State.entry().gpr, State.entry().flags))
            expected = f"(ite (bvslt rax {word(0)}) {word(0)} (ite (bvugt rax {word(100000)}) {word(100000)} rax))"
            flags = compare(word(0), word(0))
            del flags["af"]
            model = State(State.entry().gpr | dict(rax=expected, rdx=word(0)), flags)
            a.check(label, mismatches(routes, {join:("true", model)}))
        return a.answers
