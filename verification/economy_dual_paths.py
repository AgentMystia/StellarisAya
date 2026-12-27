"""One fresh DWORD per cut. Check the paths of the actual linked pair."""
from types import SimpleNamespace

from capstone.x86_const import X86_OP_REG

from . import countdown, economy_dual as build, scan_refinement as scans
from .countdown import Frame, add, sub
from .page_scan_paths import eq, less, mask, same_page
from .register_machine import (Arena, State, compare, conjunction as both, disjunction as either,
                               inv, mismatches, smt, summary, walk, word)
from .root_flow import require


ZERO, FOUR = word(0), word(4)


class Gate(Frame):
    def copy(self):
        return Gate(dict(self.gpr), dict(self.flags), self.shift)

    def execute(self, arena, op):
        name = op.mnemonic
        if name == "stc":
            self.flags["cf"] = "true"
            return
        if name == "cmp" and op.operands[0].size == 1:
            require(op.op_str in ("cl, dl", "cl, dil") and all(x.type == X86_OP_REG for x in op.operands),
                    "low byte compare")
            other = "rdx" if op.op_str == "cl, dl" else "rdi"
            self.flags = compare(smt.extract(self.reg("rcx"), 8), smt.extract(self.reg(other), 8), 8)
            return
        if name == "cmovb":
            require(op.op_str == "rax, rcx" and "cf" in self.flags, "wrong shorter interval")
            self.put(arena, "rax", f"(ite {self.flags['cf']} {self.reg('rcx')} {self.reg('rax')})")
            return
        if name == "not":
            require(op.op_str == "eax", "unsupported complement")
            self.put(arena, "eax", f"(bvnot {self.reg('eax')})")
            return
        super().execute(arena, op)
        if name == "add":
            dest = op.reg_name(op.operands[0].reg)
            self.flags["zf"] = eq(self.reg(dest), word(0, 8*op.operands[0].size))

    def condition(self, op):
        if op == "jg":
            return both(inv(self.flags["zf"]), super().condition("jge"))
        return super().condition(op)


def low(x):
    return smt.extract(x, 8)


def immediate(op):
    return scans.immediate(op)


def maximum(p):
    # Last successful byte was RSI+p-1. A DWORD may not straddle this page.
    return mask(sub(ZERO, add("rsi", p)), 4092)


def approved(p, e):
    cap = maximum(p)
    delta = sub(e, p)
    return mask(f"(ite {less(delta, cap)} {delta} {cap})", -4)


def arithmetic():
    """Two possible origins of a signed-byte continuation.

    From q=0 the first 0..30 hot transitions carry the stock CMP flags.
    After resuming on a new page, at most 63 reduced compares precede
    the next full comparison, well inside the already accessible page.
    """
    b, p, e, k = "rsi", "rdi", "rcx", "rbx"
    advance = add(p, FOUR)
    remaining = sub(e, p)
    whole = eq(mask(remaining, 3), ZERO)
    fast = f"(bvsgt {low(e)} {low(advance)})"
    old, short = compare(e, advance), compare(low(e), low(advance), 8)
    wrong = either(*(inv(eq(old[f], short[f])) for f in old))
    canonical = both(less(p, word(124)), less(e, word(1 << 33)), whole, fast)
    avail = maximum(p)
    g = approved(p, e)
    prev = sub(add(b, p), word(1))
    with Arena() as a:
        a.check("original_low_flags", both(canonical, wrong))
        a.check("first_phase", both(canonical, eq(mask(p, 3), ZERO), inv(less(advance, word(124)))))
        a.check("direct_flags_counterexample", both(fast, wrong), "sat")
        a.check("fast_never_exhausts", both(fast, eq(advance, e)))
        a.check("whole_page", inv(eq(avail, mask(f"(bvnot {prev})", 4092))))
        a.check("usable", either(less(avail,g), less(remaining,g), inv(eq(mask(g,3),ZERO))))
        a.check("all_bytes", both(less(ZERO,k), inv(less(g,k)), inv(same_page(prev,add(prev,k)))))
        a.check("same_alignment", inv(eq(mask(add(b,p),3),mask(add(b,advance),3))))
        a.check("maximal_suffix", both(inv(less(g,k)), eq(mask(k,3),ZERO),
                                       inv(eq(approved(add(p,k),e),sub(g,k)))))
        # At a nonterminal page cut the next successful comparison ends
        # within the first four bytes of the next page, including wraps.
        anchor = add(add(prev,g),FOUR)
        resume = both(whole,inv(eq(g,remaining)))
        a.check("new_page", both(resume, inv(less(mask(anchor,4095),FOUR))))
        a.check("subsequent_reads", both(resume, less(k,word(256)), inv(same_page(anchor,add(anchor,k)))))
        delta = add(mask(sub(remaining,FOUR),252),FOUR)
        a.check("gate_within_64", both(whole, either(less(word(256),delta),less(delta,FOUR),
                                                    inv(eq(low(add(p,delta)),low(e))))))
        # For the live-RAX fallback, a maximal one-word guard obtains the same property.
        a.check("scalar_page", inv(eq(less(ZERO,avail), same_page(prev,add(prev,FOUR)))))
        return a.answers


def proof(raw, part):
    name, width = part.name, part.width
    _, head, _, hit, miss = build.SITES[name]
    p, e, b = build.CUR[name], "rcx", "rsi"
    shortreg = "dl" if p == "rdx" else "dil"
    text = part.code(raw)
    code = {op.address: op if op.mnemonic != "nop" else
            SimpleNamespace(address=op.address, size=op.size, prefix=(), mnemonic="nop", operands=())
            for op in text}
    require(code[head+9].op_str == "cl, "+shortreg and code[part.relay].mnemonic == "jmp" and
            immediate(code[part.relay]) == part.start and code[part.start].mnemonic == "jae",
            "empty-count relay")
    # TEST ECX,ECX sets CF=0. STC on the scan path is proved below.
    empty = immediate(code[part.start])
    a, c = code[empty], code[empty+2]
    require((a.mnemonic, a.op_str) == ("xor","eax, eax") and c.mnemonic == "lea" and
            c.op_str.startswith("rcx, [rip ") and c.address+c.size+c.disp == build.ZERO and
            code[c.address+c.size].mnemonic == "jmp" and immediate(code[c.address+c.size]) == head+25,
            "original empty path")
    reads = [op for op in text if countdown.memory(op)]
    require(len(reads) == width+7 and reads[0].address == head, "unexpected number of memory comparisons")
    group, four, scalar, legacy = (op.address for op in (reads[1], reads[width+1], reads[-2], reads[-1]))
    cuts = {i.address for i in reads} | {hit,miss}
    B = word(width*4)
    key = State.entry().reg("ebp")
    same = eq("fetched",key)
    different = inv(same)
    equal_flags = compare(ZERO,ZERO)

    def state(q, limit, scratch="rax", flags=None):
        return Gate(State.entry().gpr | {p:q, e:limit, "rax":scratch}, flags or {})

    def returned(q, scratch="rax"):
        return state(q,e,scratch,equal_flags)

    def guessed(q, n, grouped):
        left = sub(n,B) if grouped else n
        return state(q,sub(sub(e,q),left),left)

    def single(q):
        return state(add(add(b,q),word(3)), sub(e,q))

    def next_all(q, n, enabled):
        continuing = both(enabled,inv(eq(q,e)))
        usable = both(continuing,inv(eq(n,ZERO)))
        valid = eq("rax",ZERO)
        return {
            head:(both(continuing,eq(n,ZERO)),state(q,e,"rax",compare(e,q))),
            miss:(both(enabled,eq(q,e)),returned(q)),
            legacy:(both(usable,inv(valid)),single(q)),
            group:(both(usable,valid,inv(less(n,B))),guessed(q,n,True)),
            four:(both(usable,valid,less(n,B),inv(less(n,word(16)))),guessed(q,n,False)),
            scalar:(both(usable,valid,less(n,word(16))),guessed(q,n,False)),
        }

    with Arena() as solver:
        solver.defs.append("(declare-const fetched (_ BitVec 32))")
        checks = {}
        def step(label, start, entry, domain, targets, extra="false", stops=cuts):
            traces = walk(solver,code,start,stops,entry)
            solver.check(label,both(domain,either(extra,mismatches(traces,targets))))
            checks[label] = summary(traces)

        # The original JLE goes to relay (CF=0). The positive test
        # leaves this first load and ADD exactly where the original did.
        first = reads[0]
        require(first.op_str == f"dword ptr [rsi + {p}], ebp" and first.size == 3, "first read operands")
        advance = add(p,FOUR)
        fast = f"(bvsgt {low(e)} {low(advance)})"
        step("front", head+3, state(p,e,flags=compare("fetched",key,32)), "true",
             {hit:(same,returned(p)), miss:(both(different,eq(e,advance)),returned(advance)),
              head:(both(different,fast),state(advance,e,flags=compare(low(e),low(advance),8))),
              part.relay:(both(different,inv(fast),inv(eq(e,advance))),state(advance,e,flags={"cf":"true"}))},
             stops=cuts | {part.relay})
        # If d isn't divisible by four, RAX!=0 may still use a complete
        # word while the RAX=0 path returns to the original read.
        g = approved(p,e)
        available = f"(ite {eq('rax',ZERO)} {g} {maximum(p)})"
        step("dispatch",part.start+code[part.start].size,state(p,e),inv(eq(p,e)),
             next_all(p,available,"true"))
        for point, op in enumerate(reads[1:]):
            initial = "true"
            if point < width:
                lane, count, full = point, width, True
                phase = inv(less(g,B))
            elif point < width+4:
                lane, count, full = point-width, 4, False
                phase = both(less(g,B),inv(less(g,word(16))))
            else:
                lane, count, full = 0, 1, False
                phase = both(less(g,word(16)),less(ZERO,g))
            fallback = op.address == legacy
            if fallback:
                initial = both(inv(eq("rax",ZERO)),inv(eq(e,p)),less(ZERO,maximum(p)))
                source = single(p)
            else:
                initial = both(eq("rax",ZERO),phase)
                source = guessed(p,g,full)
            index = add(p,word(lane*4))
            addr = add(b,index)
            arg, needle = op.operands
            mem = arg.mem
            require(arg.size==4 and not any(op.prefix) and op.addr_size==8 and not mem.segment and
                    mem.base and mem.scale == 1 and scans.needle(op,needle)=="ebp", "read width or key")
            absolute = source.gpr[op.reg_name(mem.base)]
            if mem.index:
                absolute = add(absolute,source.gpr[op.reg_name(mem.index)])
            absolute = add(absolute,word(mem.disp))
            x = sub(add(b,p),word(1))
            wrong = either(inv(eq(addr,absolute)),inv(same_page(x,addr)),inv(same_page(x,add(addr,word(3)))))
            source.flags = compare("fetched",key,32)
            edges = {hit:(same,returned(index))}
            if lane+1 < count:
                edges[reads[point+2].address] = (different,guessed(p,g,full))
                wrong = either(wrong,eq(e,add(index,FOUR)))
            else:
                q = add(p,word(count*4))
                n = maximum(q) if fallback else sub(g,word(count*4))
                edges.update(next_all(q,n,different))
            step(f"request_{point}", op.address+op.size,source,initial,edges,wrong)
        return dict(status=solver.answers,steps=checks,loads=[hex(i.address) for i in reads])
