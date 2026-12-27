"""One-page ordered scans, preserving the full RCX bound across every lane.

Construct one change to the archived template and verify the instructions of
the linked parents. No game startup or export of code from the original ELF.
"""
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from patcher import build
from . import countdown, economy_dual as d, economy_dual_parity as prior
from . import economy_dual_paths as paths, economy_dual_zero as z
from . import economy_dual_zero_check as checks, scan_refinement as scans
from .countdown import add, sub
from .page_scan_paths import eq, less, same_page
from .register_machine import (Arena, State, compare, conjunction as both,
                               disjunction as either, inv, mismatches, summary, walk, word)
from .root_flow import require

HISTORY = z.HISTORY.with_name("economy-dual-parity.json")
ZERO, FOUR = word(0), word(4)


def template():
    text = d.SOURCE.read_text()
    bulk, legacy = text.split(r".Lold_\name:" + "\n")
    a = bulk.index("    sub rcx,rax\n")
    b = bulk.index("    sub eax,4*WIDTH", a)
    first, rest = bulk[:a], bulk[b:]
    first += "    /* Hold the absolute end in RCX for the entire page. */\n"
    first += "    add rcx,\\cur\n"
    for line in ("    sub rcx,4*WIDTH", "    add rcx,\\cur", "        add rcx,\\cur",
                 "    add rcx,rax"):
        old = "\n"+line+"\n"
        require(rest.count(old) == 1, "changed baseline", line)
        rest = rest.replace(old, "\n")
    return first+rest+r".Lold_\name:"+"\n"+legacy


def assemble(folder, raw):
    source = (folder / "economy_bound.S").resolve()
    source.write_text(template())
    before = z.baseline(folder, raw)
    with patch.object(d, "SOURCE", source):
        after = {n: d.assemble(folder/("W"+k), raw, k)[n] for n, k in z.PICK.items()}
    bases = {"T": before, "W": after}
    return bases, {k: prior.assemble(raw, v, "T") for k, v in bases.items()}


def induction(raw, part, fixed):
    """From any successful read to the next ordered read, exit or page cut.

    A cut sees a fresh DWORD. Only the next eligible address is constrained.
    An accessible, stable mapping and unchanged alignment policy are required
    on a page between its first read and its last use. Contents may change.
    """
    name, width, head = part.name, part.width, part.head
    hit, miss = d.SITES[name][3:]
    p, limit = d.CUR[name], "rcx"
    start = head if part.relay > head else head-12
    stop = head+35 if part.relay > head else head+16
    caller = part.projection(raw, start, stop)
    body = d.decode(part.body, part.start)
    text = d.decode(caller, start)+body
    code = {i.address: (i if i.mnemonic != "nop" else
                        SimpleNamespace(address=i.address, size=i.size, prefix=(),
                                        mnemonic="nop", operands=())) for i in text}
    require(code[head].op_str == f"dword ptr [rsi + {p}], ebp" and
            code[head].mnemonic == "cmp" and code[head].size == 3, "first comparison")
    reads = [i for i in body if countdown.memory(i)]
    require(len(reads) == width+6, "wrong number of comparisons")
    group, four, single, legacy = (i.address for i in (reads[0], reads[width], reads[-2], reads[-1]))
    cuts = {head, hit, miss} | {i.address for i in reads}
    step = word(4*width)
    key = State.entry().reg("ebp")
    hit_key = eq("fetched", key)
    zero = eq("rax", ZERO)
    flags = compare("fetched", key, 32)

    def state(q, end=limit, scratch="rax", f=None):
        return paths.Gate(State.entry().gpr | {p: q, limit: end, "rax": scratch}, f or {})

    def finished(q):
        return state(q, f=compare(ZERO, ZERO))

    def vector(q, left, bulk):
        residue = sub(left, step) if bulk else left
        rcx = limit if fixed else sub(sub(limit, q), residue)
        return state(q, rcx, residue)

    def fallback(q):
        return state(add(add("rsi", q), word(3)), sub(limit, q))

    def targets(q, span, guard):
        more = both(guard, inv(eq(q, limit)))
        active = both(more, inv(eq(span, ZERO)))
        return {
            head: (both(more, eq(span, ZERO)), state(q, f=compare(limit, q))),
            miss: (both(guard, eq(q, limit)), finished(q)),
            legacy: (both(active, inv(zero)), fallback(q)),
            group: (both(active, zero, inv(less(span, step))), vector(q, span, True)),
            four: (both(active, zero, less(span, step), inv(less(span, word(16)))), vector(q, span, False)),
            single: (both(active, zero, less(span, word(16))), vector(q, span, False)),
        }

    result = {}
    with Arena() as solver:
        solver.defs.append("(declare-const fetched (_ BitVec 32))")

        def check(label, pc, entry, domain, exits, wrong="false"):
            traces = walk(solver, code, pc, cuts, entry)
            solver.check(label, both(domain, either(wrong, mismatches(traces, exits))))
            result[label] = summary(traces)

        after = add(p, FOUR)
        span = paths.approved(after, limit)
        avail = f"(ite {zero} {span} {paths.maximum(after)})"
        exits = targets(after, avail, inv(hit_key))
        exits[hit] = (hit_key, finished(p))
        check("first", head+3, state(p, f=flags), "true", exits)
        # Each lane establishes the state at the next read or caller exit.
        span = paths.approved(p, limit)
        for i, ins in enumerate(reads):
            if i < width:
                lane, n, active = i, width, inv(less(span, step))
            elif i < width+4:
                lane, n = i-width, 4
                active = both(less(span, step), inv(less(span, word(16))))
            else:
                lane, n = 0, 1
                active = both(less(span, word(16)), less(ZERO, span))
            scalar = ins.address == legacy
            if scalar:
                domain = both(inv(zero), inv(eq(p, limit)), less(ZERO, paths.maximum(p)))
                entry = fallback(p)
            else:
                domain = both(zero, active)
                entry = vector(p, span, n == width)
            arg, needle = ins.operands
            mem = arg.mem
            require(ins.mnemonic == "cmp" and arg.size == 4 and not any(ins.prefix)
                    and ins.addr_size == 8 and not mem.segment and mem.base and mem.scale == 1
                    and scans.needle(ins, needle) == "ebp", "key or width")
            actual = entry.gpr[ins.reg_name(mem.base)]
            if mem.index:
                actual = add(actual, entry.gpr[ins.reg_name(mem.index)])
            actual = add(actual, word(mem.disp))
            index = add(p, word(4*lane))
            prev = sub(add("rsi", p), word(1))
            addr = add("rsi", index)
            wrong = either(inv(eq(actual, addr)), inv(same_page(prev, addr)),
                           inv(same_page(prev, add(addr, word(3)))))
            exits = {hit: (hit_key, finished(index))}
            if lane+1 < n:
                exits[reads[i+1].address] = (inv(hit_key), vector(p, span, n == width))
                wrong = either(wrong, eq(limit, add(index, FOUR)))
            else:
                q = add(p, word(4*n))
                left = paths.maximum(q) if scalar else sub(span, word(4*n))
                exits.update(targets(q, left, inv(hit_key)))
            entry.flags = flags
            check(f"lane_{i}", ins.address+ins.size, entry, domain, exits, wrong)
        return dict(status=solver.answers, steps=result, loads=[hex(i.address) for i in reads])


def mutants(raw, part):
    """Break the limit restore and one hit edge, require actual SAT results."""
    body = d.decode(part.body, part.start)
    fix, = (i for i in body if i.mnemonic == "add" and
            i.op_str == "rcx, "+d.CUR[part.name] and i.address < part.start+64)
    load = next(i for i in body if countdown.memory(i))
    branch = body[body.index(load)+1]
    require(fix.bytes[:2] == b"\x48\x01" and branch.mnemonic == "je", "negative preimage")
    changed = bytes((branch.bytes[0]^1,)) if branch.size == 2 else bytes((0x0f, branch.bytes[1]^1))
    results = {}
    for label, site, data in (("bound", fix.address+1, b"\x29"), ("hit", branch.address, changed)):
        b = bytearray(part.body)
        at = site-part.start
        b[at:at+len(data)] = data
        try:
            induction(raw, replace(part, body=bytes(b)), True)
        except ValueError as e:
            require(e.args[0] == "path check" and e.args[2:] == ("sat", "unsat"),
                    "expected a real counterexample", e)
            results[label] = dict(pc=hex(site), rejected_at=e.args[1], result=e.args[2])
        else:
            raise ValueError("missed mutation", label)
    return results


def verify(folder, raw, bases, variants):
    report = dict(original=build.digest(raw), upstream=prior.upstream(raw),
                  page=paths.arithmetic(), template=build.digest(template().encode()),
                  entries={}, signals={})
    for key, parts in variants.items():
        record = report["entries"][key] = dict(layout=d.manifest(parts), checks={},
                                               empty=prior.empty(raw, parts))
        for name, part in parts.items():
            item = record["checks"][name] = dict(
                front=prior.front(raw, part, bases[key][name], "T"),
                proof=induction(raw, part, key == "W"),
                scans=prior.vectors(raw, parts, name))
            if key == "W":
                item["negative"] = mutants(raw, part)
            print(key, name, len(part.body), dict(item["scans"]["totals"]), flush=True)
    for mode in (0, 11, None):
        group = report["signals"][str(mode)] = {}
        for key, parts in ({"O": {}} | variants).items():
            root = folder/f"signals-{key}-{mode}"
            data, group[key] = checks.probes(root, raw, parts, mode)
            (root/"signals.bin").write_bytes(data)
            if key == "O":
                expected = data
            require(data == expected, "different protection fault", key, mode)
    return report
