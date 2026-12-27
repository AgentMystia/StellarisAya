"""Bind the H=3 interval certificate to A's final machine instructions."""
from argparse import ArgumentParser
from copy import deepcopy
import json
from math import isqrt
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

import unicorn as uc
from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM, X86_OP_REG

from patcher import build
from verification import band_native, band_paths as bp, blocks, bridge_layout, piecewise_native
from verification import mutation_refinement_roots as original, register_paths, signed_all as ra
from verification import split_paths, split_roots, tangent_faults
from verification.register_machine import (Arena, DIS, State, code_at, compare, conjunction, disjunction,
                                           extend, inv, mismatches, smt, summary, walk, word)
from verification.root_flow import LOOPS, require, take
from . import band_exact3 as candidate, band_exact3_math as math, band_motion as common
from . import band_first_check as first, band_quartic_check as extension


MATH = Path(__file__).with_name("band_exact3_math.json")
SITE = "root_a"
AT = extension.EXT
WIDTH = 1194
CAP = AT + 119
BRANCH = build.CODE + 115
STAGES = dict(product=AT+42, square=AT+65, sum=AT+87, jump=AT+114)


def shape(image, p):
    start = build.CODE
    require(take(DIS, image, p["other"], "cmp esi, 2", f'je {p["tangent"]:#x}', "cmp esi, 8",
                 f"jb {BRANCH:#x}", "cmp eax, 0x5a827992", f"jae {CAP:#x}",
                 "lea edx, [rsi + 0x40000000]", f'jmp {p["wide"]:#x}', "nop", "nop", "nop")
            == BRANCH, "dispatch extent")
    require(take(DIS, image, BRANCH, "cmp esi, 3", f"je {AT:#x}") == p["linear"] == start+124,
            "unaffected linear seed")
    require(take(DIS, image, AT, "shr rdx, 0xc", "sub rdx, 0x380000", "imul rax, rdx, 0xb5",
                 "mov rsi, rdx", "imul rsi, rdx", "add rax, -0x4eb11227",
                 "imul rdx, rdx, 0x446b1bab", "shr rsi, 7") == STAGES["product"], "polynomial inputs")
    require(take(DIS, image, STAGES["product"], "imul rax, rsi", "sar rax, 0x11", "add rax, rdx",
                 "sar rax, 0x16", "add eax, 0x77bbd83b", "shr eax, 0xe") == STAGES["square"],
            "polynomial output")
    require(take(DIS, image, STAGES["square"], "mov esi, eax", "imul rax, rax", "mov rdx, rdi",
                 "sub rdx, rax", "lea ebx, [rdx + rsi*2 - 1]", "cmovb edx, ebx", "sbb esi, 0")
            == STAGES["sum"], "root and remainder")
    require(take(DIS, image, STAGES["sum"], "lea ebx, [rsi + rsi]", "mov eax, ebx", "cmp edx, esi",
                 "sbb eax, -1", "cmp edx, ebx", "sbb eax, -1", "mov edx, eax", "shr edx, 1",
                 "cmp rdx, rsi", "mov ebx, 0xb504f333") == STAGES["jump"], "terminal comparison")
    require(take(DIS, image, STAGES["jump"], f"jmp {LOOPS[SITE][-1]:#x}") == CAP, "wrong exit")
    require(take(DIS, image, CAP, "mov eax, 0xb504f334", "mul rdx", "add edx, 0x5a82799a",
                 f'jmp {p["wide"]:#x}') == start + WIDTH, "relocated cap")


def projection(raw, old, image, base):
    require(len(old) == len(image) and base["size"] == extension.OLD, "base mapping")
    rows = deepcopy(base["roots"])
    p = rows[SITE]["positions"]
    shape(image, p)
    start = build.CODE
    require(old[p["cap"]:p["cap"]+14] == image[CAP:CAP+14], "cap operation")
    p.update(cap=CAP, exact3=AT, select3=BRANCH)
    rows["root_c"]["size"] += WIDTH - extension.OLD
    expected = bytearray(old)
    expected[start+91:p["linear"]] = image[start+91:p["linear"]]
    gap = code_at(image, (start+extension.OLD, AT))
    require(all(i.mnemonic == "nop" for i in gap.values()), "alignment")
    edges = {start+98: CAP, BRANCH+3: AT, CAP+14: p["wide"]}
    actual = {}
    for site, row in rows.items():
        edges.update(ra.Profile.gates(image, site, row["positions"]))
        code = code_at(image, (row["start"], row["start"]+row["size"]))
        row["instructions"] = len(code)
        for op in code.values():
            if op.group(CS_GRP_JUMP):
                require(op.operands[0].type == X86_OP_IMM, "indirect target")
                dst = op.operands[0].imm
                if (start+91 <= dst < p["tangent"] or
                        start+extension.OLD <= dst < start+WIDTH):
                    actual[op.address] = dst
    require(actual == {start+91: BRANCH, start+98: CAP, BRANCH+3: AT},
            "unexpected seed entry", actual)
    return extension.seal(raw, old, image, base, rows, expected, start+WIDTH, edges, WIDTH)


def update(arena, state, insn):
    """These three SBBs consume CF, leaving no live flags. CMOV leaves CF live."""
    if insn.mnemonic == "cmovb":
        require(insn.op_str == "edx, ebx", "unexpected conditional move")
        old, new = state.reg("edx"), state.reg("ebx")
        state.put(arena, "edx", f"(ite {state.flags['cf']} {new} {old})")
        return
    if insn.mnemonic == "sbb":
        dst, value = insn.operands
        reg = insn.reg_name(dst.reg)
        require(dst.type == X86_OP_REG and dst.size == 4 and value.type == X86_OP_IMM and
                (reg, value.imm & 0xffffffff) in (("esi", 0), ("eax", 0xffffffff)),
                "unexpected SBB")
        borrow = f"(ite {state.flags['cf']} {word(1,32)} {word(0,32)})"
        base = bp.minus(state.reg(reg), word(value.imm & 0xffffffff, 32))
        state.put(arena, reg, bp.minus(base, borrow))
        state.flags = {}
        state.shift = None
        return
    state.execute(arena, insn)


def arithmetic(image, begin, end, expected, arena, key, negative=False):
    code = code_at(image, (begin, end))
    state = bp.entry()
    for op in code.values():
        require(not op.group(CS_GRP_JUMP) and not any(op.prefix), "non-arithmetic operation", op.address)
        update(arena, state, op)
    arena.check(key, inv(state.equals(expected)), "sat" if negative else "unsat")


def polynomial(image, stages, arena, reject=None):
    def mul(a, b):
        return f"(bvmul {a} {b})"

    def shift(a, k, unsigned=False):
        return f"({'bvlshr' if unsigned else 'bvashr'} {a} {word(k)})"

    d = bp.minus(shift("rdx", math.SHIFT, True), word(math.CENTER))
    first = bp.plus(mul(d, word(math.C3)), word(math.C2))
    square = shift(mul(d, d), 7, True)
    linear = mul(d, word(math.C1))
    state = bp.entry(rax=first, rdx=linear, rsi=square)
    arithmetic(image, AT, stages["product"], state, arena, "components", reject == "components")
    high = shift(mul("rax", "rsi"), 17)
    full = shift(bp.plus(high, "rdx"), 22)
    u = extend(smt.extract(bp.plus(full, word(math.C0)), 32), 32)
    result = shift(u, 14, True)
    state = bp.entry(rax=result)
    arithmetic(image, stages["product"], stages["square"], state, arena, "polynomial",
               reject == "polynomial")


def residue(image, stages, arena, reject=None):
    def low(value):
        return extend(smt.extract(value, 32), 32)

    sq = "(bvmul rax rax)"
    borrow = f"(bvult rdi {sq})"
    diff = bp.minus("rdi", sq)
    alt = bp.minus(bp.plus(diff, bp.plus("rax", "rax")), word(1))
    r = bp.minus("rax", f"(ite {borrow} {word(1)} {word(0)})")
    remainder = f"(ite {borrow} {alt} {diff})"
    state = bp.entry(rax=sq, rsi=low(r), rdx=low(remainder), rbx=low(alt))
    arithmetic(image, stages["square"], stages["sum"], state, arena, "correction",
               reject == "correction")

    root, k = low("rsi"), low("rdx")
    twice = low(bp.plus(root, root))

    def step(threshold):
        return f"(ite (bvuge {k} {threshold}) {word(1)} {word(0)})"

    total = low(bp.plus(bp.plus(twice, step(root)), step(twice)))
    z = f"(bvlshr {total} {word(1)})"
    target = bp.entry(rax=total, rdx=z, rbx=word(0xb504f333))
    target.flags = compare(z, "rsi")
    arithmetic(image, stages["sum"], stages["jump"], target, arena, "terminal",
               reject == "terminal")


def symbolic(old, image, prior_info, reject=None):
    n, entry, _, wide, _, done = LOOPS[SITE]
    p = prior_info["positions"]
    ordinary = bp.bounds(n, 8, 1 << 63)
    selected = bp.bounds(n, math.FIRST, math.END)
    top, _ = register_paths.root_code(image, SITE)
    # Decode through the linear setup. Its final ADD consumes no flags from
    # the new test and rejoins the same cached loop with the same dividend.
    previous, current = (code_at(blob, (p["entry"], p["middle"])) for blob in (old, image))
    start = State.entry()
    external = split_paths.Registers(start.gpr, start.flags)
    forward = split_paths.entry_state(SITE, True)
    forward.gpr["rsi"] = f"(bvlshr {n} {word(1)})"
    forward.flags = {}
    inactive = {wide+5, done, p["cold"], prior_info["signed_retry"]}
    paths = {}
    with Arena() as arena:
        gate = walk(arena, top, entry, inactive | {p["entry"]}, external)
        goals = {pc: (inv(ordinary), bp.entry()) for pc in inactive}
        # Outside the selected positive entry the unchanged Ra byte path is
        # checked by projection. Only its reachability matters in this cut.
        wrong = [conjunction(path.condition, inv(ordinary)) if path.stop == p["entry"]
                 else conjunction(path.condition, ordinary) for path in gate]
        wrong.append(inv(disjunction(*(r.condition for r in gate))))
        arena.check("entry_domain", disjunction(*wrong))
        goals[p["entry"]] = ("true", forward)
        arena.check("entry", conjunction(ordinary, mismatches(gate, goals)))
        paths["entry"] = summary(gate)
        old_stops = {p[k] for k in ("low", "power", "middle", "tangent", "cap", "wide")}
        before = walk(arena, previous, p["entry"], old_stops, forward)
        require(len(before) == len(old_stops) and {r.stop for r in before} == old_stops, "old dispatch")
        goals = {(CAP if r.stop == p["cap"] else r.stop):
                 (conjunction(r.condition, inv(selected)), r.state) for r in before}
        begin = forward.copy()
        begin.gpr.update(rax=word(0xfffffffb), rdx=n, rsi=word(3))
        goals[AT] = (selected, begin)
        after = walk(arena, current, p["entry"], set(goals), forward)
        arena.check("dispatch", conjunction(ordinary, mismatches(after, goals)),
                    "sat" if reject == "dispatch" else "unsat")
        paths["before"], paths["after"] = summary(before), summary(after)
        polynomial(image, STAGES, arena, reject)
        residue(image, STAGES, arena, reject)
        return {"queries": arena.answers, "paths": paths}


def endpoints(work, product):
    filename = MATH.with_name("band_exact3_endpoints.cpp")
    count = 2097152 + 122922
    stock = band_native.fixture(work/"stock-h3", common.SOURCES["stock"], common.IMAGES["stock"],
                                0, cpp=filename, inputs=count)
    trial = band_native.fixture(work/"trial-h3", product, candidate.EXPECTED, WIDTH,
                                cpp=filename, inputs=count)
    require(stock["runner"] == trial["runner"] and stock["sites"] == trial["sites"],
            "different native endpoints")
    old = json.loads(MATH.with_name("band_first_proof.json").read_bytes())["native"]
    first_cpp = MATH.with_name("band_first_endpoints.cpp")
    prior = band_native.fixture(work/"all-middle", product, candidate.EXPECTED, WIDTH,
                                cpp=first_cpp, inputs=old["calls"]//6)
    require(common.native.sha_file(first_cpp) == old["source"] and prior["runner"] == old["stock"]["runner"]
            and prior["sites"] == old["stock"]["sites"], "different middle-word checker")
    return dict(stock=stock, trial=trial, source=common.native.sha_file(filename),
                header=common.native.sha_file(MATH.with_name("band_exact3_native.hpp")),
                flags_mask=original.STATUS, full_middle=prior)


def exhaustive(work, product):
    counts = [0, 0, 0]
    for r in range(isqrt(math.FIRST), isqrt(math.END-1)+1):
        for i, (lo, stop) in enumerate(((0, r), (r, 2*r), (2*r, 2*r+1))):
            counts[i] += max(0, min(math.END, r*r+stop) - max(math.FIRST, r*r+lo))
    require(counts == [2147438740, 2147510995, 17561] and sum(counts) == 1 << 32,
            "different arithmetic classes")
    filename = MATH.with_name("band_exact3_all.cpp")
    trial = band_native.fixture(work/"full-h3", product, candidate.EXPECTED, WIDTH,
                                cpp=filename, inputs=0)
    # The freestanding image contains all three entry points. Only A changed
    # and only A is invoked by this second, exhaustive program.
    trial["sites"][SITE]["inputs"] = sum(counts)
    return dict(source=common.native.sha_file(filename), trial=trial, bins=1 << 20, counts=counts,
                header=common.native.sha_file(MATH.with_name("band_exact3_native.hpp")),
                flags_mask=original.STATUS)


class Probe(split_roots.Probe):
    def __init__(self, image, site, row):
        super().__init__(image, site, row)
        pc = blocks.B + AT
        self.kind[pc] = "exact3"
        self.vm.hook_add(uc.UC_HOOK_CODE, self.enter, begin=pc, end=pc)

    def check(self, n, label, site, state):
        result = self.run(dict(state))
        selected = site == SITE and n >> 32 == 3
        counts = self.counts["cached"]+self.counts["narrow"], self.counts["wide"]+self.iterations
        expected = (0, 0) if selected else ra.Arithmetic.divisions(site, n)
        require(self.counts["exact3"] == int(selected) and counts == expected,
                "wrong dispatch or divider", n, site, label)
        return tuple(result.items()), counts


def samples(raw, old, image, rows, certificate):
    rng = Random(27144646)
    cases = set(range(33)) | set(tangent_faults.witnesses())
    for h in (*range(1, 10), (1 << 29)-1, 1 << 29, 0x5a82799a, 1 << 31):
        cases.update((h << 32)+k for k in range(-6, 7))
        cases.update((h << 32)+rng.getrandbits(32) for _ in range(96))
    for r in (113512, 120000, 122607, 131071):
        cases.update(r*r+k for k in (0, 1, r-1, r, r+1, 2*r-1, 2*r))
    cases.update(bad["n"] for bad in certificate["counterexamples"].values())
    out = {}
    for site, (reg, *_) in LOOPS.items():
        stock = original.Run(raw, site)
        parent = original.Run(old, site)
        trial = Probe(image, site, rows[site])
        a, b, da, db = [], [], [], []
        first.trace(parent, old, a, da)
        first.trace(trial, image, b, db)
        unchanged = active = test = relocated = af = 0
        for n in sorted(cases):
            for seq in (a, b, da, db):
                seq.clear()
            state = blocks.registers(rng) | {reg: n}
            state["eflags"] |= rng.getrandbits(16) & (original.STATUS | 0x400)
            observed, _ = trial.check(n, "exact3", site, state)
            result = dict(observed)
            require(stock.run(state) == parent.run(state) == result and
                    stock.faults == parent.faults == trial.faults, "observable difference", site, n)
            h = n >> 32
            if site == SITE and h == 3:
                require(da and not db and result["rsi"] == isqrt(n), "lost exact result", n)
                active += 1
                af += bool(result["eflags"] & 16)
                continue
            require(da == db, "different cached division inputs", site, n)
            if site == SITE and h in (1, 4, 5, 6, 7):
                require([pc for pc in b if pc not in (BRANCH, BRANCH+3)] == a and len(b) == len(a)+2,
                        "different linear path", n)
                test += 1
            elif site == SITE and 1 << 29 <= h < 1 << 31:
                require(len(a) == len(b) and first.branches(old, a) == first.branches(image, b),
                        "different cap cost", n)
                relocated += 1
            else:
                require(a == b, "different unmodified path", site, n)
                unchanged += 1
        require(unchanged+active+test+relocated == len(cases) and
                (site != SITE or min(active, test, relocated, af) > 0), "sample partition")
        out[site] = dict(inputs=len(cases), same_addresses=unchanged, new_condition=test, exact=active,
                         moved_upper=relocated, exact_af=af)
    return out


def controls(raw, old, image, prior, certificate):
    changes = [
        ("dispatch", "dispatch", 1 << 32, BRANCH+2, b"\x01", "rsi"),
        ("remainder", "correction", 12885087655, AT+80, b"\x00", "rax"),
        ("k_at_root", "terminal", 120000*120001, AT+93, b"\xda", "rax"),
        ("k_at_twice_root", "terminal", math.END-1, AT+98, b"\xfa", "rax"),
        ("af", "terminal", math.END-1, AT+108, b"\xd2", "eflags"),
    ]
    for key, row in certificate["counterexamples"].items():
        bias, slope = math.MUTATIONS[key]
        stage, at, value = ("components", AT+14, slope) if key == "curve" else ("polynomial", AT+58, bias)
        changes.append((key, stage, row["n"], at, value.to_bytes(4, "little"), "rsi"))
    results = {}
    bad_image = bytearray(image)
    stock, clean = original.Run(raw, SITE), original.Run(image, SITE)
    for key, stage, n, at, payload, register in changes:
        stop = at+len(payload)
        bad_image[at:stop] = payload
        try:
            shape(bad_image, prior["positions"])
        except ValueError as error:
            require(error.args[0] == "root instruction", "unexpected structural rejection")
        else:
            raise ValueError("missed changed operand", key)
        evidence = symbolic(old, bad_image, prior, reject=stage)
        state = blocks.registers(Random(n)) | {"rdi": n}
        damaged = original.Run(image, SITE)
        damaged.vm.mem_write(blocks.B+at, payload)
        a, b = stock.run(state), damaged.run(state)
        require(a == clean.run(state) and a[register] != b[register], "missing witness", key)
        before, after = a[register], b[register]
        if key == "af":
            before &= original.STATUS
            after &= original.STATUS
            require((before, after) == (0x10, 0x44) and a | {"eflags": b["eflags"]} == b,
                    "expected flags-only difference")
        if key in math.MUTATIONS:
            row = certificate["counterexamples"][key]
            require((before, after) == (row["expected"], row["result"]), "changed arithmetic witness")
        results[key] = dict(n=n, pc=hex(at), changed=register, stock=before, damaged=after,
                            solver=evidence["queries"][stage])
        bad_image[at:stop] = image[at:stop]
    require(image == bad_image, "unrestored negative control")
    return results


def verify(folder):
    product = folder / "stellaris"
    raw, old, new = (p.read_bytes() for p in (common.SOURCES["stock"], common.SOURCES["ra"], product))
    parent = json.loads(common.PROOFS["ra"].read_bytes())
    require(build.digest(raw) == parent["original"] == common.IMAGES["stock"] and
            build.digest(old) == parent["candidate"] == common.IMAGES["ra"] and
            build.digest(new) == candidate.EXPECTED, "different build")
    cert = math.certificate()
    require(cert == json.loads(MATH.read_bytes()), "different single-correction certificate")
    layout = projection(raw, old, new, parent["layout"])
    prior = parent["layout"]["roots"][SITE]
    details = layout["roots"]
    lifted = symbolic(old, new, prior)
    positive = samples(raw, old, new, details, cert)
    negative = controls(raw, old, new, prior, cert)
    with TemporaryDirectory(dir=folder) as tmp:
        work = Path(tmp).resolve()
        frames = bridge_layout.native_frames(work/"frames", raw, new, layout)
        faults = piecewise_native.contexts(work, {"stock": common.SOURCES["stock"], "exact3": product},
                                           {"exact3": details})
        cuts = work/"cuts"
        cuts.mkdir()
        forced = ra.native_cuts(cuts, {"stock": common.SOURCES["stock"], "retry": product},
                                details, identity=candidate.EXPECTED)
        require(faults["native"] == parent["faults"]["native"] and forced == parent["forced_native"],
                "changed signal context")
        native = endpoints(work, product)
        complete = exhaustive(work, product)
    return {"original": parent["original"], "candidate": candidate.EXPECTED, "parent": parent["candidate"],
            "parent_proof": common.native.sha_file(common.PROOFS["ra"]), "layout": layout,
            "arithmetic": common.native.sha_file(MATH), "paths": lifted, "samples": positive,
            "controls": negative, "native": native, "exhaustive": complete, "frames": frames,
            "faults": faults, "forced_native": forced}


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--receipt", type=Path)
    opts = cli.parse_args()
    result = verify(opts.folder.resolve())
    encoded = (json.dumps(result, indent=1, sort_keys=True)+"\n").encode()
    if opts.receipt:
        require(encoded == opts.receipt.read_bytes(), "different exact3 proof")
    else:
        with (opts.folder/"proof.json").open("xb") as out:
            out.write(encoded)
    print(result["candidate"], result["samples"], result["exhaustive"]["counts"])
